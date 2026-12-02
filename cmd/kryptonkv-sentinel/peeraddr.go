package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"slices"
	"strings"
	"sync"
	"time"
)

// addrResolver is what peer identity needs from the network: the addresses a
// host name stands for, and the addresses this machine itself has. A struct of
// funcs so tests can supply both.
type addrResolver struct {
	lookup func(host string) ([]string, error)
	locals func() []net.IP
}

// systemResolver asks the operating system, with a bound on each lookup.
var systemResolver = addrResolver{
	lookup: func(host string) ([]string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		return net.DefaultResolver.LookupHost(ctx, host)
	},
	locals: func() []net.IP {
		addrs, err := net.InterfaceAddrs()
		if err != nil {
			return nil
		}
		var ips []net.IP
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok {
				ips = append(ips, ipn.IP)
			}
		}
		return ips
	},
}

// lookupEntry is one remembered answer of a name lookup, an error included.
type lookupEntry struct {
	addrs []string
	err   error
	at    time.Time
	// good is the last answer that was not an error, and goodAt when it was got,
	// for a resolver that falls back on it (see cacheLookups).
	good   []string
	goodAt time.Time
}

const (
	// lookupCacheTTL is how long an answer is reused, and lookupCacheMax how many
	// are kept. Names come from peers as well as from the monitored set, so the
	// table must not grow with what a peer sends: when it is full, new answers
	// are used and not remembered, rather than pushing the monitored nodes out.
	lookupCacheTTL = 30 * time.Second
	lookupCacheMax = 256
	// lookupStaleMax is how long after its last good answer a name that no longer
	// resolves is still taken to stand for the addresses it had.
	lookupStaleMax = time.Hour
)

// cachedResolver is r with its lookups remembered for lookupCacheTTL. A peer's
// view named a bogus replica a hundred times over and each name was looked up
// again, with every monitored node's name besides, on the monitor goroutine:
// 132 lookups from one stale view, minutes with a slow resolver.
func (s *sentinel) cachedResolver(r addrResolver) addrResolver {
	return s.cacheLookups(r, false)
}

// cachedResolverServingStale is cachedResolver for comparing a node against the one
// the sentinel monitors, where a name that stops resolving is no reason to forget
// whose address it was: when a lookup fails, the last good answer for the name,
// up to lookupStaleMax old, is used instead of the error. A
// headless service's name goes when its pod does, which is when the primary is down
// and every replica has to be recognised as following it.
func (s *sentinel) cachedResolverServingStale(r addrResolver) addrResolver {
	return s.cacheLookups(r, true)
}

func (s *sentinel) cacheLookups(r addrResolver, serveStale bool) addrResolver {
	underlying := r.lookup
	r.lookup = func(host string) ([]string, error) {
		now := time.Now()
		s.lookupMu.Lock()
		e, ok := s.lookups[host]
		s.lookupMu.Unlock()
		if ok && now.Sub(e.at) < lookupCacheTTL {
			return e.answer(serveStale, now)
		}
		addrs, err := underlying(host)
		fresh := lookupEntry{addrs: addrs, err: err, at: now}
		switch {
		case err == nil:
			fresh.good, fresh.goodAt = addrs, now
		case ok:
			fresh.good, fresh.goodAt = e.good, e.goodAt
		}
		s.lookupMu.Lock()
		defer s.lookupMu.Unlock()
		if s.lookups == nil {
			s.lookups = make(map[string]lookupEntry)
		}
		if _, have := s.lookups[host]; !have && len(s.lookups) >= lookupCacheMax {
			for k, old := range s.lookups {
				if now.Sub(old.at) >= lookupCacheTTL {
					delete(s.lookups, k)
				}
			}
		}
		if _, have := s.lookups[host]; have || len(s.lookups) < lookupCacheMax {
			s.lookups[host] = fresh
		}
		return fresh.answer(serveStale, now)
	}
	return r
}

// answer is what a lookup of the entry's name gives: its answer, or, when that is an
// error and stale answers are wanted, the last good one if it is not too old.
func (e lookupEntry) answer(serveStale bool, now time.Time) ([]string, error) {
	if e.err != nil && serveStale && len(e.good) > 0 && now.Sub(e.goodAt) < lookupStaleMax {
		return e.good, nil
	}
	return e.addrs, e.err
}

// unresolvedNamePrefix starts what canonicalIPs returns for a name that does not
// resolve, which cannot be an address.
const unresolvedNamePrefix = "name:"

// canonicalIPs returns the addresses host stands for, in a spelling that
// compares: a literal is parsed (so 127.1, ::ffff:10.0.0.1 and 10.0.0.1 agree),
// a name is looked up. A name that does not resolve stands only for itself,
// lower-cased, so two spellings of an unresolvable name are still told apart
// from different names.
func (r addrResolver) canonicalIPs(host string) []string {
	host = strings.ToLower(strings.TrimSuffix(strings.Trim(host, "[]"), "."))
	if ip := net.ParseIP(host); ip != nil {
		return []string{ip.String()}
	}
	addrs, err := r.lookup(host)
	if err != nil || len(addrs) == 0 {
		return []string{unresolvedNamePrefix + host}
	}
	out := make([]string, 0, len(addrs))
	for _, a := range addrs {
		if ip := net.ParseIP(a); ip != nil {
			out = append(out, ip.String())
		}
	}
	if len(out) == 0 {
		return []string{unresolvedNamePrefix + host}
	}
	return out
}

// isSelf reports whether host:port is this sentinel's own listening address.
// With a wildcard --listen (":53000", "0.0.0.0:53000", "[::]:53000") that is any
// address of this machine on the same port; with a specific one it is that
// address, however it is spelled.
func (r addrResolver) isSelf(listen, host, port string) bool {
	lhost, lport, err := net.SplitHostPort(listen)
	if err != nil || lport != port {
		return false
	}
	peerIPs := r.canonicalIPs(host)
	if ip := net.ParseIP(strings.Trim(lhost, "[]")); lhost == "" || (ip != nil && ip.IsUnspecified()) {
		locals := map[string]bool{}
		for _, l := range r.locals() {
			locals[l.String()] = true
		}
		for _, p := range peerIPs {
			ip := net.ParseIP(p)
			if ip != nil && (ip.IsLoopback() || ip.IsUnspecified() || locals[p]) {
				return true
			}
		}
		return false
	}
	own := map[string]bool{}
	for _, o := range r.canonicalIPs(lhost) {
		own[o] = true
	}
	for _, p := range peerIPs {
		if own[p] {
			return true
		}
	}
	return false
}

// dedupePeers drops --sentinel-peers entries that repeat another (each repeat
// would otherwise be asked for, and counted as, an extra vote) and rejects one
// that names this sentinel itself, which would let it vote for itself twice.
// "Repeat" and "itself" are judged by address, not by spelling: a name and its
// IP, 127.0.0.1 and localhost, or any address of this machine when --listen is
// a wildcard, are the same node.
func dedupePeers(peers []string, listen string) ([]string, error) {
	return dedupePeersWith(systemResolver, peers, listen)
}

func dedupePeersWith(r addrResolver, peers []string, listen string) ([]string, error) {
	seen := make(map[string]string, len(peers)) // "ip:port" -> the entry that claimed it
	out := make([]string, 0, len(peers))
	for _, p := range peers {
		host, port, err := net.SplitHostPort(p)
		if err != nil {
			return nil, fmt.Errorf("--sentinel-peers entry %q: %w", p, err)
		}
		if r.isSelf(listen, host, port) {
			return nil, fmt.Errorf("--sentinel-peers lists %s, which is this sentinel's own --listen address (%s)", p, listen)
		}
		var dupOf string
		keys := r.canonicalIPs(host)
		for _, k := range keys {
			if first, ok := seen[net.JoinHostPort(k, port)]; ok {
				dupOf = first
				break
			}
		}
		if dupOf != "" {
			log.Printf("WARNING: --sentinel-peers lists %s, the same node as %s; counting it once", p, dupOf)
			continue
		}
		for _, k := range keys {
			seen[net.JoinHostPort(k, port)] = p
		}
		out = append(out, p)
	}
	return out, nil
}

// localNodeAddr translates a node address named by a peer into the spelling this
// sentinel monitors it under, and reports whether it monitors it at all. Nodes
// are keyed by exact string, so a fleet that spells a node differently (a name on
// one sentinel, its IP on another, a different case or a trailing dot) never
// agreed on a primary: every Announce and every peer's state was refused as
// naming a node nobody monitors, and the winner of the failover, which ignores the
// answer, never knew. A spelling that is not monitored
// as written matches a monitored node when it has the same port and an address in
// common after resolving both (see canonicalIPs); one that matches more than one
// monitored node is refused, since a guess here would name the wrong primary.
// It dials nothing and may look names up, so the caller holds no lock.
func (s *sentinel) localNodeAddr(addr string) (string, bool) {
	s.mu.Lock()
	_, ok := s.monitored[addr]
	monitored := make([]string, 0, len(s.monitored))
	for m := range s.monitored {
		monitored = append(monitored, m)
	}
	r := s.resolver
	s.mu.Unlock()
	if ok {
		return addr, true
	}
	if r.lookup == nil {
		r = systemResolver
	}
	r = s.cachedResolver(r)
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", false
	}
	// A name a peer supplies is looked up only if some node this sentinel monitors has its port, since one
	// that has none cannot match, and only within a budget: the handlers call this before anything else is
	// checked, with whatever name a holder of the peer credential cares to send, and each new one was a
	// lookup of a name of its choosing. No connection is ever made to it:
	// connections and AUTH go to the configured spelling of a node.
	candidate := false
	for _, m := range monitored {
		if _, mport, err := net.SplitHostPort(m); err == nil && mport == port {
			candidate = true
			break
		}
	}
	if !candidate {
		return "", false
	}
	if net.ParseIP(strings.Trim(host, "[]")) == nil && !s.lookupCached(host) && !s.peerLookups.allow() {
		return "", false // over the budget for names it has not seen: not a match, and no lookup
	}
	want := map[string]bool{}
	for _, ip := range r.canonicalIPs(host) {
		want[ip] = true
	}
	var match string
	for _, m := range monitored {
		mhost, mport, err := net.SplitHostPort(m)
		if err != nil || mport != port {
			continue
		}
		for _, ip := range r.canonicalIPs(mhost) {
			if want[ip] {
				if match != "" {
					return "", false
				}
				match = m
				break
			}
		}
	}
	return match, match != ""
}

// sourceIsAPeer reports whether the host a call came from is an address one of the --sentinel-peers stands
// for, so that a vote request from it may hold this sentinel's cooldown (see handleVoteRequestFrom; review
// round 13, R13-L5). A name is looked up (cached, as for node addresses), and a peer listed by a name that
// is several addresses stands for each. "Cannot tell" is a yes, so that nothing that worked stops working:
// no host to look at (a transport that has no address), one that is not an IP, or no peers listed.
// A loopback source is a yes too: only something on this machine can send one. A false answer means the
// request was from an address nobody listed, and the caller grants the vote and does not let it hold the
// cooldown.
func (s *sentinel) sourceIsAPeer(host string) bool {
	ip := net.ParseIP(strings.Trim(host, "[]"))
	if ip == nil || ip.IsLoopback() {
		return true
	}
	s.mu.Lock()
	peers := append([]string(nil), s.peers...)
	r := s.resolver
	s.mu.Unlock()
	if len(peers) == 0 {
		return true
	}
	if r.lookup == nil {
		r = systemResolver
	}
	r = s.cachedResolver(r)
	want := ip.String()
	for _, p := range peers {
		peerHost, _, err := net.SplitHostPort(p)
		if err != nil {
			continue
		}
		if slices.Contains(r.canonicalIPs(peerHost), want) {
			return true
		}
	}
	return false
}

// lookupCached reports whether a lookup of host is remembered (see cacheLookups), so that asking for it again
// costs nothing.
func (s *sentinel) lookupCached(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(strings.Trim(host, "[]"), "."))
	s.lookupMu.Lock()
	defer s.lookupMu.Unlock()
	e, ok := s.lookups[host]
	return ok && time.Since(e.at) < lookupCacheTTL
}

// lookupBudget is a token bucket for the lookups of names a peer supplied that are not already remembered:
// a burst of peerLookupBurst, refilled at peerLookupsPerSecond. The zero value is full and uses the
// real clock.
type lookupBudget struct {
	mu     sync.Mutex
	tokens float64
	last   time.Time
	now    func() time.Time
	init   bool
}

const (
	peerLookupBurst      = 20
	peerLookupsPerSecond = 5
)

func (b *lookupBudget) allow() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now
	if b.now != nil {
		now = b.now
	}
	t := now()
	if !b.init {
		b.tokens, b.last, b.init = peerLookupBurst, t, true
	}
	b.tokens = min(peerLookupBurst, b.tokens+t.Sub(b.last).Seconds()*peerLookupsPerSecond)
	b.last = t
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}
