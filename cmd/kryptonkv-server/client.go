package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fluxodesign/krypton-v/internal/grpcguard"
)

// clientEntry describes one currently-open cache-store connection, backing
// CLIENT ID/GETNAME/SETNAME/LIST.
type clientEntry struct {
	id          int64
	addr        string
	localAddr   string
	name        string
	connectedAt time.Time
	// conn is the connection itself, so that the registry can close it (closeUnverified).
	conn net.Conn
}

// clientRegistry tracks every open connection. Unlike Datastore — centralised
// onto the single stateProcessor goroutine by design, so it needs no locking
// — connections are inherently one-goroutine-per-client: they come and go
// concurrently from many handleConnection goroutines, so listing "every
// connection right now" genuinely needs its own lock. This registry never
// touches Datastore and is never gated by stateProcessor.
type clientRegistry struct {
	mu      sync.Mutex
	clients map[int64]*clientEntry

	// watchReleases is how connections give back the keys they WATCHed.
	watchReleases *watchReleases

	// totalConnections is a monotonic lifetime counter, distinct from
	// count()'s live gauge — mirrors Redis's own connected_clients vs.
	// total_connections_received split in INFO. atomic since INFO reads it
	// from infoCommand (via Datastore.totalConnectionsReceived) on a
	// goroutine other than whichever handleConnection call last touched it.
	totalConnections atomic.Int64

	// authThrottle counts wrong passwords per peer address across every
	// connection, so opening a fresh connection after each failure does not
	// reset the count. Nil in tests that do not exercise it.
	authThrottle *grpcguard.AuthThrottle

	// maxClients caps simultaneously open connections across every cache-store
	// listener (0 = unlimited). Set before serving starts and never changed.
	maxClients int64
	// maxPerIP caps them per peer address (0 = unlimited), so that one source
	// cannot take every slot of maxClients: a pre-auth connection costs a slot for
	// 10 s, or 30 s during a TLS handshake, and a loop opening them kept
	// legitimate clients out. Same lifecycle as maxClients.
	maxPerIP int
	perIP    map[string]int // guarded by mu
	// buffers is the memory every connection together may hold in flight, for
	// commands being received and for queued transactions and WATCHes; nil is
	// no limit. Same lifecycle as maxClients.
	buffers *byteBudget
	// allowReadonlySync lets users with the readonly role SYNC (--sync-readonly-users).
	// The zero value refuses them, leaving SYNC to the full and replica roles; see
	// roleReplica.
	allowReadonlySync bool
	// idleTimeout closes a connection that sends nothing between commands for
	// this long (0 = never, like Redis's `timeout 0`). Same lifecycle.
	idleTimeout time.Duration

	// slots counts connections admitted by tryAcquire and not yet released —
	// counted from accept, so it also bounds connections still in a TLS
	// handshake, which registry.count() (registered after it) does not.
	slots atomic.Int64
}

var nextClientID atomic.Int64

func newClientRegistry() *clientRegistry {
	return &clientRegistry{clients: make(map[int64]*clientEntry), perIP: make(map[string]int), watchReleases: newWatchReleases()}
}

// watchReleases carries the keys connections have stopped watching to
// stateProcessor, which is the only goroutine allowed to change the store's
// WATCH bookkeeping. A connection adds to it and moves on: it never waits for the
// processor. It used to send a command and give up after a second, and a release
// the processor was too busy to take in that time (a SAVE, a big EXEC or KEYS) was
// lost for good: the key stayed counted as watched, with its version tracked and
// bumped, for the life of the process, and one connection could pin a megabyte of
// key names that way.
type watchReleases struct {
	mu      sync.Mutex
	keys    []string
	pending atomic.Bool // set while keys is not empty, so the processor's per-command check takes no lock
	wake    chan struct{}
}

func newWatchReleases() *watchReleases {
	return &watchReleases{wake: make(chan struct{}, 1)}
}

// add records keys as no longer watched by one connection, and wakes the
// processor if it is idle. It never blocks.
func (w *watchReleases) add(keys []string) {
	w.mu.Lock()
	w.keys = append(w.keys, keys...)
	w.pending.Store(true)
	w.mu.Unlock()
	select {
	case w.wake <- struct{}{}:
	default: // a wake-up is already waiting, and will find these too
	}
}

// take returns every key added since the last call, and forgets them.
func (w *watchReleases) take() []string {
	if !w.pending.Load() {
		return nil
	}
	w.mu.Lock()
	keys := w.keys
	w.keys = nil
	w.pending.Store(false)
	w.mu.Unlock()
	return keys
}

// tryAcquire claims a connection slot for a peer at host, reporting false once
// maxClients are already in use or the peer already holds maxPerIP of them. Every
// true must be paired with one release of the same host. An IPv6 host is counted as
// its /64, as the gRPC listener counts it: a host with a routed /64 has 2^64
// addresses to connect from, and a budget for each is no cap at all.
func (r *clientRegistry) tryAcquire(host string) bool {
	if r == nil {
		return true
	}
	host = grpcguard.NormalizeHost(host)
	for {
		cur := r.slots.Load()
		if r.maxClients > 0 && cur >= r.maxClients {
			return false
		}
		if r.slots.CompareAndSwap(cur, cur+1) {
			break
		}
	}
	if r.maxPerIP > 0 {
		r.mu.Lock()
		if r.perIP[host] >= r.maxPerIP {
			r.mu.Unlock()
			r.slots.Add(-1)
			return false
		}
		r.perIP[host]++
		r.mu.Unlock()
	}
	return true
}

// release returns a slot claimed by tryAcquire for host.
func (r *clientRegistry) release(host string) {
	if r == nil {
		return
	}
	host = grpcguard.NormalizeHost(host)
	r.slots.Add(-1)
	if r.maxPerIP > 0 {
		r.mu.Lock()
		if r.perIP[host] <= 1 {
			delete(r.perIP, host)
		} else {
			r.perIP[host]--
		}
		r.mu.Unlock()
	}
}

// register adds a new connection and returns its entry, with a freshly
// assigned, process-unique id.
func (r *clientRegistry) register(addr, localAddr string) *clientEntry {
	entry := &clientEntry{
		id:          nextClientID.Add(1),
		addr:        addr,
		localAddr:   localAddr,
		connectedAt: time.Now(),
	}
	r.totalConnections.Add(1)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.clients[entry.id] = entry
	return entry
}

// setConn records the connection of an entry, for closeUnverified.
func (r *clientRegistry) setConn(id int64, conn net.Conn) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if e := r.clients[id]; e != nil {
		e.conn = conn
	}
}

// closeUnverified closes every TLS connection whose client certificate no longer verifies against pool, the
// client CA pool that has just been loaded: a CA that was retired (a certificate revoked by removing what
// signed it) stopped being trusted for new connections at once, but an established one went on working until it
// closed, for hours or days. A connection that presented no certificate (the listener
// asked for one only if given) is not looked at. It may wait for a connection that is still in its handshake
// (reading a connection's state does), so it is called from a goroutine of its own, never from the handshake
// that found the new pool. Returns how many it closed.
func (r *clientRegistry) closeUnverified(pool *x509.CertPool) int {
	r.mu.Lock()
	conns := make([]net.Conn, 0, len(r.clients))
	for _, e := range r.clients {
		if e.conn != nil {
			conns = append(conns, e.conn)
		}
	}
	r.mu.Unlock()
	closed := 0
	for _, c := range conns {
		tc, ok := c.(*tls.Conn)
		if !ok {
			continue
		}
		state := tc.ConnectionState()
		if len(state.PeerCertificates) == 0 {
			continue
		}
		inter := x509.NewCertPool()
		for _, cert := range state.PeerCertificates[1:] {
			inter.AddCert(cert)
		}
		_, err := state.PeerCertificates[0].Verify(x509.VerifyOptions{
			Roots: pool, Intermediates: inter, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		})
		if err != nil {
			log.Printf("cache store: closing the connection from %s: its client certificate no longer verifies against the client CA (%v)", c.RemoteAddr(), err)
			_ = tc.Close()
			closed++
		}
	}
	return closed
}

// count reports how many connections are open right now, for INFO's
// connected_clients.
func (r *clientRegistry) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.clients)
}

// totalConnectionsReceived reports the lifetime count of connections ever
// registered, for INFO's total_connections_received.
func (r *clientRegistry) totalConnectionsReceived() int64 {
	return r.totalConnections.Load()
}

// unregister removes a connection when it closes.
func (r *clientRegistry) unregister(id int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.clients, id)
}

// setName updates the display name recorded for id, e.g. for CLIENT LIST.
func (r *clientRegistry) setName(id int64, name string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if entry, ok := r.clients[id]; ok {
		entry.name = name
	}
}

// list renders the CLIENT LIST body: one line per connection, oldest first.
// A reduced field set of real Redis's ~25-field CLIENT LIST — most clients
// that parse this output only look at a handful (id, addr, name).
func (r *clientRegistry) list() string {
	r.mu.Lock()
	entries := make([]*clientEntry, 0, len(r.clients))
	for _, entry := range r.clients {
		entries = append(entries, entry)
	}
	r.mu.Unlock()

	sort.Slice(entries, func(i, j int) bool { return entries[i].id < entries[j].id })

	lines := make([]string, len(entries))
	now := time.Now()
	for i, entry := range entries {
		lines[i] = fmt.Sprintf("id=%d addr=%s laddr=%s name=%s age=%d resp=2 cmd=client|list",
			entry.id, entry.addr, entry.localAddr, entry.name, int(now.Sub(entry.connectedAt).Seconds()))
	}
	return strings.Join(lines, "\n")
}

// maxClientNameLen bounds a CLIENT SETNAME / HELLO SETNAME name. Without a
// bound each connection could park a name as large as a bulk string (64 MiB)
// outside any memory budget, and CLIENT LIST, open to every user, would copy
// every name several times over.
const maxClientNameLen = 128

// validateClientName checks a connection name as Redis does — printable ASCII
// without spaces, so a name cannot break CLIENT LIST's line format — plus the
// length bound above. It returns an error reply, or "" if the name is fine.
func validateClientName(name string) string {
	if len(name) > maxClientNameLen {
		return fmt.Sprintf("-ERR Client names cannot be longer than %d bytes.\r\n", maxClientNameLen)
	}
	for i := 0; i < len(name); i++ {
		if name[i] < '!' || name[i] > '~' {
			return "-ERR Client names cannot contain spaces, newlines or special characters.\r\n"
		}
	}
	return ""
}
