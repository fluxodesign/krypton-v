package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// replicaRetryBackoff is how long runReplicationClient waits between
// reconnect attempts — a fixed backoff, not exponential: this is a
// cache-store talking to a primary on presumably the same network, not a
// public API needing to back off aggressively under load.
const replicaRetryBackoff = 2 * time.Second

const (
	// replicaRefusedBackoff is how long a replica waits to try again after it
	// refused a snapshot it could not hold, or the primary refused it as part of
	// a replication loop. Retrying every 2 s would have the primary encode and
	// send the whole dataset again and again for nothing.
	replicaRefusedBackoff = 30 * time.Second

	// replicaBacklogLimit bounds the writes queued for a replica while its
	// snapshot is encoded and sent, and while it is slow to read. Past it the
	// replica is disconnected and syncs afresh, as with Redis's
	// client-output-buffer-limit; below it a big snapshot no longer costs the
	// replica its place (see serveReplica).
	replicaBacklogLimit = 64 << 20

	// snapshotHeapFactor is how many times --replica-max-snapshot, in bytes of
	// heap, a snapshot may claim once decoded when --maxmemory does not bound it:
	// tiny keys take ~12x their wire size in memory.
	snapshotHeapFactor = 16

	// maxReplicaSnapshotLimit is the largest --replica-max-snapshot taken (1 TiB). The flag took anything up to
	// MaxInt64, and at 1<<60 the sync deadline, a count of seconds times a second, wrapped negative and the load
	// budget, sixteen times the limit, to zero, so every sync was refused or timed out at once.
	// The flag is refused above this; the two sums below are held to it as well, for a controller that
	// was given more some other way.
	maxReplicaSnapshotLimit = int64(1) << 40
)

// The replication link's liveness. A TCP connection to a primary that has died
// or been cut off without a reset stays "established" for hours and delivers
// nothing, so a replica that waits for the next write would show the link as up
// the whole time and serve a frozen dataset. The primary therefore sends a
// REPLPING at a fixed interval, and a replica that has seen one treats a long
// silence as a dead link. Vars so tests can shorten them.
var (
	// replHeartbeatEvery is how often a primary sends a REPLPING down an idle link.
	replHeartbeatEvery = 10 * time.Second
	// replIdleTimeout is how long a replica waits for anything from a primary that
	// sends heartbeats before dropping the link to reconnect and sync again. It is
	// a few intervals, so one slow beat does not cost a full resync.
	replIdleTimeout = 35 * time.Second
	// replSyncBase and replSyncMinRate bound the handshake and snapshot as a
	// whole: replSyncBase plus the time it takes to move --replica-max-snapshot
	// bytes at replSyncMinRate bytes a second. The stall timeout alone is
	// progress-based, so a primary sending one byte every few seconds held a
	// replica in resync for as long as it liked.
	replSyncBase    = 60 * time.Second
	replSyncMinRate = int64(1 << 20)
)

// replPingOp is the heartbeat a primary sends a replica. It is not a write and
// is never applied or passed on; the replica only notes that the primary is alive.
const replPingOp = "REPLPING"

// syncDeadline is the longest the handshake and snapshot may take for a snapshot
// limit of limit bytes.
func syncDeadline(limit int64) time.Duration {
	limit = min(max(limit, 0), maxReplicaSnapshotLimit)
	// A month is more than any limit allowed here takes at the rate, and keeps the product from wrapping
	// whatever the rate is set to.
	secs := min(limit/max(replSyncMinRate, 1), int64(30*24*time.Hour/time.Second))
	return replSyncBase + time.Duration(secs)*time.Second
}

// replicationController owns whatever replication role this server process
// currently has: whether it's actively replicating from a primary (for the
// read-only-write gate and INFO's role line), the running replication-client
// goroutine and master address (REPLICAOF/REPLICAOF NO ONE), and the
// credentials it authenticates its own outbound connection with whenever it
// becomes a replica. A nil *replicationController (every existing test call
// site that doesn't care about replication) behaves exactly like a freshly
// constructed one: not replicating, every method a safe no-op.
type replicationController struct {
	// masterUser/masterPass authenticate this server's own outbound
	// connection to a primary, set once at construction from
	// --masterauth-username/--masterauth and never mutated afterward — the
	// same one-shared-password-or-named-user model AUTH itself already
	// uses, just from the client side this time.
	masterUser string
	masterPass string

	// maxSnapshot caps the full-resync snapshot this replica will accept; zero
	// means defaultMaxSnapshot.
	maxSnapshot int64
	// allowedMasters is the set of (normalised) hosts REPLICAOF may target
	// while masterPass is set, since the password goes to whoever is
	// connected to. See allowsMaster.
	allowedMasters map[string]struct{}

	// tlsConf, when set, makes the link to the primary TLS: the primary must
	// be listening with --cachestore-tls-listen, and its certificate is always
	// verified (against the config's roots, the system's when none). Nil dials
	// plain text, where --masterauth crosses the network readable.
	tlsConf *tls.Config

	// id names this node in replication, and upstreamChain lists the nodes this
	// one replicates from, nearest first (ids learned from the REPLCHAIN each
	// primary sends). A node refuses to be synced from by one that appears in
	// its own chain, or by itself, so a cycle of REPLICAOFs — which would
	// otherwise resync each other for ever — cannot be set up, whatever the
	// addresses involved look like. Empty id (tests) disables the checks.
	id            string
	upstreamChain []string
	listeners     []string // this server's own listen addresses, for REPLICAOF's self check
	// maxMemory, when set, is also the bound on what a snapshot may claim in
	// heap (a primary's snapshot that cannot fit is not worth decoding).
	maxMemory int64

	isReplica atomic.Bool
	linkUp    atomic.Bool
	// linkUpAt is when the link last came up, in Unix nanoseconds, and 0 while the client has
	// not got a snapshot loaded in its current attempt: runReplicationClient reads it to tell a
	// link that lasted from one that came up and dropped at once.
	linkUpAt atomic.Int64

	// linkConn is the connection to the primary while one is open, so that
	// overflowed can close it from the command loop's goroutine.
	linkMu   sync.Mutex
	linkConn net.Conn

	// synced is set once a full snapshot from the current primary has been
	// loaded, and cleared when the replication target changes. A replica that
	// never completed one holds nothing of the primary's data (or something
	// older than any link), so a sentinel must not promote it. linkDownSince is
	// when the link last dropped (unix nanoseconds), 0 while it is up or before
	// the first sync.
	synced        atomic.Bool
	linkDownSince atomic.Int64

	// opMu serialises StartReplicaOf/StopReplication end to end. Without it two
	// concurrent REPLICAOF calls could each cancel "the" running client, find
	// nothing, and both start one — leaving an orphaned replication goroutine,
	// with no way to cancel it, applying a primary's writes to this server.
	opMu sync.Mutex

	mu         sync.Mutex
	masterHost string
	masterPort string
	cancel     context.CancelFunc
	done       chan struct{} // closed when the running client has returned
}

const (
	// defaultMaxSnapshot bounds the snapshot a primary may push at us when
	// --replica-max-snapshot was not given (tests, mostly).
	defaultMaxSnapshot = 1 << 30
	// replicaDialTimeout bounds connecting to a primary.
	replicaDialTimeout = 5 * time.Second
)

func (rc *replicationController) snapshotLimit() int64 {
	if rc == nil || rc.maxSnapshot <= 0 {
		return defaultMaxSnapshot
	}
	return min(rc.maxSnapshot, maxReplicaSnapshotLimit)
}

// loadBudget bounds, in heap bytes, what a snapshot may claim once decoded:
// --maxmemory when set, else a multiple of --replica-max-snapshot. The wire
// limit alone left a 14-byte-per-key snapshot free to cost ~230 bytes per key.
func (rc *replicationController) loadBudget() int64 {
	if rc != nil && rc.maxMemory > 0 {
		return rc.maxMemory
	}
	return rc.snapshotLimit() * snapshotHeapFactor
}

// maxReplChainLen and maxReplIDLen bound what a primary may tell a replica about where
// writes come from. An id is 16 hex characters and a chain is the nodes above a primary, a
// handful in any real topology; but a command on the stream may carry a million arguments
// of 64 MiB, and REPLCHAIN and REPLORIGIN were kept whole, for the life of the replication
// target, outside --maxmemory and --replica-max-snapshot, and written on to every replica
// below. The limits are far above anything legitimate.
const (
	maxReplChainLen = 64
	maxReplIDLen    = 64
)

// validReplIDs reports whether ids are few and short enough to be a replication chain.
func validReplIDs(ids []string) bool {
	if len(ids) > maxReplChainLen {
		return false
	}
	for _, id := range ids {
		if len(id) > maxReplIDLen {
			return false
		}
	}
	return true
}

// newReplID returns a fresh random node id.
func newReplID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// ID is this node's replication id, "" on a nil receiver.
func (rc *replicationController) ID() string {
	if rc == nil {
		return ""
	}
	return rc.id
}

// downstreamChain is what a primary tells each replica it serves: itself, then
// the nodes it replicates from.
func (rc *replicationController) downstreamChain() []string {
	if rc == nil || rc.id == "" {
		return nil
	}
	rc.mu.Lock()
	defer rc.mu.Unlock()
	return append([]string{rc.id}, rc.upstreamChain...)
}

func (rc *replicationController) setUpstreamChain(ids []string) {
	if !validReplIDs(ids) {
		return // the stream refuses these before it gets here; this keeps the bound in one place
	}
	rc.mu.Lock()
	rc.upstreamChain = append([]string(nil), ids...)
	rc.mu.Unlock()
}

// replChainTooDeepText starts errReplChainTooDeep; a replica that is sent it waits as long as it does for any
// refusal (replicateOnce), so the two share this.
const replChainTooDeepText = "replication chain too deep"

// errReplChainTooDeep is the reply to a SYNC at a node so far below the top that the chain it
// would tell the new replica, this node and every node above it, is longer than a replica
// accepts (maxReplChainLen). The replica used to be sent the whole snapshot and then refuse the
// chain, and again at every retry, forever.
var errReplChainTooDeep = errors.New(replChainTooDeepText + ": a replica of this server would be more than " + strconv.Itoa(maxReplChainLen) + " nodes from the top")

// checkChainDepth refuses a SYNC that the chain this node would send could not be accepted for.
func (rc *replicationController) checkChainDepth() error {
	if len(rc.downstreamChain()) > maxReplChainLen {
		return errReplChainTooDeep
	}
	return nil
}

// checkSyncSender refuses a SYNC from sender if granting it would close a
// replication loop: sender is this very node, or one this node replicates from
// (however distant).
func (rc *replicationController) checkSyncSender(sender string) error {
	if rc == nil || rc.id == "" || sender == "" {
		return nil
	}
	if sender == rc.id {
		return errReplicaOfSelf
	}
	rc.mu.Lock()
	defer rc.mu.Unlock()
	for _, id := range rc.upstreamChain {
		if id == sender {
			return errReplicationLoopErr
		}
	}
	return nil
}

// addListener records one of this server's own listen addresses.
func (rc *replicationController) addListener(addr string) {
	if rc == nil || addr == "" {
		return
	}
	rc.mu.Lock()
	rc.listeners = append(rc.listeners, addr)
	rc.mu.Unlock()
}

func (rc *replicationController) ownListeners() []string {
	if rc == nil {
		return nil
	}
	rc.mu.Lock()
	defer rc.mu.Unlock()
	return append([]string(nil), rc.listeners...)
}

// normalizeHost canonicalises a host for allowlist comparison: lower-cased,
// IPv6 brackets removed, and IP literals in their canonical text form.
func normalizeHost(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if ip := net.ParseIP(host); ip != nil {
		return ip.String()
	}
	return host
}

// allowsMaster reports whether REPLICAOF may point this server at host.
// Credentials are sent to the primary in plain text, so while a --masterauth
// is configured only hosts the operator named (--replicaof, --replicaof-allow,
// or "*") qualify; otherwise any client with the full role could aim
// REPLICAOF at a machine it controls and read the password off the wire. With
// no masterauth there is nothing to leak and every host is allowed.
//
// The --replicaof target is allowed at its own port only, and a --replicaof-allow
// entry written host:port the same; an entry that is a host alone allows every
// port on it. Allowed at any port, the host of --replicaof let a client with the
// full role aim REPLICAOF at whatever it ran on another port of the same machine and
// read the password off the wire.
func (rc *replicationController) allowsMaster(host, port string) bool {
	if rc == nil || rc.masterPass == "" {
		return true
	}
	if _, wildcard := rc.allowedMasters["*"]; wildcard {
		return true
	}
	h := normalizeHost(host)
	if strings.Contains(h, "|") {
		return false // never a host: it is how an entry that names a port is told from one that does not
	}
	if _, ok := rc.allowedMasters[h]; ok {
		return true
	}
	_, ok := rc.allowedMasters[allowedMasterKey(h, port)]
	return ok
}

// allowedMasterKey is how a host and port, for an entry that names one, sit in
// the allowed set: it cannot be a host, which has no "|".
func allowedMasterKey(normalizedHost, port string) string {
	return normalizedHost + "|" + port
}

// validateMasterAddr rejects a REPLICAOF target that is not a plain host and
// numeric port.
func validateMasterAddr(host, port string) error {
	if host == "" || len(host) > 255 {
		return errors.New("invalid host")
	}
	// What a host name or an address is made of, and nothing else: "|" is how allowedMasterKey
	// joins a host to a port, so a host that has one could be mistaken for an entry of the
	// allowed set that names a port.
	for _, r := range host {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' ||
			strings.ContainsRune("-._:[]%", r)) {
			return errors.New("invalid host")
		}
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return errors.New("invalid port")
	}
	return nil
}

// errReplicaOfSelf is returned for a REPLICAOF that points a server at itself.
// Accepted, it would have the node replicate from its own listener: SYNC to
// itself, a snapshot of its own data fed back in, and the sentinel's
// confusion (a stale failover naming the sitting primary) made permanent.
var errReplicaOfSelf = errors.New("REPLICAOF target is this server itself")

// errSyncNotReady is the reply to a SYNC that reaches a replica that has not completed
// a sync with its own primary, or has lost its hold on it (its stream overflowed):
// what it holds is not a copy of anything, and a replica of its own that took it
// would load it, report master_initial_sync_done:1, and look to a sentinel like a
// failover candidate. Redis answers the same with
// NOMASTERLINK.
const errSyncNotReady = "-NOMASTERLINK Can't SYNC while this server has not completed a sync with its own primary\r\n"

// errReplicationLoopErr is what a refused SYNC amounts to: the requester is
// upstream of this node.
var errReplicationLoopErr = errors.New("replication loop detected: this node is downstream of the requester")

// targetsSelf reports whether host:port, as given to REPLICAOF, names the
// listener at localHost:localPort — the address a connection to this server
// arrived on, or a configured listen address. Same port is required. Then the
// host counts as this server if it is loopback or unspecified (nothing else
// can answer there on that port), equals localHost, or — when this server
// listens on a wildcard address — is one of this machine's own addresses.
// Names are resolved; one that does not resolve cannot be matched, and is left
// to fail at connect time as before.
func targetsSelf(host, port, localHost, localPort string) bool {
	if port != localPort {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return false
	}
	local := net.ParseIP(localHost)
	wildcard := local == nil || local.IsUnspecified()
	var ifaceIPs []net.Addr
	if wildcard {
		ifaceIPs, _ = net.InterfaceAddrs()
	}
	for _, a := range addrs {
		ip := a.IP
		if ip.IsLoopback() || ip.IsUnspecified() {
			return true
		}
		if !wildcard && ip.Equal(local) {
			return true
		}
		for _, ia := range ifaceIPs {
			if n, ok := ia.(*net.IPNet); ok && n.IP.Equal(ip) {
				return true
			}
		}
	}
	return false
}

// rejectReplicaOfSelf returns errReplicaOfSelf when args (REPLICAOF's
// arguments) point at the server the connection reached — local being that
// connection's local address — or, when listeners (this server's configured
// listen addresses, every one of them) are given, at any of those. REPLICAOF NO
// ONE and malformed arguments are left for handleReplicaOf to answer.
//
// With listeners the answer comes from them alone: the connection's local
// address says only how this client reached the server, not which ports it
// serves, so going by it missed the TLS listener from the plain port and could
// call a loopback address "self" when the server listens on a LAN address only.
// This is a convenience that reports the mistake at once; the replication ids
// exchanged on SYNC are what actually stop a node syncing from itself, however
// the address is spelled (NAT, a VIP, a DNS name).
func rejectReplicaOfSelf(args []string, local net.Addr, listeners ...string) error {
	if len(args) != 2 || asciiEqualFold(args[0], "NO") {
		return nil
	}
	if len(listeners) > 0 {
		for _, l := range listeners {
			if lh, lp, err := net.SplitHostPort(l); err == nil && targetsBound(args[0], args[1], lh, lp) {
				return errReplicaOfSelf
			}
		}
		return nil
	}
	if local == nil {
		return nil
	}
	localHost, localPort, err := net.SplitHostPort(local.String())
	if err != nil {
		return nil
	}
	if targetsSelf(args[0], args[1], localHost, localPort) {
		return errReplicaOfSelf
	}
	return nil
}

// targetsBound is targetsSelf for a listener whose bind address is known: a
// loopback target is this server only if the listener is bound to loopback or
// to every address, since a listener on 10.0.0.5 does not answer on 127.0.0.1.
func targetsBound(host, port, bindHost, bindPort string) bool {
	if port != bindPort {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return false
	}
	bind := net.ParseIP(bindHost)
	wildcard := bindHost == "" || (bind != nil && bind.IsUnspecified())
	var ifaceIPs []net.Addr
	if wildcard {
		ifaceIPs, _ = net.InterfaceAddrs()
	}
	for _, a := range addrs {
		ip := a.IP
		switch {
		case ip.IsUnspecified() && !wildcard && bind != nil && !bind.IsLoopback():
			// 0.0.0.0 as a connect target means "this machine", which a
			// loopback-only or single-address listener would not answer on.
			continue
		case ip.IsLoopback() || ip.IsUnspecified():
			if wildcard || (bind != nil && bind.IsLoopback()) {
				return true
			}
		case bind != nil && ip.Equal(bind):
			return true
		}
		for _, ia := range ifaceIPs {
			if n, ok := ia.(*net.IPNet); ok && n.IP.Equal(ip) {
				return true
			}
		}
	}
	return false
}

// IsReplicating reports whether this server is currently a replica of
// another primary. Safe to call with a nil receiver.
func (rc *replicationController) IsReplicating() bool {
	if rc == nil {
		return false
	}
	return rc.isReplica.Load()
}

// MasterInfo reports this replica's upstream primary and link status, for
// INFO's "# Replication" section. Safe to call with a nil receiver, or when
// not currently replicating — both report the zero values.
func (rc *replicationController) MasterInfo() (host, port string, linkUp bool) {
	if !rc.IsReplicating() {
		return "", "", false
	}
	rc.mu.Lock()
	defer rc.mu.Unlock()
	return rc.masterHost, rc.masterPort, rc.linkUp.Load()
}

// SyncInfo reports, for INFO, whether this replica has completed an initial
// sync with its current primary and, if the link is down, for how many whole
// seconds (-1 while it is up, or when it never synced). Safe on a nil receiver.
func (rc *replicationController) SyncInfo() (initialSyncDone bool, linkDownSeconds int64) {
	if !rc.IsReplicating() || !rc.synced.Load() {
		return false, -1
	}
	since := rc.linkDownSince.Load()
	if rc.linkUp.Load() || since == 0 {
		return true, -1
	}
	return true, max(0, int64(time.Since(time.Unix(0, since))/time.Second))
}

func (rc *replicationController) setLinkConn(c net.Conn) {
	rc.linkMu.Lock()
	rc.linkConn = c
	rc.linkMu.Unlock()
}

// overflowed is the command loop's report that the primary's stream has taken
// this replica past its hard memory ceiling (Datastore.replicaOverCeiling). It
// is no longer a copy of its primary, so it stops counting as synced (a
// sentinel will not promote it) and the link is closed: the client reconnects
// and asks for a full sync, which --maxmemory then accepts or refuses.
func (rc *replicationController) overflowed() {
	if rc == nil {
		return
	}
	rc.synced.Store(false)
	rc.linkMu.Lock()
	if rc.linkConn != nil {
		_ = rc.linkConn.Close()
	}
	rc.linkMu.Unlock()
}

// StartReplicaOf stops any replication currently in progress (safe to call
// whether or not one was) and starts a fresh one against host:port. Used
// both by --replicaof at startup and by a client's REPLICAOF host port.
func (rc *replicationController) StartReplicaOf(host, port string, cmdChan chan<- CkvCommand) {
	if rc == nil {
		return
	}
	rc.opMu.Lock()
	defer rc.opMu.Unlock()
	rc.stopRunning()       // returns only once the previous client has fully exited
	rc.synced.Store(false) // a new primary: nothing of its data is here yet
	rc.linkDownSince.Store(0)
	rc.setUpstreamChain(nil) // learned again from the new primary
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	rc.mu.Lock()
	rc.masterHost, rc.masterPort, rc.cancel, rc.done = host, port, cancel, done
	rc.mu.Unlock()
	rc.isReplica.Store(true)
	go func() {
		defer close(done)
		runReplicationClient(ctx, host, port, cmdChan, rc)
	}()
}

// StopReplication implements REPLICAOF NO ONE: stops any running
// replication-client goroutine and flips this server back to a normal
// writable primary. A safe no-op if it wasn't replicating.
func (rc *replicationController) StopReplication() {
	if rc == nil {
		return
	}
	rc.opMu.Lock()
	defer rc.opMu.Unlock()
	rc.stopRunning()
	rc.isReplica.Store(false)
	rc.linkUp.Store(false)
	rc.synced.Store(false)
	rc.linkDownSince.Store(0)
	rc.mu.Lock()
	rc.masterHost, rc.masterPort = "", ""
	rc.upstreamChain = nil
	rc.mu.Unlock()
}

// stopRunning cancels the running replication client, if any, and waits for it
// to return. Waiting is the point: a client that had already read a snapshot
// could otherwise still deliver it (REPLLOAD) or a streamed write after
// REPLICAOF NO ONE had returned and clients had started writing here. The
// caller holds opMu.
func (rc *replicationController) stopRunning() {
	rc.mu.Lock()
	cancel, done := rc.cancel, rc.done
	rc.cancel, rc.done = nil, nil
	rc.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}
}

// handleReplicaOf implements REPLICAOF host port and REPLICAOF NO ONE —
// args is the command's arguments with the op itself already stripped, same
// convention every other handleXxx helper in main.go uses.
func handleReplicaOf(args []string, repl *replicationController, cmdChan chan<- CkvCommand) string {
	if len(args) == 2 && asciiEqualFold(args[0], "NO") && asciiEqualFold(args[1], "ONE") {
		repl.StopReplication()
		return okReply
	}
	if len(args) != 2 {
		return wrongArgs("replicaof")
	}
	if err := validateMasterAddr(args[0], args[1]); err != nil {
		return "-ERR " + err.Error() + " in REPLICAOF\r\n"
	}
	if !repl.allowsMaster(args[0], args[1]) {
		return "-ERR REPLICAOF target not allowed: --masterauth is set, so it must be the --replicaof address or listed in --replicaof-allow\r\n"
	}
	repl.StartReplicaOf(args[0], args[1], cmdChan)
	return okReply
}

// runReplicationClient is a replica's side of one REPLICAOF relationship:
// dial, authenticate (if configured), SYNC, apply the full-resync snapshot,
// then forward every subsequently streamed command into cmdChan exactly as
// if a real client had sent it — reusing the replica's own complete
// commandRegistry, no bespoke "apply a replicated write" path. Retries with
// a fixed backoff on any disconnect, doing a fresh SYNC (full resync only,
// no partial resync — see the replication plan's Known gaps) on reconnect.
// Returns once ctx is cancelled (REPLICAOF NO ONE, or a newer REPLICAOF
// superseding this one).
func runReplicationClient(ctx context.Context, host, port string, cmdChan chan<- CkvCommand, rc *replicationController) {
	addr := net.JoinHostPort(host, port)
	flaps := 0
	for ctx.Err() == nil {
		rc.linkUpAt.Store(0)
		wait := replicateOnce(ctx, addr, cmdChan, rc)
		if wait <= 0 {
			wait = replicaRetryWait(rc.linkUpAt.Load(), time.Now(), &flaps)
		}
		if !replicaSleep(ctx, wait) {
			return
		}
	}
}

// replicaSleep waits between attempts; a var so a test can see the waits without making them.
var replicaSleep = sleepOrDone

// replicaFlapWindow is how long a link that came up must have lasted to count as having worked.
var replicaFlapWindow = 30 * time.Second

// replicaRetryWait is how long to wait after a link that dropped without a refusal. A primary that
// delivers a snapshot and then drops the link, over and over, costs this node a full decode and a
// stop-the-world load each time, and makes its own replicas sync again: the wait doubles with each
// link that lasted less than replicaFlapWindow after it came up (linkUpAt, Unix nanoseconds, 0 for
// one that never did), up to replicaRefusedBackoff, and starts again from the short one after a link
// that lasted.
func replicaRetryWait(linkUpAt int64, now time.Time, flaps *int) time.Duration {
	if linkUpAt == 0 {
		return replicaRetryBackoff // never up: it failed before the snapshot, which costs this node little
	}
	if now.Sub(time.Unix(0, linkUpAt)) >= replicaFlapWindow {
		*flaps = 0
		return replicaRetryBackoff
	}
	wait := replicaRefusedBackoff
	if *flaps < 4 {
		wait = min(replicaRetryBackoff<<*flaps, replicaRefusedBackoff)
		*flaps++
	}
	return wait
}

// sleepOrDone waits d, reporting false (the caller should stop retrying) if
// ctx is cancelled first instead.
func sleepOrDone(ctx context.Context, d time.Duration) bool {
	select {
	case <-time.After(d):
		return true
	case <-ctx.Done():
		return false
	}
}

// dialPrimary opens the replication link to addr: plain TCP, or TLS when the
// controller has a tlsConf. The primary's certificate is verified for the host
// in addr unless the config names a server name explicitly.
func dialPrimary(ctx context.Context, addr string, rc *replicationController) (net.Conn, error) {
	dialer := net.Dialer{Timeout: replicaDialTimeout}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	if rc == nil || rc.tlsConf == nil {
		return conn, nil
	}
	conf := rc.tlsConf.Clone()
	if conf.ServerName == "" {
		host, _, netErr := net.SplitHostPort(addr)
		if netErr != nil {
			_ = conn.Close()
			return nil, netErr
		}
		conf.ServerName = host
	}
	tlsConn := tls.Client(conn, conf)
	hCtx, cancel := context.WithTimeout(ctx, replicaDialTimeout)
	defer cancel()
	if connErr := tlsConn.HandshakeContext(hCtx); connErr != nil {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("TLS handshake: %w", connErr)
	}
	return tlsConn, nil
}

// replicateOnce performs one full dial-AUTH-SYNC-apply attempt against
// addr, returning (whatever the outcome) once the connection is no longer
// usable — runReplicationClient's loop decides whether/when to retry, after
// the delay returned here (zero meaning the usual one).
// Every failure is logged clearly and simply returns rather than panicking
// or giving up permanently: wrong credentials, for instance, retry forever
// with a logged auth error, never silently succeeding partially.
func replicateOnce(ctx context.Context, addr string, cmdChan chan<- CkvCommand, rc *replicationController) (retryAfter time.Duration) {
	// Everything a primary sends is untrusted, and this goroutine is not one the
	// command loop's own recovery covers: a panic here would end the process.
	defer func() {
		if r := recover(); r != nil {
			log.Printf("cache store: replication: handling data from %s panicked: %v\n%s", addr, r, debug.Stack())
		}
	}()

	conn, err := dialPrimary(ctx, addr, rc)
	if err != nil {
		log.Printf("cache store: replication: connecting to primary %s failed: %v", addr, err)
		return 0
	}
	defer func() { _ = conn.Close() }()
	rc.setLinkConn(conn)
	defer rc.setLinkConn(nil)

	// Unblock the blocking reads below the instant ctx is cancelled
	// (REPLICAOF NO ONE, or a newer REPLICAOF) — nothing else here is
	// watching ctx once inside the stream-apply loop.
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	// Until the snapshot is in, a primary that stops sending is dropped after
	// the stall timeout. Afterwards an idle primary is normal, so the
	// deadline is lifted (see below).
	sr := &stallReader{conn: conn, stall: clientStallTimeout, midCommand: true}
	// The whole handshake and snapshot is held to one deadline on top of the
	// stall timeout, which a primary dribbling bytes never trips.
	sr.hardDeadline = time.Now().Add(syncDeadline(rc.snapshotLimit()))
	reader := bufio.NewReader(sr)

	if rc.masterPass != "" {
		// A RESP array, not an inline line: a password containing a space or
		// CR/LF would otherwise split into extra arguments or extra commands.
		args := []string{"AUTH", rc.masterPass}
		if rc.masterUser != "" {
			args = []string{"AUTH", rc.masterUser, rc.masterPass}
		}
		if _, err := conn.Write([]byte(encodeCommand(args...))); err != nil {
			log.Printf("cache store: replication: writing AUTH to %s failed: %v", addr, err)
			return 0
		}
		reply, err := readStatusReply(reader)
		if err != nil {
			log.Printf("cache store: replication: reading AUTH reply from %s failed: %v", addr, err)
			return 0
		}
		if strings.HasPrefix(reply, "-") {
			// Quoted and cut: the primary wrote it, and may be hostile, and a line of up to
			// 64 KiB with control characters in it, every 2 s, is a way to fill a log or
			// move a terminal.
			log.Printf("cache store: replication: AUTH to %s rejected: %.256q", addr, strings.TrimSpace(reply))
			return 0
		}
	}

	// SYNC carries this node's id, so a primary that is downstream of it (or is
	// it) can refuse and no replication loop is formed. A primary that does not
	// know about ids ignores the argument.
	syncArgs := []string{"SYNC"}
	if id := rc.ID(); id != "" {
		syncArgs = append(syncArgs, id)
	}
	if _, err := conn.Write([]byte(encodeCommand(syncArgs...))); err != nil {
		log.Printf("cache store: replication: writing SYNC to %s failed: %v", addr, err)
		return 0
	}
	payload, err := readSnapshotPayload(reader, rc.snapshotLimit())
	if err != nil {
		log.Printf("cache store: replication: reading SYNC snapshot from %s failed: %v", addr, err)
		if errors.Is(err, errSnapshotTooLarge) || strings.Contains(err.Error(), "replication loop") || strings.Contains(err.Error(), "REPLICAOF target is this server") || strings.Contains(err.Error(), replChainTooDeepText) {
			return replicaRefusedBackoff
		}
		return 0
	}
	budget := rc.loadBudget()
	entries, err := decodeSnapshotCtx(ctx, payload, budget)
	payload = nil
	if ctx.Err() != nil {
		return 0 // REPLICAOF NO ONE, or a new target: the snapshot is not wanted, however far it got
	}
	if err != nil {
		log.Printf("cache store: replication: decoding SYNC snapshot from %s failed: %v", addr, err)
		return replicaRefusedBackoff
	}
	// Build the values here, on this goroutine, and check what they will take
	// before anything is swapped in: the writer then only has to point at them.
	keys, accounted, err := prepareReplLoadCtx(ctx, entries)
	entries = nil
	if err != nil || ctx.Err() != nil {
		return 0
	}
	if accounted > budget {
		log.Printf("cache store: replication: snapshot from %s would take about %d bytes in memory, over the limit of %d (--maxmemory, or %d x --replica-max-snapshot); not loading it", addr, accounted, budget, snapshotHeapFactor)
		return replicaRefusedBackoff
	}

	// From here on the primary is quiet whenever nothing is written. The deadline
	// for the snapshot is spent; the idle one is armed by the first heartbeat (a
	// primary that predates them never sends one, and for it silence is normal).
	sr.hardDeadline = time.Time{}
	sr.midCommand, sr.idle = false, 0

	// Cancelled while the snapshot was being built: loading it now would replace the data of a
	// node that has just been told to stop replicating, as it is promoted.
	if ctx.Err() != nil {
		return 0
	}
	loadResp := make(chan string, 1)
	cmdChan <- CkvCommand{Op: "REPLLOAD", Keys: keys, KeysBytes: accounted, Resp: loadResp}
	if reply := <-loadResp; reply != okReply {
		log.Printf("cache store: replication: snapshot from %s was not loaded: %s", addr, strings.TrimSpace(reply))
		return replicaRefusedBackoff
	}

	rc.synced.Store(true)
	rc.linkDownSince.Store(0)
	rc.linkUpAt.Store(time.Now().UnixNano())
	rc.linkUp.Store(true)
	defer func() {
		rc.linkUp.Store(false)
		rc.linkDownSince.Store(time.Now().UnixNano())
	}()

	// The replica's own respReader — the exact same decoder handleConnection
	// uses for a real client's commands — needs no changes to read a
	// primary's propagated stream too: reader may already hold buffered
	// bytes past the SYNC reply (if the primary started streaming before
	// this read returned), so it's wrapped rather than re-read from conn.
	// Built over sr, so a command that stops arriving half way is dropped after the
	// stall timeout like any client's (ReadCommand marks when one has begun).
	streamReader := &respReader{r: reader, sr: sr}
	for {
		args, err := streamReader.ReadCommand()
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				log.Printf("cache store: replication: primary %s went silent (nothing for %s, or a command left unfinished for %s); dropping the link to sync again", addr, sr.idle, sr.stall)
			}
			return 0
		}
		op := asciiUpper(args[0])
		switch op {
		case replPingOp:
			sr.idle = replIdleTimeout // it sends these, so silence is now a fault
			continue
		case replChainOp:
			if !validReplIDs(args[1:]) {
				connLog.Printf("repl-bad-chain", "cache store: replication: %s sent a replication chain of %d ids, or one of them too long; dropping the link and waiting before syncing again", addr, len(args)-1)
				// The long wait, as for a loop: these arrive after the snapshot has been loaded, so
				// a retry every couple of seconds cost a full snapshot, decode, build and load on
				// both ends, and a resync of this node's own replicas, each time.
				return replicaRefusedBackoff
			}
			// The primary's own id and the nodes above it. If this node is one
			// of them, the REPLICAOFs form a loop: stop, rather than keep
			// resyncing around it.
			if id := rc.ID(); id != "" {
				for _, up := range args[1:] {
					if up == id {
						log.Printf("cache store: replication: %s replicates, directly or not, from this node; refusing to complete a replication loop", addr)
						return replicaRefusedBackoff
					}
				}
			}
			rc.setUpstreamChain(args[1:])
			continue
		case replOriginOp:
			if len(args) != 2 || len(args[1]) > maxReplIDLen {
				connLog.Printf("repl-bad-origin", "cache store: replication: %s sent a malformed or oversized REPLORIGIN; dropping the link and waiting before syncing again", addr)
				return replicaRefusedBackoff
			}
			cmdChan <- CkvCommand{Op: replOriginOp, Args: args[1:], Replicated: true}
			continue
		case replExecOp:
			// A transaction: its writes arrive as one command and are applied as one.
			batch, err := decodeReplBatch(args[1:])
			if err != nil {
				log.Printf("cache store: replication: a malformed transaction from %s (%v); dropping the link to sync again", addr, err)
				return 0
			}
			cmdChan <- CkvCommand{Op: replExecOp, Batch: batch, Replicated: true}
			continue
		}
		// A primary streams writes, and only writes: anything else (CONFIG,
		// SAVE, an unknown name, or one of stateProcessor's
		// internal pseudo-ops) is something a healthy primary never sends, so
		// it is dropped rather than run with the primary's authority. The name is as
		// long as the primary likes (up to a bulk string), and it can send these as fast
		// as the link carries them, so the line is cut and rate-limited.
		if !writeOps[op] {
			connLog.Printf("repl-nonwrite", "cache store: replication: ignoring non-write command %q from %s", truncate(op), addr)
			continue
		}
		cmdChan <- CkvCommand{Op: op, Args: args[1:], Replicated: true}
	}
}

// encodeSnapshot renders SYNC's snapshot of encodeSaved's entries (prefixed key
// to bytes) as a JSON array of [key, value] pairs, both sent as bytes — base64
// on the wire. It used to be an object keyed by the store key, but a JSON key is
// text: encoding/json rewrites invalid UTF-8 in it to U+FFFD, and store keys are
// binary-safe, so "bin\xff\x01" and "bin\xfe\x01" arrived as one key and the
// replica, reporting itself fully synced, silently held less than its primary.
// A replica from before this cannot read the array and refuses the snapshot,
// rather than load a damaged one.
//
// The bytes are those json.Marshal of the pairs gave, made in one buffer of the exact size. json.Marshal
// grows its buffer by doubling and copies the result out, while the entries are still held: for 100 values
// of 1 MiB it peaked at 589 MiB, 5.9 times the data, against the 3 times snapshotMemoryFactor allows for,
// so the snapshot gate admitted more concurrent snapshots of large values than --maxmemory allows.
// The entries and one buffer of 4/3 their size (base64) are 2.3 times the data.
func encodeSnapshot(entries map[string][]byte) ([]byte, error) {
	enc := base64.StdEncoding
	size := 2 // [ ]
	for k, v := range entries {
		if v == nil {
			size += 2 + enc.EncodedLen(len(k)) + 2 + 4 + 1 // ["key",null]: json.Marshal's answer for a nil []byte
		} else {
			size += 2 + enc.EncodedLen(len(k)) + 3 + enc.EncodedLen(len(v)) + 2 // ["key","value"]
		}
	}
	if len(entries) > 1 {
		size += len(entries) - 1 // the commas between them
	}
	out := make([]byte, 0, size)
	out = append(out, '[')
	first := true
	for k, v := range entries {
		if !first {
			out = append(out, ',')
		}
		first = false
		out = append(out, '[', '"')
		out = enc.AppendEncode(out, []byte(k))
		out = append(out, '"', ',')
		if v == nil {
			out = append(out, "null"...)
		} else {
			out = append(out, '"')
			out = enc.AppendEncode(out, v)
			out = append(out, '"')
		}
		out = append(out, ']')
	}
	return append(out, ']'), nil
}

// decodeSnapshotCtx is decodeSnapshot that stops, returning ctx's error, when ctx ends, which
// it looks at every reconcileCancelCheckEvery entries.
func decodeSnapshotCtx(ctx context.Context, payload []byte, budget int64) (map[string][]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(payload))
	open, err := dec.Token()
	if err != nil || (open != json.Delim('[') && open != json.Delim('{')) {
		return nil, fmt.Errorf("snapshot is not a JSON array or object")
	}
	entries := make(map[string][]byte)
	var claimed int64
	for n := 0; dec.More(); n++ {
		if n%reconcileCancelCheckEvery == reconcileCancelCheckEvery-1 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		var key string
		var val []byte
		if open == json.Delim('[') {
			if key, val, err = decodeSnapshotPair(dec); err != nil {
				return nil, err
			}
		} else {
			keyTok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			var ok bool
			if key, ok = keyTok.(string); !ok {
				return nil, fmt.Errorf("snapshot has a non-string key")
			}
			if err := dec.Decode(&val); err != nil {
				return nil, err
			}
		}
		claimed += snapshotEntryCost(key, val)
		if claimed > budget {
			return nil, fmt.Errorf("snapshot would take more than %d bytes in memory; the limit is --maxmemory, or %d x --replica-max-snapshot", budget, snapshotHeapFactor)
		}
		entries[key] = val
	}
	if _, err := dec.Token(); err != nil { // the closing bracket or brace
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("snapshot has data after its end")
	}
	return entries, nil
}

// snapshotEntryCost is what an entry of a snapshot will cost the store once it is
// a value: its key and the key's overhead, and its payload, which for a
// collection includes what each member costs to hold beyond its bytes
// (listElemOverhead and the rest, as approxSize counts them). Charging the wire
// size alone left a hostile primary free to send {"a1","a2",...}, 5 bytes a
// member on the wire and ~65 held, and have a replica allocate however much it
// liked before the budget was looked at.
//
// The members are counted from the encoding without decoding it: each is at least
// one string, so the quote characters divided by the quotes a member needs can
// only over-count (a quote inside a string is escaped, which adds one). And the
// JSON punctuation the wire carries around each member is not payload, so it is
// taken off: what is left is at least the members' bytes, so the estimate stays an
// upper bound of what approxSize will say, without charging ordinary data for its
// commas and quotes.
func snapshotEntryCost(name string, val []byte) int64 {
	cost := int64(len(name)+len(val)) + keyOverhead
	if len(name) < 2 {
		return cost
	}
	quotes, punct, overhead, ok := snapshotMemberShape(name[:2], val)
	if !ok {
		return cost
	}
	members := int64(bytes.Count(val, []byte{'"'}) / quotes)
	return cost + members*overhead - min(int64(len(val)), members*int64(punct))
}

// snapshotMemberShape says, for a persisted collection's encoding (see the
// formats in persistence.go), the fewest quote characters and the fewest bytes of
// punctuation one member has, and what a member costs to hold. ok is false for
// anything that is not a collection.
func snapshotMemberShape(prefix string, val []byte) (quotes, punct int, overhead int64, ok bool) {
	switch prefix {
	case listPrefix:
		return 2, 3, listElemOverhead, true // "i",
	case setPrefix:
		return 2, 3, setMemberOverhead, true // "m",
	case hashPrefix:
		return 4, 6, hashEntryOverhead, true // "f":"v",  or  ["f","v"],
	case zsetPrefix:
		for _, c := range val {
			switch c {
			case ' ', '\t', '\r', '\n':
				continue
			case '{':
				return 2, 5, zsetMemberOverhead, true // "m":1.5,
			}
			break
		}
		return 4, 8, zsetMemberOverhead, true // ["m","1.5"],
	}
	return 0, 0, 0, false
}

// decodeSnapshotPair reads one [key, value] pair of encodeSnapshot's array.
func decodeSnapshotPair(dec *json.Decoder) (key string, val []byte, err error) {
	if tok, err := dec.Token(); err != nil || tok != json.Delim('[') {
		return "", nil, fmt.Errorf("snapshot entry is not a [key, value] pair")
	}
	var k []byte
	if !dec.More() {
		return "", nil, fmt.Errorf("snapshot entry is not a [key, value] pair")
	}
	if err := dec.Decode(&k); err != nil {
		return "", nil, err
	}
	if !dec.More() {
		return "", nil, fmt.Errorf("snapshot entry is not a [key, value] pair")
	}
	if err := dec.Decode(&val); err != nil {
		return "", nil, err
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim(']') {
		return "", nil, fmt.Errorf("snapshot entry is not a [key, value] pair")
	}
	return string(k), val, nil
}

// readStatusReply reads the reply to AUTH, which is one line: "+OK", or an error.
// It is bytes from a primary that may be hostile, and it used to be parsed as any
// RESP reply, nested arrays and bulk strings and all, with every element bounded
// but no bound on the whole: a primary that answered *1000000 and then streamed
// 1 MiB bulks took the replica from 188 MiB to 1.5 GiB in six seconds, for as long
// as the sync deadline let it. Anything but a status or
// error line is refused unread, and the line itself is bounded by maxLineLength.
func readStatusReply(r *bufio.Reader) (string, error) {
	line, err := readReplyLine(r)
	if err != nil {
		return "", err
	}
	if line[0] != '+' && line[0] != '-' {
		return "", fmt.Errorf("unexpected reply to AUTH: %q", truncate(line))
	}
	return line, nil
}

// readReplyLine reads one LF-terminated line, refusing to buffer more than
// maxLineLength bytes of it.
func readReplyLine(r *bufio.Reader) (string, error) {
	var line []byte
	for {
		chunk, err := r.ReadSlice('\n')
		if len(line)+len(chunk) > maxLineLength {
			return "", errors.New("reply line too long")
		}
		line = append(line, chunk...)
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if err != nil {
			return "", err
		}
		return string(line), nil
	}
}

func truncate(s string) string {
	if len(s) > 64 {
		return s[:64] + "..."
	}
	return s
}

// readSnapshotPayload reads SYNC's reply — one bulk string holding the JSON
// snapshot — and returns just the payload. A primary that announces more than
// limit bytes is refused before any of it is read, and the buffer grows only
// as the bytes really arrive, so a hostile or broken primary cannot make this
// replica allocate more than it actually sends (and never more than limit).
// errSnapshotTooLarge marks a snapshot the primary announced as bigger than this
// replica accepts. By then the primary has copied and encoded its whole dataset,
// so retrying at the ordinary interval would have it do that every few seconds
// for nothing: it earns the same backoff as a refusal.
var errSnapshotTooLarge = errors.New("snapshot too large")

func readSnapshotPayload(r *bufio.Reader, limit int64) ([]byte, error) {
	line, err := readReplyLine(r)
	if err != nil {
		return nil, err
	}
	if line[0] != '$' {
		return nil, fmt.Errorf("expected a bulk string reply, got %q", truncate(line))
	}
	n, err := strconv.ParseInt(strings.TrimSpace(line[1:]), 10, 64)
	if err != nil || n < 0 {
		return nil, fmt.Errorf("invalid snapshot length in %q", truncate(line))
	}
	if n > limit {
		return nil, fmt.Errorf("snapshot of %d bytes exceeds --replica-max-snapshot (%d bytes): %w", n, limit, errSnapshotTooLarge)
	}
	buf, err := readChunked(r, int(n)+2)
	if err != nil {
		return nil, err
	}
	if buf[n] != '\r' || buf[n+1] != '\n' {
		return nil, errors.New("snapshot not terminated by CRLF")
	}
	return buf[:n], nil
}

// encodeCommand renders args as one RESP array of bulk strings, the form every
// client library sends.
func encodeCommand(args ...string) string {
	elems := make([]string, len(args))
	for i, a := range args {
		elems[i] = bulkString(a)
	}
	return arrayReply(elems...)
}

// replicaBacklog holds the writes streamed to one replica that its connection
// has not yet been given. The store appends to it (push) and the connection
// drains it (take); it is bounded by bytes, not by a count of writes.
type replicaBacklog struct {
	mu       sync.Mutex
	cmds     []replicatedCmd
	bytes    int
	inFlight int // what the last take handed to the connection: being written, until it asks again
	limit    int
	overflow bool // more than limit queued: the replica is too far behind
	done     bool // the store closed the stream
	wake     chan struct{}
}

func newReplicaBacklog(limit int) *replicaBacklog {
	return &replicaBacklog{limit: limit, wake: make(chan struct{}, 1)}
}

// snapshotGate bounds the memory held by full-resync snapshots at once, across
// every replica. Each attached replica had the whole
// dataset copied, turned into pairs, JSON and base64, and held until it had
// drained that at 64 KiB/s or more, and SYNC is open to readonly users: four
// connections that never read took a 200 MB dataset's process from 0.5 GB to
// 2.9 GB. A snapshot is admitted if what is in flight and its own estimated cost
// stay within the limit, or if none is in flight, so that a dataset bigger than
// the limit can still be replicated, one snapshot at a time. A refused replica
// retries, as it does after the SYNC cooldown. A nil gate admits everything.
type snapshotGate struct {
	mu       sync.Mutex
	limit    int64
	inFlight int64
	count    int
}

// newSnapshotGate returns a gate for limit bytes, or nil (no limit) for a limit of
// zero or less.
func newSnapshotGate(limit int64) *snapshotGate {
	if limit <= 0 {
		return nil
	}
	return &snapshotGate{limit: limit}
}

// admit claims n bytes, returning the function that gives them back (safe to call
// more than once), or false if they do not fit beside the snapshots already held.
func (g *snapshotGate) admit(n int64) (release func(), ok bool) {
	if g == nil {
		return func() {}, true
	}
	n = max(n, 0)
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.count > 0 && g.inFlight+n > g.limit {
		return nil, false
	}
	g.inFlight += n
	g.count++
	var once sync.Once
	return func() {
		once.Do(func() {
			g.mu.Lock()
			g.inFlight -= n
			g.count--
			g.mu.Unlock()
		})
	}, true
}

// snapshotMemoryFactor is how many times the dataset's size a snapshot costs
// while it is made and held: the copy of the keyspace (encodeSaved's entries, 1) and
// the JSON written from (base64 for every value, one buffer of the exact size, 4/3
// of it: encodeSnapshot). That is 2.3 times for large values, and the factor allows
// for the keys and the structure around small ones. It was 5.9 for large values
// while encodeSnapshot was json.Marshal.
const snapshotMemoryFactor = 3

// push appends one write for the replica, reporting false if the replica is too
// far behind to keep: more than the backlog's limit is queued, which is also
// recorded (overflow) for the connection to see, and what was queued is let go.
// Never blocks, and is called from the store's writer goroutine, so a turn that
// streams many commands (an EXEC, an expire cycle) cannot outrun anything.
func (b *replicaBacklog) push(rc replicatedCmd) bool {
	size := len(rc.Op) + 16 + replicatedCmdOverhead
	for _, a := range rc.Args {
		size += len(a) + 16
	}
	b.mu.Lock()
	if b.overflow {
		b.mu.Unlock()
		return false
	}
	// The batch being written counts too: a replica reading at the floor rate held the batch it
	// had taken, up to the limit, and a fresh backlog of up to the limit beside it.
	if b.bytes += size; b.bytes+b.inFlight > b.limit {
		b.overflow, b.cmds = true, nil
		b.mu.Unlock()
		b.notify()
		return false
	}
	b.cmds = append(b.cmds, rc)
	b.mu.Unlock()
	b.notify()
	return true
}

// close tells the connection the store will stream nothing more.
func (b *replicaBacklog) close() {
	b.mu.Lock()
	b.done = true
	b.mu.Unlock()
	b.notify()
}

func (b *replicaBacklog) notify() {
	select {
	case b.wake <- struct{}{}:
	default:
	}
}

// replicatedCmdOverhead is what a queued replicatedCmd costs beyond its text: the string and slice
// headers.
const replicatedCmdOverhead = 40

// take returns what has queued since the last call. The previous batch is taken to have been written
// by the time it is asked again; until then it counts against the limit.
func (b *replicaBacklog) take() (cmds []replicatedCmd, overflow, done bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	cmds, b.cmds, b.inFlight, b.bytes = b.cmds, nil, b.bytes, 0
	return cmds, b.overflow, b.done
}

// serveReplica hands a SYNC'd connection off from handleConnection's normal
// per-command loop entirely: it registers with stateProcessor via REPLSYNC,
// writes the returned snapshot back as one bulk-string reply, then owns the
// connection for the rest of its lifetime — streaming every subsequently
// propagated write down to it until the peer disconnects. handleConnection's
// own per-command loop never runs again for this connection once this
// returns.
//
// args are SYNC's own arguments (the requester's replication id, when it sends
// one) and principal who is asking, for the limits REPLSYNC applies per
// principal.
//
// stillAllowed is asked before every batch of writes goes down the link, and at every heartbeat: false when the
// user this connection logged in as has been removed or changed by an ACL LOAD, and the stream is then cut. The
// per-command check of handleConnection never runs again for a connection that sends no more commands, and
// before this one a revoked replica credential went on receiving every write until the link dropped.
// May be nil (nothing to check).
func serveReplica(conn net.Conn, writer *bufio.Writer, cmdChan chan<- CkvCommand, rc *replicationController, args []string, principal string, stillAllowed func() bool) {
	var sender string
	if len(args) > 0 {
		sender = args[0]
	}
	err := rc.checkSyncSender(sender)
	if err == nil {
		err = rc.checkChainDepth()
	}
	if err != nil {
		connLog.Printf("sync-refused", "cache store: refusing SYNC from %s: %v", conn.RemoteAddr(), err)
		_, _ = writer.WriteString("-ERR " + err.Error() + "\r\n")
		_ = writer.Flush()
		return
	}

	if rc != nil && rc.IsReplicating() && !rc.synced.Load() {
		// Its own limiter key: sharing "sync-refused" let a burst of loop or depth refusals use up the
		// five lines in ten seconds and hide this one, and the reverse.
		connLog.Printf("sync-not-ready", "cache store: refusing SYNC from %s: this server is a replica that has not completed a sync with its own primary", conn.RemoteAddr())
		_, _ = writer.WriteString(errSyncNotReady)
		_ = writer.Flush()
		return
	}

	replicaResp := make(chan replicaSyncResult, 1)
	cmdChan <- CkvCommand{Op: "REPLSYNC", ReplicaResp: replicaResp, Principal: principal}
	repl := <-replicaResp
	if repl.err != "" {
		_, _ = writer.WriteString(repl.err)
		_ = writer.Flush()
		return
	}
	defer func() {
		cmdChan <- CkvCommand{Op: "REPLDETACH", ReplicaID: repl.id}
	}()
	defer repl.done() // however it ends; normally sooner, once the snapshot is written

	// Collect the stream from this moment, before the slow part below.
	backlog := repl.backlog

	// Encoding is done here, off the writer goroutine, and the bytes go out
	// without being copied again into a reply string.
	snapshotBytes, err := encodeSnapshot(repl.encoded())
	repl.items = nil
	if err != nil {
		log.Printf("cache store: SYNC snapshot encoding failed: %v", err)
		return
	}
	// The stall timeout alone lets a peer that reads a little at a time keep the
	// snapshot, and the share of the snapshot gate it holds, for hours: at the
	// 64 KiB/s the write path tolerates, 600 MB is 2.6 hours, long enough to keep every
	// real replica refused (review round 7, R7-5). So the snapshot as a whole has a
	// deadline, as the replica's side of it does (syncDeadline); the connection is
	// closed when it passes, and the deferred repl.done() gives the gate back.
	snapshotDeadline := time.AfterFunc(syncDeadline(int64(len(snapshotBytes))), func() {
		log.Printf("cache store: SYNC snapshot for %s was not taken in time; closing the connection", conn.RemoteAddr())
		_ = conn.Close()
	})
	defer snapshotDeadline.Stop()
	if _, err := writer.WriteString("$" + strconv.Itoa(len(snapshotBytes)) + "\r\n"); err != nil {
		return
	}
	if _, err := writer.Write(snapshotBytes); err != nil {
		return
	}
	snapshotBytes = nil
	snapshotDeadline.Stop()
	repl.done() // the snapshot is with the peer: nothing it held is held any longer
	if _, err := writer.WriteString("\r\n"); err != nil {
		return
	}
	// Tell the replica who is upstream of this node, so it can refuse to
	// complete a loop. Older replicas log and ignore it.
	if chain := rc.downstreamChain(); len(chain) > 0 {
		if _, err := writer.WriteString(encodeCommand(append([]string{replChainOp}, chain...)...)); err != nil {
			return
		}
	}
	// The first heartbeat goes out with the snapshot, so the replica starts
	// watching for silence straight away.
	if _, err := writer.WriteString(encodeCommand(replPingOp)); err != nil {
		return
	}
	if err := writer.Flush(); err != nil {
		return
	}

	// A dedicated goroutine does nothing but block on conn.Read to detect
	// the peer closing — the only way to notice a disconnect while this
	// goroutine itself is blocked waiting for writes to stream instead of
	// reading the socket.
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		buf := make([]byte, 1)
		_, _ = conn.Read(buf)
	}()

	var beat <-chan time.Time // nil (never ready) when heartbeats are off
	ticker := time.NewTicker(replHeartbeatEvery)
	defer ticker.Stop()
	beat = ticker.C

	revoked := func() bool {
		if stillAllowed == nil || stillAllowed() {
			return false
		}
		log.Printf("cache store: closing the replica link from %s: the ACL was reloaded and the access of %q was removed or changed", conn.RemoteAddr(), principal)
		return true
	}

	for {
		cmds, overflow, done := backlog.take()
		if revoked() {
			return // what was taken is not sent
		}
		for _, c := range cmds {
			elems := make([]string, 0, len(c.Args)+1)
			elems = append(elems, bulkString(c.Op))
			for _, a := range c.Args {
				elems = append(elems, bulkString(a))
			}
			if _, err := writer.WriteString(arrayReply(elems...)); err != nil {
				return
			}
		}
		if len(cmds) > 0 {
			if err := writer.Flush(); err != nil {
				return
			}
		}
		if overflow {
			log.Printf("cache store: replica %s fell more than %d bytes behind; disconnecting it so it syncs again", conn.RemoteAddr(), replicaBacklogLimit)
			return
		}
		if done && len(cmds) == 0 {
			return
		}
		if len(cmds) > 0 {
			continue // more may have queued while this was written
		}
		select {
		case <-backlog.wake:
		case <-beat:
			if revoked() {
				return
			}
			if _, err := writer.WriteString(encodeCommand(replPingOp)); err != nil {
				return
			}
			if err := writer.Flush(); err != nil {
				return
			}
		case <-closed:
			return
		}
	}
}
