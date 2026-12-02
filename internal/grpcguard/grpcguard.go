package grpcguard

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"log"
	"net"
	"net/netip"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/health"
	healthgrpc "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

// The RESP listener has had connection, idle and stall limits since early on;
// the gRPC listener had none of them. Left at grpc-go's defaults it accepts any
// number of connections, lets idle and half-open ones sit forever, takes any
// number of streams on each, lets anyone hold the unauthenticated health Watch
// open indefinitely, lets a password be guessed at line rate, and lets a client
// that stops reading a GetAll stream keep a goroutine, a badger transaction and
// a pool reference until the process is stopped. Everything below bounds one of
// those.

// Limits are the operator-settable limits on the gRPC listener.
type Limits struct {
	MaxConns    int           // simultaneous connections; 0 unlimited
	MaxStreams  uint32        // concurrent streams per connection
	MaxRecvSize int           // largest request message, in bytes
	IdleTimeout time.Duration // close a connection with no RPC in flight for this long; 0 never
	SendStall   time.Duration // end a stream whose client has not taken a message for this long; 0 never
}

// HealthServicePrefix is the full-method prefix of the standard gRPC health
// service, which both listeners leave open to unauthenticated probes.
const HealthServicePrefix = "/grpc.health.v1.Health/"

// DefaultMaxRecvSize is grpc-go's own default. It was raised to 16 MB for
// large BatchInserts, but decoding one of tiny entries takes about 30 times its
// size (16 MB cost over 500 MiB), and grpc-go has one receive limit for every
// method, so it cannot be raised for BatchInsert alone.
const DefaultMaxRecvSize = "4mb"

const (
	DefaultMaxConns   = 1000
	DefaultMaxStreams = 100

	// DefaultMaxConnsPerIP leaves room for many clients behind one NAT or proxy
	// while stopping one address from taking every one of DefaultMaxConns slots.
	DefaultMaxConnsPerIP = 100
	// DefaultAuthTimeout is how long a connection may go without an accepted
	// call; a client dials lazily and calls at once.
	DefaultAuthTimeout = 30 * time.Second
	DefaultIdleTimeout = 5 * time.Minute
	DefaultSendStall   = 30 * time.Second

	// MaxHeaderListSize bounds the request headers a connection may send, which
	// are read, and held, before the auth tap sees them. grpc-go's default is
	// 16 MiB: a HEADERS frame with a huge header and no END_HEADERS was buffered
	// that far by every connection, 100 per address, before any credential was
	// checked. What the servers read from headers is a
	// password or a username, the content type and a few standard fields: well
	// under a kilobyte. The limit counts each header's name, value and 32 bytes of
	// overhead, as HTTP/2 does, so 16 KiB leaves room for tracing headers.
	MaxHeaderListSize = 16 << 10

	// grpcConnectionTimeout bounds the HTTP/2 handshake of a new connection; the
	// grpc-go default is two minutes, long enough for a socket that sends nothing
	// to hold a slot.
	grpcConnectionTimeout = 10 * time.Second

	// MaxHealthWatchStreams caps concurrent health Watch streams. The health
	// service is exempt from authentication, and a Watch lasts until the client
	// goes away. It was 32, which eight addresses (four each) filled for good, since
	// a connection that never authenticates is recycled every 30 s and its owner
	// simply reconnects; a Watch costs a few hundred bytes, so the cap is for
	// bounding, not for rationing, and 256 takes 64 addresses.
	MaxHealthWatchStreams = 256

	// MaxHealthWatchStreamsPerHost is how many of those one address may hold. A
	// load balancer or monitor needs one or two; the rest are for everyone else.
	MaxHealthWatchStreamsPerHost = 4
)

// ServerOptions returns the grpc.ServerOptions that apply l: message and
// stream sizes, the size of a request's headers, the connection handshake
// deadline, and keepalive so idle and half-open connections are reaped.
func ServerOptions(l Limits) []grpc.ServerOption {
	kp := keepalive.ServerParameters{
		Time:    2 * time.Minute,  // ping a quiet connection...
		Timeout: 20 * time.Second, // ...and drop it if the peer does not answer
	}
	if l.IdleTimeout > 0 {
		kp.MaxConnectionIdle = l.IdleTimeout
	}
	opts := []grpc.ServerOption{
		grpc.MaxRecvMsgSize(l.MaxRecvSize),
		grpc.MaxHeaderListSize(MaxHeaderListSize),
		grpc.ConnectionTimeout(grpcConnectionTimeout),
		grpc.KeepaliveParams(kp),
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{
			MinTime:             30 * time.Second, // a client may not ping faster than this
			PermitWithoutStream: false,
		}),
	}
	if l.MaxStreams > 0 {
		opts = append(opts, grpc.MaxConcurrentStreams(l.MaxStreams))
	}
	return opts
}

// ConnLimits are the limits NewListener puts on a listener's connections.
type ConnLimits struct {
	MaxConns   int           // simultaneous connections; 0 unlimited
	MaxPerIP   int           // simultaneous connections from one address; 0 unlimited
	AuthWithin time.Duration // close a connection that has made no authenticated call within this long; 0 never
}

// LimitListener is NewListener with only a total cap.
func LimitListener(lis net.Listener, max int) net.Listener {
	return NewListener(lis, ConnLimits{MaxConns: max})
}

// NewListener returns lis applying l: a connection over a limit is accepted and
// closed at once, rather than queued where it would hold a socket and a place in
// the backlog. With every limit zero it still wraps lis, and enforces nothing: the
// connections are tracked all the same, because what a connection has authenticated
// with (TrustConn) is kept on them, and was silently unavailable to an operator who
// had turned every limit off.
//
// MaxPerIP and AuthWithin close two gaps the total cap leaves.
// One address could take every slot. And a connection that only ever called
// the health service, which is exempt from authentication, never counted as idle
// when it did so at least every IdleTimeout, so unauthenticated clients could
// hold slots indefinitely. AuthWithin ends a connection that has not made a call
// the server accepted (see MarkAuthenticated) by then; a client dials lazily and
// calls at once, so a well-behaved one never notices. A long-lived health-only
// connection (a load balancer's) is recycled at that interval and reconnects.
func NewListener(lis net.Listener, l ConnLimits) net.Listener {
	ll := &limitedListener{Listener: lis, limits: l, perIP: make(map[string]int)}
	if l.MaxConns > 0 {
		ll.slots = make(chan struct{}, l.MaxConns)
	}
	return ll
}

type limitedListener struct {
	net.Listener
	limits   ConnLimits
	slots    chan struct{} // nil when MaxConns is 0
	mu       sync.Mutex
	perIP    map[string]int
	refused  atomic.Int64
	lastWarn atomic.Int64 // unix nanoseconds
}

// liveConns maps a connection to it, so a call handler that has only the call's context
// (peer.Peer carries the addresses) can say the connection has authenticated. It is keyed by
// the remote and the local address together (connKey): a client chooses its source port, so
// the remote address alone is the same for two connections that reach different local
// addresses (a listener on several, a virtual IP and a node address, two listeners in one
// process), and the second overwrote the first, which then lost its trust and, with an
// authentication timeout, was closed though it had authenticated.
// A connection is also entered under its remote address alone, which is what a context with
// no local address is looked up by.
var liveConns sync.Map // string -> *limitedConn

// connKey is the key of a connection in liveConns.
func connKey(remote, local net.Addr) string {
	if local == nil {
		return remote.String()
	}
	return remote.String() + ">" + local.String()
}

func hostOf(addr net.Addr) string {
	if h, _, err := net.SplitHostPort(addr.String()); err == nil {
		return h
	}
	return addr.String()
}

func (l *limitedListener) refuse(conn net.Conn, why string, limit int) {
	_ = conn.Close()
	n := l.refused.Add(1)
	if now := time.Now().UnixNano(); now-l.lastWarn.Load() > int64(time.Minute) {
		l.lastWarn.Store(now)
		log.Printf("grpc: %s limit (%d) reached; refusing connections (%d refused so far)", why, limit, n)
	}
}

func (l *limitedListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if l.slots != nil {
			select {
			case l.slots <- struct{}{}:
			default:
				l.refuse(conn, "connection", cap(l.slots))
				continue
			}
		}
		// An IPv6 address counts as its /64, as it does for the auth throttle and the
		// health Watch cap: a client that owns a /64 had 100 connections for each of
		// its addresses, all of the listener's slots.
		host := NormalizeHost(hostOf(conn.RemoteAddr()))
		if l.limits.MaxPerIP > 0 {
			l.mu.Lock()
			over := l.perIP[host] >= l.limits.MaxPerIP
			if !over {
				l.perIP[host]++
			}
			l.mu.Unlock()
			if over {
				if l.slots != nil {
					<-l.slots
				}
				l.refuse(conn, "per-address connection", l.limits.MaxPerIP)
				continue
			}
		}
		c := &limitedConn{Conn: conn, key: connKey(conn.RemoteAddr(), conn.LocalAddr()), remote: conn.RemoteAddr().String(),
			connID: "c" + strconv.FormatUint(connSeq.Add(1), 10)}
		c.release = func() {
			c.forget()
			if l.slots != nil {
				<-l.slots
			}
			if l.limits.MaxPerIP > 0 {
				l.mu.Lock()
				if l.perIP[host]--; l.perIP[host] <= 0 {
					delete(l.perIP, host)
				}
				l.mu.Unlock()
			}
		}
		liveConns.Store(c.key, c)
		if c.remote != "" { // forget removes it only then
			liveConns.Store(c.remote, c)
		}
		if l.limits.AuthWithin > 0 {
			c.timerMu.Lock()
			c.timer = time.AfterFunc(l.limits.AuthWithin, func() {
				if !c.authed.Load() {
					_ = c.Close()
				}
			})
			c.timerMu.Unlock()
		}
		return c, nil
	}
}

// connSeq numbers the connections the listeners accept, so that each has an id of its own.
var connSeq atomic.Uint64

type limitedConn struct {
	net.Conn
	// connID names this connection to the throttle (Attempt.ConnID), where key, the remote and local
	// address, is an address a later connection can have again: its suspended exemption (probeLocked) was
	// kept under the address, and a new connection that came from the same one within a minute inherited
	// it.
	connID  string
	key     string // in liveConns: the remote and the local address
	remote  string // the remote address alone, the fallback key; "" if there is none
	once    sync.Once
	release func()
	authed  atomic.Bool

	// trusted is the proofs (see AuthThrottle.WithCredential) of the credentials this
	// connection has authenticated with, guarded by trustMu; see TrustConn.
	trustMu sync.Mutex
	trusted map[string]struct{}

	timerMu sync.Mutex // guards timer, which the timer's own callback reads via Close
	timer   *time.Timer
}

// forget takes c out of liveConns, unless a newer connection from the same address and port
// has taken its place: Close shuts the socket before it gets here, and a new connection can
// be accepted with the same source port in between, whose entry an unconditional Delete
// removed, leaving it with no tracked trust and, with an auth timeout, closed though it had
// authenticated.
func (c *limitedConn) forget() {
	liveConns.CompareAndDelete(c.key, c)
	if c.remote != "" {
		liveConns.CompareAndDelete(c.remote, c)
	}
}

func (c *limitedConn) stopTimer() {
	c.timerMu.Lock()
	if c.timer != nil {
		c.timer.Stop()
	}
	c.timerMu.Unlock()
}

func (c *limitedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() {
		c.stopTimer()
		c.release()
	})
	return err
}

// MarkAuthenticated records that the call ctx belongs to was accepted, so the
// connection it arrived on is not closed for want of one (ConnLimits.AuthWithin).
// Call it for calls that passed authentication, not for the health service. A
// context from a connection not made by NewListener is ignored.
func MarkAuthenticated(ctx context.Context) {
	if c := liveConn(ctx); c != nil && c.authed.CompareAndSwap(false, true) {
		c.stopTimer()
	}
}

// maxConnTrusted is how many different credentials one connection remembers having
// authenticated with. A client uses one or two; the bound is for one that cycles.
const maxConnTrusted = 8

// liveConn is the limitedConn the call ctx arrived on, nil for a connection not made by
// NewListener.
func liveConn(ctx context.Context) *limitedConn {
	p, ok := peer.FromContext(ctx)
	if !ok || p.Addr == nil {
		return nil
	}
	key := p.Addr.String() // a context with no local address: by the remote one, as before
	if p.LocalAddr != nil {
		key = connKey(p.Addr, p.LocalAddr)
	}
	if v, ok := liveConns.Load(key); ok {
		return v.(*limitedConn)
	}
	return nil
}

// BindConn is a with the tracked connection its call arrived on filled in: its ConnID, and
// ConnTrusted if that connection has already authenticated with a's credential. A call that
// did not arrive on a tracked connection is returned as it was.
func BindConn(ctx context.Context, a Attempt) Attempt {
	c := liveConn(ctx)
	if c == nil {
		return a
	}
	a.ConnID = c.connID
	if a.ConnID == "" { // a connection made without the listener
		a.ConnID = c.key
	}
	c.trustMu.Lock()
	a.ConnHasTrust = len(c.trusted) > 0
	if a.Proof != "" {
		_, a.ConnTrusted = c.trusted[a.Proof]
	}
	c.trustMu.Unlock()
	return a
}

// ConnTrusts reports whether the connection ctx's call arrived on has already
// authenticated with the credential whose proof is given (Attempt.Proof). The caller sets
// Attempt.ConnTrusted from it. An empty proof is never trusted.
func ConnTrusts(ctx context.Context, proof string) bool {
	if proof == "" {
		return false
	}
	c := liveConn(ctx)
	if c == nil {
		return false
	}
	c.trustMu.Lock()
	defer c.trustMu.Unlock()
	_, ok := c.trusted[proof]
	return ok
}

// TrustConn records that the connection ctx's call arrived on has authenticated with the
// credential whose proof is given, so that its later calls with the same credential are
// let past the throttle (see AuthThrottle). Call it when a credential has been checked and
// found right. It lasts as long as the connection and is shared with no other.
func TrustConn(ctx context.Context, proof string) {
	if proof == "" {
		return
	}
	c := liveConn(ctx)
	if c == nil {
		return
	}
	c.trustMu.Lock()
	defer c.trustMu.Unlock()
	if _, ok := c.trusted[proof]; !ok && len(c.trusted) >= maxConnTrusted {
		return
	}
	if c.trusted == nil {
		c.trusted = make(map[string]struct{})
	}
	c.trusted[proof] = struct{}{}
}

// ForgetConn takes back TrustConn for a credential that has stopped working (a rotated
// password), as a failure takes back a certificate's trust.
func ForgetConn(ctx context.Context, proof string) {
	if proof == "" {
		return
	}
	if c := liveConn(ctx); c != nil {
		c.trustMu.Lock()
		delete(c.trusted, proof)
		c.trustMu.Unlock()
	}
}

// CertIdentityPrefix starts the identity of a client that presented a verified
// certificate (see CertIdentity); an address never does.
const CertIdentityPrefix = "cert:"

// CertIdentity is how the throttle names a client by its verified certificate: a digest of
// the leaf, not the subject, which anyone with a CA of their own can choose.
func CertIdentity(leaf *x509.Certificate) string {
	sum := sha256.Sum256(leaf.Raw)
	return CertIdentityPrefix + hex.EncodeToString(sum[:16])
}

func isCertIdentity(host string) bool { return strings.HasPrefix(host, CertIdentityPrefix) }

// verifiedLeaf is the leaf of the first chain the TLS stack verified for the client, nil if
// there is none (no certificate was asked for or given). A certificate that was merely
// presented, without verification, is not an identity.
func verifiedLeaf(state tls.ConnectionState) *x509.Certificate {
	if len(state.VerifiedChains) == 0 || len(state.VerifiedChains[0]) == 0 {
		return nil
	}
	return state.VerifiedChains[0][0]
}

// ClientIdentity is who the throttle takes the call ctx belongs to be: its verified
// client certificate if its connection has one, else the address it came from.
func ClientIdentity(ctx context.Context) string {
	if p, ok := peer.FromContext(ctx); ok {
		if info, ok := p.AuthInfo.(credentials.TLSInfo); ok {
			if leaf := verifiedLeaf(info.State); leaf != nil {
				return CertIdentity(leaf)
			}
		}
	}
	return PeerHost(ctx)
}

// ConnIdentity is ClientIdentity for a connection of the cache store's own listener:
// the verified client certificate of a TLS connection whose handshake is done, else
// fallback, the address.
func ConnIdentity(conn net.Conn, fallback string) string {
	if tc, ok := conn.(*tls.Conn); ok {
		if leaf := verifiedLeaf(tc.ConnectionState()); leaf != nil {
			return CertIdentity(leaf)
		}
	}
	return fallback
}

// RecoverUnary and RecoverStream turn a panic in a handler into an
// Internal error for that call, logged with its stack, instead of ending the
// process that every other client of both listeners depends on.
func RecoverUnary() grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (resp any, err error) {
		defer func() {
			if r := recover(); r != nil {
				log.Printf("grpc: %s panicked: %v\n%s", info.FullMethod, r, debug.Stack())
				err = status.Error(codes.Internal, "internal error")
			}
		}()
		return handler(ctx, req)
	}
}

func RecoverStream() grpc.StreamServerInterceptor {
	return func(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) (err error) {
		defer func() {
			if r := recover(); r != nil {
				log.Printf("grpc: %s panicked: %v\n%s", info.FullMethod, r, debug.Stack())
				err = status.Error(codes.Internal, "internal error")
			}
		}()
		return handler(srv, ss)
	}
}

// HealthServer is grpc-go's health server answering only for the names it was
// built with. The stock one remembers every service name a Watch asks for for as
// long as the process lives, and needs no password: one Watch per distinct name,
// up to the largest request message each, grew the server's memory without bound
// however few streams were open at a time. Check and
// List only read, so they need no change; Watch answers an unknown name the way
// the stock one does (SERVICE_UNKNOWN, stream left open) without registering it.
type HealthServer struct {
	*health.Server
	known map[string]struct{}
}

// NewHealthServer returns a HealthServer reporting SERVING for the overall server
// ("") and for each of services, and answering for no other name.
func NewHealthServer(services ...string) *HealthServer {
	h := &HealthServer{Server: health.NewServer(), known: map[string]struct{}{"": {}}}
	h.SetServingStatus("", healthgrpc.HealthCheckResponse_SERVING)
	for _, svc := range services {
		h.known[svc] = struct{}{}
		h.SetServingStatus(svc, healthgrpc.HealthCheckResponse_SERVING)
	}
	return h
}

// SetNotServing marks every name NOT_SERVING so health-check clients stop routing
// new traffic while in-flight RPCs drain via grpc.Server.GracefulStop.
func (h *HealthServer) SetNotServing() {
	for svc := range h.known {
		h.SetServingStatus(svc, healthgrpc.HealthCheckResponse_NOT_SERVING)
	}
}

// Watch implements healthgrpc.HealthServer.
func (h *HealthServer) Watch(in *healthgrpc.HealthCheckRequest, stream healthgrpc.Health_WatchServer) error {
	if _, ok := h.known[in.GetService()]; ok {
		return h.Server.Watch(in, stream)
	}
	// The name can never become known, so it never changes: say so once and hold
	// the stream as the stock server would, until the client leaves or the
	// server shuts down.
	if err := stream.Send(&healthgrpc.HealthCheckResponse{Status: healthgrpc.HealthCheckResponse_SERVICE_UNKNOWN}); err != nil {
		return status.Error(codes.Canceled, "stream ended")
	}
	<-stream.Context().Done()
	return status.Error(codes.Canceled, "the stream has ended")
}

// HealthWatchLimit caps concurrent health Watch streams (see
// MaxHealthWatchStreams): max in all, and no more than
// MaxHealthWatchStreamsPerHost from one address. The cap used to be only the
// total, so one address could open max Watches and leave none for anyone else.
// Every other method passes through.
func HealthWatchLimit(max int) grpc.StreamServerInterceptor {
	// Watches also end when EndHealthWatches is called, at shutdown.
	var (
		active  atomic.Int64
		mu      sync.Mutex
		perHost = make(map[string]int)
	)
	perHostMax := min(max, MaxHealthWatchStreamsPerHost)
	return func(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		if info.FullMethod != HealthServicePrefix+"Watch" {
			return handler(srv, ss)
		}
		// An IPv6 client is counted as its /64, as the auth throttle does, so it
		// does not get an address per Watch.
		host := NormalizeHost(PeerHost(ss.Context()))
		mu.Lock()
		if perHost[host] >= perHostMax {
			mu.Unlock()
			return status.Error(codes.ResourceExhausted, "too many health watchers from this address")
		}
		perHost[host]++
		mu.Unlock()
		release := func() {
			mu.Lock()
			if perHost[host]--; perHost[host] <= 0 {
				delete(perHost, host)
			}
			mu.Unlock()
		}
		if active.Add(1) > int64(max) {
			active.Add(-1)
			release()
			return status.Error(codes.ResourceExhausted, "too many health watchers")
		}
		defer func() {
			active.Add(-1)
			release()
		}()
		return handler(srv, &endableStream{ServerStream: ss})
	}
}

// healthWatchesEnd is closed by EndHealthWatches. A health Watch lasts until its
// client goes away, so one that never does held GracefulStop for its whole
// timeout, 25 s a time, and with it the final save and everything after it, which a
// supervisor's stop timeout may not cover.
var (
	healthWatchesEnd  = make(chan struct{})
	healthWatchesOnce sync.Once
)

// EndHealthWatches ends every health Watch stream open now or opened later; call it
// before GracefulStop. Idempotent.
func EndHealthWatches() { healthWatchesOnce.Do(func() { close(healthWatchesEnd) }) }

// endableStream is a stream whose context ends when EndHealthWatches is called.
type endableStream struct {
	grpc.ServerStream
	once   sync.Once
	ctx    context.Context
	cancel context.CancelFunc
}

func (s *endableStream) Context() context.Context {
	s.once.Do(func() {
		s.ctx, s.cancel = context.WithCancel(s.ServerStream.Context())
		go func() {
			select {
			case <-healthWatchesEnd:
				s.cancel()
			case <-s.ctx.Done():
			}
		}()
	})
	return s.ctx
}

// SendStall ends a server-streaming call whose client has stopped reading.
// grpc-go's SendMsg blocks, without limit, once the client's flow-control window
// is full, so a client that opened a GetAll and never read it held a goroutine, a
// badger transaction and a pool reference until the server was stopped. Each send
// is given stall to be taken; past that the call fails, the handler returns and
// releases what it held, and finishing the stream is what unblocks the send that
// was left waiting.
//
// The limit on one send alone let a client that took one message every few
// seconds, just under it, hold all of that forever. So the
// time a stream spends blocked in sends, added up over its life, is bounded too,
// by sendBudgetFactor times stall. A client that keeps up is blocked for next to
// nothing and never gets near it; one on a link slow enough to be held up that
// long in total should raise the limit (--grpc-send-timeout).
func SendStall(stall time.Duration) grpc.StreamServerInterceptor {
	return func(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		if stall <= 0 || !info.IsServerStream {
			return handler(srv, ss)
		}
		return handler(srv, &stallingStream{ServerStream: ss, stall: stall, budget: stall * sendBudgetFactor})
	}
}

// sendBudgetFactor is how many stall periods a stream may spend blocked in sends,
// in total, before it is ended.
const sendBudgetFactor = 10

type stallingStream struct {
	grpc.ServerStream
	stall   time.Duration
	budget  time.Duration
	blocked time.Duration // total time spent in SendMsg; sends are sequential, so no lock
}

func (s *stallingStream) SendMsg(m any) error {
	start := time.Now()
	done := make(chan error, 1)
	go func() { done <- s.ServerStream.SendMsg(m) }()
	timer := time.NewTimer(s.stall)
	defer timer.Stop()
	select {
	case err := <-done:
		if s.blocked += time.Since(start); s.budget > 0 && s.blocked > s.budget && err == nil {
			return status.Error(codes.DeadlineExceeded, "client is reading the stream too slowly")
		}
		return err
	case <-timer.C:
		return status.Error(codes.DeadlineExceeded, "client is not reading the stream")
	}
}

// AuthThrottle slows password guessing over gRPC and RESP. Wrong credentials
// were answered as fast as they could be sent, so a password could be tried at
// line rate from any number of connections. Failures are counted on four scopes
//
//   - per (address, identity): the tight limit, ThrottleFreeFailures within
//     throttleWindow. The identity is what the attempt presents, as a salted hash
//     (see Attempt): the claimed username in ACL mode, the password in
//     --requirepass mode, where there is no username. So a client that keeps
//     sending a stale password blocks itself, not the others behind its address
//     (NAT, a proxy, Docker's port publish), whose credentials are a different
//     identity. Only this record is cleared by a success, and only the same
//     identity's.
//   - per address, across identities: a looser limit, ThrottleHostFreeFailures,
//     so rotating usernames, or guesses, cannot sidestep the per-identity count.
//     It is what bounds guessing at a --requirepass password from one address.
//     Not cleared by a success. An IPv6 address counts as its /64, so a client
//     that owns a /64 does not get an address per guess, and an IPv4-mapped
//     address counts as the IPv4 address.
//   - per account, across addresses, in ACL mode: throttleUserFreeFailures, so
//     many source addresses cannot share the guesses against one account. Kept
//     for every claimed name, existing or not: a limit that applied only to real
//     accounts would show which names are real (G-N5). Not cleared by a success.
//     The price is that a distributed attack can keep an account blocked for
//     throttleMaxBlock at a time.
//   - globally: ThrottleGlobalFreeFailures failures from anywhere within
//     throttleWindow, whatever the addresses, which is what bounds an attacker
//     with an address per guess. While it is over, everyone is refused, so the
//     limit is set far above anything but an attack or a fleet-wide password
//     rotation.
//
// Once a scope is over its limit every further attempt on it — right or wrong —
// is refused for a delay that doubles with each failure, up to throttleMaxBlock.
// (A right password cannot be let through a block by anything an attacker can
// share: the different answer would tell the guesser it was right. What keeps
// correct credentials from being blocked by someone else's failures is that
// they count under a different identity, and, for the clients that can be told
// apart from everyone else by more than their address, the exceptions below.)
//
// Who the address scopes are about. An address is shared by everyone behind
// it (a NAT, a proxy, Docker's port publish, a Kubernetes node), so it cannot
// be what a client's right to be let through rests on: a trusted credential
// that was let through a block at an address, as rounds 7 to 10 did, told anyone
// at that address which guess was right (round 10, R10-M2), and refusing it while
// the address was probed let one guesser at a request a second lock every trusted
// client out (round 11, R11-H1). So a client's identity here is its verified
// client certificate (CertIdentity) when its connection has one, and its address
// when it does not, and exactly two things are let past a block:
//
//   - a credential that has worked for a client certificate within trustTTL, past
//     the account and global scopes and the certificate's own address scope (not
//     its pair scope, so a holder of the same certificate cannot guess faster than
//     the pair limit). An attacker has to hold the certificate to use it, and
//     holders of one are, at the TLS layer, one client;
//   - the credential a connection has already authenticated with, on that
//     connection only (TrustConn), past everything: an attacker cannot use
//     another's connection, and a refused attempt is never an answer to a guess
//     they can make on their own.
//
// A client with neither, at an address that is being refused, is refused with the
// rest until the block lapses.
//
// Both exemptions belong to an owner (the certificate, the connection) that strangers
// do not share, but several callers may: apps that share one client certificate, or a
// proxy that pools upstream connections. One of them can trip a block and then guess,
// and the guess that passes is the right one. So the credentials refused for an owner
// are counted, distinct ones, and past throttleProbeFree in a window its exemption is
// suspended until the window ends (probeLocked): a guesser gets that many guesses, and
// the callers that share its certificate or connection wait, who are one client to the
// server. A count of this kind per address was a lockout of everyone at it (round 11).
//
// Blocked attempts are not counted, so the
// count stops growing while a scope is blocked. The table is bounded, and the
// records that are not blocking anyone, which is what invented names and spread
// guesses leave, are the first to be given up (see makeRoomLocked).
type AuthThrottle struct {
	mu      sync.Mutex
	now     func() time.Time
	records map[throttleKey]*failureRecord
	trusted map[trustKey]time.Time // credentials that worked, by address, and when that expires
	salt    [32]byte               // keys the identity hashes; never leaves the process
}

// trustKey is a (normalized address, credential proof) pair that authenticated
// recently.
type trustKey struct {
	host  string
	proof string
}

type throttleScope uint8

const (
	scopePair   throttleScope = iota // (host, identity)
	scopeHost                        // host
	scopeUser                        // account, across hosts
	scopeGlobal                      // everything
	scopeProbe                       // an owner of an exemption: a client certificate or a connection
)

type throttleKey struct {
	scope throttleScope
	host  string
	user  string
}

type failureRecord struct {
	count        int
	first        time.Time
	blockedUntil time.Time
	// seen is, for a scopeProbe record only, the credentials counted so far, so that one
	// credential tried again and again counts once. It holds at most throttleProbeFree+1.
	seen map[string]struct{}
}

const (
	ThrottleFreeFailures     = 5
	ThrottleHostFreeFailures = 50
	throttleUserFreeFailures = 100
	// ThrottleGlobalFreeFailures is the failures, from any addresses, tolerated
	// within throttleWindow before everyone is refused. Guessing past it is one
	// try a minute.
	ThrottleGlobalFreeFailures = 600
	// throttleProbeFree is how many different credentials may be refused for one owner of
	// an exemption (a client certificate, a connection) in a window before the exemption
	// is suspended for the rest of it (see probeLocked).
	throttleProbeFree  = 20
	throttleWindow     = time.Minute
	throttleMaxBlock   = time.Minute
	throttleMaxRecords = 10000
	// trustTTL is how long after its last success a credential is let through
	// the shared scopes for the client certificate it succeeded with;
	// throttleMaxTrusted bounds the table.
	trustTTL           = time.Hour
	throttleMaxTrusted = 10000
)

// Attempt is one authentication attempt, as the throttle counts it.
type Attempt struct {
	// Host is who the attempt came from: a client's verified certificate
	// (CertIdentity) or else the peer's address without its port (see
	// ClientIdentity); the throttle groups by it.
	Host string
	// ConnID names the tracked connection the attempt arrived on, "" if it did not arrive
	// on one, and ConnTrusted says that connection has already authenticated with exactly
	// this credential: it is let past every scope. Both are set by BindConn.
	ConnID      string
	ConnTrusted bool
	// ConnHasTrust says that connection has authenticated with some credential (whether or
	// not this one): only such a connection has an exemption to suspend, so only on one is
	// a refused credential counted (see probeLocked). Set by BindConn.
	ConnHasTrust bool
	// Ident is what the attempt presents, hashed with the throttle's salt (see
	// AccountAttempt and PasswordAttempt); "" for none.
	Ident string
	// Account counts Ident across addresses too: it names an account, not a
	// password.
	Account bool
	// Proof is a salted hash of the identity and the secret the attempt
	// presented (see WithCredential); "" when the caller did not supply one.
	Proof string
}

// AccountAttempt is an attempt by host to log in as the claimed username, which
// need not exist: every name is counted alike, so the answer to a name that does
// not exist cannot differ from one that does.
func (t *AuthThrottle) AccountAttempt(host, username string) Attempt {
	if t == nil {
		return Attempt{Host: host}
	}
	return Attempt{Host: host, Ident: t.hash("account", username), Account: true}
}

// PasswordAttempt is an attempt by host with the given password where there are
// no usernames. Its identity is the password itself, so failures with one wrong
// password are counted apart from every other password, the right one included.
func (t *AuthThrottle) PasswordAttempt(host, password string) Attempt {
	if t == nil {
		return Attempt{Host: host}
	}
	return Attempt{Host: host, Ident: t.hash("password", password)}
}

// WithCredential adds to a the secret the attempt presented, so that a success
// can be remembered for a client certificate (CertIdentity) and for a
// connection (TrustConn), and let past the blocks that others' failures cause:
// the account and global scopes are shared between
// people, and a remote party who spreads wrong guesses over a dozen addresses
// could otherwise keep every legitimate client refused for as long as they kept
// it up.
//
// Only an attempt presenting exactly the credential that succeeded for that
// certificate within trustTTL, or on that connection, is let through: its
// credentials are still checked. The proof covers the secret, so a guess never
// matches, and whoever matches already knows it. A trusted attempt that then
// fails (a rotated password) loses its trust.
func (t *AuthThrottle) WithCredential(a Attempt, credential string) Attempt {
	if t == nil || credential == "" {
		a.Proof = ""
		return a
	}
	a.Proof = t.hash("proof", a.Ident+"\x00"+credential)
	return a
}

// hash is a salted digest of what an attempt presented: enough to tell
// identities apart, and nothing to recover a password from the table.
func (t *AuthThrottle) hash(kind, v string) string {
	m := hmac.New(sha256.New, t.salt[:])
	m.Write([]byte(kind))
	m.Write([]byte{0})
	m.Write([]byte(v))
	return string(m.Sum(nil)[:16])
}

// SetClock replaces the clock the throttle reads, for tests.
func (t *AuthThrottle) SetClock(now func() time.Time) {
	t.mu.Lock()
	t.now = now
	t.mu.Unlock()
}

func NewAuthThrottle() *AuthThrottle {
	t := &AuthThrottle{
		now:     time.Now,
		records: make(map[throttleKey]*failureRecord),
		trusted: make(map[trustKey]time.Time),
	}
	if _, err := rand.Read(t.salt[:]); err != nil {
		panic("grpcguard: no randomness for the throttle: " + err.Error())
	}
	return t
}

// throttleLimit is one record an attempt counts against, with its allowance of
// free failures.
type throttleLimit struct {
	key  throttleKey
	free int
}

// NormalizeHost is the address a peer is counted under, by the throttle and by the
// per-address connection caps of this package and of the cache store: an IPv4-mapped
// IPv6 address as its IPv4 address, any other IPv6 address as its /64 (the
// smallest block a provider hands to one customer, so one address per guess is
// not available to them), and anything else as it is.
func NormalizeHost(host string) string {
	h, _, _ := strings.Cut(host, "%") // a zone is not part of the address
	ip, err := netip.ParseAddr(h)
	if err != nil {
		return host
	}
	ip = ip.Unmap()
	if ip.Is4() {
		return ip.String()
	}
	prefix, err := ip.Prefix(64)
	if err != nil {
		return host
	}
	return prefix.String()
}

// throttleLimits lists the records an attempt counts against.
func throttleLimits(a Attempt) []throttleLimit {
	host := NormalizeHost(a.Host)
	limits := []throttleLimit{
		{throttleKey{scopePair, host, a.Ident}, ThrottleFreeFailures},
		{throttleKey{scopeHost, host, ""}, ThrottleHostFreeFailures},
		{throttleKey{scopeGlobal, "", ""}, ThrottleGlobalFreeFailures},
	}
	if a.Account && a.Ident != "" {
		limits = append(limits, throttleLimit{throttleKey{scopeUser, "", a.Ident}, throttleUserFreeFailures})
	}
	return limits
}

// Blocked reports how much longer the attempt is refused (0 if not): the longest
// block of any scope that applies to it.
func (t *AuthThrottle) Blocked(a Attempt) time.Duration {
	if t == nil {
		return 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	host := NormalizeHost(a.Host)
	certOwner, connOwner := "", ""
	if isCertIdentity(host) {
		certOwner = host
	}
	if a.ConnID != "" {
		connOwner = connOwnerPrefix + a.ConnID
	}

	// The credential this connection has already authenticated with: past every scope,
	// the pair's included. The pair record is (client, claimed username), shared by
	// everyone behind an address who uses the name, and six wrong passwords for "alice"
	// refused alice's own established connection for as long as they kept coming.
	// It can only be this connection's own, so it is no answer to
	// anyone's guess - unless the connection is shared by callers who
	// do not trust each other (a proxy that pools upstream connections), one of whom can
	// guess on it: so while credentials refused on it pass throttleProbeFree in a window,
	// the exemption is suspended for the rest of it.
	//
	// While the exemption is suspended the attempt is judged as any other is, by the scopes
	// that apply to it, and not refused for the suspension alone: a credential, right or
	// wrong, is then told apart from no other, so nothing is learned from the answer, and
	// the trusted one is not refused when no scope is blocking it.
	if a.ConnTrusted && t.probeBlockLocked(connOwner, now) <= 0 {
		return 0
	}

	// A credential that worked for this client certificate is past the scopes that
	// strangers fill, not the pair (see the type's comment); and, for the same reason as
	// above, not while a holder of the certificate is guessing.
	trusted := t.trustedLocked(a, now) && t.probeBlockLocked(certOwner, now) <= 0
	var longest time.Duration
	for _, k := range throttleLimits(a) {
		if trusted && k.key.scope != scopePair {
			continue
		}
		if rec := t.records[k.key]; rec != nil {
			longest = max(longest, rec.blockedUntil.Sub(now))
		}
	}
	if longest > 0 {
		// A refused attempt is never looked at, so for an owner whose credentials are let
		// past blocks, the credentials refused are what a guesser would be told apart by.
		id := a.Proof
		if id == "" {
			id = a.Ident
		}
		t.probeLocked(certOwner, id, now)
		// Only on a connection that has authenticated something: any other has no
		// exemption to suspend, and a record for each connection a refused guesser
		// opened was a table to evict from, under the lock every login takes (R12-L7).
		if a.ConnHasTrust || a.ConnTrusted {
			t.probeLocked(connOwner, id, now)
		}
	}
	return max(longest, 0)
}

// connOwnerPrefix starts the probe owner of a connection, as CertIdentityPrefix starts a
// certificate's, so the two cannot be taken for each other.
const connOwnerPrefix = "conn:"

// probeLocked counts id, a credential just refused for owner (a client certificate or a
// connection, whose own credentials are let past blocks), once per window however often it
// is tried: a client that keeps sending the one stale password is one credential, a guesser
// is many. Past throttleProbeFree distinct ones the owner's exemption is suspended until the
// window ends (probeBlockLocked); it is not extended by more, so it ends by itself. The
// owner is what a guesser cannot share with strangers, so this cannot be turned into a
// lockout of someone else, which the same count per address was (round 11, R11-H1).
func (t *AuthThrottle) probeLocked(owner, id string, now time.Time) {
	if owner == "" {
		return
	}
	key := throttleKey{scopeProbe, owner, ""}
	rec := t.records[key]
	if rec == nil || now.Sub(rec.first) > throttleWindow {
		if rec == nil {
			t.makeRoomLocked(now)
		}
		rec = &failureRecord{first: now, seen: make(map[string]struct{})}
		t.records[key] = rec
	}
	if _, again := rec.seen[id]; again {
		return
	}
	if len(rec.seen) <= throttleProbeFree {
		rec.seen[id] = struct{}{}
	}
	rec.count++
	if rec.count > throttleProbeFree {
		rec.blockedUntil = rec.first.Add(throttleWindow)
	}
}

// probeBlockLocked is how much longer owner's exemption is suspended, 0 if it is not.
func (t *AuthThrottle) probeBlockLocked(owner string, now time.Time) time.Duration {
	if owner == "" {
		return 0
	}
	if rec := t.records[throttleKey{scopeProbe, owner, ""}]; rec != nil {
		return max(rec.blockedUntil.Sub(now), 0)
	}
	return 0
}

// Fail records one failed attempt on every scope it counts against.
func (t *AuthThrottle) Fail(a Attempt) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	for _, k := range throttleLimits(a) {
		t.failedLocked(k.key, k.free, now)
	}
	if a.Proof != "" {
		delete(t.trusted, trustKey{NormalizeHost(a.Host), a.Proof})
	}
}

// Succeed forgets the failures of this (address, identity) pair — and only
// those: the per-address, per-account and global counts keep running, and so
// does every other identity's.
func (t *AuthThrottle) Succeed(a Attempt) {
	if t == nil {
		return
	}
	t.mu.Lock()
	host := NormalizeHost(a.Host)
	// Not for a call let past the blocks on a connection that authenticated before: it
	// did not get through the pair's scope, so it has no failures there to forgive, and an
	// established connection calling steadily would clear a guesser's count at the same
	// address and name every time, giving it five times the guesses (round 11).
	if !a.ConnTrusted {
		delete(t.records, throttleKey{scopePair, host, a.Ident})
	}
	if a.Proof != "" && isCertIdentity(host) {
		t.trustLocked(trustKey{host, a.Proof}, t.now())
	}
	t.mu.Unlock()
}

// trustedLocked reports whether a presents a credential that succeeded for its client
// certificate within trustTTL. An address is never trusted (see the type's comment).
func (t *AuthThrottle) trustedLocked(a Attempt, now time.Time) bool {
	if a.Proof == "" || !isCertIdentity(NormalizeHost(a.Host)) {
		return false
	}
	until, ok := t.trusted[trustKey{NormalizeHost(a.Host), a.Proof}]
	return ok && now.Before(until)
}

// trustLocked remembers that k's credential just succeeded. When the table is
// full it drops expired entries, then the one that expires soonest.
func (t *AuthThrottle) trustLocked(k trustKey, now time.Time) {
	if _, ok := t.trusted[k]; !ok && len(t.trusted) >= throttleMaxTrusted {
		var soonest trustKey
		var soonestAt time.Time
		first := true
		for key, until := range t.trusted {
			if !now.Before(until) {
				delete(t.trusted, key)
				continue
			}
			if first || until.Before(soonestAt) {
				soonest, soonestAt, first = key, until, false
			}
		}
		if len(t.trusted) >= throttleMaxTrusted {
			delete(t.trusted, soonest)
		}
	}
	t.trusted[k] = now.Add(trustTTL)
}

// userAttempt is the attempt the older (host, user) methods stand for: user is
// the identity as given, and an account when it is not empty. Callers with
// nothing better, the sentinel's one shared password, pass "".
func userAttempt(host, user string) Attempt {
	return Attempt{Host: host, Ident: user, Account: user != ""}
}

// BlockedFor is Blocked for an attempt by host as user ("" for none).
func (t *AuthThrottle) BlockedFor(host, user string) time.Duration {
	return t.Blocked(userAttempt(host, user))
}

// Failed is Fail for an attempt by host as user ("" for none).
func (t *AuthThrottle) Failed(host, user string) { t.Fail(userAttempt(host, user)) }

// Succeeded is Succeed for an attempt by host as user ("" for none).
func (t *AuthThrottle) Succeeded(host, user string) { t.Succeed(userAttempt(host, user)) }

func (t *AuthThrottle) failedLocked(key throttleKey, free int, now time.Time) {
	rec := t.records[key]
	if rec == nil || now.Sub(rec.first) > throttleWindow {
		if rec == nil {
			t.makeRoomLocked(now)
		}
		rec = &failureRecord{first: now}
		t.records[key] = rec
	}
	rec.count++
	if over := rec.count - free; over > 0 {
		block := throttleMaxBlock
		if over < 7 { // 1 s, 2 s, 4 s ... up to the cap
			block = min(time.Second<<(over-1), throttleMaxBlock)
		}
		rec.blockedUntil = now.Add(block)
	}
}

// makeRoomLocked keeps the table under throttleMaxRecords. Expired records go
// first, then ones that are counting failures but not blocking anyone. A record
// that is blocking is only given up when nothing else is left, and then the one
// that would have stopped blocking soonest: evicting arbitrary records let a
// flood of source addresses (an IPv6 range) push live blocks out and so reset the
// throttle.
func (t *AuthThrottle) makeRoomLocked(now time.Time) {
	if len(t.records) < throttleMaxRecords {
		return
	}
	for k, r := range t.records {
		if now.Sub(r.first) > throttleWindow && !now.Before(r.blockedUntil) {
			delete(t.records, k)
		}
	}
	for k, r := range t.records {
		if len(t.records) < throttleMaxRecords {
			return
		}
		if !now.Before(r.blockedUntil) {
			delete(t.records, k)
		}
	}
	if len(t.records) < throttleMaxRecords {
		return
	}
	var soonest throttleKey
	var soonestAt time.Time
	first := true
	for k, r := range t.records {
		if first || r.blockedUntil.Before(soonestAt) {
			soonest, soonestAt, first = k, r.blockedUntil, false
		}
	}
	delete(t.records, soonest)
}

// PeerHost is the address part of the calling peer, "" when unknown.
func PeerHost(ctx context.Context) string {
	p, ok := peer.FromContext(ctx)
	if !ok || p.Addr == nil {
		return ""
	}
	if host, _, err := net.SplitHostPort(p.Addr.String()); err == nil {
		return host
	}
	return strings.TrimSpace(p.Addr.String())
}
