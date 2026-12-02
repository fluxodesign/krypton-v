package grpcguard

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

// --- connections are capped ------------------------------------------

func TestLimitListenerRefusesConnectionsOverTheCap(t *testing.T) {
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	lis := LimitListener(raw, 2)
	defer func(lis net.Listener) {
		assert.NoError(t, lis.Close())
	}(lis)

	accepted := make(chan net.Conn, 8)
	go func() {
		for {
			c, err := lis.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()

	dial := func() net.Conn {
		c, err := net.Dial("tcp", lis.Addr().String())
		require.NoError(t, err)
		return c
	}
	c1, c2 := dial(), dial()
	defer func(c1 net.Conn) {
		err := c1.Close()
		if err != nil {

		}
	}(c1)
	defer func(c2 net.Conn) {
		err := c2.Close()
		if err != nil {

		}
	}(c2)
	s1, s2 := <-accepted, <-accepted

	c3 := dial() // over the cap: the server closes it
	defer func(c3 net.Conn) {
		assert.NoError(t, c3.Close())
	}(c3)
	_ = c3.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err = c3.Read(make([]byte, 1))
	assert.Error(t, err, "a third connection must be closed, not held")
	var ne net.Error
	assert.False(t, errors.As(err, &ne) && ne.Timeout(), "closed promptly, not left to time out")

	// A slot frees when a connection closes.
	require.NoError(t, s1.Close())
	s2Closed := false
	for i := 0; i < 50 && !s2Closed; i++ {
		c4 := dial()
		select {
		case <-accepted:
			s2Closed = true
		case <-time.After(100 * time.Millisecond):
		}
		assert.NoError(t, c4.Close())
	}
	assert.True(t, s2Closed, "closing a connection must free its slot")
	_ = s2
}

// --- the options really apply to a live server --------------------------------------

func TestServerOptionsLimitTheSizeOfARequest(t *testing.T) {
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	srv := grpc.NewServer(ServerOptions(Limits{MaxConns: 10, MaxStreams: 10, MaxRecvSize: 1024, IdleTimeout: time.Minute})...)
	healthpb.RegisterHealthServer(srv, health.NewServer())
	go func() { _ = srv.Serve(LimitListener(raw, 10)) }()
	defer srv.Stop()

	conn, err := grpc.NewClient(raw.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	defer func(conn *grpc.ClientConn) {
		assert.NoError(t, conn.Close())
	}(conn)
	client := healthpb.NewHealthClient(conn)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	_, err = client.Check(ctx, &healthpb.HealthCheckRequest{})
	assert.NoError(t, err)
	_, err = client.Check(ctx, &healthpb.HealthCheckRequest{Service: strings.Repeat("s", 4096)})
	assert.Equal(t, codes.ResourceExhausted, status.Code(err), "a message over --grpc-max-recv-size is refused")
}

// --- a panic in a handler costs one call -------------------------------

func TestRecoverInterceptorsTurnAPanicIntoInternal(t *testing.T) {
	_, err := RecoverUnary()(context.Background(), nil, &grpc.UnaryServerInfo{FullMethod: "/x/y"},
		func(context.Context, any) (any, error) { panic("boom") })
	assert.Equal(t, codes.Internal, status.Code(err))
	assert.NotContains(t, err.Error(), "boom", "the panic text stays in the log")

	err = RecoverStream()(nil, &fakeServerStream{ctx: context.Background()}, &grpc.StreamServerInfo{FullMethod: "/x/y"},
		func(any, grpc.ServerStream) error { panic("boom") })
	assert.Equal(t, codes.Internal, status.Code(err))

	resp, err := RecoverUnary()(context.Background(), 1, &grpc.UnaryServerInfo{}, func(_ context.Context, req any) (any, error) { return req, nil })
	assert.NoError(t, err)
	assert.Equal(t, 1, resp)
}

// --- the unauthenticated health Watch is capped -------------------------

func TestHealthWatchStreamsAreCapped(t *testing.T) {
	intercept := HealthWatchLimit(3)
	info := &grpc.StreamServerInfo{FullMethod: HealthServicePrefix + "Watch"}
	release := make(chan struct{})
	var started sync.WaitGroup
	var wg sync.WaitGroup
	hold := func(any, grpc.ServerStream) error { started.Done(); <-release; return nil }

	for range 3 {
		started.Add(1)
		wg.Go(func() {
			assert.NoError(t, intercept(nil, &fakeServerStream{ctx: context.Background()}, info, hold))
		})
	}
	started.Wait()

	err := intercept(nil, &fakeServerStream{ctx: context.Background()}, info, hold)
	assert.Equal(t, codes.ResourceExhausted, status.Code(err), "a fourth watcher is refused")

	// Other methods are unaffected, including Check.
	assert.NoError(t, intercept(nil, &fakeServerStream{ctx: context.Background()},
		&grpc.StreamServerInfo{FullMethod: "/kryptonkv.v1.KryptonKV/GetAll"}, func(any, grpc.ServerStream) error { return nil }))

	close(release)
	wg.Wait()
	started.Add(1)
	assert.NoError(t, intercept(nil, &fakeServerStream{ctx: context.Background()}, info, hold), "and a slot frees when a watcher goes")
}

// --- a client that stops reading cannot hold a stream --------------------

type blockingSendStream struct {
	fakeServerStream
	block chan struct{}
}

func (b *blockingSendStream) SendMsg(any) error { <-b.block; return nil }

func TestSendStallEndsAStreamWhoseClientStoppedReading(t *testing.T) {
	ss := &blockingSendStream{ctx: context.Background(), block: make(chan struct{})}
	defer close(ss.block)

	released := make(chan error, 1)
	go func() {
		released <- SendStall(50*time.Millisecond)(nil, ss, &grpc.StreamServerInfo{IsServerStream: true},
			func(_ any, stream grpc.ServerStream) error {
				return stream.SendMsg("entry") // the client is not reading: this would block for ever
			})
	}()
	select {
	case err := <-released:
		assert.Equal(t, codes.DeadlineExceeded, status.Code(err), "the handler gets an error and returns, releasing its transaction and pool reference")
	case <-time.After(3 * time.Second):
		t.Fatal("a stream to a client that is not reading was held open")
	}
}

func TestSendStallLeavesAHealthyStreamAlone(t *testing.T) {
	sent := 0
	ss := &countingStream{ctx: context.Background(), sent: &sent}
	err := SendStall(time.Second)(nil, ss, &grpc.StreamServerInfo{IsServerStream: true},
		func(_ any, stream grpc.ServerStream) error {
			for i := range 1000 {
				if err := stream.SendMsg(i); err != nil {
					return err
				}
			}
			return nil
		})
	assert.NoError(t, err)
	assert.Equal(t, 1000, sent)

	// Not wrapped at all for a non-streaming call or with the limit off.
	plain := &fakeServerStream{ctx: context.Background()}
	_ = SendStall(0)(nil, plain, &grpc.StreamServerInfo{IsServerStream: true}, func(_ any, s grpc.ServerStream) error {
		assert.Same(t, grpc.ServerStream(plain), s)
		return nil
	})
}

type countingStream struct {
	fakeServerStream
	sent *int
}

func (c *countingStream) SendMsg(any) error { *c.sent++; return nil }

// --- password guessing is slowed ---------------------------------------

type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time { return c.t }

func throttleWithClock() (*AuthThrottle, *fakeClock) {
	c := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	th := NewAuthThrottle()
	th.now = c.now
	return th, c
}

func TestThrottleAllowsAFewFailuresThenBlocksWithGrowingDelay(t *testing.T) {
	th, clock := throttleWithClock()
	for i := range ThrottleFreeFailures {
		th.Failed("1.2.3.4", "")
		assert.Zero(t, th.BlockedFor("1.2.3.4", ""), "failure %d", i+1)
	}
	th.Failed("1.2.3.4", "")
	assert.Equal(t, time.Second, th.BlockedFor("1.2.3.4", ""))
	clock.t = clock.t.Add(1100 * time.Millisecond)
	assert.Zero(t, th.BlockedFor("1.2.3.4", ""))
	th.Failed("1.2.3.4", "")
	assert.Equal(t, 2*time.Second, th.BlockedFor("1.2.3.4", ""))
	for range 20 {
		th.Failed("1.2.3.4", "")
	}
	assert.Equal(t, throttleMaxBlock, th.BlockedFor("1.2.3.4", ""), "capped")
	assert.Zero(t, th.BlockedFor("5.6.7.8", ""), "per address")
}

func TestThrottleForgetsOnSuccessAndAfterTheWindow(t *testing.T) {
	th, clock := throttleWithClock()
	for range 8 {
		th.Failed("a", "")
	}
	require.NotZero(t, th.BlockedFor("a", ""))
	th.Succeeded("a", "")
	assert.Zero(t, th.BlockedFor("a", ""))

	for range ThrottleFreeFailures {
		th.Failed("b", "")
	}
	clock.t = clock.t.Add(throttleWindow + time.Second)
	th.Failed("b", "") // an old streak does not count against a new one
	assert.Zero(t, th.BlockedFor("b", ""))
}

func TestThrottleTableIsBounded(t *testing.T) {
	th, _ := throttleWithClock()
	for i := range throttleMaxRecords + 500 {
		th.Failed(strings.Repeat("h", 1)+time.Duration(i).String(), "")
	}
	assert.LessOrEqual(t, len(th.records), throttleMaxRecords, "many addresses must not grow the table without limit")
	var nilThrottle *AuthThrottle
	nilThrottle.Failed("x", "") // nil means no limiting
	assert.Zero(t, nilThrottle.BlockedFor("x", ""))
}

func TestManyAddressesShareThePerUserCap(t *testing.T) {
	th, _ := throttleWithClock()
	for i := range throttleUserFreeFailures + 1 {
		th.Failed(fmt.Sprintf("10.1.%d.%d", i/250, i%250), "admin")
	}
	assert.NotZero(t, th.BlockedFor("192.0.2.1", "admin"), "a fresh address is blocked from guessing at an over-attacked user")
	assert.Zero(t, th.BlockedFor("192.0.2.1", "other"))
}

func TestSuccessOnlyClearsTheSameUsersRecord(t *testing.T) {
	th, _ := throttleWithClock()
	for range 8 {
		th.Failed("a", "admin")
	}
	th.Succeeded("a", "other")
	assert.NotZero(t, th.BlockedFor("a", "admin"))
	th.Succeeded("a", "admin")
	assert.Zero(t, th.BlockedFor("a", "admin"))
}

// fakeServerStream is a grpc.ServerStream that only knows its context: the
// interceptors tested here never send or receive on it.
type fakeServerStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (f *fakeServerStream) Context() context.Context { return f.ctx }

// --- per-address cap and the authenticated-call deadline ---------------------

func acceptAll(t *testing.T, lis net.Listener) chan net.Conn {
	t.Helper()
	accepted := make(chan net.Conn, 16)
	go func() {
		for {
			c, err := lis.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	return accepted
}

func closedByPeer(c net.Conn, within time.Duration) bool {
	_ = c.SetReadDeadline(time.Now().Add(within))
	_, err := c.Read(make([]byte, 1))
	var ne net.Error
	return err != nil && !(errors.As(err, &ne) && ne.Timeout())
}

func TestOneAddressCannotTakeEverySlot(t *testing.T) {
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	lis := NewListener(raw, ConnLimits{MaxConns: 10, MaxPerIP: 2})
	defer func(lis net.Listener) {
		assert.NoError(t, lis.Close())
	}(lis)
	accepted := acceptAll(t, lis)

	var clients []net.Conn
	for range 3 {
		c, err := net.Dial("tcp", lis.Addr().String())
		require.NoError(t, err)
		defer func(c net.Conn) {
			assert.NoError(t, c.Close())
			if err != nil {

			}
		}(c)
		clients = append(clients, c)
	}
	s1, s2 := <-accepted, <-accepted
	assert.True(t, closedByPeer(clients[2], 2*time.Second), "a third connection from one address is closed")
	assert.False(t, closedByPeer(clients[0], 100*time.Millisecond), "the first two are not")

	// Closing one frees the address's slot (and the total slot) again.
	require.NoError(t, s1.Close())
	_ = s2
	var c4 net.Conn
	for range 50 {
		c4, err = net.Dial("tcp", lis.Addr().String())
		require.NoError(t, err)
		defer func(c4 net.Conn) {
			assert.NoError(t, c4.Close())
		}(c4)
		select {
		case <-accepted:
			return
		case <-time.After(100 * time.Millisecond):
		}
	}
	t.Fatal("closing a connection must free its per-address slot")
}

func TestAConnectionWithNoAuthenticatedCallIsClosed(t *testing.T) {
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	lis := NewListener(raw, ConnLimits{AuthWithin: 150 * time.Millisecond})
	defer func(lis net.Listener) {
		assert.NoError(t, lis.Close())
	}(lis)
	accepted := acceptAll(t, lis)

	quiet, err := net.Dial("tcp", lis.Addr().String())
	require.NoError(t, err)
	defer func(quiet net.Conn) {
		assert.NoError(t, quiet.Close())
	}(quiet)
	active, err := net.Dial("tcp", lis.Addr().String())
	require.NoError(t, err)
	defer func(active net.Conn) {
		assert.NoError(t, active.Close())
	}(active)
	sQuiet, sActive := <-accepted, <-accepted
	if sQuiet.RemoteAddr().String() != quiet.LocalAddr().String() {
		sQuiet, sActive = sActive, sQuiet
	}

	// What the server's auth check does for a call it accepted.
	MarkAuthenticated(peer.NewContext(context.Background(), &peer.Peer{Addr: sActive.RemoteAddr()}))

	assert.True(t, closedByPeer(quiet, 2*time.Second), "no accepted call in time: closed, so it cannot hold a slot by calling health")
	assert.False(t, closedByPeer(active, 400*time.Millisecond), "a connection that made one is left alone")
}

// With every limit zero the listener still tracks its connections, since what a connection has
// authenticated with is kept on them, and enforces nothing.
func TestListenerWithNoLimitsStillTracksConnectionsAndEnforcesNothing(t *testing.T) {
	a, _ := twoLiveConns(t) // built with ConnLimits{}
	TrustConn(a, "p")
	assert.True(t, ConnTrusts(a, "p"))

	raw, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	lis := NewListener(raw, ConnLimits{})
	defer func(lis net.Listener) {
		assert.NoError(t, lis.Close())
	}(lis)
	accepted := acceptAll(t, lis)
	var clients []net.Conn
	for range 50 {
		c, err := net.Dial("tcp", lis.Addr().String())
		require.NoError(t, err)
		defer func(c net.Conn) {
			assert.NoError(t, c.Close())
		}(c)
		clients = append(clients, c)
	}
	for range clients {
		<-accepted
	}
	for _, c := range clients {
		assert.False(t, closedByPeer(c, 5*time.Millisecond), "no connection cap, no per-address cap, no auth timeout")
	}
}

// slowSendStream takes d to accept each message: a client reading just inside the
// per-message limit.
type slowSendStream struct {
	fakeServerStream
	d time.Duration
}

func (s *slowSendStream) SendMsg(any) error { time.Sleep(s.d); return nil }

func TestSendStallEndsAClientThatReadsJustInsideTheLimitForEver(t *testing.T) {
	ss := &slowSendStream{ctx: context.Background(), d: 40 * time.Millisecond}
	sent := 0
	err := SendStall(50*time.Millisecond)(nil, ss, &grpc.StreamServerInfo{IsServerStream: true},
		func(_ any, stream grpc.ServerStream) error {
			for sent = range 100 { // 100 x 40 ms would be 4 s
				if err := stream.SendMsg(sent); err != nil {
					return err
				}
			}
			return nil
		})
	assert.Equal(t, codes.DeadlineExceeded, status.Code(err), "each send was in time, but the total blocked time is bounded too")
	assert.Less(t, sent, 20, "and it was ended after about sendBudgetFactor x the limit (500 ms), not left to run")
}

func TestAFloodOfAddressesDoesNotEvictLiveBlocks(t *testing.T) {
	th, _ := throttleWithClock()
	for range 8 {
		th.Failed("victim", "")
	}
	require.NotZero(t, th.BlockedFor("victim", ""))

	for i := range 3 * throttleMaxRecords {
		th.Failed(fmt.Sprintf("flood-%d", i), "")
	}
	assert.LessOrEqual(t, len(th.records), throttleMaxRecords)
	assert.NotZero(t, th.BlockedFor("victim", ""), "many source addresses must not be able to reset a block that is in force")
}

func TestWhenEveryRecordIsABlockTheOneEndingSoonestGoes(t *testing.T) {
	th, clock := throttleWithClock()
	for i := range throttleMaxRecords - 1 {
		th.records[throttleKey{scope: scopeHost, host: fmt.Sprintf("h%d", i)}] = &failureRecord{
			count: 99, first: clock.t, blockedUntil: clock.t.Add(time.Hour),
		}
	}
	th.records[throttleKey{scope: scopeHost, host: "soon"}] = &failureRecord{count: 99, first: clock.t, blockedUntil: clock.t.Add(time.Second)}
	th.Failed("newcomer", "")
	_, kept := th.records[throttleKey{scope: scopeHost, host: "soon"}]
	assert.False(t, kept, "the block with the least time left was the one given up")
	assert.LessOrEqual(t, len(th.records), throttleMaxRecords+1)
}

// --- headers are bounded before anything is authenticated ---

// h2Frame is one HTTP/2 frame: 3-byte length, type, flags, 4-byte stream id.
func h2Frame(typ, flags byte, stream uint32, payload []byte) []byte {
	n := len(payload)
	hdr := []byte{byte(n >> 16), byte(n >> 8), byte(n), typ, flags, byte(stream >> 24), byte(stream >> 16), byte(stream >> 8), byte(stream)}
	return append(hdr, payload...)
}

// hpackInt is an HPACK integer with an n-bit prefix, the high bits of first set.
func hpackInt(first byte, prefix uint, v int) []byte {
	maxVal := 1<<prefix - 1
	if v < maxVal {
		return []byte{first | byte(v)}
	}
	out := []byte{first | byte(maxVal)}
	for v -= maxVal; v >= 128; v >>= 7 {
		out = append(out, byte(v&0x7f)|0x80)
	}
	return append(out, byte(v))
}

const h2Preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

// startGuardedHealthServer is a live gRPC server with ServerOptions applied.
func startGuardedHealthServer(t *testing.T) string {
	t.Helper()
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	srv := grpc.NewServer(ServerOptions(Limits{MaxConns: 10, MaxStreams: 10, MaxRecvSize: 1 << 20, IdleTimeout: time.Minute})...)
	healthpb.RegisterHealthServer(srv, health.NewServer())
	go func() { _ = srv.Serve(LimitListener(raw, 10)) }()
	t.Cleanup(srv.Stop)
	return raw.Addr().String()
}

// A HEADERS frame announcing a huge header value, never finished with
// END_HEADERS, was buffered up to grpc-go's 16 MiB default before any
// authentication ran. The server must end the connection once it is clear the
// header list cannot fit, long before it has taken the whole thing.
func TestAnOversizedHeaderIsRefusedWithoutBufferingIt(t *testing.T) {
	addr := startGuardedHealthServer(t)
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	require.NoError(t, err)
	defer func(conn net.Conn) {
		assert.NoError(t, conn.Close())
	}(conn)

	const announced = 1 << 20 // a 1 MiB header value, far over any sensible credential
	block := []byte{0x83, 0x86, 0x00}
	block = append(block, hpackInt(0, 7, len("x-big"))...)
	block = append(block, "x-big"...)
	block = append(block, hpackInt(0, 7, announced)...)
	filler := func(n int) []byte { return []byte(strings.Repeat("a", n)) }

	_, err = conn.Write(append([]byte(h2Preface), h2Frame(0x4, 0, 0, nil)...)) // preface, empty SETTINGS
	require.NoError(t, err)
	first := append(block, filler(16384-len(block))...)
	_, err = conn.Write(h2Frame(0x1, 0, 1, first)) // HEADERS, no END_HEADERS

	closed := make(chan struct{})
	go func() { // anything the server says, until it hangs up
		defer close(closed)
		buf := make([]byte, 4096)
		for {
			if _, err := conn.Read(buf); err != nil {
				return
			}
		}
	}()
	// Keep feeding CONTINUATION frames, as an attacker holding the buffer open
	// would, but only as long as the server lets us: at most 4 MiB.
	sent := len(first)
	for err == nil && sent < 4<<20 {
		select {
		case <-closed:
			err = net.ErrClosed
		default:
			_, err = conn.Write(h2Frame(0x9, 0, 1, filler(16384)))
			sent += 16384
		}
	}
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Fatalf("the server was still reading a header it announced as %d bytes after taking %d", announced, sent)
	}
	assert.Less(t, sent, 1<<20, "it must hang up before taking the whole announced value")
}

func TestOrdinaryCallsAndModestMetadataStillWork(t *testing.T) {
	addr := startGuardedHealthServer(t)
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	defer func(conn *grpc.ClientConn) {
		assert.NoError(t, conn.Close())
		if err != nil {

		}
	}(conn)
	client := healthpb.NewHealthClient(conn)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err = client.Check(ctx, &healthpb.HealthCheckRequest{})
	require.NoError(t, err)

	// A password, a trace id and a few more headers: kilobytes at the very most.
	md := metadata.Pairs(
		"authorization", strings.Repeat("p", 512),
		"x-trace-id", strings.Repeat("t", 256),
		"x-request-id", strings.Repeat("r", 256),
	)
	_, err = client.Check(metadata.NewOutgoingContext(ctx, md), &healthpb.HealthCheckRequest{})
	assert.NoError(t, err)

	xBig := metadata.Pairs("x-big", strings.Repeat("b", 64<<10))
	_, err = client.Check(metadata.NewOutgoingContext(ctx, xBig), &healthpb.HealthCheckRequest{})
	assert.Error(t, err, "a 64 KiB header is not a credential")
}

// --- the throttle cannot be sidestepped by rotating addresses ---------------

func throttleAt(t *testing.T) *AuthThrottle {
	t.Helper()
	th := NewAuthThrottle()
	now := time.Unix(1_700_000_000, 0)
	th.SetClock(func() time.Time { return now })
	return th
}

func TestNormalizeHostGroupsIPv6ByItsSlash64(t *testing.T) {
	assert.Equal(t, "2001:db8:1:2::/64", NormalizeHost("2001:db8:1:2:aaaa:bbbb:cccc:dddd"))
	assert.Equal(t, NormalizeHost("2001:db8:1:2::1"), NormalizeHost("2001:db8:1:2:ffff:ffff:ffff:ffff"))
	assert.NotEqual(t, NormalizeHost("2001:db8:1:2::1"), NormalizeHost("2001:db8:1:3::1"), "another /64 is another customer")
	assert.Equal(t, "2001:db8:1:2::/64", NormalizeHost("2001:db8:1:2::1%eth0"), "a zone is not part of the address")
	assert.Equal(t, "10.0.0.1", NormalizeHost("::ffff:10.0.0.1"), "an IPv4-mapped address is its IPv4 address")
	assert.Equal(t, "10.0.0.1", NormalizeHost("10.0.0.1"))
	assert.Equal(t, "not-an-ip", NormalizeHost("not-an-ip"), "anything else is counted as it is")
	assert.Equal(t, "", NormalizeHost(""))
}

func TestAddressesInOneSlash64ShareTheAddressCount(t *testing.T) {
	th := throttleAt(t)
	for i := range ThrottleHostFreeFailures + 1 {
		// An address per guess, all in one /64: 5,000 of these once got 25,000 guesses.
		th.Failed(fmt.Sprintf("2001:db8:1:2:%x::1", i+1), fmt.Sprintf("guess-%d", i))
	}
	assert.Positive(t, th.BlockedFor("2001:db8:1:2:ffff::9", "another"), "the whole /64 is over its limit")
	assert.Zero(t, th.BlockedFor("2001:db8:1:3::1", "another"), "a neighbouring /64 is not")
	assert.Zero(t, th.BlockedFor("10.0.0.1", "another"))
}

func TestAMappedAddressCountsAsItsIPv4Address(t *testing.T) {
	th := throttleAt(t)
	for i := 0; i <= ThrottleFreeFailures+1; i++ {
		th.Failed("::ffff:10.0.0.1", "u")
	}
	assert.Positive(t, th.BlockedFor("10.0.0.1", "u"), "the dual-stack spelling is not a second address")
}

func TestAGlobalFailureRateBoundsGuessingFromAnyNumberOfAddresses(t *testing.T) {
	th := throttleAt(t)
	attempt := func(i int) Attempt {
		return th.PasswordAttempt(fmt.Sprintf("10.%d.%d.%d", i/65536, (i/256)%256, i%256), fmt.Sprintf("guess-%d", i))
	}

	// One failure each from as many addresses: no address, pair or account is over any limit of its own.
	for i := range ThrottleGlobalFreeFailures {
		require.Zero(t, th.Blocked(attempt(i)), "below the global limit nobody is blocked (attempt %d)", i)
		th.Fail(attempt(i))
	}
	require.Zero(t, th.Blocked(attempt(ThrottleGlobalFreeFailures)), "the limit itself is still allowed")
	th.Fail(attempt(ThrottleGlobalFreeFailures))
	assert.Positive(t, th.Blocked(attempt(ThrottleGlobalFreeFailures+1)), "past it everyone is refused, an address never seen before included")
	assert.Positive(t, th.Blocked(th.PasswordAttempt("192.0.2.1", "the-right-one")), "a right password is not let through: it cannot be told from a guess")
}

// --- who is let past a block -----------------
//
// Let a credential that had worked at an address past the blocks at that address.
// An address is shared by everyone behind it, so that was a guessing oracle for them, and the
// round-10 fix for the oracle was a lockout (a guesser at one request a second refused every
// trusted client at the address for 64% of the time). What is let past a block now is what a
// guesser cannot share: a client certificate's credential, and a connection's own.

func certClient(n string) string { return CertIdentityPrefix + n }

func TestACertificatesCredentialsSurviveASprayOfWrongGuesses(t *testing.T) {
	th := NewAuthThrottle()
	now := time.Unix(1_700_000_000, 0)
	th.SetClock(func() time.Time { return now })

	good := func(who string) Attempt { return th.WithCredential(th.AccountAttempt(who, "admin"), "right") }
	th.Succeed(good(certClient("a")))

	// 10 failures a second for a minute from 12 addresses, each a different wrong password.
	for i := range ThrottleGlobalFreeFailures + 100 {
		th.Fail(th.WithCredential(th.AccountAttempt(fmt.Sprintf("198.51.100.%d", i%12), "admin"), fmt.Sprintf("guess-%d", i)))
	}
	require.Positive(t, th.Blocked(th.AccountAttempt("192.0.2.77", "admin")), "the shared scopes are blocking")
	require.Positive(t, th.Blocked(good(certClient("b"))),
		"a credential that never worked for that certificate is not let through, however right it is")

	assert.Zero(t, th.Blocked(good(certClient("a"))), "the certificate's client is not locked out by strangers")
	assert.Positive(t, th.Blocked(th.WithCredential(th.AccountAttempt(certClient("a"), "admin"), "guess")),
		"a guess under the same certificate is not let through")
}

// The failure this round fixed. One guesser at an address, one wrong password a second for ten
// minutes, against a client that has the address in common and a certificate of its own: the
// client was refused 64% of the time, and 98% at 20 guesses a second.
func TestAGuesserAtTheSameAddressCannotLockOutACertificatesClient(t *testing.T) {
	for _, mode := range []string{"accounts", "one password"} {
		t.Run(mode, func(t *testing.T) {
			th := NewAuthThrottle()
			now := time.Unix(1_700_000_000, 0)
			th.SetClock(func() time.Time { return now })
			attempt := func(who, user, pw string) Attempt {
				if mode == "accounts" {
					return th.WithCredential(th.AccountAttempt(who, user), pw)
				}
				return th.WithCredential(th.PasswordAttempt(who, pw), pw)
			}
			client := func() Attempt { return attempt(certClient("c"), "alice", "right") }
			th.Succeed(client())

			refused, guessesRefused := 0, 0
			for s := range 600 {
				g := attempt("192.0.2.1", "alice", fmt.Sprintf("guess-%d", s)) // the same address, and alice's name
				if th.Blocked(g) > 0 {
					guessesRefused++
				} else {
					th.Fail(g)
				}
				if th.Blocked(client()) > 0 {
					refused++
				}
				now = now.Add(time.Second)
			}
			assert.Zero(t, refused, "the client with the certificate was never refused")
			assert.Positive(t, guessesRefused, "and the guesser was")
		})
	}
}

// An address is never trusted: nothing is let past a block on the strength of where a call came
// from, so a refused attempt is never an answer to a guess.
func TestAnAddressIsNeverTrustedSoABlockIsNotAnOracle(t *testing.T) {
	th := throttleAt(t)
	att := func(pw string) Attempt { return th.WithCredential(th.AccountAttempt("192.0.2.1", "alice"), pw) }
	th.Succeed(att("s3cret")) // the legitimate client logs in from the address
	th.mu.Lock()
	trusted := len(th.trusted)
	th.mu.Unlock()
	assert.Zero(t, trusted, "no trust was recorded for an address")

	for i := range ThrottleFreeFailures + 2 { // the attacker, at the same address, trips the block
		th.Fail(att(fmt.Sprintf("g%d", i)))
	}
	reached := 0
	for i := range 100_000 {
		pw := fmt.Sprintf("guess-%d", i)
		if i == 50_000 {
			pw = "s3cret"
		}
		if th.Blocked(att(pw)) == 0 {
			reached++
		}
	}
	assert.Zero(t, reached, "of 100,000 guesses sent while blocked, the right one included, none got through, so none was told apart")
}

// With accounts the pair record is (client, claimed username), shared by everyone behind an
// address who uses the name: wrong passwords for "alice" refused alice's own client.
// A certificate's client has a pair record of its own, and a connection's own
// credential is past it.
func TestOthersWrongPasswordsForAnAccountDoNotRefuseACertificatesClient(t *testing.T) {
	th := throttleAt(t)
	att := th.WithCredential(th.AccountAttempt(certClient("alice-laptop"), "alice"), "right")
	th.Succeed(att)
	for i := range ThrottleFreeFailures + 3 { // someone at an address, guessing alice's password
		th.Fail(th.WithCredential(th.AccountAttempt("192.0.2.1", "alice"), fmt.Sprintf("guess%d", i)))
	}
	require.Positive(t, th.Blocked(th.WithCredential(th.AccountAttempt("192.0.2.1", "alice"), "guess")), "their pair is blocking")
	assert.Zero(t, th.Blocked(att), "and the certificate's client is not refused")
}

// A holder of the same certificate is, at the TLS layer, the same client, and what a holder can
// guess is held to the pair limit: trust does not take it past its own pair.
func TestACertificatesTrustDoesNotTakeAHolderPastItsOwnPairLimit(t *testing.T) {
	th := throttleAt(t)
	who := certClient("shared")
	att := th.WithCredential(th.AccountAttempt(who, "alice"), "right")
	th.Succeed(att)
	require.Zero(t, th.Blocked(att))

	for i := range ThrottleFreeFailures + 2 {
		th.Fail(th.WithCredential(th.AccountAttempt(who, "alice"), fmt.Sprintf("guess%d", i)))
	}
	assert.Positive(t, th.Blocked(th.WithCredential(th.AccountAttempt(who, "alice"), "another-guess")), "a wrong guess is refused")
	th.Succeed(att) // clears the pair, as a real login would; trust remains
	for i := range ThrottleFreeFailures + 2 {
		th.Fail(th.WithCredential(th.AccountAttempt(who, "alice"), fmt.Sprintf("again%d", i)))
	}
	assert.Positive(t, th.Blocked(th.WithCredential(th.AccountAttempt(who, "alice"), "right-but-new")), "an untrusted credential is refused")
	th.Fail(att)
	assert.Positive(t, th.Blocked(att), "the trusted one too, while the pair blocks: refused and wrong are told apart by nothing")
}

// What a connection has authenticated with is let past every scope, on that connection.
func TestAConnectionsOwnCredentialIsLetPastEveryScope(t *testing.T) {
	th := throttleAt(t)
	mk := func() Attempt { return th.WithCredential(th.AccountAttempt("192.0.2.1", "alice"), "right") }
	for i := range ThrottleGlobalFreeFailures + 50 { // pair, address, account and global all blocking
		th.Fail(th.WithCredential(th.AccountAttempt(fmt.Sprintf("10.0.%d.%d", i/256, i%256), "alice"), fmt.Sprintf("g%d", i)))
		th.Fail(th.WithCredential(th.AccountAttempt("192.0.2.1", "alice"), fmt.Sprintf("h%d", i)))
	}
	require.Positive(t, th.Blocked(mk()), "everything is blocking")

	att := mk()
	att.ConnTrusted = true
	assert.Zero(t, th.Blocked(att), "the connection that authenticated with it is not refused")
	assert.Positive(t, th.Blocked(th.WithCredential(th.AccountAttempt("192.0.2.1", "alice"), "other")), "a credential it has not is")
}

func TestACertificatesCredentialThatFailsLosesItsTrust(t *testing.T) {
	th := NewAuthThrottle()
	now := time.Unix(1_700_000_000, 0)
	th.SetClock(func() time.Time { return now })
	att := th.WithCredential(th.PasswordAttempt(certClient("x"), "old"), "old")
	th.Succeed(att)
	for i := range ThrottleGlobalFreeFailures + 10 {
		th.Fail(th.PasswordAttempt(fmt.Sprintf("10.0.%d.%d", i/256, i%256), fmt.Sprintf("g%d", i)))
	}
	require.Zero(t, th.Blocked(att), "trusted")
	th.Fail(att) // the password was rotated
	assert.Positive(t, th.Blocked(att), "no longer trusted")
}

func TestACertificatesTrustExpiresAndIsBounded(t *testing.T) {
	th := NewAuthThrottle()
	now := time.Unix(1_700_000_000, 0)
	th.SetClock(func() time.Time { return now })
	att := th.WithCredential(th.PasswordAttempt(certClient("x"), "pw"), "pw")
	th.Succeed(att)
	for i := range ThrottleGlobalFreeFailures + 10 {
		th.Fail(th.PasswordAttempt(fmt.Sprintf("10.0.%d.%d", i/256, i%256), fmt.Sprintf("g%d", i)))
	}
	require.Zero(t, th.Blocked(att))
	now = now.Add(trustTTL + time.Second)
	// The failures are older than their window by now, so renew them.
	for i := range ThrottleGlobalFreeFailures + 10 {
		th.Fail(th.PasswordAttempt(fmt.Sprintf("10.1.%d.%d", i/256, i%256), fmt.Sprintf("h%d", i)))
	}
	assert.Positive(t, th.Blocked(att), "trust lapses an hour after the last success")

	for i := range throttleMaxTrusted + 500 {
		th.Succeed(th.WithCredential(th.PasswordAttempt(certClient(fmt.Sprintf("c%d", i)), "pw"), "pw"))
	}
	th.mu.Lock()
	n := len(th.trusted)
	th.mu.Unlock()
	assert.LessOrEqual(t, n, throttleMaxTrusted)
}

func TestTheGlobalBlockEndsWhenTheWindowDoes(t *testing.T) {
	th := NewAuthThrottle()
	now := time.Unix(1_700_000_000, 0)
	th.SetClock(func() time.Time { return now })
	for i := 0; i <= ThrottleGlobalFreeFailures+10; i++ {
		th.Fail(th.PasswordAttempt(fmt.Sprintf("10.0.%d.%d", i/256, i%256), fmt.Sprintf("g%d", i)))
	}
	require.Positive(t, th.Blocked(th.PasswordAttempt("192.0.2.1", "x")))
	now = now.Add(throttleMaxBlock + throttleWindow)
	assert.Zero(t, th.Blocked(th.PasswordAttempt("192.0.2.1", "x")), "an outage that lasts only as long as the attack")
}

// --- what an attempt presents is its identity -------------------------

func TestIdentitiesAreSaltedHashesThatDifferPerCredential(t *testing.T) {
	th := NewAuthThrottle()
	a, b := th.PasswordAttempt("h", "one"), th.PasswordAttempt("h", "two")
	assert.NotEqual(t, a.Ident, b.Ident)
	assert.Equal(t, a.Ident, th.PasswordAttempt("other-host", "one").Ident, "the identity is the credential, not the address")
	assert.NotContains(t, a.Ident, "one", "nothing in the table gives the password away")
	assert.NotEqual(t, th.PasswordAttempt("h", "x").Ident, th.AccountAttempt("h", "x").Ident, "a password and a username that read alike are different things")
	assert.NotEqual(t, a.Ident, NewAuthThrottle().PasswordAttempt("h", "one").Ident, "salted per throttle")
	assert.True(t, th.AccountAttempt("h", "bob").Account)
	assert.False(t, a.Account)

	var nilThrottle *AuthThrottle
	assert.Zero(t, nilThrottle.Blocked(nilThrottle.PasswordAttempt("h", "p")), "no throttle, no limiting")
	nilThrottle.Fail(nilThrottle.AccountAttempt("h", "u"))
	nilThrottle.Succeed(nilThrottle.AccountAttempt("h", "u"))
}

func TestFailuresWithOnePasswordDoNotBlockAnother(t *testing.T) {
	th := throttleAt(t)
	stale, right := th.PasswordAttempt("10.0.0.1", "stale"), th.PasswordAttempt("10.0.0.1", "right")
	for range ThrottleFreeFailures + 3 {
		th.Fail(stale)
	}
	assert.Positive(t, th.Blocked(stale))
	assert.Zero(t, th.Blocked(right))
	th.Succeed(right)
	assert.Positive(t, th.Blocked(stale), "and a success does not clear another identity's count")
}

func TestEveryClaimedNameGetsAnAccountRecord(t *testing.T) {
	th := throttleAt(t)
	for i := range throttleUserFreeFailures + 1 {
		th.Fail(th.AccountAttempt(fmt.Sprintf("10.0.%d.%d", i/256, i%256), "ghost"))
	}
	assert.Positive(t, th.Blocked(th.AccountAttempt("10.9.9.9", "ghost")), "an invented name is capped across addresses like a real one")
	assert.Zero(t, th.Blocked(th.AccountAttempt("10.9.9.9", "someone-else")))
}

// --- the health Watch cap is per address as well as global ---------

func peerCtx(host string) context.Context {
	return peer.NewContext(context.Background(), &peer.Peer{Addr: &net.TCPAddr{IP: net.ParseIP(host), Port: 40000}})
}

func TestHealthWatchStreamsAreCappedPerAddress(t *testing.T) {
	intercept := HealthWatchLimit(32)
	info := &grpc.StreamServerInfo{FullMethod: HealthServicePrefix + "Watch"}
	release := make(chan struct{})
	var started, wg sync.WaitGroup
	hold := func(any, grpc.ServerStream) error { started.Done(); <-release; return nil }
	watch := func(host string) error {
		return intercept(nil, &fakeServerStream{ctx: peerCtx(host)}, info, hold)
	}
	open := func(host string, n int) {
		for range n {
			started.Add(1)
			wg.Go(func() {
				assert.NoError(t, watch(host))
			})
		}
		started.Wait()
	}

	open("10.0.0.1", MaxHealthWatchStreamsPerHost)
	err := watch("10.0.0.1")
	assert.Equal(t, codes.ResourceExhausted, status.Code(err), "one address cannot take more than its share")
	assert.Contains(t, err.Error(), "address")

	// ...which leaves the rest for everyone else.
	open("10.0.0.2", 1)
	open("2001:db8:1:2::1", 1)
	assert.Equal(t, codes.ResourceExhausted, status.Code(watch("10.0.0.1")))

	// An IPv6 client is its /64, not an address per watcher; an IPv4-mapped
	// address is its IPv4 address.
	open("2001:db8:1:2::2", MaxHealthWatchStreamsPerHost-1)
	assert.Equal(t, codes.ResourceExhausted, status.Code(watch("2001:db8:1:2:ffff::9")))
	assert.Equal(t, codes.ResourceExhausted, status.Code(watch("::ffff:10.0.0.1")))

	// The total still holds: 4 + 1 + 4 = 9 so far, and more addresses fill it to 32.
	for i := 3; i < 8; i++ {
		open("10.0.0."+string(rune('0'+i)), 4) // 29 in all
	}
	open("10.0.0.8", 3)
	assert.Equal(t, codes.ResourceExhausted, status.Code(watch("10.9.9.9")), "the global cap still applies")

	close(release)
	wg.Wait()
	started.Add(1)
	assert.NoError(t, watch("10.0.0.1"), "an address's slots are freed when its watchers go")
}

func TestHealthWatchPerAddressCapNeverExceedsTheTotal(t *testing.T) {
	intercept := HealthWatchLimit(2)
	info := &grpc.StreamServerInfo{FullMethod: HealthServicePrefix + "Watch"}
	release := make(chan struct{})
	var started, wg sync.WaitGroup
	hold := func(any, grpc.ServerStream) error { started.Done(); <-release; return nil }
	for range 2 {
		started.Add(1)
		wg.Go(func() {
			assert.NoError(t, intercept(nil, &fakeServerStream{ctx: peerCtx("10.0.0.1")}, info, hold))
		})
	}
	started.Wait()
	err := intercept(nil, &fakeServerStream{ctx: peerCtx("10.0.0.2")}, info, hold)
	assert.Equal(t, codes.ResourceExhausted, status.Code(err))
	close(release)
	wg.Wait()
}

// The global cap is far past what a handful of addresses can fill.
func TestHealthWatchGlobalCapNeedsManyAddresses(t *testing.T) {
	assert.GreaterOrEqual(t, MaxHealthWatchStreams, 64*MaxHealthWatchStreamsPerHost, "eight addresses filled the old cap of 32")
}

// fakeAddrListener hands out in-memory connections that claim to come from the
// given addresses.
type fakeAddrListener struct {
	addrs []string
	i     int
}

type fakeAddrConn struct {
	net.Conn
	addr net.Addr
}

func (c fakeAddrConn) RemoteAddr() net.Addr { return c.addr }

func (l *fakeAddrListener) Accept() (net.Conn, error) {
	if l.i >= len(l.addrs) {
		return nil, net.ErrClosed
	}
	a, _ := net.Pipe()
	addr := &net.TCPAddr{IP: net.ParseIP(l.addrs[l.i]), Port: 40000 + l.i}
	l.i++
	return fakeAddrConn{Conn: a, addr: addr}, nil
}
func (l *fakeAddrListener) Close() error   { return nil }
func (l *fakeAddrListener) Addr() net.Addr { return &net.TCPAddr{} }

// The per-address connection cap counts a /64 as one address, as the throttle does.
func TestPerAddressConnectionCapCountsAnIPv6BlockOnce(t *testing.T) {
	var addrs []string
	for i := 1; i <= 6; i++ {
		addrs = append(addrs, fmt.Sprintf("2001:db8:1:2:%x::1", i)) // six addresses, one /64
	}
	addrs = append(addrs, "2001:db8:1:3::1") // a neighbouring /64
	lis := NewListener(&fakeAddrListener{addrs: addrs}, ConnLimits{MaxConns: 100, MaxPerIP: 2})

	var accepted []net.Conn
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := lis.Accept()
			if err != nil {
				return
			}
			accepted = append(accepted, c)
		}
	}()
	<-done
	assert.Len(t, accepted, 3, "two from the first /64 and one from the next: the rest of the block is refused")
}

// Shutdown ends the health Watches that would hold GracefulStop.
func TestEndHealthWatchesEndsOpenAndLaterStreams(t *testing.T) {
	t.Cleanup(func() { // the signal is process-wide: put it back for any test after this one
		healthWatchesEnd = make(chan struct{})
		healthWatchesOnce = sync.Once{}
	})
	intercept := HealthWatchLimit(MaxHealthWatchStreams)
	info := &grpc.StreamServerInfo{FullMethod: HealthServicePrefix + "Watch"}
	watch := func(host string) <-chan error {
		out := make(chan error, 1)
		started := make(chan struct{})
		go func() {
			out <- intercept(nil, &fakeServerStream{ctx: peerCtx(host)}, info, func(_ any, ss grpc.ServerStream) error {
				close(started)
				<-ss.Context().Done() // what the health service's Watch does
				return status.Error(codes.Canceled, "stream ended")
			})
		}()
		<-started
		return out
	}

	open := watch("10.0.0.1")
	select {
	case <-open:
		t.Fatal("a Watch ended on its own")
	case <-time.After(50 * time.Millisecond):
	}
	EndHealthWatches()
	EndHealthWatches() // idempotent
	select {
	case err := <-open:
		assert.Equal(t, codes.Canceled, status.Code(err))
	case <-time.After(2 * time.Second):
		t.Fatal("an open Watch outlived EndHealthWatches")
	}
	select {
	case <-watch("10.0.0.2"):
	case <-time.After(2 * time.Second):
		t.Fatal("a Watch opened after it was not ended")
	}
}

// --- what a connection has authenticated with ---------------------

// twoLiveConns returns the contexts of calls arriving on two connections of one listener.
func twoLiveConns(t *testing.T) (ctxA, ctxB context.Context) {
	t.Helper()
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	lis := NewListener(raw, ConnLimits{})
	t.Cleanup(func() { _ = lis.Close() })
	accepted := acceptAll(t, lis)
	for range 2 {
		c, err := net.Dial("tcp", lis.Addr().String())
		require.NoError(t, err)
		t.Cleanup(func() { _ = c.Close() })
	}
	s1, s2 := <-accepted, <-accepted
	return peer.NewContext(context.Background(), &peer.Peer{Addr: s1.RemoteAddr()}),
		peer.NewContext(context.Background(), &peer.Peer{Addr: s2.RemoteAddr()})
}

func TestAConnectionTrustsOnlyTheCredentialsItAuthenticatedWith(t *testing.T) {
	a, b := twoLiveConns(t)

	assert.False(t, ConnTrusts(a, "proof-1"), "nothing yet")
	TrustConn(a, "proof-1")
	assert.True(t, ConnTrusts(a, "proof-1"))
	assert.False(t, ConnTrusts(a, "proof-2"), "only that credential")
	assert.False(t, ConnTrusts(b, "proof-1"), "and only on that connection: another is not helped by it")

	TrustConn(a, "")
	assert.False(t, ConnTrusts(a, ""), "an empty proof is never trusted")

	ForgetConn(a, "proof-1") // the password was rotated
	assert.False(t, ConnTrusts(a, "proof-1"))

	// A context that is not from one of the listener's connections trusts nothing.
	other := peer.NewContext(context.Background(), &peer.Peer{Addr: &net.TCPAddr{IP: net.ParseIP("203.0.113.9"), Port: 4444}})
	TrustConn(other, "proof-1")
	assert.False(t, ConnTrusts(other, "proof-1"))
	assert.False(t, ConnTrusts(context.Background(), "proof-1"))
}

func TestAConnectionRemembersAFewCredentialsAndNoMore(t *testing.T) {
	a, _ := twoLiveConns(t)
	for i := range maxConnTrusted + 20 {
		TrustConn(a, fmt.Sprintf("proof-%d", i))
	}
	remembered := 0
	for i := range maxConnTrusted + 20 {
		if ConnTrusts(a, fmt.Sprintf("proof-%d", i)) {
			remembered++
		}
	}
	assert.Equal(t, maxConnTrusted, remembered, "a connection that cycles through credentials does not grow without bound")
}

func selfSigned(t *testing.T, name string) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}

// A client is its verified certificate when it has one and its address when not; a certificate
// that was only presented, not verified, is no identity.
func TestAClientIsItsVerifiedCertificateElseItsAddress(t *testing.T) {
	leaf, other := selfSigned(t, "client"), selfSigned(t, "client") // same name: the subject is not the identity
	addr := &net.TCPAddr{IP: net.ParseIP("192.0.2.5"), Port: 1234}
	ctx := func(info credentials.AuthInfo) context.Context {
		return peer.NewContext(context.Background(), &peer.Peer{Addr: addr, AuthInfo: info})
	}
	verified := func(c *x509.Certificate) credentials.AuthInfo {
		return credentials.TLSInfo{State: tls.ConnectionState{PeerCertificates: []*x509.Certificate{c}, VerifiedChains: [][]*x509.Certificate{{c}}}}
	}

	id := ClientIdentity(ctx(verified(leaf)))
	assert.True(t, strings.HasPrefix(id, CertIdentityPrefix))
	assert.Equal(t, id, ClientIdentity(ctx(verified(leaf))), "stable")
	assert.NotEqual(t, id, ClientIdentity(ctx(verified(other))), "a different certificate is a different client, whatever its subject")

	presentedOnly := credentials.TLSInfo{State: tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}}}
	assert.Equal(t, "192.0.2.5", ClientIdentity(ctx(presentedOnly)), "a certificate no one verified is no identity")
	assert.Equal(t, "192.0.2.5", ClientIdentity(ctx(credentials.TLSInfo{})), "TLS with no client certificate: the address")
	assert.Equal(t, "192.0.2.5", ClientIdentity(ctx(nil)), "no TLS: the address")
	assert.Empty(t, ClientIdentity(context.Background()))

	assert.False(t, isCertIdentity(NormalizeHost("192.0.2.5")))
	assert.True(t, isCertIdentity(NormalizeHost(id)), "NormalizeHost leaves it as it is")
	assert.Equal(t, "fallback", ConnIdentity(&net.TCPConn{}, "fallback"), "a connection that is not TLS")
}

// --- an exemption belongs to something strangers do not share, but callers may ---

// Apps that share one client certificate, with different passwords: one of them, which lacks another's
// password, trips the certificate's own address count with invented usernames, and then guesses. A
// refused attempt is never looked at, so the only guess that was not refused was the right one, which
// the certificate's trust let past. The pair limit did not bound it: refused guesses are not counted.
func TestAHolderOfASharedCertificateCannotUseABlockAsAnOracle(t *testing.T) {
	for _, mode := range []string{"accounts", "one password"} {
		t.Run(mode, func(t *testing.T) {
			th := NewAuthThrottle()
			now := time.Unix(1_700_000_000, 0)
			th.SetClock(func() time.Time { return now })
			shared := certClient("fleet")
			attempt := func(user, pw string) Attempt {
				if mode == "accounts" {
					return th.WithCredential(th.AccountAttempt(shared, user), pw)
				}
				return th.WithCredential(th.PasswordAttempt(shared, pw), pw)
			}
			th.Succeed(attempt("app", "right")) // another holder logged in: trust for (certificate, credential)

			for i := range ThrottleHostFreeFailures + 30 { // invented names trip the certificate's own address count
				th.Fail(attempt(fmt.Sprintf("invented-%d", i), fmt.Sprintf("x%d", i)))
			}
			require.Positive(t, th.Blocked(attempt("app", "a-guess")), "the certificate's address count is blocking")
			require.Zero(t, th.Blocked(attempt("app", "right")), "and the trusted credential is let past it, for now")

			reached := 0
			for i := range 20_000 {
				pw := fmt.Sprintf("guess-%d", i)
				if i == 10_000 {
					pw = "right"
				}
				if th.Blocked(attempt("app", pw)) == 0 {
					reached++
				}
			}
			assert.Zero(t, reached, "of 20,000 guesses, the right one among them, none was let through: past a few, the certificate's exemption is suspended")
			assert.Positive(t, th.Blocked(attempt("app", "right")), "the trusted credential waits too")

			other := th.WithCredential(th.AccountAttempt(certClient("someone-else"), "app"), "right")
			assert.Zero(t, th.Blocked(other), "another certificate is not affected")

			now = now.Add(throttleWindow + time.Second)
			th.Succeed(attempt("app", "right")) // the window's counts are gone
			assert.Zero(t, th.Blocked(attempt("app", "right")), "and the exemption returns when the window ends")
		})
	}
}

// The same for a connection several callers share, such as one a proxy pools: what it authenticated
// with is let past a block, and a caller on it could guess.
func TestACallerOnASharedConnectionCannotUseABlockAsAnOracle(t *testing.T) {
	th := NewAuthThrottle()
	now := time.Unix(1_700_000_000, 0)
	th.SetClock(func() time.Time { return now })
	onConn := func(conn, pw string, trusted bool) Attempt {
		a := th.WithCredential(th.AccountAttempt("192.0.2.1", "app"), pw)
		a.ConnID, a.ConnTrusted = conn, trusted
		a.ConnHasTrust = true // as BindConn sets it: the connection has authenticated with the right password
		return a
	}
	for i := range ThrottleHostFreeFailures + 30 { // the address is blocking
		th.Fail(th.WithCredential(th.AccountAttempt("192.0.2.1", fmt.Sprintf("n%d", i)), "x"))
	}
	require.Positive(t, th.Blocked(onConn("c1", "guess", false)))
	require.Zero(t, th.Blocked(onConn("c1", "right", true)), "what connection c1 authenticated with is let past, for now")

	reached := 0
	for i := range 20_000 {
		pw, trusted := fmt.Sprintf("guess-%d", i), false
		if i == 10_000 {
			pw, trusted = "right", true
		}
		if th.Blocked(onConn("c1", pw, trusted)) == 0 {
			reached++
		}
	}
	assert.Zero(t, reached, "the guesses on c1, the right one among them, were all refused once a few had been")
	assert.Zero(t, th.Blocked(onConn("c2", "right", true)), "another connection is not affected")
	now = now.Add(throttleWindow + time.Second)
	assert.Zero(t, th.Blocked(onConn("c1", "right", true)), "and the exemption returns when the window ends")
}

// The count is of different credentials, so one that is retried is one; and it is of the owner, so a
// guesser at an address cannot suspend a certificate's or a connection's exemption by refusals of its own.
func TestTheProbeCountIsPerOwnerAndOfDistinctCredentials(t *testing.T) {
	th := throttleAt(t)
	cert := certClient("c")
	good := th.WithCredential(th.AccountAttempt(cert, "app"), "right")
	th.Succeed(good)
	stale := th.WithCredential(th.AccountAttempt(cert, "app"), "stale")
	for range ThrottleFreeFailures + 2 {
		th.Fail(stale)
	}
	for range 1000 { // one stale password, tried again and again by a holder: refused by the pair, counted once
		require.Positive(t, th.Blocked(stale))
	}
	// The pair is blocking for (cert, app), and a trusted attempt does not skip the pair, so it waits: but
	// that is the pair, not the probe.
	th.mu.Lock()
	rec := th.records[throttleKey{scopeProbe, cert, ""}]
	th.mu.Unlock()
	require.NotNil(t, rec)
	assert.Equal(t, 1, len(rec.seen), "one credential, however often it was tried")
	assert.True(t, rec.blockedUntil.IsZero(), "which does not suspend anything")

	// Refusals at an address are counted for no certificate.
	for i := range 500 {
		th.Fail(th.WithCredential(th.AccountAttempt("192.0.2.1", fmt.Sprintf("u%d", i)), "x"))
		th.Blocked(th.WithCredential(th.AccountAttempt("192.0.2.1", "u"), fmt.Sprintf("g%d", i)))
	}
	th.mu.Lock()
	again := th.records[throttleKey{scopeProbe, cert, ""}]
	th.mu.Unlock()
	assert.Equal(t, 1, len(again.seen), "an address's guesses are not counted against a certificate")
}

// An established connection that keeps calling must not forgive a guesser's failures at the same
// address and name, which gave the guesser five times the guesses.
func TestAnEstablishedConnectionsSuccessDoesNotClearAGuessersCount(t *testing.T) {
	th := throttleAt(t)
	guess := func(i int) Attempt {
		return th.WithCredential(th.AccountAttempt("192.0.2.1", "app"), fmt.Sprintf("g%d", i))
	}
	for i := range ThrottleFreeFailures + 2 {
		th.Fail(guess(i))
	}
	require.Positive(t, th.Blocked(guess(99)), "the guesser's pair is blocking")

	conn := th.WithCredential(th.AccountAttempt("192.0.2.1", "app"), "right")
	conn.ConnID, conn.ConnTrusted = "c1", true
	require.Zero(t, th.Blocked(conn))
	th.Succeed(conn)
	assert.Positive(t, th.Blocked(guess(100)), "its success did not clear the guesser's count")

	fresh := th.WithCredential(th.AccountAttempt("192.0.2.1", "app"), "right")
	th.Succeed(fresh) // a success that got through the block on its own merits does
	assert.Zero(t, th.Blocked(guess(101)), "as before for an attempt that was not exempt")
}

// Close shuts the socket before release runs, so a new connection with the same source address and
// port can be tracked in between; the old one's release must not take the new one's entry.
func TestAnOldConnectionsReleaseDoesNotRemoveANewerConnectionsEntry(t *testing.T) {
	old, newer := &limitedConn{key: "198.51.100.9:5555"}, &limitedConn{key: "198.51.100.9:5555"}
	liveConns.Store(old.key, old)
	liveConns.Store(newer.key, newer) // the new connection took the old one's place
	t.Cleanup(func() { liveConns.Delete(newer.key) })

	old.forget()

	got, ok := liveConns.Load(newer.key)
	require.True(t, ok, "the newer connection is still tracked")
	assert.Same(t, newer, got)
	newer.forget()
	_, ok = liveConns.Load(newer.key)
	assert.False(t, ok, "and its own release removes it")
}

func TestBindConnFillsInTheConnectionAndWhatItTrusts(t *testing.T) {
	a, b := twoLiveConns(t)
	proof := Attempt{Proof: "p"}

	got := BindConn(a, proof)
	assert.NotEmpty(t, got.ConnID)
	assert.False(t, got.ConnTrusted, "nothing yet")
	assert.False(t, got.ConnHasTrust, "nothing yet")
	TrustConn(a, "p")
	assert.True(t, BindConn(a, proof).ConnTrusted)
	assert.True(t, BindConn(a, Attempt{Proof: "q"}).ConnHasTrust, "it has authenticated with something, though not with q")
	assert.False(t, BindConn(b, proof).ConnHasTrust, "another connection has not")
	assert.False(t, BindConn(b, proof).ConnTrusted, "another connection is not")
	assert.NotEqual(t, BindConn(a, proof).ConnID, BindConn(b, proof).ConnID)
	assert.False(t, BindConn(a, Attempt{Proof: "q"}).ConnTrusted, "another credential is not")
	assert.False(t, BindConn(a, Attempt{}).ConnTrusted, "no proof, no trust")

	untracked := BindConn(context.Background(), proof)
	assert.Empty(t, untracked.ConnID)
	assert.False(t, untracked.ConnTrusted)
}

// --- two connections with one remote address ---------------------

// addrConn is a connection with the addresses it is given, and one that records being closed.
type addrConn struct {
	net.Conn
	remote, local net.Addr
	closed        atomic.Bool
}

func (c *addrConn) RemoteAddr() net.Addr { return c.remote }
func (c *addrConn) LocalAddr() net.Addr  { return c.local }
func (c *addrConn) Close() error         { c.closed.Store(true); return nil }

// connListener hands out the connections it is given.
type connListener struct {
	net.Listener
	conns chan net.Conn
}

func (l *connListener) Accept() (net.Conn, error) {
	c, ok := <-l.conns
	if !ok {
		return nil, net.ErrClosed
	}
	return c, nil
}

// A client chooses its source port, so two connections can have one remote address and reach different
// local ones (a listener on several addresses, a virtual IP and a node address). They were tracked by the
// remote address alone, so the second replaced the first: an authenticated connection was never marked,
// and with an authentication timeout was closed though it had authenticated, and what it had authenticated
// with was known to the other.
func TestTwoConnectionsWithOneRemoteAddressAreTrackedApart(t *testing.T) {
	remote := &net.TCPAddr{IP: net.ParseIP("198.51.100.9"), Port: 5555}
	localA := &net.TCPAddr{IP: net.ParseIP("10.0.0.1"), Port: 443}
	localB := &net.TCPAddr{IP: net.ParseIP("10.0.0.2"), Port: 443}
	a := &addrConn{remote: remote, local: localA}
	b := &addrConn{remote: remote, local: localB}
	feed := &connListener{conns: make(chan net.Conn, 2)}
	feed.conns <- a
	feed.conns <- b
	lis := NewListener(feed, ConnLimits{AuthWithin: 150 * time.Millisecond})
	connA, err := lis.Accept()
	require.NoError(t, err)
	connB, err := lis.Accept()
	require.NoError(t, err)
	ctxA := peer.NewContext(context.Background(), &peer.Peer{Addr: remote, LocalAddr: localA})
	ctxB := peer.NewContext(context.Background(), &peer.Peer{Addr: remote, LocalAddr: localB})

	// What each has authenticated with is its own.
	TrustConn(ctxA, "p")
	assert.True(t, BindConn(ctxA, Attempt{Proof: "p"}).ConnTrusted)
	assert.False(t, BindConn(ctxB, Attempt{Proof: "p"}).ConnTrusted, "the other connection did not authenticate")
	assert.NotEqual(t, BindConn(ctxA, Attempt{Proof: "p"}).ConnID, BindConn(ctxB, Attempt{Proof: "p"}).ConnID)

	// A authenticates, B does not: B is closed at the timeout and A is not.
	MarkAuthenticated(ctxA)
	require.Eventually(t, b.closed.Load, 3*time.Second, 10*time.Millisecond, "the connection that never authenticated is closed")
	time.Sleep(200 * time.Millisecond)
	assert.False(t, a.closed.Load(), "the one that did is not")

	// And one closing leaves the other tracked.
	require.NoError(t, connB.Close())
	assert.NotEmpty(t, BindConn(ctxA, Attempt{Proof: "p"}).ConnID, "A is still tracked after B's release")
	assert.True(t, BindConn(ctxA, Attempt{Proof: "p"}).ConnTrusted)
	require.NoError(t, connA.Close())
	assert.Empty(t, BindConn(ctxA, Attempt{Proof: "p"}).ConnID, "and its own release removes it")
	assert.Empty(t, BindConn(peer.NewContext(context.Background(), &peer.Peer{Addr: remote}), Attempt{}).ConnID, "by either key")
}

// The key a real gRPC server's call context gives (the peer's remote and local addresses) is the one the
// listener stored, so a call is found on its connection in the way the servers use it.
func TestACallOnARealServerFindsItsConnectionByTheKeyTheListenerStored(t *testing.T) {
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	lis := NewListener(raw, ConnLimits{})
	var found atomic.Value
	srv := grpc.NewServer(grpc.UnaryInterceptor(func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, h grpc.UnaryHandler) (any, error) {
		TrustConn(ctx, "p")
		found.Store(BindConn(ctx, Attempt{Proof: "p"}))
		return h(ctx, req)
	}))
	healthpb.RegisterHealthServer(srv, health.NewServer())
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)

	cc, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { _ = cc.Close() })
	_, err = healthpb.NewHealthClient(cc).Check(context.Background(), &healthpb.HealthCheckRequest{})
	require.NoError(t, err)

	got, _ := found.Load().(Attempt)
	assert.NotEmpty(t, got.ConnID, "the call was found on its connection")
	assert.True(t, got.ConnTrusted)
}

// --- a suspended exemption is no refusal of its own ---------------

// When a holder of a shared certificate, or a caller on a shared connection, has tried more than a few
// different credentials, the exemption of what the certificate or connection authenticated with is
// suspended. The trusted credential was then refused for the suspension alone, for up to a minute, though
// its pair, its address and the global scope were all clear. It is now judged as any attempt is.
func TestASuspendedExemptionDoesNotRefuseWhatNothingElseBlocks(t *testing.T) {
	th := throttleAt(t)
	cert := certClient("fleet")
	alice := th.WithCredential(th.AccountAttempt(cert, "alice"), "right")
	th.Succeed(alice) // trusted for the certificate
	x := func(i int) Attempt {
		return th.WithCredential(th.AccountAttempt(cert, "x"), fmt.Sprintf("guess-%d", i))
	}
	for i := range ThrottleFreeFailures + 2 {
		th.Fail(x(i)) // the pair (cert, "x") is blocking
	}
	for i := 100; i < 100+throttleProbeFree+5; i++ {
		require.Positive(t, th.Blocked(x(i)), "a refused guess, counted by the probe")
	}
	th.mu.Lock()
	suspended := th.probeBlockLocked(cert, th.now()) > 0
	th.mu.Unlock()
	require.True(t, suspended, "the certificate's exemption is suspended")

	assert.Zero(t, th.Blocked(alice), "alice's pair, the address and the world are clear: she is not refused for the suspension")
	assert.Positive(t, th.Blocked(x(999)), "while a guess at the name that is blocked still is")

	// The same for a connection.
	conn := func(name, pw string, trusted bool) Attempt {
		a := th.WithCredential(th.AccountAttempt("192.0.2.7", name), pw)
		a.ConnID, a.ConnTrusted, a.ConnHasTrust = "c1", trusted, true
		return a
	}
	for i := range ThrottleFreeFailures + 2 {
		th.Fail(conn("x", fmt.Sprintf("g%d", i), false))
	}
	for i := 100; i < 100+throttleProbeFree+5; i++ {
		require.Positive(t, th.Blocked(conn("x", fmt.Sprintf("g%d", i), false)))
	}
	require.Positive(t, th.probeBlockLockedForTest("conn:c1"), "the connection's exemption is suspended")
	assert.Zero(t, th.Blocked(conn("alice", "right", true)), "alice on that connection is not refused for it")
}

func (t *AuthThrottle) probeBlockLockedForTest(owner string) time.Duration {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.probeBlockLocked(owner, t.now())
}

// --- a refused guess does not make a record for its connection ---

// A record for each connection a refused guesser opened was a table to evict from under the lock every
// login takes: once it held 10,000, each refused attempt cost about 80 microseconds. Only a connection
// that has authenticated something has an exemption for the probe count to protect.
func TestRefusedAttemptsOnFreshConnectionsMakeNoRecordsForThem(t *testing.T) {
	th := throttleAt(t)
	guess := func(i int, hasTrust bool) Attempt {
		a := th.WithCredential(th.AccountAttempt("192.0.2.1", "app"), fmt.Sprintf("g%d", i))
		a.ConnID, a.ConnHasTrust = fmt.Sprintf("conn-%d", i), hasTrust
		return a
	}
	for i := range ThrottleFreeFailures + 2 {
		th.Fail(guess(i, false)) // the guesser's own pair is blocking
	}
	for i := range 5000 {
		require.Positive(t, th.Blocked(guess(100+i, false)))
	}
	probes := func() (n int) {
		th.mu.Lock()
		defer th.mu.Unlock()
		for k := range th.records {
			if k.scope == scopeProbe {
				n++
			}
		}
		return n
	}
	assert.Zero(t, probes(), "5,000 refused guesses on 5,000 connections that never authenticated: no records")

	require.Positive(t, th.Blocked(guess(9000, true)))
	assert.Equal(t, 1, probes(), "one on a connection that has: its exemption is what the count protects")
}

// --- a connection's id is its own ---------------------------------

// A connection's suspended exemption was kept under the connection's address, so a new connection from the same
// source address and port inside the minute inherited it. The id is the connection's own now.
func TestANewConnectionFromTheSameAddressDoesNotInheritAnOldOnesSuspendedExemption(t *testing.T) {
	remote := &net.TCPAddr{IP: net.ParseIP("198.51.100.9"), Port: 5555}
	local := &net.TCPAddr{IP: net.ParseIP("10.0.0.1"), Port: 443}
	first, second := &addrConn{remote: remote, local: local}, &addrConn{remote: remote, local: local}
	feed := &connListener{conns: make(chan net.Conn, 2)}
	feed.conns <- first
	lis := NewListener(feed, ConnLimits{})
	ctx := peer.NewContext(context.Background(), &peer.Peer{Addr: remote, LocalAddr: local})

	connA, err := lis.Accept()
	require.NoError(t, err)
	TrustConn(ctx, "p")
	idA := BindConn(ctx, Attempt{Proof: "p"}).ConnID
	require.NotEmpty(t, idA)
	require.NoError(t, connA.Close())

	feed.conns <- second // the same remote and local address, as a client reusing its source port has
	connB, err := lis.Accept()
	require.NoError(t, err)
	defer func(connB net.Conn) {
		assert.NoError(t, connB.Close())
	}(connB)
	got := BindConn(ctx, Attempt{Proof: "p"})
	assert.NotEqual(t, idA, got.ConnID, "a connection that comes back from the same address is another connection")
	assert.False(t, got.ConnTrusted, "and what the first authenticated with is not its own")

	// What was suspended for the first is not suspended for the second.
	th := throttleAt(t)
	owner := func(id string) string { return connOwnerPrefix + id }
	for i := range throttleProbeFree + 5 {
		th.mu.Lock()
		th.probeLocked(owner(idA), fmt.Sprintf("g%d", i), th.now())
		th.mu.Unlock()
	}
	assert.Positive(t, th.probeBlockLockedForTest(owner(idA)), "the first connection's exemption is suspended")
	assert.Zero(t, th.probeBlockLockedForTest(owner(got.ConnID)), "the second's is not")
}
