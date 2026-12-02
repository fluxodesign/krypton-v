package main

import (
	"bufio"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestClientRegistryCountAndTotalConnectionsReceived(t *testing.T) {
	registry := newClientRegistry()
	assert.Equal(t, 0, registry.count())
	assert.Equal(t, int64(0), registry.totalConnectionsReceived())

	a := registry.register("127.0.0.1:1", "127.0.0.1:6379")
	registry.register("127.0.0.1:2", "127.0.0.1:6379")
	assert.Equal(t, 2, registry.count())
	assert.Equal(t, int64(2), registry.totalConnectionsReceived())

	registry.unregister(a.id)
	assert.Equal(t, 1, registry.count())
	// Unlike count(), totalConnectionsReceived is monotonic: it never drops
	// back down when a connection closes.
	assert.Equal(t, int64(2), registry.totalConnectionsReceived())
}

// TestInfoClientsSectionReflectsRegistry wires a Datastore to a real
// clientRegistry exactly as main.go does (store.connectedClients =
// registry.count, store.totalConnectionsReceived =
// registry.totalConnectionsReceived) and checks INFO's "# Clients" section
// and total_connections_received pick up real registrations.
func TestInfoClientsSectionReflectsRegistry(t *testing.T) {
	store := NewDatastore()
	registry := newClientRegistry()
	store.connectedClients = registry.count
	store.totalConnectionsReceived = registry.totalConnectionsReceived

	registry.register("127.0.0.1:1", "127.0.0.1:6379")
	entry := registry.register("127.0.0.1:2", "127.0.0.1:6379")
	registry.register("127.0.0.1:3", "127.0.0.1:6379")
	registry.unregister(entry.id)

	reply := infoCommand(store, nil)
	assert.Contains(t, reply, "connected_clients:2")
	assert.Contains(t, reply, "total_connections_received:3")
}

// TestInfoClientsSectionDefaultsToZeroWithoutRegistry proves a bare
// NewDatastore() (every existing test that doesn't wire a registry) still
// renders INFO cleanly instead of panicking on the nil function fields.
func TestInfoClientsSectionDefaultsToZeroWithoutRegistry(t *testing.T) {
	store := NewDatastore()
	reply := infoCommand(store, nil)
	assert.Contains(t, reply, "connected_clients:0")
	assert.Contains(t, reply, "total_connections_received:0")
}

/*
 * client limits tests
 */
// --- limits on what the clients of the cache store may hold -----------
// --- one source cannot take every slot ---

func TestPerAddressConnectionCap(t *testing.T) {
	r := newClientRegistry()
	r.maxPerIP = 2

	require.True(t, r.tryAcquire("10.0.0.1"))
	require.True(t, r.tryAcquire("10.0.0.1"))
	assert.False(t, r.tryAcquire("10.0.0.1"), "a third from one address")
	assert.True(t, r.tryAcquire("10.0.0.2"), "another address is not held up by it")
	assert.Equal(t, int64(3), r.slots.Load(), "a refusal gives its global slot back")

	r.release("10.0.0.1")
	assert.True(t, r.tryAcquire("10.0.0.1"), "a slot freed is a slot free")

	for _, h := range []string{"10.0.0.1", "10.0.0.1", "10.0.0.2"} {
		r.release(h)
	}
	assert.Zero(t, r.slots.Load())
	r.mu.Lock()
	assert.Empty(t, r.perIP, "addresses that hold nothing are forgotten, so the map cannot grow with them")
	r.mu.Unlock()
}

func TestPerAddressCapOffAndTheGlobalCapStillApply(t *testing.T) {
	r := newClientRegistry()
	r.maxClients = 3 // maxPerIP is 0: no per-address limit
	for i := 0; i < 3; i++ {
		require.True(t, r.tryAcquire("same"))
	}
	assert.False(t, r.tryAcquire("same"), "--maxclients still holds")
	assert.False(t, r.tryAcquire("other"))
	r.mu.Lock()
	assert.Empty(t, r.perIP, "nothing is counted per address when there is no limit")
	r.mu.Unlock()
}

// Through the listener: connections from one address beyond the cap are turned
// away, and a slot comes back when one of them closes.
func TestAcceptLoopRefusesAnAddressOverItsCap(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	registry := newClientRegistry()
	registry.maxPerIP = 2
	startPingServer(t, lis, registry)

	c1, reply := ping(t, lis.Addr().String())
	require.Equal(t, "+OK\r\n", reply)
	// c1 is closed on purpose further down; this only covers an early exit, so a second close
	// (which reports "use of closed network connection") is not an error here.
	defer func(c1 net.Conn) { _ = c1.Close() }(c1)
	c2, reply := ping(t, lis.Addr().String())
	require.Equal(t, "+OK\r\n", reply)
	defer func(c2 net.Conn) {
		assert.NoError(t, c2.Close())
	}(c2)

	c3, reply := ping(t, lis.Addr().String())
	assert.Equal(t, "-ERR max number of clients reached\r\n", reply, "the third from 127.0.0.1")
	_ = c3.Close()

	require.NoError(t, c1.Close())
	require.Eventually(t, func() bool {
		c, reply := ping(t, lis.Addr().String())
		_ = c.Close()
		return reply == "+OK\r\n"
	}, 5*time.Second, 20*time.Millisecond, "a closed connection's slot never came back")
}

// --- transactions and WATCH draw on the shared budget ---

func queueSet(state *connState, key string) string {
	return handleQueue("SET", []string{key, "value"}, state, nil)
}

func TestQueuedTransactionsDrawOnTheSharedBudget(t *testing.T) {
	budget := newByteBudget(400)
	a := &connState{buffers: budget, inMulti: true}
	b := &connState{buffers: budget, inMulti: true}

	assert.Equal(t, "+QUEUED\r\n", queueSet(a, "k1"))
	assert.Equal(t, "+QUEUED\r\n", queueSet(a, "k2"))
	held := a.held
	require.Greater(t, held, int64(0))
	assert.Equal(t, budget.inUse(), held)

	// A goes on until the budget is out; the transaction is given up, as when it is
	// too large, and what it held goes back.
	var reply string
	for i := 0; i < 20 && reply != errClientBuffersFull; i++ {
		reply = queueSet(a, "k"+strconv.Itoa(i+3))
	}
	assert.Equal(t, errClientBuffersFull, reply)
	assert.True(t, a.multiError && a.queueFull, "EXEC will abort")
	assert.Empty(t, a.queued)
	assert.Zero(t, a.held)
	assert.Zero(t, budget.inUse(), "it gave everything back")

	// With A's queue gone there is room for B, and B's queue frees on DISCARD.
	assert.Equal(t, "+QUEUED\r\n", queueSet(b, "x"))
	assert.Equal(t, b.held, budget.inUse())
	assert.Equal(t, okReply, handleDiscard(b))
	assert.Zero(t, budget.inUse())
}

func TestWatchedKeyNamesDrawOnTheSharedBudget(t *testing.T) {
	_, _, cmdChan := releaseHarness(t)
	budget := newByteBudget(300)
	a := &connState{buffers: budget}
	b := &connState{buffers: budget}
	longKey := strings.Repeat("k", 200)

	assert.Equal(t, okReply, handleWatch([]string{longKey}, a, cmdChan))
	assert.Equal(t, int64(200), budget.inUse())

	assert.Equal(t, errClientBuffersFull, handleWatch([]string{longKey + "b"}, b, cmdChan), "another connection's names would go over")
	assert.Empty(t, b.watching, "and nothing was watched")
	assert.Zero(t, b.held)

	assert.Equal(t, okReply, handleUnwatch(nil, a, cmdChan))
	assert.Zero(t, budget.inUse(), "UNWATCH gives the names' memory back")
	assert.Equal(t, okReply, handleWatch([]string{longKey + "b"}, b, cmdChan), "and now there is room")
}

func TestExecGivesBackTheQueueAndTheWatchedNames(t *testing.T) {
	_, _, cmdChan := releaseHarness(t)
	budget := newByteBudget(1 << 20)
	state := &connState{buffers: budget}
	require.Equal(t, okReply, handleWatch([]string{"w"}, state, cmdChan))
	state.inMulti = true
	require.Equal(t, "+QUEUED\r\n", queueSet(state, "k"))
	require.Greater(t, budget.inUse(), int64(1))

	handleExec(state, cmdChan)

	assert.Zero(t, budget.inUse(), "EXEC ends the transaction and the WATCH")
	assert.Zero(t, state.held)
}

// A connection that ends, however it ends, gives everything back.
func TestAConnectionThatEndsGivesBackWhatItHeld(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	registry := newClientRegistry()
	registry.buffers = newByteBudget(1 << 20)
	startPingServer(t, lis, registry)

	conn, err := net.DialTimeout("tcp", lis.Addr().String(), 2*time.Second)
	require.NoError(t, err)
	r := bufio.NewReader(conn)
	for _, line := range []string{"MULTI", "SET a 1", "SET b 2", "SET c 3"} {
		_, err = conn.Write([]byte(line + "\r\n"))
		require.NoError(t, err)
		_, err = r.ReadString('\n')
		require.NoError(t, err)
	}
	assert.Greater(t, registry.buffers.inUse(), int64(0), "the queued transaction is held while the connection is open")

	require.NoError(t, conn.Close()) // abandoned in the middle of MULTI
	require.Eventually(t, func() bool { return registry.buffers.inUse() == 0 }, 5*time.Second, 10*time.Millisecond,
		"a connection that ended kept its share of the budget")
}

// --- EXEC checks the role again ---

func TestExecRefusesWhatTheConnectionIsNoLongerPermitted(t *testing.T) {
	state := &connState{role: roleFull, inMulti: true}
	require.Equal(t, "+QUEUED\r\n", queueSet(state, "k"))
	require.Equal(t, "+QUEUED\r\n", handleQueue("GET", []string{"k"}, state, nil))

	state.role = roleReadonly // an AUTH as someone else, between MULTI and EXEC

	cmdChan := make(chan CkvCommand) // nobody reads it: EXEC must not send anything
	done := make(chan string, 1)
	go func() { done <- handleExec(state, cmdChan) }()
	select {
	case reply := <-done:
		assert.Equal(t, errExecNoLongerPermitted, reply)
	case <-time.After(2 * time.Second):
		t.Fatal("EXEC sent a transaction for a command the connection may no longer run")
	}
	assert.False(t, state.inMulti, "and the connection is out of MULTI")
}

func TestExecStillRunsWhatTheConnectionIsPermitted(t *testing.T) {
	state := &connState{role: roleReadonly, inMulti: true}
	require.Equal(t, "+QUEUED\r\n", handleQueue("GET", []string{"k"}, state, nil))

	cmdChan := make(chan CkvCommand, 1)
	go func() {
		cmd := <-cmdChan
		cmd.Resp <- "*1\r\n$-1\r\n"
	}()
	assert.Equal(t, "*1\r\n$-1\r\n", handleExec(state, cmdChan))
}

// --- HELLO changes nothing unless the whole of it is valid ---

func TestHelloChangesNothingWhenALaterArgumentIsInvalid(t *testing.T) {
	state := &connState{role: roleFull}

	reply := handleHello("secret", nil, []string{"3", "AUTH", "user", "secret", "SETNAME", "has a space"}, state, nil)

	assert.True(t, strings.HasPrefix(reply, "-ERR"), "got %q", reply)
	assert.False(t, state.authenticated, "the AUTH took effect although the call failed")
	assert.Empty(t, state.name)
}

func TestHelloWithWrongCredentialsSetsNoName(t *testing.T) {
	state := &connState{role: roleFull}

	reply := handleHello("secret", nil, []string{"3", "AUTH", "user", "wrong", "SETNAME", "mine"}, state, nil)

	assert.Equal(t, errWrongPass, reply)
	assert.False(t, state.authenticated)
	assert.Empty(t, state.name)
}

func TestHelloRefusedForWantOfAuthenticationSetsNoName(t *testing.T) {
	state := &connState{role: roleFull}

	reply := handleHello("secret", nil, []string{"3", "SETNAME", "mine"}, state, nil)

	assert.Equal(t, errNoAuth, reply)
	assert.Empty(t, state.name, "a name set before authentication, by a call that was refused")
}

func TestHelloThatIsValidAppliesEverything(t *testing.T) {
	state := &connState{role: roleFull}

	reply := handleHello("secret", nil, []string{"3", "AUTH", "user", "secret", "SETNAME", "mine"}, state, nil)

	assert.True(t, strings.HasPrefix(reply, "*"), "got %q", reply)
	assert.True(t, state.authenticated)
	assert.Equal(t, "mine", state.name)
}

// The last command a connection read is held until it reads the next one. When the
// connection ends without reading another (QUIT here), that share would be held
// for good unless the handler gives it back on the way out.
func TestACommandHeldWhenTheConnectionEndsWithoutAnotherReadIsGivenBack(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	registry := newClientRegistry()
	registry.buffers = newByteBudget(1 << 20)
	startPingServer(t, lis, registry)

	conn, err := net.DialTimeout("tcp", lis.Addr().String(), 2*time.Second)
	require.NoError(t, err)
	defer func(conn net.Conn) {
		assert.NoError(t, conn.Close())
	}(conn)
	_, err = conn.Write([]byte("*1\r\n$4\r\nQUIT\r\n")) // a bulk string: the reader is charged for those
	require.NoError(t, err)
	_, _ = bufio.NewReader(conn).ReadString('\n')

	require.Eventually(t, func() bool { return registry.slots.Load() == 0 }, 5*time.Second, 10*time.Millisecond, "the connection never ended")
	assert.Zero(t, registry.buffers.inUse(), "QUIT's bytes were still held after the connection was gone")
}

// addrConn is a connection that reports the remote address it is given.
type addrConn struct {
	net.Conn
	remote net.Addr
}

func (c addrConn) RemoteAddr() net.Addr { return c.remote }

func connFrom(ip string) net.Conn {
	return addrConn{remote: &net.TCPAddr{IP: net.ParseIP(ip), Port: 40000}}
}

// The gRPC listener and the login throttle count an IPv6 address as its /64, because a
// host with a routed /64 has 2^64 addresses to connect from. The cache store's cap did
// not: it counted the address as written, so each address got a budget of its own and
// one host could take every slot. The host is derived the way the
// accept loop does it, with peerHostOf.
func TestPerAddressCapCountsAnIPv6HostByItsSlash64(t *testing.T) {
	r := newClientRegistry()
	r.maxPerIP = 2

	var held []string
	for _, ip := range []string{"2001:db8:1:2::1", "2001:db8:1:2:aaaa:bbbb:cccc:dddd"} {
		host := peerHostOf(connFrom(ip))
		require.True(t, r.tryAcquire(host), "the first two from the /64 are within the cap")
		held = append(held, host)
	}
	assert.False(t, r.tryAcquire(peerHostOf(connFrom("2001:db8:1:2::ffff"))), "a third address in the same /64 shares the budget")

	other := peerHostOf(connFrom("2001:db8:1:3::1"))
	assert.True(t, r.tryAcquire(other), "a different /64 has a budget of its own")
	held = append(held, other)

	for _, h := range held {
		r.release(h)
	}
	assert.Zero(t, r.slots.Load())
	r.mu.Lock()
	assert.Empty(t, r.perIP, "release finds the entry acquire made, so the map does not keep a /64 that holds nothing")
	r.mu.Unlock()
}

// HELLO ... SETNAME set the name CLIENT GETNAME shows and not the one CLIENT LIST shows.
func TestHelloSetnameIsShownByClientList(t *testing.T) {
	registry := newClientRegistry()
	entry := registry.register("10.0.0.1:1234", "10.0.0.2:6379")
	state := &connState{id: entry.id, authenticated: true}

	reply := handleHello("", nil, []string{"2", "SETNAME", "worker-1"}, state, registry)

	require.NotContains(t, reply, "-ERR")
	assert.Equal(t, bulkString("worker-1"), handleClient([]string{"GETNAME"}, state, registry))
	assert.Contains(t, registry.list(), "name=worker-1")
}

// Closing a TLS connection to a peer that has gone fails with a broken pipe, for every connection it
// drops; it was a log line each, at the rate the attacker made connections.
func TestAGoneAwayPeersCloseErrorIsNotLoggedAndOthersAreRateLimited(t *testing.T) {
	logs := &lockedBuilder{}
	log.SetOutput(logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	prev := connLog
	connLog = newLogLimiter(10*time.Second, 3)
	t.Cleanup(func() { connLog = prev })
	remote := &net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Port: 1234}

	for range 50 {
		reportCloseError(remote, fmt.Errorf("tls: failed to send closeNotify alert (but connection was closed anyway): %w", syscall.EPIPE))
		reportCloseError(remote, syscall.ECONNRESET)
		reportCloseError(remote, net.ErrClosed)
		reportCloseError(remote, nil)
	}
	assert.Empty(t, logs.String(), "nothing for a peer that has gone")

	for range 50 {
		reportCloseError(remote, errors.New("something else went wrong"))
	}
	assert.Equal(t, 3, strings.Count(logs.String(), "Error closing connection from 192.0.2.1:1234"), "the rest are rate limited: %q", logs.String())
}
