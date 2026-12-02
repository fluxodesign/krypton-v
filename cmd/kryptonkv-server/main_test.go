package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// readReply reads one complete RESP reply of any type off reader — scalar
// (+/-/:) is one line, bulk ($) is a length line plus payload, array (*) is a
// count line plus that many nested replies. Returned verbatim (including all
// framing), so it can be compared byte-for-byte against what reply.go's own
// constructors (bulkString, integer, arrayReply) would produce.
func readReply(t *testing.T, reader *bufio.Reader) string {
	t.Helper()
	line, err := reader.ReadString('\n')
	require.NoError(t, err)
	switch line[0] {
	case '+', '-', ':':
		return line
	case '$':
		n, err := strconv.Atoi(strings.TrimSpace(line[1:]))
		require.NoError(t, err)
		if n < 0 {
			return line
		}
		buf := make([]byte, n+2) // payload plus trailing CRLF
		_, err = io.ReadFull(reader, buf)
		require.NoError(t, err)
		return line + string(buf)
	case '*':
		n, err := strconv.Atoi(strings.TrimSpace(line[1:]))
		require.NoError(t, err)
		reply := line
		for range n {
			reply += readReply(t, reader)
		}
		return reply
	default:
		t.Fatalf("unexpected reply prefix in %q", line)
		return ""
	}
}

// harness wires handleConnection to one end of a net.Pipe and a fake
// stateProcessor that replies okReply to anything it receives on cmdChan.
// Tests only need to assert what handleConnection did *before* forwarding a
// command — the real command handlers are covered separately in
// datastore_test.go.
type harness struct {
	// send writes cmdLine and reads back exactly one full RESP reply.
	send func(cmdLine string) string
	// forwarded reports how many commands actually reached the fake
	// stateProcessor consumer via cmdChan.
	forwarded func() int32
	// registry is the same *clientRegistry handleConnection registered
	// into, for asserting CLIENT LIST content directly.
	registry *clientRegistry
	// shutdownCalled reports whether the injected shutdown trigger fired —
	// no real syscall.Kill ever runs in these tests.
	shutdownCalled func() bool
	// clientConn is exposed so tests can probe connection teardown (QUIT).
	clientConn net.Conn
}

func startHandleConnection(t *testing.T, requirePass string, acl *aclConfig) *harness {
	t.Helper()

	clientConn, serverConn := net.Pipe()
	deadline := time.Now().Add(5 * time.Second)
	require.NoError(t, clientConn.SetDeadline(deadline))
	require.NoError(t, serverConn.SetDeadline(deadline))

	cmdChan := make(chan CkvCommand)
	var count atomic.Int32
	consumerDone := make(chan struct{})
	go func() {
		defer close(consumerDone)
		for cmd := range cmdChan {
			count.Add(1)
			cmd.Resp <- okReply
		}
	}()

	registry := newClientRegistry()
	var shutdownCalled atomic.Bool

	connDone := make(chan struct{})
	go func() {
		defer close(connDone)
		handleConnection(serverConn, cmdChan, requirePass, acl, registry, func() {
			shutdownCalled.Store(true)
		}, nil)
		close(cmdChan)
	}()

	reader := bufio.NewReader(clientConn)
	t.Cleanup(func() {
		_ = clientConn.Close()
		<-connDone
		<-consumerDone
	})

	return &harness{
		send: func(cmdLine string) string {
			t.Helper()
			_, err := clientConn.Write([]byte(cmdLine + "\r\n"))
			require.NoError(t, err)
			return readReply(t, reader)
		},
		forwarded:      count.Load,
		registry:       registry,
		shutdownCalled: shutdownCalled.Load,
		clientConn:     clientConn,
	}
}

// parseInteger extracts n from a ":<n>\r\n" integer reply.
func parseInteger(t *testing.T, reply string) int {
	t.Helper()
	trimmed := strings.TrimSuffix(strings.TrimPrefix(reply, ":"), "\r\n")
	n, err := strconv.Atoi(trimmed)
	require.NoError(t, err)
	return n
}

func TestHandleConnectionNoRequirePassForwardsImmediately(t *testing.T) {
	h := startHandleConnection(t, "", nil)

	assert.Equal(t, okReply, h.send("GET k"))
	assert.EqualValues(t, 1, h.forwarded())
}

func TestHandleConnectionRequirePassGatesUntilAuthenticated(t *testing.T) {
	h := startHandleConnection(t, "secret", nil)

	assert.Equal(t, errNoAuth, h.send("GET k"))
	assert.EqualValues(t, 0, h.forwarded())

	assert.Equal(t, "-ERR invalid password\r\n", h.send("AUTH wrong"))
	assert.Equal(t, errNoAuth, h.send("GET k"))
	assert.EqualValues(t, 0, h.forwarded())

	assert.Equal(t, okReply, h.send("AUTH secret"))
	assert.Equal(t, okReply, h.send("GET k"))
	assert.EqualValues(t, 1, h.forwarded())
}

func TestHandleConnectionAuthReAuthenticatesOnEachCall(t *testing.T) {
	h := startHandleConnection(t, "secret", nil)

	assert.Equal(t, okReply, h.send("AUTH secret"))
	assert.Equal(t, okReply, h.send("GET k"))
	assert.EqualValues(t, 1, h.forwarded())

	// A wrong password re-gates a previously-authenticated connection: AUTH
	// always re-validates, it doesn't just latch true once.
	assert.Equal(t, "-ERR invalid password\r\n", h.send("AUTH wrong"))
	assert.Equal(t, errNoAuth, h.send("GET k"))
	assert.EqualValues(t, 1, h.forwarded())
}

func TestHandleConnectionAuthWithNoPasswordConfigured(t *testing.T) {
	h := startHandleConnection(t, "", nil)

	assert.Equal(t, "-ERR Client sent AUTH, but no password is set.\r\n", h.send("AUTH anything"))
}

func TestHandleConnectionAuthWrongArity(t *testing.T) {
	h := startHandleConnection(t, "secret", nil)

	assert.Equal(t, wrongArgs("auth"), h.send("AUTH"))
	assert.Equal(t, wrongArgs("auth"), h.send("AUTH a b c"))
}

// TestHandleConnectionAuthTwoArgDefaultUser covers AUTH username password
// outside ACL mode: only "default" is recognized, matching real Redis's own
// implicit default user against a bare --requirepass — any other username
// is rejected without even checking the password.
func TestHandleConnectionAuthTwoArgDefaultUser(t *testing.T) {
	h := startHandleConnection(t, "secret", nil)

	assert.Equal(t, okReply, h.send("AUTH default secret"))
	assert.Equal(t, okReply, h.send("GET k"))
	assert.EqualValues(t, 1, h.forwarded())
}

func TestHandleConnectionAuthTwoArgNonDefaultUserRejected(t *testing.T) {
	h := startHandleConnection(t, "secret", nil)

	assert.Equal(t,
		"-WRONGPASS invalid username-password pair or user is disabled.\r\n",
		h.send("AUTH someone secret"))
	assert.Equal(t, errNoAuth, h.send("GET k"))
}

// --- ACL mode: named users, roleFull vs roleReadonly ---

func testACLConfig(t *testing.T) *aclConfig {
	t.Helper()
	return &aclConfig{users: map[string]aclUser{
		"app":     {Username: "app", Password: "app-secret", Role: roleFull},
		"monitor": {Username: "monitor", Password: "monitor-secret", Role: roleReadonly},
	}}
}

func TestHandleConnectionACLAuthWrongPassword(t *testing.T) {
	h := startHandleConnection(t, "", testACLConfig(t))

	assert.Equal(t,
		"-WRONGPASS invalid username-password pair or user is disabled.\r\n",
		h.send("AUTH monitor wrong"))
	assert.Equal(t, errNoAuth, h.send("GET k"))
}

func TestHandleConnectionACLAuthUnknownUsername(t *testing.T) {
	h := startHandleConnection(t, "", testACLConfig(t))

	assert.Equal(t,
		"-WRONGPASS invalid username-password pair or user is disabled.\r\n",
		h.send("AUTH nobody whatever"))
}

func TestHandleConnectionACLReadonlyUserAllowedReads(t *testing.T) {
	h := startHandleConnection(t, "", testACLConfig(t))

	assert.Equal(t, okReply, h.send("AUTH monitor monitor-secret"))
	assert.Equal(t, okReply, h.send("GET k"))
	assert.Equal(t, okReply, h.send("HGETALL k"))
	assert.EqualValues(t, 2, h.forwarded())
}

func TestHandleConnectionACLReadonlyUserDeniedWrites(t *testing.T) {
	h := startHandleConnection(t, "", testACLConfig(t))
	h.send("AUTH monitor monitor-secret")

	assert.Equal(t, errNoPerm("SET"), h.send("SET k v"))
	assert.Equal(t, errNoPerm("DEL"), h.send("DEL k"))
	assert.Equal(t, errNoPerm("CONFIG"), h.send("CONFIG GET maxmemory"))
	assert.Equal(t, errNoPerm("DEBUG"), h.send("DEBUG SLEEP 0"))
	assert.Equal(t, errNoPerm("FLUSHALL"), h.send("FLUSHALL"))
	assert.Equal(t, errNoPerm("SHUTDOWN"), h.send("SHUTDOWN"))
	assert.False(t, h.shutdownCalled())
	assert.EqualValues(t, 0, h.forwarded(), "none of the denied commands should ever reach cmdChan")
}

func TestHandleConnectionACLFullUserAllowedWrites(t *testing.T) {
	h := startHandleConnection(t, "", testACLConfig(t))
	h.send("AUTH app app-secret")

	assert.Equal(t, okReply, h.send("SET k v"))
	assert.Equal(t, okReply, h.send("CONFIG GET maxmemory"))
	assert.Equal(t, okReply, h.send("FLUSHALL"))
	assert.EqualValues(t, 3, h.forwarded())
}

// TestHandleConnectionACLReadonlyMultiExecAborts is the transactions
// analogue of TestHandleConnectionACLReadonlyUserDeniedWrites: a readonly
// user can't smuggle a writethrough MULTI/EXEC either — handleQueue rejects
// it at queue time, so EXEC never even reaches cmdChan.
func TestHandleConnectionACLReadonlyMultiExecAborts(t *testing.T) {
	h := startHandleConnection(t, "", testACLConfig(t))
	h.send("AUTH monitor monitor-secret")

	assert.Equal(t, okReply, h.send("MULTI"))
	assert.Equal(t, errNoPerm("SET"), h.send("SET x 1"))
	assert.Equal(t, "-EXECABORT Transaction discarded because of previous errors.\r\n", h.send("EXEC"))
	assert.EqualValues(t, 0, h.forwarded())
}

// TestHandleConnectionACLReadonlyCannotShutdownViaMulti guards the bypass
// this plan's implementation hit during development: SHUTDOWN is handled
// outside handleQueue (it's not queueable), so the inMulti carve-out in the
// role-gate switch case must not let it slip past role enforcement.
func TestHandleConnectionACLReadonlyCannotShutdownViaMulti(t *testing.T) {
	h := startHandleConnection(t, "", testACLConfig(t))
	h.send("AUTH monitor monitor-secret")

	assert.Equal(t, okReply, h.send("MULTI"))
	assert.Equal(t, errNoPerm("SHUTDOWN"), h.send("SHUTDOWN"))
	assert.False(t, h.shutdownCalled())
}

func TestHandleConnectionACLWhoAmIRequiresAuth(t *testing.T) {
	h := startHandleConnection(t, "", testACLConfig(t))

	assert.Equal(t, errNoAuth, h.send("ACL WHOAMI"))

	h.send("AUTH monitor monitor-secret")
	assert.Equal(t, bulkString("monitor"), h.send("ACL WHOAMI"))
}

func TestHandleConnectionACLList(t *testing.T) {
	h := startHandleConnection(t, "", testACLConfig(t))
	h.send("AUTH app app-secret")

	reply := h.send("ACL LIST")
	assert.Contains(t, reply, "user app role:full")
	assert.Contains(t, reply, "user monitor role:readonly")
}

func TestHandleConnectionACLOneArgAuthUsesDefaultUser(t *testing.T) {
	acl := &aclConfig{users: map[string]aclUser{
		"default": {Username: "default", Password: "default-secret", Role: roleFull},
	}}
	h := startHandleConnection(t, "", acl)

	assert.Equal(t, okReply, h.send("AUTH default-secret"))
	assert.Equal(t, bulkString("default"), h.send("ACL WHOAMI"))
}

func TestHandleConnectionACLOneArgAuthNoDefaultUserConfigured(t *testing.T) {
	h := startHandleConnection(t, "", testACLConfig(t)) // no "default" user

	assert.Equal(t,
		"-WRONGPASS invalid username-password pair or user is disabled.\r\n",
		h.send("AUTH anything"))
}

func TestHandleConnectionACLResetRequiresReAuth(t *testing.T) {
	h := startHandleConnection(t, "", testACLConfig(t))
	h.send("AUTH app app-secret")
	assert.Equal(t, bulkString("app"), h.send("ACL WHOAMI"))

	assert.Equal(t, "+RESET\r\n", h.send("RESET"))

	assert.Equal(t, errNoAuth, h.send("GET k"))
	assert.Equal(t, errNoAuth, h.send("ACL WHOAMI"))
}

func TestHandleConnectionQuitClosesConnection(t *testing.T) {
	h := startHandleConnection(t, "", nil)

	assert.Equal(t, okReply, h.send("QUIT"))

	// handleConnection has returned and closed its end; the peer's next
	// write must fail rather than silently succeed into nowhere. Exactly
	// where that surfaces — SetWriteDeadline or the Write itself — depends
	// on fine-grained scheduling (net.Pipe's Close is near-instant once
	// handleConnection returns), so either erroring is equally valid proof
	// the connection is gone.
	deadline := time.Now().Add(2 * time.Second)
	if err := h.clientConn.SetWriteDeadline(deadline); err != nil {
		return
	}
	_, err := h.clientConn.Write([]byte("PING\r\n"))
	assert.Error(t, err)
}

func TestHandleConnectionHelloReportsProtoTwoRegardlessOfRequest(t *testing.T) {
	for _, cmdLine := range []string{"HELLO", "HELLO 2", "HELLO 3"} {
		t.Run(cmdLine, func(t *testing.T) {
			h := startHandleConnection(t, "", nil)

			id := parseInteger(t, h.send("CLIENT ID"))

			expected := arrayReply(
				bulkString("server"), bulkString("kryptonkv"),
				bulkString("version"), bulkString("0.1.0"),
				bulkString("proto"), integer(2),
				bulkString("id"), integer(id),
				bulkString("mode"), bulkString("standalone"),
				bulkString("role"), bulkString("master"),
				bulkString("modules"), emptyArray,
			)
			assert.Equal(t, expected, h.send(cmdLine))
		})
	}
}

func TestHandleConnectionHelloRejectsUnsupportedProtover(t *testing.T) {
	h := startHandleConnection(t, "", nil)

	assert.Equal(t, "-NOPROTO unsupported protocol version\r\n", h.send("HELLO 9"))
}

func TestHandleConnectionHelloRequiresAuthWhenPasswordSet(t *testing.T) {
	h := startHandleConnection(t, "secret", nil)

	assert.Equal(t, errNoAuth, h.send("HELLO 2"))
}

func TestHandleConnectionHelloAuthClauseAuthenticates(t *testing.T) {
	h := startHandleConnection(t, "secret", nil)

	reply := h.send("HELLO 2 AUTH default secret")
	assert.True(t, strings.HasPrefix(reply, "*"), "HELLO should succeed once the AUTH clause checks out, got %q", reply)

	// The connection is now authenticated: a following data command is
	// forwarded instead of NOAUTH'd.
	assert.Equal(t, okReply, h.send("GET k"))
	assert.EqualValues(t, 1, h.forwarded())
}

func TestHandleConnectionHelloAuthClauseWrongPassword(t *testing.T) {
	h := startHandleConnection(t, "secret", nil)

	assert.Equal(t,
		"-WRONGPASS invalid username-password pair or user is disabled.\r\n",
		h.send("HELLO 2 AUTH default wrong"))
	assert.Equal(t, errNoAuth, h.send("GET k"))
}

func TestHandleConnectionClientIDGetnameSetname(t *testing.T) {
	h := startHandleConnection(t, "", nil)

	id1 := parseInteger(t, h.send("CLIENT ID"))
	id2 := parseInteger(t, h.send("CLIENT ID"))
	assert.Equal(t, id1, id2, "CLIENT ID is stable across calls on the same connection")

	assert.Equal(t, bulkString(""), h.send("CLIENT GETNAME"))

	assert.Equal(t, okReply, h.send("CLIENT SETNAME myapp"))
	assert.Equal(t, bulkString("myapp"), h.send("CLIENT GETNAME"))
}

func TestHandleConnectionClientSetnameRejectsSpaces(t *testing.T) {
	h := startHandleConnection(t, "", nil)

	assert.Equal(t,
		"-ERR Client names cannot contain spaces, newlines or special characters.\r\n",
		h.send(`CLIENT SETNAME "has space"`))
}

func TestHandleConnectionClientList(t *testing.T) {
	h := startHandleConnection(t, "", nil)

	id := parseInteger(t, h.send("CLIENT ID"))
	h.send("CLIENT SETNAME myapp")

	assert.Contains(t, h.registry.list(), "id="+strconv.Itoa(id))
	assert.Contains(t, h.registry.list(), "name=myapp")

	reply := h.send("CLIENT LIST")
	assert.Contains(t, reply, "name=myapp")
}

func TestHandleConnectionClientListRejectsFilters(t *testing.T) {
	h := startHandleConnection(t, "", nil)

	assert.Equal(t, "-ERR syntax error\r\n", h.send("CLIENT LIST ID 1"))
}

func TestHandleConnectionShutdownGatedByAuth(t *testing.T) {
	h := startHandleConnection(t, "secret", nil)

	assert.Equal(t, errNoAuth, h.send("SHUTDOWN"))
	assert.False(t, h.shutdownCalled())
}

func TestHandleConnectionShutdownTriggersInjectedFunc(t *testing.T) {
	h := startHandleConnection(t, "", nil)

	_, err := h.clientConn.Write([]byte("SHUTDOWN\r\n"))
	require.NoError(t, err)

	require.Eventually(t, h.shutdownCalled, 2*time.Second, 10*time.Millisecond)
	assert.EqualValues(t, 0, h.forwarded())
}

func TestHandleConnectionResetIsPreAuthReachable(t *testing.T) {
	h := startHandleConnection(t, "secret", nil)

	assert.Equal(t, "+RESET\r\n", h.send("RESET"))
}

func TestHandleConnectionResetDeauthenticates(t *testing.T) {
	h := startHandleConnection(t, "secret", nil)

	assert.Equal(t, okReply, h.send("AUTH secret"))
	assert.Equal(t, okReply, h.send("GET k"))
	assert.EqualValues(t, 1, h.forwarded())

	assert.Equal(t, "+RESET\r\n", h.send("RESET"))

	assert.Equal(t, errNoAuth, h.send("GET k"))
	assert.EqualValues(t, 1, h.forwarded()) // unchanged: the post-RESET GET never reached cmdChan
}

func TestHandleConnectionResetClearsName(t *testing.T) {
	h := startHandleConnection(t, "", nil)

	assert.Equal(t, okReply, h.send("CLIENT SETNAME myapp"))
	assert.Equal(t, bulkString("myapp"), h.send("CLIENT GETNAME"))

	assert.Equal(t, "+RESET\r\n", h.send("RESET"))

	assert.Equal(t, bulkString(""), h.send("CLIENT GETNAME"))
}

// txnEnv is a real stateProcessor + Datastore shared across multiple
// simulated client connections. Transaction tests — unlike everything else
// in this file — need actual command execution and real Datastore.versions,
// which the usual harness's fake stateProcessor (always replies okReply)
// can't exercise.
type txnEnv struct {
	t        *testing.T
	store    *Datastore
	cmdChan  chan CkvCommand
	registry *clientRegistry
	repl     *replicationController
}

func newTxnEnv(t *testing.T) *txnEnv {
	t.Helper()
	store := NewDatastore()
	cmdChan := make(chan CkvCommand)
	go stateProcessor(cmdChan, store, "unused-db-for-txn-tests", 1<<30)
	t.Cleanup(func() { close(cmdChan) })
	return &txnEnv{t: t, store: store, cmdChan: cmdChan, registry: newClientRegistry(), repl: &replicationController{}}
}

// client wires one more simulated connection against this shared backend.
// cmdChan is NOT closed when this connection's handleConnection returns —
// other clients sharing it may still be running; only newTxnEnv's own
// t.Cleanup closes it, once every client in the test is done.
func (e *txnEnv) client(requirePass string, acl *aclConfig) *harness {
	t := e.t
	t.Helper()

	clientConn, serverConn := net.Pipe()
	deadline := time.Now().Add(5 * time.Second)
	require.NoError(t, clientConn.SetDeadline(deadline))
	require.NoError(t, serverConn.SetDeadline(deadline))

	var shutdownCalled atomic.Bool
	connDone := make(chan struct{})
	go func() {
		defer close(connDone)
		handleConnection(serverConn, e.cmdChan, requirePass, acl, e.registry, func() {
			shutdownCalled.Store(true)
		}, e.repl)
	}()

	reader := bufio.NewReader(clientConn)
	t.Cleanup(func() {
		_ = clientConn.Close()
		<-connDone
	})

	return &harness{
		send: func(cmdLine string) string {
			t.Helper()
			_, err := clientConn.Write([]byte(cmdLine + "\r\n"))
			require.NoError(t, err)
			return readReply(t, reader)
		},
		registry:       e.registry,
		shutdownCalled: shutdownCalled.Load,
		clientConn:     clientConn,
	}
}

func TestMultiExecRunsQueuedCommandsInOrder(t *testing.T) {
	env := newTxnEnv(t)
	c := env.client("", nil)

	assert.Equal(t, okReply, c.send("MULTI"))
	assert.Equal(t, "+QUEUED\r\n", c.send("SET k 10"))
	assert.Equal(t, "+QUEUED\r\n", c.send("INCR k"))
	assert.Equal(t, "+QUEUED\r\n", c.send("GET k"))

	assert.Equal(t, arrayReply(okReply, integer64(11), bulkString("11")), c.send("EXEC"))
	assert.Equal(t, bulkString("11"), c.send("GET k"))
}

func TestMultiNestedErrorsWithoutClearingQueue(t *testing.T) {
	env := newTxnEnv(t)
	c := env.client("", nil)

	assert.Equal(t, okReply, c.send("MULTI"))
	assert.Equal(t, "+QUEUED\r\n", c.send("SET k v"))
	assert.Equal(t, "-ERR MULTI calls can not be nested\r\n", c.send("MULTI"))

	// The original queue survives the rejected nested MULTI.
	assert.Equal(t, arrayReply(okReply), c.send("EXEC"))
	assert.Equal(t, bulkString("v"), c.send("GET k"))
}

func TestExecWithoutMultiErrors(t *testing.T) {
	env := newTxnEnv(t)
	c := env.client("", nil)
	assert.Equal(t, "-ERR EXEC without MULTI\r\n", c.send("EXEC"))
}

func TestDiscardWithoutMultiErrors(t *testing.T) {
	env := newTxnEnv(t)
	c := env.client("", nil)
	assert.Equal(t, "-ERR DISCARD without MULTI\r\n", c.send("DISCARD"))
}

func TestDiscardClearsQueuedCommands(t *testing.T) {
	env := newTxnEnv(t)
	c := env.client("", nil)

	assert.Equal(t, okReply, c.send("MULTI"))
	assert.Equal(t, "+QUEUED\r\n", c.send("SET k v"))
	assert.Equal(t, okReply, c.send("DISCARD"))

	assert.Equal(t, "-ERR EXEC without MULTI\r\n", c.send("EXEC"))
	assert.Equal(t, nilBulk, c.send("GET k")) // the queued SET never ran
}

func TestExecAbortsOnQueueTimeUnknownCommand(t *testing.T) {
	env := newTxnEnv(t)
	c := env.client("", nil)

	assert.Equal(t, okReply, c.send("MULTI"))
	assert.Equal(t, "-ERR unknown command 'BOGUSCMD'\r\n", c.send("BOGUSCMD"))
	assert.Equal(t, "+QUEUED\r\n", c.send("SET k v")) // still queued normally

	assert.Equal(t, "-EXECABORT Transaction discarded because of previous errors.\r\n", c.send("EXEC"))
	assert.Equal(t, nilBulk, c.send("GET k")) // the queued SET never ran either
}

func TestWatchExecSucceedsWithoutInterference(t *testing.T) {
	env := newTxnEnv(t)
	c := env.client("", nil)

	c.send("SET k v")
	assert.Equal(t, okReply, c.send("WATCH k"))
	assert.Equal(t, okReply, c.send("MULTI"))
	assert.Equal(t, "+QUEUED\r\n", c.send("SET k v2"))

	assert.Equal(t, arrayReply(okReply), c.send("EXEC"))
	assert.Equal(t, bulkString("v2"), c.send("GET k"))
}

// TestWatchExecAbortsOnCrossConnectionChange is the crux case: a WATCHed
// key modified by a different connection must abort the transaction — this
// is exactly what the EXECBATCH-carries-the-whole-batch design in
// datastore.go exists to make safe to even ask about.
func TestWatchExecAbortsOnCrossConnectionChange(t *testing.T) {
	env := newTxnEnv(t)
	a := env.client("", nil)
	b := env.client("", nil)

	a.send("SET k original")
	assert.Equal(t, okReply, a.send("WATCH k"))
	assert.Equal(t, okReply, a.send("MULTI"))
	assert.Equal(t, "+QUEUED\r\n", a.send("SET k from-a"))

	assert.Equal(t, okReply, b.send("SET k from-b"))

	assert.Equal(t, nilArray, a.send("EXEC"))
	assert.Equal(t, bulkString("from-b"), a.send("GET k")) // a's queued write never ran
}

func TestWatchInsideMultiErrors(t *testing.T) {
	env := newTxnEnv(t)
	c := env.client("", nil)

	assert.Equal(t, okReply, c.send("MULTI"))
	assert.Equal(t, "-ERR WATCH inside MULTI is not allowed\r\n", c.send("WATCH k"))
}

func TestResetMidMultiClearsTransaction(t *testing.T) {
	env := newTxnEnv(t)
	c := env.client("", nil)

	assert.Equal(t, okReply, c.send("MULTI"))
	assert.Equal(t, "+QUEUED\r\n", c.send("SET k v"))
	assert.Equal(t, "+RESET\r\n", c.send("RESET"))

	assert.Equal(t, "-ERR EXEC without MULTI\r\n", c.send("EXEC"))
}

// Internal stateProcessor pseudo-ops must be unreachable from the wire: they
// read payload fields a client can't set, so they either block the writer
// goroutine forever (WATCHVERSIONS, REPLSYNC) or wipe the keyspace (REPLLOAD).
func TestHandleConnectionRejectsInternalPseudoOps(t *testing.T) {
	h := startHandleConnection(t, "", nil)

	for _, op := range []string{"WATCHVERSIONS k", "WATCHRELEASE k", "FINALSAVE", "REPLSYNC", "REPLLOAD", "REPLDETACH", "EXPIRECYCLE", "AUTOSAVE", "EXECBATCH", "nosuchcommand"} {
		reply := h.send(op)
		assert.True(t, strings.HasPrefix(reply, "-ERR unknown command"), "%s: got %q", op, reply)
	}
	assert.EqualValues(t, 0, h.forwarded())

	// Real commands, including the two stateProcessor handles itself, still go through.
	assert.Equal(t, okReply, h.send("GET k"))
	assert.Equal(t, okReply, h.send("SAVE"))
	assert.Equal(t, okReply, h.send("BGSAVE"))
	assert.EqualValues(t, 3, h.forwarded())
}

// TestHandleConnectionDropsHTTPWithoutRunningItsBody is the cross-protocol
// case: a browser POSTing to the port must be disconnected at the request
// line, before any line of its body runs as a command.
func TestHandleConnectionDropsHTTPWithoutRunningItsBody(t *testing.T) {
	h := startHandleConnection(t, "", nil)

	go func() {
		// The server hangs up mid-request, so this write may fail; that's expected.
		_, _ = h.clientConn.Write([]byte("POST / HTTP/1.1\r\nHost: 127.0.0.1:6379\r\nContent-Type: text/plain\r\n\r\nFLUSHALL\r\nCONFIG SET dir /tmp\r\n"))
	}()

	buf := make([]byte, 64)
	n, err := h.clientConn.Read(buf)
	assert.Zero(t, n, "nothing should be written back to an HTTP client, got %q", buf[:n])
	assert.ErrorIs(t, err, io.EOF)
	assert.EqualValues(t, 0, h.forwarded())
}

func shrinkPreAuthTimeout(t *testing.T, d time.Duration) {
	t.Helper()
	prev := preAuthTimeout
	preAuthTimeout = d
	t.Cleanup(func() { preAuthTimeout = prev })
}

// TestHandleConnectionDropsUnauthenticatedPeerAfterDeadline proves an idle
// socket that never logs in cannot hold its slot: the deadline is absolute,
// so even a peer that keeps talking (wrongly) is cut off.
func TestHandleConnectionDropsUnauthenticatedPeerAfterDeadline(t *testing.T) {
	shrinkPreAuthTimeout(t, 150*time.Millisecond)
	h := startHandleConnection(t, "secret", nil)

	start := time.Now()
	_ = h.clientConn.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, err := h.clientConn.Read(make([]byte, 1))
	assert.ErrorIs(t, err, io.EOF, "server should hang up on an idle unauthenticated peer")
	assert.Less(t, time.Since(start), 2*time.Second)
}

func TestHandleConnectionPreAuthDeadlineIsNotExtendedByTraffic(t *testing.T) {
	shrinkPreAuthTimeout(t, 300*time.Millisecond)
	h := startHandleConnection(t, "secret", nil)

	start := time.Now()
	for time.Since(start) < 2*time.Second {
		if _, err := h.clientConn.Write([]byte("PING\r\n")); err != nil {
			break
		}
		_ = h.clientConn.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := h.clientConn.Read(make([]byte, 64)); err != nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	assert.Less(t, time.Since(start), 1500*time.Millisecond, "chatty unauthenticated peer outlived the deadline")
}

// A peer that has not authenticated and sends PINGs without reading the replies blocks the server in Write
// once the socket buffers fill, and only the stall time (30 s) ended it: the pre-auth deadline was looked at
// by reads alone, so a slot was held about three times as long as --preauth-timeout says (review round 13,
// R13-L8). On a pipe there is no buffer, so the first reply blocks.
func TestHandleConnectionPreAuthDeadlineAlsoBoundsAWriteThePeerDoesNotTake(t *testing.T) {
	shrinkPreAuthTimeout(t, 300*time.Millisecond)
	prev := clientStallTimeout
	clientStallTimeout = 3 * time.Second
	t.Cleanup(func() { clientStallTimeout = prev })
	h := startHandleConnection(t, "secret", nil)

	start := time.Now()
	_, err := h.clientConn.Write([]byte("PING\r\n")) // answered with -NOAUTH, which nobody reads
	require.NoError(t, err)
	// Never read. The server closes its end once its write is cut off.
	require.Eventually(t, func() bool {
		_ = h.clientConn.SetWriteDeadline(time.Now().Add(20 * time.Millisecond))
		_, err := h.clientConn.Write([]byte("PING\r\n"))
		return errors.Is(err, io.ErrClosedPipe) || errors.Is(err, io.EOF)
	}, 2500*time.Millisecond, 20*time.Millisecond, "the connection was still held after the pre-auth deadline")
	assert.Less(t, time.Since(start), 1500*time.Millisecond, "cut at about --preauth-timeout, not at the 3 s stall")
}

// A peer that authenticates in time is not cut off by it, for its reply or later ones, and a reply it is
// slow to take after authenticating is held to the stall, as ever.
func TestAnAuthenticatedPeersRepliesAreNotHeldToThePreAuthDeadline(t *testing.T) {
	shrinkPreAuthTimeout(t, 150*time.Millisecond)
	h := startHandleConnection(t, "secret", nil)

	require.Equal(t, okReply, h.send("AUTH secret"))
	time.Sleep(400 * time.Millisecond) // past the deadline
	assert.Equal(t, okReply, h.send("GET k"), "the write of a reply after it is not bounded by it")
}

func TestHandleConnectionAuthenticatedPeerOutlivesPreAuthDeadline(t *testing.T) {
	shrinkPreAuthTimeout(t, 150*time.Millisecond)
	h := startHandleConnection(t, "secret", nil)

	require.Equal(t, okReply, h.send("AUTH secret"))
	time.Sleep(400 * time.Millisecond)
	assert.Equal(t, okReply, h.send("GET k"), "a logged-in connection must not be cut off by the pre-auth deadline")
}

func TestHandleConnectionNoAuthConfiguredHasNoPreAuthDeadline(t *testing.T) {
	shrinkPreAuthTimeout(t, 100*time.Millisecond)
	h := startHandleConnection(t, "", nil)

	time.Sleep(300 * time.Millisecond)
	assert.Equal(t, okReply, h.send("GET k"))
}

func TestHandleConnectionRejectsOversizedUnauthenticatedCommand(t *testing.T) {
	h := startHandleConnection(t, "secret", nil)

	go func() {
		// The server hangs up after the header, so the payload write may fail.
		_, _ = h.clientConn.Write([]byte("*2\r\n$3\r\nSET\r\n$67108864\r\n"))
	}()
	reply := readReply(t, bufio.NewReader(h.clientConn))
	assert.Contains(t, reply, "request too large before authentication")
	assert.EqualValues(t, 0, h.forwarded())
}

// R7-L2: a budget too small for the biggest reply allowed makes that reply a permanent error.
func TestCheckClientBuffersRefusesABudgetThatCannotHoldAMaximalReply(t *testing.T) {
	const mb = 1 << 20
	assert.NoError(t, checkClientBuffers(0, 128*mb), "0 is no limit")
	assert.NoError(t, checkClientBuffers(1024*mb, 128*mb), "the defaults")
	assert.NoError(t, checkClientBuffers(256*mb, 128*mb), "exactly twice")
	err := checkClientBuffers(64*mb, 128*mb)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--max-client-buffers")
	assert.Contains(t, err.Error(), "at least 268435456")
	assert.Error(t, checkClientBuffers(255*mb, 128*mb))
}

// R7-L23: loadKMSConfig refuses a provider that is not supported and an endpoint the
// plaintext keyring key would cross the network to in clear.
func TestLoadKMSConfigRefusesAnInsecureEndpointAndAnUnknownProvider(t *testing.T) {
	write := func(body string) string {
		path := filepath.Join(t.TempDir(), "kms.json")
		require.NoError(t, os.WriteFile(path, []byte(body), 0o600))
		return path
	}
	cfg, err := loadKMSConfig(write(`{"provider":"aws-kms","region":"r","key_id":"k","endpoint":"https://kms.example"}`))
	require.NoError(t, err)
	assert.Equal(t, "https://kms.example", cfg.Endpoint)
	_, err = loadKMSConfig(write(`{"provider":"aws-kms","region":"r","key_id":"k","endpoint":"http://kms.internal"}`))
	assert.ErrorContains(t, err, "plain http")
	_, err = loadKMSConfig(write(`{"provider":"vault","region":"r","key_id":"k"}`))
	assert.ErrorContains(t, err, "unsupported KMS provider")
}

// --- the admin role, and who may change the server's limits (review round 13, R13-L7) ---

// With --maxmemory 1MiB, `SETRANGE k 5000000 x` answered -OOM and, after `CONFIG SET maxmemory 0` from any
// user that could write, :5000001: the limit bound nobody it was meant for. In ACL mode only an admin
// changes the limits; one credential outside it is allowed, as ever.
func testACLConfigWithAdmin() *aclConfig {
	return &aclConfig{users: map[string]aclUser{
		"ops":     {Username: "ops", Password: "ops-secret", Role: roleAdmin},
		"app":     {Username: "app", Password: "app-secret", Role: roleFull},
		"monitor": {Username: "monitor", Password: "monitor-secret", Role: roleReadonly},
	}}
}

func TestOnlyAnAdminMayChangeTheLimitsInACLMode(t *testing.T) {
	h := startHandleConnection(t, "", testACLConfigWithAdmin())

	require.Equal(t, okReply, h.send("AUTH app app-secret"))
	for _, c := range []string{"CONFIG SET maxmemory 0", "config set MAXMEMORY 0", "CONFIG SET maxmemory-policy noeviction", "CONFIG set Maxmemory-Policy allkeys-lru"} {
		assert.Equal(t, errNoPermLimits, h.send(c), c)
	}
	assert.EqualValues(t, 0, h.forwarded(), "a full user's change of a limit never reaches the store")
	assert.Equal(t, okReply, h.send("CONFIG GET maxmemory"), "reading them is allowed")
	assert.Equal(t, okReply, h.send("CONFIG SET appendonly no"), "and CONFIG SET of what is not a limit")
	assert.Equal(t, okReply, h.send("SET k v"), "and everything else a full user does")
	forwarded := h.forwarded()

	require.Equal(t, okReply, h.send("AUTH ops ops-secret"))
	assert.Equal(t, okReply, h.send("CONFIG SET maxmemory 0"))
	assert.Equal(t, okReply, h.send("CONFIG SET maxmemory-policy noeviction"))
	assert.EqualValues(t, forwarded+2, h.forwarded(), "an admin's reaches it")
	assert.Equal(t, okReply, h.send("SET k v"), "and an admin does what full does")
}

func TestAReadonlyUserStillMayNotConfigAtAll(t *testing.T) {
	h := startHandleConnection(t, "", testACLConfigWithAdmin())
	require.Equal(t, okReply, h.send("AUTH monitor monitor-secret"))
	assert.Equal(t, errNoPerm("CONFIG"), h.send("CONFIG SET maxmemory 0"), "refused as before, by the readonly gate")
	assert.Equal(t, errNoPerm("CONFIG"), h.send("CONFIG GET maxmemory"))
}

func TestWithOneCredentialOrNoneTheLimitsAreChangeableAsBefore(t *testing.T) {
	for name, requirePass := range map[string]string{"no auth": "", "requirepass": "secret"} {
		h := startHandleConnection(t, requirePass, nil)
		if requirePass != "" {
			require.Equal(t, okReply, h.send("AUTH secret"), name)
		}
		assert.Equal(t, okReply, h.send("CONFIG SET maxmemory 0"), name)
		assert.Equal(t, okReply, h.send("CONFIG SET maxmemory-policy noeviction"), name)
	}
}

func TestAQueuedChangeOfALimitIsRefusedForANonAdminAtQueueTimeAndAtExec(t *testing.T) {
	h := startHandleConnection(t, "", testACLConfigWithAdmin())
	require.Equal(t, okReply, h.send("AUTH app app-secret"))

	require.Equal(t, okReply, h.send("MULTI"))
	assert.Equal(t, errNoPermLimits, h.send("CONFIG SET maxmemory 0"), "refused when queued")
	assert.Contains(t, h.send("EXEC"), "EXECABORT", "and the transaction is discarded")
	assert.EqualValues(t, 0, h.forwarded())

	// Queued by an admin, then the connection becomes someone else before EXEC: refused whole, nothing runs.
	require.Equal(t, okReply, h.send("AUTH ops ops-secret"))
	require.Equal(t, okReply, h.send("MULTI"))
	require.Equal(t, "+QUEUED\r\n", h.send("CONFIG SET maxmemory 0"))
	require.Equal(t, "+QUEUED\r\n", h.send("SET k v"))
	require.Equal(t, okReply, h.send("AUTH app app-secret"))
	assert.Equal(t, errExecNoLongerPermitted, h.send("EXEC"))
	assert.EqualValues(t, 0, h.forwarded(), "none of it ran")
}

func TestTheAdminRoleIsAcceptedInTheACLFileAndListed(t *testing.T) {
	path := writeACLFile(t, `[{"username":"ops","password":"x","role":"admin"},{"username":"app","password":"y","role":"full"}]`)
	acl, err := loadACLFile(path)
	require.NoError(t, err)
	u, ok := acl.authenticate("ops", "x")
	require.True(t, ok)
	assert.Equal(t, roleAdmin, u.Role)
	assert.Contains(t, acl.listDescriptions(), "user ops role:admin")

	_, err = loadACLFile(writeACLFile(t, `[{"username":"ops","password":"x","role":"root"}]`))
	require.Error(t, err)
	assert.Contains(t, err.Error(), `"admin"`, "the message names the roles there are")
}

// --- ACL LOAD, and a connection whose user is gone (review round 13, R13-N6) ---

// There was no reload, and a connection that had authenticated lived on whatever was done to its user. ACL LOAD
// (admin only) reads the file again; the connections of users that were removed or whose password or role
// changed are closed at their next command; the others go on.
func aclFileWith(t *testing.T, users ...aclUser) (*aclConfig, func(...aclUser)) {
	t.Helper()
	write := func(us ...aclUser) string {
		b, err := json.Marshal(us)
		require.NoError(t, err)
		return string(b)
	}
	path := writeACLFile(t, write(users...))
	acl, err := loadACLFile(path)
	require.NoError(t, err)
	return acl, func(us ...aclUser) { require.NoError(t, os.WriteFile(path, []byte(write(us...)), 0o600)) }
}

func TestACLLoadClosesTheConnectionsOfUsersRemovedOrChangedAndKeepsTheRest(t *testing.T) {
	ops := aclUser{Username: "ops", Password: "ops-secret", Role: roleAdmin}
	app := aclUser{Username: "app", Password: "app-secret", Role: roleFull}
	mon := aclUser{Username: "mon", Password: "mon-secret", Role: roleReadonly}
	acl, rewrite := aclFileWith(t, ops, app, mon)
	hOps, hApp, hMon := startHandleConnection(t, "", acl), startHandleConnection(t, "", acl), startHandleConnection(t, "", acl)
	require.Equal(t, okReply, hOps.send("AUTH ops ops-secret"))
	require.Equal(t, okReply, hApp.send("AUTH app app-secret"))
	require.Equal(t, okReply, hMon.send("AUTH mon mon-secret"))

	app.Password = "app-new-secret" // changed
	rewrite(ops, app)               // mon removed
	assert.Equal(t, okReply, hOps.send("ACL LOAD"))

	assert.Equal(t, errACLChanged, hApp.send("GET k"), "its password was changed: told so, at its next command")
	assert.Equal(t, errACLChanged, hMon.send("GET k"), "its user was removed")
	for _, h := range []*harness{hApp, hMon} {
		_ = h.clientConn.SetWriteDeadline(time.Now().Add(time.Second))
		buf := make([]byte, 1)
		_ = h.clientConn.SetReadDeadline(time.Now().Add(time.Second))
		_, err := h.clientConn.Read(buf)
		assert.ErrorIs(t, err, io.EOF, "and the connection is closed")
	}
	assert.Equal(t, okReply, hOps.send("GET k"), "a user the reload did not touch goes on")

	// A new login is under the new list.
	late := startHandleConnection(t, "", acl)
	assert.Equal(t, errWrongPass, late.send("AUTH app app-secret"), "the old password")
	assert.Equal(t, okReply, late.send("AUTH app app-new-secret"))
	assert.Equal(t, errWrongPass, late.send("AUTH mon mon-secret"), "a removed user")
}

func TestACLLoadAlsoClosesAConnectionWhoseRoleChanged(t *testing.T) {
	ops := aclUser{Username: "ops", Password: "ops-secret", Role: roleAdmin}
	app := aclUser{Username: "app", Password: "app-secret", Role: roleFull}
	acl, rewrite := aclFileWith(t, ops, app)
	hOps, hApp := startHandleConnection(t, "", acl), startHandleConnection(t, "", acl)
	require.Equal(t, okReply, hOps.send("AUTH ops ops-secret"))
	require.Equal(t, okReply, hApp.send("AUTH app app-secret"))
	require.Equal(t, okReply, hApp.send("SET k v"))

	app.Role = roleReadonly
	rewrite(ops, app)
	require.Equal(t, okReply, hOps.send("ACL LOAD"))

	assert.Equal(t, errACLChanged, hApp.send("SET k v"), "not let go on as a full user: it reconnects as what it now is")
}

func TestACLLoadIsForAnAdminAndKeepsTheListWhenTheFileIsBad(t *testing.T) {
	ops := aclUser{Username: "ops", Password: "ops-secret", Role: roleAdmin}
	app := aclUser{Username: "app", Password: "app-secret", Role: roleFull}
	acl, _ := aclFileWith(t, ops, app)
	hApp := startHandleConnection(t, "", acl)
	require.Equal(t, okReply, hApp.send("AUTH app app-secret"))
	assert.Equal(t, errNoPerm("acl|load"), hApp.send("ACL LOAD"), "a full user may not")

	require.NoError(t, os.WriteFile(acl.path, []byte(`[{"username":"ops","password":"x","role":"nonsense"}]`), 0o600))
	hOps := startHandleConnection(t, "", acl)
	require.Equal(t, okReply, hOps.send("AUTH ops ops-secret"))
	reply := hOps.send("ACL LOAD")
	assert.Contains(t, reply, "the list in use is unchanged")
	assert.True(t, strings.HasPrefix(reply, "-ERR "))
	assert.Equal(t, okReply, hApp.send("GET k"), "nobody was disturbed by a file that did not load")
	_, ok := acl.authenticate("app", "app-secret")
	assert.True(t, ok)

	// With no ACL file at all there is nothing to load.
	none := startHandleConnection(t, "", nil)
	assert.Contains(t, none.send("ACL LOAD"), "needs --acl-file")
}

func TestReloadCountsWhatChangedAndOnlyAValidFileReplacesTheList(t *testing.T) {
	a := aclUser{Username: "a", Password: "pa", Role: roleFull}
	b := aclUser{Username: "b", Password: "pb", Role: roleFull}
	acl, rewrite := aclFileWith(t, a, b)
	require.EqualValues(t, 0, acl.generation())

	b.Password = "pb2"
	c := aclUser{Username: "c", Password: "pc", Role: roleReadonly}
	rewrite(b, c)
	removed, changed, added, err := acl.reload()
	require.NoError(t, err)
	assert.Equal(t, [3]int{1, 1, 1}, [3]int{removed, changed, added})
	assert.EqualValues(t, 1, acl.generation())
	_, ok := acl.lookup("a")
	assert.False(t, ok)

	require.NoError(t, os.WriteFile(acl.path, []byte("not json"), 0o600))
	_, _, _, err = acl.reload()
	require.Error(t, err)
	assert.EqualValues(t, 1, acl.generation(), "a file that does not load changes nothing")
	_, ok = acl.lookup("c")
	assert.True(t, ok)

	_, _, _, err = (&aclConfig{users: map[string]aclUser{}}).reload()
	assert.Error(t, err, "a list that did not come from a file cannot be reloaded")
}

// --- an established replica link whose user was removed (review round 15, R15-1) ---

// SYNC hands the connection to serveReplica, which sends and never reads another command, so the per-command
// check of ACL LOAD never reached it: a replica credential that was removed went on receiving every write.
func TestACLLoadCutsAnEstablishedReplicaStreamOfARemovedUser(t *testing.T) {
	ops := aclUser{Username: "ops", Password: "ops-secret", Role: roleAdmin}
	repl := aclUser{Username: "repl", Password: "repl-secret", Role: roleReplica}
	acl, rewrite := aclFileWith(t, ops, repl)

	store := NewDatastore()
	store.syncInterval = 0
	cmdChan := make(chan CkvCommand)
	go stateProcessor(cmdChan, store, "r15-1-primary", 1<<30)
	t.Cleanup(func() { close(cmdChan) })

	connect := func() net.Conn {
		serverConn, clientConn := net.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			handleConnection(serverConn, cmdChan, "", acl, newClientRegistry(), func() {}, nil)
		}()
		t.Cleanup(func() {
			_ = clientConn.Close()
			<-done
		})
		require.NoError(t, clientConn.SetDeadline(time.Now().Add(5*time.Second)))
		return clientConn
	}
	login := func(c net.Conn, br *bufio.Reader, user, pass string) {
		_, err := c.Write([]byte("AUTH " + user + " " + pass + "\r\n"))
		require.NoError(t, err)
		require.Equal(t, okReply, readReply(t, br))
	}

	opsConn := connect()
	opsR := bufio.NewReader(opsConn)
	login(opsConn, opsR, "ops", "ops-secret")

	replConn := connect()
	replR := bufio.NewReader(replConn)
	login(replConn, replR, "repl", "repl-secret")
	_, err := replConn.Write([]byte("SYNC\r\n"))
	require.NoError(t, err)
	readReply(t, replR) // the snapshot
	rr := &respReader{r: replR}

	// While the user is in the list, a write is streamed.
	_, err = opsConn.Write([]byte("SET before_revoke v\r\n"))
	require.NoError(t, err)
	require.Equal(t, okReply, readReply(t, opsR))
	for {
		args, err := rr.ReadCommand()
		require.NoError(t, err)
		if len(args) > 0 && args[0] == "SET" {
			assert.Equal(t, "before_revoke", args[1])
			break
		}
	}

	rewrite(ops) // repl removed
	_, err = opsConn.Write([]byte("ACL LOAD\r\n"))
	require.NoError(t, err)
	require.Equal(t, okReply, readReply(t, opsR))

	_, err = opsConn.Write([]byte("SET after_revoke secret_after_revoke\r\n"))
	require.NoError(t, err)
	require.Equal(t, okReply, readReply(t, opsR))

	// Whatever is left on the link is not that write, and the link is closed.
	for {
		args, err := rr.ReadCommand()
		if err != nil {
			assert.ErrorIs(t, err, io.EOF, "the stream was cut")
			break
		}
		assert.NotContains(t, args, "after_revoke", "a write after the revocation was streamed to the removed user")
	}
}

// --- a watched key that has passed its TTL aborts EXEC (review round 16, R16-10) ---

// steppedClock gives the store a clock the test moves, set before anything runs on it.
func steppedClock(env *txnEnv) (advance func(time.Duration)) {
	var ms atomic.Int64
	ms.Store(time.Now().UnixMilli())
	env.store.now = func() time.Time { return time.UnixMilli(ms.Load()) }
	return func(d time.Duration) { ms.Add(d.Milliseconds()) }
}

// The review's case: SET ctr 10 EX 5, WATCH, the TTL passes with nothing to remove the key (no read,
// no write, no expire cycle), and the transaction was let through, a compare-and-set on a value
// that was no longer there. Redis aborts it.
func TestExecAbortsWhenAWatchedKeyExpiredBeforeIt(t *testing.T) {
	env := newTxnEnv(t)
	advance := steppedClock(env)
	c := env.client("", nil)

	assert.Equal(t, okReply, c.send("SET ctr 10 EX 5"))
	assert.Equal(t, okReply, c.send("WATCH ctr"))
	assert.Equal(t, bulkString("10"), c.send("GET ctr"))
	advance(6 * time.Second) // nothing touches the key
	assert.Equal(t, okReply, c.send("MULTI"))
	assert.Equal(t, "+QUEUED\r\n", c.send("SET ctr 11"))

	assert.Equal(t, nilArray, c.send("EXEC"), "the value the transaction was based on is gone")
	assert.Equal(t, nilBulk, c.send("GET ctr"), "and what it would have written was not written")
}

// With no GET between: the same, and the key is removed by the EXEC's own check (counted as expired).
func TestExecAbortsWhenAWatchedKeyExpiredAndNothingReadItInBetween(t *testing.T) {
	env := newTxnEnv(t)
	advance := steppedClock(env)
	c := env.client("", nil)
	assert.Equal(t, okReply, c.send("SET ctr 10 PX 1000"))
	assert.Equal(t, okReply, c.send("WATCH ctr"))
	advance(2 * time.Second)
	assert.Equal(t, okReply, c.send("MULTI"))
	assert.Equal(t, "+QUEUED\r\n", c.send("INCR ctr"))

	assert.Equal(t, nilArray, c.send("EXEC"))
	assert.Equal(t, int64(1), env.store.expiredKeys)
}

// A key that has not expired yet does not abort, and a key that was already past its TTL when it
// was WATCHed does not either: the client saw it as absent, so its expiry is not a change made after
// the WATCH (as in Redis). The check at EXEC alone would have aborted that one.
func TestExecIsNotAbortedByAKeyThatHasNotExpiredOrWasAlreadyExpiredAtWatch(t *testing.T) {
	env := newTxnEnv(t)
	advance := steppedClock(env)
	c := env.client("", nil)

	assert.Equal(t, okReply, c.send("SET live v EX 100"))
	assert.Equal(t, okReply, c.send("WATCH live"))
	advance(10 * time.Second) // well inside its TTL
	assert.Equal(t, okReply, c.send("MULTI"))
	assert.Equal(t, "+QUEUED\r\n", c.send("SET live v2"))
	assert.Equal(t, arrayReply(okReply), c.send("EXEC"), "not expired: not aborted")

	assert.Equal(t, okReply, c.send("SET old v PX 1000"))
	advance(5 * time.Second) // past its TTL, and nothing has removed it
	assert.Equal(t, okReply, c.send("WATCH old"))
	assert.Equal(t, okReply, c.send("MULTI"))
	assert.Equal(t, "+QUEUED\r\n", c.send("SET old new"))
	assert.Equal(t, arrayReply(okReply), c.send("EXEC"), "already expired when watched: not aborted")
	assert.Equal(t, bulkString("new"), c.send("GET old"))
}

// Another connection's write still aborts, as before; and a watched key without a TTL is not looked at.
func TestExecStillAbortsOnAChangeAndIgnoresWatchedKeysWithoutATTL(t *testing.T) {
	env := newTxnEnv(t)
	steppedClock(env)
	a, b := env.client("", nil), env.client("", nil)
	a.send("SET plain v")
	a.send("SET ttl v EX 100")
	assert.Equal(t, okReply, a.send("WATCH plain ttl"))
	assert.Equal(t, okReply, b.send("SET plain other"))
	assert.Equal(t, okReply, a.send("MULTI"))
	assert.Equal(t, "+QUEUED\r\n", a.send("SET plain mine"))
	assert.Equal(t, nilArray, a.send("EXEC"))
}

// The helper itself: it expires and counts what it removes, but is not a read (no hit or miss), does
// nothing for a key that is not due, and does nothing on a replica, which never expires a key itself.
func TestExpireIfDueExpiresWithoutCountingARead(t *testing.T) {
	store := NewDatastore()
	now := time.Now()
	store.now = func() time.Time { return now }
	runCmd(store, "SET", "k", "v", "PX", "1000")
	hits, misses := store.keyspaceHits, store.keyspaceMisses

	store.expireIfDue("k")
	assert.Contains(t, store.keys, "k", "not due yet")
	store.expireIfDue("absent")
	now = now.Add(2 * time.Second)

	store.asReplica = true
	store.expireIfDue("k")
	assert.Contains(t, store.keys, "k", "a replica leaves it for the primary's DEL")
	store.asReplica = false

	store.replicated = true
	store.expireIfDue("k")
	assert.Contains(t, store.keys, "k", "as does one applying the primary's stream")
	store.replicated = false

	store.expireIfDue("k")
	assert.NotContains(t, store.keys, "k")
	assert.Equal(t, int64(1), store.expiredKeys)
	assert.Equal(t, 1, store.implicitChanges, "a removal nobody asked for, counted for --save-min-changes")
	assert.Equal(t, hits, store.keyspaceHits, "not a client's read")
	assert.Equal(t, misses, store.keyspaceMisses)
}
