package main

import (
	"bufio"
	"io"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestArrayReply(t *testing.T) {
	assert.Equal(t, "*0\r\n", arrayReply())
	assert.Equal(t, emptyArray, arrayReply())

	assert.Equal(t, "*2\r\n$1\r\na\r\n:1\r\n", arrayReply(bulkString("a"), integer(1)))

	// Nesting composes the same way RESP itself nests.
	nested := arrayReply(bulkString("x"), arrayReply(integer(1), integer(2)))
	assert.Equal(t, "*2\r\n$1\r\nx\r\n*2\r\n:1\r\n:2\r\n", nested)
}

// --- reply limit test: replies are bounded ------------------------------------------

func storeWithReplyLimit(limit int64) *Datastore {
	store := NewDatastore()
	store.maxReplyBytes = limit
	return store
}

func TestMGetRepeatedKeyIsBoundedByReplyLimit(t *testing.T) {
	store := storeWithReplyLimit(64 * 1024)
	setCommand(store, []string{"big", strings.Repeat("x", 1024)})

	args := make([]string, 100000) // 100k copies of a 1 KB value = ~100 MB
	for i := range args {
		args[i] = "big"
	}
	assert.Equal(t, errReplyTooLarge, mgetCommand(store, args))

	assert.NotEqual(t, errReplyTooLarge, mgetCommand(store, []string{"big", "big", "missing"}), "a normal MGET is unaffected")
}

func TestMGetWithOneValueOverTheLimitIsRefusedBeforeCopying(t *testing.T) {
	store := storeWithReplyLimit(100)
	setCommand(store, []string{"k", strings.Repeat("x", 1000)})
	assert.Equal(t, errReplyTooLarge, mgetCommand(store, []string{"k"}))
}

func TestHMGetRepeatedFieldIsBoundedByReplyLimit(t *testing.T) {
	store := storeWithReplyLimit(64 * 1024)
	hsetCommand(store, []string{"h", "f", strings.Repeat("x", 1024)})

	args := []string{"h"}
	for range 100000 {
		args = append(args, "f")
	}
	assert.Equal(t, errReplyTooLarge, hmgetCommand(store, args))
	assert.NotEqual(t, errReplyTooLarge, hmgetCommand(store, []string{"h", "f", "f"}))
}

func TestSRandMemberNegativeCountIsBoundedByReplyLimit(t *testing.T) {
	store := storeWithReplyLimit(64 * 1024)
	saddCommand(store, []string{"s", strings.Repeat("m", 1024)})

	assert.Equal(t, errReplyTooLarge, srandmemberCommand(store, []string{"s", strconv.Itoa(-maxRandomPicks)}),
		"a 35-byte request must not build a ~1 GB reply")
	reply := srandmemberCommand(store, []string{"s", "-5"})
	assert.True(t, strings.HasPrefix(reply, "*5\r\n"), "a small count still works: %q", reply[:10])
}

func TestHRandFieldNegativeCountIsBoundedByReplyLimit(t *testing.T) {
	store := storeWithReplyLimit(64 * 1024)
	hsetCommand(store, []string{"h", "f", strings.Repeat("v", 1024)})

	assert.Equal(t, errReplyTooLarge, hrandfieldCommand(store, []string{"h", strconv.Itoa(-maxRandomPicks), "WITHVALUES"}))
	assert.True(t, strings.HasPrefix(hrandfieldCommand(store, []string{"h", "-3", "WITHVALUES"}), "*6\r\n"))
}

func TestExecReplyIsBoundedButEveryCommandStillRuns(t *testing.T) {
	store := storeWithReplyLimit(64 * 1024)
	setCommand(store, []string{"big", strings.Repeat("x", 1024)})

	cmdChan := make(chan CkvCommand)
	go stateProcessor(cmdChan, store, "unused-db", 1<<30)
	defer close(cmdChan)

	batch := make([]queuedCommand, 0, 100002)
	for range 100000 {
		batch = append(batch, queuedCommand{Op: "GET", Args: []string{"big"}})
	}
	batch = append(batch, queuedCommand{Op: "SET", Args: []string{"after", "1"}}, queuedCommand{Op: "GET", Args: []string{"after"}})

	resp := make(chan string, 1)
	cmdChan <- CkvCommand{Op: "EXECBATCH", Batch: batch, Resp: resp}
	reply := <-resp

	assert.Less(t, len(reply), 64*1024+100002*len(errExecReplyCut), "the reply must stay near the limit, not ~100 MB: %d bytes", len(reply))
	assert.Contains(t, reply, errExecReplyCut)

	get := make(chan string, 1)
	cmdChan <- CkvCommand{Op: "GET", Args: []string{"after"}, Resp: get}
	assert.Equal(t, bulkString("1"), <-get, "a transaction's writes are applied even when replies are cut off")
}

func TestDefaultReplyLimitAppliesWhenUnset(t *testing.T) {
	b := NewDatastore().newReplyBudget()
	require.EqualValues(t, defaultMaxReplyBytes, b.left)
	assert.True(t, b.take(defaultMaxReplyBytes))
	assert.False(t, b.take(1))
}

// A pop removes what it returns, so a reply over the limit is refused
// before anything is removed, not after.
func TestPopsWithACountAreHeldToTheReplyLimitBeforeRemovingAnything(t *testing.T) {
	elem := strings.Repeat("x", 100)
	build := func() *Datastore {
		store := storeWithReplyLimit(1000)
		for i := range 100 {
			runCmd(store, "RPUSH", "l", strconv.Itoa(i)+elem)
			runCmd(store, "SADD", "s", strconv.Itoa(i)+elem)
		}
		return store
	}

	for _, op := range []string{"LPOP", "RPOP"} {
		store := build()
		assert.Equal(t, errReplyTooLarge, runCmd(store, op, "l", "100"), op)
		assert.Equal(t, integer(100), runCmd(store, "LLEN", "l"), "%s removed nothing", op)
		reply := runCmd(store, op, "l", "5")
		assert.NotEqual(t, errReplyTooLarge, reply, "a pop that fits still works")
		assert.True(t, strings.HasPrefix(reply, "*5\r\n"))
		assert.Equal(t, integer(95), runCmd(store, "LLEN", "l"))
	}

	store := build()
	assert.Equal(t, errReplyTooLarge, runCmd(store, "SPOP", "s", "100"))
	assert.Equal(t, integer(100), runCmd(store, "SCARD", "s"), "SPOP removed nothing")
	assert.True(t, strings.HasPrefix(runCmd(store, "SPOP", "s", "5"), "*5\r\n"))
	assert.Equal(t, integer(95), runCmd(store, "SCARD", "s"))

	// One element bigger than the limit by itself, popped with no count.
	small := storeWithReplyLimit(50)
	runCmd(small, "RPUSH", "l", strings.Repeat("y", 200))
	assert.Equal(t, errReplyTooLarge, runCmd(small, "LPOP", "l"))
	assert.Equal(t, integer(1), runCmd(small, "LLEN", "l"), "the element is still there")
}

// The commands that answer with one stored value did not look at --max-reply-bytes: with
// the limit at 1 MiB, a 10 MiB value came back whole from GET, GETRANGE, HGET, GETSET, ECHO and PING. And the ones
// that change something refuse before they do.
func TestSingleBulkRepliesAreBoundedByTheReplyLimitAndChangeNothingWhenRefused(t *testing.T) {
	store := storeWithReplyLimit(1 << 10)
	big := strings.Repeat("v", 5<<10)
	runCmd(store, "SET", "s", big)
	runCmd(store, "HSET", "h", "f", big)
	runCmd(store, "RPUSH", "l", big)
	runCmd(store, "SET", "ttl", big, "EX", "100")

	for _, c := range [][]string{
		{"GET", "s"}, {"GETRANGE", "s", "0", "-1"}, {"HGET", "h", "f"},
		{"ECHO", big}, {"PING", big}, {"GETEX", "s"}, {"GETSET", "s", "new"},
		{"GETDEL", "s"}, {"LMOVE", "l", "l2", "LEFT", "RIGHT"},
	} {
		assert.Equal(t, errReplyTooLarge, runCmd(store, c[0], c[1:]...), "%v", c)
	}

	// Refused means untouched.
	assert.Equal(t, integer(1), runCmd(store, "EXISTS", "s"), "GETDEL did not delete")
	assert.Equal(t, integer(5<<10), runCmd(store, "STRLEN", "s"), "GETSET did not overwrite")
	assert.Equal(t, integer(1), runCmd(store, "LLEN", "l"), "LMOVE did not take the element")
	assert.Equal(t, integer(0), runCmd(store, "EXISTS", "l2"))
	assert.Equal(t, errReplyTooLarge, runCmd(store, "GETEX", "ttl", "PERSIST"))
	assert.NotEqual(t, integer(-1), runCmd(store, "TTL", "ttl"), "GETEX PERSIST did not clear the TTL")

	// What fits is unaffected, and so is a range of a big value that does.
	assert.Equal(t, bulkString("vv"), runCmd(store, "GETRANGE", "s", "0", "1"))
	assert.Equal(t, bulkString("x"), runCmd(store, "ECHO", "x"))
	assert.Equal(t, pongReply, runCmd(store, "PING"))
	assert.Equal(t, bulkString("hi"), runCmd(store, "PING", "hi"))
	runCmd(store, "SET", "small", "ok")
	assert.Equal(t, bulkString("ok"), runCmd(store, "GET", "small"))
	assert.Equal(t, bulkString("ok"), runCmd(store, "GETSET", "small", "new"))
	assert.Equal(t, bulkString("new"), runCmd(store, "GETDEL", "small"))
}

// reply budget test: many small arguments are charged for what they cost -----------------

// manySmallArgs is a command of n one-byte arguments: n*(4+3) bytes on the wire.
func manySmallArgs(n int) string {
	var b strings.Builder
	b.WriteString("*" + strconv.Itoa(n) + "\r\n")
	for range n {
		b.WriteString("$1\r\nx\r\n")
	}
	return b.String()
}

func TestEachArgumentIsChargedItsOverheadAsWellAsItsBytes(t *testing.T) {
	budget := newByteBudget(1 << 30)
	rr := newRespReader(strings.NewReader(manySmallArgs(10_000)))
	rr.shared = budget

	args, err := rr.ReadCommand()
	require.NoError(t, err)
	require.Len(t, args, 10_000)

	// 3 bytes of payload each was all that used to be charged: 30 KB for a command
	// that costs over 450 KB in memory.
	assert.GreaterOrEqual(t, budget.inUse(), int64(10_000*(argOverheadBytes+3)))
	rr.releaseHeld()
	assert.Zero(t, budget.inUse())
}

func TestACommandOfManyTinyArgumentsIsRefusedWhereItsPayloadAloneWouldFit(t *testing.T) {
	// 100,000 arguments: 300 KB of payload, which a 1 MiB budget used to admit, and
	// 5 MB with what each costs, which it does not.
	budget := newByteBudget(1 << 20)
	rr := newRespReader(strings.NewReader(manySmallArgs(100_000)))
	rr.shared = budget

	_, err := rr.ReadCommand()
	assert.ErrorIs(t, err, errClientBuffers)
	rr.releaseHeld()
	assert.Zero(t, budget.inUse(), "and what it was charged is given back")

	rr = newRespReader(strings.NewReader(manySmallArgs(100) + manySmallArgs(100)))
	rr.shared = budget
	_, err = rr.ReadCommand()
	assert.NoError(t, err, "ordinary commands are unaffected")
}

// --- a reply is held against the shared budget while it is written ----------------------

// bigReplyServer runs handleConnection on one end of a pipe, with a command loop
// that answers GET (and GETDEL, and GETEX, which return a value) with a reply of size bytes and anything
// else with +PONG.
type bigReplyServer struct {
	client net.Conn
	r      *bufio.Reader
}

func startBigReplyConnection(t *testing.T, registry *clientRegistry, size int) *bigReplyServer {
	return startBigReplyConnectionWith(t, registry, size, false)
}

// startExecReplyConnection is startBigReplyConnection with an EXECBATCH answered as the writer does: an
// array with a reply for each queued command (the big one for a read, +OK for a write), and the length of
// each recorded in ExecLens.
func startExecReplyConnection(t *testing.T, registry *clientRegistry, size int) *bigReplyServer {
	return startBigReplyConnectionWith(t, registry, size, true)
}

func startBigReplyConnectionWith(t *testing.T, registry *clientRegistry, size int, arrayExec bool) *bigReplyServer {
	t.Helper()
	clientConn, serverConn := net.Pipe()
	require.NoError(t, clientConn.SetDeadline(time.Now().Add(20*time.Second)))
	require.NoError(t, serverConn.SetDeadline(time.Now().Add(20*time.Second)))

	big := "$" + strconv.Itoa(size) + "\r\n" + strings.Repeat("v", size) + "\r\n"
	cmdChan := make(chan CkvCommand)
	go func() {
		for cmd := range cmdChan {
			switch {
			case cmd.Op == "EXECBATCH" && arrayExec:
				elems := make([]string, len(cmd.Batch))
				lens := make([]int, len(cmd.Batch))
				for i, qc := range cmd.Batch {
					elems[i] = big
					if writeOps[qc.Op] && qc.Op != "GETEX" {
						elems[i] = okReply
					}
					lens[i] = len(elems[i])
				}
				*cmd.ExecLens = lens
				cmd.Resp <- arrayReply(elems...)
			case cmd.Op == "GET" || cmd.Op == "GETDEL" || cmd.Op == "GETEX" || cmd.Op == "EXECBATCH":
				cmd.Resp <- big
			default:
				cmd.Resp <- pongReply
			}
		}
	}()
	done := make(chan struct{})
	go func() {
		defer close(done)
		handleConnection(serverConn, cmdChan, "", nil, registry, func() {}, nil)
		close(cmdChan)
	}()
	t.Cleanup(func() { _ = clientConn.Close(); <-done })
	return &bigReplyServer{client: clientConn, r: bufio.NewReader(clientConn)}
}

// bigReplyLen is the length of the reply bigReplyServer sends for size bytes.
func bigReplyLen(size int) int64 { return int64(len("$"+strconv.Itoa(size)+"\r\n") + size + 2) }

func (s *bigReplyServer) send(t *testing.T, line string) {
	t.Helper()
	_, err := s.client.Write([]byte(line + "\r\n"))
	require.NoError(t, err)
}

func (s *bigReplyServer) readLine(t *testing.T) string {
	t.Helper()
	line, err := s.r.ReadString('\n')
	require.NoError(t, err)
	return line
}

func TestASlowReadersReplyIsChargedAndRefusesAnotherThatWouldNotFit(t *testing.T) {
	const size = 600 << 10
	registry := newClientRegistry()
	registry.buffers = newByteBudget(2 << 20)

	slow := startBigReplyConnection(t, registry, size)
	slow.send(t, "GET k") // and it does not read: the server's write blocks holding the reply
	require.Eventually(t, func() bool { return registry.buffers.inUse() >= size }, 5*time.Second, 5*time.Millisecond,
		"the reply being written is held against the budget")

	other := startBigReplyConnection(t, registry, size)
	other.send(t, "GET k")
	assert.Equal(t, errClientBuffersFull, other.readLine(t), "a second 600 KiB reply does not fit in the 1 MiB replies may take of 2 MiB: refused, and not held")
	other.send(t, "PING")
	assert.Equal(t, pongReply, other.readLine(t), "the connection carries on")
	assert.Less(t, registry.buffers.inUse(), int64(2*size), "the refused reply was not charged")

	// The slow reader finally reads: everything is given back.
	_, err := io.CopyN(io.Discard, slow.r, bigReplyLen(size))
	require.NoError(t, err)
	require.Eventually(t, func() bool { return registry.buffers.inUse() == 0 }, 5*time.Second, 5*time.Millisecond,
		"the budget is whole again once the peer has taken the reply")

	other.send(t, "GET k")
	_, err = io.CopyN(io.Discard, other.r, bigReplyLen(size))
	assert.NoError(t, err, "and there is room for a reply again")
}

func TestARepliesChargeIsGivenBackWhenTheConnectionDies(t *testing.T) {
	const size = 600 << 10
	registry := newClientRegistry()
	registry.buffers = newByteBudget(2 << 20)
	c := startBigReplyConnection(t, registry, size)
	c.send(t, "GET k")
	require.Eventually(t, func() bool { return registry.buffers.inUse() >= size }, 5*time.Second, 5*time.Millisecond)

	require.NoError(t, c.client.Close())
	require.Eventually(t, func() bool { return registry.buffers.inUse() == 0 }, 5*time.Second, 5*time.Millisecond,
		"a peer that goes away mid-reply does not keep its share")
}

func TestSmallRepliesAreNotChargedAndWorkWithNoBudget(t *testing.T) {
	registry := newClientRegistry()
	registry.buffers = newByteBudget(1 << 20)
	var peak atomic.Int64
	c := startBigReplyConnection(t, registry, 100) // under replyChargeMin
	for range 50 {
		c.send(t, "GET k")
		peak.Store(max(peak.Load(), registry.buffers.inUse()))
		_ = c.readLine(t)
		_ = c.readLine(t)
	}
	// Only the inline command line itself (5 bytes and one argument slot each) is charged now.
	assert.Less(t, peak.Load(), int64(replyChargeMin), "a reply that fits the write buffer never waits on the peer, so it is not charged")

	none := startBigReplyConnection(t, newClientRegistry(), 600<<10) // no --max-client-buffers
	none.send(t, "GET k")
	_, err := io.CopyN(io.Discard, none.r, bigReplyLen(600<<10))
	assert.NoError(t, err, "with the budget off, replies are as before")
}

// --- the reply budget cannot be used to lock others out ----------------

func TestASmallCommandIsAlwaysAdmittedEvenWithTheBudgetFull(t *testing.T) {
	budget := newByteBudget(1 << 20)
	require.True(t, budget.reserve(1<<20), "fill it")

	rr := newRespReader(strings.NewReader("*1\r\n$4\r\nPING\r\n*3\r\n$4\r\nAUTH\r\n$1\r\nu\r\n$1\r\np\r\n"))
	rr.shared = budget
	args, err := rr.ReadCommand()
	require.NoError(t, err, "RP-1: a PING used to get a protocol error and a closed connection")
	assert.Equal(t, []string{"PING"}, args)
	_, err = rr.ReadCommand()
	assert.NoError(t, err, "and so does an AUTH")

	big := newRespReader(strings.NewReader("*2\r\n$3\r\nSET\r\n$100000\r\n" + strings.Repeat("v", 100000) + "\r\n"))
	big.shared = budget
	_, err = big.ReadCommand()
	assert.ErrorIs(t, err, errClientBuffers, "the floor is a few KiB, not a way round the budget")

	rr.releaseHeld()
	big.releaseHeld()
	assert.Equal(t, int64(1<<20), budget.inUse(), "everything charged is given back, floor included")
}

func TestRepliesCannotTakeMoreThanHalfOfTheBudget(t *testing.T) {
	budget := newByteBudget(1 << 20)
	require.True(t, budget.reserveReply("", 400<<10))
	assert.False(t, budget.reserveReply("", 200<<10), "replies together stop at half")
	assert.True(t, budget.reserve(500<<10), "so commands still have room however many replies are stuck")
	budget.release(500 << 10)
	budget.releaseReply("", 400<<10)
	assert.Zero(t, budget.inUse())
}

func TestOneUsersRepliesAreHeldToAnEighth(t *testing.T) {
	budget := newByteBudget(16 << 20)
	require.NotNil(t, budget)
	require.True(t, budget.reserveReply("ro", 1500<<10))
	assert.False(t, budget.reserveReply("ro", 1500<<10), "a second slow reader for the same user does not fit in 2 MiB")
	assert.True(t, budget.reserveReply("admin", 1500<<10), "another user's replies are unaffected")
	assert.True(t, budget.reserveReply("big", 3<<20), "a user holding nothing may hold one reply bigger than its share")
	assert.False(t, budget.reserveReply("big", 1), "and then nothing more")

	budget.releaseReply("ro", 1500<<10)
	budget.releaseReply("admin", 1500<<10)
	budget.releaseReply("big", 3<<20)
	assert.Zero(t, budget.inUse())
	assert.Empty(t, budget.byPrincipal, "no per-user records are left behind")
}

func TestAForcedReplyOvershootsAndIsGivenBack(t *testing.T) {
	budget := newByteBudget(1 << 20)
	budget.forceReply("", 2<<20)
	assert.Equal(t, int64(2<<20), budget.inUse())
	assert.False(t, budget.reserve(1<<10), "while it is held there is no room")
	budget.releaseReply("", 2<<20)
	assert.Zero(t, budget.inUse())
	assert.True(t, budget.reserve(1<<10))
}

func TestTheReplyToAWriteIsNotReplacedByAnErrorWhenTheBudgetIsFull(t *testing.T) {
	const size = 600 << 10
	registry := newClientRegistry()
	registry.buffers = newByteBudget(2 << 20)
	require.True(t, registry.buffers.reserveReply("", 1<<20), "the share replies may take is used up")

	c := startBigReplyConnection(t, registry, size)
	c.send(t, "GET k")
	assert.Equal(t, errClientBuffersFull, c.readLine(t), "a read may be refused: repeating it is harmless")

	c.send(t, "GETDEL k")
	_, err := io.CopyN(io.Discard, c.r, bigReplyLen(size))
	assert.NoError(t, err, "RP-2: the value GETDEL removed is in its reply, so the reply is always sent")
	require.Eventually(t, func() bool { return registry.buffers.inUse() == 1<<20 }, 5*time.Second, 5*time.Millisecond,
		"and what it was charged is given back")
}

func TestAnInlineCommandIsChargedForItsArguments(t *testing.T) {
	budget := newByteBudget(1 << 30)
	line := strings.Repeat("a ", 16000) + "\r\n"
	rr := newRespReader(strings.NewReader(line))
	rr.shared = budget
	args, err := rr.ReadCommand()
	require.NoError(t, err)
	require.Len(t, args, 16000)
	assert.GreaterOrEqual(t, budget.inUse(), int64(16000*argOverheadBytes), "RP-5: a line of 32 KB of one-byte words used to be charged nothing")
	rr.releaseHeld()
	assert.Zero(t, budget.inUse())

	tight := newByteBudget(1 << 20)
	require.True(t, tight.reserve(1<<20-100))
	rr = newRespReader(strings.NewReader(line))
	rr.shared = tight
	_, err = rr.ReadCommand()
	assert.ErrorIs(t, err, errClientBuffers)
}

func TestSyncInsideMultiGivesBackWhatTheConnectionHeld(t *testing.T) {
	store := NewDatastore()
	store.syncInterval = 0
	cmdChan := make(chan CkvCommand)
	go stateProcessor(cmdChan, store, "r7-sync-in-multi", 1<<30)
	t.Cleanup(func() { close(cmdChan) })

	registry := newClientRegistry()
	registry.buffers = newByteBudget(1 << 30)

	serverConn, clientConn := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		handleConnection(serverConn, cmdChan, "", nil, registry, func() {}, nil)
	}()
	t.Cleanup(func() {
		_ = clientConn.Close()
		<-done
	})
	require.NoError(t, clientConn.SetDeadline(time.Now().Add(10*time.Second)))
	br := bufio.NewReader(clientConn)
	send := func(args ...string) string {
		_, err := clientConn.Write([]byte(encodeCommand(args...)))
		require.NoError(t, err)
		return readReply(t, br)
	}

	require.Equal(t, okReply, send("WATCH", "w"))
	require.Equal(t, okReply, send("MULTI"))
	require.Equal(t, "+QUEUED\r\n", send("SET", "k", strings.Repeat("v", 4<<20)))
	require.Greater(t, registry.buffers.inUse(), int64(4<<20), "the queue is charged while it waits")

	// The snapshot arrives and the link stays open for as long as the replica keeps
	// reading; the queue, the watch and the SYNC command itself must not stay charged.
	snapshot := send("SYNC")
	require.True(t, strings.HasPrefix(snapshot, "$"), snapshot)
	assert.Zero(t, registry.buffers.inUse(), "RP-4: a client could keep 64 MiB charged for as long as it kept reading")
}

func TestExecKeepsTheQueuesChargeUntilTheBatchHasReplied(t *testing.T) {
	budget := newByteBudget(1 << 30)
	state := &connState{authenticated: true, role: roleFull, buffers: budget}
	state.inMulti = true
	require.Equal(t, "+QUEUED\r\n", handleQueue("SET", []string{"k", strings.Repeat("v", 1<<20)}, state, nil))
	require.Greater(t, budget.inUse(), int64(1<<20))

	cmdChan := make(chan CkvCommand)
	done := make(chan string, 1)
	go func() { done <- handleExec(state, cmdChan) }()

	batch := <-cmdChan // the writer has the batch and has not run it yet
	assert.Greater(t, budget.inUse(), int64(1<<20), "RP-3: the arguments are still held, so they are still charged")
	batch.Resp <- "*1\r\n+OK\r\n"
	assert.Equal(t, "*1\r\n+OK\r\n", <-done)
	assert.Zero(t, budget.inUse(), "and are given back once it has replied")
	assert.Zero(t, state.held)
	assert.False(t, state.inMulti)
}

// An EXEC was always sent, whatever the budget: a readonly user could queue GETs, EXEC, and never read
// the reply, and hold more than the share replies may take. A reply that is
// the only record of a write must be sent; an EXEC of reads is a read.
func TestTheReplyToAnExecOfReadsIsRefusedWhenTheBudgetIsFullAndOfAWriteIsNot(t *testing.T) {
	const size = 600 << 10
	registry := newClientRegistry()
	registry.buffers = newByteBudget(2 << 20)
	require.True(t, registry.buffers.reserveReply("", 1<<20), "the share replies may take is used up")

	reads := startBigReplyConnection(t, registry, size)
	reads.send(t, "MULTI")
	require.Equal(t, okReply, reads.readLine(t))
	reads.send(t, "GET k")
	require.Equal(t, "+QUEUED\r\n", reads.readLine(t))
	reads.send(t, "EXEC")
	assert.Equal(t, errClientBuffersFull, reads.readLine(t), "a transaction of reads is refused like a read, and repeating it is harmless")
	reads.send(t, "PING")
	assert.Equal(t, pongReply, reads.readLine(t), "the connection carries on")
	assert.Less(t, registry.buffers.inUse(), int64(1<<20+1024), "and no 600 KiB reply was charged for it (the few bytes over are the PING being read)")

	// One with a write in it is the only record of the write, so a reply is always sent: but what must
	// be sent is the write's answer, not the 600 KiB of the read, which is what a writer could otherwise
	// hold past the share without ever reading it.
	writes := startExecReplyConnection(t, registry, size)
	writes.send(t, "MULTI")
	require.Equal(t, okReply, writes.readLine(t))
	writes.send(t, "GET k")
	require.Equal(t, "+QUEUED\r\n", writes.readLine(t))
	writes.send(t, "SET k v")
	require.Equal(t, "+QUEUED\r\n", writes.readLine(t))
	writes.send(t, "EXEC")
	assert.Equal(t, "*2\r\n", writes.readLine(t))
	assert.Equal(t, errClientBuffersFull, writes.readLine(t), "the read's reply is replaced, as a read's is when it does not fit")
	assert.Equal(t, okReply, writes.readLine(t), "the write's is sent")
	assert.Less(t, registry.buffers.inUse(), int64(1<<20+1024), "and the 600 KiB was never charged")
	writes.send(t, "PING")
	assert.Equal(t, pongReply, writes.readLine(t), "the connection carries on")
	require.Eventually(t, func() bool { return registry.buffers.inUse() == 1<<20 }, 5*time.Second, 5*time.Millisecond,
		"and what it was charged is given back")

	// With room for the whole reply it is sent whole, as ever.
	roomy := newClientRegistry()
	roomy.buffers = newByteBudget(8 << 20)
	whole := startExecReplyConnection(t, roomy, size)
	whole.send(t, "MULTI")
	require.Equal(t, okReply, whole.readLine(t))
	whole.send(t, "GET k")
	require.Equal(t, "+QUEUED\r\n", whole.readLine(t))
	whole.send(t, "SET k v")
	require.Equal(t, "+QUEUED\r\n", whole.readLine(t))
	whole.send(t, "EXEC")
	assert.Equal(t, "*2\r\n", whole.readLine(t))
	assert.Equal(t, "$"+strconv.Itoa(size)+"\r\n", whole.readLine(t), "the read's answer is there")
	_, err := io.CopyN(io.Discard, whole.r, int64(size+2))
	require.NoError(t, err)
	assert.Equal(t, okReply, whole.readLine(t))
}

// The stale flag must not carry from one EXEC to the next on the same connection.
func TestWhetherAnExecWroteIsDecidedForEachExec(t *testing.T) {
	state := &connState{}
	cmdChan := make(chan CkvCommand, 1)
	run := func(ops ...string) {
		state.inMulti = true
		state.queued = nil
		for _, op := range ops {
			state.queued = append(state.queued, queuedCommand{Op: op, Args: []string{"k"}})
		}
		cmdChan <- CkvCommand{} // room for the one the exec sends is made by the goroutine below
		<-cmdChan
		go func() { cmd := <-cmdChan; cmd.Resp <- "*0\r\n" }()
		handleExec(state, cmdChan)
	}
	run("GET")
	assert.False(t, state.replyMustBeSent("EXEC", nil))
	run("GET", "SET")
	assert.True(t, state.replyMustBeSent("EXEC", nil))

	// An EXEC that returns before the batch runs does not keep the last one's answer.
	state.inMulti = false
	assert.Equal(t, "-ERR EXEC without MULTI\r\n", handleExec(state, cmdChan))
	assert.False(t, state.replyMustBeSent("EXEC", nil), "EXEC without MULTI")
	run("SET")
	state.inMulti, state.multiError = true, true
	assert.Contains(t, handleExec(state, cmdChan), "EXECABORT")
	assert.False(t, state.replyMustBeSent("EXEC", nil), "an aborted transaction")
	state.multiError = false
	run("GET")
	assert.False(t, state.replyMustBeSent("EXEC", nil), "decided again, not left from the last")
	assert.True(t, state.replyMustBeSent("SET", []string{"k", "v"}))
	assert.False(t, state.replyMustBeSent("GET", []string{"k"}))
}

// What the real writer records in ExecLens is what degradedExecReply relies on: the lengths, with the
// array's header, are the whole reply.
func TestExecLensAreTheLengthsOfEachReplyInTheArray(t *testing.T) {
	store := NewDatastore()
	runCmd(store, "SET", "k", strings.Repeat("v", 5000))
	cmdChan := make(chan CkvCommand)
	go stateProcessor(cmdChan, store, "unused-db", 1<<30)
	t.Cleanup(func() { close(cmdChan) })

	batch := []queuedCommand{
		{Op: "GET", Args: []string{"k"}},
		{Op: "SET", Args: []string{"w", "1"}},
		{Op: "LPUSH", Args: []string{"nope-not-a-list", "x"}},
		{Op: "NOSUCHCOMMAND"},
		{Op: "INCR", Args: []string{"k"}}, // an error: not an integer
		{Op: "DEL", Args: []string{"nothing"}},
	}
	var lens []int
	resp := make(chan string, 1)
	cmdChan <- CkvCommand{Op: "EXECBATCH", Batch: batch, Resp: resp, ExecLens: &lens}
	reply := <-resp

	require.Len(t, lens, len(batch))
	total := len("*" + strconv.Itoa(len(batch)) + "\r\n")
	for _, n := range lens {
		total += n
	}
	assert.Equal(t, len(reply), total, "the header and the lengths are the whole reply")

	state := &connState{execLens: lens, execWrites: make([]bool, len(batch))}
	for i, qc := range batch {
		state.execWrites[i] = writeOps[qc.Op]
	}
	degraded, ok := state.degradedExecReply("EXEC", reply)
	require.True(t, ok)
	assert.Less(t, len(degraded), 400, "the 5,000-byte read is gone: %.80q", degraded)
	assert.True(t, strings.HasPrefix(degraded, "*6\r\n"+errClientBuffersFull), "in the first place, where it was")
	assert.Contains(t, degraded, okReply, "and the write's answer is kept")

	// Anything it cannot be sure of it leaves alone.
	for name, c := range map[string]struct {
		op    string
		reply string
		st    *connState
	}{
		"not an EXEC":               {"GET", reply, state},
		"a different reply":         {"EXEC", reply + "x", state},
		"no layout recorded":        {"EXEC", reply, &connState{}},
		"lengths and writes differ": {"EXEC", reply, &connState{execLens: lens, execWrites: []bool{true}}},
	} {
		_, ok := c.st.degradedExecReply(c.op, c.reply)
		assert.False(t, ok, name)
	}
}

// A read's reply is replaced only when that is shorter. Ten thousand EXISTS replies of :0 are 40 KB, and as
// ten thousand errors of 70 bytes they were 700 KB, which was then charged: worse than not degrading.
func TestDegradingAnExecReplyNeverMakesItLonger(t *testing.T) {
	const reads = 10_000
	lens := make([]int, 0, reads+1)
	writes := make([]bool, 0, reads+1)
	var body strings.Builder
	for i := 0; i < reads; i++ {
		body.WriteString(":0\r\n")
		lens, writes = append(lens, 4), append(writes, false)
	}
	body.WriteString(okReply)
	lens, writes = append(lens, len(okReply)), append(writes, true)
	header := "*" + strconv.Itoa(len(lens)) + "\r\n"
	reply := header + body.String()

	state := &connState{execLens: lens, execWrites: writes}
	degraded, ok := state.degradedExecReply("EXEC", reply)
	require.True(t, ok)
	assert.LessOrEqual(t, len(degraded), len(reply), "never longer than what it replaces")
	assert.Equal(t, reply, degraded, "short replies are kept as they are")

	// Mixed: the one big read goes, the small ones stay.
	big := "$5000\r\n" + strings.Repeat("v", 5000) + "\r\n"
	mixed := "*3\r\n" + big + ":1\r\n" + okReply
	state = &connState{execLens: []int{len(big), 4, len(okReply)}, execWrites: []bool{false, false, true}}
	degraded, ok = state.degradedExecReply("EXEC", mixed)
	require.True(t, ok)
	assert.Equal(t, "*3\r\n"+errClientBuffersFull+":1\r\n"+okReply, degraded)
	assert.Less(t, len(degraded), len(mixed))
}

// A protocol error flushed its reply before the partial command's charge was given back, so a peer that sent a large
// argument, broke the protocol and did not read held it (up to 256 MiB) for as long as the write stalls: the error
// branch the round-11 reordering of the other errors did not reach.
func TestAProtocolErrorGivesBackTheHeldChargeBeforeItsReplyIsWritten(t *testing.T) {
	const size = 600 << 10
	registry := newClientRegistry()
	registry.buffers = newByteBudget(8 << 20)
	c := startBigReplyConnection(t, registry, 10)

	// An argument of 600 KiB, charged as it arrives, and then not ended by CRLF: out of step. The client does not
	// read, so the server's write of the error cannot finish (a pipe has no buffer): whatever it holds then, it holds
	// for as long as that lasts.
	_, err := c.client.Write([]byte("*1\r\n$" + strconv.Itoa(size) + "\r\n" + strings.Repeat("v", size) + "XX"))
	require.NoError(t, err)
	require.Eventually(t, func() bool { return registry.buffers.inUse() < 64<<10 }, 3*time.Second, 5*time.Millisecond,
		"the partial command's charge is given back while the reply is still being written")

	line := c.readLine(t) // and the reply is still sent
	assert.Contains(t, line, "Protocol error")
	assert.Contains(t, line, "expected CRLF")
}

// --- GETEX that only reads is a read for the reply budget ---

func TestOnlyAGetexThatCanRemoveTheKeyIsTheOnlyRecordOfItsReply(t *testing.T) {
	for _, c := range []struct {
		op   string
		args []string
		want bool
	}{
		{"GETEX", []string{"k"}, false},
		{"GETEX", []string{"k", "PERSIST"}, false},
		{"GETEX", []string{"k", "persist"}, false},
		{"GETEX", []string{"k", "EX", "100"}, true}, // a deadline reached removes the key and the reply is its value
		{"GETEX", []string{"k", "PX", "1"}, true},
		{"GETEX", []string{"k", "EXAT", "1"}, true},
		{"GETEX", []string{"k", "PXAT", "1"}, true},
		{"GETEX", []string{"k", "bogus"}, true}, // an error, small: not worth being clever about
		{"GETEX", nil, true},
		{"SET", []string{"k", "v"}, true},
		{"GETDEL", []string{"k"}, true},
		{"GETSET", []string{"k", "v"}, true},
		{"LPOP", []string{"k"}, true},
		{"GET", []string{"k"}, false},
		{"NOSUCH", nil, false},
	} {
		assert.Equal(t, c.want, replyIsTheOnlyRecord(c.op, c.args), "%s %v", c.op, c.args)
		assert.Equal(t, c.want, (&connState{}).replyMustBeSent(c.op, c.args), "%s %v", c.op, c.args)
	}
	// It is still a write for everything else: a readonly user may not run it, and it is propagated.
	assert.True(t, writeOps["GETEX"])
}

func TestAnExecOfOnlyReadingGetexesIsDecidedAsAnExecOfReadsIs(t *testing.T) {
	state := &connState{}
	cmdChan := make(chan CkvCommand, 1)
	run := func(batch ...queuedCommand) {
		state.inMulti = true
		state.queued = batch
		go func() { cmd := <-cmdChan; cmd.Resp <- "*0\r\n" }()
		handleExec(state, cmdChan)
	}
	run(queuedCommand{Op: "GETEX", Args: []string{"k"}}, queuedCommand{Op: "GETEX", Args: []string{"k", "PERSIST"}})
	assert.False(t, state.replyMustBeSent("EXEC", nil), "reads, as GETs are")
	run(queuedCommand{Op: "GETEX", Args: []string{"k"}}, queuedCommand{Op: "GETEX", Args: []string{"k", "EXAT", "1"}})
	assert.True(t, state.replyMustBeSent("EXEC", nil), "one that can remove the key makes it a write")
}

// The reviewer's case: a writer queues reads of a 600 KiB value, never reads the reply, and holds the budget
// past the share replies may take. With GETEX in place of GET it worked again.
func TestAGetexThatOnlyReadsIsRefusedWhenTheBudgetIsFullAndOneThatCanRemoveIsNot(t *testing.T) {
	const size = 600 << 10
	registry := newClientRegistry()
	registry.buffers = newByteBudget(2 << 20)
	require.True(t, registry.buffers.reserveReply("", 1<<20), "the share replies may take is used up")

	c := startBigReplyConnection(t, registry, size)
	c.send(t, "GETEX k")
	assert.Equal(t, errClientBuffersFull, c.readLine(t), "a bare GETEX is a read: refused, and repeating it is harmless")
	c.send(t, "GETEX k PERSIST")
	assert.Equal(t, errClientBuffersFull, c.readLine(t))
	assert.Less(t, registry.buffers.inUse(), int64(1<<20+1024), "no 600 KiB reply was charged")

	c.send(t, "GETEX k PXAT 1") // the deadline is long past: the key is removed, and the reply is its value
	_, err := io.CopyN(io.Discard, c.r, bigReplyLen(size))
	assert.NoError(t, err, "the value GETEX removed is in its reply, so the reply is always sent")
	require.Eventually(t, func() bool { return registry.buffers.inUse() == 1<<20 }, 5*time.Second, 5*time.Millisecond,
		"and what it was charged is given back")

	// A transaction of GETEXes that only read is refused whole, as one of GETs is; with a real write in it
	// the GETEX's reply is replaced and the write's is sent.
	roomy := newClientRegistry()
	roomy.buffers = newByteBudget(2 << 20)
	require.True(t, roomy.buffers.reserveReply("", 1<<20))
	w := startExecReplyConnection(t, roomy, size)
	w.send(t, "MULTI")
	require.Equal(t, okReply, w.readLine(t))
	w.send(t, "GETEX k")
	require.Equal(t, "+QUEUED\r\n", w.readLine(t))
	w.send(t, "SET k v")
	require.Equal(t, "+QUEUED\r\n", w.readLine(t))
	w.send(t, "EXEC")
	assert.Equal(t, "*2\r\n", w.readLine(t))
	assert.Equal(t, errClientBuffersFull, w.readLine(t), "the GETEX's 600 KiB is replaced")
	assert.Equal(t, okReply, w.readLine(t), "the write's answer is sent")
}

// Moved from production code: nothing outside the tests calls it.
func (b *byteBudget) inUse() int64 {
	if b == nil {
		return 0
	}
	return b.used.Load()
}
