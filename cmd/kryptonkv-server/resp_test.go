package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"math"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/fluxodesign/krypton-v/kryptonkv"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRespReaderMultiBulk(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  []string
	}{
		{
			"set",
			"*3\r\n$3\r\nSET\r\n$3\r\nfoo\r\n$3\r\nbar\r\n",
			[]string{"SET", "foo", "bar"},
		},
		{
			"single argument",
			"*1\r\n$4\r\nPING\r\n",
			[]string{"PING"},
		},
		{
			"empty bulk string",
			"*3\r\n$3\r\nSET\r\n$1\r\nk\r\n$0\r\n\r\n",
			[]string{"SET", "k", ""},
		},
		{
			"binary safe payload",
			"*3\r\n$3\r\nSET\r\n$1\r\nk\r\n$6\r\na\r\nb\x00c\r\n",
			[]string{"SET", "k", "a\r\nb\x00c"},
		},
		{
			"empty and null arrays are skipped",
			"*0\r\n*-1\r\n*1\r\n$4\r\nPING\r\n",
			[]string{"PING"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := newRespReader(strings.NewReader(tt.input)).ReadCommand()
			assert.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestRespReaderPipelining(t *testing.T) {
	reader := newRespReader(strings.NewReader(
		"*1\r\n$4\r\nPING\r\n" +
			"GET foo\r\n" +
			"*3\r\n$3\r\nSET\r\n$1\r\nk\r\n$1\r\nv\r\n",
	))

	for _, want := range [][]string{{"PING"}, {"GET", "foo"}, {"SET", "k", "v"}} {
		got, err := reader.ReadCommand()
		assert.NoError(t, err)
		assert.Equal(t, want, got)
	}

	_, err := reader.ReadCommand()
	assert.ErrorIs(t, err, io.EOF)
}

func TestRespReaderInline(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  []string
	}{
		{"plain", "SET foo bar\r\n", []string{"SET", "foo", "bar"}},
		{"extra whitespace", "  SET \t foo   bar  \r\n", []string{"SET", "foo", "bar"}},
		{"bare LF terminator", "SET foo bar\n", []string{"SET", "foo", "bar"}},
		{"blank lines skipped", "\r\n   \r\n\nPING\r\n", []string{"PING"}},
		{"double quotes", `SET k "hello world"` + "\r\n", []string{"SET", "k", "hello world"}},
		{"escapes in double quotes", `SET k "a\tb\nc"` + "\r\n", []string{"SET", "k", "a\tb\nc"}},
		{"hex escape", `SET k "\x41\x2f"` + "\r\n", []string{"SET", "k", "A/"}},
		{"single quotes keep backslashes", `SET k 'a\tb'` + "\r\n", []string{"SET", "k", `a\tb`}},
		{"escaped single quote", `SET k 'it\'s'` + "\r\n", []string{"SET", "k", "it's"}},
		{"empty quoted argument", `SET k ""` + "\r\n", []string{"SET", "k", ""}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := newRespReader(strings.NewReader(tt.input)).ReadCommand()
			assert.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestRespReaderProtocolErrors(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{"non numeric multibulk length", "*x\r\n", "invalid multibulk length"},
		{"oversized multibulk length", "*1048577\r\n", "invalid multibulk length"},
		{"missing bulk header", "*1\r\nPING\r\n", "expected '$', got 'P'"},
		{"non numeric bulk length", "*1\r\n$x\r\n", "invalid bulk length"},
		{"negative bulk length", "*1\r\n$-1\r\n", "invalid bulk length"},
		{"oversized bulk length", "*1\r\n$67108865\r\n", "invalid bulk length"},
		{"bulk not CRLF terminated", "*1\r\n$4\r\nPINGX\r\n", "expected CRLF after bulk string"},
		{"bare LF in multibulk header", "*1\n$4\r\nPING\r\n", "expected CRLF terminated line"},
		{"bare LF in bulk header", "*1\r\n$4\nPING\r\n", "expected CRLF terminated line"},
		{"unbalanced quote", "SET k \"unterminated\r\n", "unbalanced quotes in request"},
		{"text after closing quote", "SET k \"a\"b\r\n", "unbalanced quotes in request"},
		{"oversized inline command", strings.Repeat("a", maxLineLength+1) + "\r\n", "too big inline request"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := newRespReader(strings.NewReader(tt.input)).ReadCommand()
			if !assert.Error(t, err) {
				return
			}
			var protoErr protocolError
			assert.ErrorAs(t, err, &protoErr)
			assert.Equal(t, tt.want, protoErr.Error())
		})
	}
}

func TestRespReaderTruncatedCommand(t *testing.T) {
	// A command that stops mid-flight is a broken stream, not a clean close,
	// so it must not look like EOF to the connection loop.
	for _, input := range []string{"*2\r\n$3\r\nGET\r\n", "*1\r\n$4\r\nPI"} {
		_, err := newRespReader(strings.NewReader(input)).ReadCommand()
		assert.ErrorIs(t, err, io.ErrUnexpectedEOF)
	}
}

func TestRespReaderLongBulkStringSpansBuffer(t *testing.T) {
	// Larger than bufio's default 4 KiB buffer, so io.ReadFull has to make
	// several trips.
	value := strings.Repeat("x", 100_000)
	input := "*3\r\n$3\r\nSET\r\n$1\r\nk\r\n$100000\r\n" + value + "\r\n"

	got, err := newRespReader(strings.NewReader(input)).ReadCommand()
	assert.NoError(t, err)
	assert.Equal(t, []string{"SET", "k", value}, got)
}

func TestRespReaderLongInlineCommandSpansBuffer(t *testing.T) {
	// An inline line longer than bufio's buffer but under maxLineLength must
	// be reassembled across ReadSlice calls.
	value := strings.Repeat("y", 10_000)

	got, err := newRespReader(strings.NewReader("SET k " + value + "\r\n")).ReadCommand()
	assert.NoError(t, err)
	assert.Equal(t, []string{"SET", "k", value}, got)
}

func TestRespReaderRejectsHTTPRequests(t *testing.T) {
	for name, input := range map[string]string{
		"POST":            "POST / HTTP/1.1\r\nHost: 127.0.0.1:6379\r\n\r\nFLUSHALL\r\n",
		"lowercase post":  "post /x HTTP/1.1\r\n",
		"GET request":     "GET /index.html HTTP/1.1\r\nHost: x\r\n",
		"HEAD request":    "HEAD / HTTP/1.0\r\n",
		"OPTIONS":         "OPTIONS * HTTP/1.1\r\n",
		"PUT":             "PUT /x\r\n",
		"bare Host: line": "Host: localhost\r\n",
		"websocket":       "GET /chat HTTP/1.1\r\nUpgrade: websocket\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := newRespReader(strings.NewReader(input)).ReadCommand()
			assert.ErrorIs(t, err, errCrossProtocol)
		})
	}
}

func TestRespReaderStillAcceptsOrdinaryInlineCommands(t *testing.T) {
	for _, input := range []string{
		"GET key\r\n",
		"SET http://example.com/ HTTP\r\n", // "HTTP" with no slash is just a value
		"SET k post\r\n",                   // a value that merely says post
		"PING\r\n",
	} {
		_, err := newRespReader(strings.NewReader(input)).ReadCommand()
		assert.NoError(t, err, input)
	}

	// Multi-bulk frames are never treated as HTTP, whatever they carry:
	// a value may legitimately contain "HTTP/1.1".
	args, err := newRespReader(strings.NewReader("*3\r\n$3\r\nSET\r\n$1\r\nk\r\n$8\r\nHTTP/1.1\r\n")).ReadCommand()
	require.NoError(t, err)
	assert.Equal(t, []string{"SET", "k", "HTTP/1.1"}, args)
}

func TestRespReaderPreAuthLimits(t *testing.T) {
	bulk := func(n int) string { return "$" + strconv.Itoa(n) + "\r\n" + strings.Repeat("x", n) + "\r\n" }
	frame := func(count int, bulkLen int) string {
		var b strings.Builder
		b.WriteString("*" + strconv.Itoa(count) + "\r\n")
		for i := 0; i < count; i++ {
			b.WriteString(bulk(bulkLen))
		}
		return b.String()
	}

	read := func(preAuth bool, input string) ([]string, error) {
		rr := newRespReader(strings.NewReader(input))
		rr.setPreAuth(preAuth)
		return rr.ReadCommand()
	}

	t.Run("a normal AUTH and HELLO still fit", func(t *testing.T) {
		_, err := read(true, "*3\r\n$4\r\nAUTH\r\n$4\r\nuser\r\n$8\r\npassword\r\n")
		assert.NoError(t, err)
		_, err = read(true, "*7\r\n$5\r\nHELLO\r\n$1\r\n2\r\n$4\r\nAUTH\r\n$1\r\nu\r\n$1\r\np\r\n$7\r\nSETNAME\r\n$1\r\nn\r\n")
		assert.NoError(t, err)
		_, err = read(true, "AUTH user pass\r\n")
		assert.NoError(t, err)
	})

	t.Run("too many arguments", func(t *testing.T) {
		_, err := read(true, frame(maxPreAuthArgs+1, 1))
		assert.ErrorIs(t, err, errPreAuthTooLarge)
		_, err = read(true, frame(maxPreAuthArgs, 1))
		assert.NoError(t, err)
	})

	t.Run("an oversized bulk is refused from its header alone", func(t *testing.T) {
		// Only the header is supplied: were the payload awaited, ReadCommand
		// would report an unexpected EOF instead.
		_, err := read(true, "*2\r\n$3\r\nSET\r\n$"+strconv.Itoa(maxPreAuthBulk+1)+"\r\n")
		assert.ErrorIs(t, err, errPreAuthTooLarge)
		_, err = read(true, "*2\r\n$3\r\nSET\r\n$67108864\r\n")
		assert.ErrorIs(t, err, errPreAuthTooLarge)
	})

	t.Run("the whole command is capped, not just each argument", func(t *testing.T) {
		_, err := read(true, frame(maxPreAuthArgs, maxPreAuthBulk))
		assert.ErrorIs(t, err, errPreAuthTooLarge)
	})

	t.Run("an oversized inline line", func(t *testing.T) {
		_, err := read(true, "AUTH "+strings.Repeat("x", maxPreAuthLine)+"\r\n")
		assert.Error(t, err)
	})

	t.Run("the limits lift once authenticated", func(t *testing.T) {
		args, err := read(false, frame(2, maxPreAuthBulk+1))
		require.NoError(t, err)
		assert.Len(t, args, 2)
	})

	t.Run("the budget resets for each command", func(t *testing.T) {
		rr := newRespReader(strings.NewReader(frame(4, 12*1024) + frame(4, 12*1024)))
		rr.setPreAuth(true)
		for range 2 {
			_, err := rr.ReadCommand()
			require.NoError(t, err)
		}
	})
}

// R9-M6: the cap on arguments before authentication was on the multibulk form only, and an
// inline line of one-byte words was charged 48 bytes each against the shared budget.
func TestRespReaderPreAuthInlineArgumentCap(t *testing.T) {
	read := func(preAuth bool, input string) ([]string, error) {
		rr := newRespReader(strings.NewReader(input))
		rr.setPreAuth(preAuth)
		return rr.ReadCommand()
	}
	words := func(n int) string { return strings.TrimSpace(strings.Repeat("a ", n)) + "\r\n" }

	_, err := read(true, words(maxPreAuthArgs+1))
	assert.ErrorIs(t, err, errPreAuthTooLarge)
	_, err = read(true, words(8000))
	assert.ErrorIs(t, err, errPreAuthTooLarge)
	args, err := read(true, words(maxPreAuthArgs))
	require.NoError(t, err)
	assert.Len(t, args, maxPreAuthArgs)

	args, err = read(false, words(8000))
	require.NoError(t, err)
	assert.Len(t, args, 8000, "once authenticated the line is as long as the line limit allows")

	t.Run("and the charge a refused line made is given back", func(t *testing.T) {
		shared := newByteBudget(1 << 30)
		rr := newRespReader(strings.NewReader(words(8000) + "PING\r\n"))
		rr.shared = shared
		rr.setPreAuth(true)
		_, err := rr.ReadCommand()
		require.ErrorIs(t, err, errPreAuthTooLarge)
		assert.Zero(t, shared.used.Load(), "nothing was charged for a line that was refused")
	})
}

// A blank line is charged for and returns nothing, and the loop went on without
// giving the chargeback, so a stream of them filled the shared budget.
func TestBlankInlineLinesDoNotAccumulateInTheSharedBudget(t *testing.T) {
	shared := newByteBudget(1 << 30)
	require.NotNil(t, shared)
	rr := newRespReader(strings.NewReader(strings.Repeat(" \r\n", 5000) + "PING\r\n"))
	rr.shared = shared

	args, err := rr.ReadCommand()
	require.NoError(t, err)
	assert.Equal(t, []string{"PING"}, args)
	assert.Less(t, rr.held, int64(64), "only the command that was returned is held; 5,000 blank lines were each held until the next ReadCommand")
	assert.Less(t, shared.used.Load(), int64(64))
}

// Moved from production code: nothing outside the tests calls it.
func newRespReader(r io.Reader) *respReader {
	return &respReader{r: bufio.NewReader(r)}
}

// --- RESP parser: allocation follows data, not headers ---------------------

func TestBulkHeaderDoesNotPreallocatePayload(t *testing.T) {
	pr, pw := io.Pipe()
	rr := newRespReader(pr)

	done := make(chan error, 1)
	go func() {
		_, err := rr.ReadCommand()
		done <- err
	}()

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)

	// Announce the largest bulk string we accept, deliver ten bytes, go quiet.
	_, err := pw.Write([]byte("*1\r\n$67108864\r\n0123456789"))
	require.NoError(t, err)
	time.Sleep(150 * time.Millisecond)

	runtime.ReadMemStats(&after)
	allocated := after.TotalAlloc - before.TotalAlloc
	assert.Less(t, allocated, uint64(4<<20), "a stalled 64 MiB header must not cost 64 MiB (allocated %d bytes)", allocated)

	_ = pw.Close()
	assert.ErrorIs(t, <-done, io.ErrUnexpectedEOF)
}

func TestBulkStringsRoundTripAcrossChunkBoundaries(t *testing.T) {
	for _, n := range []int{0, 1, bulkReadChunk - 2, bulkReadChunk - 1, bulkReadChunk, bulkReadChunk + 1, 3*bulkReadChunk + 17} {
		payload := strings.Repeat("a\r\nb", n/4+1)[:n]
		rr := newRespReader(strings.NewReader("*2\r\n$3\r\nSET\r\n$" + strconv.Itoa(n) + "\r\n" + payload + "\r\n"))
		args, err := rr.ReadCommand()
		require.NoError(t, err, "length %d", n)
		require.Len(t, args, 2)
		assert.Equal(t, payload, args[1], "length %d", n)
	}
}

// --- connection timeouts, cap, accept loop ---------------------------------

func shortStall(t *testing.T, d time.Duration) {
	t.Helper()
	prev := clientStallTimeout
	clientStallTimeout = d
	t.Cleanup(func() { clientStallTimeout = prev })
}

// pipeConn runs handleConnection on one end of a net.Pipe, answering every
// forwarded command with +OK, and reports when it returns.
func pipeConn(t *testing.T, registry *clientRegistry) (client net.Conn, done <-chan struct{}) {
	t.Helper()
	serverConn, clientConn := net.Pipe()
	cmdChan := make(chan CkvCommand)
	go func() {
		for cmd := range cmdChan {
			cmd.Resp <- okReply
		}
	}()
	d := make(chan struct{})
	go func() {
		defer close(d)
		handleConnection(serverConn, cmdChan, "", nil, registry, func() {}, nil)
	}()
	t.Cleanup(func() {
		_ = clientConn.Close()
		<-d
		close(cmdChan)
	})
	return clientConn, d
}

func TestConnectionStalledMidCommandIsDropped(t *testing.T) {
	shortStall(t, 150*time.Millisecond)
	client, done := pipeConn(t, newClientRegistry())

	// A header and two payload bytes of a ten-byte bulk string, then silence.
	_, err := client.Write([]byte("*2\r\n$3\r\nSET\r\n$10\r\nab"))
	require.NoError(t, err)

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("connection stalled mid-command was never dropped")
	}
}

func TestIdleConnectionSurvivesWithoutIdleTimeout(t *testing.T) {
	shortStall(t, 100*time.Millisecond)
	client, done := pipeConn(t, newClientRegistry())

	// Between commands only --client-timeout applies, and it is off: sitting
	// well past the stall timeout must not cost the connection.
	time.Sleep(400 * time.Millisecond)
	select {
	case <-done:
		t.Fatal("an idle connection was closed although no idle timeout is configured")
	default:
	}

	_, err := client.Write([]byte("PING\r\n"))
	require.NoError(t, err)
	reply, err := bufio.NewReader(client).ReadString('\n')
	require.NoError(t, err)
	assert.Equal(t, okReply, reply)
}

func TestIdleTimeoutClosesQuietConnection(t *testing.T) {
	registry := newClientRegistry()
	registry.idleTimeout = 150 * time.Millisecond
	_, done := pipeConn(t, registry)

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("--client-timeout did not close an idle connection")
	}
}

func TestClientThatStopsReadingIsDropped(t *testing.T) {
	shortStall(t, 150*time.Millisecond)
	client, done := pipeConn(t, newClientRegistry())

	// Ask for a reply and never read it: net.Pipe has no buffer, so the
	// server's write blocks until its write deadline fires.
	_, err := client.Write([]byte("PING\r\n"))
	require.NoError(t, err)

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("a client that never reads replies pinned its connection forever")
	}
}

// startPingServer serves the cache-store protocol on lis, answering every
// command +OK.
func startPingServer(t *testing.T, lis net.Listener, registry *clientRegistry) (served <-chan struct{}) {
	t.Helper()
	cmdChan := make(chan CkvCommand)
	go func() {
		for cmd := range cmdChan {
			cmd.Resp <- okReply
		}
	}()
	d := make(chan struct{})
	go func() {
		defer close(d)
		serveCacheStore("plain-text", lis, cmdChan, "", nil, registry, time.Second, func() {}, nil)
	}()
	t.Cleanup(func() { _ = lis.Close(); <-d })
	return d
}

func ping(t *testing.T, addr string) (conn net.Conn, reply string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	require.NoError(t, err)
	require.NoError(t, conn.SetDeadline(time.Now().Add(3*time.Second)))
	_, err = conn.Write([]byte("PING\r\n"))
	require.NoError(t, err)
	reply, err = bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		reply = ""
	}
	return conn, reply
}

func TestMaxClientsRefusesExcessConnections(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	registry := newClientRegistry()
	registry.maxClients = 2
	startPingServer(t, lis, registry)
	addr := lis.Addr().String()

	c1, r1 := ping(t, addr)
	// c1 is closed on purpose further down; this only covers an early exit, so a second close
	// (which reports "use of closed network connection") is not an error here.
	defer func(c1 net.Conn) { _ = c1.Close() }(c1)
	c2, r2 := ping(t, addr)
	defer func(c2 net.Conn) {
		assert.NoError(t, c2.Close())
	}(c2)
	assert.Equal(t, okReply, r1)
	assert.Equal(t, okReply, r2)

	c3, r3 := ping(t, addr)
	defer func(c3 net.Conn) {
		assert.NoError(t, c3.Close())
	}(c3)
	assert.Equal(t, "-ERR max number of clients reached\r\n", r3)

	// Freeing a slot admits the next connection.
	_ = c1.Close()
	require.Eventually(t, func() bool {
		c, r := ping(t, addr)
		defer func(c net.Conn) {
			assert.NoError(t, c.Close())
		}(c)
		return r == okReply
	}, 3*time.Second, 50*time.Millisecond)
}

// flakyListener fails its first few Accepts the way a process out of file
// descriptors does, then behaves.
type flakyListener struct {
	net.Listener
	failures atomic.Int32
}

func (f *flakyListener) Accept() (net.Conn, error) {
	if f.failures.Add(-1) >= 0 {
		return nil, &net.OpError{Op: "accept", Err: syscall.EMFILE}
	}
	return f.Listener.Accept()
}

func TestAcceptErrorsDoNotStopTheListener(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	flaky := &flakyListener{Listener: inner}
	flaky.failures.Store(3)
	served := startPingServer(t, flaky, newClientRegistry())

	c, reply := ping(t, inner.Addr().String())
	defer func(c net.Conn) {
		assert.NoError(t, c.Close())
	}(c)
	assert.Equal(t, okReply, reply, "the listener must keep accepting after transient errors")

	select {
	case <-served:
		t.Fatal("serveCacheStore returned while the listener was still open")
	default:
	}

	// Closing the listener is the one thing that ends it.
	require.NoError(t, inner.Close())
	select {
	case <-served:
	case <-time.After(3 * time.Second):
		t.Fatal("serveCacheStore did not return after its listener was closed")
	}
}

// --- persistence -----------------------------------------------------------

func roundTrip(t *testing.T, store *Datastore) *Datastore {
	t.Helper()
	loaded, losers, skipped, _ := reconcile(snapshot(store))
	assert.Empty(t, losers)
	assert.Empty(t, skipped)
	return loaded
}

func TestPersistenceKeepsNonUTF8Members(t *testing.T) {
	bad := "\xff\xfe\x00binary\x80"
	store := NewDatastore()
	store.keys["h"] = &value{kind: typeHash, hash: map[string]string{bad: "v", "f": bad}}
	store.keys["s"] = &value{kind: typeSet, set: map[string]struct{}{bad: {}, "ok": {}}}
	store.keys["l"] = &value{kind: typeList, list: []string{"a", bad, bad}}
	store.keys["z"] = &value{kind: typeZSet, zset: map[string]float64{bad: 1.5, "ok": -2}}

	got := roundTrip(t, store)
	assert.Equal(t, store.keys["h"].hash, got.keys["h"].hash)
	assert.Equal(t, store.keys["s"].set, got.keys["s"].set)
	assert.Equal(t, store.keys["l"].list, got.keys["l"].list)
	assert.Equal(t, store.keys["z"].zset, got.keys["z"].zset)
}

func TestPersistenceKeepsInfiniteScores(t *testing.T) {
	store := NewDatastore()
	store.keys["z"] = &value{kind: typeZSet, zset: map[string]float64{"hi": math.Inf(1), "lo": math.Inf(-1), "mid": 0.25}}

	got := roundTrip(t, store)
	require.Contains(t, got.keys, "z", "a sorted set with an infinite score used to be dropped silently")
	assert.Equal(t, store.keys["z"].zset, got.keys["z"].zset)
}

func TestPersistenceFormatUnchangedForPlainData(t *testing.T) {
	store := NewDatastore()
	store.keys["h"] = &value{kind: typeHash, hash: map[string]string{"f": "v"}}
	store.keys["s"] = &value{kind: typeSet, set: map[string]struct{}{"m": {}}}
	store.keys["l"] = &value{kind: typeList, list: []string{"a", "b"}}
	store.keys["z"] = &value{kind: typeZSet, zset: map[string]float64{"m": 1.5}}

	want := map[string]string{"h:h": `{"f":"v"}`, "z:s": `["m"]`, "l:l": `["a","b"]`, "o:z": `{"m":1.5}`}
	check := func(entries map[string][]byte, sealed bool) {
		t.Helper()
		for key, json := range want {
			if sealed {
				body, err := openPayload(entries[key])
				require.NoError(t, err, key)
				assert.Equal(t, json, string(body), key+": the JSON inside the header is as it always was")
				assert.True(t, strings.HasPrefix(string(entries[key]), payloadMagic), key)
			} else {
				assert.Equal(t, json, string(entries[key]), key)
			}
		}
	}

	check(snapshot(store), true)                         // to disk, with a version and checksum
	check(encodeSaved(collectSave(store, false)), false) // a replication snapshot is bare JSON, for a replica of any build
}

func TestReconcileRejectsNullPayloads(t *testing.T) {
	for _, prefix := range []string{hashPrefix, setPrefix, listPrefix, zsetPrefix} {
		t.Run(prefix, func(t *testing.T) {
			store, _, skipped, _ := reconcile(map[string][]byte{prefix + "k": []byte("null")})
			assert.NotContains(t, store.keys, "k", "a null payload must not become a nil-map value")
			assert.Equal(t, []string{prefix + "k"}, skipped)
		})
	}
}

func TestLoadedCollectionsAreWritable(t *testing.T) {
	// Every shape reconcile can produce must yield maps that accept writes: a
	// nil map panics on the first HSET/ZADD.
	store, _, skipped, orphans := reconcile(map[string][]byte{
		"h:h": []byte(`{"f":"v"}`), "z:s": []byte(`["m"]`), "l:l": []byte(`["a"]`), "o:z": []byte(`{"m":1}`),
	})
	assert.Empty(t, skipped)
	assert.Empty(t, orphans)
	assert.NotPanics(t, func() {
		store.keys["h"].hash["f2"] = "v"
		store.keys["s"].set["m2"] = struct{}{}
		store.keys["l"].list = append(store.keys["l"].list, "x")
		store.keys["z"].zset["m2"] = 1
	})
}

// A running store never holds an empty collection, so a persisted one is not
// loaded: LPOP and SPOP index into the key and panicked on it (runCommand
// recovered, but skipped replica propagation and stats and could drift memUsed).
func TestEmptyPersistedCollectionsAreDroppedNotLoaded(t *testing.T) {
	store, _, skipped, orphans := reconcile(map[string][]byte{
		"h:h": []byte(`{}`), "z:s": []byte(`[]`), "l:l": []byte(`[]`), "o:z": []byte(`{}`),
		"e:l":  []byte("9999999999999"), // the TTL of a key that, being empty, is gone
		"s:ok": []byte(""),              // an empty *string* is a perfectly good value
	})
	assert.Empty(t, skipped)
	assert.Equal(t, []string{"e:l", "h:h", "l:l", "o:z", "z:s"}, orphans, "all are safe to purge from disk")
	assert.Len(t, store.keys, 1)
	assert.Contains(t, store.keys, "ok")

	assert.NotPanics(t, func() {
		assert.Equal(t, nilBulk, lpopCommand(store, []string{"l"}))
		assert.Equal(t, nilBulk, spopCommand(store, []string{"s"}))
	})
}

func TestEmptyPersistedCollectionsArePurgedFromDiskOnLoad(t *testing.T) {
	dbName := "empty-collections"
	setupTempKryptonKv(t, dbName)
	require.NoError(t, kryptonkv.BatchInsert(dbName, map[string][]byte{
		listPrefix + "l": []byte(`[]`), setPrefix + "s": []byte(`[]`), stringPrefix + "keep": []byte("v"),
	}))

	store, err := loadFromDisk(dbName, collisionPolicyWarn)
	require.NoError(t, err)
	assert.Len(t, store.keys, 1)

	storage, err := kryptonkv.GetStorageObject(dbName)
	require.NoError(t, err)
	defer storage.Close()
	all, err := storage.All()
	require.NoError(t, err)
	assert.Len(t, all, 1, "the empty entries are gone from the database, not logged on every start")
}

func TestReconcileSkipsCorruptBinarySafePayloads(t *testing.T) {
	_, _, skipped, _ := reconcile(map[string][]byte{
		"h:a": []byte(`[["!!notbase64","x"]]`),
		"z:b": []byte(`{"b64":["***"]}`),
		"o:c": []byte(`[["YQ==","notanumber"]]`),
		"o:d": []byte(`[["YQ==","NaN"]]`),
	})
	assert.Equal(t, []string{"h:a", "o:c", "o:d", "z:b"}, skipped)
}

// --- replication: a hostile primary ---------------------------------------

// R7-11: the AUTH reply is one status line. A primary that answered it with an
// array of bulk strings used to be read to the end, with no bound on the whole.
func TestReadStatusReplyAcceptsOnlyAStatusOrErrorLine(t *testing.T) {
	cases := map[string]string{
		"huge array count":    "*1000000\r\n",
		"array of bulks":      "*2\r\n$3\r\nfoo\r\n$3\r\nbar\r\n",
		"max int64 bulk":      "$9223372036854775807\r\n",
		"a bulk":              "$3\r\nfoo\r\n",
		"an integer":          ":1\r\n",
		"unterminated line":   strings.Repeat("+", maxLineLength+10),
		"a long error line":   "-" + strings.Repeat("x", maxLineLength) + "\r\n",
		"closed with no data": "",
	}
	for name, input := range cases {
		t.Run(name, func(t *testing.T) {
			assert.NotPanics(t, func() {
				_, err := readStatusReply(bufio.NewReader(strings.NewReader(input)))
				assert.Error(t, err)
			})
		})
	}

	got, err := readStatusReply(bufio.NewReader(strings.NewReader("+OK\r\n")))
	require.NoError(t, err)
	assert.Equal(t, "+OK\r\n", got)
	got, err = readStatusReply(bufio.NewReader(strings.NewReader("-WRONGPASS invalid username-password pair\r\n")))
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(got, "-WRONGPASS"), "an error line is a reply: the caller reports it")
}

// What the replica reads of a hostile AUTH reply is the line and no more.
func TestReadStatusReplyDoesNotReadPastTheLine(t *testing.T) {
	r := bufio.NewReader(io.MultiReader(strings.NewReader("*1000000\r\n"), &countingReader{n: 1 << 30}))
	_, err := readStatusReply(r)
	require.Error(t, err)
	assert.Less(t, r.Buffered(), 8192, "the stream that follows was not pulled in")
}

type countingReader struct{ n int }

func (c *countingReader) Read(p []byte) (int, error) {
	if c.n <= 0 {
		return 0, io.EOF
	}
	n := min(len(p), c.n)
	for i := range n {
		p[i] = 'x'
	}
	c.n -= n
	return n, nil
}

func TestReadSnapshotPayload(t *testing.T) {
	read := func(in string, limit int64) ([]byte, error) {
		return readSnapshotPayload(bufio.NewReader(strings.NewReader(in)), limit)
	}

	got, err := read("$7\r\n{\"a\":1}\r\n", 100)
	require.NoError(t, err)
	assert.Equal(t, `{"a":1}`, string(got))

	_, err = read("$101\r\n", 100)
	assert.ErrorContains(t, err, "exceeds --replica-max-snapshot", "an oversized snapshot is refused before any of it is read")
	_, err = read("$-1\r\n", 100)
	assert.Error(t, err)
	_, err = read("-NOAUTH Authentication required.\r\n", 100)
	assert.Error(t, err)
	_, err = read("$5\r\nab", 100)
	assert.Error(t, err, "a snapshot cut short is an error")
	_, err = read("$2\r\nabXY", 100)
	assert.ErrorContains(t, err, "CRLF")
}

// fakePrimary accepts one connection and hands the parsed commands it
// receives to script, which then controls what the "primary" sends back.
func fakePrimary(t *testing.T, script func(conn net.Conn, rr *respReader)) (host, port string) {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = lis.Close() })
	go func() {
		conn, connErr := lis.Accept()
		if connErr != nil {
			return
		}
		defer func(conn net.Conn) {
			assert.NoError(t, conn.Close())
		}(conn)
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		script(conn, newRespReader(conn))
	}()
	host, port, err = net.SplitHostPort(lis.Addr().String())
	require.NoError(t, err)
	return host, port
}

func runReplicateOnce(t *testing.T, host, port string, rc *replicationController, cmdChan chan CkvCommand) (returned <-chan struct{}) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	d := make(chan struct{})
	go func() {
		defer close(d)
		replicateOnce(ctx, net.JoinHostPort(host, port), cmdChan, rc)
	}()
	return d
}

func TestReplicaSendsMasterAuthAsOneRESPArgument(t *testing.T) {
	password := "pa ss\r\nFLUSHALL\r\nword"
	got := make(chan []string, 2)
	host, port := fakePrimary(t, func(conn net.Conn, rr *respReader) {
		auth, err := rr.ReadCommand()
		if err != nil {
			return
		}
		got <- auth
		_, _ = conn.Write([]byte(okReply))
		syncVar, err := rr.ReadCommand()
		if err != nil {
			return
		}
		got <- syncVar
		_, _ = conn.Write([]byte("-ERR end of test\r\n"))
	})

	rc := &replicationController{masterUser: "replicator", masterPass: password}
	done := runReplicateOnce(t, host, port, rc, make(chan CkvCommand))
	assert.Equal(t, []string{"AUTH", "replicator", password}, <-got, "the password must arrive as a single argument")
	assert.Equal(t, []string{"SYNC"}, <-got)
	<-done
}

func TestReplicaRefusesOversizedSnapshotWithoutBuffering(t *testing.T) {
	host, port := fakePrimary(t, func(conn net.Conn, rr *respReader) {
		_, _ = rr.ReadCommand() // SYNC
		_, _ = conn.Write([]byte("$9223372036854775807\r\n"))
		time.Sleep(5 * time.Second) // keep the socket open: the replica must give up on its own
	})
	rc := &replicationController{}
	done := runReplicateOnce(t, host, port, rc, make(chan CkvCommand))

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("replica kept waiting on a snapshot larger than its limit")
	}
	assert.False(t, rc.linkUp.Load())
}

func TestReplicaDropsPrimaryThatStallsDuringSync(t *testing.T) {
	shortStall(t, 150*time.Millisecond)
	host, port := fakePrimary(t, func(conn net.Conn, rr *respReader) {
		_, _ = rr.ReadCommand() // SYNC, then say nothing
		time.Sleep(5 * time.Second)
	})
	done := runReplicateOnce(t, host, port, &replicationController{}, make(chan CkvCommand))

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("replica waited forever on a primary that never sent its snapshot")
	}
}

func TestReplicaIgnoresNonWriteCommandsFromPrimary(t *testing.T) {
	host, port := fakePrimary(t, func(conn net.Conn, rr *respReader) {
		_, _ = rr.ReadCommand() // SYNC
		_, _ = conn.Write([]byte(bulkString("{}")))
		for _, cmd := range [][]string{
			{"CONFIG", "SET", "save", "1 1"},
			{"REPLSYNC"},
			{"NOSUCHCOMMAND"},
			{"SET", "after", "ok"},
		} {
			_, _ = conn.Write([]byte(encodeCommand(cmd...)))
		}
		time.Sleep(3 * time.Second)
	})

	store := NewDatastore()
	cmdChan := make(chan CkvCommand)
	go stateProcessor(cmdChan, store, "unused-db-for-hostile-primary", 1<<30)
	rc := &replicationController{}
	runReplicateOnce(t, host, port, rc, cmdChan)

	require.Eventually(t, func() bool {
		resp := make(chan string, 1)
		cmdChan <- CkvCommand{Op: "GET", Args: []string{"after"}, Resp: resp}
		return <-resp == bulkString("ok")
	}, 3*time.Second, 25*time.Millisecond, "the write after the junk must still be applied, in order")

	resp := make(chan string, 1)
	cmdChan <- CkvCommand{Op: "CONFIG", Args: []string{"GET", "save"}, Resp: resp}
	assert.NotContains(t, <-resp, "1 1", "a primary must not be able to run CONFIG SET on a replica")
}

func TestReplicaOfValidatesTargetAndProtectsMasterAuth(t *testing.T) {
	cmdChan := make(chan CkvCommand)

	t.Run("malformed targets are refused", func(t *testing.T) {
		repl := &replicationController{}
		for _, args := range [][]string{
			{"host", "notaport"}, {"host", "0"}, {"host", "65536"}, {"host", "-1"},
			{"", "6379"}, {"bad host", "6379"}, {"bad\r\nhost", "6379"},
		} {
			reply := handleReplicaOf(args, repl, cmdChan)
			assert.True(t, strings.HasPrefix(reply, "-ERR"), "%v -> %q", args, reply)
			assert.False(t, repl.IsReplicating(), "%v", args)
		}
	})

	t.Run("masterauth only goes to named hosts", func(t *testing.T) {
		repl := &replicationController{
			masterPass:     "secret",
			allowedMasters: parseAllowedMasters("10.0.0.5, Replica.Example.COM, db.example:7000", "primary.internal", "6379"),
		}
		t.Cleanup(repl.StopReplication)

		reply := handleReplicaOf([]string{"attacker.example.net", "6379"}, repl, cmdChan)
		assert.Contains(t, reply, "not allowed")
		assert.False(t, repl.IsReplicating())

		for _, host := range []string{"10.0.0.5", "replica.example.com", "REPLICA.example.com"} {
			assert.True(t, repl.allowsMaster(host, "6379"), host)
			assert.True(t, repl.allowsMaster(host, "1"), "a host alone allows every port: "+host)
		}
		// R7-L30: the --replicaof address is allowed at its port, and so is an entry with one.
		assert.True(t, repl.allowsMaster("primary.internal", "6379"))
		assert.False(t, repl.allowsMaster("primary.internal", "6380"), "another port of the same machine")
		assert.True(t, repl.allowsMaster("DB.example", "7000"))
		assert.False(t, repl.allowsMaster("db.example", "7001"))
		assert.Equal(t, okReply, handleReplicaOf([]string{"10.0.0.5", "1"}, repl, make(chan CkvCommand)))
		assert.True(t, repl.IsReplicating())
	})

	t.Run("wildcard and no-masterauth allow any host", func(t *testing.T) {
		assert.True(t, (&replicationController{masterPass: "x", allowedMasters: parseAllowedMasters("*", "", "")}).allowsMaster("anything", "1"))
		assert.True(t, (&replicationController{}).allowsMaster("anything", "1"), "nothing to protect without a masterauth")
		var nilRC *replicationController
		assert.True(t, nilRC.allowsMaster("anything", "1"))
	})

	t.Run("IP forms compare canonically", func(t *testing.T) {
		repl := &replicationController{masterPass: "x", allowedMasters: parseAllowedMasters("2001:db8::1,[::1]", "", "")}
		assert.True(t, repl.allowsMaster("2001:0db8:0000::1", "1"))
		assert.True(t, repl.allowsMaster("::1", "1"))
		assert.False(t, repl.allowsMaster("2001:db8::2", "1"))
	})
}

// TestReplicaLinkIsExemptFromClientTimeout: --client-timeout now defaults to a
// finite value, and a replica's link is legitimately silent for as long as the
// primary has nothing to write, so SYNC must lift the idle deadline.
func TestReplicaLinkIsExemptFromClientTimeout(t *testing.T) {
	store := NewDatastore()
	store.syncInterval = 0
	cmdChan := make(chan CkvCommand)
	go stateProcessor(cmdChan, store, "unused-db-for-replica-link-test", 1<<30)
	t.Cleanup(func() { close(cmdChan) })

	registry := newClientRegistry()
	registry.idleTimeout = 150 * time.Millisecond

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

	require.NoError(t, clientConn.SetDeadline(time.Now().Add(5*time.Second)))
	_, err := clientConn.Write([]byte("SYNC\r\n"))
	require.NoError(t, err)
	readReply(t, bufio.NewReader(clientConn))              // the snapshot
	go func() { _, _ = io.Copy(io.Discard, clientConn) }() // a replica keeps reading its link

	select {
	case <-done:
		t.Fatal("replica link was closed by the idle client timeout")
	case <-time.After(500 * time.Millisecond):
	}
}

// The allowed set holds hosts, and "host|port" entries for those that name a port. A host
// with a "|" in it matched the second kind as if it were the first, whatever port it came
// with.
func TestAHostWithAPipeIsNeitherValidNorAllowed(t *testing.T) {
	repl := &replicationController{masterPass: "x", allowedMasters: parseAllowedMasters("primary:6379", "", "")}
	require.True(t, repl.allowsMaster("primary", "6379"))
	require.False(t, repl.allowsMaster("primary", "1"), "the port the entry names, and no other")

	assert.False(t, repl.allowsMaster("primary|6379", "1"), "it was allowed, at any port")
	assert.Error(t, validateMasterAddr("primary|6379", "1"))
	for _, host := range []string{"a b", "a\x00b", "a\nb", "a/b", "a,b", "a;b", "é.example", ""} {
		assert.Error(t, validateMasterAddr(host, "6379"), "%q", host)
	}
	for _, host := range []string{"primary", "db-1.example.com", "10.0.0.5", "::1", "[::1]", "fe80::1%eth0", "node_1"} {
		assert.NoError(t, validateMasterAddr(host, "6379"), "%q", host)
	}
}

// A client that pipelined commands ahead of SHUTDOWN had their replies held in the buffer, because more
// input was waiting, and the connection closed with them unsent.
func TestRepliesPipelinedAheadOfShutdownAreSent(t *testing.T) {
	addr, _, _ := startCacheStoreWithRealBackend(t)
	conn, err := net.Dial("tcp", addr)
	require.NoError(t, err)
	defer func(conn net.Conn) {
		assert.NoError(t, conn.Close())
	}(conn)
	require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))

	_, err = conn.Write([]byte("SET k v\r\nPING\r\nSHUTDOWN\r\n"))
	require.NoError(t, err)

	got, err := io.ReadAll(conn)
	require.NoError(t, err)
	assert.Equal(t, okReply+pongReply, string(got), "the SET and the PING that ran are answered, though the server is going down")
}

/*
 * resp limits tests
 */
// --- the limits and checks on what a RESP client sends ------------

func TestInlineHTTPCheckSparesCommandsThatMerelyEndInAVersion(t *testing.T) {
	for _, input := range []string{
		"ECHO HTTP/1.1\r\n",
		"SET k HTTP/1.1\r\n",
		"SET url HTTP/2\r\n",
		"GET HTTP/1.1\r\n", // a key that is called that
		"SET k HTTP/1.1 EX 10\r\n",
	} {
		_, err := newRespReader(strings.NewReader(input)).ReadCommand()
		assert.NoError(t, err, "a command was taken for an HTTP request: %q", input)
	}
}

func TestInlineHTTPCheckStillCatchesRequestLinesWhateverTheMethod(t *testing.T) {
	for _, input := range []string{
		"GET / HTTP/1.1\r\n",
		"get /x http/1.1\r\n",
		"HEAD / HTTP/1.0\r\n",
		"DELETE /x HTTP/1.1\r\n",
		"OPTIONS * HTTP/1.1\r\n",
		"PURGE / HTTP/1.1\r\n", // a method of someone's own: not a command here
		"PUT /x\r\n",
		"post /x\r\n",
		"Host: 127.0.0.1:6379\r\n",
	} {
		_, err := newRespReader(strings.NewReader(input)).ReadCommand()
		assert.ErrorIs(t, err, errCrossProtocol, "%q", input)
	}
}

// --- a command has to keep arriving at a minimum rate ---------------------------------

func shrinkReadLimits(t *testing.T, minRate int64) {
	t.Helper()
	old := clientMinReadRate
	clientMinReadRate = minRate
	t.Cleanup(func() { clientMinReadRate = old })
}

// dribble sends data to conn, size bytes every gap.
func dribble(conn net.Conn, data string, size int, gap time.Duration) {
	for len(data) > 0 {
		n := min(size, len(data))
		if _, err := conn.Write([]byte(data[:n])); err != nil {
			return
		}
		data = data[n:]
		time.Sleep(gap)
	}
}

func readCommandAsync(rr *respReader) <-chan error {
	done := make(chan error, 1)
	go func() { _, err := rr.ReadCommand(); done <- err }()
	return done
}

// A client sending one byte just inside every stall period was never dropped,
// since every Read got a fresh deadline and one byte satisfies it.
func TestACommandDribbledBelowTheMinimumRateIsDropped(t *testing.T) {
	shrinkReadLimits(t, 1<<20)
	server, client := net.Pipe()
	defer func(client net.Conn) {
		assert.NoError(t, client.Close())
	}(client)
	rr := newConnRespReader(server, 0, 100*time.Millisecond)

	done := readCommandAsync(rr)
	go dribble(client, "*1\r\n$4\r\nPING\r\n", 1, 20*time.Millisecond) // 14 bytes in 280 ms: 50 B/s

	select {
	case err := <-done:
		require.Error(t, err, "the whole command was accepted at 50 bytes a second")
		var ne net.Error
		assert.True(t, errors.Is(err, os.ErrDeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()), "got %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("a dribbling client held the connection")
	}
}

func TestACommandThatArrivesAtOrAboveTheMinimumRateIsNotDropped(t *testing.T) {
	shrinkReadLimits(t, 100) // 100 bytes a second
	server, client := net.Pipe()
	defer func(client net.Conn) {
		assert.NoError(t, client.Close())
	}(client)
	rr := newConnRespReader(server, 0, 100*time.Millisecond)

	done := readCommandAsync(rr)
	go dribble(client, "*1\r\n$4\r\nPING\r\n", 2, 5*time.Millisecond) // 400 B/s

	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("a command that arrived fast enough never finished")
	}
}

// Each command starts with no debt, and the wait for the next one to begin is not
// counted at all: a client that is slow between commands is the idle timeout's
// business.
func TestTheMinimumRateIsPerCommandAndIgnoresTheWaitBetweenCommands(t *testing.T) {
	shrinkReadLimits(t, 1<<20)
	server, client := net.Pipe()
	defer func(client net.Conn) {
		assert.NoError(t, client.Close())
	}(client)
	rr := newConnRespReader(server, 0, 150*time.Millisecond)

	go func() {
		for i := 0; i < 3; i++ {
			time.Sleep(400 * time.Millisecond)                              // idle: longer than the stall period, and not counted
			dribble(client, "*1\r\n$4\r\nPING\r\n", 4, 20*time.Millisecond) // 4 reads, 80 ms of debt: under 150 ms each time
		}
	}()
	for i := 0; i < 3; i++ {
		select {
		case err := <-readCommandAsync(rr):
			require.NoError(t, err, "command %d", i)
		case <-time.After(5 * time.Second):
			t.Fatalf("command %d never arrived", i)
		}
	}
}

// The replication link reads with the same type and sits quiet for seconds between
// heartbeats, so the rate is opt-in: without it only the per-Read stall applies.
func TestAReaderWithoutAMinimumRateKeepsOnlyThePerReadStall(t *testing.T) {
	server, client := net.Pipe()
	defer func(client net.Conn) {
		assert.NoError(t, client.Close())
	}(client)
	sr := &stallReader{conn: server, stall: 100 * time.Millisecond, midCommand: true}

	go dribble(client, strings.Repeat("x", 10), 1, 20*time.Millisecond) // 200 ms, a Read at a time
	buf := make([]byte, 1)
	for i := 0; i < 10; i++ {
		_, err := sr.Read(buf)
		require.NoError(t, err, "read %d", i)
	}
}

// --- the shared budget for client memory ----------------------------------------------

func TestByteBudget(t *testing.T) {
	b := newByteBudget(1000)
	assert.True(t, b.reserve(600))
	assert.False(t, b.reserve(401), "over the limit claims nothing")
	assert.Equal(t, int64(600), b.inUse())
	assert.True(t, b.reserve(400))
	assert.False(t, b.reserve(1))
	b.release(600)
	assert.True(t, b.reserve(500))

	var none *byteBudget // no limit: every method is safe
	assert.True(t, none.reserve(1<<40))
	none.release(5)
	assert.Zero(t, none.inUse())
	assert.Nil(t, newByteBudget(0))
	assert.Nil(t, newByteBudget(-1))
}

func TestByteBudgetNeverGoesOverUnderConcurrentUse(t *testing.T) {
	b := newByteBudget(10_000)
	var wg sync.WaitGroup
	var mu sync.Mutex
	peak := int64(0)
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 2000; i++ {
				if b.reserve(300) {
					mu.Lock()
					peak = max(peak, b.inUse())
					mu.Unlock()
					b.release(300)
				}
			}
		}()
	}
	wg.Wait()
	assert.LessOrEqual(t, peak, int64(10_000))
	assert.Zero(t, b.inUse(), "everything claimed was given back")
}

func bulkCommand(payload int) string {
	return "*2\r\n$3\r\nSET\r\n$" + strconv.Itoa(payload) + "\r\n" + strings.Repeat("v", payload) + "\r\n"
}

func TestACommandIsChargedAsItArrivesAndHeldUntilTheNext(t *testing.T) {
	budget := newByteBudget(1000)
	rr := newRespReader(strings.NewReader(bulkCommand(600) + bulkCommand(600)))
	rr.shared = budget

	_, err := rr.ReadCommand()
	require.NoError(t, err)
	assert.GreaterOrEqual(t, budget.inUse(), int64(600), "the command's bytes are held while it is being run")

	_, err = rr.ReadCommand() // the first command is done: its bytes are given back as the next is read
	require.NoError(t, err)
	assert.LessOrEqual(t, budget.inUse(), int64(800), "not 1200: the first command's bytes went back (the second costs 600 plus what its two arguments cost)")

	rr.releaseHeld()
	assert.Zero(t, budget.inUse())
}

func TestACommandThatWouldTakeTheBudgetOverIsRefused(t *testing.T) {
	budget := newByteBudget(1000)
	rr := newRespReader(strings.NewReader(bulkCommand(1500)))
	rr.shared = budget

	_, err := rr.ReadCommand()

	assert.ErrorIs(t, err, errClientBuffers)
	rr.releaseHeld()
	assert.Zero(t, budget.inUse(), "what it was charged before it failed is given back")
}

func TestTwoConnectionsShareTheBudget(t *testing.T) {
	budget := newByteBudget(1000)
	a := newRespReader(strings.NewReader(bulkCommand(600)))
	a.shared = budget
	b := newRespReader(strings.NewReader(bulkCommand(600)))
	b.shared = budget

	_, err := a.ReadCommand() // holds 600 until it reads another or ends
	require.NoError(t, err)

	_, err = b.ReadCommand()
	assert.ErrorIs(t, err, errClientBuffers, "the second would take the two over the limit")

	a.releaseHeld() // the first connection ends
	b2 := newRespReader(strings.NewReader(bulkCommand(600)))
	b2.shared = budget
	_, err = b2.ReadCommand()
	assert.NoError(t, err, "and there is room again")
}

// What was announced but never sent is not charged: a client that sends a header and
// goes quiet costs nothing.
func TestAnAnnouncedButUnsentPayloadIsNotCharged(t *testing.T) {
	budget := newByteBudget(1 << 30)
	rr := newRespReader(strings.NewReader("*2\r\n$3\r\nSET\r\n$100000000\r\nonly this much")) // 100 MB announced, 14 bytes sent
	rr.shared = budget

	_, err := rr.ReadCommand()

	require.Error(t, err)
	assert.Less(t, budget.inUse(), int64(1<<20))
}

// --- a large argument is not read through a buffer that doubles ---

func TestALargeBulkStringCostsItsLengthTwiceAtMostWhileItIsRead(t *testing.T) {
	const n = 16 << 20
	payload := strings.Repeat("x", n)
	wire := []byte("*2\r\n$3\r\nSET\r\n$" + strconv.Itoa(n) + "\r\n" + payload + "\r\n")
	rr := newRespReader(bytes.NewReader(wire))

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	args, err := rr.ReadCommand()
	runtime.ReadMemStats(&after)

	require.NoError(t, err)
	require.Len(t, args, 2)
	assert.Equal(t, n, len(args[1]))
	allocated := after.TotalAlloc - before.TotalAlloc
	assert.Less(t, allocated, uint64(n)*5/2, "the chunks and one exact copy, not a buffer grown by copying (allocated %d bytes for %d)", allocated, n)
}

func TestABulkStringWithoutItsCRLFIsRefusedAcrossChunks(t *testing.T) {
	n := 3*bulkReadChunk + 5
	for _, tail := range []string{"xx", "\r", "\rx", ""} {
		rr := newRespReader(strings.NewReader("*2\r\n$3\r\nSET\r\n$" + strconv.Itoa(n) + "\r\n" + strings.Repeat("v", n) + tail))
		_, err := rr.ReadCommand()
		require.Error(t, err, "tail %q", tail)
	}
}
