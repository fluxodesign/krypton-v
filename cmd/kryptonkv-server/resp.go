package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Protocol limits, mirroring Redis's guards against a client (or a stray port
// scanner) announcing an enormous payload and making us allocate it.
const (
	// maxMultiBulkLength caps how many arguments one command may carry.
	maxMultiBulkLength = 1024 * 1024
	// maxBulkLength caps a single argument. Redis defaults to 512 MiB
	// (proto-max-bulk-len); we are stricter because every value here lives in
	// memory and is JSON-serialised whole on save.
	maxBulkLength = 64 * 1024 * 1024
	// maxLineLength caps inline commands and the `*`/`$` header lines, which
	// are read into a growable buffer before their length is known.
	maxLineLength = 64 * 1024

	// bulkReadChunk is how much of a bulk string's payload is allocated ahead
	// of the bytes actually arriving. A `$N` header announcing 64 MiB must not
	// by itself cost 64 MiB: memory follows what the client really sends.
	bulkReadChunk = 64 * 1024

	// Limits for a connection that has not authenticated yet. Anyone who can
	// reach the port gets to send these, so they are tight: the only things
	// owed before AUTH are AUTH/HELLO/QUIT/RESET (a handful of short
	// arguments), nowhere near the 64 MiB a logged-in client may send.
	maxPreAuthArgs    = 16
	maxPreAuthBulk    = 16 * 1024
	maxPreAuthCommand = 64 * 1024 // total bytes of one command, header lines included
	maxPreAuthLine    = 16 * 1024
)

// The limits on what an authenticated client may send. Vars so tests can lower them.
var (
	// maxCommandBytes caps the bytes of one command from a client that has
	// authenticated. Each argument may be 64 MiB and a command 1M of them, which
	// was a limit on nothing: a logged-in client (readonly users included) could
	// make the server hold as many gigabytes as it had patience to send, for one
	// command that would only fail afterwards. Real commands are far smaller.
	maxCommandBytes = 256 * 1024 * 1024

	// maxQueuedCommands and maxQueuedBytes bound a MULTI transaction. EXEC runs
	// the whole queue as one uninterrupted turn of the single writer goroutine.
	maxQueuedCommands = 10000
	maxQueuedBytes    = 64 * 1024 * 1024
)

// preAuthTimeout is how long a connection that must authenticate may stay
// unauthenticated, measured from when it connected (or lost its login) — an
// absolute deadline, not an idle one, so dribbling bytes or sending wrong
// passwords does not extend it. Without it idle sockets that never log in can
// hold every --maxclients slot indefinitely. Set from --preauth-timeout at
// startup (0 disables it); a var so tests can shrink it too.
var preAuthTimeout = 10 * time.Second

// clientStallTimeout is how long a connection may go without making progress
// — no bytes arriving in the middle of a command, or none accepted by a client
// that isn't reading its replies — before it is dropped. It is progress-based,
// not a cap on total time, so a large value trickling in over a slow link is
// fine while a stalled one is not. A var so tests can shrink it.
var clientStallTimeout = 30 * time.Second

// stallReader puts a read deadline on every Read of the underlying connection:
// the stall timeout while a command is half-received, otherwise the idle
// timeout between commands (zero meaning wait forever, like Redis's default).
type stallReader struct {
	conn       net.Conn
	idle       time.Duration
	stall      time.Duration
	midCommand bool
	// hardDeadline, when non-zero, caps every read regardless of idle/stall:
	// the pre-auth deadline.
	hardDeadline time.Time

	// minRate, when above zero, is the least rate in bytes a second at which the
	// rest of a command has to arrive (see Read). Zero keeps only the per-Read
	// stall, which is what the replication link wants: it sits quiet for seconds
	// between heartbeats and must not be counted slow for it.
	minRate int64
	debt    time.Duration
}

// Read applies the deadlines above. Inside a command it also holds the sender to
// minRate: the time spent waiting on it is debt, each byte that arrives pays back
// what it is worth at that rate, and the connection is dropped once the debt
// reaches the stall timeout (the same leaky bucket stallWriter uses to send). The
// per-Read stall alone is satisfied by any byte, so a client sending one byte
// every 29 s held a slot for ever (review round 5). Only time spent waiting for
// the sender counts, and a command that starts fresh starts with no debt.
func (s *stallReader) Read(p []byte) (int, error) {
	d := s.idle
	if s.midCommand {
		d = s.stall
	}
	rated := s.midCommand && s.minRate > 0
	if rated {
		if s.debt >= s.stall {
			return 0, os.ErrDeadlineExceeded
		}
		d = s.stall - s.debt
	}
	var deadline time.Time
	if d > 0 {
		deadline = time.Now().Add(d)
	}
	if !s.hardDeadline.IsZero() && (deadline.IsZero() || s.hardDeadline.Before(deadline)) {
		deadline = s.hardDeadline
	}
	_ = s.conn.SetReadDeadline(deadline) // zero clears it
	start := time.Now()
	n, err := s.conn.Read(p)
	if rated {
		worth := time.Duration(float64(n) / float64(s.minRate) * float64(time.Second))
		s.debt = max(0, s.debt+time.Since(start)-worth)
	}
	return n, err
}

// clientMinWriteRate is the least rate, in bytes a second, at which a client has
// to take what is written to it (see stallWriter). It is what bounds how long a
// reply can be held by a peer that reads just often enough to look alive. 64 KiB/s
// is 512 kbit/s: far below any link a cache is used over, and a 128 MiB reply is
// still allowed about 34 minutes. A var so tests can change it.
var clientMinWriteRate int64 = 64 << 10

// clientMinReadRate is the least rate, in bytes a second, at which the rest of a
// command has to arrive once its first byte has (see stallReader.Read). The same
// 64 KiB/s as clientMinWriteRate, for the same reason. A var so tests can change it.
var clientMinReadRate int64 = 64 << 10

const (
	// writeChunk is the most one Write to the connection is given a deadline for.
	// A write that is not chunked is given a single deadline for however many
	// bytes it holds (the replica snapshot was, up to 256 MiB in 30 s).
	writeChunk = 64 << 10
)

// writeBurstGap is how long after a write ends the next one still belongs to the
// same burst, so that a peer that is behind stays behind. Writes of one reply, or
// of a pipelined run of them, follow each other closely; the gap between replies
// that do not is the time spent reading and running the next command. A var so
// tests can shrink it.
var writeBurstGap = time.Second

// stallWriter bounds how long a peer that is slow to read can pin this
// connection's goroutine, and the reply it holds in memory (review round 5, M9
// and M10). Two things are asked of the peer.
//
// Each chunk of at most writeChunk bytes has to be accepted within stall, so a
// peer that stops reading is dropped. That alone is not enough: a peer that takes
// a few KiB just inside every stall period is never dropped, and a 128 MiB reply
// held that way is 11 days. (And left to the size of each Write, a reply copied
// into bufio's 4 KiB buffer got a fresh deadline per 4 KiB, while a snapshot
// written straight through, up to 256 MiB, got a single one for all of it.)
//
// So the peer also has to average at least minRate. This is a leaky bucket: the
// time the peer spends blocking a write adds to a debt, each chunk it takes pays
// back what its bytes are worth at minRate, and the connection is dropped when the
// debt reaches stall. A peer at or above the rate never builds any, and one
// below it is cut off after about stall of lag, however slowly it drips. Only time
// spent blocked on the peer counts, never time this side spends between replies,
// and the debt cannot go below zero, so a long fast transfer buys no credit for a
// slow one after it.
//
// Writes reach it from a bufio.Writer, which hands over anything from 4 KiB to a
// whole snapshot, so what a call is given a deadline for cannot be left to its
// size.
type stallWriter struct {
	conn    net.Conn
	stall   time.Duration
	minRate int64 // bytes a second; 0 for no rate limit
	// hardDeadline, if it is set and returns a time, is an absolute time after which no write may still be
	// blocked, whatever the stall and the rate allow. A connection that has not authenticated is allowed one
	// deadline in all (preAuthTimeout), and it used to be held to it for reads only: a peer that pipelined
	// PING and never read the replies blocked the server in Write for the stall time, 30 s against the 10 the
	// option says (review round 13, R13-L8).
	hardDeadline func() time.Time

	debt    time.Duration
	lastEnd time.Time
}

func (w *stallWriter) Write(p []byte) (int, error) {
	if w.stall <= 0 {
		return w.conn.Write(p)
	}
	// Replies that are not close behind one another are not a burst: the peer
	// starts again with no debt.
	if !w.lastEnd.IsZero() && time.Since(w.lastEnd) > writeBurstGap {
		w.debt = 0
	}
	written := 0
	for written < len(p) {
		if w.debt >= w.stall {
			w.lastEnd = time.Now()
			return written, os.ErrDeadlineExceeded // already as far behind as it may be
		}
		chunk := p[written:min(written+writeChunk, len(p))]
		wait := w.stall // the peer's share of the debt it may still run up, plus what the chunk earns it
		if w.minRate > 0 {
			wait = min(w.stall, w.stall-w.debt+w.worth(len(chunk)))
		}
		start := time.Now()
		deadline := start.Add(wait)
		if w.hardDeadline != nil {
			if hard := w.hardDeadline(); !hard.IsZero() && hard.Before(deadline) {
				deadline = hard
			}
		}
		_ = w.conn.SetWriteDeadline(deadline)
		n, err := w.conn.Write(chunk)
		written += n
		if w.minRate > 0 {
			w.debt = max(0, w.debt+time.Since(start)-w.worth(n))
		}
		if err != nil {
			w.lastEnd = time.Now()
			return written, err
		}
	}
	w.lastEnd = time.Now()
	return written, nil
}

// worth is how long n bytes take at the minimum rate: the time a peer may spend
// taking them without falling behind.
func (w *stallWriter) worth(n int) time.Duration {
	return time.Duration(float64(n) / float64(w.minRate) * float64(time.Second))
}

// protocolError is a malformed request: recoverable in the sense that we can
// tell the client what went wrong, but the stream is out of sync afterwards so
// the caller closes the connection. Anything else returned by respReader is a
// transport error (EOF, reset, ...).
type protocolError string

func (e protocolError) Error() string { return string(e) }

var errPreAuthTooLarge = protocolError("request too large before authentication")

var errUnbalancedQuotes = protocolError("unbalanced quotes in request")

// errCrossProtocol is returned for an inline request that is really HTTP. A
// web page can make a browser send text to 127.0.0.1:6379 (a plain form POST
// or fetch), and every line of its body would otherwise run as an inline
// command — CONFIG SET, FLUSHALL, SAVE, ... on a loopback server with no
// password. Redis drops such connections for the same reason. Unlike a
// protocolError nothing is written back: the peer isn't speaking our protocol.
var errCrossProtocol = errors.New("HTTP request on a RESP port, closing connection")

// looksLikeHTTP reports whether an inline request is an HTTP request line or
// header. POST, PUT and PATCH, which are no command here, and a "Host:" header
// (every HTTP/1.1 request carries one, before any body) are matched on their own,
// as Redis does. Otherwise a line is HTTP if it ends in a protocol version
// ("GET / HTTP/1.1") and starts with something that is not a command we serve (HEAD,
// OPTIONS, a method of someone's own): matching on the version alone closed the
// connection of anyone who ran ECHO HTTP/1.1 or SET k HTTP/1.1, silently (review
// round 5). GET is both a method and a command, so GET with a target and a version,
// exactly an HTTP request line, is still taken as HTTP. Only ever applied to inline
// requests: a browser cannot produce a `*N` multi-bulk frame ahead of its own headers.
func looksLikeHTTP(args []string) bool {
	if len(args) == 0 {
		return false
	}
	first := asciiUpper(args[0])
	switch first {
	case "POST", "PUT", "PATCH", "HOST:":
		return true
	}
	last := asciiUpper(args[len(args)-1])
	if len(args) < 2 || len(last) < 6 || !strings.HasPrefix(last, "HTTP/") || last[5] < '0' || last[5] > '9' {
		return false
	}
	if first == "GET" {
		return len(args) == 3 // GET <target> HTTP/x.y
	}
	_, isCommand := commandRegistry[first]
	return !isCommand
}

// byteBudget bounds, across every connection, the memory clients hold in flight:
// the bytes of commands being received and of transactions and WATCHes being
// kept. Each of those is bounded per connection (256 MiB a command, 64 MiB a
// queue, 1 MiB of watched names), but nothing bounded how many connections could
// each hold that much at once, so a hundred authenticated clients could pin tens
// of gigabytes (review round 5). A nil *byteBudget is no limit, and every method
// is safe on one.
//
// Replies are charged here too, but through reserveReply and forceReply (review
// round 7, R7-3): they are held for as long as a slow peer takes to read them, so
// left alone they could fill the whole budget and leave no room for anyone else's
// commands. They are held to half of it between them, and in ACL mode to an eighth
// for each user, so one user's slow readers cannot take the rest; and every
// connection may hold a few KiB of command whatever the state of the budget (see
// floor), so a PING or an AUTH is never refused for want of room.
type byteBudget struct {
	limit int64
	used  atomic.Int64
	// floor is what a connection may always hold of commands: charged without
	// regard to the limit, which it may then exceed by that much per connection.
	floor int64

	replyMu        sync.Mutex
	replyUsed      int64
	replyLimit     int64 // all replies together
	principalLimit int64 // one named principal's replies
	byPrincipal    map[string]int64
}

// budgetFloorMax is the most a connection may always hold of commands.
const budgetFloorMax = 32 << 10

// newByteBudget returns a budget of limit bytes, or nil (unlimited) for a limit of
// zero or less.
func newByteBudget(limit int64) *byteBudget {
	if limit <= 0 {
		return nil
	}
	return &byteBudget{
		limit:          limit,
		floor:          min(budgetFloorMax, limit/64),
		replyLimit:     limit / 2,
		principalLimit: limit / 8,
		byPrincipal:    make(map[string]int64),
	}
}

// forceReserve claims n bytes without regard to the limit, which it may push the
// total over. Every call must be paired with a release of the same n.
func (b *byteBudget) forceReserve(n int64) {
	if b != nil && n > 0 {
		b.used.Add(n)
	}
}

// reserveReply claims n bytes for a reply to principal ("" when there are no
// named principals), reporting false, and claiming nothing, if the whole budget,
// the share replies may take of it or the principal's share of that is full. A
// principal that holds no reply may always hold one, if the budget as a whole has
// room, so one reply bigger than its share can still be sent.
func (b *byteBudget) reserveReply(principal string, n int64) bool {
	if b == nil || n <= 0 {
		return true
	}
	b.replyMu.Lock()
	defer b.replyMu.Unlock()
	if b.replyUsed+n > b.replyLimit {
		return false
	}
	if principal != "" && b.byPrincipal[principal] > 0 && b.byPrincipal[principal]+n > b.principalLimit {
		return false
	}
	if !b.reserve(n) {
		return false
	}
	b.chargeReplyLocked(principal, n)
	return true
}

// forceReply is reserveReply for a reply that must not be dropped, because the
// command that made it has already changed something and a reply replaced by an
// error would read as a failure that is safe to repeat (R7-3, RP-2). The memory
// is already held, so this only records it, and may take the budget over its limit
// by one reply per connection.
func (b *byteBudget) forceReply(principal string, n int64) {
	if b == nil || n <= 0 {
		return
	}
	b.replyMu.Lock()
	defer b.replyMu.Unlock()
	b.used.Add(n)
	b.chargeReplyLocked(principal, n)
}

func (b *byteBudget) chargeReplyLocked(principal string, n int64) {
	b.replyUsed += n
	if principal != "" {
		b.byPrincipal[principal] += n
	}
}

// releaseReply gives back n bytes claimed by reserveReply or forceReply.
func (b *byteBudget) releaseReply(principal string, n int64) {
	if b == nil || n <= 0 {
		return
	}
	b.replyMu.Lock()
	b.replyUsed -= n
	if principal != "" {
		if b.byPrincipal[principal] -= n; b.byPrincipal[principal] <= 0 {
			delete(b.byPrincipal, principal)
		}
	}
	b.replyMu.Unlock()
	b.release(n)
}

// reserve claims n bytes, reporting false, and claiming nothing, if they are not
// there. Every true must be paired with a release of the same n.
func (b *byteBudget) reserve(n int64) bool {
	if b == nil || n <= 0 {
		return true
	}
	for {
		cur := b.used.Load()
		if cur+n > b.limit {
			return false
		}
		if b.used.CompareAndSwap(cur, cur+n) {
			return true
		}
	}
}

func (b *byteBudget) release(n int64) {
	if b != nil && n > 0 {
		b.used.Add(-n)
	}
}

// argOverheadBytes is what each argument of a command costs beyond its payload:
// a 16-byte string header, a 16-byte slot in the argument slice (doubled while it
// grows) and the allocation of the payload itself. A command can carry a million
// arguments, so charging the payload alone let one of 1 byte each cost about 46
// bytes against the 3 it was charged, and the budget admit some fifteen times what
// it was set to (review round 6, P-M2).
const argOverheadBytes = 48

// errClientBuffers is what a connection is told, before it is closed, when the
// server has no room left for what it is sending.
var errClientBuffers = protocolError("the server's memory for client buffers is full, try again later")

// respReader parses the Redis serialisation protocol off a connection. It
// accepts both forms a real Redis server accepts: the multi-bulk arrays every
// client library sends, and the inline (telnet-style) commands people type by
// hand.
type respReader struct {
	// shared, when set, is charged for the bytes of each command as they arrive,
	// and held (as held) until the next ReadCommand: by then the connection has
	// run the command and the bytes are no longer in flight.
	shared *byteBudget
	held   int64

	r *bufio.Reader
	// sr is non-nil for a reader built by newConnRespReader, which tells it
	// when a command starts and ends so the right deadline applies.
	sr *stallReader
	// preAuth applies the maxPreAuth* limits to what is read; see setPreAuth.
	preAuth bool
	// budget is what is left of maxPreAuthCommand for the command being read.
	budget int
}

// newConnRespReader is newRespReader for a live client connection: waiting for
// the next command is bounded by idle (0 = unbounded), and once a command has
// begun to arrive, going stall without a byte drops the connection.
func newConnRespReader(conn net.Conn, idle, stall time.Duration) *respReader {
	sr := &stallReader{conn: conn, idle: idle, stall: stall, minRate: clientMinReadRate}
	return &respReader{r: bufio.NewReader(sr), sr: sr}
}

// setPreAuth tells the reader whether the peer still has to authenticate. While
// it does, commands are held to the maxPreAuth* limits and (on a live
// connection) reads stop at an absolute preAuthTimeout deadline. Call it before
// each ReadCommand; the deadline is armed only on the false->true transition,
// so repeated calls do not keep pushing it back.
func (rr *respReader) setPreAuth(pre bool) {
	if pre && !rr.preAuth && rr.sr != nil && preAuthTimeout > 0 {
		rr.sr.hardDeadline = time.Now().Add(preAuthTimeout)
	}
	if !pre && rr.sr != nil {
		rr.sr.hardDeadline = time.Time{}
	}
	rr.preAuth = pre
}

func (rr *respReader) setMidCommand(mid bool) {
	if rr.sr != nil {
		if mid && !rr.sr.midCommand {
			rr.sr.debt = 0 // a new command starts with a clean slate
		}
		rr.sr.midCommand = mid
	}
}

// Buffered reports how many bytes are already in the read buffer, which the
// caller uses to decide whether a pipelined batch is still in flight.
func (rr *respReader) Buffered() int { return rr.r.Buffered() }

// releaseHeld gives back what the last command was charged to the shared budget.
func (rr *respReader) releaseHeld() {
	rr.shared.release(rr.held)
	rr.held = 0
}

// charge claims n more bytes of the shared budget for the command being read.
//
// The first few KiB a connection holds are always admitted (byteBudget.floor), so
// that a full budget never turns away a small command, an AUTH or a PING.
func (rr *respReader) charge(n int) bool {
	if rr.shared != nil && rr.held+int64(n) <= rr.shared.floor {
		rr.shared.forceReserve(int64(n))
	} else if !rr.shared.reserve(int64(n)) {
		return false
	}
	rr.held += int64(n)
	return true
}

// ReadCommand returns the next command as command name plus arguments. Empty
// requests (blank inline lines, `*0`, `*-1`) are skipped rather than returned,
// so the result always has at least one element.
func (rr *respReader) ReadCommand() ([]string, error) {
	for {
		// For each pass, not once: a blank line is charged for and returns nothing, and
		// a stream of them held what each was charged until the budget was full (review
		// round 9, R9-L15).
		rr.releaseHeld()
		prefix, err := rr.r.Peek(1)
		if err != nil {
			return nil, err
		}

		// The first byte is in: from here the sender owes us the rest of the
		// command without stalling.
		rr.setMidCommand(true)
		rr.budget = maxCommandBytes
		if rr.preAuth {
			rr.budget = maxPreAuthCommand
		}
		var args []string
		if prefix[0] == '*' {
			args, err = rr.readMultiBulk()
		} else {
			args, err = rr.readInline()
		}
		rr.setMidCommand(false)
		if err != nil {
			return nil, err
		}
		if len(args) > 0 {
			return args, nil
		}
	}
}

// readInline reads one whitespace-separated command line.
func (rr *respReader) readInline() ([]string, error) {
	line, err := rr.readLine("too big inline request", false)
	if err != nil {
		return nil, err
	}
	args, err := splitInlineArgs(string(line))
	if err != nil {
		return nil, err
	}
	if looksLikeHTTP(args) {
		return nil, errCrossProtocol
	}
	// The multibulk path refuses more than maxPreAuthArgs arguments before it reads any;
	// this one did not, and a line of 8,000 one-byte words, charged 48 bytes each, held
	// 410 KB of the shared budget a connection that had not authenticated (review round 9,
	// R9-M6).
	if rr.preAuth && len(args) > maxPreAuthArgs {
		return nil, errPreAuthTooLarge
	}
	// An inline line of one-byte words is a string header and a slice slot for each
	// two bytes of wire, so it is charged like a multibulk command (R7-3, RP-5).
	if !rr.charge(len(line) + argOverheadBytes*len(args)) {
		return nil, errClientBuffers
	}
	return args, nil
}

// readMultiBulk reads a `*N\r\n` header followed by N bulk strings.
func (rr *respReader) readMultiBulk() ([]string, error) {
	line, err := rr.readLine("too big mbulk count string", true)
	if err != nil {
		return nil, err
	}

	// The leading '*' is guaranteed by ReadCommand's peek.
	count, err := strconv.Atoi(string(line[1:]))
	if err != nil || count > maxMultiBulkLength {
		return nil, protocolError("invalid multibulk length")
	}
	if count <= 0 {
		// `*0` is an empty command and `*-1` a null array; both are no-ops.
		return nil, nil
	}
	if rr.preAuth && count > maxPreAuthArgs {
		return nil, errPreAuthTooLarge
	}

	// Grow into the announced count rather than trusting it up front: a
	// twelve-byte header should not buy the sender a multi-megabyte slice.
	args := make([]string, 0, min(count, 64))
	for range count {
		arg, err := rr.readBulkString()
		if err != nil {
			return nil, err
		}
		args = append(args, arg)
	}
	return args, nil
}

// readBulkString reads one `$N\r\n<N bytes>\r\n` argument. Bulk strings are
// binary-safe: the payload may contain CRLF, NUL, or anything else.
func (rr *respReader) readBulkString() (string, error) {
	line, err := rr.readLine("too big bulk count string", true)
	if err != nil {
		// A half-delivered command is a broken stream, not a clean close.
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return "", err
	}
	if len(line) == 0 || line[0] != '$' {
		got := "end of line"
		if len(line) > 0 {
			got = string(line[0])
		}
		return "", protocolError(fmt.Sprintf("expected '$', got '%s'", got))
	}

	length, err := strconv.Atoi(string(line[1:]))
	if err != nil || length < 0 || length > maxBulkLength {
		return "", protocolError("invalid bulk length")
	}
	if rr.preAuth {
		// Checked from the header, before any payload is read or buffered.
		if length > maxPreAuthBulk || length+2 > rr.budget {
			return "", errPreAuthTooLarge
		}
	} else if length+2 > rr.budget {
		return "", protocolError("command is too large")
	}
	rr.budget -= length + 2
	if !rr.charge(argOverheadBytes) {
		return "", errClientBuffers
	}

	str, err := readBulkPayload(rr.r, length, rr.charge)
	if err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return "", err
	}
	return str, nil
}

// readBulkPayload reads length bytes and the CRLF after them and returns the bytes
// as a string, asking charge for each chunk as it arrives (see readChunkedCharged).
// A payload of more than one chunk is held as the chunks it arrived in and copied
// once, into a string of exactly its length, when all of it is there. Growing one
// buffer instead meant every doubling copied what had come so far and left the
// buffer up to a quarter longer than the payload, so a 64 MiB argument briefly
// cost two to three times what it was charged; this costs twice, for the moment
// between the last chunk and the copy being done (review round 6, P-L5). The
// string is built with strings.Builder, which hands its bytes over without a copy,
// so this takes no use of package unsafe.
func readBulkPayload(r io.Reader, length int, charge func(n int) bool) (string, error) {
	var crlf [2]byte
	readCRLF := func() error {
		if !charge(len(crlf)) {
			return errClientBuffers
		}
		if _, err := io.ReadFull(r, crlf[:]); err != nil {
			return err
		}
		if crlf != [2]byte{'\r', '\n'} {
			return protocolError("expected CRLF after bulk string")
		}
		return nil
	}
	if length <= bulkReadChunk {
		if !charge(length) {
			return "", errClientBuffers
		}
		buf := make([]byte, length)
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", err
		}
		if err := readCRLF(); err != nil {
			return "", err
		}
		return string(buf), nil
	}

	chunks := make([][]byte, 0, min(length/bulkReadChunk+1, 1024))
	for got := 0; got < length; {
		n := min(length-got, bulkReadChunk)
		if !charge(n) {
			return "", errClientBuffers
		}
		chunk := make([]byte, n)
		if _, err := io.ReadFull(r, chunk); err != nil {
			return "", err
		}
		chunks = append(chunks, chunk)
		got += n
	}
	if err := readCRLF(); err != nil {
		return "", err
	}
	var sb strings.Builder
	sb.Grow(length)
	for i, chunk := range chunks {
		sb.Write(chunk)
		chunks[i] = nil // let each go as soon as it is copied
	}
	return sb.String(), nil
}

// readChunked reads exactly total bytes from r, growing its buffer as data
// arrives (bulkReadChunk at a time) instead of allocating total up front, so a
// peer that announces a huge length and then goes quiet costs only what it
// actually sent.
func readChunked(r io.Reader, total int) ([]byte, error) {
	return readChunkedCharged(r, total, nil)
}

// readChunkedCharged is readChunked that first asks charge for each chunk it is
// about to grow by (nil for no accounting), and fails with errClientBuffers if
// the answer is no. It charges for the bytes that arrive, not the length the peer
// announced, so announcing a lot and sending nothing costs nothing.
func readChunkedCharged(r io.Reader, total int, charge func(n int) bool) ([]byte, error) {
	buf := make([]byte, 0, min(total, bulkReadChunk))
	for len(buf) < total {
		n := min(total-len(buf), bulkReadChunk)
		if charge != nil && !charge(n) {
			return nil, errClientBuffers
		}
		start := len(buf)
		buf = slices.Grow(buf, n)[:start+n]
		if _, err := io.ReadFull(r, buf[start:]); err != nil {
			return nil, err
		}
	}
	return buf, nil
}

// readLine reads one LF-terminated protocol line and returns it without the
// terminator, refusing to buffer more than maxLineLength bytes. RESP headers
// pass requireCR because a lone LF there means the sender is out of sync;
// inline commands don't, since a hand-typed line may well arrive without the
// carriage return. The returned slice points into the reader's buffer and is
// only valid until the next read, so callers must copy anything they keep.
func (rr *respReader) readLine(tooLong string, requireCR bool) ([]byte, error) {
	limit := maxLineLength
	if rr.preAuth {
		limit = maxPreAuthLine
	}
	var line []byte
	for {
		chunk, err := rr.r.ReadSlice('\n')
		if len(line)+len(chunk) > limit {
			return nil, protocolError(tooLong)
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			// No terminator in this bufferful; keep the bytes and read on.
			line = append(line, chunk...)
			continue
		}
		if err != nil {
			return nil, err
		}
		if len(line) > 0 {
			chunk = append(line, chunk...)
		}

		if rr.preAuth {
			if rr.budget -= len(chunk); rr.budget < 0 {
				return nil, errPreAuthTooLarge
			}
		}
		chunk = chunk[:len(chunk)-1] // drop the LF
		if len(chunk) > 0 && chunk[len(chunk)-1] == '\r' {
			return chunk[:len(chunk)-1], nil
		}
		if requireCR {
			return nil, protocolError("expected CRLF terminated line")
		}
		return chunk, nil
	}
}

// splitInlineArgs splits a telnet-style command the way Redis's sdssplitargs
// does: whitespace separates arguments, double quotes take the usual C escapes
// (\n, \t, \xHH, ...) and single quotes take only \'. A quote must be closed,
// and closing it must end the argument.
func splitInlineArgs(line string) ([]string, error) {
	var args []string
	for i := 0; ; {
		for i < len(line) && isInlineSpace(line[i]) {
			i++
		}
		if i >= len(line) {
			return args, nil
		}

		var (
			arg      []byte
			inQuote  bool
			inSingle bool
		)
		for done := false; !done; i++ {
			if i >= len(line) {
				if inQuote || inSingle {
					return nil, errUnbalancedQuotes
				}
				break
			}

			c := line[i]
			switch {
			case inQuote:
				switch {
				case c == '\\' && i+3 < len(line) && line[i+1] == 'x' &&
					isHexDigit(line[i+2]) && isHexDigit(line[i+3]):
					arg = append(arg, hexDigit(line[i+2])<<4|hexDigit(line[i+3]))
					i += 3
				case c == '\\' && i+1 < len(line):
					i++
					arg = append(arg, unescape(line[i]))
				case c == '"':
					if i+1 < len(line) && !isInlineSpace(line[i+1]) {
						return nil, errUnbalancedQuotes
					}
					done = true
				default:
					arg = append(arg, c)
				}
			case inSingle:
				switch {
				case c == '\\' && i+1 < len(line) && line[i+1] == '\'':
					i++
					arg = append(arg, '\'')
				case c == '\'':
					if i+1 < len(line) && !isInlineSpace(line[i+1]) {
						return nil, errUnbalancedQuotes
					}
					done = true
				default:
					arg = append(arg, c)
				}
			default:
				switch c {
				case '"':
					inQuote = true
				case '\'':
					inSingle = true
				case 0:
					done = true
				default:
					if isInlineSpace(c) {
						done = true
					} else {
						arg = append(arg, c)
					}
				}
			}
		}
		args = append(args, string(arg))
	}
}

func isInlineSpace(c byte) bool {
	switch c {
	case ' ', '\t', '\n', '\v', '\f', '\r':
		return true
	}
	return false
}

func isHexDigit(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func hexDigit(c byte) byte {
	switch {
	case c >= 'a':
		return c - 'a' + 10
	case c >= 'A':
		return c - 'A' + 10
	default:
		return c - '0'
	}
}

func unescape(c byte) byte {
	switch c {
	case 'n':
		return '\n'
	case 'r':
		return '\r'
	case 't':
		return '\t'
	case 'b':
		return '\b'
	case 'a':
		return '\a'
	default:
		return c
	}
}
