package main

import (
	"fmt"
	"strconv"
	"strings"
)

const (
	okReply             = "+OK\r\n"
	pongReply           = "+PONG\r\n"
	nilBulk             = "$-1\r\n" // Redis standard for (nil)
	noneReply           = "+none\r\n"
	errWrongType        = "-WRONGTYPE Operation against a key holding the wrong kind of value\r\n"
	errNoAuth           = "-NOAUTH Authentication required.\r\n"
	errWrongPass        = "-WRONGPASS invalid username-password pair or user is disabled.\r\n"
	emptyArray          = "*0\r\n"
	nilArray            = "*-1\r\n"
	errSyntax           = "-ERR syntax error\r\n"
	errNotInteger       = "-ERR value is not an integer or out of range\r\n"
	errMustBePositive   = "-ERR value is out of range, must be positive\r\n"
	errNotFloat         = "-ERR value is not a valid float\r\n"
	errMinMaxNotFloat   = "-ERR min or max is not a float\r\n"
	errOverflow         = "-ERR increment or decrement would overflow\r\n"
	errNoSuchKey        = "-ERR no such key\r\n"
	errInvalidCursor    = "-ERR invalid cursor\r\n"
	errStringTooLarge   = "-ERR string exceeds maximum allowed size\r\n"
	errBitOffset        = "-ERR bit offset is not an integer or out of range\r\n"
	errBitValue         = "-ERR bit is not an integer or out of range\r\n"
	errOOM              = "-OOM command not allowed when used memory > 'maxmemory'.\r\n"
	errUnknownPolicy    = "-ERR Unsupported CONFIG parameter: maxmemory-policy\r\n"
	errBgsaveInProgress = "-ERR Background save already in progress\r\n"
	errReadOnly         = "-READONLY You can't write against a read only replica.\r\n"
	errKeyTooLong       = "-ERR key is too long to persist\r\n"
	// errMisconf is what a write is refused with while the last save failed (--stop-writes-on-save-error): it
	// would be acknowledged and then not be kept. Redis's name for it, and its wording, adapted.
	errMisconf       = "-MISCONF kryptonkv is unable to save to disk, so commands that change the data are refused: the last save failed and --stop-writes-on-save-error is on. The cause is in the log and in INFO (rdb_last_save_error); the next save that succeeds lifts this\r\n"
	errNaNScore      = "-ERR resulting score is not a number (NaN)\r\n"
	errNaNOrInfinity = "-ERR increment would produce NaN or Infinity\r\n"
	errInternal      = "-ERR internal error while running the command\r\n"
	errReplyTooLarge = "-ERR reply would exceed the maximum reply size (--max-reply-bytes)\r\n"
	// errExecReplyCut stands in for each EXEC reply after the transaction's
	// replies reach the limit; deliberately short, so a long queue of cut-off
	// replies stays about as small as the queue itself.
	errExecReplyCut = "-ERR reply limit\r\n"
	// errExecTimeBudget stands in for each read an EXEC did not get to run once it
	// had used up --exec-max-time.
	errExecTimeBudget = "-ERR EXEC time budget exceeded, command not run\r\n"
	// errExecTooExpensive is EXEC's answer when the writes it holds are estimated to
	// cost more than --exec-max-work. Nothing was run.
	errExecTooExpensive = "-EXECABORT Transaction discarded: its writes would take too long to run in one turn (--exec-max-work).\r\n"
	// errTransactionTooLarge answers a command queued past the MULTI limits.
	errTransactionTooLarge = "-ERR transaction is too large (too many commands or too much data queued); it will be aborted\r\n"
	// errClientBuffersFull answers a queued command or a WATCH when the memory all
	// clients may hold in flight (--max-client-buffers) has run out. A queued
	// transaction is given up, as when it is too large.
	errClientBuffersFull = "-ERR the server's memory for client buffers is full, try again later\r\n"
	// errExecNoLongerPermitted is EXEC's answer when the connection's role changed
	// after a command was queued and that command is no longer allowed it.
	errExecNoLongerPermitted = "-EXECABORT Transaction discarded: a queued command is not permitted to this connection any more.\r\n"
	// errExecBecameReplica is EXEC's answer when the server turned into a replica
	// between a MULTI and its EXEC, and the transaction has a command a replica
	// does not run.
	errExecBecameReplica = "-EXECABORT Transaction discarded: this server became a read only replica after the commands were queued.\r\n"
)

// defaultMaxReplyBytes bounds the reply a single command (or one EXEC) may
// build when --max-reply-bytes is not given. A reply is held in memory in full
// before it is written, and a few request bytes can ask for N copies of a
// value (MGET with a key repeated, SRANDMEMBER with a negative count, a big
// EXEC of GETs), so without a bound a readonly client could make the server
// allocate gigabytes and die.
const defaultMaxReplyBytes = 128 << 20

// replyBudget counts the bytes of a reply as it is built against the store's
// limit, so a command can stop before it allocates the rest.
type replyBudget struct{ left int64 }

// newReplyBudget starts a budget at the store's reply limit.
func (store *Datastore) newReplyBudget() *replyBudget {
	limit := int64(defaultMaxReplyBytes)
	if store != nil && store.maxReplyBytes > 0 {
		limit = store.maxReplyBytes
	}
	return &replyBudget{left: limit}
}

// bulk returns bulkString(s), or false if that would take the reply over the
// limit. The check comes first, so an oversize value is never copied.
func (b *replyBudget) bulk(s string) (string, bool) {
	if !b.take(len(s) + 16) { // the "$<len>\r\n" and trailing "\r\n" around it
		return "", false
	}
	return bulkString(s), true
}

// boundedBulk is bulkString(s), or errReplyTooLarge when that single reply would be over the limit. The
// commands that answer with one stored value (GET, HGET, GETRANGE, GETSET, ECHO and the rest) did not look at
// --max-reply-bytes at all, so lowering it did not bound them (review round 15, R15-4). The check is by length,
// before the value is copied, and a command that changes something calls it before it does.
func (store *Datastore) boundedBulk(s string) string {
	if !store.newReplyBudget().take(len(s) + bulkOverhead) {
		return errReplyTooLarge
	}
	return bulkString(s)
}

// arrayWriter builds an array of bulk strings straight into one buffer, charging
// each element to the reply budget before it is copied. The commands that return a
// whole collection used to make a string per element (through fmt), then join
// them: about three copies of the reply live at once, and nothing stopped it
// growing with the collection (review round 5).
type arrayWriter struct {
	b      strings.Builder
	budget *replyBudget
	count  int // the number of elements the header announced, or -1 if it is written at the end
	n      int
}

// newArrayWriter starts a reply of count bulk strings, or one whose count is not
// known until the end (count < 0), which costs one more copy when it is finished.
func (store *Datastore) newArrayWriter(count int) *arrayWriter {
	w := &arrayWriter{budget: store.newReplyBudget(), count: count}
	if count >= 0 {
		w.b.WriteString("*")
		w.b.WriteString(strconv.Itoa(count))
		w.b.WriteString("\r\n")
	}
	return w
}

// bulk appends s as one element, or reports false if that would take the reply
// over the limit, in which case nothing is copied and the caller gives up.
func (w *arrayWriter) bulk(s string) bool {
	if !w.budget.take(len(s) + 16) {
		return false
	}
	w.b.WriteByte('$')
	w.b.WriteString(strconv.Itoa(len(s)))
	w.b.WriteString("\r\n")
	w.b.WriteString(s)
	w.b.WriteString("\r\n")
	w.n++
	return true
}

// reply is the finished array.
func (w *arrayWriter) reply() string {
	if w.count >= 0 {
		return w.b.String()
	}
	return "*" + strconv.Itoa(w.n) + "\r\n" + w.b.String()
}

// take spends n bytes of the budget, reporting false once it is exhausted.
// bulkOverhead is what one bulk string costs beyond its bytes, the "$<len>\r\n"
// and trailing "\r\n" around it as replyBudget.bulk counts them: the least any
// element of a reply takes.
const bulkOverhead = 16

// fits reports whether n more bytes are within the budget, without taking them.
func (b *replyBudget) fits(n int64) bool { return b.left >= n }

func (b *replyBudget) take(n int) bool {
	b.left -= int64(n)
	return b.left >= 0
}

func bulkString(s string) string {
	return fmt.Sprintf("$%d\r\n%s\r\n", len(s), s)
}

func integer(n int) string {
	return fmt.Sprintf(":%d\r\n", n)
}

// integer64 is integer's int64 counterpart, for replies (INCR/INCRBY and
// friends) that can genuinely exceed a 32-bit int.
func integer64(n int64) string {
	return fmt.Sprintf(":%d\r\n", n)
}

func wrongArgs(cmd string) string {
	return fmt.Sprintf("-ERR wrong number of arguments for '%s' command\r\n", cmd)
}

// errNoPerm is real Redis's exact wording for an ACL role rejecting a
// command, so a client library that pattern-matches on it still works.
// errACLChanged is the last thing a connection is told when the ACL was reloaded and its user was removed or changed.
const errACLChanged = "-ERR the ACL was reloaded and the access of the user this connection logged in as was removed or changed: connect again\r\n"

// errNoPermLimits is what a CONFIG SET of a limit is refused with for a user that is not an admin.
const errNoPermLimits = "-NOPERM only a user with the admin role may change the server's limits (CONFIG SET maxmemory, maxmemory-policy)\r\n"

func errNoPerm(op string) string {
	return fmt.Sprintf("-NOPERM this user has no permissions to run the '%s' command\r\n", safeEcho(asciiLower(op)))
}

func invalidExpireErr(cmd string) string {
	return fmt.Sprintf("-ERR invalid expire time in '%s' command\r\n", cmd)
}

// arrayReply composes elems — each already a complete RESP token
// (bulkString(x), integer(n), or a nested arrayReply(...)) — into one RESP
// array, the same way RESP itself nests.
func arrayReply(elems ...string) string {
	var b strings.Builder
	b.WriteByte('*')
	b.WriteString(strconv.Itoa(len(elems)))
	b.WriteString("\r\n")
	for _, e := range elems {
		b.WriteString(e)
	}
	return b.String()
}

// Command and option names are matched in ASCII only. strings.ToUpper and
// strings.EqualFold apply Unicode case folding, under which "ſet" (a long s)
// becomes "SET" and "fluſhall" "FLUSHALL", and a Kelvin sign matches "k". The
// server treated those as the real commands, so anything in front of it that
// filters by command name (a proxy, a firewall rule on the RESP stream) could be
// walked round with an alternative spelling it does not recognise.

// maxKeywordLen is the longest string asciiUpper and asciiLower will change. They are used to match what a
// client typed against a command, a subcommand, an option or a parameter name, and none is anywhere near
// this long; a string that is longer cannot match one either way, so it is returned as it is, uncopied. A
// command name of 60 MiB, in lower case, was copied about three times (the upper-cased copy, and the error
// reply that names it), outside the client-buffer budget, by anyone who could authenticate; so was a
// `CLIENT`, `ACL` or `CONFIG` subcommand, and every option of every command (review round 13, R13-L9).
const maxKeywordLen = 128

// asciiUpper upper-cases the ASCII letters of s and leaves every other byte alone, up to maxKeywordLen.
func asciiUpper(s string) string {
	if len(s) > maxKeywordLen {
		return s
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; 'a' <= c && c <= 'z' {
			b := []byte(s)
			for j := i; j < len(b); j++ {
				if 'a' <= b[j] && b[j] <= 'z' {
					b[j] -= 'a' - 'A'
				}
			}
			return string(b)
		}
	}
	return s
}

// asciiLower is asciiUpper's counterpart.
func asciiLower(s string) string {
	if len(s) > maxKeywordLen {
		return s
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; 'A' <= c && c <= 'Z' {
			b := []byte(s)
			for j := i; j < len(b); j++ {
				if 'A' <= b[j] && b[j] <= 'Z' {
					b[j] += 'a' - 'A'
				}
			}
			return string(b)
		}
	}
	return s
}

// asciiEqualFold reports whether a and b are equal ignoring ASCII case.
func asciiEqualFold(a, b string) bool {
	return len(a) == len(b) && asciiLower(a) == asciiLower(b)
}

// maxEchoLen bounds how much of a client's own input an error reply repeats.
const maxEchoLen = 128

// safeEcho returns s fit to appear inside an error reply: control characters,
// CR and LF above all, are shown escaped, and a long value is cut short. A reply
// line ends at the first CRLF, so an error that repeated an argument verbatim let
// the client write whole extra reply lines of its choosing (`CONFIG "FOO\r\n+PWNED"`
// answered with a line reading +PWNED), and one that repeated a 64 MiB argument
// sent 64 MiB back for a 30-byte request.
func safeEcho(s string) string {
	truncated := len(s) > maxEchoLen
	if truncated {
		s = s[:maxEchoLen]
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\r':
			b.WriteString(`\r`)
		case c == '\n':
			b.WriteString(`\n`)
		case c < 0x20 || c == 0x7f:
			const hexDigits = "0123456789abcdef"
			b.WriteString(`\x`)
			b.WriteByte(hexDigits[c>>4])
			b.WriteByte(hexDigits[c&0x0f])
		default:
			b.WriteByte(c)
		}
	}
	if truncated {
		b.WriteString("...")
	}
	return b.String()
}

// cleanErrorLine makes a simple error or status reply (one that starts with '-'
// or '+') a single line: any CR or LF before its final CRLF is replaced by a
// space. It is the last line of defence behind safeEcho for replies built from
// an error value, and costs nothing for the ordinary reply, which has none.
func cleanErrorLine(reply string) string {
	if len(reply) < 2 || (reply[0] != '-' && reply[0] != '+') {
		return reply
	}
	body := strings.TrimSuffix(reply, "\r\n")
	if !strings.ContainsAny(body, "\r\n") {
		return reply
	}
	return strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' {
			return ' '
		}
		return r
	}, body) + "\r\n"
}
