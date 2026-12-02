package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"
)

// respClient is a small, purpose-built RESP client for a sentinel's
// outbound connections to the primary/replicas it monitors: PING, AUTH,
// INFO (parsed just enough to read the "# Replication" section), and
// REPLICAOF. Deliberately not a refactor of cmd/kryptonkv-server's
// respReader (that decodes a *client's* commands arriving at a server —
// the opposite direction) or the server's replication client (a different
// package, can't be imported anyway) — a small recursive parser of its own,
// matching this repo's existing precedent of one small RESP reader per
// direction/binary rather than a shared package.
type respClient struct {
	conn net.Conn
	r    *bufio.Reader
}

// dialRESPClientTLS is dialRESPClient over TLS when conf is non-nil: the
// handshake is part of the dial and so shares timeout, the server's
// certificate is verified per conf (against the host in addr unless
// conf.ServerName says otherwise), and AUTH is only ever sent once that has
// succeeded.
func dialRESPClientTLS(addr, user, pass string, timeout time.Duration, conf *tls.Config) (*respClient, error) {
	var conn net.Conn
	var err error
	if conf == nil {
		conn, err = net.DialTimeout("tcp", addr, timeout)
	} else {
		ctx := context.Background()
		if timeout > 0 {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, timeout)
			defer cancel()
		}
		d := tls.Dialer{NetDialer: &net.Dialer{Timeout: timeout}, Config: conf}
		conn, err = d.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return nil, err
	}
	// Each respClient is a single short-lived logical operation (connect,
	// maybe AUTH, one command) never reused across multiple calls by any
	// caller in this codebase — so a deadline covering the connection's
	// whole lifetime is safe and appropriate here. Without it, a remote
	// that accepts the TCP connection but never replies (a killed process
	// mid-response is the narrow window; a genuinely hung one in real
	// production is the real risk) would block a read forever, and with it
	// the whole monitor loop that called in. timeout==0 keeps
	// net.DialTimeout's own "no timeout" meaning, for tests that
	// deliberately want unbounded waits against a fast local fixture.
	if timeout > 0 {
		if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
			_ = conn.Close()
			return nil, err
		}
	}
	c := &respClient{conn: conn, r: bufio.NewReader(conn)}

	if pass != "" {
		authArgs := []string{"AUTH", pass}
		if user != "" {
			authArgs = []string{"AUTH", user, pass}
		}
		reply, err := c.send(authArgs...)
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		if isErrorReply(reply) {
			_ = conn.Close()
			return nil, &nodeMisconfiguredError{err: fmt.Errorf("AUTH rejected: %s", replyText(reply))}
		}
	}
	return c, nil
}

// nodeMisconfiguredError is a failure that proves the node is up: it completed a
// TCP connection and answered, but refused this sentinel's credentials or its
// certificate did not verify. That is a configuration problem (an expired
// certificate, a rotated password, a changed ACL user), not a dead primary, and
// treating it as one fails over a healthy node that then cannot be demoted,
// because the same credentials fail against it again.
type nodeMisconfiguredError struct{ err error }

func (e *nodeMisconfiguredError) Error() string { return e.err.Error() }
func (e *nodeMisconfiguredError) Unwrap() error { return e.err }

// isNodeMisconfigured reports whether err shows a node that is reachable but
// refused this sentinel: a rejected AUTH, or a TLS failure that is the peer's
// certificate, or its verdict on ours, rather than the network. Connect
// timeouts, resets and refusals are not: those are what "down" means.
func isNodeMisconfigured(err error) bool {
	if err == nil {
		return false
	}
	var (
		misconfigured *nodeMisconfiguredError
		verify        *tls.CertificateVerificationError
		unknownCA     x509.UnknownAuthorityError
		hostname      x509.HostnameError
		invalid       x509.CertificateInvalidError
		alert         tls.AlertError
		record        tls.RecordHeaderError
	)
	return errors.As(err, &misconfigured) ||
		errors.As(err, &verify) ||
		errors.As(err, &unknownCA) ||
		errors.As(err, &hostname) ||
		errors.As(err, &invalid) ||
		errors.As(err, &alert) || // the node rejected our client certificate
		errors.As(err, &record) // the node does not speak TLS at all
}

func (c *respClient) Close() error {
	return c.conn.Close()
}

// send writes args as one RESP array of bulk strings — never as an inline
// command line, so an argument containing spaces or CR/LF (a password, a
// host) stays one argument instead of splitting or injecting commands.
func (c *respClient) send(args ...string) (string, error) {
	if _, err := c.conn.Write(encodeCommand(args...)); err != nil {
		return "", err
	}
	return readOneReply(c.r)
}

// encodeCommand renders args as a RESP array of bulk strings.
func encodeCommand(args ...string) []byte {
	var b strings.Builder
	b.WriteString("*" + strconv.Itoa(len(args)) + "\r\n")
	for _, a := range args {
		b.WriteString("$" + strconv.Itoa(len(a)) + "\r\n" + a + "\r\n")
	}
	return []byte(b.String())
}

// Ping sends PING and reports an error unless the reply is a non-error
// reply (real kryptonkv-server always replies +PONG, but this doesn't
// hardcode that exact text — any non-error reply counts as alive).
func (c *respClient) Ping() error {
	reply, err := c.send("PING")
	if err != nil {
		return err
	}
	if isErrorReply(reply) {
		return fmt.Errorf("PING failed: %s", replyText(reply))
	}
	return nil
}

// replicationInfo is the subset of INFO's "# Replication" section a
// sentinel needs — role plus, for a replica, its upstream primary and link
// status. Field names/values match infoCommand's exact wire format in
// cmd/kryptonkv-server/datastore.go.
type replicationInfo struct {
	role             string // "master" or "slave"
	connectedSlaves  int
	masterHost       string
	masterPort       string
	masterLinkStatus string // "up" or "down"

	// initialSyncDone is whether this replica has ever loaded a full snapshot
	// from its current primary (INFO's master_initial_sync_done; absent counts
	// as no). linkDownSeconds is how long its link has been down, -1 when it is
	// up, never synced, or the field is absent.
	initialSyncDone bool
	linkDownSeconds int64
}

// Info sends INFO and parses just the "# Replication" section out of the
// one bulk-string reply — every other section is ignored.
func (c *respClient) Info() (replicationInfo, error) {
	reply, err := c.send("INFO")
	if err != nil {
		return replicationInfo{}, err
	}
	if isErrorReply(reply) {
		return replicationInfo{}, fmt.Errorf("INFO failed: %s", replyText(reply))
	}
	payload, err := bulkPayload(reply)
	if err != nil {
		return replicationInfo{}, err
	}
	return parseReplicationInfo(string(payload)), nil
}

// maxInfoValueLen bounds the text fields taken from INFO: a role, a host name
// (253 at most), a port.
const maxInfoValueLen = 255

// cleanInfoValue returns v, or "" if it is longer than max or holds a control
// character or a space. These values are the node's own to set, and are logged
// and compared: master_host is split on "\r\n" only, so a lone "\n" in it would
// have started a line of the sentinel's log that the node wrote.
// "" is what an absent field is, and matches no node.
func cleanInfoValue(v string, max int) string {
	if len(v) > max || rejectControlOrSpace(v) != nil {
		return ""
	}
	return v
}

func parseReplicationInfo(info string) replicationInfo {
	ri := replicationInfo{linkDownSeconds: -1}
	for _, line := range strings.Split(info, "\r\n") {
		key, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		switch key {
		case "role":
			ri.role = cleanInfoValue(val, maxInfoValueLen)
		case "connected_slaves":
			ri.connectedSlaves, _ = strconv.Atoi(val)
		case "master_host":
			ri.masterHost = cleanInfoValue(val, maxInfoValueLen)
		case "master_port":
			ri.masterPort = cleanInfoValue(val, maxInfoValueLen)
		case "master_link_status":
			ri.masterLinkStatus = cleanInfoValue(val, maxInfoValueLen)
		case "master_initial_sync_done":
			ri.initialSyncDone = val == "1"
		case "master_link_down_since_seconds":
			if n, err := strconv.ParseInt(val, 10, 64); err == nil {
				ri.linkDownSeconds = n
			}
		}
	}
	return ri
}

// ReplicaOf sends REPLICAOF host port.
func (c *respClient) ReplicaOf(host, port string) error {
	reply, err := c.send("REPLICAOF", host, port)
	if err != nil {
		return err
	}
	if isErrorReply(reply) {
		return fmt.Errorf("REPLICAOF %q %q failed: %s", host, port, replyText(reply))
	}
	return nil
}

// ReplicaOfNoOne sends REPLICAOF NO ONE — the manual-failover promotion
// primitive.
func (c *respClient) ReplicaOfNoOne() error {
	reply, err := c.send("REPLICAOF", "NO", "ONE")
	if err != nil {
		return err
	}
	if isErrorReply(reply) {
		return fmt.Errorf("REPLICAOF NO ONE failed: %s", replyText(reply))
	}
	return nil
}

// isErrorReply reports whether reply is a RESP error line.
func isErrorReply(reply string) bool {
	return len(reply) > 0 && reply[0] == '-'
}

// Limits on what a monitored node may send back. The sentinel reads replies
// from hosts that may be compromised or merely broken, so no size announced by
// the peer is allowed to turn into an allocation or a recursion depth.
//
// The sentinel asks for four things — PING, AUTH, REPLICAOF and INFO — whose
// replies are a status line or one bulk string of a few kilobytes. It never asks
// for an array, so none is expected. The limits are set to that, not to what a
// general client might meet: they used to allow 1,024 elements nested 4 deep,
// each a bulk of up to 4 MB, bounded in effect only by the 2 s deadline.
const (
	// maxReplyLine caps one protocol line, which is read before its length is
	// known.
	maxReplyLine = 64 * 1024
	// maxReplyBulk caps a bulk string; INFO is a few kilobytes.
	maxReplyBulk = 1024 * 1024
	// maxReplyTotal caps everything one reply may hold, however it is divided up.
	maxReplyTotal = 1024 * 1024
	// maxReplyElements and maxReplyDepth cap arrays: tolerated, a handful deep.
	maxReplyElements = 16
	maxReplyDepth    = 1
	// replyReadChunk is how much of a bulk payload is allocated ahead of the
	// bytes actually arriving.
	replyReadChunk = 64 * 1024
)

// readOneReply reads exactly one complete RESP reply off r — scalar (+/-/:)
// is one line, bulk ($) is a length line plus payload, array (*) is a count
// line plus that many nested replies — and returns it verbatim, framing
// included. Every size is bounded (see the limits above), the whole reply is
// bounded together, and a bulk payload is buffered only as it arrives.
func readOneReply(r *bufio.Reader) (string, error) {
	budget := maxReplyTotal
	return readReplyDepth(r, 0, &budget)
}

func readReplyDepth(r *bufio.Reader, depth int, budget *int) (string, error) {
	line, err := readReplyLine(r)
	if err != nil {
		return "", err
	}
	if *budget -= len(line); *budget < 0 {
		return "", errors.New("reply too large")
	}
	switch line[0] {
	case '+', '-', ':':
		return line, nil
	case '$':
		n, err := strconv.Atoi(strings.TrimSpace(line[1:]))
		if err != nil || n > maxReplyBulk {
			return "", fmt.Errorf("invalid bulk length in %q", truncate(line))
		}
		if n < 0 {
			return line, nil
		}
		if *budget -= n + 2; *budget < 0 {
			return "", errors.New("reply too large")
		}
		buf, err := readChunked(r, n+2) // payload plus trailing CRLF
		if err != nil {
			return "", err
		}
		return line + string(buf), nil
	case '*':
		if depth >= maxReplyDepth {
			return "", fmt.Errorf("reply nested deeper than %d", maxReplyDepth)
		}
		n, err := strconv.Atoi(strings.TrimSpace(line[1:]))
		if err != nil || n > maxReplyElements {
			return "", fmt.Errorf("invalid array length in %q", truncate(line))
		}
		var reply strings.Builder
		reply.WriteString(line)
		for i := 0; i < n; i++ {
			nested, err := readReplyDepth(r, depth+1, budget)
			if err != nil {
				return "", err
			}
			reply.WriteString(nested)
		}
		return reply.String(), nil
	default:
		return "", fmt.Errorf("unexpected reply prefix in %q", truncate(line))
	}
}

// readReplyLine reads one LF-terminated line, refusing to buffer more than
// maxReplyLine bytes of it.
func readReplyLine(r *bufio.Reader) (string, error) {
	var line []byte
	for {
		chunk, err := r.ReadSlice('\n')
		if len(line)+len(chunk) > maxReplyLine {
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

// readChunked reads exactly total bytes, growing its buffer as data arrives
// rather than allocating total up front.
func readChunked(r io.Reader, total int) ([]byte, error) {
	buf := make([]byte, 0, min(total, replyReadChunk))
	for len(buf) < total {
		n := min(total-len(buf), replyReadChunk)
		start := len(buf)
		buf = slices.Grow(buf, n)[:start+n]
		if _, err := io.ReadFull(r, buf[start:]); err != nil {
			return nil, err
		}
	}
	return buf, nil
}

// replyText renders a node's reply for an error message, and so for a log line:
// quoted, so that a newline or a terminal escape in it cannot start a line of its
// own, and cut short, since a reply may be 64 KiB or more.
func replyText(reply string) string {
	return strconv.Quote(truncate(strings.TrimSpace(reply)))
}

func truncate(s string) string {
	if len(s) > 64 {
		return s[:64] + "..."
	}
	return s
}

// bulkPayload strips a bulk-string reply's "$<n>\r\n"/"\r\n" framing,
// returning just the payload bytes.
func bulkPayload(reply string) ([]byte, error) {
	if len(reply) == 0 || reply[0] != '$' {
		return nil, fmt.Errorf("expected a bulk string reply, got %q", truncate(reply))
	}
	_, after, ok := strings.Cut(reply, "\r\n")
	if !ok {
		return nil, fmt.Errorf("malformed bulk string reply %q", truncate(reply))
	}
	return []byte(strings.TrimSuffix(after, "\r\n")), nil
}
