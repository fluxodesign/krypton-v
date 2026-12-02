package main

import (
	"bufio"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// readRESPCommand reads one command off r and returns it as its arguments
// joined by single spaces — so test scripts can keep keying on the readable
// "REPLICAOF host port" form whether the client sent a RESP array (what
// respClient does) or an inline line.
func readRESPCommand(r *bufio.Reader) (string, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return "", err
	}
	line = strings.TrimRight(line, "\r\n")
	if !strings.HasPrefix(line, "*") {
		return line, nil
	}
	n, err := strconv.Atoi(line[1:])
	if err != nil {
		return "", err
	}
	args := make([]string, 0, n)
	for range n {
		header, err := r.ReadString('\n')
		if err != nil {
			return "", err
		}
		size, err := strconv.Atoi(strings.TrimRight(header, "\r\n")[1:])
		if err != nil {
			return "", err
		}
		buf := make([]byte, size+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", err
		}
		args = append(args, string(buf[:size]))
	}
	return strings.Join(args, " "), nil
}

// startFakeRESPServer starts a real TCP listener that, for each connection,
// reads one line at a time and replies with whatever script[line] says (by
// exact command match, case-sensitive) — just enough to test respClient's
// wire parsing without needing a real kryptonkv-server.
func startFakeRESPServer(t *testing.T, script map[string]string) string {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = lis.Close() })

	go func() {
		for {
			conn, err := lis.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func(conn net.Conn) {
					assert.NoError(t, conn.Close())
				}(conn)
				reader := bufio.NewReader(conn)
				for {
					cmd, err := readRESPCommand(reader)
					if err != nil {
						return
					}
					reply, ok := script[cmd]
					if !ok {
						reply = "-ERR unscripted command\r\n"
					}
					if _, err := conn.Write([]byte(reply)); err != nil {
						return
					}
				}
			}(conn)
		}
	}()
	return lis.Addr().String()
}

func TestRespClientPing(t *testing.T) {
	addr := startFakeRESPServer(t, map[string]string{"PING": "+PONG\r\n"})
	c, err := dialRESPClient(addr, "", "", time.Second)
	require.NoError(t, err)
	defer func(c *respClient) {
		assert.NoError(t, c.Close())
	}(c)

	assert.NoError(t, c.Ping())
}

func TestRespClientPingError(t *testing.T) {
	addr := startFakeRESPServer(t, map[string]string{"PING": "-ERR down\r\n"})
	c, err := dialRESPClient(addr, "", "", time.Second)
	require.NoError(t, err)
	defer func(c *respClient) {
		assert.NoError(t, c.Close())
	}(c)

	assert.Error(t, c.Ping())
}

func TestRespClientAuthSuccessAndFailure(t *testing.T) {
	addr := startFakeRESPServer(t, map[string]string{
		"AUTH secret":     "+OK\r\n",
		"AUTH wrong":      "-WRONGPASS invalid username-password pair or user is disabled.\r\n",
		"AUTH user pass2": "+OK\r\n",
	})

	c, err := dialRESPClient(addr, "", "secret", time.Second)
	require.NoError(t, err)
	assert.NoError(t, c.Close())

	_, err = dialRESPClient(addr, "", "wrong", time.Second)
	assert.Error(t, err)

	c2, err := dialRESPClient(addr, "user", "pass2", time.Second)
	require.NoError(t, err)
	assert.NoError(t, c2.Close())
}

func TestRespClientInfoParsesMasterShape(t *testing.T) {
	infoBody := "# Server\r\nkryptonkv_version:0.1.0\r\n# Replication\r\nrole:master\r\nconnected_slaves:2\r\n# Stats\r\n"
	reply := "$" + strconv.Itoa(len(infoBody)) + "\r\n" + infoBody + "\r\n"
	addr := startFakeRESPServer(t, map[string]string{"INFO": reply})

	c, err := dialRESPClient(addr, "", "", time.Second)
	require.NoError(t, err)
	defer func(c *respClient) {
		assert.NoError(t, c.Close())
	}(c)

	ri, err := c.Info()
	require.NoError(t, err)
	assert.Equal(t, "master", ri.role)
	assert.Equal(t, 2, ri.connectedSlaves)
	assert.Empty(t, ri.masterHost)
}

func TestRespClientInfoParsesSlaveShape(t *testing.T) {
	infoBody := "# Replication\r\nrole:slave\r\nmaster_host:10.0.0.1\r\nmaster_port:6379\r\nmaster_link_status:up\r\n"
	reply := "$" + strconv.Itoa(len(infoBody)) + "\r\n" + infoBody + "\r\n"
	addr := startFakeRESPServer(t, map[string]string{"INFO": reply})

	c, err := dialRESPClient(addr, "", "", time.Second)
	require.NoError(t, err)
	defer func(c *respClient) {
		assert.NoError(t, c.Close())
	}(c)

	ri, err := c.Info()
	require.NoError(t, err)
	assert.Equal(t, "slave", ri.role)
	assert.Equal(t, "10.0.0.1", ri.masterHost)
	assert.Equal(t, "6379", ri.masterPort)
	assert.Equal(t, "up", ri.masterLinkStatus)
}

func TestRespClientReplicaOfAndNoOne(t *testing.T) {
	addr := startFakeRESPServer(t, map[string]string{
		"REPLICAOF 10.0.0.2 6380": "+OK\r\n",
		"REPLICAOF NO ONE":        "+OK\r\n",
	})
	c, err := dialRESPClient(addr, "", "", time.Second)
	require.NoError(t, err)
	defer func(c *respClient) {
		assert.NoError(t, c.Close())
	}(c)

	assert.NoError(t, c.ReplicaOf("10.0.0.2", "6380"))
	assert.NoError(t, c.ReplicaOfNoOne())
}

func TestRespClientReplicaOfError(t *testing.T) {
	addr := startFakeRESPServer(t, map[string]string{
		"REPLICAOF 10.0.0.2 6380": "-READONLY You can't write against a read only replica.\r\n",
	})
	c, err := dialRESPClient(addr, "", "", time.Second)
	require.NoError(t, err)
	defer func(c *respClient) {
		assert.NoError(t, c.Close())
	}(c)

	assert.Error(t, c.ReplicaOf("10.0.0.2", "6380"))
}

// Moved from production code: nothing outside the tests calls it.
// dialRESPClient connects to addr and, if pass is non-empty, authenticates
// with AUTH before returning — matching cmd/kryptonkv-server's handleAuth
// wire shape (1-arg AUTH password, or 2-arg AUTH username password when
// user is set).
func dialRESPClient(addr, user, pass string, timeout time.Duration) (*respClient, error) {
	return dialRESPClientTLS(addr, user, pass, timeout, nil)
}
