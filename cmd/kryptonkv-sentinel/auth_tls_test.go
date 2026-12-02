package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"

	kryptonkvsentinelv1 "github.com/fluxodesign/krypton-v/gen/kryptonkv-sentinel/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/tap"
)

// --- separate credentials for peers and for discovery clients ---------------

func startAuthSentinelServer(t *testing.T, s *sentinel, peerPW, clientPW string) kryptonkvsentinelv1.SentinelClient {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	srv := grpc.NewServer(authOption(peerPW, clientPW, nil))
	kryptonkvsentinelv1.RegisterSentinelServer(srv, &sentinelServer{s: s})
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return kryptonkvsentinelv1.NewSentinelClient(conn)
}

func withMD(t *testing.T, key, value string) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	if key == "" {
		return ctx
	}
	return metadata.AppendToOutgoingContext(ctx, key, value)
}

func TestDiscoveryAndPeerCredentialsAreSeparate(t *testing.T) {
	s := &sentinel{name: "m", primaryAddr: "10.0.0.1:6379", knownReplicas: []string{"10.0.0.2:6379"}, votedFor: map[int64]string{}}
	c := startAuthSentinelServer(t, s, "peer-secret", "client-secret")

	master := func(ctx context.Context) error {
		_, err := c.GetMasterAddr(ctx, &kryptonkvsentinelv1.GetMasterAddrRequest{MonitorName: "m"})
		return err
	}
	replicas := func(ctx context.Context) error {
		_, err := c.GetReplicas(ctx, &kryptonkvsentinelv1.GetReplicasRequest{MonitorName: "m"})
		return err
	}
	vote := func(ctx context.Context) error {
		_, err := c.RequestVote(ctx, &kryptonkvsentinelv1.RequestVoteRequest{MonitorName: "m", Epoch: 1, CandidateId: "c1"})
		return err
	}
	announce := func(ctx context.Context) error {
		_, err := c.Announce(ctx, &kryptonkvsentinelv1.AnnounceRequest{MonitorName: "m", Epoch: 1, NewPrimaryAddr: "10.0.0.2:6379"})
		return err
	}
	down := func(ctx context.Context) error {
		_, err := c.IsMasterDownByAddr(ctx, &kryptonkvsentinelv1.IsMasterDownByAddrRequest{MonitorName: "m", Addr: "10.0.0.1:6379"})
		return err
	}
	unauth := func(err error) bool { return status.Code(err) == codes.Unauthenticated }

	t.Run("discovery without credentials is refused", func(t *testing.T) {
		assert.True(t, unauth(master(withMD(t, "", ""))))
		assert.True(t, unauth(replicas(withMD(t, "", ""))))
		assert.True(t, unauth(master(withMD(t, clientPasswordMetadataKey, "wrong"))))
	})
	t.Run("the client password opens discovery", func(t *testing.T) {
		assert.NoError(t, master(withMD(t, clientPasswordMetadataKey, "client-secret")))
		assert.NoError(t, replicas(withMD(t, clientPasswordMetadataKey, "client-secret")))
	})
	t.Run("the peer password does not open discovery", func(t *testing.T) {
		assert.True(t, unauth(master(withMD(t, peerPasswordMetadataKey, "peer-secret"))))
		assert.True(t, unauth(replicas(withMD(t, peerPasswordMetadataKey, "peer-secret"))))
	})
	t.Run("the client password cannot vote, announce or probe", func(t *testing.T) {
		for name, call := range map[string]func(context.Context) error{"RequestVote": vote, "Announce": announce, "IsMasterDownByAddr": down} {
			assert.True(t, unauth(call(withMD(t, clientPasswordMetadataKey, "client-secret"))), name)
			assert.True(t, unauth(call(withMD(t, "", ""))), name)
		}
	})
	t.Run("the peer password still works for peer RPCs", func(t *testing.T) {
		assert.NoError(t, vote(withMD(t, peerPasswordMetadataKey, "peer-secret")))
		assert.NoError(t, down(withMD(t, peerPasswordMetadataKey, "peer-secret")))
	})
}

func TestDiscoveryIsOpenWithoutAClientPassword(t *testing.T) {
	s := &sentinel{name: "m", primaryAddr: "10.0.0.1:6379"}
	c := startAuthSentinelServer(t, s, "peer-secret", "")
	resp, err := c.GetMasterAddr(withMD(t, "", ""), &kryptonkvsentinelv1.GetMasterAddrRequest{MonitorName: "m"})
	require.NoError(t, err)
	assert.Equal(t, "10.0.0.1:6379", resp.GetAddr())
	_, err = c.RequestVote(withMD(t, "", ""), &kryptonkvsentinelv1.RequestVoteRequest{MonitorName: "m", Epoch: 1, CandidateId: "x"})
	assert.Equal(t, codes.Unauthenticated, status.Code(err), "peer RPCs stay gated")
}

func TestHealthAndUnknownMethodsAreNeverGated(t *testing.T) {
	gate := authTap("peer", "client", nil)
	for _, method := range []string{"/grpc.health.v1.Health/Check", "/grpc.health.v1.Health/Watch", "/no.such.Service/Method"} {
		_, err := gate(context.Background(), &tap.Info{FullMethodName: method})
		assert.NoError(t, err, method)
	}
}

// --- TLS to the monitored nodes ------------------------------------------------

// tlsRESPServer is a fake cache-store node listening for TLS, which records
// the commands it is sent and, if requireClientCert, insists on one.
type tlsRESPServer struct {
	addr string
	mu   sync.Mutex
	got  []string
}

func (s *tlsRESPServer) commands() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.got...)
}

func startTLSRESPServer(t *testing.T, certPath, keyPath string, requireClientCert bool) *tlsRESPServer {
	t.Helper()
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	require.NoError(t, err)
	conf := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	if requireClientCert {
		pem, err := os.ReadFile(certPath)
		require.NoError(t, err)
		pool := x509.NewCertPool()
		require.True(t, pool.AppendCertsFromPEM(pem))
		conf.ClientCAs, conf.ClientAuth = pool, tls.RequireAndVerifyClientCert
	}
	lis, err := tls.Listen("tcp", "127.0.0.1:0", conf)
	require.NoError(t, err)
	t.Cleanup(func() { _ = lis.Close() })

	srv := &tlsRESPServer{addr: lis.Addr().String()}
	go func() {
		for {
			conn, err := lis.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func(conn net.Conn) {
					assert.NoError(t, conn.Close())
				}(conn)
				r := bufio.NewReader(conn)
				for {
					cmd, err := readRESPCommand(r)
					if err != nil {
						return
					}
					srv.mu.Lock()
					srv.got = append(srv.got, cmd)
					srv.mu.Unlock()
					reply := "+OK\r\n"
					if cmd == "PING" {
						reply = "+PONG\r\n"
					}
					if _, err := conn.Write([]byte(reply)); err != nil {
						return
					}
				}
			}()
		}
	}()
	return srv
}

func TestMonitoredNodesAreDialledOverVerifiedTLS(t *testing.T) {
	cert, key := writeSelfSignedCert(t)
	srv := startTLSRESPServer(t, cert, key, false)

	trusted, err := monitorTLSOptions{caFile: cert}.build()
	require.NoError(t, err)

	t.Run("a trusted server works, and AUTH and PING go over TLS", func(t *testing.T) {
		c, err := dialRESPClientTLS(srv.addr, "", "monitor-secret", 2*time.Second, trusted)
		require.NoError(t, err)
		defer func(c *respClient) {
			assert.NoError(t, c.Close())
		}(c)
		require.NoError(t, c.Ping())
		assert.Equal(t, []string{"AUTH monitor-secret", "PING"}, srv.commands())
	})

	t.Run("a server the sentinel does not trust never receives the password", func(t *testing.T) {
		before := len(srv.commands())
		// System roots only: the test certificate is self-signed.
		untrusting, err := monitorTLSOptions{enabled: true}.build()
		require.NoError(t, err)
		_, err = dialRESPClientTLS(srv.addr, "", "monitor-secret", 2*time.Second, untrusting)
		require.Error(t, err)
		assert.Len(t, srv.commands(), before, "AUTH must only follow a verified handshake")
	})

	t.Run("a certificate for the wrong name is refused", func(t *testing.T) {
		before := len(srv.commands())
		wrong, err := monitorTLSOptions{caFile: cert, serverName: "not-the-node.example"}.build()
		require.NoError(t, err)
		_, err = dialRESPClientTLS(srv.addr, "", "monitor-secret", 2*time.Second, wrong)
		require.Error(t, err)
		assert.Len(t, srv.commands(), before)
	})

	t.Run("a plaintext dial to a TLS node fails rather than sending the password", func(t *testing.T) {
		before := len(srv.commands())
		_, err := dialRESPClient(srv.addr, "", "monitor-secret", time.Second)
		assert.Error(t, err)
		assert.Len(t, srv.commands(), before)
	})
}

func TestMonitoredNodesRequiringClientCertificates(t *testing.T) {
	cert, key := writeSelfSignedCert(t)
	srv := startTLSRESPServer(t, cert, key, true)

	withoutCert, err := monitorTLSOptions{caFile: cert}.build()
	require.NoError(t, err)
	c, err := dialRESPClientTLS(srv.addr, "", "", 2*time.Second, withoutCert)
	if err == nil {
		err = c.Ping() // TLS 1.3 reports a rejected client certificate on first use
		_ = c.Close()
	}
	assert.Error(t, err, "a node demanding a client certificate refuses a sentinel that presents none")

	withCert, err := monitorTLSOptions{caFile: cert, certFile: cert, keyFile: key}.build()
	require.NoError(t, err)
	c, err = dialRESPClientTLS(srv.addr, "", "", 2*time.Second, withCert)
	require.NoError(t, err)
	defer func(c *respClient) {
		assert.NoError(t, c.Close())
	}(c)
	assert.NoError(t, c.Ping())
}

func TestTickPingsOverTLS(t *testing.T) {
	cert, key := writeSelfSignedCert(t)
	srv := startTLSRESPServer(t, cert, key, false)
	conf, err := monitorTLSOptions{caFile: cert}.build()
	require.NoError(t, err)

	s := &sentinel{
		name: "m", downAfter: 1, quorum: 1, primaryAddr: srv.addr,
		dialRESP: func(addr string) (*respClient, error) { return dialRESPClientTLS(addr, "", "", time.Second, conf) },
	}
	s.tick(context.Background())
	sdown, _ := s.HealthView()
	assert.False(t, sdown, "a healthy TLS-only primary must not look down")
	assert.Contains(t, srv.commands(), "PING")
}

func TestMonitorTLSOptions(t *testing.T) {
	cert, key := writeSelfSignedCert(t)

	conf, err := monitorTLSOptions{}.build()
	require.NoError(t, err)
	assert.Nil(t, conf, "no flags: plaintext, as before")

	for name, o := range map[string]monitorTLSOptions{
		"--monitor-tls":             {enabled: true},
		"a CA implies TLS":          {caFile: cert},
		"a server name implies TLS": {serverName: "node.internal"},
		"a client cert implies TLS": {certFile: cert, keyFile: key},
	} {
		conf, err := o.build()
		require.NoError(t, err, name)
		require.NotNil(t, conf, name)
		assert.False(t, conf.InsecureSkipVerify, "%s: verification can never be switched off", name)
		assert.GreaterOrEqual(t, int(conf.MinVersion), int(tls.VersionTLS12), name)
	}

	_, err = monitorTLSOptions{certFile: cert}.build()
	assert.ErrorContains(t, err, "together")
	_, err = monitorTLSOptions{keyFile: key}.build()
	assert.ErrorContains(t, err, "together")
	_, err = monitorTLSOptions{caFile: filepath.Join(t.TempDir(), "absent.pem")}.build()
	assert.Error(t, err)
	bad := filepath.Join(t.TempDir(), "bad.pem")
	require.NoError(t, os.WriteFile(bad, []byte("not pem"), 0o600))
	_, err = monitorTLSOptions{caFile: bad}.build()
	assert.Error(t, err)
}

// --- the binary --------------------------------------------------------------

func TestBinaryAuthAndTLSFlags(t *testing.T) {
	bin := buildSentinel(t)
	run := func(env []string, args ...string) (string, error) {
		cmd := exec.Command(bin, args...)
		cmd.Env = append(os.Environ(), env...)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	base := []string{"--monitor-name", "m", "--monitor-addr", "127.0.0.1:6379", "--quorum", "1"}

	t.Run("help does not echo the client password from the environment", func(t *testing.T) {
		out, _ := run([]string{clientPasswordEnvVar + "=client-secret-value"}, "-h")
		assert.Contains(t, out, "-client-password")
		assert.NotContains(t, out, "client-secret-value")
	})

	t.Run("monitor TLS flags are documented", func(t *testing.T) {
		out, _ := run(nil, "-h")
		for _, f := range []string{"-monitor-tls", "-monitor-tls-ca-file", "-monitor-tls-server-name", "-monitor-tls-cert-file", "-monitor-tls-key-file"} {
			assert.Contains(t, out, f)
		}
	})

	t.Run("a client cert without its key is a clean startup error", func(t *testing.T) {
		out, err := run(nil, append(base, "--monitor-tls-cert-file", "/nonexistent.pem")...)
		require.Error(t, err)
		assert.Contains(t, out, "--monitor-tls")
		assert.Contains(t, out, "together")
	})

	t.Run("an unreadable monitor CA is a clean startup error", func(t *testing.T) {
		out, err := run(nil, append(base, "--monitor-tls-ca-file", "/nonexistent.pem")...)
		require.Error(t, err)
		assert.Contains(t, out, "--monitor-tls-ca-file")
	})
}

// --- every RPC of the service is classified, and one that is not is closed (review round 15, R15-9) ---

// The gate was a deny-list: an RPC added to sentinel.proto was open until someone added it to the switches. The
// server side has the same test over CacheKV_ServiceDesc (acl_test.go).
func TestEveryRPCOfTheSentinelServiceIsClassifiedAsPeerOrClientAndNotBoth(t *testing.T) {
	require.NotEmpty(t, kryptonkvsentinelv1.Sentinel_ServiceDesc.Methods)
	var names []string
	for _, m := range kryptonkvsentinelv1.Sentinel_ServiceDesc.Methods {
		names = append(names, m.MethodName)
	}
	for _, st := range kryptonkvsentinelv1.Sentinel_ServiceDesc.Streams {
		names = append(names, st.StreamName)
	}
	for _, name := range names {
		full := "/" + kryptonkvsentinelv1.Sentinel_ServiceDesc.ServiceName + "/" + name
		peer, client := peerAuthRequired(full), clientAuthRequired(full)
		assert.True(t, peer != client, "RPC %s must be in exactly one of peerAuthRequired and clientAuthRequired (peer=%v, client=%v): add it to the right switch in auth.go", name, peer, client)
	}
}

func TestAnRPCNobodyClassifiedIsGatedByThePeerPasswordAndNotOpenedByTheClientOne(t *testing.T) {
	future := "/" + kryptonkvsentinelv1.Sentinel_ServiceDesc.ServiceName + "/SomeRPCAddedLater"
	require.False(t, peerAuthRequired(future))
	require.False(t, clientAuthRequired(future))

	gate := authTap("peer-secret", "client-secret", nil)
	call := func(key, val string) error {
		ctx := context.Background()
		if key != "" {
			ctx = metadata.NewIncomingContext(ctx, metadata.Pairs(key, val))
		}
		_, err := gate(ctx, &tap.Info{FullMethodName: future})
		return err
	}
	assert.Equal(t, codes.Unauthenticated, status.Code(call("", "")), "no credential")
	assert.Equal(t, codes.Unauthenticated, status.Code(call(clientPasswordMetadataKey, "client-secret")), "the discovery credential does not open it")
	assert.NoError(t, call(peerPasswordMetadataKey, "peer-secret"))

	// What is not this service's stays as it was.
	for _, method := range []string{"/grpc.health.v1.Health/Check", "/no.such.Service/Method", "/cachekvsentinel.v1.SentinelOther/Method"} {
		_, err := gate(context.Background(), &tap.Info{FullMethodName: method})
		assert.NoError(t, err, method)
	}
}
