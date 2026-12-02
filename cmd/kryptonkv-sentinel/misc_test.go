package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	kryptonkvsentinelv1 "github.com/fluxodesign/krypton-v/gen/kryptonkv-sentinel/v1"
	"github.com/fluxodesign/krypton-v/internal/grpcguard"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/encoding"
	"google.golang.org/grpc/mem"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/tap"
)

/*
 * hardening tests
 */
// --- a failed election retries -------------------------------------------------

// failingElectionSentinel is SDOWN-capable, alone in its fleet (so quorum 1 is
// reached by its own vote), and has no replica that can be promoted — every
// election it wins therefore aborts in runFailover.
func failingElectionSentinel() *sentinel {
	return &sentinel{
		name:          "m",
		selfID:        "self",
		quorum:        1,
		downAfter:     1,
		primaryAddr:   "127.0.0.1:1", // nothing listens
		knownReplicas: []string{"127.0.0.1:2"},
		votedFor:      map[int64]string{},
		dialRESP:      func(addr string) (*respClient, error) { return dialRESPClient(addr, "", "", 200*time.Millisecond) },
	}
}

func TestFailedElectionIsRetriedOnLaterTicks(t *testing.T) {
	disableElectionJitter(t)
	s := failingElectionSentinel()

	for want := int64(1); want <= 3; want++ {
		s.tick(context.Background())
		sdown, odown := s.HealthView()
		assert.True(t, sdown)
		assert.True(t, odown, "ODOWN stays set after a failed attempt")
		assert.Equal(t, want, s.configEpoch,
			"tick %d: an election that failed with ODOWN already set must be tried again, not wait for the primary to answer", want)
	}
	assert.Equal(t, "127.0.0.1:1", s.MasterAddr(), "nothing was promoted")
}

func TestElectionRetryBacksOff(t *testing.T) {
	disableElectionJitter(t)
	s := failingElectionSentinel()
	s.electionRetryBase = 150 * time.Millisecond

	s.tick(context.Background())
	require.EqualValues(t, 1, s.configEpoch)

	s.tick(context.Background())
	assert.EqualValues(t, 1, s.configEpoch, "inside the backoff window no new attempt (and no new epoch) is made")

	time.Sleep(200 * time.Millisecond)
	s.tick(context.Background())
	assert.EqualValues(t, 2, s.configEpoch, "after the delay the next attempt goes ahead")

	// The delay doubles...
	time.Sleep(200 * time.Millisecond)
	s.tick(context.Background())
	assert.EqualValues(t, 2, s.configEpoch, "second failure waits ~300ms, not 150ms")
}

func TestElectionBackoffIsCappedAndResets(t *testing.T) {
	s := &sentinel{electionRetryBase: time.Second}
	s.mu.Lock()
	for range 40 {
		s.noteElectionFailureLocked()
	}
	capped := time.Until(s.nextElectionAt)
	s.mu.Unlock()
	assert.LessOrEqual(t, capped, maxElectionBackoff, "backoff must never exceed the cap")
	assert.Greater(t, capped, maxElectionBackoff-5*time.Second)
	assert.False(t, s.electionDue())

	s.recordPingSuccess() // the primary came back: whatever was pending no longer applies
	assert.True(t, s.electionDue())
	assert.Zero(t, s.electionFailures)

	zero := &sentinel{}
	zero.mu.Lock()
	zero.noteElectionFailureLocked()
	zero.mu.Unlock()
	assert.True(t, zero.electionDue(), "no configured base means retry on every tick")
}

// --- candidate identity ------------------------------------------------------

func TestSelfIDIsUniquePerProcess(t *testing.T) {
	a, err := newSelfID("0.0.0.0:53000")
	require.NoError(t, err)
	b, err := newSelfID("0.0.0.0:53000")
	require.NoError(t, err)
	assert.NotEqual(t, a, b, "two sentinels sharing a listen string must not share an id")
	assert.True(t, strings.HasPrefix(a, "0.0.0.0:53000#"))
	assert.NoError(t, rejectControlOrSpace(a))
	assert.LessOrEqual(t, len(a), maxCandidateIDLen)

	voter := &sentinel{}
	assert.True(t, voter.handleVoteRequest(7, a))
	assert.False(t, voter.handleVoteRequest(7, b), "the second sentinel must not also win epoch 7")
}

// --- votedFor stays bounded ---------------------------------------------------

func TestVotedForStaysBoundedUnderFlood(t *testing.T) {
	s := &sentinel{}
	require.True(t, s.handleVoteRequest(5, "legit"))

	for e := int64(6); e < 6+5000; e++ {
		s.handleVoteRequest(e, "flood")
	}
	s.mu.Lock()
	size := len(s.votedFor)
	s.mu.Unlock()
	assert.LessOrEqual(t, size, maxVotedFor)

	// Granting the flood advanced configEpoch far past 5, so epoch 5 is closed to
	// everyone, not just to a second candidate.
	assert.False(t, s.handleVoteRequest(5, "someone-else"),
		"a stale epoch must stay refused after a flood of far-ahead requests")
}

func TestVotedForPrunesOldEpochs(t *testing.T) {
	s := &sentinel{}
	for e := int64(1); e <= 10; e++ {
		require.True(t, s.handleVoteRequest(e, "c"))
	}
	s.mu.Lock()
	s.configEpoch = 1000
	s.mu.Unlock()

	require.True(t, s.handleVoteRequest(1001, "c"))
	s.mu.Lock()
	defer s.mu.Unlock()
	assert.Len(t, s.votedFor, 1, "votes far behind the current epoch are dropped")
	assert.Contains(t, s.votedFor, int64(1001))
}

func TestRepeatedElectionsDoNotGrowVotedForForever(t *testing.T) {
	disableElectionJitter(t)
	s := failingElectionSentinel()
	for range 2000 {
		s.tick(context.Background())
	}
	assert.LessOrEqual(t, len(s.votedFor), maxVotedFor)
}

// --- peer connections are reused --------------------------------------------

func TestPeerConnsReusesOneConnectionPerPeer(t *testing.T) {
	addr := startSentinelGRPCServer(t, &sentinel{primaryAddr: "p:1", sdown: true})
	pool := newPeerConns(grpc.WithTransportCredentials(insecure.NewCredentials()))
	defer pool.Close()

	for range 50 {
		c, err := pool.client(addr)
		require.NoError(t, err)
		resp, err := c.IsMasterDownByAddr(context.Background(), &kryptonkvsentinelv1.IsMasterDownByAddrRequest{Addr: "p:1"})
		require.NoError(t, err)
		assert.True(t, resp.GetDown())
	}
	pool.mu.Lock()
	assert.Len(t, pool.conns, 1, "50 calls to one peer must share one connection")
	pool.mu.Unlock()

	_, err := pool.client("127.0.0.1:9")
	require.NoError(t, err)
	pool.mu.Lock()
	assert.Len(t, pool.conns, 2)
	pool.mu.Unlock()

	pool.Close()
	_, err = pool.client(addr)
	assert.Error(t, err, "no new connections once closed")
	pool.mu.Lock()
	assert.Empty(t, pool.conns)
	pool.mu.Unlock()
}

func TestCheckODOWNDoesNotLeakPeerConnections(t *testing.T) {
	peerObj := startSentinelGRPCServer(t, &sentinel{primaryAddr: "p:1", sdown: true})
	pool := newPeerConns(grpc.WithTransportCredentials(insecure.NewCredentials()))
	defer pool.Close()

	s := &sentinel{primaryAddr: "p:1", sdown: true, quorum: 2, peers: []string{peerObj}, dialPeer: pool.client}
	for range 100 {
		s.checkODOWN(context.Background())
	}
	pool.mu.Lock()
	defer pool.mu.Unlock()
	assert.Len(t, pool.conns, 1)
}

// --- TLS between sentinels ---------------------------------------------------

// writeSelfSignedCert writes a certificate valid for 127.0.0.1 (usable as its
// own CA) and returns the cert and key file paths.
func writeSelfSignedCert(t *testing.T) (certPath, keyPath string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "sentinel-test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	keyDER, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)

	dir := t.TempDir()
	certPath, keyPath = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	require.NoError(t, os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))
	require.NoError(t, os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600))
	return certPath, keyPath
}

func startTLSSentinelServer(t *testing.T, s *sentinel, conf *tls.Config, opts ...grpc.ServerOption) string {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	srv := grpc.NewServer(append(opts, grpc.Creds(credentials.NewTLS(conf)))...)
	kryptonkvsentinelv1.RegisterSentinelServer(srv, &sentinelServer{s: s})
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	return lis.Addr().String()
}

func TestPeersAreDialledOverTLSWhenTheSentinelServesTLS(t *testing.T) {
	cert, key := writeSelfSignedCert(t)
	opts := tlsOptions{certFile: cert, keyFile: key, caFile: cert, authClients: "yes", minVersion: "1.2"}
	serverConf, err := opts.build()
	require.NoError(t, err)
	clientConf, err := opts.clientConfig()
	require.NoError(t, err)

	addr := startTLSSentinelServer(t, &sentinel{primaryAddr: "p:1", sdown: true}, serverConf)
	req := &kryptonkvsentinelv1.IsMasterDownByAddrRequest{Addr: "p:1"}

	t.Run("TLS dial (with client cert for mTLS) works", func(t *testing.T) {
		pool := newPeerConns(grpc.WithTransportCredentials(credentials.NewTLS(clientConf)))
		defer pool.Close()
		c, err := pool.client(addr)
		require.NoError(t, err)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		resp, err := c.IsMasterDownByAddr(ctx, req)
		require.NoError(t, err)
		assert.True(t, resp.GetDown())
	})

	t.Run("a plaintext dial, which is what every peer call used to do, cannot reach it", func(t *testing.T) {
		pool := newPeerConns(grpc.WithTransportCredentials(insecure.NewCredentials()))
		defer pool.Close()
		c, err := pool.client(addr)
		require.NoError(t, err)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_, err = c.IsMasterDownByAddr(ctx, req)
		assert.Error(t, err)
	})
}

func TestPeerPasswordIsOnlySentOverTLSWhenTLSIsConfigured(t *testing.T) {
	cert, key := writeSelfSignedCert(t)
	opts := tlsOptions{certFile: cert, keyFile: key, caFile: cert, authClients: "no", minVersion: "1.2"}
	serverConf, err := opts.build()
	require.NoError(t, err)
	clientConf, err := opts.clientConfig()
	require.NoError(t, err)
	addr := startTLSSentinelServer(t, &sentinel{primaryAddr: "p:1", sdown: true}, serverConf, authOption("s3cret", "", nil))
	req := &kryptonkvsentinelv1.IsMasterDownByAddrRequest{Addr: "p:1"}

	creds := peerPasswordCreds{password: "s3cret", secure: true}
	assert.True(t, creds.RequireTransportSecurity())
	assert.False(t, peerPasswordCreds{password: "s3cret"}.RequireTransportSecurity(), "plaintext fleets keep working")

	pool := newPeerConns(grpc.WithTransportCredentials(credentials.NewTLS(clientConf)), grpc.WithPerRPCCredentials(creds))
	defer pool.Close()
	c, err := pool.client(addr)
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp, err := c.IsMasterDownByAddr(ctx, req)
	require.NoError(t, err)
	assert.True(t, resp.GetDown())

	// With secure=true gRPC itself refuses to send the password in the clear.
	plain := newPeerConns(grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithPerRPCCredentials(creds))
	defer plain.Close()
	pc, err := plain.client(addr)
	if err == nil {
		_, err = pc.IsMasterDownByAddr(ctx, req)
	}
	assert.Error(t, err)
}

// --- a hostile monitored node ------------------------------------------------

func TestReadOneReplyRejectsHostileFraming(t *testing.T) {
	cases := map[string]string{
		"max int64 bulk":    "$9223372036854775807\r\n",
		"over the cap":      fmt.Sprintf("$%d\r\n", maxReplyBulk+1),
		"huge array":        "*9223372036854775807\r\n",
		"array over cap":    fmt.Sprintf("*%d\r\n", maxReplyElements+1),
		"endless line":      strings.Repeat("+", maxReplyLine+10),
		"deep nesting":      strings.Repeat("*1\r\n", maxReplyDepth+2) + "+OK\r\n",
		"short bulk":        "$10\r\nabc",
		"unknown prefix":    "!oops\r\n",
		"non-numeric bulk":  "$abc\r\n",
		"negative non -1":   "$-5\r\n", // tolerated as null, must not panic either way
		"bulk w/o trailing": "$3\r\nabc",
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			assert.NotPanics(t, func() { _, _ = readOneReply(bufio.NewReader(strings.NewReader(in))) })
		})
	}
	for _, in := range []string{cases["max int64 bulk"], cases["over the cap"], cases["huge array"], cases["endless line"], cases["deep nesting"]} {
		_, err := readOneReply(bufio.NewReader(strings.NewReader(in)))
		assert.Error(t, err, "%.30q", in)
	}

	// The sentinel asks for status lines and one INFO bulk; a flat array is
	// tolerated, an array inside an array is not.
	got, err := readOneReply(bufio.NewReader(strings.NewReader("*2\r\n$3\r\nfoo\r\n:1\r\n")))
	require.NoError(t, err)
	assert.Equal(t, "*2\r\n$3\r\nfoo\r\n:1\r\n", got)
	_, err = readOneReply(bufio.NewReader(strings.NewReader("*2\r\n$3\r\nfoo\r\n*1\r\n:1\r\n")))
	assert.ErrorContains(t, err, "nested")
	bigString := strings.Repeat("x", 200000)
	got, err = readOneReply(bufio.NewReader(strings.NewReader("$200000\r\n" + bigString + "\r\n")))
	require.NoError(t, err)
	assert.Equal(t, "$200000\r\n"+bigString+"\r\n", got, "a legitimately large INFO still parses across chunk boundaries")
}

// Each element of an array may be within the per-bulk cap while the reply as a
// whole is far larger than anything the sentinel asked for. The old limits
// (1,024 elements of up to 4 MB, 4 levels deep) let one reply claim gigabytes,
// bounded only by the 2 s read deadline.
func TestReadOneReplyBoundsTheWholeReply(t *testing.T) {
	element := strings.Repeat("x", maxReplyBulk/4)
	var in strings.Builder
	_, _ = fmt.Fprintf(&in, "*%d\r\n", maxReplyElements)
	for range maxReplyElements {
		_, _ = fmt.Fprintf(&in, "$%d\r\n%s\r\n", len(element), element)
	}
	_, err := readOneReply(bufio.NewReader(strings.NewReader(in.String())))
	assert.ErrorContains(t, err, "too large", "16 elements of 256 KiB are individually fine but 4 MiB together are not")

	// A bulk exactly at the cap is the most one reply can carry.
	atCap := strings.Repeat("y", maxReplyBulk-64)
	got, err := readOneReply(bufio.NewReader(strings.NewReader(fmt.Sprintf("$%d\r\n%s\r\n", len(atCap), atCap))))
	require.NoError(t, err)
	assert.Contains(t, got, atCap)

	// Announcing a large bulk must not allocate it ahead of the bytes arriving.
	var m1, m2 runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m1)
	_, err = readOneReply(bufio.NewReader(strings.NewReader(fmt.Sprintf("$%d\r\nabc", maxReplyBulk))))
	require.Error(t, err)
	runtime.ReadMemStats(&m2)
	assert.Less(t, m2.TotalAlloc-m1.TotalAlloc, uint64(maxReplyBulk)/2, "a truncated 1 MiB bulk allocated its announced size")
}

func TestSentinelSurvivesHostilePrimary(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = lis.Close() })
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
					if _, err := readRESPCommand(r); err != nil {
						return
					}
					_, _ = conn.Write([]byte("$9223372036854775807\r\n"))
				}
			}()
		}
	}()

	s := &sentinel{
		name: "m", downAfter: 3, quorum: 1, primaryAddr: lis.Addr().String(),
		dialRESP: func(addr string) (*respClient, error) { return dialRESPClient(addr, "", "", time.Second) },
	}
	assert.NotPanics(t, func() { s.tick(context.Background()) })
	assert.NotPanics(t, func() { s.safeTick(context.Background()) })
	assert.Equal(t, 2, s.consecutiveFailures, "garbage replies count as failed pings")
}

func TestSafeTickContainsPanics(t *testing.T) {
	s := &sentinel{name: "m", primaryAddr: "x:1", dialRESP: func(string) (*respClient, error) { panic("boom") }}
	assert.NotPanics(t, func() { s.safeTick(context.Background()) })
}

// --- flag validation ----------------------------------------------------------

func TestValidateQuorumFloorBounds(t *testing.T) {
	assert.NoError(t, validateQuorumFloor(2, 2), "2 of 3")
	assert.NoError(t, validateQuorumFloor(3, 2), "3 of 3")
	assert.NoError(t, validateQuorumFloor(1, 0), "a lone sentinel")
	assert.Error(t, validateQuorumFloor(4, 2), "4 of a 3-sentinel fleet can never be reached")
	assert.ErrorContains(t, validateQuorumFloor(4, 2), "exceeds")
	assert.Error(t, validateQuorumFloor(1, 2), "below a strict majority")
}

func TestValidatePingInterval(t *testing.T) {
	assert.NoError(t, validatePingInterval(time.Second))
	assert.NoError(t, validatePingInterval(time.Millisecond))
	for _, d := range []time.Duration{0, -time.Second, time.Nanosecond, 999 * time.Microsecond} {
		assert.Error(t, validatePingInterval(d), d.String())
	}
}

// --- the real binary ---------------------------------------------------------

func buildSentinel(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "kryptonkv-sentinel")
	out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput()
	require.NoError(t, err, string(out))
	return bin
}

func TestBinaryFlagHandling(t *testing.T) {
	bin := buildSentinel(t)
	run := func(env []string, args ...string) (string, error) {
		cmd := exec.Command(bin, args...)
		cmd.Env = append(os.Environ(), env...)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	t.Run("help does not echo credentials from the environment", func(t *testing.T) {
		out, _ := run([]string{
			monitorPasswordEnvVar + "=hunter2secret",
			monitorUsernameEnvVar + "=svc-monitor-user",
			peerPasswordEnvVar + "=peer-secret-value",
		}, "-h")
		assert.Contains(t, out, "-monitor-password", "the flag is still documented")
		for _, secret := range []string{"hunter2secret", "svc-monitor-user", "peer-secret-value"} {
			assert.NotContains(t, out, secret)
		}
	})

	t.Run("--version prints the version without needing any other flag", func(t *testing.T) {
		out, err := run(nil, "--version")
		require.NoError(t, err, out)
		assert.Regexp(t, `^kryptonkv-sentinel \S+ \(.*go1\.`, out)
	})

	t.Run("non-positive ping interval is a clean error, not a panic", func(t *testing.T) {
		for _, v := range []string{"0", "0s", "-1s"} {
			out, err := run(nil, "--monitor-name", "m", "--monitor-addr", "127.0.0.1:6379", "--ping-interval", v)
			require.Error(t, err, v)
			assert.Contains(t, out, "--ping-interval must be positive", v)
			assert.NotContains(t, out, "panic", v)
		}
	})

	t.Run("quorum above the fleet size is refused", func(t *testing.T) {
		out, err := run(nil, "--monitor-name", "m", "--monitor-addr", "127.0.0.1:6379", "--quorum", "5", "--sentinel-peers", "127.0.0.1:1,127.0.0.1:2")
		require.Error(t, err)
		assert.Contains(t, out, "exceeds")
	})

	t.Run("duplicate peers count once", func(t *testing.T) {
		// 3 copies of one peer would make a 4-sentinel fleet and a quorum of 3
		// look valid; deduped it is a 2-sentinel fleet, where 3 is unreachable.
		out, err := run(nil, "--monitor-name", "m", "--monitor-addr", "127.0.0.1:6379", "--quorum", "3", "--sentinel-peers", "127.0.0.1:1,127.0.0.1:1,127.0.0.1:1")
		require.Error(t, err)
		assert.Contains(t, out, "exceeds")
	})

	t.Run("listing itself as a peer is refused", func(t *testing.T) {
		out, err := run(nil, "--monitor-name", "m", "--monitor-addr", "127.0.0.1:6379", "--listen", "127.0.0.1:53999", "--sentinel-peers", "127.0.0.1:53999,127.0.0.1:2")
		require.Error(t, err)
		assert.Contains(t, out, "own --listen")
	})
}

// --- a grant advances the epoch ------------------------------------

func TestGrantingAVoteAdvancesConfigEpoch(t *testing.T) {
	s := &sentinel{}
	require.True(t, s.handleVoteRequest(5, "a"))
	assert.EqualValues(t, 5, s.configEpoch)

	assert.False(t, s.handleVoteRequest(4, "b"), "an older epoch must not be granted after a newer one")
	assert.False(t, s.handleVoteRequest(3, "c"))
	assert.True(t, s.handleVoteRequest(6, "b"), "a newer epoch is still open")
	assert.EqualValues(t, 6, s.configEpoch)
}

func TestVoteNotGrantedToOthersWhileOwnFailoverInFlight(t *testing.T) {
	s := &sentinel{selfID: "me", configEpoch: 3, failoverInFlight: true}
	assert.False(t, s.handleVoteRequest(4, "other"), "must not back a newer epoch mid-failover")
	assert.EqualValues(t, 3, s.configEpoch)
	assert.Empty(t, s.votedFor)
}

func TestNoElectionRightAfterVotingForAnother(t *testing.T) {
	disableElectionJitter(t)
	s := failingElectionSentinel()
	s.odown = true // runElection's precondition
	s.voteCooldown = time.Minute
	require.True(t, s.handleVoteRequest(9, "other"))
	epoch := s.configEpoch

	s.runElection(context.Background())
	assert.EqualValues(t, epoch, s.configEpoch, "inside the cooldown no election (and no epoch bump) is started")
	assert.False(t, s.failoverInFlight)

	s.mu.Lock()
	s.lastVoteForOther = time.Now().Add(-2 * s.voteCooldown)
	s.mu.Unlock()
	s.runElection(context.Background())
	assert.EqualValues(t, epoch+1, s.configEpoch, "after the cooldown the election goes ahead")
}

// TLS options without the certificate that turns TLS on used to be ignored,
// silently, leaving a plaintext listener.
func TestTLSOptionsWithoutACertificateAreRefusedNotIgnored(t *testing.T) {
	assert.NoError(t, tlsOptions{}.checkNotIgnored(), "no TLS at all is fine")
	assert.NoError(t, tlsOptions{authClients: "no", minVersion: "1.2"}.checkNotIgnored(), "the defaults")
	assert.NoError(t, tlsOptions{certFile: "c", keyFile: "k", caFile: "ca", authClients: "yes"}.checkNotIgnored(), "with a certificate they are used")

	assert.ErrorContains(t, tlsOptions{caFile: "ca"}.checkNotIgnored(), "--tls-ca-file")
	assert.ErrorContains(t, tlsOptions{authClients: "yes", caFile: "ca"}.checkNotIgnored(), "--tls-ca-file")
	assert.ErrorContains(t, tlsOptions{authClients: "yes"}.checkNotIgnored(), "--tls-auth-clients=yes")
	assert.ErrorContains(t, tlsOptions{authClients: "optional"}.checkNotIgnored(), "--tls-auth-clients=optional")
}

// --- a vote request from no peer's address holds nobody out ---

// A candidate id is a claim. A holder of the peer credential asked each sentinel for a vote at the next
// epoch for an id nobody had, once per cooldown: each grant renewed the cooldown, which refused every real
// candidate, and kept the sentinel from an election of its own, for as long as it went on (50 rounds, no
// election). Such a request is still granted, but it holds nothing.
func TestAVoteThatDoesNotHoldTheCooldownIsGrantedAndBlocksNobody(t *testing.T) {
	s := &sentinel{name: "m", selfID: "self", voteCooldown: time.Minute, votedFor: map[int64]string{}, quorum: 2}

	require.True(t, s.handleVoteRequestFrom(5, "ghost", false))
	assert.Equal(t, "ghost", s.votedFor[5], "the vote is cast and saved as any other")
	assert.EqualValues(t, 5, s.configEpoch)
	assert.True(t, s.lastVoteForOther.IsZero(), "but no cooldown is set")
	assert.Empty(t, s.lastVoteCandidate)

	assert.True(t, s.handleVoteRequest(6, "real"), "so a real candidate asking next is not refused")

	// The protection that was always there is unchanged for a candidate that does hold it.
	s2 := &sentinel{name: "m", selfID: "self", voteCooldown: time.Minute, votedFor: map[int64]string{}, quorum: 2}
	require.True(t, s2.handleVoteRequestFrom(5, "A", true))
	assert.False(t, s2.handleVoteRequest(6, "B"), "R4-05: having backed A it does not back B at a newer epoch yet")
}

func TestAVoteThatHoldsNoCooldownDoesNotKeepThisSentinelFromAnElection(t *testing.T) {
	disableElectionJitter(t)
	s := failingElectionSentinel()
	s.odown = true
	s.voteCooldown = time.Minute
	require.True(t, s.handleVoteRequestFrom(9, "ghost", false))
	epoch := s.configEpoch

	s.runElection(context.Background())

	assert.EqualValues(t, epoch+1, s.configEpoch, "the election goes ahead: nobody it backed is mid-failover")
}

func TestSourceIsAPeerByTheAddressesThePeersStandFor(t *testing.T) {
	s := &sentinel{peers: []string{"sentinel-a:7000", "10.0.0.9:7000", "[fd00::5]:7000"}}
	s.resolver = addrResolver{
		lookup: func(host string) ([]string, error) {
			if host == "sentinel-a" {
				return []string{"10.0.0.8", "10.0.0.18"}, nil
			}
			return nil, fmt.Errorf("no such host")
		},
		locals: func() []net.IP { return nil },
	}
	for source, want := range map[string]bool{
		"10.0.0.8":     true, // a name the peers list, as it resolves
		"10.0.0.18":    true, // one of several addresses of that name
		"10.0.0.9":     true, // listed by IP
		"fd00::5":      true, // an IPv6 literal, however it is written
		"[fd00::5]":    true,
		"203.0.113.50": false, // nobody listed it
		"10.0.0.88":    false,
		"127.0.0.1":    true, // only this machine can send it
		"::1":          true,
		"":             true, // cannot tell: nothing that worked stops working
		"bufconn":      true,
		"not-an-ip":    true,
	} {
		assert.Equal(t, want, s.sourceIsAPeer(source), "source %q", source)
	}
	assert.True(t, (&sentinel{}).sourceIsAPeer("203.0.113.50"), "with no peers listed there is nothing to tell it from")
}

// Through the RPC the way a real caller reaches it: the source address is the connection's.
func TestRequestVoteFromNoPeersAddressIsGrantedAndHoldsNothing(t *testing.T) {
	s := &sentinel{name: "m", selfID: "self", voteCooldown: time.Minute, votedFor: map[int64]string{}, quorum: 2,
		peers: []string{"10.0.0.8:7000"}}
	s.resolver = addrResolver{lookup: func(string) ([]string, error) { return nil, fmt.Errorf("none") }, locals: func() []net.IP { return nil }}
	g := &sentinelServer{s: s}
	from := func(ip string) context.Context {
		return peer.NewContext(context.Background(), &peer.Peer{Addr: &net.TCPAddr{IP: net.ParseIP(ip), Port: 50000}})
	}
	var logged strings.Builder
	log.SetOutput(&logged)
	defer log.SetOutput(os.Stderr)

	resp, err := g.RequestVote(from("203.0.113.50"), &kryptonkvsentinelv1.RequestVoteRequest{MonitorName: "m", Epoch: 1, CandidateId: "ghost"})
	require.NoError(t, err)
	assert.True(t, resp.GetGranted())
	assert.True(t, s.lastVoteForOther.IsZero(), "from an address nobody listed: no hold")
	assert.Contains(t, logged.String(), "none of the addresses --sentinel-peers stands for")

	resp, err = g.RequestVote(from("10.0.0.8"), &kryptonkvsentinelv1.RequestVoteRequest{MonitorName: "m", Epoch: 2, CandidateId: "real"})
	require.NoError(t, err)
	assert.True(t, resp.GetGranted(), "a real candidate is not refused")
	assert.False(t, s.lastVoteForOther.IsZero(), "and, from a peer's address, holds the cooldown as before")
	assert.Equal(t, "real", s.lastVoteCandidate)

	resp, err = g.RequestVote(from("203.0.113.50"), &kryptonkvsentinelv1.RequestVoteRequest{MonitorName: "m", Epoch: 3, CandidateId: "ghost2"})
	require.NoError(t, err)
	assert.False(t, resp.GetGranted(), "and then another candidate is refused while it holds it, wherever it asks from")

	// The line about an address nobody listed is one a minute, not one a request.
	logged.Reset()
	_, _ = g.RequestVote(from("203.0.113.51"), &kryptonkvsentinelv1.RequestVoteRequest{MonitorName: "m", Epoch: 4, CandidateId: "ghost3"})
	assert.NotContains(t, logged.String(), "none of the addresses")
}

/*
 * recovery tests
 */
func liveDial(addr string) (*respClient, error) { return dialRESPClient(addr, "", "", 0) }

// --- a failover does not leave the sentinel one failure from SDOWN ------

func TestFailureStreakIsClearedByACommittedFailover(t *testing.T) {
	s := &sentinel{downAfter: 5, primaryAddr: "a:1", knownReplicas: []string{"b:1"}, monitored: newMonitoredSet("a:1", []string{"b:1"})}
	for range 6 {
		s.recordPingFailure("a:1")
	}
	require.True(t, s.sdown)

	s.commitFailover("a:1", "b:1", []string{"b:1"}, 1)
	assert.False(t, s.sdown)
	s.recordPingFailure("b:1") // one missed ping of the new primary
	assert.False(t, s.sdown, "--down-after must still apply to the new primary")
}

func TestFailureStreakIsClearedByAnAnnounce(t *testing.T) {
	s := &sentinel{downAfter: 5, primaryAddr: "a:1", knownReplicas: []string{"b:1"}, monitored: newMonitoredSet("a:1", []string{"b:1"})}
	for range 6 {
		s.recordPingFailure("a:1")
	}
	s.applyAnnounce(1, "b:1")
	s.recordPingFailure("b:1")
	assert.False(t, s.sdown, "the review's case: 6 failures, Announce, 1 failure marked SDOWN at once")
	assert.Equal(t, 1, s.consecutiveFailures)
}

// --- the old primary stays a candidate and a demotion target --------

func TestOldPrimaryBecomesAKnownReplica(t *testing.T) {
	s := &sentinel{primaryAddr: "a:1", monitored: newMonitoredSet("a:1", []string{"b:1", "c:1"})}
	s.commitFailover("a:1", "b:1", []string{"b:1", "c:1"}, 1)
	assert.Equal(t, []string{"c:1", "a:1"}, s.Replicas())
	assert.Equal(t, "a:1", s.oldPrimaryOrEmpty())

	// Idempotent, and never the primary itself or a node nobody configured.
	s.commitFailover("b:1", "b:1", []string{"c:1", "a:1"}, 2)
	assert.Equal(t, []string{"c:1", "a:1"}, s.Replicas())
	s.primaryAddr = "ghost:1" // a failover only commits over the primary it set out to replace
	s.commitFailover("ghost:1", "c:1", []string{"c:1", "a:1"}, 3)
	assert.Equal(t, []string{"a:1"}, s.Replicas(), "a node outside the monitored set is not added")
}

func TestAPeerThatOnlyHearsOfAFailoverAlsoKeepsTheOldPrimary(t *testing.T) {
	s := &sentinel{primaryAddr: "a:1", knownReplicas: []string{"b:1"}, monitored: newMonitoredSet("a:1", []string{"b:1"})}
	s.applyAnnounce(1, "b:1")
	assert.Equal(t, "b:1", s.MasterAddr())
	assert.Equal(t, []string{"a:1"}, s.Replicas())
}

// "A one-primary, one-replica fleet gets exactly one failover": after the first,
// the old primary must be there to be promoted by the second.
func TestASecondFailoverIsPossibleWithOneReplica(t *testing.T) {
	b, _ := startRecordingRESPServer(t, nil)
	a, _ := startRecordingRESPServer(t, map[string]string{"INFO": candidateInfoReplyFrom(b, true, -1)}) // a, back as a synced replica of b
	s := &sentinel{primaryAddr: a, knownReplicas: []string{b}, monitored: newMonitoredSet(a, []string{b}), dialRESP: liveDial}

	s.commitFailover(a, b, []string{b}, 1) // a was primary, b was promoted
	require.Equal(t, []string{a}, s.Replicas())

	candidate, ok := s.pickCandidate(candidateCriteria{oldPrimary: b}, s.Replicas(), nil)
	require.True(t, ok, "with nothing left in the replica list the second failover had no one to promote")
	assert.Equal(t, a, candidate)
}

// --- every known replica is made to follow the primary ---------------

// roleServer is a RESP node that reports a role and counts REPLICAOFs; the first
// failsFirst of them are refused.
type roleServer struct {
	mu         sync.Mutex
	addr       string
	cmds       []string
	failsFirst int
}

func (r *roleServer) commands() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.cmds...)
}

func startRoleServer(t *testing.T, info string, failsFirst int) *roleServer {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = lis.Close() })
	r := &roleServer{addr: lis.Addr().String(), failsFirst: failsFirst}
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
				rd := bufio.NewReader(conn)
				for {
					cmd, err := readRESPCommand(rd)
					if err != nil {
						return
					}
					r.mu.Lock()
					r.cmds = append(r.cmds, cmd)
					reply := "+OK\r\n"
					switch {
					case cmd == "INFO":
						reply = info
					case strings.HasPrefix(cmd, "REPLICAOF") && r.failsFirst > 0:
						r.failsFirst--
						reply = "-ERR busy loading\r\n"
					}
					r.mu.Unlock()
					if _, err := conn.Write([]byte(reply)); err != nil {
						return
					}
				}
			}()
		}
	}()
	return r
}

func infoFor(role, masterHost, masterPort string) string {
	body := "# Replication\r\nrole:" + role + "\r\n"
	if role == "slave" {
		body += "master_host:" + masterHost + "\r\nmaster_port:" + masterPort + "\r\nmaster_link_status:up\r\n"
	}
	return "$" + itoa(len(body)) + "\r\n" + body + "\r\n"
}

func itoa(n int) string { return strconv.Itoa(n) }

func TestReconcileRepointsReplicasThatAreWrongAndLeavesTheRest(t *testing.T) {
	primary := startRoleServer(t, infoFor("master", "", ""), 0)
	host, port, _ := net.SplitHostPort(primary.addr)

	stray := startRoleServer(t, infoFor("master", "", ""), 0)                // came back writable
	elsewhere := startRoleServer(t, infoFor("slave", "10.9.9.9", "6379"), 0) // follows something else
	fine := startRoleServer(t, infoFor("slave", host, port), 0)              // already right
	down := "127.0.0.1:1"                                                    // nothing listening

	s := &sentinel{
		primaryAddr:   primary.addr,
		knownReplicas: []string{stray.addr, elsewhere.addr, fine.addr, down},
		dialRESP:      liveDial,
	}
	reconcileRounds(s, masterSightingsNeeded)

	want := "REPLICAOF " + host + " " + port
	assert.Contains(t, stray.commands(), want, "a node that is writable and not the primary must be demoted")
	assert.Contains(t, elsewhere.commands(), want)
	assert.NotContains(t, strings.Join(fine.commands(), "|"), "REPLICAOF", "re-pointing a replica that is right would restart its sync")
	assert.NotContains(t, strings.Join(primary.commands(), "|"), "REPLICAOF")
}

func TestReconcileRetriesAREPLICAOFThatFailed(t *testing.T) {
	primary := startRoleServer(t, infoFor("master", "", ""), 0)
	flaky := startRoleServer(t, infoFor("master", "", ""), 1) // refuses the first REPLICAOF
	host, port, _ := net.SplitHostPort(primary.addr)
	s := &sentinel{primaryAddr: primary.addr, knownReplicas: []string{flaky.addr}, dialRESP: liveDial}

	reconcileRounds(s, masterSightingsNeeded) // refused on the last: logged
	s.reconcileReplicas()                     // and tried again
	var tries int
	for _, c := range flaky.commands() {
		if c == "REPLICAOF "+host+" "+port {
			tries++
		}
	}
	assert.Equal(t, 2, tries, "a failed REPLICAOF used to be logged and never retried")
}

func TestReconcileDoesNothingUnlessThePrimaryIsUpAndInCharge(t *testing.T) {
	stray := startRoleServer(t, infoFor("master", "", ""), 0)

	// Primary down.
	s := &sentinel{primaryAddr: "127.0.0.1:1", knownReplicas: []string{stray.addr}, dialRESP: liveDial}
	s.reconcileReplicas()
	assert.NotContains(t, strings.Join(stray.commands(), "|"), "REPLICAOF")

	// "Primary" is itself a replica.
	notMaster := startRoleServer(t, infoFor("slave", "x", "1"), 0)
	s = &sentinel{primaryAddr: notMaster.addr, knownReplicas: []string{stray.addr}, dialRESP: liveDial}
	s.reconcileReplicas()
	assert.NotContains(t, strings.Join(stray.commands(), "|"), "REPLICAOF")

	// A failover in flight, or SDOWN.
	primary := startRoleServer(t, infoFor("master", "", ""), 0)
	s = &sentinel{primaryAddr: primary.addr, knownReplicas: []string{stray.addr}, dialRESP: liveDial, failoverInFlight: true}
	s.reconcileReplicas()
	s.failoverInFlight, s.sdown = false, true
	s.reconcileReplicas()
	assert.NotContains(t, strings.Join(stray.commands(), "|"), "REPLICAOF")
}

func TestAnEarlierOldPrimaryThatReturnsWritableIsStillDemoted(t *testing.T) {
	// a -> b -> c: a was down through the first failover and is still down through
	// the second, so oldPrimaryAddr (a single value) has long since moved on to b.
	c := startRoleServer(t, infoFor("master", "", ""), 0)
	a := startRoleServer(t, infoFor("master", "", ""), 0) // a is back, believing it is the primary
	b := startRoleServer(t, infoFor("slave", "x", "1"), 0)
	s := &sentinel{
		primaryAddr: a.addr,
		monitored:   newMonitoredSet(a.addr, []string{b.addr, c.addr}),
		dialRESP:    liveDial,
	}
	s.knownReplicas = []string{b.addr, c.addr}
	s.commitFailover(a.addr, b.addr, []string{b.addr, c.addr}, 1)
	s.commitFailover(b.addr, c.addr, s.Replicas(), 2)
	require.Equal(t, b.addr, s.oldPrimaryOrEmpty())
	require.Contains(t, s.Replicas(), a.addr, "a is still remembered")

	reconcileRounds(s, masterSightingsNeeded)
	host, port, _ := net.SplitHostPort(c.addr)
	assert.Contains(t, a.commands(), "REPLICAOF "+host+" "+port)
}

func TestTickReconcilesReplicasOnTheRoleCheckCadence(t *testing.T) {
	primary := startRoleServer(t, infoFor("master", "", ""), 0)
	stray := startRoleServer(t, infoFor("slave", "10.9.9.9", "6379"), 0)
	s := &sentinel{primaryAddr: primary.addr, knownReplicas: []string{stray.addr}, dialRESP: liveDial, roleCheckEvery: 2}

	s.maybeReconcilePrimaryRole() // tick 1: not due
	assert.NotContains(t, strings.Join(stray.commands(), "|"), "REPLICAOF")
	s.maybeReconcilePrimaryRole() // tick 2
	assert.Contains(t, strings.Join(stray.commands(), "|"), "REPLICAOF")
}

func TestSameEndpoint(t *testing.T) {
	s := &sentinel{}
	assert.True(t, s.sameEndpoint("10.0.0.1", "6379", "10.0.0.1", "6379"))
	assert.True(t, s.sameEndpoint("Host", "6379", "host", "6379"))
	assert.False(t, s.sameEndpoint("10.0.0.1", "6379", "10.0.0.1", "6380"))
	assert.False(t, s.sameEndpoint("10.0.0.1", "6379", "10.0.0.2", "6379"))
	assert.True(t, s.sameEndpoint("localhost", "6379", "127.0.0.1", "6379"), "a name and its address are the same node")
	assert.False(t, s.sameEndpoint("no-such-host.invalid", "6379", "10.0.0.1", "6379"))
}

// --- a primary whose name stops resolving ---

// flakyDNS resolves names from a table until it is switched off, and counts lookups.
type flakyDNS struct {
	names map[string][]string
	up    atomic.Bool
	calls atomic.Int64
}

func newFlakyDNS(names map[string][]string) *flakyDNS {
	d := &flakyDNS{names: names}
	d.up.Store(true)
	return d
}

func (d *flakyDNS) resolver() addrResolver {
	return addrResolver{lookup: func(host string) ([]string, error) {
		d.calls.Add(1)
		if a, ok := d.names[host]; ok && d.up.Load() {
			return a, nil
		}
		return nil, errors.New("no such host")
	}}
}

// ageLookups makes every remembered lookup age older: past lookupCacheTTL the name is
// asked again, and past lookupStaleMax its last good answer is no longer used.
func ageLookups(s *sentinel, age time.Duration) {
	s.lookupMu.Lock()
	defer s.lookupMu.Unlock()
	for k, e := range s.lookups {
		e.at = e.at.Add(-age)
		if !e.goodAt.IsZero() {
			e.goodAt = e.goodAt.Add(-age)
		}
		s.lookups[k] = e
	}
}

func TestCompareEndpointsSaysUnknownOnlyWhenTheExpectedNameDoesNotResolve(t *testing.T) {
	s := &sentinel{resolver: fakeNet(map[string][]string{"db-0.example": {"10.0.0.5"}})}

	assert.Equal(t, endpointsMatch, s.compareEndpoints("10.0.0.5", "6379", "db-0.example", "6379"))
	assert.Equal(t, endpointsDiffer, s.compareEndpoints("10.0.0.6", "6379", "db-0.example", "6379"))
	assert.Equal(t, endpointsDiffer, s.compareEndpoints("10.0.0.5", "6380", "db-0.example", "6379"), "another port")
	assert.Equal(t, endpointsUnknown, s.compareEndpoints("10.0.0.5", "6379", "gone.example", "6379"), "nothing says whose address the expected name is")
	assert.Equal(t, endpointsDiffer, s.compareEndpoints("gone.example", "6379", "db-0.example", "6379"), "a reported name that does not resolve is another node, as before")
	assert.Equal(t, endpointsMatch, s.compareEndpoints("gone.example", "6379", "GONE.example", "6379"), "unless it is spelled the same")
}

func TestAnExpectedNameThatStopsResolvingIsRecognisedFromItsLastAnswer(t *testing.T) {
	dns := newFlakyDNS(map[string][]string{"db-0.example": {"10.0.0.5"}})
	s := &sentinel{resolver: dns.resolver()}
	compare := func() endpointRelation { return s.compareEndpoints("10.0.0.5", "6379", "db-0.example", "6379") }

	require.Equal(t, endpointsMatch, compare())
	dns.up.Store(false)
	ageLookups(s, 2*lookupCacheTTL)
	assert.Equal(t, endpointsMatch, compare(), "the name stopped resolving and is still the address it had")
	ageLookups(s, 2*lookupStaleMax)
	assert.Equal(t, endpointsUnknown, compare(), "but not for ever")
	dns.up.Store(true)
	ageLookups(s, 2*lookupCacheTTL)
	assert.Equal(t, endpointsMatch, compare(), "and it resolves again when the name comes back")
}

func TestAFailedLookupIsNotRepeatedOnEveryComparison(t *testing.T) {
	dns := newFlakyDNS(nil) // nothing resolves
	s := &sentinel{resolver: dns.resolver()}

	for range 10 {
		s.compareEndpoints("10.0.0.5", "6379", "gone.example", "6379")
	}
	assert.EqualValues(t, 1, dns.calls.Load(), "a failure is remembered for lookupCacheTTL, not asked again on the monitor goroutine every round")
}

// A replica that follows the primary, spelled by its address, was re-pointed at the
// primary on every round once the primary's name failed to resolve, and each
// REPLICAOF restarts the replica's sync.
func TestAPrimaryWhoseNameStopsResolvingDoesNotHaveItsHealthyReplicasRepointed(t *testing.T) {
	primary := startRoleServer(t, infoFor("master", "", ""), 0)
	_, port, _ := net.SplitHostPort(primary.addr)
	fine := startRoleServer(t, infoFor("slave", "127.0.0.1", port), 0)

	dns := newFlakyDNS(map[string][]string{"db-0.example": {"127.0.0.1"}})
	s := &sentinel{
		primaryAddr:   "db-0.example:" + port,
		knownReplicas: []string{fine.addr},
		resolver:      dns.resolver(),
		dialRESP: func(addr string) (*respClient, error) {
			return liveDial(strings.Replace(addr, "db-0.example", "127.0.0.1", 1))
		},
	}
	notRepointed := func(msg string) {
		t.Helper()
		assert.NotContains(t, strings.Join(fine.commands(), "|"), "REPLICAOF", msg)
	}

	reconcileRounds(s, 2)
	notRepointed("it follows the primary, spelled by address")

	dns.up.Store(false)
	ageLookups(s, 2*lookupCacheTTL)
	reconcileRounds(s, 2)
	notRepointed("the primary's name stopped resolving")

	ageLookups(s, 2*lookupStaleMax)
	reconcileRounds(s, 2)
	notRepointed("and has no address to go by any more, so there is no telling")
}

// And the failover itself: with the old primary's name gone, no replica was ever
// shown to follow it, so none was promoted.
func TestACandidateIsRecognisedWhenThePrimarysNameStopsResolving(t *testing.T) {
	body := "# Replication\r\nrole:slave\r\nmaster_host:10.0.0.5\r\nmaster_port:6379\r\nmaster_initial_sync_done:1\r\nmaster_link_down_since_seconds:3\r\n"
	replica := replicaServing(t, "$"+itoa(len(body))+"\r\n"+body+"\r\n")
	dns := newFlakyDNS(map[string][]string{"db-0.example": {"10.0.0.5"}})
	s := candidateSentinel()
	s.resolver = dns.resolver()
	want := candidateCriteria{oldPrimary: "db-0.example:6379"}

	_, ok := s.candidateReport(want, replica)
	require.True(t, ok)

	dns.up.Store(false)
	ageLookups(s, 2*lookupCacheTTL)
	_, ok = s.candidateReport(want, replica)
	assert.True(t, ok, "the name stopped resolving, and the replica is still known to follow it")

	var logs strings.Builder
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	ageLookups(s, 2*lookupStaleMax)
	_, ok = s.candidateReport(want, replica)
	assert.False(t, ok, "never shown to follow the primary: refused, not guessed")
	assert.Contains(t, logs.String(), "cannot tell", "and said to be unknown, not different")
}

// reconcileRounds runs n reconcileReplicas rounds: a node that answers as a master
// is only demoted once it has done so masterSightingsNeeded rounds running.
func reconcileRounds(s *sentinel, n int) {
	for i := 0; i < n; i++ {
		s.reconcileReplicas()
	}
}

// --- a stray master is not demoted on one sighting ---------------------

func TestAMasterIsOnlyDemotedAfterSeveralRounds(t *testing.T) {
	primary := startRoleServer(t, infoFor("master", "", ""), 0)
	stray := startRoleServer(t, infoFor("master", "", ""), 0)
	s := &sentinel{primaryAddr: primary.addr, knownReplicas: []string{stray.addr}, dialRESP: liveDial}

	reconcileRounds(s, masterSightingsNeeded-1)
	assert.NotContains(t, strings.Join(stray.commands(), "|"), "REPLICAOF", "a writable node's data is not discarded on a glance")
	s.reconcileReplicas()
	assert.Contains(t, strings.Join(stray.commands(), "|"), "REPLICAOF")
}

func TestASightingStreakIsBrokenWhenTheNodeIsNotAMaster(t *testing.T) {
	primary := startRoleServer(t, infoFor("master", "", ""), 0)
	flipping := startRoleServer(t, infoFor("master", "", ""), 0)
	s := &sentinel{primaryAddr: primary.addr, knownReplicas: []string{flipping.addr}, dialRESP: liveDial}

	reconcileRounds(s, masterSightingsNeeded-1)
	s.clearMasterSighting(flipping.addr) // what a round that finds it a replica does
	s.reconcileReplicas()
	assert.NotContains(t, strings.Join(flipping.commands(), "|"), "REPLICAOF", "the streak starts again")
}

func TestAReplicaPromotedByAFailoverThisSentinelMissedIsNotDemoted(t *testing.T) {
	oldPrimary := startRoleServer(t, infoFor("master", "", ""), 0) // still reachable from here
	promoted := startRoleServer(t, infoFor("master", "", ""), 0)   // promoted by the other sentinels
	s := &sentinel{
		name:          "m",
		selfID:        "self",
		quorum:        2,
		primaryAddr:   oldPrimary.addr,
		knownReplicas: []string{promoted.addr},
		monitored:     newMonitoredSet(oldPrimary.addr, []string{promoted.addr}),
		votedFor:      map[int64]string{},
		peers:         []string{"p1"},
		dialRESP:      liveDial,
		dialPeer: peersByName(map[string]statePeer{
			"p1": {resp: stateResp(3, 3, promoted.addr, oldPrimary.addr)},
		}),
	}

	reconcileRounds(s, masterSightingsNeeded+1)
	assert.NotContains(t, strings.Join(promoted.commands(), "|"), "REPLICAOF", "its writes were not thrown away")
	assert.Equal(t, promoted.addr, s.MasterAddr(), "the failover was adopted instead")
}

// --- the pull path does not replace a live master on one peer's word alone ---

// An "Announce" naming a node while the sentinel's own primary still answers as a master is refused (R13-L6);
// adoptPeerView only checked the new primary, and one peer's GetState was adopted, after which
// reconcileReplicas demoted the real primary and its writes were lost.
func staleSentinelWithTwoMastersAndPeers(t *testing.T, peers map[string]statePeer) (s *sentinel, oldPrimary, promoted *roleServer) {
	t.Helper()
	oldPrimary = startRoleServer(t, infoFor("master", "", ""), 0)
	promoted = startRoleServer(t, infoFor("master", "", ""), 0)
	names := make([]string, 0, len(peers))
	for n := range peers {
		names = append(names, n)
	}
	s = &sentinel{
		name: "m", selfID: "self", quorum: 2,
		primaryAddr:   oldPrimary.addr,
		knownReplicas: []string{promoted.addr},
		monitored:     newMonitoredSet(oldPrimary.addr, []string{promoted.addr}),
		votedFor:      map[int64]string{},
		peers:         names,
		dialRESP:      liveDial,
	}
	return s, oldPrimary, promoted
}

func TestALyingPeerCannotReplaceAMasterThatAnHonestPeerStillReports(t *testing.T) {
	// Built in two steps: the peers' answers name the two servers, which exist only once the fixture does.
	s, oldPrimary, promoted := staleSentinelWithTwoMastersAndPeers(t, map[string]statePeer{"liar": {}, "honest": {}})
	s.dialPeer = peersByName(map[string]statePeer{
		"liar":   {resp: stateResp(7, 7, promoted.addr, oldPrimary.addr), voter: "liar-id"},
		"honest": {resp: stateResp(0, 0, oldPrimary.addr, promoted.addr), voter: "honest-id"},
	})

	assert.False(t, s.resyncFromPeers(context.Background()), "one voice for the failover, one for the primary this sentinel has: not taken")
	assert.Equal(t, oldPrimary.addr, s.MasterAddr())
	reconcileRounds(s, masterSightingsNeeded+1)
	assert.NotContains(t, strings.Join(oldPrimary.commands(), "|"), "REPLICAOF", "the real primary was not demoted")
	assert.Equal(t, oldPrimary.addr, s.MasterAddr())

	// The same liar under the honest peer's id is still one agreeing id against one dissenting one.
	s.dialPeer = peersByName(map[string]statePeer{
		"liar":   {resp: stateResp(7, 7, promoted.addr, oldPrimary.addr), voter: "honest-id"},
		"honest": {resp: stateResp(0, 0, oldPrimary.addr, promoted.addr), voter: "honest-id"},
	})
	assert.False(t, s.resyncFromPeers(context.Background()), "an id on both sides counts on both")
	assert.Equal(t, oldPrimary.addr, s.MasterAddr())
}

func TestAFailoverThatMostPeersReportIsAdoptedOverAMasterThisSentinelStillSees(t *testing.T) {
	s, oldPrimary, promoted := staleSentinelWithTwoMastersAndPeers(t, map[string]statePeer{"p1": {}, "p2": {}, "p3": {}})
	s.dialPeer = peersByName(map[string]statePeer{
		"p1": {resp: stateResp(4, 4, promoted.addr, oldPrimary.addr), voter: "id1"}, // the winner
		"p2": {resp: stateResp(4, 4, promoted.addr, oldPrimary.addr), voter: "id2"}, // the one that voted
		"p3": {resp: stateResp(0, 0, oldPrimary.addr, promoted.addr), voter: "id3"}, // has not heard yet
	})

	assert.True(t, s.resyncFromPeers(context.Background()), "a sentinel that was cut off catches up with what two of three report")
	assert.Equal(t, promoted.addr, s.MasterAddr())
}

func TestAPeerThatIsTheOnlyAnswerIsNotOutvotedByAnything(t *testing.T) {
	s, oldPrimary, promoted := staleSentinelWithTwoMastersAndPeers(t, map[string]statePeer{"p1": {}, "p2": {}})
	s.dialPeer = peersByName(map[string]statePeer{ // p2 is unreachable
		"p1": {resp: stateResp(4, 4, promoted.addr, oldPrimary.addr), voter: "id1"},
	})
	assert.True(t, s.resyncFromPeers(context.Background()), "with nobody else to ask, the failover is taken, as before")
	assert.Equal(t, promoted.addr, s.MasterAddr())
}

/*
 * startup tests
 */
// --- peers are judged by address, not by spelling -----------------------------

// fakeNet resolves names from a table and has a fixed set of local addresses.
func fakeNet(names map[string][]string, locals ...string) addrResolver {
	return addrResolver{
		lookup: func(host string) ([]string, error) {
			if a, ok := names[host]; ok {
				return a, nil
			}
			return nil, errors.New("no such host")
		},
		locals: func() []net.IP {
			var ips []net.IP
			for _, l := range locals {
				ips = append(ips, net.ParseIP(l))
			}
			return ips
		},
	}
}

func TestDedupePeersCountsAnAliasOnce(t *testing.T) {
	r := fakeNet(map[string][]string{"peer-a.example": {"10.0.0.5"}, "localhost": {"127.0.0.1", "::1"}})

	got, err := dedupePeersWith(r, []string{"a:1", "b:1", "a:1", "b:1", "c:1"}, "self:1")
	require.NoError(t, err)
	assert.Equal(t, []string{"a:1", "b:1", "c:1"}, got, "a peer listed twice counts once")

	got, err = dedupePeersWith(r, []string{"peer-a.example:53000", "10.0.0.5:53000", "PEER-A.example.:53000", "10.0.0.5:53001"}, "10.0.0.1:53000")
	require.NoError(t, err)
	assert.Equal(t, []string{"peer-a.example:53000", "10.0.0.5:53001"}, got, "a name, its address and its trailing-dot spelling are one node; another port is another")

	got, err = dedupePeersWith(r, []string{"localhost:6000", "127.0.0.1:6000", "[::1]:6000", "[::ffff:127.0.0.1]:6000"}, "10.0.0.1:53000")
	require.NoError(t, err)
	assert.Equal(t, []string{"localhost:6000"}, got)

	got, err = dedupePeersWith(r, []string{"one:1", "two:1"}, "10.0.0.1:53000")
	require.NoError(t, err)
	assert.Len(t, got, 2, "names that do not resolve are different nodes unless spelled the same")

	got, err = dedupePeersWith(r, nil, "self:1")
	require.NoError(t, err)
	assert.Empty(t, got)

	_, err = dedupePeersWith(r, []string{"no-port"}, "self:1")
	assert.Error(t, err)
}

func TestDedupePeersRejectsTheSentinelItself(t *testing.T) {
	r := fakeNet(map[string][]string{"me.example": {"10.0.0.5"}, "localhost": {"127.0.0.1"}}, "10.0.0.5", "192.168.1.9")

	for name, c := range map[string]struct{ listen, peer string }{
		"same string":                   {"self:1", "self:1"},
		"name of own address":           {"10.0.0.5:53000", "me.example:53000"},
		"address of own name":           {"me.example:53000", "10.0.0.5:53000"},
		"wildcard, own address":         {":53000", "10.0.0.5:53000"},
		"wildcard, other own address":   {"0.0.0.0:53000", "192.168.1.9:53000"},
		"wildcard, loopback":            {":53000", "127.0.0.1:53000"},
		"wildcard, localhost":           {":53000", "localhost:53000"},
		"v6 wildcard, own name":         {"[::]:53000", "me.example:53000"},
		"loopback listen via localhost": {"127.0.0.1:53000", "localhost:53000"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := dedupePeersWith(r, []string{c.peer}, c.listen)
			assert.ErrorContains(t, err, "own --listen")
		})
	}

	for name, c := range map[string]struct{ listen, peer string }{
		"wildcard, other host":   {":53000", "10.0.0.6:53000"},
		"wildcard, other port":   {":53000", "10.0.0.5:53001"},
		"specific, another host": {"10.0.0.5:53000", "10.0.0.6:53000"},
		"specific, other port":   {"10.0.0.5:53000", "me.example:53001"},
	} {
		t.Run("not self: "+name, func(t *testing.T) {
			got, err := dedupePeersWith(r, []string{c.peer}, c.listen)
			require.NoError(t, err)
			assert.Equal(t, []string{c.peer}, got)
		})
	}
}

// --- where the state lives -------------------------------------------------------

func TestResolveStatePath(t *testing.T) {
	p, err := resolveStatePath("", "my master")
	require.NoError(t, err)
	assert.True(t, filepath.IsAbs(p), "the default is made absolute, so the log and a volume mount name the same place")
	assert.Equal(t, "kryptonkv-sentinel-my_master.state", filepath.Base(p))

	p, err = resolveStatePath("rel/state", "m")
	require.NoError(t, err)
	assert.True(t, filepath.IsAbs(p))
	assert.True(t, strings.HasSuffix(p, filepath.Join("rel", "state")))

	p, err = resolveStatePath("/var/lib/kryptonkv/s.state", "m")
	require.NoError(t, err)
	assert.Equal(t, "/var/lib/kryptonkv/s.state", p)

	p, err = resolveStatePath(stateFileOff, "m")
	require.NoError(t, err)
	assert.Empty(t, p)
}

func TestLoadStateFoundTellsFirstStartFromRestart(t *testing.T) {
	dir := t.TempDir()
	s := persistentSentinel(t, dir)
	found, err := s.loadStateFound()
	require.NoError(t, err)
	assert.False(t, found, "nothing saved yet")

	s.mu.Lock()
	require.NoError(t, s.persistLocked())
	s.mu.Unlock()
	again := persistentSentinel(t, dir)
	found, err = again.loadStateFound()
	require.NoError(t, err)
	assert.True(t, found)

	off := &sentinel{}
	found, err = off.loadStateFound()
	require.NoError(t, err)
	assert.False(t, found, "with saving off there is never anything to find")
}

// --- a sentinel that lost its votes ----------------------------------------------

func holdoffSentinel(t *testing.T, until time.Time) *sentinel {
	t.Helper()
	s := persistentSentinel(t, t.TempDir())
	s.voteHoldoffUntil = until
	return s
}

func TestVoteHoldoffRefusesEveryVoteAndRemembersTheEpochs(t *testing.T) {
	s := holdoffSentinel(t, time.Now().Add(time.Hour))

	assert.False(t, s.handleVoteRequest(7, "cand-a"), "it may have voted in epoch 7 before it lost its state")
	assert.False(t, s.handleVoteRequest(9, "cand-b"))
	assert.Empty(t, s.votedFor, "a refusal records nothing")
	assert.EqualValues(t, 0, s.configEpoch)

	// The holdoff ends. The epochs it was asked about stay closed: those are the
	// ones a forgotten vote could belong to.
	s.mu.Lock()
	s.voteHoldoffUntil = time.Now().Add(-time.Second)
	s.mu.Unlock()
	assert.False(t, s.handleVoteRequest(7, "cand-b"))
	assert.False(t, s.handleVoteRequest(9, "cand-a"))
	assert.True(t, s.handleVoteRequest(10, "cand-b"), "a later epoch is open again")
	assert.False(t, s.handleVoteRequest(10, "cand-a"), "and is then held like any other")
}

func TestVoteHoldoffKeepsASentinelOutOfElections(t *testing.T) {
	disableElectionJitter(t)
	s := holdoffSentinel(t, time.Now().Add(time.Hour))
	s.odown = true
	s.quorum = 1
	s.dialRESP = func(addr string) (*respClient, error) { return nil, errors.New("down") }

	s.runElection(context.Background())
	assert.EqualValues(t, 0, s.configEpoch, "no epoch bumped, so no self-vote cast")
	assert.Empty(t, s.votedFor)
	assert.False(t, s.failoverInFlight)

	s.mu.Lock()
	s.voteHoldoffUntil = time.Now().Add(-time.Second)
	s.mu.Unlock()
	s.runElection(context.Background())
	assert.EqualValues(t, 1, s.configEpoch, "once the holdoff is over it stands for election as usual")
}

func TestNoHoldoffMeansVotesAreGrantedAtOnce(t *testing.T) {
	s := persistentSentinel(t, t.TempDir())
	assert.True(t, s.handleVoteRequest(3, "cand"))
}

// --- a promotion that was begun and not recorded ----------------------------------

func masterInfo() string {
	body := "# Replication\r\nrole:master\r\n"
	return "$" + strconv.Itoa(len(body)) + "\r\n" + body + "\r\n"
}

func pendingSentinel(t *testing.T, dir, oldPrimary string, candidate string) *sentinel {
	t.Helper()
	s := &sentinel{
		name: "m", selfID: "self#1", quorum: 1,
		primaryAddr:   oldPrimary,
		knownReplicas: []string{candidate},
		monitored:     newMonitoredSet(oldPrimary, []string{candidate}),
		votedFor:      map[int64]string{},
		statePath:     filepath.Join(dir, "state"),
		dialRESP:      func(addr string) (*respClient, error) { return dialRESPClient(addr, "", "", 200*time.Millisecond) },
	}
	require.NoError(t, s.loadState())
	return s
}

func TestPromotionIntentIsSavedBeforeTheNodeIsPromoted(t *testing.T) {
	disableElectionJitter(t)
	candidate, rec := startRecordingRESPServer(t, nil)
	dir := t.TempDir()
	s := pendingSentinel(t, dir, "127.0.0.1:1", candidate)

	// A state file that cannot be written must stop the promotion, not follow it.
	s.statePath = filepath.Join(dir, "no-such-dir", "state")
	s.runFailover(context.Background(), 4)
	assert.NotContains(t, strings.Join(rec.commands(), "|"), "REPLICAOF NO ONE", "the intent could not be made durable, so nothing was promoted")
	assert.Nil(t, s.pending)
	assert.False(t, s.failoverInFlight)

	// With it writable, the intent is on disk by the time the command is sent: a
	// sentinel that dies right after REPLICAOF NO ONE finds it on restart.
	s.statePath = filepath.Join(dir, "state")
	require.NoError(t, s.recordPromotion(5, "127.0.0.1:1", candidate))
	restarted := pendingSentinel(t, dir, "127.0.0.1:1", candidate)
	require.NotNil(t, restarted.pending)
	assert.Equal(t, pendingPromotion{Epoch: 5, OldPrimary: "127.0.0.1:1", Candidate: candidate}, *restarted.pending)
}

func TestRestartAfterPromotionCompletesTheFailover(t *testing.T) {
	candidate, _ := startRecordingRESPServer(t, map[string]string{"INFO": masterInfo()})
	dir := t.TempDir()
	crashed := pendingSentinel(t, dir, "127.0.0.1:1", candidate)
	require.NoError(t, crashed.recordPromotion(5, "127.0.0.1:1", candidate))
	// ...REPLICAOF NO ONE went out, and the process died before it saved the result.

	restarted := pendingSentinel(t, dir, "127.0.0.1:1", candidate)
	require.NotNil(t, restarted.pending)
	restarted.resolvePendingPromotion(context.Background())

	assert.Equal(t, candidate, restarted.MasterAddr(), "the promoted node is the primary")
	assert.EqualValues(t, 5, restarted.adoptedEpoch)
	assert.Nil(t, restarted.pending)
	assert.Contains(t, restarted.Replicas(), "127.0.0.1:1", "the old primary is a replica to bring back")

	// And the completed state is what is on disk now.
	again := pendingSentinel(t, dir, "127.0.0.1:1", candidate)
	assert.Equal(t, candidate, again.MasterAddr())
	assert.Nil(t, again.pending)
}

func TestPendingPromotionThatNeverTookEffectIsDropped(t *testing.T) {
	candidate, _ := startRecordingRESPServer(t, map[string]string{"INFO": candidateInfoReply(true, -1)}) // still a replica
	dir := t.TempDir()
	s := pendingSentinel(t, dir, "127.0.0.1:1", candidate)
	require.NoError(t, s.recordPromotion(5, "127.0.0.1:1", candidate))

	s.resolvePendingPromotion(context.Background())
	assert.Nil(t, s.pending)
	assert.Equal(t, "127.0.0.1:1", s.MasterAddr(), "nothing was promoted, so nothing changes")
	assert.Nil(t, pendingSentinel(t, dir, "127.0.0.1:1", candidate).pending, "and the record is gone from disk")
}

func TestPendingPromotionWaitsWhileTheCandidateIsUnreachable(t *testing.T) {
	s := pendingSentinel(t, t.TempDir(), "127.0.0.1:1", "127.0.0.1:2")
	require.NoError(t, s.recordPromotion(5, "127.0.0.1:1", "127.0.0.1:2"))

	s.resolvePendingPromotion(context.Background())
	assert.NotNil(t, s.pending, "no answer decides nothing; it is asked again next tick")
	assert.Equal(t, "127.0.0.1:1", s.MasterAddr())
}

func TestPendingPromotionIsDroppedOnceSuperseded(t *testing.T) {
	candidate, rec := startRecordingRESPServer(t, map[string]string{"INFO": masterInfo()})
	s := pendingSentinel(t, t.TempDir(), "127.0.0.1:1", candidate)
	require.NoError(t, s.recordPromotion(5, "127.0.0.1:1", candidate))

	s.applyAnnounce(6, candidate) // another sentinel's failover, for the same node or not
	assert.Nil(t, s.pending)

	require.NoError(t, s.recordPromotion(7, candidate, "127.0.0.1:1"))
	s.mu.Lock()
	s.adoptedEpoch = 9
	s.mu.Unlock()
	s.resolvePendingPromotion(context.Background())
	assert.Nil(t, s.pending, "a record the sentinel has moved past is dropped without asking anyone")
	assert.Empty(t, rec.commands(), "not even contacted")
}

func TestLoadStateDropsAPendingPromotionItCannotTrust(t *testing.T) {
	dir := t.TempDir()
	s := pendingSentinel(t, dir, "a:1", "b:1")
	s.mu.Lock()
	s.pending = &pendingPromotion{Epoch: 3, OldPrimary: "a:1", Candidate: "elsewhere:9"}
	require.NoError(t, s.persistLocked())
	s.mu.Unlock()

	assert.Nil(t, pendingSentinel(t, dir, "a:1", "b:1").pending, "a candidate this sentinel does not monitor is not acted on")

	data, err := os.ReadFile(filepath.Join(dir, "state"))
	require.NoError(t, err)
	assert.Contains(t, string(data), "pending_promotion")
}

/*
 * kryptonkvsentinelv1s
 */
// --- failover candidates must be synced replicas ------------------

func candidateSentinel() *sentinel {
	return &sentinel{
		name:     "m",
		dialRESP: func(addr string) (*respClient, error) { return dialRESPClient(addr, "", "", 0) },
	}
}

func replicaServing(t *testing.T, info string) string {
	t.Helper()
	addr, _ := startRecordingRESPServer(t, map[string]string{"INFO": info})
	return addr
}

func TestParseReplicationInfoSyncFields(t *testing.T) {
	ri := parseReplicationInfo("role:slave\r\nmaster_initial_sync_done:1\r\nmaster_link_down_since_seconds:42\r\n")
	assert.True(t, ri.initialSyncDone)
	assert.EqualValues(t, 42, ri.linkDownSeconds)

	ri = parseReplicationInfo("role:slave\r\n") // an older server that does not report them
	assert.False(t, ri.initialSyncDone, "absent must count as not synced")
	assert.EqualValues(t, -1, ri.linkDownSeconds)
}

func TestPickCandidateRefusesReplicaThatNeverSynced(t *testing.T) {
	fresh := replicaServing(t, candidateInfoReply(false, 3))
	_, ok := candidateSentinel().pickCandidate(testCriteria, []string{fresh}, nil)
	assert.False(t, ok, "an unsynced replica would publish an empty dataset as the primary")
}

func TestPickCandidateRefusesNodeThatIsNotAReplica(t *testing.T) {
	addr := replicaServing(t, infoReply("master"))
	_, ok := candidateSentinel().pickCandidate(testCriteria, []string{addr}, nil)
	assert.False(t, ok)
}

func TestPickCandidateRefusesWhenInfoUnavailable(t *testing.T) {
	addr, _ := startRecordingRESPServer(t, map[string]string{"INFO": "-ERR nope\r\n"})
	_, ok := candidateSentinel().pickCandidate(testCriteria, []string{addr}, nil)
	assert.False(t, ok)
}

func TestPickCandidateSkipsUnsyncedPriorityEntry(t *testing.T) {
	unsynced := replicaServing(t, candidateInfoReply(false, 1))
	synced := replicaServing(t, candidateInfoReply(true, 5))
	got, ok := candidateSentinel().pickCandidate(testCriteria, []string{unsynced, synced}, []string{unsynced})
	require.True(t, ok)
	assert.Equal(t, synced, got, "--replica-priority must not put an unsynced replica first")
}

func TestPickCandidateKeepsPriorityOrderAmongEligible(t *testing.T) {
	stale := replicaServing(t, candidateInfoReply(true, 600))
	fresh := replicaServing(t, candidateInfoReply(true, 1))
	got, ok := candidateSentinel().pickCandidate(testCriteria, []string{fresh, stale}, []string{stale})
	require.True(t, ok)
	assert.Equal(t, stale, got, "the operator's priority list still decides among eligible replicas")
}

func TestPickCandidatePrefersMostRecentlySynced(t *testing.T) {
	stale := replicaServing(t, candidateInfoReply(true, 600))
	fresh := replicaServing(t, candidateInfoReply(true, 2))
	up := replicaServing(t, candidateInfoReply(true, -1))

	got, ok := candidateSentinel().pickCandidate(testCriteria, []string{stale, fresh}, nil)
	require.True(t, ok)
	assert.Equal(t, fresh, got)

	got, ok = candidateSentinel().pickCandidate(testCriteria, []string{stale, fresh, up}, nil)
	require.True(t, ok)
	assert.Equal(t, up, got, "a replica whose link is still up is the freshest")
}

// --- only a fresh replica of the failed primary is promoted ---

func TestPickCandidateRefusesAReplicaOfAnotherMaster(t *testing.T) {
	unrelated := replicaServing(t, candidateInfoReplyFrom("203.0.113.9:6379", true, -1))
	_, ok := candidateSentinel().pickCandidate(testCriteria, []string{unrelated}, nil)
	assert.False(t, ok, "promoting it would publish some other master's data as this one's")

	_, ok = candidateSentinel().pickCandidate(testCriteria, nil, []string{unrelated})
	assert.False(t, ok, "--replica-priority does not override it")
}

func TestPickCandidateRefusesAReplicaDetachedLongBeforeThePrimaryFailed(t *testing.T) {
	tenDays := replicaServing(t, candidateInfoReply(true, 10*24*3600))
	recent := replicaServing(t, candidateInfoReply(true, 20))
	want := candidateCriteria{oldPrimary: testOldPrimary, maxLinkDown: 35 * time.Second}

	_, ok := candidateSentinel().pickCandidate(want, []string{tenDays}, nil)
	assert.False(t, ok, "the only reachable replica, but its data is ten days old")

	got, ok := candidateSentinel().pickCandidate(want, []string{tenDays, recent}, []string{tenDays})
	require.True(t, ok)
	assert.Equal(t, recent, got)
}

func TestCandidateLinkDownBoundFollowsThePrimarysFailure(t *testing.T) {
	s := &sentinel{downAfter: 3, pingInterval: time.Second}
	assert.Equal(t, 30*time.Second, s.maxCandidateLinkDownLocked(), "ten down-after periods")

	s.consecutiveFailures, s.failingSince = 4, time.Now().Add(-time.Minute)
	assert.InDelta(t, 90, s.maxCandidateLinkDownLocked().Seconds(), 1, "plus as long as the primary has been failing")

	assert.Equal(t, 10*time.Second, (&sentinel{}).maxCandidateLinkDownLocked(), "a sentinel built without settings still has a bound")
}

func TestFailoverDoesNotPromoteAnUnrelatedReplica(t *testing.T) {
	addr, rec := startRecordingRESPServer(t, map[string]string{"INFO": candidateInfoReplyFrom("203.0.113.9:6379", true, -1)})
	s := &sentinel{
		name: "m", primaryAddr: testOldPrimary, knownReplicas: []string{addr},
		monitored: newMonitoredSet(testOldPrimary, []string{addr}), dialRESP: liveDial,
	}
	s.runFailover(context.Background(), 1)
	assert.NotContains(t, rec.commands(), "REPLICAOF NO ONE")
	assert.Equal(t, testOldPrimary, s.MasterAddr())
}

// A node that reports a link-down time of 9223372037 seconds or more made the bound's Duration wrap
// negative, so the check passed and the stalest replica counted as fresh.
func TestAHugeReportedLinkDownTimeIsNotFresh(t *testing.T) {
	for _, down := range []int{9223372037, 1 << 62, math.MaxInt64} {
		huge := replicaServing(t, candidateInfoReply(true, down))
		want := candidateCriteria{oldPrimary: testOldPrimary, maxLinkDown: 35 * time.Second}
		_, ok := candidateSentinel().pickCandidate(want, []string{huge}, nil)
		assert.False(t, ok, "%d seconds is not fresh", down)
	}

	// The relative form: a huge figure beside a recent one must not push the limit around.
	huge := replicaServing(t, candidateInfoReply(true, math.MaxInt64))
	recent := replicaServing(t, candidateInfoReply(true, 600))
	want := candidateCriteria{oldPrimary: testOldPrimary, relativeSlack: 30 * time.Second}
	got, ok := candidateSentinel().pickCandidate(want, []string{huge, recent}, []string{huge})
	require.True(t, ok)
	assert.Equal(t, recent, got)

	// Alone, relative to nothing but itself, it is the freshest there is and may be chosen: the bound
	// only compares reports with each other.
	_, ok = candidateSentinel().pickCandidate(want, []string{huge}, nil)
	assert.True(t, ok)
}

/*
 * security tests
 */
func TestValidateNodeAddr(t *testing.T) {
	good := []string{"127.0.0.1:6379", "cache-1.internal:6379", "[::1]:6379", "host:65535"}
	for _, a := range good {
		assert.NoError(t, validateNodeAddr(a), a)
	}
	bad := []string{
		"", "nocolon", ":6379", "host:", "host:0", "host:65536", "host:-1", "host:http",
		"evil\r\nSHUTDOWN:6379", "ev il:6379", "host\x00:6379", "host\t:6379",
	}
	for _, a := range bad {
		assert.Error(t, validateNodeAddr(a), "%q", a)
	}
}

func TestValidateEpoch(t *testing.T) {
	assert.NoError(t, validateEpoch(0, 0))
	assert.NoError(t, validateEpoch(5, 5))
	assert.NoError(t, validateEpoch(3, 5), "an older epoch is stale, not invalid — applyAnnounce ignores it")
	assert.NoError(t, validateEpoch(5+maxEpochJump, 5))
	assert.Error(t, validateEpoch(5+maxEpochJump+1, 5))
	assert.Error(t, validateEpoch(math.MaxInt64, 0))
	assert.Error(t, validateEpoch(-1, 0))
}

func TestSplitAddrListRejectsControlCharacters(t *testing.T) {
	_, err := splitAddrList("10.0.0.1:6379,evil\r\nSHUTDOWN:6379", "--monitor-replicas")
	assert.Error(t, err)
}

// masterInfoReply is an INFO reply naming role as the node's replication role.
func infoReply(role string) string {
	body := "# Replication\r\nrole:" + role + "\r\n"
	return "$" + strconv.Itoa(len(body)) + "\r\n" + body + "\r\n"
}

// announceFixture is a sentinel monitoring primaryAddr plus one real replica
// (a fake RESP server answering INFO with replicaRole), behind a real gRPC
// listener, and a client dialed to it.
type announceFixture struct {
	s           *sentinel
	client      kryptonkvsentinelv1.SentinelClient
	replicaAddr string
}

func newAnnounceFixture(t *testing.T, replicaRole string) *announceFixture {
	t.Helper()
	replicaAddr, _ := startRecordingRESPServer(t, map[string]string{"INFO": infoReply(replicaRole)})
	s := &sentinel{
		name:          "mytest",
		primaryAddr:   "10.0.0.1:6379",
		knownReplicas: []string{replicaAddr},
		monitored:     newMonitoredSet("10.0.0.1:6379", []string{replicaAddr}),
		configEpoch:   2,
		dialRESP:      func(addr string) (*respClient, error) { return dialRESPClient(addr, "", "", time.Second) },
	}
	client, err := dialPeerForTest(startSentinelGRPCServer(t, s))
	require.NoError(t, err)
	return &announceFixture{s: s, client: client, replicaAddr: replicaAddr}
}

func (f *announceFixture) announce(name string, epoch int64, addr string) error {
	_, err := f.client.Announce(context.Background(), &kryptonkvsentinelv1.AnnounceRequest{
		MonitorName: name, Epoch: epoch, NewPrimaryAddr: addr, CandidateId: "winner#1",
	})
	return err
}

func TestAnnounceRejectsForgedInput(t *testing.T) {
	f := newAnnounceFixture(t, "master")

	cases := []struct {
		name  string
		mon   string
		epoch int64
		addr  string
		code  codes.Code
	}{
		{"wrong monitor name", "other", 3, f.replicaAddr, codes.NotFound},
		{"empty monitor name", "", 3, f.replicaAddr, codes.NotFound},
		{"attacker address", "mytest", 3, "203.0.113.9:6379", codes.InvalidArgument},
		{"CRLF injection in address", "mytest", 3, "10.0.0.1:6379\r\nSHUTDOWN", codes.InvalidArgument},
		{"huge epoch", "mytest", math.MaxInt64, f.replicaAddr, codes.InvalidArgument},
		{"negative epoch", "mytest", -5, f.replicaAddr, codes.InvalidArgument},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := f.announce(tc.mon, tc.epoch, tc.addr)
			require.Error(t, err)
			assert.Equal(t, tc.code, status.Code(err), err.Error())
		})
	}

	assert.Equal(t, "10.0.0.1:6379", f.s.MasterAddr(), "no forged Announce may change the primary")
	f.s.mu.Lock()
	defer f.s.mu.Unlock()
	assert.EqualValues(t, 2, f.s.configEpoch, "no forged Announce may move the epoch")
}

func TestAnnounceRefusesNodeThatIsNotAMaster(t *testing.T) {
	f := newAnnounceFixture(t, "slave")

	err := f.announce("mytest", 3, f.replicaAddr)
	require.Error(t, err)
	assert.Equal(t, codes.FailedPrecondition, status.Code(err))
	assert.Equal(t, "10.0.0.1:6379", f.s.MasterAddr())
}

func TestAnnounceRefusesUnreachableNode(t *testing.T) {
	f := newAnnounceFixture(t, "master")
	// A monitored address nothing is listening on.
	f.s.monitored["127.0.0.1:1"] = struct{}{}

	err := f.announce("mytest", 3, "127.0.0.1:1")
	require.Error(t, err)
	assert.Equal(t, codes.FailedPrecondition, status.Code(err))
	assert.Equal(t, "10.0.0.1:6379", f.s.MasterAddr())
}

func TestAnnounceAcceptsLegitimatePromotion(t *testing.T) {
	f := newAnnounceFixture(t, "master")

	require.NoError(t, f.announce("mytest", 3, f.replicaAddr))
	assert.Equal(t, f.replicaAddr, f.s.MasterAddr())
	f.s.mu.Lock()
	defer f.s.mu.Unlock()
	assert.EqualValues(t, 3, f.s.configEpoch)
}

func TestRequestVoteRejectsForgedInput(t *testing.T) {
	f := newAnnounceFixture(t, "master")
	vote := func(name string, epoch int64, candidate string) error {
		_, err := f.client.RequestVote(context.Background(), &kryptonkvsentinelv1.RequestVoteRequest{
			MonitorName: name, Epoch: epoch, CandidateId: candidate,
		})
		return err
	}

	assert.Equal(t, codes.NotFound, status.Code(vote("other", 3, "cand")))
	assert.Equal(t, codes.InvalidArgument, status.Code(vote("mytest", math.MaxInt64, "cand")))
	assert.Equal(t, codes.InvalidArgument, status.Code(vote("mytest", 3, "")))
	assert.Equal(t, codes.InvalidArgument, status.Code(vote("mytest", 3, strings.Repeat("x", maxCandidateIDLen+1))))
	assert.Equal(t, codes.InvalidArgument, status.Code(vote("mytest", 3, "bad\nid")))
	assert.NoError(t, vote("mytest", 3, "cand"))

	f.s.mu.Lock()
	defer f.s.mu.Unlock()
	assert.Len(t, f.s.votedFor, 1, "only the one valid request may be recorded")
}

func TestGetMasterAddrAndReplicasCheckMonitorName(t *testing.T) {
	f := newAnnounceFixture(t, "master")

	_, err := f.client.GetMasterAddr(context.Background(), &kryptonkvsentinelv1.GetMasterAddrRequest{MonitorName: "other"})
	assert.Equal(t, codes.NotFound, status.Code(err))
	_, err = f.client.GetReplicas(context.Background(), &kryptonkvsentinelv1.GetReplicasRequest{MonitorName: "other"})
	assert.Equal(t, codes.NotFound, status.Code(err))

	resp, err := f.client.GetMasterAddr(context.Background(), &kryptonkvsentinelv1.GetMasterAddrRequest{MonitorName: "mytest"})
	require.NoError(t, err)
	assert.Equal(t, "10.0.0.1:6379", resp.GetAddr())
}

// startAuthedSentinel serves s behind authOption(password, ""), and returns a
// plain client plus one that presents password.
func startAuthedSentinel(t *testing.T, s *sentinel, password string) (plain, authed kryptonkvsentinelv1.SentinelClient) {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	srv := grpc.NewServer(authOption(password, "", nil))
	kryptonkvsentinelv1.RegisterSentinelServer(srv, &sentinelServer{s: s})
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)

	dial := func(opts ...grpc.DialOption) kryptonkvsentinelv1.SentinelClient {
		conn, err := grpc.NewClient(lis.Addr().String(), append([]grpc.DialOption{grpc.WithTransportCredentials(insecure.NewCredentials())}, opts...)...)
		require.NoError(t, err)
		t.Cleanup(func() { _ = conn.Close() })
		return kryptonkvsentinelv1.NewSentinelClient(conn)
	}
	return dial(), dial(grpc.WithPerRPCCredentials(peerPasswordCreds{password: password}))
}

func TestPeerPasswordGatesElectionRPCs(t *testing.T) {
	s := &sentinel{name: "mytest", primaryAddr: "10.0.0.1:6379", monitored: newMonitoredSet("10.0.0.1:6379", nil)}
	plain, authed := startAuthedSentinel(t, s, "s3cret")
	ctx := context.Background()

	_, err := plain.RequestVote(ctx, &kryptonkvsentinelv1.RequestVoteRequest{MonitorName: "mytest", Epoch: 1, CandidateId: "c"})
	assert.Equal(t, codes.Unauthenticated, status.Code(err))
	_, err = plain.Announce(ctx, &kryptonkvsentinelv1.AnnounceRequest{MonitorName: "mytest", Epoch: 1, NewPrimaryAddr: "10.0.0.1:6379"})
	assert.Equal(t, codes.Unauthenticated, status.Code(err))
	_, err = plain.IsMasterDownByAddr(ctx, &kryptonkvsentinelv1.IsMasterDownByAddrRequest{Addr: "10.0.0.1:6379"})
	assert.Equal(t, codes.Unauthenticated, status.Code(err))

	_, err = authed.RequestVote(ctx, &kryptonkvsentinelv1.RequestVoteRequest{MonitorName: "mytest", Epoch: 1, CandidateId: "c"})
	assert.NoError(t, err)
	_, err = authed.IsMasterDownByAddr(ctx, &kryptonkvsentinelv1.IsMasterDownByAddrRequest{MonitorName: "mytest", Addr: "10.0.0.1:6379"})
	assert.NoError(t, err)

	// Client-facing discovery stays open.
	_, err = plain.GetMasterAddr(ctx, &kryptonkvsentinelv1.GetMasterAddrRequest{MonitorName: "mytest"})
	assert.NoError(t, err)

	s.mu.Lock()
	defer s.mu.Unlock()
	assert.Len(t, s.votedFor, 1, "the unauthenticated vote must not have been recorded")
}

func TestPeerAuthDisabledWhenPasswordEmpty(t *testing.T) {
	s := &sentinel{name: "mytest", primaryAddr: "10.0.0.1:6379"}
	plain, _ := startAuthedSentinel(t, s, "")
	_, err := plain.RequestVote(context.Background(), &kryptonkvsentinelv1.RequestVoteRequest{MonitorName: "mytest", Epoch: 1, CandidateId: "c"})
	assert.NoError(t, err)
}

// An argument containing CR/LF must reach the server as one bulk string, not
// as extra commands — the REPLICAOF injection the audit found.
func TestReplicaOfCannotInjectCommands(t *testing.T) {
	addr, rec := startRecordingRESPServer(t, nil)
	c, err := dialRESPClient(addr, "", "", time.Second)
	require.NoError(t, err)
	defer func() { _ = c.Close() }()

	require.NoError(t, c.ReplicaOf("evil\r\nSHUTDOWN\r\n", "6379"))

	got := rec.commands()
	require.Len(t, got, 1, "exactly one command may reach the server")
	assert.Equal(t, "REPLICAOF evil\r\nSHUTDOWN\r\n 6379", got[0])
}

func TestAuthPasswordWithSpacesStaysOneArgument(t *testing.T) {
	addr, rec := startRecordingRESPServer(t, nil)
	c, err := dialRESPClient(addr, "user", "pass word\r\nPING", time.Second)
	require.NoError(t, err)
	_ = c.Close()

	got := rec.commands()
	require.Len(t, got, 1)
	assert.Equal(t, "AUTH user pass word\r\nPING", got[0])
}

func TestEncodeCommand(t *testing.T) {
	assert.Equal(t, "*3\r\n$9\r\nREPLICAOF\r\n$2\r\nNO\r\n$3\r\nONE\r\n", string(encodeCommand("REPLICAOF", "NO", "ONE")))
	assert.Equal(t, "*1\r\n$4\r\na\r\nb\r\n", string(encodeCommand("a\r\nb")))
}

func TestIsLoopbackListenAddr(t *testing.T) {
	for _, a := range []string{"127.0.0.1:53000", "[::1]:53000", "localhost:53000"} {
		assert.True(t, isLoopbackListenAddr(a), a)
	}
	for _, a := range []string{":53000", "0.0.0.0:53000", "[::]:53000", "10.0.0.5:53000", "example.com:53000", "garbage"} {
		assert.False(t, isLoopbackListenAddr(a), a)
	}
}

// --- an Announce at the adopted epoch cannot flip the primary back ---

func TestAnAnnounceAtTheAdoptedEpochCannotNameADifferentPrimary(t *testing.T) {
	s := &sentinel{primaryAddr: "a:1", knownReplicas: []string{"b:1"}, monitored: newMonitoredSet("a:1", []string{"b:1"})}
	s.applyAnnounce(5, "b:1")
	require.Equal(t, "b:1", s.MasterAddr())

	s.applyAnnounce(5, "a:1") // the epoch-5 failover is settled; this is not a repeat of it
	assert.Equal(t, "b:1", s.MasterAddr(), "the old primary must not be put back at the same epoch")
	assert.Error(t, s.validateAnnounce(5, "a:1"))

	s.applyAnnounce(5, "b:1") // a genuine repeat is harmless
	assert.Equal(t, "b:1", s.MasterAddr())
	assert.NoError(t, s.validateAnnounce(5, "b:1"))

	assert.NoError(t, s.validateAnnounce(6, "a:1"), "a newer failover may name anyone it monitors")
}

func TestAnAnnounceAtTheAdoptedEpochIsRefusedOverGRPCWithoutDialingTheNode(t *testing.T) {
	oldPrimary, oldRec := startRecordingRESPServer(t, map[string]string{"INFO": replInfoReply("master", "", "")})
	newPrimary, _ := startRecordingRESPServer(t, map[string]string{"INFO": replInfoReply("master", "", "")})
	s := &sentinel{
		name: "m", primaryAddr: oldPrimary, knownReplicas: []string{newPrimary},
		monitored: newMonitoredSet(oldPrimary, []string{newPrimary}),
		dialRESP:  liveDial,
	}
	s.applyAnnounce(5, newPrimary)
	client, err := dialPeerForTest(startSentinelGRPCServer(t, s))
	require.NoError(t, err)

	// The review's case: the old primary is back and reports role:master.
	_, err = client.Announce(context.Background(), &kryptonkvsentinelv1.AnnounceRequest{MonitorName: "m", Epoch: 5, NewPrimaryAddr: oldPrimary, CandidateId: "winner#1"})
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
	assert.Equal(t, newPrimary, s.MasterAddr())
	assert.Empty(t, oldRec.commands(), "refused before checkPrimaryRole dialled it")
}

// --- R7-L28: an Announce says who won, and cannot contradict a vote this sentinel cast -----

func TestAnnounceMustNameTheCandidateAndCannotContradictAVoteCast(t *testing.T) {
	f := newAnnounceFixture(t, "master")
	f.s.mu.Lock()
	f.s.selfID, f.s.votedFor = "self#1", map[int64]string{}
	f.s.mu.Unlock()
	call := func(epoch int64, candidate string) error {
		_, err := f.client.Announce(context.Background(), &kryptonkvsentinelv1.AnnounceRequest{
			MonitorName: "mytest", Epoch: epoch, NewPrimaryAddr: f.replicaAddr, CandidateId: candidate,
		})
		return err
	}

	assert.Equal(t, codes.InvalidArgument, status.Code(call(3, "")), "who won is required")
	assert.Equal(t, codes.InvalidArgument, status.Code(call(3, "bad id")), "and is validated like a vote's")

	// This sentinel voted for A at epoch 5. An Announce for epoch 5 from B cannot be the winner's.
	require.True(t, f.s.handleVoteRequest(5, "candidate-A"))
	assert.Equal(t, codes.InvalidArgument, status.Code(call(5, "candidate-B")), "the vote cast is the one the announcement must agree with")
	assert.NoError(t, call(5, "candidate-A"), "the candidate it voted for is who it hears the result from")
	assert.Equal(t, f.replicaAddr, f.s.MasterAddr())

	// At an epoch it did not vote in there is nothing to compare against.
	assert.NoError(t, call(9, "whoever"))
}

// --- an Announce does not make the sentinel dial a node as often as the caller likes ---

// Announce(adoptedEpoch, the primary) was let through as a repeat and then checked by dialling the primary, with
// the monitor credentials, each time: 1,000 Announces were 1,000 dials.
func TestARepeatedAnnounceIsAnsweredFromStateAndDoesNotDialOrApplyAgain(t *testing.T) {
	primary, rec := startRecordingRESPServer(t, map[string]string{"INFO": replInfoReply("master", "", "")})
	other, _ := startRecordingRESPServer(t, map[string]string{"INFO": replInfoReply("master", "", "")})
	s := &sentinel{
		name: "m", primaryAddr: other, knownReplicas: []string{primary}, downAfter: 5,
		monitored: newMonitoredSet(other, []string{primary}), dialRESP: liveDial,
	}
	s.applyAnnounce(5, primary)
	require.Equal(t, primary, s.MasterAddr())
	s.mu.Lock()
	s.consecutiveFailures = 3 // as if the new primary had started to miss pings
	s.mu.Unlock()

	client, err := dialPeerForTest(startSentinelGRPCServer(t, s))
	require.NoError(t, err)
	for range 200 {
		_, err = client.Announce(context.Background(), &kryptonkvsentinelv1.AnnounceRequest{MonitorName: "m", Epoch: 5, NewPrimaryAddr: primary, CandidateId: "winner#1"})
		require.NoError(t, err, "a genuine repeat is still accepted")
	}
	assert.Empty(t, rec.commands(), "answered from the adopted state: the node was never dialled")
	s.mu.Lock()
	defer s.mu.Unlock()
	assert.Equal(t, 3, s.consecutiveFailures, "and a repeat does not clear the failure streak")
}

func TestAnnouncesThatNeedTheNodeCheckedAreLimitedInRate(t *testing.T) {
	// Not a master, so each Announce fails after its dial and changes nothing: the same one can be sent again.
	replica, rec := startRecordingRESPServer(t, map[string]string{"INFO": replInfoReply("slave", "127.0.0.1", "1")})
	s := &sentinel{
		name: "m", primaryAddr: "10.0.0.1:6379", knownReplicas: []string{replica},
		monitored: newMonitoredSet("10.0.0.1:6379", []string{replica}), dialRESP: liveDial,
	}
	client, err := dialPeerForTest(startSentinelGRPCServer(t, s))
	require.NoError(t, err)

	var refused, checked int
	for range 100 {
		_, err = client.Announce(context.Background(), &kryptonkvsentinelv1.AnnounceRequest{MonitorName: "m", Epoch: 1, NewPrimaryAddr: replica, CandidateId: "winner#1"})
		switch status.Code(err) {
		case codes.ResourceExhausted:
			refused++
		case codes.FailedPrecondition:
			checked++
		default:
			t.Fatalf("unexpected: %v", err)
		}
	}
	assert.Equal(t, announceDialBurst, checked, "the burst is let through")
	assert.Equal(t, 100-announceDialBurst, refused)
	assert.Len(t, rec.commands(), announceDialBurst, "and only those dialled the node")

	// It refills with time.
	s.mu.Lock()
	s.announceDialAt = s.announceDialAt.Add(-3 * announceDialEvery)
	s.mu.Unlock()
	assert.True(t, s.allowAnnounceDial())
	assert.True(t, s.allowAnnounceDial())
	assert.True(t, s.allowAnnounceDial())
	assert.False(t, s.allowAnnounceDial())
}

/*
 * e2e tests
 */
// --- building and driving real kryptonkv-server subprocesses ---

var (
	kryptonkvServerBinaryOnce sync.Once
	kryptonkvServerBinaryPath string
	kryptonkvServerBinaryErr  error
)

// buildKryptonkvServerBinary builds the real kryptonkv-server binary once per
// test run (not once per test) — every e2e test in this file shares it.
func buildKryptonkvServerBinary(t *testing.T) string {
	t.Helper()
	kryptonkvServerBinaryOnce.Do(func() {
		dir, err := os.MkdirTemp("", "kryptonkv-server-bin-*")
		if err != nil {
			kryptonkvServerBinaryErr = err
			return
		}
		path := filepath.Join(dir, "kryptonkv-server")
		cmd := exec.Command("go", "build", "-o", path, "github.com/fluxodesign/krypton-v/cmd/kryptonkv-server")
		if out, err := cmd.CombinedOutput(); err != nil {
			kryptonkvServerBinaryErr = fmt.Errorf("building kryptonkv-server: %w: %s", err, out)
			return
		}
		kryptonkvServerBinaryPath = path
	})
	require.NoError(t, kryptonkvServerBinaryErr)
	return kryptonkvServerBinaryPath
}

// cacheServerProc is one real, running kryptonkv-server subprocess.
type cacheServerProc struct {
	cmd  *exec.Cmd
	addr string // RESP listen address, discovered from its own startup log
}

var listenLineRe = regexp.MustCompile(`\(cache store, plain-text\) listening on (\S+)`)

// startCacheServer starts a real kryptonkv-server subprocess with its own
// isolated store/key directories (so concurrent instances never contend
// for the same badger lock) and an OS-assigned RESP port, discovered by
// scanning its own startup log line — --cachestore-listen=127.0.0.1:0
// can't be learned any other way from outside the process.
func startCacheServer(t *testing.T, binPath string, extraArgs ...string) *cacheServerProc {
	t.Helper()
	return startCacheServerInDir(t, binPath, t.TempDir(), extraArgs...)
}

// startCacheServerInDir is startCacheServer but with an explicit, caller-
// owned store directory instead of always allocating a fresh one — needed
// to later restart "the same" primary identity, reusing its persisted
// data, rather than getting an unrelated empty store back.
func startCacheServerInDir(t *testing.T, binPath, storeDir string, extraArgs ...string) *cacheServerProc {
	t.Helper()
	return startCacheServerWithListen(t, binPath, storeDir, "127.0.0.1:0", extraArgs...)
}

// startCacheServerOnAddr restarts a cache-server on a specific, fixed
// host:port rather than an OS-assigned one — used to bring "the same"
// primary back on the exact address sentinels and replicas already know it
// by, simulating a real process restart rather than a differently-addressed
// replacement.
func startCacheServerOnAddr(t *testing.T, binPath, storeDir, host, port string, extraArgs ...string) *cacheServerProc {
	t.Helper()
	return startCacheServerWithListen(t, binPath, storeDir, net.JoinHostPort(host, port), extraArgs...)
}

func startCacheServerWithListen(t *testing.T, binPath, storeDir, listenAddr string, extraArgs ...string) *cacheServerProc {
	t.Helper()
	args := append([]string{
		"--cachestore-listen=" + listenAddr,
		"--listen=127.0.0.1:0",
		"--store-path=" + filepath.Join(storeDir, "store"),
		"--key-path=" + filepath.Join(storeDir, "keys"),
		"--save-interval=1h",
	}, extraArgs...)

	cmd := exec.Command(binPath, args...)
	stdout, err := cmd.StdoutPipe()
	require.NoError(t, err)
	cmd.Stderr = cmd.Stdout // log.Printf's default output; capture both in one stream
	require.NoError(t, cmd.Start())

	addrCh := make(chan string, 1)
	go func() {
		scanner := bufio.NewScanner(stdout)
		for scanner.Scan() {
			if m := listenLineRe.FindStringSubmatch(scanner.Text()); m != nil {
				addrCh <- m[1]
			}
			// Keep draining after the match too, so the process's stdout
			// pipe never fills up and blocks it.
		}
	}()

	var addr string
	select {
	case addr = <-addrCh:
	case <-time.After(5 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatalf("kryptonkv-server never logged its listen address")
	}

	return &cacheServerProc{cmd: cmd, addr: addr}
}

func (p *cacheServerProc) kill(t *testing.T) {
	t.Helper()
	_ = p.cmd.Process.Kill()
	_ = p.cmd.Wait()
}

// --- driving real, in-process sentinel instances ---

// e2eSentinel is one fully-running sentinel: real *sentinel state, real
// monitor loop goroutine, real gRPC server on a real listener.
type e2eSentinel struct {
	s           *sentinel
	addr        string
	grpcServer  *grpc.Server
	cancel      context.CancelFunc
	monitorDone chan struct{}
}

// stop tears this sentinel down and, critically, waits for its monitor
// loop goroutine to actually exit before returning — not just signals it
// to via cancel(). runMonitorLoop only checks ctx.Done() between ticks, so
// a tick already in progress (which can itself sleep up to
// electionJitterMax inside runElection, or block on a dial) can keep the
// goroutine alive well after cancel() returns. Racing a package-level test
// var (electionJitterMax) is exactly the kind of bug a leaked goroutine
// like that causes if a later test mutates it before this one's goroutine
// has actually finished reading it.
func (e *e2eSentinel) stop() {
	e.cancel()
	e.grpcServer.Stop()
	<-e.monitorDone
}

// startSentinelFleet builds n sentinels that all monitor the same primary
// and know about each other and the same static replica list — mirrors
// what n real `kryptonkv-sentinel` processes configured identically (bar
// --listen) would converge on, without needing to spawn n more
// subprocesses: this binary's own main.go is a thin, already-tested
// (Phase 4) wrapper around exactly this code.
func startSentinelFleet(t *testing.T, n int, monitorAddr string, replicas []string, quorum, downAfter int, pingInterval time.Duration) []*e2eSentinel {
	t.Helper()
	return startSentinelFleetCustom(t, n, monitorAddr, replicas, quorum, downAfter, pingInterval, nil)
}

// startSentinelFleetCustom is startSentinelFleet with an optional hook run
// on each sentinel's *sentinel struct before its monitor loop starts —
// e.g. to rig one instance's dialRESP to simulate a network partition.
// Customizing it this way (before the goroutine starts) rather than
// mutating a running sentinel's fields afterward avoids racing the
// monitor loop's own unsynchronized reads of them (dialRESP/dialPeer are
// set once at construction and never mutated afterward in real production
// code — main.go builds the whole struct before starting anything).
func startSentinelFleetCustom(t *testing.T, n int, monitorAddr string, replicas []string, quorum, downAfter int, pingInterval time.Duration, customize func(i int, s *sentinel)) []*e2eSentinel {
	t.Helper()

	listeners := make([]net.Listener, n)
	addrs := make([]string, n)
	for i := range n {
		lis, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		listeners[i] = lis
		addrs[i] = lis.Addr().String()
	}

	fleet := make([]*e2eSentinel, n)
	for i := range n {
		peers := make([]string, 0, n-1)
		for j := range n {
			if j != i {
				peers = append(peers, addrs[j])
			}
		}

		s := &sentinel{
			name:          "e2e",
			quorum:        quorum,
			selfID:        addrs[i],
			downAfter:     downAfter,
			primaryAddr:   monitorAddr,
			knownReplicas: append([]string(nil), replicas...),
			monitored:     newMonitoredSet(monitorAddr, replicas),
			peers:         peers,
			votedFor:      make(map[int64]string),
			dialRESP:      func(addr string) (*respClient, error) { return dialRESPClient(addr, "", "", 500*time.Millisecond) },
			dialPeer:      dialPeerForTest,
		}
		if customize != nil {
			customize(i, s)
		}

		grpcServer := grpc.NewServer()
		kryptonkvsentinelv1.RegisterSentinelServer(grpcServer, &sentinelServer{s: s})

		ctx, cancel := context.WithCancel(context.Background())
		monitorDone := make(chan struct{})
		go func() {
			defer close(monitorDone)
			runMonitorLoop(ctx, s, pingInterval)
		}()
		go func(lis net.Listener) { _ = grpcServer.Serve(lis) }(listeners[i])

		fleet[i] = &e2eSentinel{s: s, addr: addrs[i], grpcServer: grpcServer, cancel: cancel, monitorDone: monitorDone}
	}

	t.Cleanup(func() {
		for _, e := range fleet {
			e.stop()
		}
	})
	return fleet
}

func TestE2EPrimaryFailureElectsAndPromotesReplica(t *testing.T) {
	bin := buildKryptonkvServerBinary(t)

	primary := startCacheServer(t, bin)
	replica1 := startCacheServer(t, bin, "--replicaof="+primary.addr)
	replica2 := startCacheServer(t, bin, "--replicaof="+primary.addr)
	t.Cleanup(func() { replica1.kill(t); replica2.kill(t) })

	// Give replication a moment to complete its initial SYNC before
	// pulling the rug out — not load-bearing for this test's assertions,
	// just avoids an uninteresting race with startup.
	time.Sleep(300 * time.Millisecond)

	fleet := startSentinelFleet(t, 3, primary.addr, []string{replica1.addr, replica2.addr}, 2, 2, 100*time.Millisecond)

	primary.kill(t)

	require.Eventually(t, func() bool {
		for _, e := range fleet {
			if e.s.MasterAddr() == primary.addr {
				return false
			}
		}
		return true
	}, 10*time.Second, 100*time.Millisecond, "all sentinels must eventually converge away from the dead primary")

	newPrimary := fleet[0].s.MasterAddr()
	assert.Contains(t, []string{replica1.addr, replica2.addr}, newPrimary, "the new primary must be one of the two original replicas")

	for i, e := range fleet {
		assert.Eventually(t, func() bool { return e.s.MasterAddr() == newPrimary }, 5*time.Second, 100*time.Millisecond,
			"sentinel %d must converge on the same new primary as the others", i)
	}
}

// TestE2ENoFailoverWhenOnlyOneSentinelIsPartitioned confirms the doc's
// partition-tolerance scenario: with quorum=2 of 3, one sentinel losing
// its own path to an otherwise-healthy primary must never trigger a
// failover — one SDOWN opinion isn't quorum. The primary itself is never
// touched; only one sentinel's own dialRESP is rigged to always fail
// against it, simulating that one sentinel being network-partitioned from
// just the primary (the other two sentinels, and the primary itself, are
// all perfectly healthy real processes throughout).
func TestE2ENoFailoverWhenOnlyOneSentinelIsPartitioned(t *testing.T) {
	bin := buildKryptonkvServerBinary(t)

	primary := startCacheServer(t, bin)
	replica1 := startCacheServer(t, bin, "--replicaof="+primary.addr)
	replica2 := startCacheServer(t, bin, "--replicaof="+primary.addr)
	t.Cleanup(func() { replica1.kill(t); replica2.kill(t); primary.kill(t) })
	time.Sleep(300 * time.Millisecond)

	// Partition fleet member 0 from the primary specifically, from the very
	// start (before its monitor loop begins) — its dialRESP fails for that
	// one address, succeeds (for real) for everything else. Rigged at
	// construction, not by mutating a running sentinel's fields afterward,
	// which would race the monitor loop's own unsynchronized reads of them.
	fleet := startSentinelFleetCustom(t, 3, primary.addr, []string{replica1.addr, replica2.addr}, 2, 2, 100*time.Millisecond,
		func(i int, s *sentinel) {
			if i != 0 {
				return
			}
			realDial := s.dialRESP
			s.dialRESP = func(addr string) (*respClient, error) {
				if addr == primary.addr {
					return nil, fmt.Errorf("simulated partition from %s", addr)
				}
				return realDial(addr)
			}
		})

	// Give the partitioned sentinel time to reach its own SDOWN and try
	// (and fail) to reach ODOWN, well past downAfter*pingInterval.
	time.Sleep(2 * time.Second)

	for i, e := range fleet {
		assert.Equal(t, primary.addr, e.s.MasterAddr(), "sentinel %d must never fail over: only one of three sentinels ever saw the primary as down", i)
	}
	sdown, odown := fleet[0].s.HealthView()
	assert.True(t, sdown, "the partitioned sentinel's own local opinion should still be SDOWN")
	assert.False(t, odown, "but it alone must never reach ODOWN — one opinion isn't quorum=2")
}

// TestE2EOldPrimaryRejoinsAsReplica is the doc's rejoin scenario: after a
// real failover promotes a replica, restarting the old primary process
// (fresh, with no memory of being demoted — it starts back up still
// believing it's the primary) must get demoted by a sentinel's
// pollOldPrimary once it's reachable again, and then actually receive the
// new primary's writes.
func TestE2EOldPrimaryRejoinsAsReplica(t *testing.T) {
	bin := buildKryptonkvServerBinary(t)

	primaryDir := t.TempDir()
	primary := startCacheServerInDir(t, bin, primaryDir)
	replica1 := startCacheServer(t, bin, "--replicaof="+primary.addr)
	replica2 := startCacheServer(t, bin, "--replicaof="+primary.addr)
	t.Cleanup(func() { replica1.kill(t); replica2.kill(t) })
	time.Sleep(300 * time.Millisecond)

	fleet := startSentinelFleet(t, 3, primary.addr, []string{replica1.addr, replica2.addr}, 2, 2, 100*time.Millisecond)

	oldPrimaryAddr := primary.addr
	primary.kill(t)

	var newPrimaryAddr string
	require.Eventually(t, func() bool {
		newPrimaryAddr = fleet[0].s.MasterAddr()
		return newPrimaryAddr != oldPrimaryAddr
	}, 10*time.Second, 100*time.Millisecond, "must fail over before the old primary comes back")
	for i, e := range fleet {
		require.Eventually(t, func() bool { return e.s.MasterAddr() == newPrimaryAddr }, 5*time.Second, 100*time.Millisecond,
			"sentinel %d must converge before the old primary restarts", i)
	}

	// Restart the exact same process identity (same store dir, same
	// address) — it has no idea a failover ever happened.
	oldPrimaryHost, oldPrimaryPort, err := net.SplitHostPort(oldPrimaryAddr)
	require.NoError(t, err)
	restarted := startCacheServerOnAddr(t, bin, primaryDir, oldPrimaryHost, oldPrimaryPort)
	t.Cleanup(func() { restarted.kill(t) })

	require.Eventually(t, func() bool {
		return fleet[0].s.oldPrimaryOrEmpty() == ""
	}, 10*time.Second, 100*time.Millisecond, "a sentinel must demote the rejoined old primary")

	// Confirm it's actually replicating now: a write on the new primary
	// must show up on the restarted old primary.
	newHost, newPort, err := net.SplitHostPort(newPrimaryAddr)
	require.NoError(t, err)
	setClient, err := dialRESPClient(newPrimaryAddr, "", "", 2*time.Second)
	require.NoError(t, err)
	defer func() { _ = setClient.Close() }()
	setResp, err := setClient.send("SET", "post-rejoin-key", "post-rejoin-value")
	require.NoError(t, err)
	require.False(t, isErrorReply(setResp))

	require.Eventually(t, func() bool {
		c, err := dialRESPClient(restarted.addr, "", "", 500*time.Millisecond)
		if err != nil {
			return false
		}
		defer func() { _ = c.Close() }()
		reply, err := c.send("GET", "post-rejoin-key")
		return err == nil && strings.Contains(reply, "post-rejoin-value")
	}, 10*time.Second, 200*time.Millisecond, "the rejoined-and-demoted old primary must actually be replicating from %s:%s", newHost, newPort)
}

/*
 * epoch credit tests
 */
// --- cumulative epoch advance is bounded ------------------------

func TestVotesCannotWalkTheEpochUpWithoutBound(t *testing.T) {
	s := &sentinel{}
	require.True(t, s.handleVoteRequest(maxEpochJump, "a"), "one large jump fits the credit")
	assert.EqualValues(t, maxEpochJump, s.configEpoch)

	// Each of these is valid on its own, as validateEpoch sees it.
	assert.NoError(t, validateEpoch(2*maxEpochJump, s.configEpoch))
	assert.False(t, s.handleVoteRequest(2*maxEpochJump, "b"), "but the credit is spent")
	assert.EqualValues(t, maxEpochJump, s.configEpoch, "a refused vote must not move the epoch")
	assert.False(t, s.handleVoteRequest(maxEpochJump+1, "c"), "not even one more epoch until credit comes back")
}

func TestAnnouncesCannotWalkTheEpochUpWithoutBound(t *testing.T) {
	s := &sentinel{}
	s.applyAnnounce(maxEpochJump, "p:1")
	require.EqualValues(t, maxEpochJump, s.configEpoch)

	for range 5 {
		s.applyAnnounce(s.configEpoch+maxEpochJump, "p:2")
	}
	assert.EqualValues(t, maxEpochJump, s.configEpoch, "repeated maximal jumps must not accumulate")
	assert.Equal(t, "p:1", s.primaryAddr)
}

func TestEpochCreditRefillsOverTime(t *testing.T) {
	s := &sentinel{}
	require.True(t, s.handleVoteRequest(maxEpochJump, "a"))
	require.False(t, s.handleVoteRequest(maxEpochJump+10, "b"))

	s.mu.Lock()
	s.epochCreditAt = s.epochCreditAt.Add(-20 * epochCreditEvery)
	s.mu.Unlock()
	assert.True(t, s.handleVoteRequest(maxEpochJump+10, "b"), "credit comes back with time")
	assert.EqualValues(t, maxEpochJump+10, s.configEpoch)
}

func TestEpochCreditIsCappedWhileIdle(t *testing.T) {
	s := &sentinel{}
	require.True(t, s.handleVoteRequest(maxEpochJump, "a"))
	s.mu.Lock()
	s.epochCreditAt = time.Now().Add(-100 * time.Hour)
	s.refillEpochCreditLocked()
	credit := s.epochCredit
	s.mu.Unlock()
	assert.EqualValues(t, maxEpochJump, credit, "idle time cannot bank more than one window")
}

func TestOwnElectionBumpsAreNotCharged(t *testing.T) {
	s := &sentinel{}
	require.True(t, s.handleVoteRequest(maxEpochJump, "a"))
	s.mu.Lock()
	before := s.epochCredit
	s.configEpoch++ // what runElection does
	after := s.epochCredit
	s.mu.Unlock()
	assert.Equal(t, before, after)
}

// --- a failed save is rolled back completely ----------------------------------

func TestFailedVoteSaveRestoresEpochCredit(t *testing.T) {
	s := &sentinel{statePath: filepath.Join(t.TempDir(), "no-such-dir", "state")}
	for range 5 {
		assert.False(t, s.handleVoteRequest(maxEpochJump, "c"))
	}
	assert.EqualValues(t, 0, s.configEpoch)
	assert.True(t, s.lastVoteForOther.IsZero())
	s.mu.Lock()
	_, ok := s.epochAdvanceCostLocked(maxEpochJump)
	s.mu.Unlock()
	assert.True(t, ok, "failed saves must not use up the credit")
}

// --- saving a vote happens outside s.mu ---------------------------------------

func TestVoteSaveDoesNotHoldTheSentinelLock(t *testing.T) {
	s := &sentinel{votedFor: map[int64]string{}, statePath: filepath.Join(t.TempDir(), "state")}
	s.persistMu.Lock() // stands in for a slow fsync in progress

	done := make(chan bool)
	go func() { done <- s.handleVoteRequest(1, "a") }()

	require.Eventually(t, func() bool { return s.mu.TryLock() }, time.Second, time.Millisecond,
		"s.mu must be free while the vote is waiting on the disk")
	s.mu.Unlock()
	select {
	case <-done:
		t.Fatal("the vote must not be granted before it is saved")
	case <-time.After(50 * time.Millisecond):
	}
	s.persistMu.Unlock()
	assert.True(t, <-done)
}

func TestConcurrentVotesLeaveTheNewestStateOnDisk(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state")
	s := &sentinel{name: "m", primaryAddr: "p:1", monitored: newMonitoredSet("p:1", nil), votedFor: map[int64]string{}, statePath: path}

	var wg sync.WaitGroup
	for e := int64(1); e <= 40; e++ {
		wg.Go(func() {
			s.handleVoteRequest(e, fmt.Sprintf("c%d", e))
		})
	}
	wg.Wait()

	s.mu.Lock()
	want := s.configEpoch
	s.mu.Unlock()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	loaded := &sentinel{name: "m", monitored: newMonitoredSet("p:1", nil), statePath: path}
	require.NoError(t, loaded.loadState())
	assert.Equal(t, want, loaded.configEpoch, "the file must hold the newest snapshot, not an older one written late: %s", data)
	for e, c := range loaded.votedFor {
		assert.Equal(t, fmt.Sprintf("c%d", e), c)
	}
}

// --- an unreachable candidate does not run its epoch away ---------------------

func TestElectionNobodyAnsweredReusesItsEpoch(t *testing.T) {
	disableElectionJitter(t)
	s := failingElectionSentinel()
	s.quorum = 2 // unreachable with no peers
	s.odown = true

	s.runElection(t.Context())
	require.EqualValues(t, 1, s.configEpoch)
	for range 5 {
		s.runElection(t.Context())
	}
	assert.EqualValues(t, 1, s.configEpoch, "attempts that reach nobody must not keep raising the epoch")
	assert.False(t, s.failoverInFlight)
}

/*
 * little issues tests
 */
// The vote cooldown survives a restart ------------------------------

func TestVoteCooldownSurvivesARestart(t *testing.T) {
	disableElectionJitter(t)
	dir := t.TempDir()
	s := persistentSentinel(t, dir)
	s.voteCooldown = time.Minute
	require.True(t, s.handleVoteRequest(4, "A"))

	restarted := persistentSentinel(t, dir)
	restarted.voteCooldown = time.Minute
	assert.False(t, restarted.handleVoteRequest(5, "B"), "A is probably still failing over: a restart must not let a second candidate collect this vote")
	assert.True(t, restarted.handleVoteRequest(5, "A"), "A retrying at a newer epoch is still fine")

	// And it stays out of elections of its own for the rest of the cooldown.
	restarted.mu.Lock()
	restarted.odown, restarted.quorum = true, 2
	epoch := restarted.configEpoch
	restarted.mu.Unlock()
	restarted.runElection(context.Background())
	assert.EqualValues(t, epoch, restarted.configEpoch, "no election inside the cooldown, even right after a restart")
}

func TestRestoredVoteTimeAheadOfTheClockIsClamped(t *testing.T) {
	dir := t.TempDir()
	s := persistentSentinel(t, dir)
	require.True(t, s.handleVoteRequest(4, "A"))
	s.mu.Lock()
	s.lastVoteForOther = time.Now().Add(24 * time.Hour) // a clock that was set back since
	require.NoError(t, s.persistLocked())
	s.mu.Unlock()

	restarted := persistentSentinel(t, dir)
	restarted.mu.Lock()
	defer restarted.mu.Unlock()
	assert.False(t, restarted.lastVoteForOther.After(time.Now()), "the cooldown counts from now at the latest, not from a time in the future")
	assert.Equal(t, "A", restarted.lastVoteCandidate)
	assert.EqualValues(t, 4, restarted.lastVoteEpoch)
}

// A node spelled differently by another sentinel is still the node --------------------

func TestLocalNodeAddrMatchesAnotherSpellingOfAMonitoredNode(t *testing.T) {
	r := fakeNet(map[string][]string{
		"db1.example": {"10.0.0.1"},
		"db2.example": {"10.0.0.2"},
		"alias.db1":   {"10.0.0.1"},
	})
	s := &sentinel{
		monitored: newMonitoredSet("db1.example:6379", []string{"db2.example:6379", "10.0.0.9:6379"}),
		resolver:  r,
	}
	for addr, want := range map[string]string{
		"db1.example:6379":       "db1.example:6379", // as written
		"10.0.0.1:6379":          "db1.example:6379", // its address
		"DB1.Example.:6379":      "db1.example:6379", // case and a trailing dot
		"alias.db1:6379":         "db1.example:6379", // another name for it
		"[::ffff:10.0.0.2]:6379": "db2.example:6379",
	} {
		got, ok := s.localNodeAddr(addr)
		assert.True(t, ok, addr)
		assert.Equal(t, want, got, addr)
	}
	for _, addr := range []string{"10.0.0.1:6380", "10.0.0.7:6379", "unknown.example:6379", "no-port"} {
		_, ok := s.localNodeAddr(addr)
		assert.False(t, ok, "%s is not a node this sentinel monitors", addr)
	}

	// Two monitored entries that are one node cannot be told apart: refuse rather than guess.
	s.monitored = newMonitoredSet("db1.example:6379", []string{"alias.db1:6379"})
	_, ok := s.localNodeAddr("10.0.0.1:6379")
	assert.False(t, ok)
}

func TestAnnounceNamingANodeBySomeOtherSpellingIsAdopted(t *testing.T) {
	newPrimary, _ := startRecordingRESPServer(t, map[string]string{"INFO": masterInfo()})
	_, port, err := net.SplitHostPort(newPrimary)
	require.NoError(t, err)
	local := "db-b.example:" + port
	s := &sentinel{
		name: "m", selfID: "self", quorum: 2,
		primaryAddr: "db-a.example:1", knownReplicas: []string{local},
		monitored: newMonitoredSet("db-a.example:1", []string{local}),
		resolver:  fakeNet(map[string][]string{"db-b.example": {"127.0.0.1"}, "db-a.example": {"10.0.0.1"}}),
		votedFor:  map[int64]string{},
		dialRESP: func(addr string) (*respClient, error) {
			if addr == "db-a.example:1" {
				return nil, errors.New("down") // the old primary is gone: a failover follows its loss (R13-L6)
			}
			return dialRESPClient(newPrimary, "", "", time.Second)
		},
	}
	srv := &sentinelServer{s: s}

	_, err = srv.Announce(context.Background(), &kryptonkvsentinelv1.AnnounceRequest{MonitorName: "m", Epoch: 3, NewPrimaryAddr: newPrimary, CandidateId: "winner#1"})
	require.NoError(t, err, "the winner spells the node by IP, this sentinel by name")
	assert.Equal(t, local, s.MasterAddr(), "and what is recorded is this sentinel's own spelling")

	_, err = srv.Announce(context.Background(), &kryptonkvsentinelv1.AnnounceRequest{MonitorName: "m", Epoch: 4, NewPrimaryAddr: "203.0.113.5:" + port, CandidateId: "winner#1"})
	assert.Equal(t, codes.InvalidArgument, status.Code(err), "a node nobody monitors is still refused")
}

func TestResyncAdoptsAPeerViewSpelledDifferently(t *testing.T) {
	f := newResyncFixture(t, "master")
	_, port, err := net.SplitHostPort(f.newPrimary)
	require.NoError(t, err)
	local := "db-b.example:" + port
	f.s.mu.Lock()
	f.s.monitored = newMonitoredSet(f.oldPrimary, []string{local, f.replica})
	f.s.knownReplicas = []string{local, f.replica}
	f.s.resolver = fakeNet(map[string][]string{"db-b.example": {"127.0.0.1"}})
	f.s.dialRESP = func(string) (*respClient, error) { return dialRESPClient(f.newPrimary, "", "", time.Second) }
	f.s.mu.Unlock()
	f.s.dialPeer = peersByName(map[string]statePeer{"p1": {resp: stateResp(4, 4, f.newPrimary, f.replica)}})

	require.True(t, f.s.resyncFromPeers(context.Background()))
	assert.Equal(t, local, f.s.MasterAddr())
}

// countingNet is fakeNet that counts the names it is asked about.
func countingNet(names map[string][]string, count *atomic.Int64) addrResolver {
	r := fakeNet(names)
	inner := r.lookup
	r.lookup = func(host string) ([]string, error) {
		count.Add(1)
		return inner(host)
	}
	return r
}

// A view that is not newer costs no lookups, and the ones that are made are remembered.
func TestAStalePeerViewCostsNoNameLookups(t *testing.T) {
	var lookups atomic.Int64
	f := newResyncFixture(t, "master")
	f.s.mu.Lock()
	f.s.monitored = newMonitoredSet("db-a.example:1", []string{f.newPrimary, "db-c.example:1"})
	f.s.adoptedEpoch, f.s.configEpoch = 5, 5
	f.s.resolver = countingNet(map[string][]string{"db-a.example": {"10.0.0.1"}, "db-c.example": {"10.0.0.3"}}, &lookups)
	f.s.mu.Unlock()

	bogus := make([]string, 100)
	for i := range bogus {
		bogus[i] = fmt.Sprintf("bogus%d.example:1", i)
	}
	stale := peerView{peer: "p1", adoptedEpoch: 4, configEpoch: 5, primary: "bogus-primary.example:1", replicas: bogus}
	assert.False(t, f.s.adoptPeerView(stale, nil))
	same := stale
	same.adoptedEpoch = 5
	assert.False(t, f.s.adoptPeerView(same, nil), "an equal epoch is the same failover")
	assert.Zero(t, lookups.Load(), "nothing in a view that is not newer was looked up")
}

func TestNameLookupsAreRememberedAndTheTableIsBounded(t *testing.T) {
	var lookups atomic.Int64
	s := &sentinel{
		monitored: newMonitoredSet("db1.example:6379", []string{"db2.example:6379"}),
		resolver:  countingNet(map[string][]string{"db1.example": {"10.0.0.1"}, "db2.example": {"10.0.0.2"}}, &lookups),
	}
	for range 5 {
		_, ok := s.localNodeAddr("10.0.0.2:6379")
		assert.True(t, ok)
	}
	assert.EqualValues(t, 2, lookups.Load(), "the monitored names were resolved once, not on every call")

	for i := range 3 * lookupCacheMax {
		s.localNodeAddr(fmt.Sprintf("invented%d.example:6379", i))
	}
	s.lookupMu.Lock()
	n := len(s.lookups)
	_, kept := s.lookups["db1.example"]
	s.lookupMu.Unlock()
	assert.LessOrEqual(t, n, lookupCacheMax, "peers cannot grow the table")
	assert.True(t, kept, "and cannot push the monitored nodes out of it")
}

// A peer asking whether the primary is down, in a spelling this sentinel does not
// use for it, is answered about the primary: ODOWN was never reached in a mixed fleet.
func TestIsMasterDownByAddrAnswersForAnotherSpellingOfThePrimary(t *testing.T) {
	s := &sentinel{
		name: "m", selfID: "self", quorum: 2,
		primaryAddr: "db-a.example:6379",
		monitored:   newMonitoredSet("db-a.example:6379", []string{"db-b.example:6379"}),
		resolver:    fakeNet(map[string][]string{"db-a.example": {"10.0.0.1"}, "db-b.example": {"10.0.0.2"}}),
		sdown:       true,
	}
	srv := &sentinelServer{s: s}
	ask := func(addr string) bool {
		resp, err := srv.IsMasterDownByAddr(context.Background(), &kryptonkvsentinelv1.IsMasterDownByAddrRequest{MonitorName: "m", Addr: addr})
		require.NoError(t, err)
		return resp.GetDown()
	}
	assert.True(t, ask("db-a.example:6379"), "as spelled here")
	assert.True(t, ask("10.0.0.1:6379"), "by its address")
	assert.True(t, ask("DB-A.example.:6379"), "case and a trailing dot")
	assert.False(t, ask("10.0.0.2:6379"), "another node is not the primary")
	assert.False(t, ask("10.9.9.9:6379"), "nor is one nobody monitors")
}

func TestWinnerLogsAnAnnounceThatIsRefused(t *testing.T) {
	var logs strings.Builder
	prev := captureLog(&logs)
	defer prev()
	s := &sentinel{name: "m", dialPeer: func(string) (kryptonkvsentinelv1.SentinelClient, error) {
		return refusingPeer{}, nil
	}}
	s.announceToPeers(context.Background(), []string{"p1:1"}, 5, "b:1")
	assert.Contains(t, logs.String(), "p1:1 did not accept the announcement of b:1")
}

// captureLog sends the standard logger's output to w and returns the restore.
func captureLog(w io.Writer) (restore func()) {
	log.SetOutput(w)
	return func() { log.SetOutput(os.Stderr) }
}

type refusingPeer struct {
	kryptonkvsentinelv1.SentinelClient
}

func (refusingPeer) Announce(context.Context, *kryptonkvsentinelv1.AnnounceRequest, ...grpc.CallOption) (*kryptonkvsentinelv1.AnnounceResponse, error) {
	return nil, status.Error(codes.InvalidArgument, "not a node this sentinel monitors")
}

// --- S-L3: the sentinel's auth throttle ---------------------------------------------------

// sentinelServe serves a sentinel behind the throttled auth tap, on the listener main builds
// (grpcguard.NewListener, which is what tracks a connection's credentials), and returns its address.
func sentinelServe(t *testing.T, peerPW, clientPW string) string {
	t.Helper()
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	lis := grpcguard.NewListener(raw, grpcguard.ConnLimits{})
	srv := grpc.NewServer(authOption(peerPW, clientPW, grpcguard.NewAuthThrottle()))
	kryptonkvsentinelv1.RegisterSentinelServer(srv, &sentinelServer{s: &sentinel{name: "m", primaryAddr: "p:1"}})
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	return lis.Addr().String()
}

// sentinelClient is a new client connection to addr.
func sentinelClient(t *testing.T, addr string) kryptonkvsentinelv1.SentinelClient {
	t.Helper()
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return kryptonkvsentinelv1.NewSentinelClient(conn)
}

// sentinelConn serves s behind the throttled auth interceptor and returns a client.
func sentinelConn(t *testing.T, peerPW, clientPW string) kryptonkvsentinelv1.SentinelClient {
	t.Helper()
	return sentinelClient(t, sentinelServe(t, peerPW, clientPW))
}

func TestValidClientCallsDoNotResetGuessesAtThePeerPassword(t *testing.T) {
	c := sentinelConn(t, "peer-secret", "client-secret")
	vote := func(pw string) error {
		_, err := c.RequestVote(withMD(t, peerPasswordMetadataKey, pw), &kryptonkvsentinelv1.RequestVoteRequest{MonitorName: "m", Epoch: 1, CandidateId: "x"})
		return err
	}
	discover := func() error {
		_, err := c.GetMasterAddr(withMD(t, clientPasswordMetadataKey, "client-secret"), &kryptonkvsentinelv1.GetMasterAddrRequest{MonitorName: "m"})
		return err
	}
	for i := range grpcguard.ThrottleFreeFailures + 1 {
		assert.Equal(t, codes.Unauthenticated, status.Code(vote("wrong")), "guess %d", i)
		require.NoError(t, discover(), "a valid client call between guesses")
	}
	assert.Equal(t, codes.ResourceExhausted, status.Code(vote("wrong")),
		"valid calls with the client password used to clear the shared record, so the guesses were never slowed")
	assert.NoError(t, vote("peer-secret"), "the right peer password is not held up by the guesses")
	assert.NoError(t, discover(), "nor is the client password")
}

func TestWrongClientPasswordsDoNotBlockThePeerPassword(t *testing.T) {
	c := sentinelConn(t, "peer-secret", "client-secret")
	for range grpcguard.ThrottleFreeFailures + 1 {
		_, err := c.GetMasterAddr(withMD(t, clientPasswordMetadataKey, "wrong"), &kryptonkvsentinelv1.GetMasterAddrRequest{MonitorName: "m"})
		assert.Equal(t, codes.Unauthenticated, status.Code(err))
	}
	_, err := c.GetMasterAddr(withMD(t, clientPasswordMetadataKey, "wrong"), &kryptonkvsentinelv1.GetMasterAddrRequest{MonitorName: "m"})
	assert.Equal(t, codes.ResourceExhausted, status.Code(err), "the same wrong password, tried again, waits")
	_, err = c.GetMasterAddr(withMD(t, clientPasswordMetadataKey, "client-secret"), &kryptonkvsentinelv1.GetMasterAddrRequest{MonitorName: "m"})
	assert.NoError(t, err, "the right client password is its own identity")
	_, err = c.RequestVote(withMD(t, peerPasswordMetadataKey, "peer-secret"), &kryptonkvsentinelv1.RequestVoteRequest{MonitorName: "m", Epoch: 1, CandidateId: "x"})
	assert.NoError(t, err, "the peers behind that address keep working")
}

// Every attempt at the peer password was counted under one identity,
// so a stranger's wrong guesses from the peers' own address (a NAT, a Docker port publish,
// a proxy) were counted against the peer's record, and the peer's votes were refused with
// ResourceExhausted for as long as the guesses kept coming.
func TestAnEstablishedPeerIsNotLockedOutByStrangersGuessingFromItsAddress(t *testing.T) {
	c := sentinelConn(t, "peer-secret", "")
	vote := func(pw string) error {
		_, err := c.RequestVote(withMD(t, peerPasswordMetadataKey, pw), &kryptonkvsentinelv1.RequestVoteRequest{MonitorName: "m", Epoch: 1, CandidateId: "x"})
		return err
	}
	require.NoError(t, vote("peer-secret"), "the peer authenticates from this address")

	// In a row, as a stranger would send them: a success by the peer in between clears
	// what a shared record held, and hid the lockout.
	for round := range 2 {
		for i := range grpcguard.ThrottleFreeFailures + 1 {
			guess := "guess-" + strconv.Itoa(round) + "-" + strconv.Itoa(i)
			assert.Equal(t, codes.Unauthenticated, status.Code(vote(guess)), guess)
		}
		assert.NoError(t, vote("peer-secret"), "the peer after %d guesses from its own address", (round+1)*(grpcguard.ThrottleFreeFailures+1))
	}
}

// What stops guessing from one address is the per-address count, which every identity's
// failures add to; the per-identity count only slows one password being tried again.
// Making the password the identity must not let distinct guesses go on forever.
//
// What is let past the block is what the guesser cannot share: the
// connection that authenticated with the peer password keeps working, and a new connection from
// the same address, with the same right password, is refused with the guesser until the block
// lapses. It was let through, which told anyone at the address which guess was right.
func TestDistinctWrongGuessesFromOneAddressAreStillThrottledTogether(t *testing.T) {
	addr := sentinelServe(t, "peer-secret", "")
	c := sentinelClient(t, addr)
	vote := func(c kryptonkvsentinelv1.SentinelClient, pw string) error {
		_, err := c.RequestVote(withMD(t, peerPasswordMetadataKey, pw), &kryptonkvsentinelv1.RequestVoteRequest{MonitorName: "m", Epoch: 1, CandidateId: "x"})
		return err
	}
	require.NoError(t, vote(c, "peer-secret"))

	blockedAt := -1
	for i := 0; i < grpcguard.ThrottleHostFreeFailures+5 && blockedAt < 0; i++ {
		if status.Code(vote(c, "guess-"+strconv.Itoa(i))) == codes.ResourceExhausted {
			blockedAt = i
		}
	}
	require.GreaterOrEqual(t, blockedAt, 0, "distinct guesses from one address were never slowed")
	assert.LessOrEqual(t, blockedAt, grpcguard.ThrottleHostFreeFailures+1)
	assert.NoError(t, vote(c, "peer-secret"), "the connection that authenticated with the peer password still gets through")

	stranger := sentinelClient(t, addr) // another connection from the same address
	assert.Equal(t, codes.ResourceExhausted, status.Code(vote(stranger, "peer-secret")),
		"and a new one is refused, right password or not: nothing tells it from a guess")
}

func TestOnlyConnectionsThatMadeAnAcceptedCallSurviveTheAuthTimeout(t *testing.T) {
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	lis := grpcguard.NewListener(raw, grpcguard.ConnLimits{AuthWithin: 200 * time.Millisecond})
	defer func() { _ = lis.Close() }()
	accepted := make(chan net.Conn, 2)
	go func() {
		for {
			c, err := lis.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()

	health, err := net.Dial("tcp", lis.Addr().String())
	require.NoError(t, err)
	defer func() { _ = health.Close() }()
	caller, err := net.Dial("tcp", lis.Addr().String())
	require.NoError(t, err)
	defer func() { _ = caller.Close() }()
	sFirst, sSecond := <-accepted, <-accepted
	sHealth, sCaller := sFirst, sSecond
	if sFirst.RemoteAddr().String() != health.LocalAddr().String() {
		sHealth, sCaller = sSecond, sFirst
	}

	gate := authTap("peer-secret", "", nil)
	call := func(c net.Conn, method string, pw string) error {
		ctx := peer.NewContext(context.Background(), &peer.Peer{Addr: c.RemoteAddr()})
		ctx = metadata.NewIncomingContext(ctx, metadata.Pairs(peerPasswordMetadataKey, pw))
		_, err := gate(ctx, &tap.Info{FullMethodName: method})
		return err
	}
	require.NoError(t, call(sHealth, "/grpc.health.v1.Health/Check", ""), "health needs no password")
	require.Error(t, call(sCaller, kryptonkvsentinelv1.Sentinel_RequestVote_FullMethodName, "wrong"))
	require.NoError(t, call(sCaller, kryptonkvsentinelv1.Sentinel_RequestVote_FullMethodName, "peer-secret"))

	assert.True(t, closedWithin(health, 3*time.Second), "a connection that only probes health is closed, so it cannot hold a slot")
	assert.False(t, closedWithin(caller, 500*time.Millisecond), "one that made an accepted call is left alone")
}

// closedWithin reports whether the far end closes c within d.
func closedWithin(c net.Conn, d time.Duration) bool {
	_ = c.SetReadDeadline(time.Now().Add(d))
	_, err := c.Read(make([]byte, 1))
	return errors.Is(err, io.EOF)
}

// --- round 8, U3: a refused call is not decoded -------------------------------------------

// countingCodec is gRPC's protobuf codec that counts what the server decodes with it.
type countingCodec struct {
	inner     encoding.CodecV2
	unmarshal atomic.Int64
}

func (c *countingCodec) Marshal(v any) (mem.BufferSlice, error) { return c.inner.Marshal(v) }
func (c *countingCodec) Unmarshal(data mem.BufferSlice, v any) error {
	c.unmarshal.Add(1)
	return c.inner.Unmarshal(data, v)
}
func (c *countingCodec) Name() string { return c.inner.Name() }

// serveCountingDecodes serves a sentinel with the authentication that auth installs, and
// returns a client and the count of requests the server decoded.
func serveCountingDecodes(t *testing.T, auth grpc.ServerOption) (kryptonkvsentinelv1.SentinelClient, *countingCodec) {
	t.Helper()
	codec := &countingCodec{inner: encoding.GetCodecV2("proto")}
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	srv := grpc.NewServer(grpc.ForceServerCodecV2(codec), auth)
	kryptonkvsentinelv1.RegisterSentinelServer(srv, &sentinelServer{s: &sentinel{name: "m", primaryAddr: "p:1"}})
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return kryptonkvsentinelv1.NewSentinelClient(conn), codec
}

// grpc-go decodes a request before a unary interceptor sees it, so a call with the wrong
// password cost the sentinel the decoding of whatever body it sent, up to the receive
// limit, before it was told Unauthenticated. The server's listener checks in a tap handle,
// which runs on the headers.
func TestACallThatFailsAuthenticationIsRefusedBeforeItsBodyIsDecoded(t *testing.T) {
	c, codec := serveCountingDecodes(t, authOption("peer-secret", "client-secret", grpcguard.NewAuthThrottle()))
	vote := func(pw string) error {
		_, err := c.RequestVote(withMD(t, peerPasswordMetadataKey, pw), &kryptonkvsentinelv1.RequestVoteRequest{MonitorName: "m", Epoch: 1, CandidateId: "x"})
		return err
	}
	discover := func(pw string) error {
		_, err := c.GetMasterAddr(withMD(t, clientPasswordMetadataKey, pw), &kryptonkvsentinelv1.GetMasterAddrRequest{MonitorName: "m"})
		return err
	}

	assert.Equal(t, codes.Unauthenticated, status.Code(vote("wrong")))
	assert.Equal(t, codes.Unauthenticated, status.Code(discover("wrong")))
	for range grpcguard.ThrottleFreeFailures + 1 {
		_ = vote("wrong")
	}
	assert.Equal(t, codes.ResourceExhausted, status.Code(vote("wrong")), "and a throttled call is refused too")
	assert.Zero(t, codec.unmarshal.Load(), "none of the refused calls had its body decoded")

	require.NoError(t, vote("peer-secret"))
	assert.EqualValues(t, 1, codec.unmarshal.Load(), "one that passes is decoded, once")
}

// --- round 8, L14: only a call that passed authentication keeps a connection open -------------

type authCall struct {
	method string
	md     metadata.MD
}

// callOnTimedConn accepts one connection on a listener that closes a connection with no
// authenticated call within 200 ms, makes the calls on it through ic, and returns the
// client's end of it.
func callOnTimedConn(t *testing.T, gate tap.ServerInHandle, calls ...authCall) net.Conn {
	t.Helper()
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	lis := grpcguard.NewListener(raw, grpcguard.ConnLimits{AuthWithin: 200 * time.Millisecond})
	t.Cleanup(func() { _ = lis.Close() })
	accepted := make(chan net.Conn, 1)
	go func() {
		if c, err := lis.Accept(); err == nil {
			accepted <- c
		}
	}()
	client, err := net.Dial("tcp", lis.Addr().String())
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	server := <-accepted

	for _, c := range calls {
		ctx := peer.NewContext(context.Background(), &peer.Peer{Addr: server.RemoteAddr()})
		ctx = metadata.NewIncomingContext(ctx, c.md)
		_, _ = gate(ctx, &tap.Info{FullMethodName: c.method})
	}
	return client
}

// A listener with a peer password and no client password answers GetMasterAddr to
// anyone. That call proved nothing, and used to count: one of them, then a health check
// every few minutes, held a connection slot for ever.
func TestACallThatNeededNoCredentialDoesNotKeepAConnectionPastTheAuthTimeout(t *testing.T) {
	gate := authTap("peer-secret", "", nil)
	c := callOnTimedConn(t, gate, authCall{kryptonkvsentinelv1.Sentinel_GetMasterAddr_FullMethodName, nil})

	assert.True(t, closedWithin(c, 3*time.Second), "an open discovery call is not authentication")
}

func TestACallThatPassedAuthenticationKeepsAConnectionPastTheAuthTimeout(t *testing.T) {
	cases := map[string]struct {
		gate tap.ServerInHandle
		call authCall
	}{
		"a peer call with the peer password": {
			authTap("peer-secret", "", nil),
			authCall{kryptonkvsentinelv1.Sentinel_RequestVote_FullMethodName, metadata.Pairs(peerPasswordMetadataKey, "peer-secret")},
		},
		"a discovery call with the client password": {
			authTap("peer-secret", "client-secret", nil),
			authCall{kryptonkvsentinelv1.Sentinel_GetMasterAddr_FullMethodName, metadata.Pairs(clientPasswordMetadataKey, "client-secret")},
		},
		"a sentinel with no password at all counts every call": {
			authTap("", "", nil),
			authCall{kryptonkvsentinelv1.Sentinel_GetMasterAddr_FullMethodName, nil},
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			c := callOnTimedConn(t, tc.gate, tc.call)
			assert.False(t, closedWithin(c, 600*time.Millisecond), "the connection is left alone")
		})
	}
}

// --- S-L4: ODOWN counts distinct sentinels ---------------------------------------------------

// startSentinelGRPC serves s on a loopback port and returns a dialer for any number
// of addresses that reach it.
func startSentinelGRPC(t *testing.T, s *sentinel) func(string) (kryptonkvsentinelv1.SentinelClient, error) {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	srv := grpc.NewServer()
	kryptonkvsentinelv1.RegisterSentinelServer(srv, &sentinelServer{s: s})
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	return func(string) (kryptonkvsentinelv1.SentinelClient, error) {
		conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
		if err != nil {
			return nil, err
		}
		t.Cleanup(func() { _ = conn.Close() })
		return kryptonkvsentinelv1.NewSentinelClient(conn), nil
	}
}

func TestTwoAddressesForOneSentinelCountOnceTowardODOWN(t *testing.T) {
	other := &sentinel{name: "m", selfID: "other#1", primaryAddr: "p:1", sdown: true}
	dial := startSentinelGRPC(t, other)
	s := &sentinel{name: "m", selfID: "self#1", quorum: 3, primaryAddr: "p:1", sdown: true,
		peers: []string{"10.0.0.2:1", "vip-b:1"}, dialPeer: dial}

	assert.False(t, s.checkODOWN(context.Background()), "self + one other sentinel reached twice is two, short of quorum 3")

	s.quorum = 2
	assert.True(t, s.checkODOWN(context.Background()))
}

func TestAnAliasOfThisSentinelDoesNotCountTowardODOWN(t *testing.T) {
	self := &sentinel{name: "m", selfID: "self#1", primaryAddr: "p:1", sdown: true}
	dial := startSentinelGRPC(t, self)
	self.quorum, self.peers, self.dialPeer = 2, []string{"alias-of-self:1"}, dial
	assert.False(t, self.checkODOWN(context.Background()), "its own opinion, heard back through an alias, is still one")
}

// --- S-L5: what a monitored node sends is not logged raw --------------------------------------

func TestReplicationInfoValuesAreBoundedAndSingleLine(t *testing.T) {
	info := parseReplicationInfo("# Replication\r\nrole:slave\r\nmaster_host:evil\nFAKE LOG LINE\r\nmaster_port:6379\r\n")
	assert.Equal(t, "", info.masterHost, "a lone newline would start a line of the sentinel's own log")
	assert.Equal(t, "6379", info.masterPort)

	info = parseReplicationInfo("role:master\r\nmaster_host:" + strings.Repeat("a", 5000) + "\r\nmaster_port:1\r\nmaster_link_status:u\x1b[2Jp\r\n")
	assert.Equal(t, "master", info.role)
	assert.Equal(t, "", info.masterHost)
	assert.Equal(t, "", info.masterLinkStatus)

	info = parseReplicationInfo("role:slave\r\nmaster_host:db1.example\r\nmaster_port:6379\r\n")
	assert.Equal(t, "db1.example", info.masterHost, "an ordinary value is untouched")
}

func TestErrorRepliesAreQuotedAndCutShort(t *testing.T) {
	for name, call := range map[string]func(c *respClient) error{
		"PING":   func(c *respClient) error { return c.Ping() },
		"INFO":   func(c *respClient) error { _, err := c.Info(); return err },
		"NO ONE": func(c *respClient) error { return c.ReplicaOfNoOne() },
	} {
		server, client := net.Pipe()
		go func() {
			r := bufio.NewReader(server)
			_, _ = r.ReadString('\n') // the command's array header; the rest is not read
			_, _ = server.Write([]byte("-ERR boom\rFORGED LOG LINE \x1b[31m" + strings.Repeat("x", 60000) + "\r\n"))
			_ = server.Close()
		}()
		c := &respClient{conn: client, r: bufio.NewReader(client)}
		err := call(c)
		require.Error(t, err, name)
		assert.NotContains(t, err.Error(), "\r", name)
		assert.NotContains(t, err.Error(), "\x1b", name)
		assert.Less(t, len(err.Error()), 300, name)
		_ = client.Close()
	}
}

// --- S-L6, S-L9: startup refusals -------------------------------------------------------------

func TestPlaintextCredentialProblems(t *testing.T) {
	none := func(p []string) { assert.Empty(t, p) }
	none(plaintextCredentialProblems("", false, []string{"10.0.0.1:6379"}, "", false, "0.0.0.0:53000", []string{"10.0.0.2:1"}))
	none(plaintextCredentialProblems("pw", false, []string{"127.0.0.1:6379", "localhost:6380"}, "", false, "127.0.0.1:53000", nil))
	none(plaintextCredentialProblems("pw", true, []string{"10.0.0.1:6379"}, "", false, "127.0.0.1:53000", nil))
	none(plaintextCredentialProblems("", false, nil, "pp", false, "127.0.0.1:53000", []string{"127.0.0.1:53001"}))
	none(plaintextCredentialProblems("", false, nil, "pp", true, "0.0.0.0:53000", []string{"10.0.0.2:1"}))

	p := plaintextCredentialProblems("pw", false, []string{"127.0.0.1:6379", "10.0.0.1:6379"}, "", false, "127.0.0.1:53000", nil)
	require.Len(t, p, 1)
	assert.Contains(t, p[0], "--monitor-password")
	assert.Contains(t, p[0], "10.0.0.1:6379")

	p = plaintextCredentialProblems("", false, nil, "pp", false, "0.0.0.0:53000", nil)
	require.Len(t, p, 1)
	assert.Contains(t, p[0], "--peer-password")
	p = plaintextCredentialProblems("", false, nil, "pp", false, "127.0.0.1:53000", []string{"10.0.0.2:1"})
	require.Len(t, p, 1, "a loopback --listen with a remote peer still sends the password out")
	assert.Len(t, plaintextCredentialProblems("pw", false, []string{"10.0.0.1:1"}, "pp", false, "0.0.0.0:1", nil), 2)
}

func TestValidateDistinctPasswords(t *testing.T) {
	assert.NoError(t, validateDistinctPasswords("", ""))
	assert.NoError(t, validateDistinctPasswords("peer", ""))
	assert.NoError(t, validateDistinctPasswords("", "client"))
	assert.NoError(t, validateDistinctPasswords("peer", "client"))
	assert.ErrorContains(t, validateDistinctPasswords("same", "same"), "must differ")
}

func TestBinaryRefusesWhatTheLowFindingsSay(t *testing.T) {
	bin := buildSentinel(t)
	run := func(args ...string) (string, error) {
		cmd := exec.Command(bin, args...)
		cmd.Env = os.Environ()
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	base := []string{"--monitor-name", "m", "--monitor-addr", "10.1.2.3:6379", "--quorum", "1", "--state-file", filepath.Join(t.TempDir(), "state")}

	out, err := run(append(base, "--peer-password", "same", "--client-password", "same")...)
	require.Error(t, err)
	assert.Contains(t, out, "--client-password must differ from --peer-password")

	out, err = run(append(base, "--monitor-password", "pw", "--refuse-plaintext-credentials")...)
	require.Error(t, err)
	assert.Contains(t, out, "refusing to start (--refuse-plaintext-credentials)")
	assert.Contains(t, out, "--monitor-password would be sent to 10.1.2.3:6379")

	out, err = run(append(base, "--grpc-auth-timeout", "-1s")...)
	require.Error(t, err)
	assert.Contains(t, out, "--grpc-auth-timeout must not be negative")
}

// --- S-L8: a vote request naming this sentinel's own id is not this sentinel ---------------

func TestRequestNamingTheVotersOwnIDIsNotExemptFromTheChecks(t *testing.T) {
	s := &sentinel{selfID: "me", configEpoch: 3, failoverInFlight: true, voteCooldown: time.Minute}
	assert.False(t, s.handleVoteRequest(4, "me"), "mid-failover nobody is backed at a newer epoch, whoever the id is")
	assert.Empty(t, s.votedFor)

	s = &sentinel{selfID: "me", voteCooldown: time.Minute, votedFor: map[int64]string{}}
	require.True(t, s.handleVoteRequest(4, "A"))
	assert.False(t, s.handleVoteRequest(5, "me"), "inside the cooldown the voter's own id does not get past it either")
	assert.False(t, s.handleVoteRequest(5, "B"))

	// Its own real self-vote is still answered the same way when it is repeated.
	own := &sentinel{selfID: "me", votedFor: map[int64]string{7: "me"}, configEpoch: 7}
	assert.True(t, own.handleVoteRequest(7, "me"))
}

// A peer password with no client password leaves the discovery calls without a credential,
// and a connection that makes only those is closed at --grpc-auth-timeout, on loopback too.
func TestDiscoveryOnlyConnectionsAreWarnedAboutOnLoopbackToo(t *testing.T) {
	w := discoveryOnlyWarning("127.0.0.1:26379", "peer", "", 30*time.Second)
	assert.Contains(t, w, "closed after --grpc-auth-timeout")
	assert.Contains(t, w, "--client-password")

	assert.Empty(t, discoveryOnlyWarning("127.0.0.1:26379", "peer", "client", 30*time.Second), "the discovery calls have a credential")
	assert.Empty(t, discoveryOnlyWarning("127.0.0.1:26379", "", "", 30*time.Second), "nothing needs a credential: every call counts")
	assert.Empty(t, discoveryOnlyWarning("127.0.0.1:26379", "peer", "", 0), "no timeout, nothing closed")
	assert.Empty(t, discoveryOnlyWarning("0.0.0.0:26379", "peer", "", 30*time.Second), "off-loopback has its own warning in main")
}

// --- an Announce does not replace a primary this sentinel can still reach as a master ---

// After a failover at epoch 5 a holder of the peer credential sent Announce(6, oldPrimary, "nobody-ever-ran-this"):
// the old primary had come back writable, so it answered role:master, and the sentinel adopted it, after which
// reconcileReplicas demoted the real primary and discarded its writes.
func TestAnAnnounceThatReplacesAPrimaryThisSentinelCanStillReachIsRefused(t *testing.T) {
	realPrimary, _ := startRecordingRESPServer(t, map[string]string{"INFO": masterInfo()}) // the primary after the failover
	oldPrimary, _ := startRecordingRESPServer(t, map[string]string{"INFO": masterInfo()})  // back, writable
	s := &sentinel{
		name: "m", selfID: "self", quorum: 2, configEpoch: 5, adoptedEpoch: 5,
		primaryAddr: realPrimary, knownReplicas: []string{oldPrimary},
		monitored: newMonitoredSet(realPrimary, []string{oldPrimary}),
		votedFor:  map[int64]string{},
		dialRESP:  func(addr string) (*respClient, error) { return dialRESPClient(addr, "", "", time.Second) },
	}
	srv := &sentinelServer{s: s}

	_, err := srv.Announce(context.Background(), &kryptonkvsentinelv1.AnnounceRequest{MonitorName: "m", Epoch: 6, NewPrimaryAddr: oldPrimary, CandidateId: "nobody-ever-ran-this"})

	require.Error(t, err)
	assert.Equal(t, codes.FailedPrecondition, status.Code(err))
	assert.Contains(t, err.Error(), "can still reach the primary it has")
	assert.Equal(t, realPrimary, s.MasterAddr(), "the real primary is kept")
	assert.EqualValues(t, 5, s.adoptedEpoch)
	assert.EqualValues(t, 5, s.configEpoch, "and the epoch was not moved either")
}

// What must still go through: the primary is gone (a failover follows its loss), or has been demoted, or it
// is the same node again (a repeat), or the Announce is not a replacement at all.
func TestAnAnnounceIsAdoptedWhenTheSittingPrimaryIsGoneDemotedOrTheSame(t *testing.T) {
	newPrimary, _ := startRecordingRESPServer(t, map[string]string{"INFO": masterInfo()})
	dead := "127.0.0.1:1" // nothing listens
	demoted, _ := startRecordingRESPServer(t, map[string]string{"INFO": infoReply("slave")})
	dial := func(addr string) (*respClient, error) { return dialRESPClient(addr, "", "", time.Second) }
	for name, sitting := range map[string]string{"gone": dead, "demoted": demoted} {
		s := &sentinel{
			name: "m", selfID: "self", quorum: 2, configEpoch: 5, adoptedEpoch: 5,
			primaryAddr: sitting, knownReplicas: []string{newPrimary},
			monitored: newMonitoredSet(sitting, []string{newPrimary}),
			votedFor:  map[int64]string{}, dialRESP: dial,
		}
		_, err := (&sentinelServer{s: s}).Announce(context.Background(), &kryptonkvsentinelv1.AnnounceRequest{MonitorName: "m", Epoch: 6, NewPrimaryAddr: newPrimary, CandidateId: "winner#1"})
		require.NoError(t, err, name)
		assert.Equal(t, newPrimary, s.MasterAddr(), name)
	}

	// The same node announced again, at the same epoch: a repeat, nothing is replaced.
	same, _ := startRecordingRESPServer(t, map[string]string{"INFO": masterInfo()})
	s := &sentinel{name: "m", selfID: "self", quorum: 2, configEpoch: 6, adoptedEpoch: 6, primaryAddr: same,
		monitored: newMonitoredSet(same, nil), votedFor: map[int64]string{}, dialRESP: dial}
	assert.NoError(t, s.checkSittingPrimaryGone(same, 6))
	assert.NoError(t, s.checkSittingPrimaryGone(same, 7), "naming the node it already has replaces nothing")
	assert.NoError(t, s.checkSittingPrimaryGone("127.0.0.1:2", 6), "an epoch that is not newer than the adopted one is not a replacement")
}

// --- peers cannot make a sentinel look up names at will ---

// countingResolver is a resolver that says how many lookups were made, and of what.
func countingResolver(names map[string][]string) (addrResolver, func() []string) {
	var mu sync.Mutex
	var seen []string
	r := fakeNet(names)
	inner := r.lookup
	r.lookup = func(host string) ([]string, error) {
		mu.Lock()
		seen = append(seen, host)
		mu.Unlock()
		return inner(host)
	}
	return r, func() []string { mu.Lock(); defer mu.Unlock(); return append([]string(nil), seen...) }
}

func lookupFixture(t *testing.T) (*sentinel, func() []string) {
	t.Helper()
	r, lookups := countingResolver(map[string][]string{"db-a.example": {"10.0.0.1"}, "db-b.example": {"10.0.0.2"}})
	s := &sentinel{
		name: "m", selfID: "self", quorum: 2, primaryAddr: "db-a.example:6379", knownReplicas: []string{"db-b.example:6379"},
		monitored: newMonitoredSet("db-a.example:6379", []string{"db-b.example:6379"}),
		resolver:  r, votedFor: map[int64]string{},
	}
	return s, lookups
}

func TestANameOnAPortNoMonitoredNodeHasIsNotLookedUp(t *testing.T) {
	s, lookups := lookupFixture(t)
	for _, addr := range []string{"attacker.example:9999", "evil.test:1", "10.9.9.9:22"} {
		_, ok := s.localNodeAddr(addr)
		assert.False(t, ok, addr)
	}
	for _, l := range lookups() {
		assert.NotContains(t, []string{"attacker.example", "evil.test"}, l, "a name no monitored port could match was looked up")
	}

	_, ok := s.localNodeAddr("db-b.example:6379")
	assert.True(t, ok, "an exact spelling is a match without a lookup")
	got, ok := s.localNodeAddr("10.0.0.2:6379")
	assert.True(t, ok, "and another spelling of a monitored node still resolves")
	assert.Equal(t, "db-b.example:6379", got)
}

func TestAnAnnounceWithAnImplausibleEpochCostsNoLookup(t *testing.T) {
	s, lookups := lookupFixture(t)
	srv := &sentinelServer{s: s}

	_, err := srv.Announce(context.Background(), &kryptonkvsentinelv1.AnnounceRequest{MonitorName: "m", Epoch: maxEpochJump + 100, NewPrimaryAddr: "attacker.example:6379", CandidateId: "x#1"})

	assert.Equal(t, codes.InvalidArgument, status.Code(err))
	assert.Empty(t, lookups(), "refused before any name was looked up")
}

// Names on a monitored port that nothing has resolved before are looked up within a budget; one already remembered
// costs nothing; and the budget comes back with time.
func TestNewNamesAMonitoredPortAcceptsAreLookedUpWithinABudget(t *testing.T) {
	s, lookups := lookupFixture(t)
	clock := time.Unix(1000, 0)
	s.peerLookups.now = func() time.Time { return clock }
	attackers := func() int { // the monitored nodes' own lookups are not the budget's
		n := 0
		for _, l := range lookups() {
			if strings.HasSuffix(l, ".attacker.example") {
				n++
			}
		}
		return n
	}

	for i := 0; i < 200; i++ {
		_, _ = s.localNodeAddr(fmt.Sprintf("n%d.attacker.example:6379", i))
	}
	made := attackers()
	assert.LessOrEqual(t, made, peerLookupBurst, "200 new names, at most the burst of them looked up")
	assert.Greater(t, made, 0)

	clock = clock.Add(2 * time.Second) // 10 tokens
	for i := 200; i < 400; i++ {
		_, _ = s.localNodeAddr(fmt.Sprintf("n%d.attacker.example:6379", i))
	}
	assert.LessOrEqual(t, attackers()-made, 2*peerLookupsPerSecond+1, "the budget refilled at its rate and no faster")

	// A literal address is never a lookup.
	n := len(lookups())
	_, _ = s.localNodeAddr("10.7.7.7:6379")
	assert.Equal(t, n, len(lookups()))
}

/*
 * misconfigured tests
 */
// A primary whose credentials or certificate this sentinel is refused by is up.
// Counting it as down fails over a live primary that keeps taking writes and
// then cannot be demoted, because the same credentials fail against it again.

func TestIsNodeMisconfiguredSeparatesRefusalFromDown(t *testing.T) {
	assert.False(t, isNodeMisconfigured(nil))
	assert.False(t, isNodeMisconfigured(errors.New("connection refused")))
	assert.False(t, isNodeMisconfigured(&net.OpError{Op: "dial", Err: errors.New("i/o timeout")}))
	assert.True(t, isNodeMisconfigured(&nodeMisconfiguredError{err: errors.New("AUTH rejected")}))
	assert.True(t, isNodeMisconfigured(fmt.Errorf("wrapped: %w", &nodeMisconfiguredError{err: errors.New("AUTH rejected")})))
}

func TestRejectedAuthIsMisconfiguredNotDown(t *testing.T) {
	addr := startFakeRESPServer(t, map[string]string{
		"AUTH wrong": "-WRONGPASS invalid username-password pair or user is disabled.\r\n",
	})
	_, err := dialRESPClient(addr, "", "wrong", time.Second)
	require.Error(t, err)
	assert.True(t, isNodeMisconfigured(err))

	// An unreachable address stays an ordinary failure.
	lis, lerr := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, lerr)
	closed := lis.Addr().String()
	require.NoError(t, lis.Close())
	_, err = dialRESPClient(closed, "", "secret", time.Second)
	require.Error(t, err)
	assert.False(t, isNodeMisconfigured(err))
}

func TestUntrustedCertificateIsMisconfiguredNotDown(t *testing.T) {
	cert, key := writeSelfSignedCert(t)
	srv := startTLSRESPServer(t, cert, key, false)
	// System roots only: the test certificate is self-signed.
	untrusting, err := monitorTLSOptions{enabled: true}.build()
	require.NoError(t, err)
	_, err = dialRESPClientTLS(srv.addr, "", "monitor-secret", 2*time.Second, untrusting)
	require.Error(t, err)
	assert.True(t, isNodeMisconfigured(err), "a failed verification means the node answered the handshake: %v", err)

	// A node that does not speak TLS at all is reachable too.
	plain := startFakeRESPServer(t, map[string]string{})
	_, err = dialRESPClientTLS(plain, "", "", 2*time.Second, untrusting)
	require.Error(t, err)
	assert.True(t, isNodeMisconfigured(err), "%v", err)
}

func TestTickNeverCountsARefusingPrimaryAsDown(t *testing.T) {
	disableElectionJitter(t)
	addr := startFakeRESPServer(t, map[string]string{
		"AUTH wrong": "-WRONGPASS invalid username-password pair or user is disabled.\r\n",
	})
	s := &sentinel{
		name: "m", downAfter: 2, quorum: 1, primaryAddr: addr,
		dialRESP: func(addr string) (*respClient, error) { return dialRESPClient(addr, "", "wrong", time.Second) },
	}
	ctx := context.Background()
	for range 10 {
		s.tick(ctx)
	}
	assert.False(t, s.sdown, "a primary that refuses our credentials is not down")
	assert.False(t, s.odown)
	assert.Zero(t, s.consecutiveFailures)
	assert.True(t, s.misconfigured)
	assert.Equal(t, addr, s.MasterAddr(), "no failover was run")
}

func TestRefusalAfterRealFailuresPausesTheStreakAndDoesNotEndIt(t *testing.T) {
	disableElectionJitter(t)
	addr := startFakeRESPServer(t, map[string]string{
		"AUTH wrong": "-WRONGPASS invalid username-password pair or user is disabled.\r\n",
	})
	refuse := false
	s := &sentinel{
		name: "m", downAfter: 3, quorum: 1, primaryAddr: addr,
		dialRESP: func(addr string) (*respClient, error) {
			if refuse {
				return dialRESPClient(addr, "", "wrong", time.Second)
			}
			return nil, errors.New("connection refused")
		},
	}
	ctx := context.Background()
	s.tick(ctx)
	s.tick(ctx)
	require.Equal(t, 2, s.consecutiveFailures)

	refuse = true
	s.tick(ctx)
	assert.Equal(t, 2, s.consecutiveFailures, "a refusal is an answer, but it does not forget the dead pings before it")
	assert.False(t, s.sdown, "and it is not down while it is answering")

	// A front end that alternates refusals and silence reaches SDOWN on the silences.
	refuse = false
	s.tick(ctx)
	assert.Equal(t, 3, s.consecutiveFailures)
	assert.True(t, s.sdown, "the third dead ping, refusals between them or not")
	refuse = true
	s.tick(ctx)
	assert.False(t, s.sdown, "an answer clears the view for as long as it lasts")
	refuse = false
	s.tick(ctx)
	assert.True(t, s.sdown, "and the next silence is counted from where it was, not from nothing")
}

func TestMisconfiguredPrimaryIsRecoveredFromWhenCredentialsWork(t *testing.T) {
	disableElectionJitter(t)
	addr := startFakeRESPServer(t, map[string]string{
		"PING":       "+PONG\r\n",
		"AUTH wrong": "-WRONGPASS invalid username-password pair or user is disabled.\r\n",
	})
	pass := "wrong"
	s := &sentinel{
		name: "m", downAfter: 2, quorum: 1, primaryAddr: addr,
		dialRESP: func(addr string) (*respClient, error) { return dialRESPClient(addr, "", pass, time.Second) },
	}
	ctx := context.Background()
	s.tick(ctx)
	require.True(t, s.misconfigured)

	pass = ""
	s.tick(ctx)
	assert.False(t, s.misconfigured, "the alert state ends once the node accepts us again")
	assert.False(t, s.sdown)
}

func TestFailoverAbortsWhenThePrimaryRefusesButAnswers(t *testing.T) {
	disableElectionJitter(t)
	primary := startFakeRESPServer(t, map[string]string{
		"AUTH wrong": "-WRONGPASS invalid username-password pair or user is disabled.\r\n",
	})
	replica, replicaRec := startRecordingRESPServer(t, map[string]string{
		"INFO": candidateInfoReplyFrom(primary, true, 1),
	})
	s := &sentinel{
		name: "m", selfID: "self:1", quorum: 1, primaryAddr: primary, knownReplicas: []string{replica},
		failoverInFlight: true,
		dialRESP: func(addr string) (*respClient, error) {
			if addr == primary {
				return dialRESPClient(addr, "", "wrong", time.Second)
			}
			return dialRESPClient(addr, "", "", time.Second)
		},
	}
	s.runFailover(context.Background(), 1)

	assert.Equal(t, primary, s.MasterAddr(), "a live primary must not be replaced")
	assert.NotContains(t, replicaRec.commands(), "REPLICAOF NO ONE")
	assert.False(t, s.failoverInFlight)
}

/*
 * partition demotion tests
 */
// A sentinel that can reach a primary A and a replica B, but none of its peers,
// sees no newer failover only because it hears nothing. If the peers have in fact
// promoted B, demoting it throws away what it has taken since.
// A node answering as a master is demoted only on the word of a quorum.

func partitionFixture(t *testing.T, quorum int, peers map[string]statePeer) (*sentinel, *roleServer) {
	t.Helper()
	primary := startRoleServer(t, infoFor("master", "", ""), 0)
	stray := startRoleServer(t, infoFor("master", "", ""), 0)
	names := make([]string, 0, len(peers))
	for name := range peers {
		names = append(names, name)
	}
	return &sentinel{
		name: "m", selfID: "self", quorum: quorum,
		primaryAddr: primary.addr, knownReplicas: []string{stray.addr},
		monitored: newMonitoredSet(primary.addr, []string{stray.addr}),
		votedFor:  map[int64]string{},
		peers:     names, dialRESP: liveDial, dialPeer: peersByName(peers),
	}, stray
}

func demoted(stray *roleServer) bool {
	return strings.Contains(strings.Join(stray.commands(), "|"), "REPLICAOF")
}

func TestAMinoritySentinelDoesNotDemoteAMaster(t *testing.T) {
	// Quorum 2 of 3, and neither peer answers.
	s, stray := partitionFixture(t, 2, map[string]statePeer{})
	s.peers = []string{"p1", "p2"}

	reconcileRounds(s, masterSightingsNeeded*3)
	assert.False(t, demoted(stray), "silence from the peers is not agreement")
	assert.Empty(t, s.masterSightings, "and nothing accumulates toward a later demotion")
}

func TestAMasterIsDemotedOnceAQuorumHasBeenHeardAndNoneIsAhead(t *testing.T) {
	s, stray := partitionFixture(t, 2, map[string]statePeer{
		"p1": {resp: stateResp(0, 0, "")},
	})
	reconcileRounds(s, masterSightingsNeeded)
	assert.True(t, demoted(stray), "this sentinel and one peer are a quorum of 2, and agree")
}

func TestAMasterIsNotDemotedWhileAPeerIsAhead(t *testing.T) {
	// An election the peer has seen and this sentinel has not: the master may be
	// about to be, or already is, the primary.
	s, stray := partitionFixture(t, 2, map[string]statePeer{
		"p1": {resp: stateResp(0, 5, "")},
		"p2": {resp: stateResp(0, 0, "")},
	})
	reconcileRounds(s, masterSightingsNeeded*2)
	assert.False(t, demoted(stray))
}

func TestTheSightingCountStartsAgainAfterAPartitionHeals(t *testing.T) {
	peers := map[string]statePeer{}
	s, stray := partitionFixture(t, 2, peers)
	s.peers = []string{"p1"}

	reconcileRounds(s, masterSightingsNeeded*2) // partitioned: p1 unreachable
	assert.False(t, demoted(stray))

	peers["p1"] = statePeer{resp: stateResp(0, 0, "")} // healed; dialPeer reads the same map
	reconcileRounds(s, masterSightingsNeeded-1)
	assert.False(t, demoted(stray), "the earlier rounds do not count toward it")
	s.reconcileReplicas()
	assert.True(t, demoted(stray))
}

func TestAQuorumOfOneNeedsNoPeers(t *testing.T) {
	s, stray := partitionFixture(t, 1, map[string]statePeer{})
	reconcileRounds(s, masterSightingsNeeded)
	assert.True(t, demoted(stray), "a lone sentinel is its own quorum")
}

// --- R7-L26: the holes in the check that nothing newer exists ----------------------------

func TestAPeersImplausibleConfigEpochDoesNotBlockDemotionForEveryone(t *testing.T) {
	s, stray := partitionFixture(t, 2, map[string]statePeer{
		"p1": {resp: stateResp(0, 1<<40, "")}, // a claim no election could have reached
	})
	reconcileRounds(s, masterSightingsNeeded)
	assert.True(t, demoted(stray), "a configEpoch further ahead than an Announce could be is not weighed")

	s, stray = partitionFixture(t, 2, map[string]statePeer{
		"p1": {resp: stateResp(0, 7, "")}, // an election that did not complete, plausibly
	})
	reconcileRounds(s, masterSightingsNeeded)
	assert.False(t, demoted(stray), "one within reach still holds demotion back")
}

func TestASentinelThatBackedAFailoverItHasNotHeardAdoptedDoesNotDemote(t *testing.T) {
	s, stray := partitionFixture(t, 2, map[string]statePeer{
		"p1": {resp: stateResp(0, 0, "")},
	})
	s.voteCooldown = time.Minute
	// It granted its vote to a candidate at epoch 3 and has not heard the failover adopted
	// (adoptedEpoch is 0): the Announce may simply have missed it.
	s.lastVoteCandidate, s.lastVoteEpoch, s.lastVoteForOther = "candidate-A", 3, time.Now()
	reconcileRounds(s, masterSightingsNeeded*2)
	assert.False(t, demoted(stray), "what it sees is not 'nothing newer', it is what it has not heard")

	s.mu.Lock()
	s.lastVoteForOther = time.Now().Add(-2 * time.Minute) // the cooldown is over: that candidate died, say
	s.mu.Unlock()
	reconcileRounds(s, masterSightingsNeeded)
	assert.True(t, demoted(stray))
}

// pollOldPrimary demotes a node that came back answering as a master, and it needs the same
// agreement. A sentinel that ran a failover, then lost its peers while still reaching the
// nodes, would otherwise send REPLICAOF to the node the fleet failed over to in the meantime.
func oldPrimaryFixture(t *testing.T, quorum int, peers map[string]statePeer) (*sentinel, *roleServer) {
	t.Helper()
	current := startRoleServer(t, infoFor("master", "", ""), 0)
	old := startRoleServer(t, infoFor("master", "", ""), 0)
	names := make([]string, 0, len(peers))
	for name := range peers {
		names = append(names, name)
	}
	return &sentinel{
		name: "m", selfID: "self", quorum: quorum,
		primaryAddr: current.addr, oldPrimaryAddr: old.addr,
		monitored: newMonitoredSet(current.addr, []string{old.addr}),
		votedFor:  map[int64]string{},
		peers:     names, dialRESP: liveDial, dialPeer: peersByName(peers),
	}, old
}

func TestAMinoritySentinelDoesNotDemoteARejoinedOldPrimary(t *testing.T) {
	s, old := oldPrimaryFixture(t, 2, map[string]statePeer{})
	s.peers = []string{"p1", "p2"} // quorum 2 of 3, and neither answers

	s.pollOldPrimary()

	assert.False(t, demoted(old), "silence from the peers is not agreement")
	assert.Equal(t, old.addr, s.oldPrimaryAddr, "and it is still to be looked at, once they can be heard")
}

func TestARejoinedOldPrimaryIsNotDemotedWhileAPeerIsAhead(t *testing.T) {
	s, old := oldPrimaryFixture(t, 2, map[string]statePeer{
		"p1": {resp: stateResp(0, 5, "")},
		"p2": {resp: stateResp(0, 0, "")},
	})
	s.pollOldPrimary()
	assert.False(t, demoted(old))
	assert.Equal(t, old.addr, s.oldPrimaryAddr)
}

func TestARejoinedOldPrimaryIsDemotedOnceAQuorumAgrees(t *testing.T) {
	s, old := oldPrimaryFixture(t, 2, map[string]statePeer{"p1": {resp: stateResp(0, 0, "")}})
	s.pollOldPrimary()
	assert.True(t, demoted(old), "this sentinel and one peer are a quorum of 2, and agree")
	assert.Empty(t, s.oldPrimaryAddr)
}

// A refusal for want of a quorum is not asked again at every tick: each ask costs the monitor loop a
// fixed 2 s when the peers cannot be heard, in every sentinel, with a line of log.
func TestARefusedDemotionOfARejoinedOldPrimaryIsNotAskedAgainAtOnce(t *testing.T) {
	s, old := oldPrimaryFixture(t, 2, map[string]statePeer{})
	s.peers = []string{"p1", "p2"}
	var dialed atomic.Int64 // the peers are asked in parallel
	inner := s.dialPeer
	s.dialPeer = func(addr string) (kryptonkvsentinelv1.SentinelClient, error) { dialed.Add(1); return inner(addr) }
	asked := func() int64 { return dialed.Load() }
	var logs strings.Builder
	prev := log.Writer()
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(prev) })

	s.pollOldPrimary()
	first := asked()
	require.Positive(t, first, "the first one asks the peers")
	for range 20 {
		s.pollOldPrimary()
	}

	assert.Equal(t, first, asked(), "and the next ticks do not")
	assert.Equal(t, 1, strings.Count(logs.String(), "not demoting it"), "one line, not one a tick")
	assert.False(t, demoted(old))
	assert.Equal(t, old.addr, s.oldPrimaryAddr, "still to be looked at")

	s.mu.Lock()
	s.oldPrimaryRefusedAt = time.Now().Add(-oldPrimaryRetryAfter - time.Second)
	s.mu.Unlock()
	s.pollOldPrimary()
	assert.Greater(t, asked(), first, "asked again once the wait is over")
}

// The wait after a refusal belongs to the pair it was for: another old primary rejoining, or a second
// failover, is a new question.
func TestTheWaitAfterARefusedDemotionIsForThatOldPrimaryAndThatPrimaryOnly(t *testing.T) {
	s := &sentinel{}
	assert.False(t, s.oldPrimaryBackingOff("p1:1", "new:1"), "nothing refused yet")

	s.oldPrimaryRefusedAt, s.oldPrimaryRefusedFor = time.Now(), [2]string{"p1:1", "new:1"}
	assert.True(t, s.oldPrimaryBackingOff("p1:1", "new:1"))
	assert.False(t, s.oldPrimaryBackingOff("p2:1", "new:1"), "another old primary rejoining is asked about at once")
	assert.False(t, s.oldPrimaryBackingOff("p1:1", "newer:1"), "and so is the same one after another failover")

	s.oldPrimaryRefusedAt = time.Now().Add(-oldPrimaryRetryAfter - time.Second)
	assert.False(t, s.oldPrimaryBackingOff("p1:1", "new:1"), "and the wait ends")
}

/*
 * restarted sentinel tests
 */
// A sentinel started after the primary died has a failing streak that begins at
// its own start, so a bound measured from it refuses every replica whose link has
// been down since the real failure, and the failover is retried forever.

func TestCandidateWindowIsAbsoluteOnlyForAPrimaryThisSentinelSawAnswer(t *testing.T) {
	s := &sentinel{downAfter: 3, pingInterval: time.Second, primaryAddr: "10.0.0.1:6379"}
	s.consecutiveFailures, s.failingSince = 4, time.Now()

	w := s.candidateWindowLocked()
	assert.Zero(t, w.maxLinkDown, "never saw it answer: when it failed is unknown")
	assert.Equal(t, 30*time.Second, w.relativeSlack)

	s.notePrimaryAnswered("10.0.0.1:6379")
	w = s.candidateWindowLocked()
	assert.Equal(t, 30*time.Second, w.maxLinkDown.Round(time.Second))
	assert.Zero(t, w.relativeSlack)

	// An answer from another address, or from before the primary changed, says
	// nothing about the current one.
	s.notePrimaryAnswered("10.0.0.9:6379")
	s.primaryAddr, s.primaryAnsweredAddr = "10.0.0.2:6379", ""
	assert.NotZero(t, s.candidateWindowLocked().relativeSlack)
	s.notePrimaryAnswered("10.0.0.1:6379")
	assert.Empty(t, s.primaryAnsweredAddr, "an address that is not the primary is not recorded")
}

func TestPickCandidateRanksReplicasAgainstEachOtherWhenTheFailureTimeIsUnknown(t *testing.T) {
	a := replicaServing(t, candidateInfoReply(true, 600))
	b := replicaServing(t, candidateInfoReply(true, 601))
	want := candidateCriteria{oldPrimary: testOldPrimary, relativeSlack: 30 * time.Second}

	got, ok := candidateSentinel().pickCandidate(want, []string{a, b}, nil)
	require.True(t, ok, "both are as current as a replica can be shown to be")
	assert.Equal(t, a, got, "the one that lost the primary last")

	got, ok = candidateSentinel().pickCandidate(want, []string{a, b}, []string{b})
	require.True(t, ok)
	assert.Equal(t, b, got, "--replica-priority still decides among the eligible")
}

func TestPickCandidateRelativeStillRefusesAReplicaMuchStalerThanTheRest(t *testing.T) {
	tenDays := replicaServing(t, candidateInfoReply(true, 10*24*3600))
	recent := replicaServing(t, candidateInfoReply(true, 600))
	want := candidateCriteria{oldPrimary: testOldPrimary, relativeSlack: 30 * time.Second}

	got, ok := candidateSentinel().pickCandidate(want, []string{tenDays, recent}, []string{tenDays})
	require.True(t, ok)
	assert.Equal(t, recent, got, "not even by priority")

	unsynced := replicaServing(t, candidateInfoReply(false, 1))
	_, ok = candidateSentinel().pickCandidate(want, []string{unsynced}, nil)
	assert.False(t, ok, "the other eligibility rules are unchanged")
}

func TestRestartedSentinelFailsOverToReplicasDownSinceBeforeItStarted(t *testing.T) {
	disableElectionJitter(t)
	a, aRec := startRecordingRESPServer(t, map[string]string{"INFO": candidateInfoReply(true, 600)})
	b, _ := startRecordingRESPServer(t, map[string]string{"INFO": candidateInfoReply(true, 601)})
	s := &sentinel{
		name: "m", selfID: "self:1", quorum: 1, downAfter: 5, pingInterval: 5 * time.Second,
		primaryAddr: testOldPrimary, knownReplicas: []string{a, b},
		consecutiveFailures: 5, failingSince: time.Now().Add(-25 * time.Second), failoverInFlight: true,
		monitored: newMonitoredSet(testOldPrimary, []string{a, b}), dialRESP: liveDial,
	}
	s.runFailover(context.Background(), 1)

	assert.Contains(t, aRec.commands(), "REPLICAOF NO ONE")
	assert.Equal(t, a, s.MasterAddr())
}

func TestSentinelThatWatchedTheFailureStillRefusesAStaleLoneReplica(t *testing.T) {
	disableElectionJitter(t)
	stale, rec := startRecordingRESPServer(t, map[string]string{"INFO": candidateInfoReply(true, 10*24*3600)})
	s := &sentinel{
		name: "m", selfID: "self:1", quorum: 1, downAfter: 3, pingInterval: time.Second,
		primaryAddr: testOldPrimary, knownReplicas: []string{stale},
		primaryAnsweredAddr: testOldPrimary, consecutiveFailures: 3, failingSince: time.Now().Add(-3 * time.Second),
		failoverInFlight: true, monitored: newMonitoredSet(testOldPrimary, []string{stale}), dialRESP: liveDial,
	}
	s.runFailover(context.Background(), 1)

	assert.NotContains(t, rec.commands(), "REPLICAOF NO ONE")
	assert.Equal(t, testOldPrimary, s.MasterAddr())
}

func TestTickRecordsThatThePrimaryAnswered(t *testing.T) {
	addr := startFakeRESPServer(t, map[string]string{"PING": "+PONG\r\n"})
	s := &sentinel{name: "m", downAfter: 2, primaryAddr: addr, dialRESP: liveDial}
	s.tick(context.Background())
	assert.Equal(t, addr, s.primaryAnsweredAddr)
}

// A restarted sentinel has not seen the primary answer, but the one before it
// did, and saved when; without it the only bound was relative, and a replica whose
// link had been down for three days was promoted for being the only one reachable.
func TestARestartedSentinelBoundsStalenessFromWhenThePrimaryLastAnswered(t *testing.T) {
	s := &sentinel{downAfter: 3, pingInterval: time.Second, primaryAddr: "10.0.0.1:6379"}
	s.lastAnswered, s.lastAnsweredAddr = time.Now().Add(-time.Hour), "10.0.0.1:6379"

	w := s.candidateWindowLocked()
	assert.Zero(t, w.relativeSlack, "it is not relative any more")
	assert.InDelta(t, (time.Hour + 30*time.Second).Seconds(), w.maxLinkDown.Seconds(), 5)

	threeDays := replicaServing(t, candidateInfoReply(true, 259200))
	fortyMinutes := replicaServing(t, candidateInfoReply(true, 40*60))
	want := candidateCriteria{oldPrimary: testOldPrimary, maxLinkDown: w.maxLinkDown}
	_, ok := candidateSentinel().pickCandidate(want, []string{threeDays}, nil)
	assert.False(t, ok, "the only reachable replica, with its link down for three days, is not promoted")
	got, ok := candidateSentinel().pickCandidate(want, []string{threeDays, fortyMinutes}, nil)
	require.True(t, ok)
	assert.Equal(t, fortyMinutes, got)

	// An answer recorded for another address says nothing about this primary.
	s.lastAnsweredAddr = "10.0.0.9:6379"
	assert.NotZero(t, s.candidateWindowLocked().relativeSlack)
}

func TestWhenThePrimaryLastAnsweredIsSavedAndOnlyKeptForTheSamePrimary(t *testing.T) {
	dir := t.TempDir()
	s := persistentSentinel(t, dir)
	s.notePrimaryAnswered("a:6379")

	restarted := persistentSentinel(t, dir)
	assert.Equal(t, "a:6379", restarted.lastAnsweredAddr)
	assert.WithinDuration(t, time.Now(), restarted.lastAnswered, 5*time.Second)
	assert.Zero(t, restarted.candidateWindowLocked().relativeSlack, "a restart keeps the absolute bound")
	assert.NotZero(t, restarted.candidateWindowLocked().maxLinkDown)

	// After a failover to another node the old record is for a node that is not the primary.
	s.applyAnnounce(4, "b:6379")
	again := persistentSentinel(t, dir)
	assert.NotEqual(t, again.primaryAddr, again.lastAnsweredAddr)
	assert.NotZero(t, again.candidateWindowLocked().relativeSlack)
}

/*
 * secret file tests
 */
// --- credentials can come from a mounted secret file -------------------

func TestSecretFromEnvReadsTheVariableThenTheFile(t *testing.T) {
	const name = "KRYPTONKV_TEST_SECRET"
	file := filepath.Join(t.TempDir(), "secret")
	require.NoError(t, os.WriteFile(file, []byte("from-file\n"), 0o600))

	t.Setenv(name, "")
	t.Setenv(name+"_FILE", "")
	got, err := secretFromEnv(name)
	require.NoError(t, err)
	assert.Empty(t, got, "neither set means no credential")

	t.Setenv(name+"_FILE", file)
	got, err = secretFromEnv(name)
	require.NoError(t, err)
	assert.Equal(t, "from-file", got, "a trailing newline is not part of the secret")

	t.Setenv(name, "from-env")
	got, err = secretFromEnv(name)
	require.NoError(t, err)
	assert.Equal(t, "from-env", got, "the variable itself wins over the file")
}

func TestSecretFromEnvRefusesAFileThatCannotSupplyTheSecret(t *testing.T) {
	const name = "KRYPTONKV_TEST_SECRET"
	t.Setenv(name, "")

	t.Setenv(name+"_FILE", filepath.Join(t.TempDir(), "missing"))
	_, err := secretFromEnv(name)
	assert.Error(t, err)

	empty := filepath.Join(t.TempDir(), "empty")
	require.NoError(t, os.WriteFile(empty, []byte(" \n\t"), 0o600))
	t.Setenv(name+"_FILE", empty)
	_, err = secretFromEnv(name)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "empty", "an unpopulated secrets mount must stop the start, not drop authentication")
}

// --- the password files are checked like the key files ---

func TestSecretFromEnvWarnsAboutAFileOtherUsersCanRead(t *testing.T) {
	const name = "KRYPTONKV_TEST_SECRET"
	dir := filepath.Join(t.TempDir(), "open")
	require.NoError(t, os.Mkdir(dir, 0o755))
	require.NoError(t, os.Chmod(dir, 0o755))
	cases := map[string]struct {
		mode os.FileMode
		warn bool
	}{
		"readable by everyone, in a directory anyone can enter": {0o644, true},
		"writable by others": {0o666, true},
		"owner only":         {0o600, false},
	}
	for label, tc := range cases {
		t.Run(label, func(t *testing.T) {
			file := filepath.Join(dir, "secret")
			require.NoError(t, os.WriteFile(file, []byte("from-file\n"), 0o600))
			require.NoError(t, os.Chmod(file, tc.mode))
			t.Setenv(name, "")
			t.Setenv(name+"_FILE", file)
			var logs strings.Builder
			log.SetOutput(&logs)
			t.Cleanup(func() { log.SetOutput(os.Stderr) })

			got, err := secretFromEnv(name)

			require.NoError(t, err, "a warning, not a refusal")
			assert.Equal(t, "from-file", got)
			if tc.warn {
				assert.Contains(t, logs.String(), name+"_FILE "+file)
				assert.Contains(t, logs.String(), "users other than its owner")
			} else {
				assert.Empty(t, logs.String())
			}
		})
	}
}

/*
 * unfinished failover tests
 */
// A failover leader that dies after REPLICAOF NO ONE and the repoint, before it
// records the result or announces it, leaves a master among the replicas with the
// others following it. The other sentinels must complete that failover, not wait
// for the leader to come back.

func masterInfoBody() string { return infoReply("master") }

func TestFindPromotedReplicaSeesAMasterAndItsFollowers(t *testing.T) {
	promoted, _ := startRecordingRESPServer(t, map[string]string{"INFO": masterInfoBody()})
	follower, _ := startRecordingRESPServer(t, map[string]string{"INFO": candidateInfoReplyFrom(promoted, true, -1)})
	stray, _ := startRecordingRESPServer(t, map[string]string{"INFO": candidateInfoReply(true, 40)}) // still on the dead primary

	got := candidateSentinel().findPromotedReplica(testOldPrimary, []string{promoted, follower, stray})
	assert.Equal(t, promoted, got.addr)
	assert.False(t, got.ambiguous)
	assert.Equal(t, 1, got.followers)
	assert.True(t, got.following[follower])
	assert.False(t, got.following[stray])

	none := candidateSentinel().findPromotedReplica(testOldPrimary, []string{stray})
	assert.Empty(t, none.addr)
}

func TestFindPromotedReplicaChoosesTheMasterAReplicaFollows(t *testing.T) {
	a, _ := startRecordingRESPServer(t, map[string]string{"INFO": masterInfoBody()})
	b, _ := startRecordingRESPServer(t, map[string]string{"INFO": masterInfoBody()})
	followsA, _ := startRecordingRESPServer(t, map[string]string{"INFO": candidateInfoReplyFrom(a, true, -1)})
	followsB, _ := startRecordingRESPServer(t, map[string]string{"INFO": candidateInfoReplyFrom(b, true, -1)})

	// A master nobody follows is a stale primary or an operator's doing, not
	// what a failover produced, and it no longer makes the failover ambiguous.
	got := candidateSentinel().findPromotedReplica(testOldPrimary, []string{a, b, followsA})
	assert.Equal(t, a, got.addr)
	assert.False(t, got.ambiguous)
	assert.Equal(t, 1, got.followers)

	// Two masters each with a follower really are two promotions: not chosen between.
	both := candidateSentinel().findPromotedReplica(testOldPrimary, []string{a, b, followsA, followsB})
	assert.True(t, both.ambiguous)
	assert.Empty(t, both.addr)
	assert.ElementsMatch(t, []string{a, b}, both.masters)

	// Several masters and nothing to tell them apart: none is the promoted one.
	none := candidateSentinel().findPromotedReplica(testOldPrimary, []string{a, b})
	assert.Empty(t, none.addr)
	assert.False(t, none.ambiguous)
	assert.Len(t, none.masters, 2)
}

func unfinishedFailoverSentinel(replicas []string) *sentinel {
	return &sentinel{
		name: "m", selfID: "self:1", quorum: 1, downAfter: 3, pingInterval: time.Second,
		primaryAddr: testOldPrimary, knownReplicas: replicas, failoverInFlight: true,
		monitored: newMonitoredSet(testOldPrimary, replicas), dialRESP: liveDial,
	}
}

func TestFailoverAdoptsAReplicaAnEarlierLeaderAlreadyPromoted(t *testing.T) {
	disableElectionJitter(t)
	promoted, promotedRec := startRecordingRESPServer(t, map[string]string{"INFO": masterInfoBody()})
	follower, followerRec := startRecordingRESPServer(t, map[string]string{"INFO": candidateInfoReplyFrom(promoted, true, -1)})
	// The leader died mid-repoint: this one still follows the dead primary.
	stray, strayRec := startRecordingRESPServer(t, map[string]string{"INFO": candidateInfoReply(true, 40)})
	s := unfinishedFailoverSentinel([]string{follower, stray, promoted})

	s.runFailover(context.Background(), 2)

	host, port, _ := net.SplitHostPort(promoted)
	assert.Equal(t, promoted, s.MasterAddr(), "the dead primary is no longer published")
	assert.Equal(t, testOldPrimary, s.oldPrimaryAddr, "and is demoted if it comes back")
	assert.NotContains(t, promotedRec.commands(), "REPLICAOF NO ONE", "already a master: nothing to promote")
	assert.NotContains(t, strayRec.commands(), "REPLICAOF NO ONE", "and no second node is promoted beside it")
	assert.Contains(t, strayRec.commands(), "REPLICAOF "+host+" "+port, "the replica the leader never reached is repointed")
	assert.NotContains(t, followerRec.commands(), "REPLICAOF "+host+" "+port, "one that already follows it is not made to resync")
	assert.False(t, s.failoverInFlight)
	assert.Nil(t, s.pending)
}

func TestFailoverPrefersAnAlreadyPromotedReplicaOverPromotingAStray(t *testing.T) {
	disableElectionJitter(t)
	promoted, _ := startRecordingRESPServer(t, map[string]string{"INFO": masterInfoBody()})
	follower, _ := startRecordingRESPServer(t, map[string]string{"INFO": candidateInfoReplyFrom(promoted, true, -1)})
	stray, strayRec := startRecordingRESPServer(t, map[string]string{"INFO": candidateInfoReply(true, 40)})
	s := unfinishedFailoverSentinel([]string{stray, follower, promoted})
	s.replicaPriority = []string{stray}

	s.runFailover(context.Background(), 2)

	assert.Equal(t, promoted, s.MasterAddr(), "promoting the stray would leave two masters")
	assert.NotContains(t, strayRec.commands(), "REPLICAOF NO ONE")
}

// A lone master is adopted only on evidence that a failover promoted it.
func TestFailoverAdoptsALoneMasterThisSentinelRecordedPromoting(t *testing.T) {
	disableElectionJitter(t)
	promoted, rec := startRecordingRESPServer(t, map[string]string{"INFO": masterInfoBody()})
	s := unfinishedFailoverSentinel([]string{promoted})
	s.pending = &pendingPromotion{Epoch: 1, OldPrimary: testOldPrimary, Candidate: promoted}

	s.runFailover(context.Background(), 2)

	assert.Equal(t, promoted, s.MasterAddr())
	assert.NotContains(t, rec.commands(), "REPLICAOF NO ONE")
}

func TestFailoverAdoptsALoneMasterAPeerRecordedPromoting(t *testing.T) {
	disableElectionJitter(t)
	promoted, rec := startRecordingRESPServer(t, map[string]string{"INFO": masterInfoBody()})
	s := unfinishedFailoverSentinel([]string{promoted})
	leaderState := stateResp(0, 1, testOldPrimary, promoted)
	leaderState.PendingEpoch, leaderState.PendingOldPrimary, leaderState.PendingCandidate = 1, testOldPrimary, promoted
	s.peers = []string{"leader", "quiet"}
	s.dialPeer = peersByName(map[string]statePeer{
		"leader": {resp: leaderState},
		"quiet":  {resp: stateResp(0, 1, testOldPrimary, promoted)},
	})

	s.runFailover(context.Background(), 2)

	assert.Equal(t, promoted, s.MasterAddr(), "the dead leader's record is the evidence")
	assert.NotContains(t, rec.commands(), "REPLICAOF NO ONE")
}

func TestFailoverDoesNotAdoptAStaleMasterNobodyFollows(t *testing.T) {
	disableElectionJitter(t)
	// The old primary, back as a master with its stale data, and a replica that is
	// far too stale to promote, still pointing at the new primary that just died.
	stale, staleRec := startRecordingRESPServer(t, map[string]string{"INFO": masterInfoBody()})
	behind, behindRec := startRecordingRESPServer(t, map[string]string{"INFO": candidateInfoReply(true, 4000)})
	s := unfinishedFailoverSentinel([]string{stale, behind})
	s.primaryAnsweredAddr = testOldPrimary // absolute staleness bound: 30 s here, so 4,000 s is out
	s.peers = []string{"p1"}
	s.dialPeer = peersByName(map[string]statePeer{"p1": {resp: stateResp(0, 1, testOldPrimary, stale, behind)}})

	s.runFailover(context.Background(), 2)

	assert.Equal(t, testOldPrimary, s.MasterAddr(), "nothing is published: there is no healthy candidate and no evidence for the master")
	assert.False(t, s.failoverInFlight, "and the failover is retried on a later tick")
	for _, rec := range []*recordingRESPServer{staleRec, behindRec} {
		assert.NotContains(t, rec.commands(), "REPLICAOF NO ONE")
		for _, c := range rec.commands() {
			assert.NotContains(t, c, "REPLICAOF", "no replica is repointed at the stale master")
		}
	}
}

func TestFailoverDoesNotAdoptALoneMasterOnARecordForAnotherNode(t *testing.T) {
	disableElectionJitter(t)
	stale, _ := startRecordingRESPServer(t, map[string]string{"INFO": masterInfoBody()})
	s := unfinishedFailoverSentinel([]string{stale})
	// A record of promoting some other node, or at a later epoch than this
	// election's, is not evidence about this one.
	s.pending = &pendingPromotion{Epoch: 1, OldPrimary: testOldPrimary, Candidate: "10.9.9.9:6379"}
	later := stateResp(0, 1, testOldPrimary, stale)
	later.PendingEpoch, later.PendingOldPrimary, later.PendingCandidate = 5, testOldPrimary, stale
	s.peers = []string{"p1"}
	s.dialPeer = peersByName(map[string]statePeer{"p1": {resp: later}})

	s.runFailover(context.Background(), 2)

	assert.Equal(t, testOldPrimary, s.MasterAddr())
}

func TestFailoverRefusesToChooseBetweenTwoMasters(t *testing.T) {
	disableElectionJitter(t)
	a, aRec := startRecordingRESPServer(t, map[string]string{"INFO": masterInfoBody()})
	b, bRec := startRecordingRESPServer(t, map[string]string{"INFO": masterInfoBody()})
	s := unfinishedFailoverSentinel([]string{a, b})

	s.runFailover(context.Background(), 2)

	assert.Equal(t, testOldPrimary, s.MasterAddr())
	assert.False(t, s.failoverInFlight, "retried on a later tick")
	for _, rec := range []*recordingRESPServer{aRec, bRec} {
		assert.NotContains(t, rec.commands(), "REPLICAOF NO ONE")
	}
}

func TestAnnouncedFailoverIsStillAbortedWhenTheOldPrimaryAnswers(t *testing.T) {
	disableElectionJitter(t)
	primary := startFakeRESPServer(t, map[string]string{"PING": "+PONG\r\n"})
	promoted, _ := startRecordingRESPServer(t, map[string]string{"INFO": masterInfoBody()})
	follower, _ := startRecordingRESPServer(t, map[string]string{"INFO": candidateInfoReplyFrom(promoted, true, -1)})
	s := unfinishedFailoverSentinel([]string{follower, promoted})
	s.primaryAddr = primary
	s.monitored = newMonitoredSet(primary, []string{follower, promoted})

	s.runFailover(context.Background(), 2)

	require.Equal(t, primary, s.MasterAddr(), "a primary that answers was a false alarm, adopted node or not")
}

/*
 * vote count tests
 */
// --- votes are counted by voter, not by address ----------------------

// votingPeer grants every vote and says who it is.
type votingPeer struct {
	kryptonkvsentinelv1.SentinelClient
	voterID string
}

func (p votingPeer) RequestVote(context.Context, *kryptonkvsentinelv1.RequestVoteRequest, ...grpc.CallOption) (*kryptonkvsentinelv1.RequestVoteResponse, error) {
	return &kryptonkvsentinelv1.RequestVoteResponse{Granted: true, VoterId: p.voterID}, nil
}

func (p votingPeer) Announce(context.Context, *kryptonkvsentinelv1.AnnounceRequest, ...grpc.CallOption) (*kryptonkvsentinelv1.AnnounceResponse, error) {
	return &kryptonkvsentinelv1.AnnounceResponse{}, nil
}

func electionWithVoters(t *testing.T, quorum int, voters map[string]string) *sentinel {
	t.Helper()
	disableElectionJitter(t)
	candidateAddr, _ := startRecordingRESPServer(t, nil)
	peers := make([]string, 0, len(voters))
	byAddr := map[string]votingPeer{}
	for addr, id := range voters {
		peers = append(peers, addr)
		byAddr[addr] = votingPeer{voterID: id}
	}
	return &sentinel{
		name:          "m",
		selfID:        "self:1",
		quorum:        quorum,
		odown:         true,
		primaryAddr:   testOldPrimary,
		knownReplicas: []string{candidateAddr},
		peers:         peers,
		dialPeer: func(addr string) (kryptonkvsentinelv1.SentinelClient, error) {
			p, ok := byAddr[addr]
			if !ok {
				return nil, errors.New("unreachable")
			}
			return p, nil
		},
		dialRESP: func(addr string) (*respClient, error) { return dialRESPClient(addr, "", "", 0) },
	}
}

func TestTwoAddressesForOneSentinelCountAsOneVote(t *testing.T) {
	// Quorum 3 of {self, B, C}: B answers on two addresses, C is not there.
	s := electionWithVoters(t, 3, map[string]string{"10.0.0.2:1": "b:1", "vip-b:1": "b:1"})
	s.runElection(context.Background())
	assert.Equal(t, testOldPrimary, s.MasterAddr(), "self + B twice is two votes, short of quorum 3")
}

func TestAnAliasOfThisSentinelDoesNotVoteForIt(t *testing.T) {
	s := electionWithVoters(t, 2, map[string]string{"alias-of-self:1": "self:1"})
	s.runElection(context.Background())
	assert.Equal(t, testOldPrimary, s.MasterAddr(), "self counted once; its own alias adds nothing, so 1 of 2")
}

func TestDistinctVotersReachQuorum(t *testing.T) {
	s := electionWithVoters(t, 3, map[string]string{"10.0.0.2:1": "b:1", "10.0.0.3:1": "c:1"})
	s.runElection(context.Background())
	assert.NotEqual(t, testOldPrimary, s.MasterAddr(), "self + B + C is three votes")
}

// --- voters walked ahead of a candidate do not hold it back for good ---

// realVoter is a peer that is a real sentinel, reached through its RequestVote handler.
type realVoter struct {
	kryptonkvsentinelv1.SentinelClient
	g *sentinelServer
}

func (p realVoter) RequestVote(ctx context.Context, req *kryptonkvsentinelv1.RequestVoteRequest, _ ...grpc.CallOption) (*kryptonkvsentinelv1.RequestVoteResponse, error) {
	return p.g.RequestVote(ctx, req)
}

func (p realVoter) Announce(context.Context, *kryptonkvsentinelv1.AnnounceRequest, ...grpc.CallOption) (*kryptonkvsentinelv1.AnnounceResponse, error) {
	return &kryptonkvsentinelv1.AnnounceResponse{}, nil
}

// forgeJumps asks s for a vote at configEpoch+maxEpochJump, as a caller with the peer password can, n
// times, with the epoch credit refilled between the requests (about 17 minutes each in real time).
func forgeJumps(t *testing.T, s *sentinel, n int) {
	t.Helper()
	for i := range n {
		s.mu.Lock()
		s.epochCreditAt = time.Now().Add(-2 * maxEpochJump * epochCreditEvery)
		s.refillEpochCreditLocked()
		next := s.configEpoch + maxEpochJump
		s.mu.Unlock()
		require.True(t, s.handleVoteRequest(next, fmt.Sprintf("ghost%d", i)), "forged request %d", i)
	}
}

func TestVotersWalkedAheadByForgedRequestsDoNotBlockElectionsForGood(t *testing.T) {
	newVoter := func(id string) *sentinel {
		return &sentinel{name: "m", selfID: id, votedFor: map[int64]string{}, quorum: 2}
	}
	b, c := newVoter("b:1"), newVoter("c:1")
	forgeJumps(t, b, 3) // B at 3072
	forgeJumps(t, c, 2) // C at 2048
	require.EqualValues(t, 3*maxEpochJump, b.configEpoch)
	require.EqualValues(t, 2*maxEpochJump, c.configEpoch)

	s := electionWithVoters(t, 2, nil)
	s.peers = []string{"b", "c"}
	byAddr := map[string]realVoter{"b": {g: &sentinelServer{s: b}}, "c": {g: &sentinelServer{s: c}}}
	s.dialPeer = func(addr string) (kryptonkvsentinelv1.SentinelClient, error) { return byAddr[addr], nil }
	s.votedFor = map[int64]string{}

	promoted := false
	for attempt := 1; attempt <= 10 && !promoted; attempt++ {
		// The retries are seconds apart in real time, and the voters' credit refills an epoch a second.
		for _, v := range []*sentinel{b, c} {
			v.mu.Lock()
			v.epochCreditAt = v.epochCreditAt.Add(-5 * epochCreditEvery)
			v.mu.Unlock()
		}
		s.runElection(context.Background())
		promoted = s.MasterAddr() != testOldPrimary
		s.mu.Lock()
		s.odown = true // a failed attempt leaves it set; keep it for a retry after a promotion check
		s.mu.Unlock()
	}
	assert.True(t, promoted, "an honest candidate catches up with the voters' epochs within a few attempts")
}

func TestVoteResponseReportsTheVotersEpoch(t *testing.T) {
	v := &sentinel{name: "m", selfID: "v", votedFor: map[int64]string{}}
	require.True(t, v.handleVoteRequest(40, "x"))
	g := &sentinelServer{s: v}

	resp, err := g.RequestVote(context.Background(), &kryptonkvsentinelv1.RequestVoteRequest{MonitorName: "m", Epoch: 5, CandidateId: "y"})
	require.NoError(t, err)
	assert.False(t, resp.GetGranted(), "older than the voter's epoch")
	assert.EqualValues(t, 40, resp.GetConfigEpoch(), "a refusal says how far ahead the voter is")
}

func TestLearningAVotersEpochIsBoundedAndNeverLowersTheEpoch(t *testing.T) {
	s := &sentinel{}
	s.configEpoch = 10
	s.learnVoterEpochLocked(10, 5)
	assert.EqualValues(t, 10, s.configEpoch, "a voter behind the candidate teaches nothing")
	s.learnVoterEpochLocked(10, 0)
	assert.EqualValues(t, 10, s.configEpoch, "0 is a sentinel that predates the field")
	s.learnVoterEpochLocked(10, 500)
	assert.EqualValues(t, 500, s.configEpoch)
	s.learnVoterEpochLocked(500, 1<<60)
	assert.EqualValues(t, 500+maxEpochJump, s.configEpoch, "a voter's claim moves the candidate one jump a try at most")
	s.configEpoch = 700 // something else moved it meanwhile
	s.learnVoterEpochLocked(500+maxEpochJump-1, 900)
	assert.EqualValues(t, 700, s.configEpoch, "nothing is learned once the epoch moved under it")
}
