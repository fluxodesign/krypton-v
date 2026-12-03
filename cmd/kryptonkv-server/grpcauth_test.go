package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	kryptonkvv1 "github.com/fluxodesign/krypton-v/gen/kryptonkv/v1"
	"github.com/fluxodesign/krypton-v/internal/grpcguard"
	"github.com/fluxodesign/krypton-v/internal/grpcserver"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/encoding"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/mem"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/tap"
	"google.golang.org/grpc/test/bufconn"
)

// --- checkGRPCAuth: unit tests against the shared predicate, single-password
// (acl == nil) mode ---

func TestCheckGRPCAuthNoPasswordConfigured(t *testing.T) {
	// requirePass == "" and acl == nil means auth is disabled — every call
	// passes with no metadata at all, matching the cache store's own
	// opt-in default.
	err := checkGRPCAuth(context.Background(), "", nil, "/kryptonkv.v1.KryptonKV/Ping")
	assert.NoError(t, err)
}

func TestCheckGRPCAuthHealthServiceExempt(t *testing.T) {
	// Even with a password configured, the health service is exempt so
	// liveness/readiness probes never need credentials.
	err := checkGRPCAuth(context.Background(), "secret", nil, "/grpc.health.v1.Health/Check")
	assert.NoError(t, err)
}

func TestCheckGRPCAuthMissingMetadata(t *testing.T) {
	err := checkGRPCAuth(context.Background(), "secret", nil, "/kryptonkv.v1.KryptonKV/Ping")
	assertUnauthenticated(t, err)
}

func TestCheckGRPCAuthWrongPassword(t *testing.T) {
	ctx := metadata.NewIncomingContext(context.Background(),
		metadata.Pairs(grpcPasswordMetadataKey, "wrong"))
	err := checkGRPCAuth(ctx, "secret", nil, "/kryptonkv.v1.KryptonKV/Ping")
	assertUnauthenticated(t, err)
}

func TestCheckGRPCAuthDuplicateMetadataRejected(t *testing.T) {
	// Two values for the key is treated as invalid rather than picking one —
	// there's no "which one did the client mean" answer worth guessing at.
	ctx := metadata.NewIncomingContext(context.Background(),
		metadata.Pairs(grpcPasswordMetadataKey, "secret", grpcPasswordMetadataKey, "secret"))
	err := checkGRPCAuth(ctx, "secret", nil, "/kryptonkv.v1.KryptonKV/Ping")
	assertUnauthenticated(t, err)
}

func TestCheckGRPCAuthCorrectPassword(t *testing.T) {
	ctx := metadata.NewIncomingContext(context.Background(),
		metadata.Pairs(grpcPasswordMetadataKey, "secret"))
	err := checkGRPCAuth(ctx, "secret", nil, "/kryptonkv.v1.KryptonKV/Ping")
	assert.NoError(t, err)
}

// --- checkGRPCAuth: unit tests against the shared predicate, ACL mode ---

func testACLConfigForGRPC(t *testing.T) *aclConfig {
	t.Helper()
	return &aclConfig{users: map[string]aclUser{
		"app":     {Username: "app", Password: "app-secret", Role: roleFull},
		"monitor": {Username: "monitor", Password: "monitor-secret", Role: roleReadonly},
	}}
}

func grpcMetadataCtx(username, password string) context.Context {
	pairs := []string{grpcPasswordMetadataKey, password}
	if username != "" {
		pairs = append(pairs, grpcUsernameMetadataKey, username)
	}
	return metadata.NewIncomingContext(context.Background(), metadata.Pairs(pairs...))
}

func TestCheckGRPCAuthACLMissingUsername(t *testing.T) {
	acl := testACLConfigForGRPC(t)
	ctx := grpcMetadataCtx("", "app-secret")
	err := checkGRPCAuth(ctx, "", acl, kryptonkvv1.KryptonKV_Ping_FullMethodName)
	assertUnauthenticated(t, err)
}

func TestCheckGRPCAuthACLWrongPassword(t *testing.T) {
	acl := testACLConfigForGRPC(t)
	ctx := grpcMetadataCtx("app", "wrong")
	err := checkGRPCAuth(ctx, "", acl, kryptonkvv1.KryptonKV_Ping_FullMethodName)
	assertUnauthenticated(t, err)
}

func TestCheckGRPCAuthACLUnknownUsername(t *testing.T) {
	acl := testACLConfigForGRPC(t)
	ctx := grpcMetadataCtx("nobody", "whatever")
	err := checkGRPCAuth(ctx, "", acl, kryptonkvv1.KryptonKV_Ping_FullMethodName)
	assertUnauthenticated(t, err)
}

func TestCheckGRPCAuthACLReadonlyAllowedReadMethod(t *testing.T) {
	acl := testACLConfigForGRPC(t)
	ctx := grpcMetadataCtx("monitor", "monitor-secret")
	assert.NoError(t, checkGRPCAuth(ctx, "", acl, kryptonkvv1.KryptonKV_GetEntry_FullMethodName))
	assert.NoError(t, checkGRPCAuth(ctx, "", acl, kryptonkvv1.KryptonKV_Ping_FullMethodName))
}

func TestCheckGRPCAuthACLReadonlyDeniedWriteMethod(t *testing.T) {
	acl := testACLConfigForGRPC(t)
	ctx := grpcMetadataCtx("monitor", "monitor-secret")
	err := checkGRPCAuth(ctx, "", acl, kryptonkvv1.KryptonKV_InsertEntry_FullMethodName)
	assertPermissionDenied(t, err)
}

// The replica role is for SYNC, which is not a gRPC method: it may call none,
// reads included. Health stays open to everyone, as it is before authentication.
func TestCheckGRPCAuthACLReplicaRoleMayCallNothing(t *testing.T) {
	acl := testACLConfigForGRPC(t)
	acl.users["repl"] = aclUser{Username: "repl", Password: "repl-secret", Role: roleReplica}
	ctx := grpcMetadataCtx("repl", "repl-secret")
	for _, method := range []string{
		kryptonkvv1.KryptonKV_GetEntry_FullMethodName,
		kryptonkvv1.KryptonKV_GetAll_FullMethodName,
		kryptonkvv1.KryptonKV_Ping_FullMethodName,
		kryptonkvv1.KryptonKV_InsertEntry_FullMethodName,
	} {
		assertPermissionDenied(t, checkGRPCAuth(ctx, "", acl, method))
	}
	assertUnauthenticated(t, checkGRPCAuth(grpcMetadataCtx("repl", "wrong"), "", acl, kryptonkvv1.KryptonKV_Ping_FullMethodName))
}

func TestCheckGRPCAuthACLFullAllowedWriteMethod(t *testing.T) {
	acl := testACLConfigForGRPC(t)
	ctx := grpcMetadataCtx("app", "app-secret")
	assert.NoError(t, checkGRPCAuth(ctx, "", acl, kryptonkvv1.KryptonKV_InsertEntry_FullMethodName))
	assert.NoError(t, checkGRPCAuth(ctx, "", acl, kryptonkvv1.KryptonKV_CreateDatabase_FullMethodName))
}

func TestCheckGRPCAuthACLHealthServiceExempt(t *testing.T) {
	acl := testACLConfigForGRPC(t)
	err := checkGRPCAuth(context.Background(), "", acl, "/grpc.health.v1.Health/Check")
	assert.NoError(t, err)
}

func assertUnauthenticated(t *testing.T, err error) {
	t.Helper()
	require.Error(t, err)
	st, ok := status.FromError(err)
	require.True(t, ok)
	assert.Equal(t, codes.Unauthenticated, st.Code())
}

// assertPermissionDenied distinguishes "who are you" from "you can't do
// that" — an ACL role rejection must surface as PermissionDenied, not
// Unauthenticated, so a client can tell the two failure modes apart.
func assertPermissionDenied(t *testing.T, err error) {
	t.Helper()
	require.Error(t, err)
	st, ok := status.FromError(err)
	require.True(t, ok)
	assert.Equal(t, codes.PermissionDenied, st.Code())
}

// --- grpcAuthTap: exercised directly, as grpc-go's transport calls it ---

func TestGRPCAuthTapMissingMetadataIsRefused(t *testing.T) {
	_, err := grpcAuthTap("secret", nil, nil)(context.Background(),
		&tap.Info{FullMethodName: kryptonkvv1.KryptonKV_GetAll_FullMethodName})
	assertUnauthenticated(t, err)
}

func TestGRPCAuthTapCorrectPasswordIsLetThrough(t *testing.T) {
	ctx := metadata.NewIncomingContext(context.Background(),
		metadata.Pairs(grpcPasswordMetadataKey, "secret"))
	got, err := grpcAuthTap("secret", nil, nil)(ctx,
		&tap.Info{FullMethodName: kryptonkvv1.KryptonKV_GetAll_FullMethodName})
	assert.NoError(t, err)
	assert.Equal(t, ctx, got, "the call's context is passed on unchanged")
}

func TestGRPCAuthTapACLReadonlyStillReachesGetAllButNotWrites(t *testing.T) {
	acl := testACLConfigForGRPC(t)
	ctx := grpcMetadataCtx("monitor", "monitor-secret")
	_, err := grpcAuthTap("", acl, nil)(ctx, &tap.Info{FullMethodName: kryptonkvv1.KryptonKV_GetAll_FullMethodName})
	assert.NoError(t, err, "GetAll is read-only, so a readonly ACL user must still reach it")
	_, err = grpcAuthTap("", acl, nil)(ctx, &tap.Info{FullMethodName: kryptonkvv1.KryptonKV_BatchInsert_FullMethodName})
	assertPermissionDenied(t, err)
}

// --- end-to-end: a real grpc.Server wired the same way main() wires it,
// over bufconn, verifying the auth tap and the health exemption together. ---

const grpcAuthTestBufSize = 1024 * 1024

// dialGRPCAuthTestServer spins up a bufconn server with requirePass/acl
// wired through the same auth option main() installs, registers both
// grpcserver.New() (unauthenticated business logic — Ping needs no KryptonKV
// store) and the health server, and returns a client connection plus a
// closer. extra server options are added after the auth option.
func dialGRPCAuthTestServer(t *testing.T, requirePass string, acl *aclConfig, extra ...grpc.ServerOption) (kryptonkvv1.KryptonKVClient, healthpb.HealthClient, func()) {
	t.Helper()
	lis := bufconn.Listen(grpcAuthTestBufSize)
	srv := grpc.NewServer(append([]grpc.ServerOption{grpcAuthOption(requirePass, acl, grpcguard.NewAuthThrottle())}, extra...)...)
	kryptonkvv1.RegisterKryptonKVServer(srv, grpcserver.New())
	healthSrv := grpcserver.NewHealthServer()
	healthpb.RegisterHealthServer(srv, healthSrv)
	go func() { _ = srv.Serve(lis) }()

	conn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return lis.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	require.NoError(t, err)

	closer := func() {
		_ = conn.Close()
		srv.Stop()
	}
	return kryptonkvv1.NewKryptonKVClient(conn), healthpb.NewHealthClient(conn), closer
}

func TestGRPCAuthUnaryEndToEndNoPasswordConfigured(t *testing.T) {
	client, _, closer := dialGRPCAuthTestServer(t, "", nil)
	defer closer()

	_, err := client.Ping(context.Background(), &kryptonkvv1.PingRequest{})
	assert.NoError(t, err, "no --requirepass/--acl-file set means every call is let through, unchanged from before this plan")
}

func TestGRPCAuthUnaryEndToEndMissingMetadata(t *testing.T) {
	client, _, closer := dialGRPCAuthTestServer(t, "secret", nil)
	defer closer()

	_, err := client.Ping(context.Background(), &kryptonkvv1.PingRequest{})
	assertUnauthenticated(t, err)
}

func TestGRPCAuthUnaryEndToEndWrongPassword(t *testing.T) {
	client, _, closer := dialGRPCAuthTestServer(t, "secret", nil)
	defer closer()

	ctx := metadata.AppendToOutgoingContext(context.Background(), grpcPasswordMetadataKey, "wrong")
	_, err := client.Ping(ctx, &kryptonkvv1.PingRequest{})
	assertUnauthenticated(t, err)
}

func TestGRPCAuthUnaryEndToEndCorrectPassword(t *testing.T) {
	client, _, closer := dialGRPCAuthTestServer(t, "secret", nil)
	defer closer()

	ctx := metadata.AppendToOutgoingContext(context.Background(), grpcPasswordMetadataKey, "secret")
	_, err := client.Ping(ctx, &kryptonkvv1.PingRequest{})
	assert.NoError(t, err)
}

func TestGRPCAuthHealthCheckExemptEndToEnd(t *testing.T) {
	_, health, closer := dialGRPCAuthTestServer(t, "secret", nil)
	defer closer()

	// No metadata attached at all: the health service must answer even
	// though requirePass is set, so docker-compose's healthcheck (and any
	// future k8s probe) keeps working with no credentials.
	resp, err := health.Check(context.Background(), &healthpb.HealthCheckRequest{})
	require.NoError(t, err)
	assert.Equal(t, healthpb.HealthCheckResponse_SERVING, resp.GetStatus())
}

func TestGRPCAuthUnaryEndToEndACLReadonlyUser(t *testing.T) {
	acl := testACLConfigForGRPC(t)
	client, _, closer := dialGRPCAuthTestServer(t, "", acl)
	defer closer()

	ctx := metadata.AppendToOutgoingContext(context.Background(),
		grpcUsernameMetadataKey, "monitor", grpcPasswordMetadataKey, "monitor-secret")
	_, err := client.Ping(ctx, &kryptonkvv1.PingRequest{})
	assert.NoError(t, err, "Ping is read-only, so a readonly ACL user must still reach it")
}

func TestGRPCAuthUnaryEndToEndACLMissingUsernameStillUnauthenticated(t *testing.T) {
	acl := testACLConfigForGRPC(t)
	client, _, closer := dialGRPCAuthTestServer(t, "", acl)
	defer closer()

	ctx := metadata.AppendToOutgoingContext(context.Background(), grpcPasswordMetadataKey, "monitor-secret")
	_, err := client.Ping(ctx, &kryptonkvv1.PingRequest{})
	assertUnauthenticated(t, err)
}

// --- a refused call's body is never decoded ---

// countingCodec is the proto codec, counting the request messages the server
// decodes.
type countingCodec struct {
	encoding.CodecV2
	unmarshals atomic.Int64
}

func (c *countingCodec) Unmarshal(data mem.BufferSlice, v any) error {
	c.unmarshals.Add(1)
	return c.CodecV2.Unmarshal(data, v)
}

// With authentication in an interceptor, grpc-go read and unmarshalled the
// whole request first: an unauthenticated 16 MB BatchInsert of tiny entries
// cost over 500 MiB before it was refused, and a throttled peer's requests
// were still decoded. The tap handle refuses on the headers.
func TestAnUnauthenticatedCallsBodyIsNeverDecoded(t *testing.T) {
	codec := &countingCodec{CodecV2: encoding.GetCodecV2("proto")}
	client, _, closer := dialGRPCAuthTestServer(t, "secret", nil, grpc.ForceServerCodecV2(codec))
	defer closer()

	entries := make([]*kryptonkvv1.Entry, 10000)
	for i := range entries {
		entries[i] = &kryptonkvv1.Entry{Key: "k", Value: []byte("v")}
	}
	batch := &kryptonkvv1.BatchInsertRequest{DbName: "db", Entries: entries}

	_, err := client.BatchInsert(context.Background(), batch)
	assertUnauthenticated(t, err)
	wrong := metadata.AppendToOutgoingContext(context.Background(), grpcPasswordMetadataKey, "wrong")
	for i := 0; i < grpcguard.ThrottleFreeFailures+2; i++ {
		_, err = client.BatchInsert(wrong, batch)
	}
	assert.Equal(t, codes.ResourceExhausted, status.Code(err), "the peer is throttled by now")
	assert.Zero(t, codec.unmarshals.Load(), "no refused request was decoded, throttled or not")

	// Sanity: the codec does see the requests that are let through.
	// (The wrong passwords above blocked this peer, so use a fresh server.)
	codec2 := &countingCodec{CodecV2: encoding.GetCodecV2("proto")}
	client2, _, closer2 := dialGRPCAuthTestServer(t, "secret", nil, grpc.ForceServerCodecV2(codec2))
	defer closer2()
	ok := metadata.AppendToOutgoingContext(context.Background(), grpcPasswordMetadataKey, "secret")
	_, err = client2.Ping(ok, &kryptonkvv1.PingRequest{})
	require.NoError(t, err)
	assert.EqualValues(t, 1, codec2.unmarshals.Load())
}

// --- connections that never make an accepted call are closed ---------------

// countingListener counts the connections its server accepts.
type countingListener struct {
	net.Listener
	accepted atomic.Int32
}

func (l *countingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		l.accepted.Add(1)
	}
	return c, err
}

func TestAHealthOnlyConnectionIsRecycledButACallingOneIsKept(t *testing.T) {
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	counting := &countingListener{Listener: raw}
	lis := grpcguard.NewListener(counting, grpcguard.ConnLimits{AuthWithin: 300 * time.Millisecond})
	srv := grpc.NewServer(grpcAuthOption("secret", nil, grpcguard.NewAuthThrottle()))
	kryptonkvv1.RegisterKryptonKVServer(srv, grpcserver.New())
	healthpb.RegisterHealthServer(srv, grpcserver.NewHealthServer())
	go func() { _ = srv.Serve(lis) }()
	defer srv.Stop()

	dial := func() *grpc.ClientConn {
		conn, err := grpc.NewClient(raw.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
		require.NoError(t, err)
		t.Cleanup(func() { _ = conn.Close() })
		return conn
	}
	withPW := metadata.AppendToOutgoingContext(context.Background(), grpcPasswordMetadataKey, "secret")

	calling := dial()
	_, err = kryptonkvv1.NewKryptonKVClient(calling).Ping(withPW, &kryptonkvv1.PingRequest{})
	require.NoError(t, err)
	time.Sleep(800 * time.Millisecond)
	_, err = kryptonkvv1.NewKryptonKVClient(calling).Ping(withPW, &kryptonkvv1.PingRequest{})
	require.NoError(t, err)
	assert.EqualValues(t, 1, counting.accepted.Load(), "a connection that made an accepted call was not closed and redialled")

	probing := dial()
	_, err = healthpb.NewHealthClient(probing).Check(context.Background(), &healthpb.HealthCheckRequest{})
	require.NoError(t, err)
	time.Sleep(800 * time.Millisecond)
	_, err = healthpb.NewHealthClient(probing).Check(context.Background(), &healthpb.HealthCheckRequest{})
	require.NoError(t, err, "the client reconnects")
	assert.EqualValues(t, 3, counting.accepted.Load(), "but the health-only connection was closed in between, so it cannot hold a slot")
}

// --- a client is its certificate, not its address --------------------

// mtlsGRPCServer serves the KryptonKV service over real TCP and TLS, behind the listener and the auth
// tap main installs, asking for client certificates but not requiring them (--tls-auth-clients
// optional). It returns the address, a function that makes a client, and the CA.
func mtlsGRPCServer(t *testing.T, requirePass string, acl *aclConfig) (addr string, dial func(cert *tls.Certificate) kryptonkvv1.KryptonKVClient, ca *testCA) {
	t.Helper()
	dir := t.TempDir()
	ca = newTestCA(t)
	srvCert, srvKey := ca.issueLeaf(t, 2, x509.ExtKeyUsageServerAuth)
	conf, err := tlsOptions{
		certFile:    writeTempFile(t, dir, "server-cert.pem", srvCert),
		keyFile:     writeTempFile(t, dir, "server-key.pem", srvKey),
		caFile:      writeTempFile(t, dir, "ca.pem", ca.certPEM),
		authClients: "optional",
	}.build()
	require.NoError(t, err)

	raw, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	lis := grpcguard.NewListener(raw, grpcguard.ConnLimits{})
	srv := grpc.NewServer(grpc.Creds(credentials.NewTLS(conf)), grpcAuthOption(requirePass, acl, grpcguard.NewAuthThrottle()))
	kryptonkvv1.RegisterKryptonKVServer(srv, grpcserver.New())
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)

	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)
	dial = func(cert *tls.Certificate) kryptonkvv1.KryptonKVClient {
		cfg := &tls.Config{RootCAs: pool, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12}
		if cert != nil {
			cfg.Certificates = []tls.Certificate{*cert}
		}
		conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(credentials.NewTLS(cfg)))
		require.NoError(t, err)
		t.Cleanup(func() { _ = conn.Close() })
		return kryptonkvv1.NewKryptonKVClient(conn)
	}
	return lis.Addr().String(), dial, ca
}

func clientCertOf(t *testing.T, ca *testCA, serial int64) *tls.Certificate {
	t.Helper()
	certPEM, keyPEM := ca.issueLeaf(t, serial, x509.ExtKeyUsageClientAuth)
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	require.NoError(t, err)
	return &pair
}

// One guesser, at the address a client with a certificate shares, sends distinct wrong passwords as
// fast as it can. The verified certificate has to reach the tap handle for the client not to be
// counted with it, which this checks over real TLS.
func TestAGuesserAtTheSameAddressDoesNotRefuseAClientWithACertificateOverTLS(t *testing.T) {
	for _, mode := range []string{"requirepass", "acl"} {
		t.Run(mode, func(t *testing.T) {
			requirePass, acl, user, right := "secret", (*aclConfig)(nil), "", "secret"
			if mode == "acl" {
				requirePass, acl, user, right = "", testACLConfigForGRPC(t), "app", "app-secret"
			}
			_, dial, ca := mtlsGRPCServer(t, requirePass, acl)
			ping := func(c kryptonkvv1.KryptonKVClient, pw string) error {
				ctx := metadata.AppendToOutgoingContext(context.Background(), grpcPasswordMetadataKey, pw)
				if user != "" {
					ctx = metadata.AppendToOutgoingContext(ctx, grpcUsernameMetadataKey, user)
				}
				_, err := c.Ping(ctx, &kryptonkvv1.PingRequest{})
				return err
			}
			legit := clientCertOf(t, ca, 10)
			require.NoError(t, ping(dial(legit), right), "the client with a certificate logs in")

			guesser := dial(nil) // the same address, no certificate
			refused := 0
			for i := 0; i < 300; i++ {
				if status.Code(ping(guesser, fmt.Sprintf("guess-%d", i))) == codes.ResourceExhausted {
					refused++
				}
			}
			require.Positive(t, refused, "the guesser ran into the throttle")

			assert.NoError(t, ping(dial(legit), right), "a new connection of the client with a certificate is not refused")
			assert.NoError(t, ping(dial(clientCertOf(t, ca, 11)), right), "nor is another certificate's client, which has never logged in")
			assert.Equal(t, codes.ResourceExhausted, status.Code(ping(dial(nil), right)),
				"while a connection with no certificate, from the address that is blocked, is refused, right password or not")
		})
	}
}

// What a connection has authenticated with keeps working on that connection after the address is
// blocked, with no certificate to rest on.
func TestAnEstablishedConnectionKeepsWorkingWhileItsAddressIsBlockedOverTLS(t *testing.T) {
	_, dial, _ := mtlsGRPCServer(t, "secret", nil)
	ping := func(c kryptonkvv1.KryptonKVClient, pw string) error {
		_, err := c.Ping(metadata.AppendToOutgoingContext(context.Background(), grpcPasswordMetadataKey, pw), &kryptonkvv1.PingRequest{})
		return err
	}
	established := dial(nil)
	require.NoError(t, ping(established, "secret"))

	guesser := dial(nil)
	for i := 0; i < 200; i++ {
		_ = ping(guesser, fmt.Sprintf("guess-%d", i))
	}
	require.Equal(t, codes.ResourceExhausted, status.Code(ping(guesser, "one-more-guess")), "the address is blocked")

	assert.NoError(t, ping(established, "secret"), "the connection that authenticated keeps working")
	assert.Equal(t, codes.ResourceExhausted, status.Code(ping(dial(nil), "secret")), "a new one does not")

	// What the connection authenticated with is all it is trusted for: any other credential on it is
	// throttled like anyone's.
	assert.Equal(t, codes.ResourceExhausted, status.Code(ping(established, "some-other-password")))
}

// The RESP listener names a client the same way: its verified certificate, from the handshake.
func TestARESPConnectionIsNamedByItsVerifiedCertificate(t *testing.T) {
	dir := t.TempDir()
	ca := newTestCA(t)
	srvCert, srvKey := ca.issueLeaf(t, 2, x509.ExtKeyUsageServerAuth)
	conf, err := tlsOptions{
		certFile:    writeTempFile(t, dir, "server-cert.pem", srvCert),
		keyFile:     writeTempFile(t, dir, "server-key.pem", srvKey),
		caFile:      writeTempFile(t, dir, "ca.pem", ca.certPEM),
		authClients: "optional",
	}.build()
	require.NoError(t, err)
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	lis := tls.NewListener(raw, conf)
	t.Cleanup(func() { _ = lis.Close() })

	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)
	identify := func(cert *tls.Certificate) string {
		cfg := &tls.Config{RootCAs: pool, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12}
		if cert != nil {
			cfg.Certificates = []tls.Certificate{*cert}
		}
		got := make(chan string, 1)
		go func() {
			c, err := lis.Accept()
			if err != nil {
				got <- "accept: " + err.Error()
				return
			}
			defer func() { _ = c.Close() }()
			if err := c.(*tls.Conn).Handshake(); err != nil {
				got <- "handshake: " + err.Error()
				return
			}
			got <- grpcguard.ConnIdentity(c, "the-address")
		}()
		c, err := tls.Dial("tcp", lis.Addr().String(), cfg)
		require.NoError(t, err)
		// Close errors are not asserted: both ends close as soon as the identity is known, so the
		// second closeNotify can hit a connection the peer has already reset.
		defer func() { _ = c.Close() }()
		_, _ = c.Write([]byte("x")) // under TLS 1.3 the server's verdict on the certificate arrives with the first read
		select {
		case id := <-got:
			return id
		case <-time.After(5 * time.Second):
			t.Fatal("no identity")
			return ""
		}
	}

	one, two := clientCertOf(t, ca, 20), clientCertOf(t, ca, 21)
	a, b := identify(one), identify(two)
	assert.True(t, strings.HasPrefix(a, grpcguard.CertIdentityPrefix), a)
	assert.Equal(t, a, identify(one), "stable across connections")
	assert.NotEqual(t, a, b, "a different certificate, a different client")
	assert.Equal(t, "the-address", identify(nil), "no certificate: the address")

	// A certificate from a CA the server does not trust is refused by the handshake, so it is
	// never an identity.
	other := newTestCA(t)
	untrusted := clientCertOf(t, other, 30)
	got := identify(untrusted)
	assert.NotContains(t, got, grpcguard.CertIdentityPrefix, "an unverified certificate is no identity: %s", got)
}

// What the RESP path does with it: failed logins are counted against the name it gives, so a guesser
// at an address does not touch a client with a certificate.
func TestAGuesserDoesNotRefuseARESPClientWithACertificate(t *testing.T) {
	th := grpcguard.NewAuthThrottle()
	guesser := &connState{throttle: th, peerHost: "192.0.2.1"}
	legit := &connState{throttle: th, peerHost: "192.0.2.1", throttleID: grpcguard.CertIdentityPrefix + "legit"}

	require.Equal(t, okReply, handleAuth("secret", nil, []string{"secret"}, legit))
	refused := 0
	for i := 0; i < 200; i++ {
		if strings.Contains(handleAuth("secret", nil, []string{fmt.Sprintf("guess-%d", i)}, guesser), "too many failed") {
			refused++
		}
	}
	require.Positive(t, refused, "the guesser is throttled")

	again := &connState{throttle: th, peerHost: "192.0.2.1", throttleID: grpcguard.CertIdentityPrefix + "legit"}
	assert.Equal(t, okReply, handleAuth("secret", nil, []string{"secret"}, again), "a new connection of the client with the certificate logs in")
	noCert := &connState{throttle: th, peerHost: "192.0.2.1"}
	assert.Contains(t, handleAuth("secret", nil, []string{"secret"}, noCert), "too many failed", "one with none, at the blocked address, does not")
}

// Moved from production code: nothing outside the tests calls it.
// checkGRPCAuth is checkGRPCAuthThrottled with no throttle, which is what these tests of the check's own logic
// want; production goes through grpcAuthTap, which passes the throttle. (It said it was "the check behind
// grpcAuthTap", which it is not.) The check, unlike the cache store's per-connection connState, runs per call: a gRPC
// ClientConn can be shared by unrelated callers within one process, so
// there's no equivalent of "the connection already authenticated" to rely
// on — each call carries and re-proves its own credentials, the same idiom
// credentials.PerRPCCredentials uses on the client side.
//
// requirePass and acl are mutually exclusive (enforced in main()): acl nil
// means plain single-password mode (or no auth at all, if requirePass is
// also empty); acl non-nil means every call must resolve to a named user,
// whose role additionally gates grpcMethodRequiresFullRole RPCs.
func checkGRPCAuth(ctx context.Context, requirePass string, acl *aclConfig, fullMethod string) error {
	return checkGRPCAuthThrottled(ctx, requirePass, acl, fullMethod, nil)
}

/*
 * gRPC throttle tests
 */
type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time { return c.t }

func throttleWithClock() (*grpcguard.AuthThrottle, *fakeClock) {
	c := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	th := grpcguard.NewAuthThrottle()
	th.SetClock(c.now)
	return th, c
}

// The throttle itself is tested in internal/grpcguard; these test how the gRPC
// auth check keys it.

func ctxFromPeer(host, password string) context.Context {
	ctx := peer.NewContext(context.Background(), &peer.Peer{Addr: &net.TCPAddr{IP: net.ParseIP(host), Port: 40000}})
	return metadata.NewIncomingContext(ctx, metadata.Pairs(grpcPasswordMetadataKey, password))
}

func TestWrongPasswordsOverGRPCAreThrottledPerPeer(t *testing.T) {
	th, _ := throttleWithClock()
	call := func(host, pw string) error {
		return checkGRPCAuthThrottled(ctxFromPeer(host, pw), "secret", nil, "/kryptonkv.v1.KryptonKV/Ping", th)
	}

	for i := 0; i < grpcguard.ThrottleFreeFailures; i++ {
		assert.Equal(t, codes.Unauthenticated, status.Code(call("10.0.0.1", "wrong")))
	}
	assert.Equal(t, codes.Unauthenticated, status.Code(call("10.0.0.1", "wrong")), "the failure that starts the block is still answered normally")
	err := call("10.0.0.1", "wrong")
	assert.Equal(t, codes.ResourceExhausted, status.Code(err), "the stale password is now blocked")
	assert.Contains(t, err.Error(), "retry in")

	assert.NoError(t, call("10.0.0.2", "secret"), "another address is unaffected")
	assert.NoError(t, checkGRPCAuthThrottled(ctxFromPeer("10.0.0.1", "wrong"), "secret", nil, grpcguard.HealthServicePrefix+"Check", th), "health stays open")
}

// In --requirepass mode (docker-compose.yml's) every client
// behind one address shared one record, so six bad attempts from it refused the
// correct password to all of them.
func TestAStalePasswordDoesNotLockOutTheRightOneBehindTheSameAddress(t *testing.T) {
	th, _ := throttleWithClock()
	call := func(pw string) error {
		return checkGRPCAuthThrottled(ctxFromPeer("10.0.0.1", pw), "secret", nil, "/kryptonkv.v1.KryptonKV/Ping", th)
	}
	for i := 0; i < 50; i++ {
		_ = call("stale")
	}
	require.Equal(t, codes.ResourceExhausted, status.Code(call("stale")))
	assert.NoError(t, call("secret"), "the right password is a different identity from the blocked stale one")

	// A handful of different wrong passwords (a typo or two) block nobody either.
	th2, _ := throttleWithClock()
	call2 := func(pw string) error {
		return checkGRPCAuthThrottled(ctxFromPeer("10.0.0.1", pw), "secret", nil, "/kryptonkv.v1.KryptonKV/Ping", th2)
	}
	for i := 0; i < 10; i++ {
		assert.Equal(t, codes.Unauthenticated, status.Code(call2(fmt.Sprintf("typo-%d", i))))
	}
	assert.NoError(t, call2("secret"))
}

// ...but a guesser gains nothing from that: every distinct guess is its own
// identity, so the per-address count is what bounds them, and past it the right
// password waits like any other.
func TestDistinctGuessesAreBoundedPerAddressAndNeverLetThroughEarly(t *testing.T) {
	th, _ := throttleWithClock()
	call := func(pw string) error {
		return checkGRPCAuthThrottled(ctxFromPeer("10.0.0.1", pw), "secret", nil, "/kryptonkv.v1.KryptonKV/Ping", th)
	}
	for i := 0; i < grpcguard.ThrottleHostFreeFailures+1; i++ {
		_ = call(fmt.Sprintf("guess-%d", i))
	}
	assert.Equal(t, codes.ResourceExhausted, status.Code(call("guess-next")))
	assert.Equal(t, codes.ResourceExhausted, status.Code(call("secret")), "the right one is not let through a block: that would say which guess was right")
}

func TestASuccessfulLoginClearsThePeersFailures(t *testing.T) {
	th, _ := throttleWithClock()
	acl := testACLConfigForGRPC(t)
	var name string
	for n := range acl.users {
		name = n
		break
	}
	call := func(pw string) error {
		return checkGRPCAuthThrottled(ctxFromPeerUser("10.0.0.9", name, pw), "", acl, "/kryptonkv.v1.KryptonKV/Ping", th)
	}
	for i := 0; i < grpcguard.ThrottleFreeFailures; i++ {
		_ = call("wrong")
	}
	require.NoError(t, call(acl.users[name].Password))
	for i := 0; i < grpcguard.ThrottleFreeFailures; i++ {
		assert.Equal(t, codes.Unauthenticated, status.Code(call("wrong")), "the count started again from zero")
	}
}

// --- the throttle is keyed on (address, username) ------------------------

func ctxFromPeerUser(host, user, password string) context.Context {
	ctx := peer.NewContext(context.Background(), &peer.Peer{Addr: &net.TCPAddr{IP: net.ParseIP(host), Port: 40000}})
	return metadata.NewIncomingContext(ctx, metadata.Pairs(grpcUsernameMetadataKey, user, grpcPasswordMetadataKey, password))
}

func TestALoginAsAnotherUserDoesNotBuyGuessesAgainstAdmin(t *testing.T) {
	th, _ := throttleWithClock()
	acl := testACLConfigForGRPC(t)
	call := func(user, pw string) error {
		return checkGRPCAuthThrottled(ctxFromPeerUser("10.0.0.1", user, pw), "", acl, "/kryptonkv.v1.KryptonKV/Ping", th)
	}
	var admin, own string
	for name, u := range acl.users {
		if u.Role == roleFull {
			admin = name
		} else {
			own = name
		}
	}
	require.NotEmpty(t, admin)
	require.NotEmpty(t, own)

	// Four wrong guesses at admin, one real login as the readonly user, repeated:
	// before, every login wiped the count and 800 guesses went unblocked.
	blocked := 0
	for round := 0; round < 200; round++ {
		for i := 0; i < grpcguard.ThrottleFreeFailures-1; i++ {
			if status.Code(call(admin, "wrong")) == codes.ResourceExhausted {
				blocked++
			}
		}
		_ = call(own, acl.users[own].Password)
	}
	assert.Positive(t, blocked, "guesses at admin were throttled despite the interleaved logins")
	assert.Equal(t, codes.ResourceExhausted, status.Code(call(admin, acl.users[admin].Password)))
}

func TestFailuresAsOneUserDoNotLockOutAnotherBehindTheSameAddress(t *testing.T) {
	th, _ := throttleWithClock()
	acl := testACLConfigForGRPC(t)
	var admin, other string
	for name, u := range acl.users {
		if u.Role == roleFull {
			admin = name
		} else {
			other = name
		}
	}
	call := func(user, pw string) error {
		return checkGRPCAuthThrottled(ctxFromPeerUser("10.0.0.1", user, pw), "", acl, "/kryptonkv.v1.KryptonKV/Ping", th)
	}
	for i := 0; i < grpcguard.ThrottleFreeFailures+3; i++ {
		_ = call(admin, "wrong")
	}
	require.Equal(t, codes.ResourceExhausted, status.Code(call(admin, "wrong")))
	assert.NoError(t, call(other, acl.users[other].Password), "a correct login for an unblocked user gets through")
}

func TestRotatingUsernamesHitThePerAddressCap(t *testing.T) {
	th, _ := throttleWithClock()
	acl := testACLConfigForGRPC(t)
	call := func(user string) error {
		return checkGRPCAuthThrottled(ctxFromPeerUser("10.0.0.1", user, "wrong"), "", acl, "/kryptonkv.v1.KryptonKV/Ping", th)
	}
	for i := 0; i < grpcguard.ThrottleHostFreeFailures+1; i++ {
		_ = call(fmt.Sprintf("invented-%d", i))
	}
	assert.Equal(t, codes.ResourceExhausted, status.Code(call("invented-next")))
}

// --- a name that does not exist is throttled like one that does -------------

// Unknown names used to share one (address, "") record while known ones had their own,
// so after six bad attempts under invented names a probe for "admin" was answered
// Unauthenticated and another invented name ResourceExhausted: the difference said
// which names exist, and undid the timing masking in acl.authenticate.
func TestKnownAndUnknownUsernamesAreThrottledAlike(t *testing.T) {
	acl := testACLConfigForGRPC(t)
	var admin string
	for name, u := range acl.users {
		if u.Role == roleFull {
			admin = name
		}
	}
	require.NotEmpty(t, admin)

	run := func(names ...string) []codes.Code {
		th, _ := throttleWithClock()
		var out []codes.Code
		for _, name := range names {
			out = append(out, status.Code(checkGRPCAuthThrottled(ctxFromPeerUser("10.0.0.1", name, "wrong"), "", acl, "/kryptonkv.v1.KryptonKV/Ping", th)))
		}
		return out
	}
	same := func(name string) []string {
		names := make([]string, grpcguard.ThrottleFreeFailures+3)
		for i := range names {
			names[i] = name
		}
		return names
	}
	assert.Equal(t, run(same(admin)...), run(same("ghost")...), "the same run of attempts is answered the same for a real name and an invented one")

	// After six bad attempts under invented names, a real name and a fresh invented
	// one still look alike: each has its own record.
	th, _ := throttleWithClock()
	call := func(name string) codes.Code {
		return status.Code(checkGRPCAuthThrottled(ctxFromPeerUser("10.0.0.1", name, "wrong"), "", acl, "/kryptonkv.v1.KryptonKV/Ping", th))
	}
	for i := 0; i < grpcguard.ThrottleFreeFailures+3; i++ {
		_ = call("ghost")
	}
	assert.Equal(t, call("ghost"), codes.ResourceExhausted)
	assert.Equal(t, call(admin), call("another-ghost"), "no name is told apart from the rest by having been tried")
}

func TestTheAccountCapAcrossAddressesAppliesToNamesThatDoNotExistToo(t *testing.T) {
	acl := testACLConfigForGRPC(t)
	var admin string
	for name, u := range acl.users {
		if u.Role == roleFull {
			admin = name
		}
	}
	probe := func(name string) codes.Code {
		th, _ := throttleWithClock()
		// Many addresses, each failing a few times as name: no one address is over its own limit.
		for i := 0; i < 130; i++ {
			host := fmt.Sprintf("10.1.%d.%d", i/200, i%200)
			_ = checkGRPCAuthThrottled(ctxFromPeerUser(host, name, "wrong"), "", acl, "/kryptonkv.v1.KryptonKV/Ping", th)
		}
		return status.Code(checkGRPCAuthThrottled(ctxFromPeerUser("10.9.9.9", name, "wrong"), "", acl, "/kryptonkv.v1.KryptonKV/Ping", th))
	}
	assert.Equal(t, codes.ResourceExhausted, probe(admin))
	assert.Equal(t, probe(admin), probe("ghost"), "a limit that only real accounts had would show which names are real")
}

/*
 * gRPC auth log tests
 */
// logSink collects what the auth log limiter writes, with a clock the test moves.
type logSink struct {
	mu    sync.Mutex
	lines []string
	t     time.Time
}

func (s *logSink) out(format string, args ...any) {
	s.mu.Lock()
	s.lines = append(s.lines, fmt.Sprintf(format, args...))
	s.mu.Unlock()
}

func (s *logSink) all() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.lines...)
}

// captureAuthLog swaps the package's auth log limiter for one that writes to a
// sink, and puts the real one back afterwards.
func captureAuthLog(t *testing.T) *logSink {
	t.Helper()
	sink := &logSink{t: time.Unix(1_700_000_000, 0)}
	prev := grpcAuthLog
	grpcAuthLog = &authLogLimiter{
		window: grpcAuthLogWindow, burst: grpcAuthLogBurst,
		now: func() time.Time { return sink.t }, out: sink.out, kinds: make(map[string]*authLogKind),
	}
	t.Cleanup(func() { grpcAuthLog = prev })
	return sink
}

func ctxWithUser(host, user, password string) context.Context {
	ctx := peer.NewContext(context.Background(), &peer.Peer{Addr: &net.TCPAddr{IP: net.ParseIP(host), Port: 40000}})
	return metadata.NewIncomingContext(ctx, metadata.Pairs(grpcUsernameMetadataKey, user, grpcPasswordMetadataKey, password))
}

// R7-L5: the method path is the caller's, and bytes of 0x80 and above get through
// HTTP/2 validation, so a C1 control character could reach a terminal tailing the log.
func TestTheMethodPathIsQuotedInTheAuthLog(t *testing.T) {
	sink := captureAuthLog(t)
	acl := testACLConfigForGRPC(t)
	th, _ := throttleWithClock()

	method := "/kryptonkv.v1.KryptonKV/Get\u009b2J\x1b[31m"
	require.Error(t, checkGRPCAuthThrottled(ctxWithUser("10.1.2.3", "mallory", "guess"), "", acl, method, th))

	lines := sink.all()
	require.Len(t, lines, 1)
	assert.NotContains(t, lines[0], "\u009b", "the control character is escaped")
	assert.NotContains(t, lines[0], "\x1b")
	assert.Contains(t, lines[0], `\u009b2J\x1b[31m"`)
}

// Review round 6, G-N6: a failed gRPC authentication left nothing in the log.
func TestAFailedGRPCAuthenticationIsLoggedWithHostAndClaimedUser(t *testing.T) {
	sink := captureAuthLog(t)
	acl := testACLConfigForGRPC(t)
	th, _ := throttleWithClock()

	err := checkGRPCAuthThrottled(ctxWithUser("10.1.2.3", "mallory", "guess"), "", acl, "/kryptonkv.v1.KryptonKV/GetEntry", th)
	require.Error(t, err)

	lines := sink.all()
	require.Len(t, lines, 1)
	assert.Contains(t, lines[0], "10.1.2.3")
	assert.Contains(t, lines[0], `"mallory"`)
	assert.Contains(t, lines[0], "/kryptonkv.v1.KryptonKV/GetEntry")
	assert.NotContains(t, lines[0], "guess", "the password is never logged")

	// --requirepass mode has no username to claim, and the password stays out too.
	sink2 := captureAuthLog(t)
	_ = checkGRPCAuthThrottled(ctxFromPeer("10.9.9.9", "hunter2"), "secret", nil, "/kryptonkv.v1.KryptonKV/Ping", th)
	lines = sink2.all()
	require.Len(t, lines, 1)
	assert.Contains(t, lines[0], "10.9.9.9")
	assert.NotContains(t, lines[0], "hunter2")
	assert.NotContains(t, lines[0], " as ")
}

func TestASuccessfulGRPCAuthenticationIsNotLogged(t *testing.T) {
	sink := captureAuthLog(t)
	assert.NoError(t, checkGRPCAuthThrottled(ctxFromPeer("10.0.0.1", "secret"), "secret", nil, "/kryptonkv.v1.KryptonKV/Ping", nil))
	assert.Empty(t, sink.all())
}

func TestAThrottledGRPCAttemptIsLoggedToo(t *testing.T) {
	sink := captureAuthLog(t)
	th, _ := throttleWithClock()
	call := func() error {
		return checkGRPCAuthThrottled(ctxFromPeer("10.0.0.1", "stale"), "secret", nil, "/kryptonkv.v1.KryptonKV/Ping", th)
	}
	for i := 0; i < grpcguard.ThrottleFreeFailures+1; i++ {
		_ = call()
	}
	before := len(sink.all())
	_ = call() // now refused outright
	lines := sink.all()
	require.Len(t, lines, before+1)
	assert.Contains(t, lines[len(lines)-1], "refusing")
	assert.Contains(t, lines[len(lines)-1], "10.0.0.1")
}

// The log must not become the thing a guessing loop floods.
func TestFailedAuthenticationLogLinesAreRateLimited(t *testing.T) {
	sink := captureAuthLog(t)
	acl := testACLConfigForGRPC(t)
	for i := 0; i < 500; i++ {
		// A different host each time, so the throttle never gets in the way.
		host := fmt.Sprintf("10.%d.%d.1", i/200, i%200)
		_ = checkGRPCAuthThrottled(ctxWithUser(host, "mallory", "x"), "", acl, "/kryptonkv.v1.KryptonKV/GetEntry", nil)
	}
	assert.Len(t, sink.all(), grpcAuthLogBurst, "only the burst is written within one window")

	// When the next window opens the suppressed lines are summed up in one line.
	sink.t = sink.t.Add(grpcAuthLogWindow + time.Second)
	_ = checkGRPCAuthThrottled(ctxWithUser("10.50.50.50", "mallory", "x"), "", acl, "/kryptonkv.v1.KryptonKV/GetEntry", nil)
	lines := sink.all()
	require.Len(t, lines, grpcAuthLogBurst+2)
	assert.Contains(t, lines[grpcAuthLogBurst], fmt.Sprintf("%d more", 500-grpcAuthLogBurst))
}

func TestAClaimedUsernameCannotForgeALogLine(t *testing.T) {
	acl := testACLConfigForGRPC(t)
	ctx := ctxWithUser("10.0.0.1", "bob\n2026/01/01 grpc auth: login ok for admin"+strings.Repeat("x", 500), "x")
	got := claimedUser(ctx, acl)
	assert.NotContains(t, got, "\n", "quoted, so one line stays one line")
	assert.Less(t, len(got), 200, "and cut to a bounded length")
	assert.Equal(t, "", claimedUser(ctx, nil), "no username outside ACL mode")
}
