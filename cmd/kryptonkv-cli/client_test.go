package main

import (
	"context"
	"net"
	"testing"

	kryptonkvv1 "github.com/fluxodesign/krypton-v/gen/kryptonkv/v1"
	"github.com/fluxodesign/krypton-v/internal/grpcserver"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func TestCallCredsGetRequestMetadataPasswordOnly(t *testing.T) {
	md, err := callCreds{password: "secret"}.GetRequestMetadata(context.Background())
	require.NoError(t, err)
	assert.Equal(t, map[string]string{grpcPasswordMetadataKey: "secret"}, md)
}

func TestCallCredsGetRequestMetadataWithUsername(t *testing.T) {
	md, err := callCreds{username: "app", password: "secret"}.GetRequestMetadata(context.Background())
	require.NoError(t, err)
	assert.Equal(t, map[string]string{
		grpcPasswordMetadataKey: "secret",
		grpcUsernameMetadataKey: "app",
	}, md)
}

func TestCallCredsDoesNotRequireTransportSecurity(t *testing.T) {
	// Matches --requirepass over RESP: the password may travel in plaintext
	// unless --tls is also used, rather than a stricter rule that only
	// applies to gRPC. See client.go's callCreds doc comment.
	assert.False(t, callCreds{password: "secret"}.RequireTransportSecurity())
}

// startCredGatedServer spins up a real kryptonv-cli-independent gRPC server
// on loopback whose interceptor mirrors what cmd/kryptonkv-server's
// grpcAuthUnary does (that package is a separate `main` and can't be
// imported), so dial's PerRPCCredentials wiring can be verified end-to-end
// without re-testing the server's own auth logic (covered by
// cmd/kryptonkv-server's grpcauth_test.go). requireUser == "" means
// password-only mode (username metadata, if any, is ignored) — mirroring
// how a plain --requirepass server has no notion of a username at all.
func startCredGatedServer(t *testing.T, requireUser, requirePass string) (addr string, closer func()) {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	srv := grpc.NewServer(grpc.UnaryInterceptor(func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		md, _ := metadata.FromIncomingContext(ctx)
		passVals := md.Get(grpcPasswordMetadataKey)
		if len(passVals) != 1 || passVals[0] != requirePass {
			return nil, status.Error(codes.Unauthenticated, "missing or invalid password")
		}
		if requireUser != "" {
			userVals := md.Get(grpcUsernameMetadataKey)
			if len(userVals) != 1 || userVals[0] != requireUser {
				return nil, status.Error(codes.Unauthenticated, "missing or invalid username")
			}
		}
		return handler(ctx, req)
	}))
	kryptonkvv1.RegisterKryptonKVServer(srv, grpcserver.New())
	go func() { _ = srv.Serve(lis) }()

	return lis.Addr().String(), srv.Stop
}

func assertDialUnauthenticated(t *testing.T, addr string, opts dialOptions) {
	t.Helper()
	client, conn, err := dial(addr, opts)
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()

	_, err = client.Ping(context.Background(), &kryptonkvv1.PingRequest{})
	require.Error(t, err)
	st, ok := status.FromError(err)
	require.True(t, ok)
	assert.Equal(t, codes.Unauthenticated, st.Code())
}

func TestDialAttachesPasswordRoundTrip(t *testing.T) {
	addr, closer := startCredGatedServer(t, "", "secret")
	defer closer()

	t.Run("no password configured is rejected", func(t *testing.T) {
		assertDialUnauthenticated(t, addr, dialOptions{})
	})

	t.Run("wrong password is rejected", func(t *testing.T) {
		assertDialUnauthenticated(t, addr, dialOptions{password: "wrong"})
	})

	t.Run("correct password succeeds", func(t *testing.T) {
		client, conn, err := dial(addr, dialOptions{password: "secret"})
		require.NoError(t, err)
		defer func() { _ = conn.Close() }()

		_, err = client.Ping(context.Background(), &kryptonkvv1.PingRequest{})
		assert.NoError(t, err)
	})
}

func TestDialAttachesUsernameAndPasswordRoundTrip(t *testing.T) {
	addr, closer := startCredGatedServer(t, "app", "app-secret")
	defer closer()

	t.Run("password with no username is rejected", func(t *testing.T) {
		assertDialUnauthenticated(t, addr, dialOptions{password: "app-secret"})
	})

	t.Run("wrong username is rejected", func(t *testing.T) {
		assertDialUnauthenticated(t, addr, dialOptions{username: "someone-else", password: "app-secret"})
	})

	t.Run("correct username and password succeeds", func(t *testing.T) {
		client, conn, err := dial(addr, dialOptions{username: "app", password: "app-secret"})
		require.NoError(t, err)
		defer func() { _ = conn.Close() }()

		_, err = client.Ping(context.Background(), &kryptonkvv1.PingRequest{})
		assert.NoError(t, err)
	})
}

// --- the client reads back what the server accepts ----------------

type bigValueServer struct {
	kryptonkvv1.UnimplementedKryptonKVServer
	value []byte
}

func (s bigValueServer) GetEntry(context.Context, *kryptonkvv1.GetEntryRequest) (*kryptonkvv1.GetEntryResponse, error) {
	return &kryptonkvv1.GetEntryResponse{Value: s.value}, nil
}

func TestDialReadsAResponseLargerThanGRPCsDefault(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	srv := grpc.NewServer()
	kryptonkvv1.RegisterKryptonKVServer(srv, bigValueServer{value: make([]byte, 6_000_000)})
	go func() { _ = srv.Serve(lis) }()
	defer srv.Stop()

	get := func(opts dialOptions) error {
		client, conn, err := dial(lis.Addr().String(), opts)
		require.NoError(t, err)
		defer func() { _ = conn.Close() }()
		_, err = client.GetEntry(context.Background(), &kryptonkvv1.GetEntryRequest{DbName: "db", Key: "k"})
		return err
	}
	assert.Equal(t, codes.ResourceExhausted, status.Code(get(dialOptions{})), "without a limit, grpc-go's 4 MiB applies")
	assert.NoError(t, get(dialOptions{maxRecvBytes: defaultMaxRecvMB << 20}))
}
