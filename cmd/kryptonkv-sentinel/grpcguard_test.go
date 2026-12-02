package main

import (
	"context"
	"net"
	"reflect"
	"sync"
	"testing"
	"time"
	"unsafe"

	kryptonkvsentinelv1 "github.com/fluxodesign/krypton-v/gen/kryptonkv-sentinel/v1"
	"github.com/fluxodesign/krypton-v/internal/grpcguard"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/status"
)

// --- the sentinel's listener is throttled and contained (review round 4, R4-11) ---------------

func TestWrongSentinelPasswordsAreThrottledPerAddressAndCredential(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	srv := grpc.NewServer(authOption("peer-secret", "client-secret", grpcguard.NewAuthThrottle()))
	kryptonkvsentinelv1.RegisterSentinelServer(srv, &sentinelServer{s: &sentinel{name: "m", primaryAddr: "p:1"}})
	go func() { _ = srv.Serve(lis) }()
	defer srv.Stop()
	conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	c := kryptonkvsentinelv1.NewSentinelClient(conn)

	vote := func(pw string) error {
		_, err := c.RequestVote(withMD(t, peerPasswordMetadataKey, pw), &kryptonkvsentinelv1.RequestVoteRequest{MonitorName: "m", Epoch: 1, CandidateId: "x"})
		return err
	}
	for i := 0; i < grpcguard.ThrottleFreeFailures+1; i++ {
		assert.Equal(t, codes.Unauthenticated, status.Code(vote("wrong")))
	}
	assert.Equal(t, codes.ResourceExhausted, status.Code(vote("wrong")), "the same wrong password, tried again, waits")
	// The password is the identity (review round 8, M3), so other people's wrong guesses
	// do not hold up the right one.
	assert.NoError(t, vote("peer-secret"), "the right password is not blocked by guesses at another")
	// The two credentials are counted apart (review round 6, S-L3): guesses at the
	// peer password do not hold up a client that has the right client password.
	_, err = c.GetMasterAddr(withMD(t, clientPasswordMetadataKey, "client-secret"), &kryptonkvsentinelv1.GetMasterAddrRequest{MonitorName: "m"})
	assert.NoError(t, err, "the count is per credential, not shared by the address")
}

// The sentinel serves the same unauthenticated health service, and grpc-go's own would
// remember every service name a Watch asked for, for ever (review round 9, R9-H2).
func TestSentinelHealthWatchOfUnknownNamesIsNotRetained(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	srv := grpc.NewServer()
	h := NewHealthServer()
	healthpb.RegisterHealthServer(srv, h)
	go func() { _ = srv.Serve(lis) }()
	defer srv.Stop()
	conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	c := healthpb.NewHealthClient(conn)

	// watchOpen starts a Watch and returns its first status; the stream stays open until the
	// returned cancel is called.
	watchOpen := func(service string) (healthpb.HealthCheckResponse_ServingStatus, context.CancelFunc) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		stream, err := c.Watch(ctx, &healthpb.HealthCheckRequest{Service: service})
		require.NoError(t, err)
		resp, err := stream.Recv()
		require.NoError(t, err)
		return resp.GetStatus(), cancel
	}
	watch := func(service string) healthpb.HealthCheckResponse_ServingStatus {
		st, cancel := watchOpen(service)
		cancel()
		return st
	}
	retained := func() int {
		// Both fields are unexported, so reach them by address. Read under the server's own lock:
		// its Watch handlers add to and delete from the map while the test counts.
		s := reflect.ValueOf(h.Server).Elem()
		mu := s.FieldByName("mu")
		lock := reflect.NewAt(mu.Type(), unsafe.Pointer(mu.UnsafeAddr())).Interface().(*sync.RWMutex)
		lock.RLock()
		defer lock.RUnlock()
		f := s.FieldByName("updates")
		return reflect.NewAt(f.Type(), unsafe.Pointer(f.UnsafeAddr())).Elem().Len()
	}
	// Whether grpc-go keeps the key of a service whose last Watch has gone depends on its
	// version (v1.85 drops it), and the server notices a cancelled stream a moment after the
	// client does. So let that settle before counting, and count while the unknown-name
	// streams are still open: a Watch that registered its name would show then.
	assert.Equal(t, healthpb.HealthCheckResponse_SERVING, watch(sentinelServiceName))
	time.Sleep(100 * time.Millisecond)
	before := retained()
	var cancels []context.CancelFunc
	for _, name := range []string{"a", "b", "c", "d"} {
		st, cancel := watchOpen(name)
		cancels = append(cancels, cancel)
		assert.Equal(t, healthpb.HealthCheckResponse_SERVICE_UNKNOWN, st)
	}
	assert.Equal(t, before, retained(), "unknown names are not registered while their streams are open")
	for _, cancel := range cancels {
		cancel()
	}
	time.Sleep(100 * time.Millisecond)
	assert.Equal(t, before, retained(), "nor retained after they have gone")

	SetNotServing(h)
	assert.Equal(t, healthpb.HealthCheckResponse_NOT_SERVING, watch(sentinelServiceName))
}
