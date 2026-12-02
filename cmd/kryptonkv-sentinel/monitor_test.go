package main

import (
	"context"
	"errors"
	"net"
	"testing"

	kryptonkvsentinelv1 "github.com/fluxodesign/krypton-v/gen/kryptonkv-sentinel/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

// startSentinelGRPCServer starts a real in-process gRPC server exposing s
// as a Sentinel service — used to test peer-to-peer RPCs (IsMasterDownByAddr,
// and later RequestVote/Announce) against real network calls rather than
// mocks, matching this codebase's established preference.
func startSentinelGRPCServer(t *testing.T, s *sentinel) string {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	grpcServer := grpc.NewServer()
	kryptonkvsentinelv1.RegisterSentinelServer(grpcServer, &sentinelServer{s: s})
	go func() { _ = grpcServer.Serve(lis) }()
	t.Cleanup(grpcServer.Stop)
	return lis.Addr().String()
}

// dialPeerForTest is a real (not stubbed) dialPeer implementation, used by
// tests that want to exercise actual gRPC calls against
// startSentinelGRPCServer's real listeners.
func dialPeerForTest(addr string) (kryptonkvsentinelv1.SentinelClient, error) {
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return nil, err
	}
	return kryptonkvsentinelv1.NewSentinelClient(conn), nil
}

func TestSentinelSDownAfterConsecutiveFailuresNotBefore(t *testing.T) {
	disableElectionJitter(t)
	s := &sentinel{
		downAfter: 3,
		dialRESP: func(addr string) (*respClient, error) {
			return nil, errors.New("connection refused")
		},
	}
	ctx := context.Background()

	s.tick(ctx)
	assert.False(t, s.sdown, "1 failure must not reach SDOWN when downAfter=3")
	s.tick(ctx)
	assert.False(t, s.sdown, "2 failures must not reach SDOWN when downAfter=3")
	s.tick(ctx)
	assert.True(t, s.sdown, "3 failures must reach SDOWN when downAfter=3")
}

func TestSentinelSuccessResetsFailureStreak(t *testing.T) {
	disableElectionJitter(t)
	fail := true
	s := &sentinel{
		downAfter: 3,
		dialRESP: func(addr string) (*respClient, error) {
			if fail {
				return nil, errors.New("connection refused")
			}
			return nil, errors.New("unused: success path returns before dialing again")
		},
	}
	ctx := context.Background()

	s.tick(ctx)
	s.tick(ctx)
	assert.Equal(t, 2, s.consecutiveFailures)

	// Swap in a server that answers PING to simulate recovery.
	addr := startFakeRESPServer(t, map[string]string{"PING": "+PONG\r\n"})
	s.dialRESP = func(string) (*respClient, error) { return dialRESPClient(addr, "", "", 0) }
	s.tick(ctx)
	assert.Equal(t, 0, s.consecutiveFailures)
	assert.False(t, s.sdown)

	fail = true
	s.dialRESP = func(addr string) (*respClient, error) { return nil, errors.New("down again") }
	s.tick(ctx)
	s.tick(ctx)
	assert.Equal(t, 2, s.consecutiveFailures, "the earlier streak must not carry over after a success reset it")
	s.tick(ctx)
	assert.True(t, s.sdown)
}

func TestSentinelODOWNRequiresQuorumNotOneLess(t *testing.T) {
	primaryAddr := "10.0.0.1:6379"

	peerDown := &sentinel{primaryAddr: primaryAddr, sdown: true}
	peerUp := &sentinel{primaryAddr: primaryAddr, sdown: false}
	downPeerAddr := startSentinelGRPCServer(t, peerDown)
	upPeerAddr := startSentinelGRPCServer(t, peerUp)

	// quorum=3: this sentinel's own SDOWN (1) + one down peer (2) is short
	// by one — must not reach ODOWN.
	s := &sentinel{
		primaryAddr: primaryAddr,
		sdown:       true,
		quorum:      3,
		peers:       []string{downPeerAddr, upPeerAddr},
		dialPeer:    dialPeerForTest,
	}
	reached := s.checkODOWN(context.Background())
	assert.False(t, reached, "quorum-1 agreeing must not reach ODOWN")
	assert.False(t, s.odown)
}

func TestSentinelODOWNReachedAtExactQuorum(t *testing.T) {
	primaryAddr := "10.0.0.1:6379"

	peerDown1 := &sentinel{primaryAddr: primaryAddr, sdown: true}
	peerDown2 := &sentinel{primaryAddr: primaryAddr, sdown: true}
	downPeerAddr1 := startSentinelGRPCServer(t, peerDown1)
	downPeerAddr2 := startSentinelGRPCServer(t, peerDown2)

	s := &sentinel{
		primaryAddr: primaryAddr,
		sdown:       true,
		quorum:      3,
		peers:       []string{downPeerAddr1, downPeerAddr2},
		dialPeer:    dialPeerForTest,
	}
	reached := s.checkODOWN(context.Background())
	assert.True(t, reached, "exactly quorum agreeing must reach ODOWN")
	assert.True(t, s.odown)
}

func TestSentinelODOWNUnreachablePeerCountsAsNoVoteEitherWay(t *testing.T) {
	primaryAddr := "10.0.0.1:6379"
	peerDown := &sentinel{primaryAddr: primaryAddr, sdown: true}
	downPeerAddr := startSentinelGRPCServer(t, peerDown)

	s := &sentinel{
		primaryAddr: primaryAddr,
		sdown:       true,
		quorum:      3,
		peers:       []string{downPeerAddr, "127.0.0.1:1"}, // second peer: nothing listening there
		dialPeer:    dialPeerForTest,
	}
	reached := s.checkODOWN(context.Background())
	assert.False(t, reached, "an unreachable peer must not count as a down vote — only 2 of 3 needed votes are present")
}

func TestIsMasterDownByAddrReportsOwnOpinionOnly(t *testing.T) {
	s := &sentinel{primaryAddr: "10.0.0.1:6379", sdown: true}
	addr := startSentinelGRPCServer(t, s)
	client, err := dialPeerForTest(addr)
	require.NoError(t, err)

	resp, err := client.IsMasterDownByAddr(context.Background(), &kryptonkvsentinelv1.IsMasterDownByAddrRequest{Addr: "10.0.0.1:6379"})
	require.NoError(t, err)
	assert.True(t, resp.GetDown())

	// A different address (not this sentinel's monitored primary) is never
	// reported down, regardless of this sentinel's own sdown state.
	resp2, err := client.IsMasterDownByAddr(context.Background(), &kryptonkvsentinelv1.IsMasterDownByAddrRequest{Addr: "10.0.0.2:6379"})
	require.NoError(t, err)
	assert.False(t, resp2.GetDown())
}

// A sentinel of one primary/replica set must not answer a question about a
// node of another: its opinion would be counted toward the wrong failover.
func TestIsMasterDownByAddrRejectsAnotherMonitorName(t *testing.T) {
	s := &sentinel{name: "set-a", primaryAddr: "10.0.0.1:6379", sdown: true}
	client, err := dialPeerForTest(startSentinelGRPCServer(t, s))
	require.NoError(t, err)

	_, err = client.IsMasterDownByAddr(context.Background(), &kryptonkvsentinelv1.IsMasterDownByAddrRequest{MonitorName: "set-b", Addr: "10.0.0.1:6379"})
	assert.Equal(t, codes.NotFound, status.Code(err))

	// An older peer that sends no name is a different set to a named sentinel too.
	_, err = client.IsMasterDownByAddr(context.Background(), &kryptonkvsentinelv1.IsMasterDownByAddrRequest{Addr: "10.0.0.1:6379"})
	assert.Equal(t, codes.NotFound, status.Code(err))

	resp, err := client.IsMasterDownByAddr(context.Background(), &kryptonkvsentinelv1.IsMasterDownByAddrRequest{MonitorName: "set-a", Addr: "10.0.0.1:6379"})
	require.NoError(t, err)
	assert.True(t, resp.GetDown())
}

func TestGetMasterAddrAndGetReplicas(t *testing.T) {
	s := &sentinel{primaryAddr: "10.0.0.1:6379", knownReplicas: []string{"10.0.0.2:6379", "10.0.0.3:6379"}}
	addr := startSentinelGRPCServer(t, s)
	client, err := dialPeerForTest(addr)
	require.NoError(t, err)

	masterResp, err := client.GetMasterAddr(context.Background(), &kryptonkvsentinelv1.GetMasterAddrRequest{})
	require.NoError(t, err)
	assert.Equal(t, "10.0.0.1:6379", masterResp.GetAddr())

	replicasResp, err := client.GetReplicas(context.Background(), &kryptonkvsentinelv1.GetReplicasRequest{})
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"10.0.0.2:6379", "10.0.0.3:6379"}, replicasResp.GetAddrs())
}

// The id a peer answers under is its own word. The first answer under an id used to be the one counted,
// so a peer that used an honest sentinel's id, answering "up", kept that sentinel's "down" out of the
// count, and ODOWN with it (review round 12, R12-L1). An id counts as down if any answer under it said so.
func TestAPeerUsingAnotherPeersIdCannotKeepItsDownVoteOutOfTheCount(t *testing.T) {
	primaryAddr := "10.0.0.1:6379"
	honest := startSentinelGRPCServer(t, &sentinel{primaryAddr: primaryAddr, sdown: true, selfID: "p1:1"})
	forger := startSentinelGRPCServer(t, &sentinel{primaryAddr: primaryAddr, sdown: false, selfID: "p1:1"})

	for name, peers := range map[string][]string{"honest asked first": {honest, forger}, "forger asked first": {forger, honest}} {
		s := &sentinel{selfID: "self:1", primaryAddr: primaryAddr, sdown: true, quorum: 2, peers: peers, dialPeer: dialPeerForTest}
		assert.True(t, s.checkODOWN(context.Background()), "%s: this sentinel and p1 agree it is down", name)
	}
}

// ...and it adds no vote by it: under one id the most a peer gets is the one it could cast under its own.
func TestAPeerUsingAnotherPeersIdAddsNoDownVote(t *testing.T) {
	primaryAddr := "10.0.0.1:6379"
	up := startSentinelGRPCServer(t, &sentinel{primaryAddr: primaryAddr, sdown: false, selfID: "p1:1"})
	forgerSaysDown := startSentinelGRPCServer(t, &sentinel{primaryAddr: primaryAddr, sdown: true, selfID: "p1:1"})

	s := &sentinel{selfID: "self:1", primaryAddr: primaryAddr, sdown: true, quorum: 3, peers: []string{up, forgerSaysDown}, dialPeer: dialPeerForTest}
	assert.False(t, s.checkODOWN(context.Background()), "this sentinel and one id: 2 of 3, however many addresses said down")

	// A claim to be this sentinel's own id is not a vote either.
	selfClaim := startSentinelGRPCServer(t, &sentinel{primaryAddr: primaryAddr, sdown: true, selfID: "self:1"})
	s = &sentinel{selfID: "self:1", primaryAddr: primaryAddr, sdown: true, quorum: 2, peers: []string{selfClaim}, dialPeer: dialPeerForTest}
	assert.False(t, s.checkODOWN(context.Background()))
}
