package main

import (
	"context"
	"errors"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	kryptonkvsentinelv1 "github.com/fluxodesign/krypton-v/gen/kryptonkv-sentinel/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// statePeer is a peer that answers GetState with a canned reply (or error).
type statePeer struct {
	kryptonkvsentinelv1.SentinelClient
	resp  *kryptonkvsentinelv1.GetStateResponse
	err   error
	calls *atomic.Int32
	voter string // the id it sends in its response header, as a real sentinel does; "" for none
}

func (p statePeer) GetState(_ context.Context, _ *kryptonkvsentinelv1.GetStateRequest, opts ...grpc.CallOption) (*kryptonkvsentinelv1.GetStateResponse, error) {
	if p.calls != nil {
		p.calls.Add(1)
	}
	if p.voter != "" {
		for _, o := range opts {
			if h, ok := o.(grpc.HeaderCallOption); ok {
				*h.HeaderAddr = metadata.Pairs(voterIDMetadataKey, p.voter)
			}
		}
	}
	return p.resp, p.err
}

// Announce accepts, for tests in which a failover runs to its end and tells its peers.
func (p statePeer) Announce(context.Context, *kryptonkvsentinelv1.AnnounceRequest, ...grpc.CallOption) (*kryptonkvsentinelv1.AnnounceResponse, error) {
	return &kryptonkvsentinelv1.AnnounceResponse{}, nil
}

// peersByName routes dialPeer to the canned peers by address.
func peersByName(peers map[string]statePeer) func(string) (kryptonkvsentinelv1.SentinelClient, error) {
	return func(addr string) (kryptonkvsentinelv1.SentinelClient, error) {
		p, ok := peers[addr]
		if !ok {
			return nil, errors.New("unreachable")
		}
		return p, nil
	}
}

func stateResp(adopted, config int64, primary string, replicas ...string) *kryptonkvsentinelv1.GetStateResponse {
	return &kryptonkvsentinelv1.GetStateResponse{AdoptedEpoch: adopted, ConfigEpoch: config, PrimaryAddr: primary, ReplicaAddrs: replicas}
}

// resyncFixture is a stale sentinel that still believes oldPrimary is the
// primary, with a real RESP node newPrimary answering INFO as a master (and a
// third monitored node, replica).
type resyncFixture struct {
	s          *sentinel
	oldPrimary string
	newPrimary string
	replica    string
}

func newResyncFixture(t *testing.T, newPrimaryRole string) *resyncFixture {
	t.Helper()
	newPrimary, _ := startRecordingRESPServer(t, map[string]string{"INFO": replInfoReply(newPrimaryRole, "", "")})
	f := &resyncFixture{oldPrimary: "127.0.0.1:1", newPrimary: newPrimary, replica: "127.0.0.2:2"}
	f.s = &sentinel{
		name:          "m",
		selfID:        "self",
		quorum:        2,
		primaryAddr:   f.oldPrimary,
		knownReplicas: []string{newPrimary, f.replica},
		monitored:     newMonitoredSet(f.oldPrimary, []string{newPrimary, f.replica}),
		votedFor:      map[int64]string{},
		statePath:     filepath.Join(t.TempDir(), "state"),
		peers:         []string{"p1", "p2"},
		dialRESP:      func(a string) (*respClient, error) { return dialRESPClient(a, "", "", time.Second) },
	}
	return f
}

func TestResyncAdoptsANewerFailoverFromAPeer(t *testing.T) {
	f := newResyncFixture(t, "master")
	f.s.dialPeer = peersByName(map[string]statePeer{
		"p1": {resp: stateResp(4, 6, f.newPrimary, f.replica)},
	})

	require.True(t, f.s.resyncFromPeers(context.Background()))

	assert.Equal(t, f.newPrimary, f.s.MasterAddr(), "a sentinel that missed the Announce catches up from a peer")
	assert.EqualValues(t, 4, f.s.adoptedEpoch)
	assert.EqualValues(t, 6, f.s.configEpoch, "and is not behind the fleet's elections, so its own are not refused as stale")
	assert.ElementsMatch(t, []string{f.replica, f.oldPrimary}, f.s.Replicas(), "the old primary stays a replica to promote or re-point (R11-L15)")
	assert.Equal(t, f.oldPrimary, f.s.oldPrimaryOrEmpty(), "what it wrongly thought was primary is tracked for demotion")

	restarted := &sentinel{name: "m", statePath: f.s.statePath, monitored: f.s.monitored}
	require.NoError(t, restarted.loadState())
	assert.Equal(t, f.newPrimary, restarted.MasterAddr(), "and it is saved")
	assert.EqualValues(t, 4, restarted.adoptedEpoch)
}

func TestResyncClearsAFalseDownView(t *testing.T) {
	f := newResyncFixture(t, "master")
	f.s.sdown, f.s.odown, f.s.failoverInFlight, f.s.consecutiveFailures = true, true, true, 9
	f.s.dialPeer = peersByName(map[string]statePeer{"p1": {resp: stateResp(2, 2, f.newPrimary)}})

	require.True(t, f.s.resyncFromPeers(context.Background()))
	assert.False(t, f.s.sdown)
	assert.False(t, f.s.odown)
	assert.False(t, f.s.failoverInFlight, "an election in flight for the old view must not go on to promote")
	assert.Zero(t, f.s.consecutiveFailures)
}

func TestResyncRefusesWhatItCannotTrust(t *testing.T) {
	f := newResyncFixture(t, "master")
	stale := func(t *testing.T, resp *kryptonkvsentinelv1.GetStateResponse) {
		t.Helper()
		f.s.dialPeer = peersByName(map[string]statePeer{"p1": {resp: resp}})
		assert.False(t, f.s.resyncFromPeers(context.Background()))
		assert.Equal(t, f.oldPrimary, f.s.MasterAddr())
		assert.EqualValues(t, 0, f.s.adoptedEpoch)
	}

	t.Run("a primary this sentinel does not monitor", func(t *testing.T) { stale(t, stateResp(5, 5, "203.0.113.9:6379")) })
	t.Run("a malformed address", func(t *testing.T) { stale(t, stateResp(5, 5, "no-port")) })
	t.Run("an address with control characters", func(t *testing.T) { stale(t, stateResp(5, 5, "evil\r\nSHUTDOWN:6379")) })
	t.Run("no completed failover", func(t *testing.T) { stale(t, stateResp(0, 0, f.newPrimary)) })
	t.Run("a negative epoch", func(t *testing.T) { stale(t, stateResp(-3, 0, f.newPrimary)) })
	t.Run("an epoch implausibly far ahead", func(t *testing.T) { stale(t, stateResp(maxEpochJump+10, 0, f.newPrimary)) })
	t.Run("an empty reply", func(t *testing.T) { stale(t, stateResp(0, 0, "")) })

	t.Run("a primary that is not really serving as one", func(t *testing.T) {
		g := newResyncFixture(t, "slave")
		g.s.dialPeer = peersByName(map[string]statePeer{"p1": {resp: stateResp(5, 5, g.newPrimary)}})
		assert.False(t, g.s.resyncFromPeers(context.Background()))
		assert.Equal(t, g.oldPrimary, g.s.MasterAddr())
	})
	t.Run("a primary that cannot be reached", func(t *testing.T) {
		g := newResyncFixture(t, "master")
		g.s.dialRESP = func(string) (*respClient, error) { return nil, errors.New("refused") }
		g.s.dialPeer = peersByName(map[string]statePeer{"p1": {resp: stateResp(5, 5, g.newPrimary)}})
		assert.False(t, g.s.resyncFromPeers(context.Background()))
		assert.Equal(t, g.oldPrimary, g.s.MasterAddr())
	})
}

func TestResyncNeverGoesBackwards(t *testing.T) {
	f := newResyncFixture(t, "master")
	f.s.adoptedEpoch, f.s.configEpoch = 7, 7
	f.s.dialPeer = peersByName(map[string]statePeer{
		"p1": {resp: stateResp(7, 7, f.newPrimary)}, // the same failover
		"p2": {resp: stateResp(3, 9, f.newPrimary)}, // an older one
	})
	assert.False(t, f.s.resyncFromPeers(context.Background()))
	assert.Equal(t, f.oldPrimary, f.s.MasterAddr())
	assert.EqualValues(t, 7, f.s.configEpoch)
}

func TestResyncPrefersTheNewestAndSkipsABadClaim(t *testing.T) {
	f := newResyncFixture(t, "master")
	f.s.dialPeer = peersByName(map[string]statePeer{
		"p1": {resp: stateResp(9, 9, "203.0.113.9:6379")},      // newest, but nonsense
		"p2": {resp: stateResp(4, 4, f.newPrimary, f.replica)}, // genuine
		"p3": {resp: stateResp(2, 2, f.replica)},               // older
	})
	f.s.peers = []string{"p1", "p2", "p3"}

	require.True(t, f.s.resyncFromPeers(context.Background()))
	assert.Equal(t, f.newPrimary, f.s.MasterAddr(), "one peer's bad claim must not hide a good one")
	assert.EqualValues(t, 4, f.s.adoptedEpoch)
}

func TestResyncToleratesUnreachableAndFailingPeers(t *testing.T) {
	f := newResyncFixture(t, "master")
	f.s.peers = []string{"down", "broken", "good"}
	f.s.dialPeer = peersByName(map[string]statePeer{
		"broken": {err: status.Error(codes.Unavailable, "boom")},
		"good":   {resp: stateResp(3, 3, f.newPrimary)},
	})
	assert.True(t, f.s.resyncFromPeers(context.Background()))

	g := newResyncFixture(t, "master")
	g.s.dialPeer = peersByName(nil)
	assert.False(t, g.s.resyncFromPeers(context.Background()), "no peers answering changes nothing")
}

func TestResyncDropsReplicasItDoesNotMonitor(t *testing.T) {
	f := newResyncFixture(t, "master")
	f.s.dialPeer = peersByName(map[string]statePeer{
		"p1": {resp: stateResp(4, 4, f.newPrimary, f.replica, "203.0.113.9:6379", f.newPrimary)},
	})
	require.True(t, f.s.resyncFromPeers(context.Background()))
	assert.ElementsMatch(t, []string{f.replica, f.oldPrimary}, f.s.Replicas(), "only monitored nodes, never the primary itself; the node it replaced stays (R11-L15)")
}

// --- when it runs ------------------------------------------------------------

func TestResyncCadence(t *testing.T) {
	calls := &atomic.Int32{}
	s := &sentinel{
		name: "m", resyncEvery: 3, peers: []string{"p1"},
		monitored: newMonitoredSet("a:1", nil),
		dialPeer:  peersByName(map[string]statePeer{"p1": {resp: stateResp(0, 0, ""), calls: calls}}),
	}
	for range 7 {
		s.maybeResyncFromPeers(context.Background())
	}
	assert.EqualValues(t, 3, calls.Load(), "ticks 1, 4 and 7: the first tick, then every third")

	off := &sentinel{name: "m", peers: []string{"p1"}, dialPeer: peersByName(map[string]statePeer{"p1": {calls: calls}})}
	calls.Store(0)
	for range 5 {
		off.maybeResyncFromPeers(context.Background())
	}
	assert.Zero(t, calls.Load(), "off when resyncEvery is 0")

	alone := &sentinel{name: "m", resyncEvery: 1, dialPeer: peersByName(map[string]statePeer{"p1": {calls: calls}})}
	alone.maybeResyncFromPeers(context.Background())
	assert.Zero(t, calls.Load(), "and nothing to ask when there are no peers")
}

func TestTickResyncsBeforeActingOnTheOldPrimary(t *testing.T) {
	f := newResyncFixture(t, "master")
	f.s.resyncEvery = 1
	f.s.downAfter = 1
	f.s.dialPeer = peersByName(map[string]statePeer{"p1": {resp: stateResp(4, 4, f.newPrimary)}})

	f.s.tick(context.Background()) // the old primary at 127.0.0.1:1 would have failed this ping

	assert.Equal(t, f.newPrimary, f.s.MasterAddr())
	sdown, odown := f.s.HealthView()
	assert.False(t, sdown, "the stale primary was never even pinged, so it cannot be declared down")
	assert.False(t, odown)
}

// --- the RPC -----------------------------------------------------------------

func TestGetStateReportsTheConvergedView(t *testing.T) {
	s := &sentinel{name: "m", primaryAddr: "a:1", knownReplicas: []string{"b:1"}}
	s.applyAnnounce(5, "b:1")
	s.mu.Lock()
	s.configEpoch = 8
	s.mu.Unlock()
	addr := startSentinelGRPCServer(t, s)

	client, err := dialPeerForTest(addr)
	require.NoError(t, err)
	resp, err := client.GetState(context.Background(), &kryptonkvsentinelv1.GetStateRequest{MonitorName: "m"})
	require.NoError(t, err)
	assert.EqualValues(t, 5, resp.GetAdoptedEpoch())
	assert.EqualValues(t, 8, resp.GetConfigEpoch())
	assert.Equal(t, "b:1", resp.GetPrimaryAddr())
	assert.Empty(t, resp.GetReplicaAddrs())

	_, err = client.GetState(context.Background(), &kryptonkvsentinelv1.GetStateRequest{MonitorName: "other"})
	assert.Equal(t, codes.NotFound, status.Code(err), "a request for another monitored set is refused")
}

func TestGetStateReportsAPendingPromotion(t *testing.T) {
	s := &sentinel{name: "m", primaryAddr: "a:1", knownReplicas: []string{"b:1"}}
	addr := startSentinelGRPCServer(t, s)
	client, err := dialPeerForTest(addr)
	require.NoError(t, err)

	resp, err := client.GetState(context.Background(), &kryptonkvsentinelv1.GetStateRequest{MonitorName: "m"})
	require.NoError(t, err)
	assert.Zero(t, resp.GetPendingEpoch(), "none to report")

	s.mu.Lock()
	s.pending = &pendingPromotion{Epoch: 3, OldPrimary: "a:1", Candidate: "b:1"}
	s.mu.Unlock()
	resp, err = client.GetState(context.Background(), &kryptonkvsentinelv1.GetStateRequest{MonitorName: "m"})
	require.NoError(t, err)
	assert.EqualValues(t, 3, resp.GetPendingEpoch())
	assert.Equal(t, "a:1", resp.GetPendingOldPrimary())
	assert.Equal(t, "b:1", resp.GetPendingCandidate())
}

func TestGetStateIsAPeerOnlyRPC(t *testing.T) {
	assert.True(t, peerAuthRequired(kryptonkvsentinelv1.Sentinel_GetState_FullMethodName), "it reveals election state and topology")
	assert.False(t, clientAuthRequired(kryptonkvsentinelv1.Sentinel_GetState_FullMethodName), "and must not open to the client password")
}

// TestResyncBetweenRealSentinels runs the whole thing over real gRPC: a sentinel
// that missed a failover learns it from a peer that ran it.
func TestResyncBetweenRealSentinels(t *testing.T) {
	newPrimary, _ := startRecordingRESPServer(t, map[string]string{"INFO": replInfoReply("master", "", "")})
	dial := func(a string) (*respClient, error) { return dialRESPClient(a, "", "", time.Second) }

	ran := &sentinel{
		name: "m", primaryAddr: "127.0.0.1:1", knownReplicas: []string{newPrimary},
		monitored: newMonitoredSet("127.0.0.1:1", []string{newPrimary}), dialRESP: dial,
	}
	ran.commitFailover("127.0.0.1:1", newPrimary, []string{newPrimary}, 3)
	peerAddr := startSentinelGRPCServer(t, ran)

	missed := &sentinel{
		name: "m", primaryAddr: "127.0.0.1:1", knownReplicas: []string{newPrimary},
		monitored: newMonitoredSet("127.0.0.1:1", []string{newPrimary}), dialRESP: dial,
		peers: []string{peerAddr}, dialPeer: dialPeerForTest,
	}
	require.True(t, missed.resyncFromPeers(context.Background()))
	assert.Equal(t, newPrimary, missed.MasterAddr())
	assert.EqualValues(t, 3, missed.adoptedEpoch)
}

// GetState carried no voter id, so two configured peer addresses that reach one sentinel, or one that
// reaches this sentinel itself, counted as two or more for the quorum that lets a rejoined old primary
// be demoted.
func TestOneSentinelHeardByTwoAddressesIsOneVoteInTheQuorum(t *testing.T) {
	same := stateResp(0, 0, "")
	s := &sentinel{name: "m", selfID: "self:1", quorum: 3, peers: []string{"vip:1", "direct:1", "me:1"}}
	s.dialPeer = peersByName(map[string]statePeer{
		"vip":    {resp: same, voter: "other:1"},
		"direct": {resp: same, voter: "other:1"},
		"me":     {resp: same, voter: "self:1"},
	})
	s.peers = []string{"vip", "direct", "me"}

	views := s.fetchPeerViews(context.Background())

	assert.Len(t, views, 2, "what both addresses said is kept, and what this sentinel's own address said is not (R12-L1)")
	assert.False(t, s.quorumSeesNothingNewer(views), "but other:1 is one voice: this sentinel and one other are 2 of a quorum of 3")

	// Peers that send no id are told apart by address, as before.
	s.dialPeer = peersByName(map[string]statePeer{"a": {resp: same}, "b": {resp: same}})
	s.peers = []string{"a", "b"}
	views = s.fetchPeerViews(context.Background())
	assert.Len(t, views, 2)
	assert.True(t, s.quorumSeesNothingNewer(views))
}

func TestGetStateSendsTheSentinelsIdInAResponseHeader(t *testing.T) {
	s := &sentinel{name: "m", selfID: "127.0.0.1:26379", primaryAddr: "a:1", knownReplicas: []string{"b:1"}}
	client, err := dialPeerForTest(startSentinelGRPCServer(t, s))
	require.NoError(t, err)

	var header metadata.MD
	_, err = client.GetState(context.Background(), &kryptonkvsentinelv1.GetStateRequest{MonitorName: "m"}, grpc.Header(&header))
	require.NoError(t, err)
	assert.Equal(t, "127.0.0.1:26379", voterOf(header, "somewhere:1"))
	assert.Equal(t, "addr:somewhere:1", voterOf(nil, "somewhere:1"), "a sentinel that sends none is told by its address")
}

// The peer's list is a view, not the configuration: when it omits the old primary or a replica this
// sentinel monitors, they are kept.
func TestAdoptingAPeersViewKeepsTheOldPrimaryAndTheReplicasItDidNotList(t *testing.T) {
	f := newResyncFixture(t, "master")
	f.s.dialPeer = peersByName(map[string]statePeer{"p1": {resp: stateResp(4, 6, f.newPrimary)}}) // lists no replica at all

	require.True(t, f.s.resyncFromPeers(context.Background()))

	assert.Equal(t, f.newPrimary, f.s.MasterAddr())
	assert.ElementsMatch(t, []string{f.replica, f.oldPrimary}, f.s.Replicas())
	assert.NotContains(t, f.s.Replicas(), f.newPrimary, "the new primary is not its own replica")
}

// The id a peer answers under is its own word. The second view under one id used to be dropped, so a
// peer that used an honest sentinel's id, with a stale view, could hide that sentinel's newer one, and
// a sentinel that was behind then saw "nothing newer" and demoted a node that may be the real primary.
// Both views are kept now, and the id is still one voice in the quorum.
func TestAPeerUsingAnotherPeersIdCannotHideItsNewerView(t *testing.T) {
	s := &sentinel{name: "m", selfID: "self:1", quorum: 2, peers: []string{"honest", "forger"}}
	for i := 0; i < 60; i++ { // the peers are asked in parallel: whichever answers first used to win
		s.dialPeer = peersByName(map[string]statePeer{
			"honest": {resp: stateResp(9, 9, "10.0.0.2:6379"), voter: "p1:1"},
			"forger": {resp: stateResp(0, 0, ""), voter: "p1:1"},
		})
		views := s.fetchPeerViews(context.Background())
		require.Len(t, views, 2, "round %d: neither is dropped", i)
		require.False(t, s.quorumSeesNothingNewer(views), "round %d: the honest peer's epoch 9 is seen", i)
	}

	// Two views under one id are still one voice for the quorum: this sentinel and p1 make 2 of 3.
	s.quorum = 3
	s.dialPeer = peersByName(map[string]statePeer{
		"honest": {resp: stateResp(0, 0, ""), voter: "p1:1"},
		"forger": {resp: stateResp(0, 0, ""), voter: "p1:1"},
	})
	assert.False(t, s.quorumSeesNothingNewer(s.fetchPeerViews(context.Background())))
	// and a claim to be this sentinel is no view at all
	s.dialPeer = peersByName(map[string]statePeer{
		"honest": {resp: stateResp(0, 0, ""), voter: "self:1"},
		"forger": {resp: stateResp(0, 0, ""), voter: "self:1"},
	})
	assert.Empty(t, s.fetchPeerViews(context.Background()))
}
