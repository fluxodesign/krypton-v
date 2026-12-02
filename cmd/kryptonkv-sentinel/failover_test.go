package main

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// disableElectionJitter turns off runElection's randomized pre-contention
// delay for the duration of one test — every unit test in this file except
// the ones specifically exercising concurrent/racing elections wants fast,
// deterministic single-shot behavior, not a real jitter window.
func disableElectionJitter(t *testing.T) {
	t.Helper()
	old := electionJitterMax
	electionJitterMax = 0
	t.Cleanup(func() { electionJitterMax = old })
}

// recordingRESPServer is a fake RESP responder that replies per script (by
// exact command match), falling back to "+OK\r\n" for anything unscripted,
// while recording every command line it receives — enough to assert
// exactly which node got which command (REPLICAOF NO ONE / REPLICAOF host
// port / INFO), without a real kryptonkv-server.
type recordingRESPServer struct {
	mu       sync.Mutex
	received []string
}

func (r *recordingRESPServer) commands() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.received...)
}

func startRecordingRESPServer(t *testing.T, script map[string]string) (addr string, rec *recordingRESPServer) {
	t.Helper()
	rec = &recordingRESPServer{}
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
					rec.mu.Lock()
					rec.received = append(rec.received, cmd)
					rec.mu.Unlock()

					reply, ok := script[cmd]
					if !ok {
						reply = "+OK\r\n"
						if cmd == "INFO" { // unscripted: a replica fit to be promoted
							reply = candidateInfoReply(true, -1)
						}
					}
					if _, err := conn.Write([]byte(reply)); err != nil {
						return
					}
				}
			}(conn)
		}
	}()
	return lis.Addr().String(), rec
}

func TestRunFailoverPromotesPriorityCandidateAndRepointsOthers(t *testing.T) {
	candidateAddr, candidateRec := startRecordingRESPServer(t, nil)
	otherAddr, otherRec := startRecordingRESPServer(t, nil)

	s := &sentinel{
		name:            "mytest",
		selfID:          "self:1",
		quorum:          1,
		primaryAddr:     testOldPrimary,
		knownReplicas:   []string{otherAddr, candidateAddr},
		replicaPriority: []string{candidateAddr},
		dialRESP:        func(addr string) (*respClient, error) { return dialRESPClient(addr, "", "", 0) },
		// peers is left empty: runFailover's Announce broadcast loop then
		// never calls dialPeer at all, so it's fine to leave unset here.
	}

	s.runFailover(context.Background(), 1)

	candidateHost, candidatePort, err := net.SplitHostPort(candidateAddr)
	require.NoError(t, err)

	assert.Contains(t, candidateRec.commands(), "REPLICAOF NO ONE")
	assert.Contains(t, otherRec.commands(), "REPLICAOF "+candidateHost+" "+candidatePort)
	assert.NotContains(t, candidateRec.commands(), "REPLICAOF "+candidateHost+" "+candidatePort,
		"the promoted candidate itself must never receive a REPLICAOF pointing at itself")

	assert.Equal(t, candidateAddr, s.MasterAddr())
	assert.NotContains(t, s.Replicas(), candidateAddr, "the promoted candidate must be dropped from the replica list")
	assert.Contains(t, s.Replicas(), otherAddr)
	assert.False(t, s.failoverInFlight)
}

func TestRunFailoverAbortsWhenNoHealthyCandidate(t *testing.T) {
	s := &sentinel{
		primaryAddr:      testOldPrimary,
		knownReplicas:    []string{"127.0.0.1:1"}, // nothing listening there
		failoverInFlight: true,
		dialRESP:         func(addr string) (*respClient, error) { return dialRESPClient(addr, "", "", 100*time.Millisecond) },
	}
	s.runFailover(context.Background(), 1)

	assert.Equal(t, testOldPrimary, s.MasterAddr(), "no healthy candidate: primary must stay unchanged")
	assert.False(t, s.failoverInFlight, "must clear the in-flight guard so the next tick can retry")
}

func TestHandleVoteRequestGrantsOncePerEpoch(t *testing.T) {
	s := &sentinel{}
	assert.True(t, s.handleVoteRequest(1, "candidate-a"))
	assert.False(t, s.handleVoteRequest(1, "candidate-b"), "a second distinct candidate for an already-voted epoch must be refused")
	assert.True(t, s.handleVoteRequest(1, "candidate-a"), "the same candidate asking again for the same epoch it already won gets the same answer")
	assert.True(t, s.handleVoteRequest(2, "candidate-b"), "a fresh epoch starts with no vote cast yet")
}

func TestRunElectionShortOfQuorumNeverRunsFailover(t *testing.T) {
	disableElectionJitter(t)
	grantingAddr := startSentinelGRPCServer(t, &sentinel{})
	candidateAddr, _ := startRecordingRESPServer(t, nil)

	s := &sentinel{
		quorum:        3,
		odown:         true, // runElection's real precondition — set by checkODOWN before tick() ever calls it
		primaryAddr:   testOldPrimary,
		knownReplicas: []string{candidateAddr},
		peers:         []string{grantingAddr}, // 1 peer + self = 2, short of quorum 3
		dialPeer:      dialPeerForTest,
		dialRESP:      func(addr string) (*respClient, error) { return dialRESPClient(addr, "", "", 0) },
	}
	s.runElection(context.Background())

	assert.Equal(t, testOldPrimary, s.MasterAddr(), "short of quorum must never run failover")
	assert.False(t, s.failoverInFlight)
	assert.EqualValues(t, 1, s.configEpoch, "the epoch still bumps for the attempt even though it fell short")
}

func TestRunElectionReachesQuorumAndRunsFailover(t *testing.T) {
	disableElectionJitter(t)
	grantingAddr1 := startSentinelGRPCServer(t, &sentinel{name: "mytest"})
	grantingAddr2 := startSentinelGRPCServer(t, &sentinel{name: "mytest"})
	candidateAddr, _ := startRecordingRESPServer(t, nil)

	s := &sentinel{
		name:          "mytest",
		selfID:        "self:1",
		quorum:        3,
		odown:         true, // runElection's real precondition — set by checkODOWN before tick() ever calls it
		primaryAddr:   testOldPrimary,
		knownReplicas: []string{candidateAddr},
		peers:         []string{grantingAddr1, grantingAddr2},
		dialPeer:      dialPeerForTest,
		dialRESP:      func(addr string) (*respClient, error) { return dialRESPClient(addr, "", "", 0) },
	}
	s.runElection(context.Background())

	assert.Equal(t, candidateAddr, s.MasterAddr(), "reaching quorum must actually run the failover")
	assert.False(t, s.failoverInFlight)
}

func TestApplyAnnounceAdoptsNewerEpochNotOlder(t *testing.T) {
	s := &sentinel{configEpoch: 5, primaryAddr: "current:6379", sdown: true, odown: true, failoverInFlight: true}

	s.applyAnnounce(3, "stale:6379") // older epoch: ignored
	assert.Equal(t, "current:6379", s.primaryAddr)
	assert.EqualValues(t, 5, s.configEpoch)

	s.applyAnnounce(6, "new-primary:6379") // newer epoch: adopted
	assert.Equal(t, "new-primary:6379", s.primaryAddr)
	assert.EqualValues(t, 6, s.configEpoch)
	assert.False(t, s.sdown)
	assert.False(t, s.odown)
	assert.False(t, s.failoverInFlight)
}

func TestPollOldPrimaryDemotesRejoinedMaster(t *testing.T) {
	infoBody := "# Replication\r\nrole:master\r\n"
	reply := "$" + strconv.Itoa(len(infoBody)) + "\r\n" + infoBody + "\r\n"
	oldPrimaryAddr, rec := startRecordingRESPServer(t, map[string]string{"INFO": reply})
	// The current primary is up and in charge.
	currentAddr, _ := startRecordingRESPServer(t, map[string]string{"INFO": reply})
	host, port, err := net.SplitHostPort(currentAddr)
	require.NoError(t, err)

	s := &sentinel{
		primaryAddr:    currentAddr,
		oldPrimaryAddr: oldPrimaryAddr,
		dialRESP:       func(addr string) (*respClient, error) { return dialRESPClient(addr, "", "", 0) },
	}
	s.pollOldPrimary()

	assert.Contains(t, rec.commands(), "REPLICAOF "+host+" "+port)
	assert.Empty(t, s.oldPrimaryAddr, "once demoted, oldPrimaryAddr must be cleared")
}

// The old primary may hold the only live copy of the data. Pointing it at a
// primary that is down, or is not a master, would leave it nothing to serve.
func TestPollOldPrimaryDoesNotDemoteTowardsAPrimaryThatIsDown(t *testing.T) {
	infoBody := "# Replication\r\nrole:master\r\n"
	reply := "$" + strconv.Itoa(len(infoBody)) + "\r\n" + infoBody + "\r\n"
	oldPrimaryAddr, rec := startRecordingRESPServer(t, map[string]string{"INFO": reply})

	s := &sentinel{
		primaryAddr:    "127.0.0.1:1", // nothing listening there
		oldPrimaryAddr: oldPrimaryAddr,
		dialRESP:       func(addr string) (*respClient, error) { return dialRESPClient(addr, "", "", 100*time.Millisecond) },
	}
	s.pollOldPrimary()
	assert.NotContains(t, strings.Join(rec.commands(), "|"), "REPLICAOF")
	assert.Equal(t, oldPrimaryAddr, s.oldPrimaryAddr, "kept, to be tried again once the primary is back")

	// Nor towards a node that is up but is itself a replica.
	replica, _ := startRecordingRESPServer(t, map[string]string{"INFO": candidateInfoReply(true, -1)})
	s.primaryAddr = replica
	s.pollOldPrimary()
	assert.NotContains(t, strings.Join(rec.commands(), "|"), "REPLICAOF")
	assert.Equal(t, oldPrimaryAddr, s.oldPrimaryAddr)
}

// The poll makes several network calls from one snapshot of the sentinel's
// view. A failover that lands in between moves the primary and records a new
// old primary; acting on the snapshot would point the rejoined node at a node
// that is no longer the primary, and clearing the field afterwards would lose
// the demotion the failover just recorded.
func TestPollOldPrimaryDoesNotActOnAStaleSnapshot(t *testing.T) {
	infoBody := "# Replication\r\nrole:master\r\n"
	reply := "$" + strconv.Itoa(len(infoBody)) + "\r\n" + infoBody + "\r\n"
	oldAddr, oldRec := startRecordingRESPServer(t, map[string]string{"INFO": reply})
	staleAddr, _ := startRecordingRESPServer(t, map[string]string{"INFO": reply})

	s := &sentinel{primaryAddr: staleAddr, oldPrimaryAddr: oldAddr}
	s.dialRESP = func(addr string) (*respClient, error) {
		if addr == staleAddr {
			// While the poll is asking the primary about itself, a failover
			// elsewhere replaces it.
			s.mu.Lock()
			s.primaryAddr, s.oldPrimaryAddr = "new-primary:6379", staleAddr
			s.mu.Unlock()
		}
		return dialRESPClient(addr, "", "", 0)
	}
	s.pollOldPrimary()

	assert.NotContains(t, strings.Join(oldRec.commands(), "|"), "REPLICAOF", "the node must not be sent to follow a primary that was replaced mid-poll")
	assert.Equal(t, staleAddr, s.oldPrimaryAddr, "the demotion the failover recorded must survive")
	assert.Equal(t, "new-primary:6379", s.primaryAddr)
}

// A record naming the sitting primary as the one to demote would have it
// replicate from itself.
func TestPollOldPrimaryNeverDemotesTheCurrentPrimary(t *testing.T) {
	infoBody := "# Replication\r\nrole:master\r\n"
	reply := "$" + strconv.Itoa(len(infoBody)) + "\r\n" + infoBody + "\r\n"
	addr, rec := startRecordingRESPServer(t, map[string]string{"INFO": reply})

	s := &sentinel{
		primaryAddr: addr, oldPrimaryAddr: addr,
		dialRESP: func(a string) (*respClient, error) { return dialRESPClient(a, "", "", 0) },
	}
	s.pollOldPrimary()

	assert.Empty(t, rec.commands(), "not even contacted")
	assert.Empty(t, s.oldPrimaryAddr, "the confused record is dropped")
}

func TestPollOldPrimaryLeavesAloneIfAlreadyReplica(t *testing.T) {
	infoBody := "# Replication\r\nrole:slave\r\n"
	reply := "$" + strconv.Itoa(len(infoBody)) + "\r\n" + infoBody + "\r\n"
	oldPrimaryAddr, rec := startRecordingRESPServer(t, map[string]string{"INFO": reply})

	s := &sentinel{
		primaryAddr:    "new-primary-host:6380",
		oldPrimaryAddr: oldPrimaryAddr,
		dialRESP:       func(addr string) (*respClient, error) { return dialRESPClient(addr, "", "", 0) },
	}
	s.pollOldPrimary()

	assert.NotContains(t, rec.commands(), "REPLICAOF new-primary-host 6380", "already a replica: no need to redirect it again")
	assert.Empty(t, s.oldPrimaryAddr)
}

func TestPollOldPrimaryLeavesFieldSetWhileUnreachable(t *testing.T) {
	s := &sentinel{
		primaryAddr:    "new-primary-host:6380",
		oldPrimaryAddr: "127.0.0.1:1", // nothing listening there
		dialRESP:       func(addr string) (*respClient, error) { return dialRESPClient(addr, "", "", 100*time.Millisecond) },
	}
	s.pollOldPrimary()

	assert.Equal(t, "127.0.0.1:1", s.oldPrimaryAddr, "still unreachable: must retry next tick, not give up")
}

// TestConcurrentElectionsAtSameEpochAtMostOneWins is the regression test
// for a real bug an end-to-end run caught: runElection counted its own
// vote locally without ever recording it in s.votedFor, so a peer that was
// itself also a candidate (as every sentinel in a real fleet is) hadn't
// registered its own self-vote before being asked to grant someone else's
// — letting two candidates both collect quorum for what should have been
// one mutually-exclusive epoch number. Reproduced here with two candidates
// that are each other's peer (mirroring a real fleet, where every sentinel
// is simultaneously a candidate for its own attempts and a voter for
// others') plus one dedicated third voter, quorum=2: at most one may ever
// reach quorum and actually run its failover.
func TestConcurrentElectionsAtSameEpochAtMostOneWins(t *testing.T) {
	voter1Addr := startSentinelGRPCServer(t, &sentinel{name: "mytest"})

	candidateAReplicaAddr, candidateARec := startRecordingRESPServer(t, nil)
	candidateBReplicaAddr, candidateBRec := startRecordingRESPServer(t, nil)

	candidateA := &sentinel{
		name: "mytest", selfID: "candidateA", quorum: 2, voteCooldown: time.Minute,
		odown:         true, // runElection's real precondition — set by checkODOWN before tick() ever calls it
		primaryAddr:   testOldPrimary,
		knownReplicas: []string{candidateAReplicaAddr},
		dialRESP:      func(addr string) (*respClient, error) { return dialRESPClient(addr, "", "", 0) },
		dialPeer:      dialPeerForTest,
	}
	candidateB := &sentinel{
		name: "mytest", selfID: "candidateB", quorum: 2, voteCooldown: time.Minute,
		odown:         true,
		primaryAddr:   testOldPrimary,
		knownReplicas: []string{candidateBReplicaAddr},
		dialRESP:      func(addr string) (*respClient, error) { return dialRESPClient(addr, "", "", 0) },
		dialPeer:      dialPeerForTest,
	}
	candidateAAddr := startSentinelGRPCServer(t, candidateA)
	candidateBAddr := startSentinelGRPCServer(t, candidateB)
	candidateA.peers = []string{candidateBAddr, voter1Addr}
	candidateB.peers = []string{candidateAAddr, voter1Addr}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); candidateA.runElection(context.Background()) }()
	go func() { defer wg.Done(); candidateB.runElection(context.Background()) }()
	wg.Wait()

	aWon := len(candidateARec.commands()) > 0
	bWon := len(candidateBRec.commands()) > 0
	assert.False(t, aWon && bWon, "at most one candidate may win an election for the same epoch number")
	assert.True(t, aWon || bWon, "with quorum=2 across 2 candidates + 1 dedicated voter, exactly one should reach quorum")
}

// testOldPrimary is the primary candidateInfoReply's replica replicates from.
// A failover only promotes a replica of the primary it replaces, so a test
// whose sentinel should promote one names this as its primary.
const testOldPrimary = "127.0.0.1:1"

// testCriteria is what a failover from testOldPrimary asks of a candidate,
// with no bound on how long its link has been down.
var testCriteria = candidateCriteria{oldPrimary: testOldPrimary}

// candidateInfoReply is an INFO reply from a replica of testOldPrimary that has
// (or has not) completed its initial sync and whose link has been down for
// downFor seconds (-1: up).
func candidateInfoReply(synced bool, downFor int) string {
	return candidateInfoReplyFrom(testOldPrimary, synced, downFor)
}

// candidateInfoReplyFrom is candidateInfoReply for a replica of master.
func candidateInfoReplyFrom(master string, synced bool, downFor int) string {
	host, port, _ := net.SplitHostPort(master)
	flag := 0
	if synced {
		flag = 1
	}
	body := fmt.Sprintf("# Replication\r\nrole:slave\r\nmaster_host:%s\r\nmaster_port:%s\r\nmaster_link_status:down\r\nmaster_initial_sync_done:%d\r\nmaster_link_down_since_seconds:%d\r\n", host, port, flag, downFor)
	return fmt.Sprintf("$%d\r\n%s\r\n", len(body), body)
}

// --- no backing two candidates at once, no committing a superseded failover

func TestAVoterDoesNotBackADifferentCandidateDuringTheCooldown(t *testing.T) {
	s := &sentinel{selfID: "self#1", voteCooldown: 10 * time.Second, votedFor: map[int64]string{}}
	require.True(t, s.handleVoteRequest(4, "A"))
	assert.False(t, s.handleVoteRequest(5, "B"), "A is probably still failing over")
	assert.True(t, s.handleVoteRequest(5, "A"), "A retrying at a newer epoch is fine")

	s.mu.Lock()
	s.adoptedEpoch = 5 // A's failover was announced
	s.mu.Unlock()
	assert.True(t, s.handleVoteRequest(6, "B"), "once it is adopted, the next election is open to anyone")

	s.mu.Lock()
	s.lastVoteForOther = time.Now().Add(-time.Minute) // B never finished
	s.mu.Unlock()
	assert.True(t, s.handleVoteRequest(7, "C"), "after the cooldown a dead candidate does not block the rest")
}

func TestCommitFailoverRefusesASupersededFailover(t *testing.T) {
	s := &sentinel{
		primaryAddr: "a:1", knownReplicas: []string{"b:1", "c:1"},
		monitored: newMonitoredSet("a:1", []string{"b:1", "c:1"}), configEpoch: 4, failoverInFlight: true,
	}
	require.NoError(t, s.recordPromotion(4, "a:1", "c:1"))
	s.applyAnnounce(5, "b:1") // another failover, at epoch 5, lands mid-way through this one at 4

	peers, committed := s.commitFailover("a:1", "c:1", []string{"b:1", "c:1"}, 4)
	assert.False(t, committed)
	assert.Nil(t, peers, "nothing is announced")
	assert.Equal(t, "b:1", s.MasterAddr(), "the fleet's primary stands")
	assert.EqualValues(t, 5, s.adoptedEpoch)
	assert.Nil(t, s.pending)

	// The same when this sentinel has since voted in a newer epoch, with nothing adopted yet.
	s2 := &sentinel{primaryAddr: "a:1", configEpoch: 6, failoverInFlight: true}
	_, committed = s2.commitFailover("a:1", "c:1", []string{"c:1"}, 4)
	assert.False(t, committed)
	assert.Equal(t, "a:1", s2.MasterAddr())
	assert.False(t, s2.failoverInFlight)

	assert.Error(t, s2.recordPromotion(4, "a:1", "c:1"), "nor is a superseded promotion begun")
}

func TestASupersededFailoverStopsRepointingReplicas(t *testing.T) {
	candidate, candRec := startRecordingRESPServer(t, nil)
	other, otherRec := startRecordingRESPServer(t, nil)
	s := &sentinel{
		name: "m", primaryAddr: testOldPrimary, configEpoch: 1,
		knownReplicas: []string{candidate, other}, replicaPriority: []string{candidate},
		monitored: newMonitoredSet(testOldPrimary, []string{candidate, other}),
	}
	dials := 0
	s.dialRESP = func(addr string) (*respClient, error) {
		if addr == candidate {
			dials++
			if dials == 3 { // REPLICAOF NO ONE, after findPromotedReplica's INFO and candidateInfo's
				s.applyAnnounce(2, other) // another sentinel's newer failover lands now
			}
		}
		return liveDial(addr)
	}

	s.runFailover(context.Background(), 1)

	host, port, _ := net.SplitHostPort(candidate)
	assert.Contains(t, candRec.commands(), "REPLICAOF NO ONE")
	assert.NotContains(t, otherRec.commands(), "REPLICAOF "+host+" "+port, "the fleet's primary is not repointed at a superseded candidate")
	assert.Equal(t, other, s.MasterAddr())
}
