package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"syscall"
	"testing"
	"time"

	kryptonkvsentinelv1 "github.com/fluxodesign/krypton-v/gen/kryptonkv-sentinel/v1"
	"github.com/fluxodesign/krypton-v/internal/filecheck"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
)

// persistentSentinel builds a sentinel monitoring a, b and c with its state
// saved in dir, the way main wires one.
func persistentSentinel(t *testing.T, dir string) *sentinel {
	t.Helper()
	s := &sentinel{
		name:          "mymaster",
		selfID:        "self#1",
		quorum:        1,
		primaryAddr:   "a:6379",
		knownReplicas: []string{"b:6379", "c:6379"},
		monitored:     newMonitoredSet("a:6379", []string{"b:6379", "c:6379"}),
		votedFor:      map[int64]string{},
		statePath:     filepath.Join(dir, "state"),
	}
	require.NoError(t, s.loadState())
	return s
}

// --- persistence across a restart ----------------------------------------------

func TestRestartedSentinelKeepsItsPrimaryAndEpoch(t *testing.T) {
	dir := t.TempDir()
	s := persistentSentinel(t, dir)
	s.applyAnnounce(4, "b:6379") // a failover this sentinel only heard about

	restarted := persistentSentinel(t, dir)
	assert.Equal(t, "b:6379", restarted.MasterAddr(), "a restart must not revert to the original --monitor-addr")
	assert.EqualValues(t, 4, restarted.configEpoch)
	assert.EqualValues(t, 4, restarted.adoptedEpoch)
	assert.Equal(t, []string{"c:6379", "a:6379"}, restarted.Replicas(), "the primary it replaced is a replica now, and a restart keeps it so")
}

func TestRestartedSentinelDoesNotVoteTwiceInOneEpoch(t *testing.T) {
	dir := t.TempDir()
	s := persistentSentinel(t, dir)
	require.True(t, s.handleVoteRequest(7, "candidate-a"))

	restarted := persistentSentinel(t, dir)
	assert.False(t, restarted.handleVoteRequest(7, "candidate-b"), "a vote granted before the restart must still be held after it")
	assert.True(t, restarted.handleVoteRequest(7, "candidate-a"), "and the same candidate asking again still gets its answer")
	assert.True(t, restarted.handleVoteRequest(8, "candidate-b"))
}

func TestFailoverCommitIsPersisted(t *testing.T) {
	dir := t.TempDir()
	s := persistentSentinel(t, dir)
	s.commitFailover("a:6379", "b:6379", []string{"b:6379", "c:6379"}, 3)

	restarted := persistentSentinel(t, dir)
	assert.Equal(t, "b:6379", restarted.MasterAddr())
	assert.Equal(t, "a:6379", restarted.oldPrimaryOrEmpty(), "the demoted node is still being tracked after a restart")
	assert.EqualValues(t, 3, restarted.adoptedEpoch)
}

func TestElectionBumpAndSelfVoteArePersistedBeforeAskingPeers(t *testing.T) {
	disableElectionJitter(t)
	dir := t.TempDir()
	s := persistentSentinel(t, dir)
	s.quorum = 2 // not reachable alone: the election stops after persisting and asking nobody
	s.odown = true
	s.runElection(context.Background())

	restarted := persistentSentinel(t, dir)
	assert.EqualValues(t, 1, restarted.configEpoch)
	assert.Equal(t, "self#1", restarted.votedFor[1], "the self-vote must survive a restart")
	assert.False(t, restarted.handleVoteRequest(1, "someone-else"))
}

func TestNoStateFileIsAFreshStart(t *testing.T) {
	s := persistentSentinel(t, t.TempDir())
	assert.Equal(t, "a:6379", s.MasterAddr())
	assert.EqualValues(t, 0, s.configEpoch)
}

func TestLoadStateRefusesAnUntrustworthyFile(t *testing.T) {
	good := func(t *testing.T) (*sentinel, string) {
		s := persistentSentinel(t, t.TempDir())
		s.applyAnnounce(2, "b:6379")
		return s, s.statePath
	}

	t.Run("corrupt", func(t *testing.T) {
		_, p := good(t)
		require.NoError(t, os.WriteFile(p, []byte(`{"version":1,"monitor_name":`), 0o600))
		fresh := &sentinel{name: "mymaster", statePath: p, monitored: newMonitoredSet("a:6379", nil)}
		assert.ErrorContains(t, fresh.loadState(), "corrupt")
	})
	t.Run("another monitored set", func(t *testing.T) {
		_, p := good(t)
		other := &sentinel{name: "other", statePath: p, monitored: newMonitoredSet("a:6379", []string{"b:6379"})}
		assert.ErrorContains(t, other.loadState(), `belongs to monitor "mymaster"`)
	})
	t.Run("primary no longer monitored", func(t *testing.T) {
		_, p := good(t)
		reconfigured := &sentinel{name: "mymaster", statePath: p, monitored: newMonitoredSet("a:6379", []string{"c:6379"})}
		assert.ErrorContains(t, reconfigured.loadState(), "not configured to monitor")
	})
	t.Run("future version", func(t *testing.T) {
		_, p := good(t)
		require.NoError(t, os.WriteFile(p, []byte(`{"version":99,"monitor_name":"mymaster"}`), 0o600))
		fresh := &sentinel{name: "mymaster", statePath: p, monitored: newMonitoredSet("a:6379", nil)}
		assert.ErrorContains(t, fresh.loadState(), "version 99")
	})
}

// An epoch near the top of an int64 loaded without complaint, and the
// increment that starts the next election wrapped it to a negative epoch that every peer
// refuses.
func TestLoadStateRefusesAnEpochTooBigToCountFrom(t *testing.T) {
	patched := func(t *testing.T, set func(m map[string]any)) (*sentinel, string) {
		s := persistentSentinel(t, t.TempDir())
		s.applyAnnounce(2, "b:6379")
		raw, err := os.ReadFile(s.statePath)
		require.NoError(t, err)
		var m map[string]any
		require.NoError(t, json.Unmarshal(raw, &m))
		set(m)
		out, err := json.Marshal(m)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(s.statePath, out, 0o600))
		return &sentinel{name: s.name, statePath: s.statePath, monitored: newMonitoredSet("a:6379", []string{"b:6379"})}, s.statePath
	}
	// json.Number is written as its exact digits, which a float64 could not hold.
	for _, field := range []string{"config_epoch", "adopted_epoch", "holdoff_epoch_floor", "last_vote_epoch"} {
		for _, epoch := range []json.Number{"9223372036854775807", json.Number(strconv.FormatInt(maxStateEpoch+1, 10))} {
			t.Run(field+" "+epoch.String(), func(t *testing.T) {
				fresh, _ := patched(t, func(m map[string]any) { m[field] = epoch })
				assert.ErrorContains(t, fresh.loadState(), "epoch that is negative or above")
			})
		}
	}
	t.Run("a vote for a huge epoch", func(t *testing.T) {
		fresh, _ := patched(t, func(m map[string]any) {
			m["voted_for"] = map[string]any{"9223372036854775807": "someone"}
		})
		assert.ErrorContains(t, fresh.loadState(), "invalid vote")
	})
	t.Run("the largest epoch allowed still loads, and counting on from it stays positive", func(t *testing.T) {
		fresh, _ := patched(t, func(m map[string]any) {
			m["config_epoch"] = json.Number(strconv.FormatInt(maxStateEpoch, 10))
			m["holdoff_epoch_floor"] = json.Number(strconv.FormatInt(maxStateEpoch, 10))
		})
		require.NoError(t, fresh.loadState())
		assert.Equal(t, maxStateEpoch, fresh.configEpoch)
		assert.Positive(t, fresh.configEpoch+1)
		assert.Positive(t, fresh.holdoffEpochFloor+1)
	})
}

func TestStateFileIsPrivateAndLeavesNoTempFiles(t *testing.T) {
	dir := t.TempDir()
	s := persistentSentinel(t, dir)
	require.True(t, s.handleVoteRequest(1, "x"))

	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, entries, 1, "only the state file, no temp leftovers")
	info, err := os.Stat(s.statePath)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
}

func TestVoteIsRefusedWhenItCannotBeSaved(t *testing.T) {
	s := &sentinel{votedFor: map[int64]string{}, statePath: filepath.Join(t.TempDir(), "no-such-dir", "state")}
	assert.False(t, s.handleVoteRequest(3, "c"), "a vote that is not durable must not be granted")
	assert.Empty(t, s.votedFor, "and must not be remembered either")
	assert.EqualValues(t, 0, s.configEpoch, "nor may it have moved the epoch")
	assert.False(t, s.handleVoteRequest(3, "c"), "a repeat must not be granted on the strength of the failed attempt")
}

func TestDefaultStateFileIsFilenameSafe(t *testing.T) {
	assert.Equal(t, "kryptonkv-sentinel-mymaster.state", defaultStateFile("mymaster"))
	assert.Equal(t, "kryptonkv-sentinel-a_b_c.state", defaultStateFile("a/b c"))
	assert.Equal(t, "kryptonkv-sentinel-.._.._etc.state", defaultStateFile("../../etc"))
}

// --- RequestVote has a lower epoch bound ------------------------------------

func TestVoteIsRefusedForEpochsThatAreOver(t *testing.T) {
	s := &sentinel{}
	s.applyAnnounce(5, "p:1") // the failover for epoch 5 is done

	assert.False(t, s.handleVoteRequest(5, "stale"), "the adopted epoch's election is finished")
	assert.False(t, s.handleVoteRequest(3, "stale"), "an older one too")
	assert.True(t, s.handleVoteRequest(6, "fresh"))
}

func TestVoteIsRefusedBelowAnEpochAlreadySeen(t *testing.T) {
	s := &sentinel{configEpoch: 10}
	assert.False(t, s.handleVoteRequest(9, "late"))
	assert.True(t, s.handleVoteRequest(10, "now"), "the current epoch, not yet voted, is still open")
	assert.True(t, s.handleVoteRequest(11, "next"))
}

func TestARepeatedGrantIsStillAnsweredAfterTheEpochMovedOn(t *testing.T) {
	s := &sentinel{}
	require.True(t, s.handleVoteRequest(2, "c"))
	s.mu.Lock()
	s.configEpoch = 9
	s.mu.Unlock()
	assert.True(t, s.handleVoteRequest(2, "c"), "a retried RPC must get the same answer it got before")
	assert.False(t, s.handleVoteRequest(2, "d"))
}

// --- promotion is re-checked after the votes are in ----------------------------

// fakePeer answers every RequestVote with a grant, running hook first —
// letting a test change the world in the middle of an election.
type fakePeer struct {
	kryptonkvsentinelv1.SentinelClient
	hook func()
}

func (f fakePeer) RequestVote(context.Context, *kryptonkvsentinelv1.RequestVoteRequest, ...grpc.CallOption) (*kryptonkvsentinelv1.RequestVoteResponse, error) {
	if f.hook != nil {
		f.hook()
	}
	return &kryptonkvsentinelv1.RequestVoteResponse{Granted: true}, nil
}

func electionWithHook(t *testing.T, hook func(s *sentinel)) (*sentinel, *recordingRESPServer, string) {
	t.Helper()
	disableElectionJitter(t)
	replicaAddr, rec := startRecordingRESPServer(t, nil)
	s := &sentinel{
		name:          "m",
		selfID:        "self",
		quorum:        2,
		odown:         true,
		sdown:         true,
		primaryAddr:   "127.0.0.1:1", // nothing listens: it really is down
		knownReplicas: []string{replicaAddr},
		peers:         []string{"peer"},
		votedFor:      map[int64]string{},
		dialRESP:      func(addr string) (*respClient, error) { return dialRESPClient(addr, "", "", 200*time.Millisecond) },
	}
	s.dialPeer = func(string) (kryptonkvsentinelv1.SentinelClient, error) {
		return fakePeer{hook: func() { hook(s) }}, nil
	}
	return s, rec, replicaAddr
}

func TestElectionWonButPrimaryRecoveredDoesNotPromote(t *testing.T) {
	s, rec, _ := electionWithHook(t, func(s *sentinel) { s.recordPingSuccess() })
	s.runElection(context.Background())

	assert.Empty(t, rec.commands(), "a primary that came back while votes were collected must not be replaced")
	assert.Equal(t, "127.0.0.1:1", s.MasterAddr())
}

func TestElectionWonButAnotherFailoverWasAnnouncedDoesNotPromote(t *testing.T) {
	s, rec, replica := electionWithHook(t, nil)
	s.dialPeer = func(string) (kryptonkvsentinelv1.SentinelClient, error) {
		return fakePeer{hook: func() { s.applyAnnounce(1, replica) }}, nil
	}
	s.runElection(context.Background())

	assert.Empty(t, rec.commands(), "no REPLICAOF may be sent on behalf of a superseded election")
	assert.Equal(t, replica, s.MasterAddr(), "the announced primary stands")
}

func TestFailoverAbortsIfThePrimaryAnswersJustBeforePromoting(t *testing.T) {
	primaryAddr, _ := startRecordingRESPServer(t, nil) // answers PING: it is alive
	replicaAddr, rec := startRecordingRESPServer(t, nil)
	s := &sentinel{
		name:             "m",
		primaryAddr:      primaryAddr,
		knownReplicas:    []string{replicaAddr},
		failoverInFlight: true,
		odown:            true,
		dialRESP:         func(addr string) (*respClient, error) { return dialRESPClient(addr, "", "", time.Second) },
	}
	s.runFailover(context.Background(), 1)

	assert.NotContains(t, rec.commands(), "REPLICAOF NO ONE", "the candidate was only health-checked, never promoted")
	assert.Equal(t, primaryAddr, s.MasterAddr())
	assert.False(t, s.failoverInFlight)
}

func TestFailoverAbortsWhenSupersededMidway(t *testing.T) {
	replicaAddr, rec := startRecordingRESPServer(t, nil)
	s := &sentinel{
		name:          "m",
		primaryAddr:   "127.0.0.1:1",
		knownReplicas: []string{replicaAddr},
		configEpoch:   5, // a newer epoch than this failover's
		dialRESP:      func(addr string) (*respClient, error) { return dialRESPClient(addr, "", "", 200*time.Millisecond) },
	}
	s.runFailover(context.Background(), 3)
	assert.NotContains(t, rec.commands(), "REPLICAOF NO ONE")
	assert.Equal(t, "127.0.0.1:1", s.MasterAddr())
}

// --- a node is never pointed at itself ----------------------------------------

func TestFailoverNeverPromotesTheSittingPrimary(t *testing.T) {
	primaryAddr, rec := startRecordingRESPServer(t, map[string]string{"PING": "-ERR down\r\n"})
	s := &sentinel{
		name:             "m",
		primaryAddr:      primaryAddr,
		knownReplicas:    []string{primaryAddr}, // the stale state: the primary also listed as a replica
		replicaPriority:  []string{primaryAddr},
		failoverInFlight: true,
		dialRESP:         func(addr string) (*respClient, error) { return dialRESPClient(addr, "", "", time.Second) },
	}
	s.runFailover(context.Background(), 1)

	assert.Empty(t, rec.commands(), "with nothing but the primary itself to choose from there is no candidate")
	assert.Equal(t, primaryAddr, s.MasterAddr())
}

func TestCommitFailoverNeverTracksANodeAsItsOwnOldPrimary(t *testing.T) {
	s := &sentinel{primaryAddr: "a:1"}
	s.commitFailover("a:1", "a:1", []string{"a:1"}, 1)
	assert.Empty(t, s.oldPrimaryOrEmpty())
}

func TestPollOldPrimaryNeverSendsReplicaOfToTheCurrentPrimary(t *testing.T) {
	addr, rec := startRecordingRESPServer(t, map[string]string{"INFO": replInfoReply("master", "", "")})
	s := &sentinel{
		primaryAddr:    addr,
		oldPrimaryAddr: addr, // the confused record
		dialRESP:       func(a string) (*respClient, error) { return dialRESPClient(a, "", "", time.Second) },
	}
	s.pollOldPrimary()

	assert.Empty(t, rec.commands(), "REPLICAOF to its own address would make it replicate from itself")
	assert.Empty(t, s.oldPrimaryOrEmpty(), "the bad record is dropped")
}

func TestReplicaOfRefusesItsOwnAddress(t *testing.T) {
	s := &sentinel{dialRESP: func(string) (*respClient, error) { t.Fatal("must not even dial"); return nil, nil }}
	assert.ErrorContains(t, s.replicaOf("10.0.0.1:6379", "10.0.0.1", "6379"), "itself")
}

func TestAnnounceRemovesTheNewPrimaryFromTheReplicaList(t *testing.T) {
	s := &sentinel{primaryAddr: "a:1", knownReplicas: []string{"b:1", "c:1"}}
	s.applyAnnounce(2, "b:1")
	assert.Equal(t, []string{"c:1"}, s.Replicas(), "left in, a later election here could pick the sitting primary as candidate")
}

// --- catching up with a failover that was missed -------------------------------

func TestReconcileFollowsAPrimaryThatBecameAReplica(t *testing.T) {
	newPrimary, _ := startRecordingRESPServer(t, map[string]string{"INFO": replInfoReply("master", "", "")})
	host, port, err := net.SplitHostPort(newPrimary)
	require.NoError(t, err)
	// The believed primary now says it replicates from newPrimary.
	believedAddr, _ := startRecordingRESPServer(t, map[string]string{"INFO": replInfoReply("slave", host, port)})

	dir := t.TempDir()
	s := &sentinel{
		name:          "m",
		primaryAddr:   believedAddr,
		knownReplicas: []string{newPrimary},
		monitored:     newMonitoredSet(believedAddr, []string{newPrimary}),
		votedFor:      map[int64]string{},
		statePath:     filepath.Join(dir, "state"),
		dialRESP:      func(a string) (*respClient, error) { return dialRESPClient(a, "", "", time.Second) },
	}
	s.reconcilePrimaryRole()

	assert.Equal(t, newPrimary, s.MasterAddr(), "a sentinel that missed the failover must catch up by observation")
	assert.NotContains(t, s.Replicas(), newPrimary)
	assert.Contains(t, s.Replicas(), believedAddr, "the node that was demoted is a replica now")

	restarted := &sentinel{name: "m", statePath: s.statePath, monitored: s.monitored}
	require.NoError(t, restarted.loadState())
	assert.Equal(t, newPrimary, restarted.MasterAddr(), "and it is saved")
}

func TestReconcileIgnoresAnUpstreamItDoesNotMonitorOrThatIsNotAMaster(t *testing.T) {
	t.Run("unmonitored upstream", func(t *testing.T) {
		believed, _ := startRecordingRESPServer(t, map[string]string{"INFO": replInfoReply("slave", "203.0.113.9", "6379")})
		s := &sentinel{primaryAddr: believed, monitored: newMonitoredSet(believed, nil),
			dialRESP: func(a string) (*respClient, error) { return dialRESPClient(a, "", "", time.Second) }}
		s.reconcilePrimaryRole()
		assert.Equal(t, believed, s.MasterAddr())
	})
	t.Run("upstream that is itself a replica", func(t *testing.T) {
		upstream, _ := startRecordingRESPServer(t, map[string]string{"INFO": replInfoReply("slave", "x", "1")})
		host, port, _ := net.SplitHostPort(upstream)
		believed, _ := startRecordingRESPServer(t, map[string]string{"INFO": replInfoReply("slave", host, port)})
		s := &sentinel{primaryAddr: believed, monitored: newMonitoredSet(believed, []string{upstream}),
			dialRESP: func(a string) (*respClient, error) { return dialRESPClient(a, "", "", time.Second) }}
		s.reconcilePrimaryRole()
		assert.Equal(t, believed, s.MasterAddr())
	})
	t.Run("a healthy primary is left alone", func(t *testing.T) {
		believed, rec := startRecordingRESPServer(t, map[string]string{"INFO": replInfoReply("master", "", "")})
		s := &sentinel{primaryAddr: believed, monitored: newMonitoredSet(believed, nil),
			dialRESP: func(a string) (*respClient, error) { return dialRESPClient(a, "", "", time.Second) }}
		s.reconcilePrimaryRole()
		assert.Equal(t, believed, s.MasterAddr())
		assert.Equal(t, []string{"INFO"}, rec.commands())
	})
	t.Run("not while a failover is in flight", func(t *testing.T) {
		upstream, _ := startRecordingRESPServer(t, map[string]string{"INFO": replInfoReply("master", "", "")})
		host, port, _ := net.SplitHostPort(upstream)
		believed, _ := startRecordingRESPServer(t, map[string]string{"INFO": replInfoReply("slave", host, port)})
		s := &sentinel{primaryAddr: believed, failoverInFlight: true, monitored: newMonitoredSet(believed, []string{upstream}),
			dialRESP: func(a string) (*respClient, error) { return dialRESPClient(a, "", "", time.Second) }}
		s.reconcilePrimaryRole()
		assert.Equal(t, believed, s.MasterAddr())
	})
}

func TestTickRunsTheRoleCheckOnlyEveryNthTime(t *testing.T) {
	addr, rec := startRecordingRESPServer(t, map[string]string{"INFO": replInfoReply("master", "", ""), "PING": "+PONG\r\n"})
	s := &sentinel{primaryAddr: addr, roleCheckEvery: 3, monitored: newMonitoredSet(addr, nil),
		dialRESP: func(a string) (*respClient, error) { return dialRESPClient(a, "", "", time.Second) }}
	for range 6 {
		s.tick(context.Background())
	}
	infos := 0
	for _, c := range rec.commands() {
		if c == "INFO" {
			infos++
		}
	}
	assert.Equal(t, 2, infos)

}

func TestTickNeverRunsTheRoleCheckWhenItIsOff(t *testing.T) {
	addr, rec := startRecordingRESPServer(t, map[string]string{"INFO": replInfoReply("master", "", ""), "PING": "+PONG\r\n"})
	s := &sentinel{primaryAddr: addr, monitored: newMonitoredSet(addr, nil),
		dialRESP: func(a string) (*respClient, error) { return dialRESPClient(a, "", "", time.Second) }}
	for range 6 {
		s.tick(context.Background())
	}
	assert.NotContains(t, rec.commands(), "INFO")
}

func replInfoReply(role, masterHost, masterPort string) string {
	body := "# Replication\r\nrole:" + role + "\r\n"
	if masterHost != "" {
		body += "master_host:" + masterHost + "\r\nmaster_port:" + masterPort + "\r\nmaster_link_status:up\r\n"
	}
	return "$" + strconv.Itoa(len(body)) + "\r\n" + body + "\r\n"
}

// --- the vote holdoff survives a restart, and binds the sentinel's own vote

func TestAVoteHoldoffAndItsFloorSurviveARestart(t *testing.T) {
	dir := t.TempDir()
	s := persistentSentinel(t, dir)
	s.mu.Lock()
	s.voteHoldoffUntil = time.Now().Add(30 * time.Second) // as main sets it with no state file
	require.NoError(t, s.persistLocked())                 // and the file main writes at once
	s.mu.Unlock()
	assert.False(t, s.handleVoteRequest(7, "candidate-a"), "in the holdoff")

	// Restarted within the holdoff: it finds the file, which used to carry neither.
	restarted := persistentSentinel(t, dir)
	require.True(t, restarted.restoreVoteHoldoff(30*time.Second), "the holdoff is still running")
	assert.False(t, restarted.handleVoteRequest(8, "candidate-a"), "and still refuses")

	restarted.mu.Lock()
	restarted.voteHoldoffUntil = time.Now().Add(-time.Second) // it ends
	restarted.mu.Unlock()
	assert.False(t, restarted.handleVoteRequest(7, "candidate-b"), "an epoch asked about before the restart stays closed")
	assert.False(t, restarted.handleVoteRequest(8, "candidate-b"), "and one asked about after it")
	assert.True(t, restarted.handleVoteRequest(9, "candidate-b"))
}

func TestRestoredVoteHoldoffIsBoundedByTheFlag(t *testing.T) {
	s := &sentinel{voteHoldoffUntil: time.Now().Add(24 * time.Hour)}
	require.True(t, s.restoreVoteHoldoff(30*time.Second))
	assert.WithinDuration(t, time.Now().Add(30*time.Second), s.voteHoldoffUntil, 2*time.Second, "a far-future deadline is cut to one holdoff from now")

	assert.False(t, s.restoreVoteHoldoff(0), "--vote-holdoff=0 turns a saved holdoff off too")
	assert.True(t, s.voteHoldoffUntil.IsZero())
}

func TestOwnElectionNeverSelfVotesAtOrBelowTheHoldoffFloor(t *testing.T) {
	disableElectionJitter(t)
	s := &sentinel{
		name: "m", selfID: "self#1", quorum: 2, odown: true,
		primaryAddr: testOldPrimary, configEpoch: 3, holdoffEpochFloor: 7,
		votedFor: map[int64]string{},
	}
	s.runElection(context.Background()) // no peers, so short of quorum: only the self-vote matters here
	assert.EqualValues(t, 8, s.configEpoch, "the election is held above the floor")
	assert.Equal(t, "self#1", s.votedFor[8])
	_, voted := s.votedFor[7]
	assert.False(t, voted, "epoch 7 may already hold a vote this sentinel forgot")
}

// --- configuration changes made after the state was saved ----------

func TestAReplicaAddedToTheConfigurationIsPickedUpAfterARestart(t *testing.T) {
	dir := t.TempDir()
	s := persistentSentinel(t, dir)
	s.applyAnnounce(4, "b:6379")

	// Restarted with d added to --monitor-replicas.
	restarted := &sentinel{
		name:          "mymaster",
		selfID:        "self#1",
		quorum:        1,
		primaryAddr:   "a:6379",
		knownReplicas: []string{"b:6379", "c:6379", "d:6379"},
		monitored:     newMonitoredSet("a:6379", []string{"b:6379", "c:6379", "d:6379"}),
		votedFor:      map[int64]string{},
		statePath:     filepath.Join(dir, "state"),
	}
	require.NoError(t, restarted.loadState())
	assert.Equal(t, "b:6379", restarted.MasterAddr(), "the saved primary still wins")
	assert.ElementsMatch(t, []string{"c:6379", "a:6379", "d:6379"}, restarted.Replicas(), "the new replica is managed, and nothing saved is lost")
}

// A state file that lists a replica twice (R16-14: found by the fuzzer, written by hand or by an
// older bug) loads it once, in the order it first appears, and what the sentinel saves next has
// it once. The primary, and an address that is not monitored, are still left out.
func TestAStateFileThatListsAReplicaTwiceLoadsItOnce(t *testing.T) {
	dir := t.TempDir()
	s := persistentSentinel(t, dir)
	s.applyAnnounce(4, "b:6379") // so there is a state file to edit

	raw, err := os.ReadFile(s.statePath)
	require.NoError(t, err)
	var st map[string]any
	require.NoError(t, json.Unmarshal(raw, &st))
	st["known_replicas"] = []string{"c:6379", "c:6379", "a:6379", "b:6379", "evil:6379", "a:6379", "c:6379"}
	edited, err := json.Marshal(st)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(s.statePath, edited, 0o600))

	restarted := persistentSentinel(t, dir)
	assert.Equal(t, "b:6379", restarted.MasterAddr())
	assert.Equal(t, []string{"c:6379", "a:6379"}, restarted.Replicas(), "once each, in the file's order; the primary and the unmonitored address are not replicas")

	restarted.mu.Lock()
	data, _, err := restarted.encodeStateLocked()
	restarted.mu.Unlock()
	require.NoError(t, err)
	var saved struct {
		KnownReplicas []string `json:"known_replicas"`
	}
	require.NoError(t, json.Unmarshal(data, &saved))
	assert.Equal(t, []string{"c:6379", "a:6379"}, saved.KnownReplicas, "and a re-encode keeps one")
}

func TestReplicaPriorityMustNameMonitoredNodes(t *testing.T) {
	monitored := newMonitoredSet("a:6379", []string{"b:6379"})
	assert.NoError(t, validateReplicaPriority(nil, monitored))
	assert.NoError(t, validateReplicaPriority([]string{"b:6379", "a:6379"}, monitored))
	assert.ErrorContains(t, validateReplicaPriority([]string{"b:6379", "evil:6379"}, monitored), `"evil:6379"`)
	assert.Error(t, validateReplicaPriority([]string{"b:6378"}, monitored), "a typo in the port is a different node")
}

// A vote request far ahead during the holdoff must not take the sentinel's own
// next election out of reach of its peers.
func TestTheHoldoffFloorStaysWithinReachOfAnElection(t *testing.T) {
	dir := t.TempDir()
	s := persistentSentinel(t, dir)
	s.mu.Lock()
	s.voteHoldoffUntil = time.Now().Add(30 * time.Second)
	config := s.configEpoch
	s.mu.Unlock()

	assert.False(t, s.handleVoteRequest(config+maxEpochJump, "candidate-far"), "refused in the holdoff, as any")
	s.mu.Lock()
	floor := s.holdoffEpochFloor
	s.mu.Unlock()
	assert.Positive(t, floor, "the epoch asked about is closed")
	assert.LessOrEqual(t, floor+1, config+maxEpochJump, "and an election after it is an epoch peers accept")
	assert.NoError(t, validateEpoch(floor+1, config), "as a peer at this sentinel's epoch sees it")

	// A near one is closed exactly, as before.
	assert.False(t, s.handleVoteRequest(config+3, "candidate-near"))
	s.mu.Lock()
	assert.GreaterOrEqual(t, s.holdoffEpochFloor, config+3)
	s.mu.Unlock()
}

// Two sentinels of one monitor sharing a state file overwrote each other's votes:
// the second must be refused while the first is running, and may start
// once it is gone.
func TestTwoSentinelsCannotShareAStateFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no flock")
	}
	state := filepath.Join(t.TempDir(), "mymaster.state")

	release, err := acquireStateLock(state)
	require.NoError(t, err)

	_, err = acquireStateLock(state)
	require.Error(t, err, "a second process using the file is refused")
	assert.Contains(t, err.Error(), "another sentinel process is using the state file")
	assert.Contains(t, err.Error(), state)

	_, err = acquireStateLock(filepath.Join(filepath.Dir(state), "other.state"))
	assert.NoError(t, err, "a file of its own is no business of the first")

	release()
	release2, err := acquireStateLock(state)
	require.NoError(t, err, "the lock goes with the process that held it")
	release2()
}

// What main does: the second sentinel started with the same state file exits with that
// message instead of running.
func TestASecondSentinelProcessWithTheSameStateFileDoesNotStart(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no flock")
	}
	bin := filepath.Join(t.TempDir(), "sentinel")
	build := exec.Command("go", "build", "-o", bin, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building the sentinel: %v\n%s", err, out)
	}
	state := filepath.Join(t.TempDir(), "shared.state")
	start := func(listen string) *exec.Cmd {
		cmd := exec.Command(bin, "--monitor-name", "m", "--monitor-addr", "127.0.0.1:1", "--listen", listen, "--state-file", state, "--quorum", "1")
		cmd.Dir = t.TempDir()
		return cmd
	}

	first := start("127.0.0.1:0")
	require.NoError(t, first.Start())
	t.Cleanup(func() { _ = first.Process.Kill(); _ = first.Wait() })
	require.Eventually(t, func() bool { _, err := os.Stat(state + ".lock"); return err == nil }, 10*time.Second, 20*time.Millisecond)

	out, err := start("127.0.0.1:0").CombinedOutput()
	require.Error(t, err, "the second one must exit with an error:\n%s", out)
	assert.Contains(t, string(out), "another sentinel process is using the state file")
}

// The node that took over names its upstream by a name, and the sentinel monitors it by address
// (or the other way round): the exact-string match found no monitored node, and a sentinel that
// had missed a failover never caught up.
func TestReconcileFollowsAnUpstreamSpelledDifferentlyFromTheMonitoredNode(t *testing.T) {
	newPrimary, _ := startRecordingRESPServer(t, map[string]string{"INFO": replInfoReply("master", "", "")})
	_, port, err := net.SplitHostPort(newPrimary)
	require.NoError(t, err)
	believed, _ := startRecordingRESPServer(t, map[string]string{"INFO": replInfoReply("slave", "primary.internal", port)})
	s := &sentinel{
		name:          "m",
		primaryAddr:   believed,
		knownReplicas: []string{newPrimary},
		monitored:     newMonitoredSet(believed, []string{newPrimary}),
		votedFor:      map[int64]string{},
		resolver:      fakeNet(map[string][]string{"primary.internal": {"127.0.0.1"}, "127.0.0.1": {"127.0.0.1"}}),
		dialRESP:      func(a string) (*respClient, error) { return dialRESPClient(a, "", "", time.Second) },
	}

	s.reconcilePrimaryRole()

	assert.Equal(t, newPrimary, s.MasterAddr(), "followed, under the spelling this sentinel monitors it by")
	assert.Contains(t, s.Replicas(), believed)
}

// A crash between the temp file's creation and its rename left it behind, one per crash.
func TestStaleStateTempFilesAreRemovedAtStartup(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "mymaster.state")
	require.NoError(t, os.WriteFile(state, []byte("{}"), 0o600))
	for _, f := range []string{"mymaster.state.tmp-123", "mymaster.state.tmp-4817263905"} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, f), []byte("votes"), 0o600))
	}
	for _, f := range []string{"other.state.tmp-1", "mymaster.state.bak", "mymaster.state.lock"} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, f), nil, 0o600))
	}
	require.NoError(t, os.Mkdir(filepath.Join(dir, "mymaster.state.tmp-dir"), 0o700))

	assert.Equal(t, 2, removeStaleStateTemps(state))

	left, err := os.ReadDir(dir)
	require.NoError(t, err)
	var names []string
	for _, e := range left {
		names = append(names, e.Name())
	}
	assert.ElementsMatch(t, []string{"mymaster.state", "other.state.tmp-1", "mymaster.state.bak", "mymaster.state.lock", "mymaster.state.tmp-dir"}, names,
		"the state file, another's temp files, the lock and a directory are not touched")
	assert.Zero(t, removeStaleStateTemps(filepath.Join(dir, "none.state")))
}

// main discards the release function, and the lock file's only other reference was inside it: the
// finalizer closed the descriptor and the lock went at the first garbage collection, so after it two
// sentinels could share a state file.
func TestTheStateLockSurvivesGarbageCollectionWhenTheReleaseFunctionIsDiscarded(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no flock")
	}
	state := filepath.Join(t.TempDir(), "mymaster.state")
	_, err := acquireStateLock(state) // discarded, as main does
	require.NoError(t, err)

	for range 3 {
		runtime.GC()
		time.Sleep(20 * time.Millisecond)
	}

	_, err = acquireStateLock(state)
	require.Error(t, err, "the lock was given up by the garbage collector")
	assert.Contains(t, err.Error(), "another sentinel process is using the state file")
}

// A state path with pattern characters in it, and one that is a symbolic link.
func TestStaleTempFilesAreRemovedWhateverTheStatePathHasInIt(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data[1]*?")
	require.NoError(t, os.Mkdir(dir, 0o700))
	state := filepath.Join(dir, "m[x].state")
	require.NoError(t, os.WriteFile(filepath.Join(dir, "m[x].state.tmp-1"), []byte("v"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "mx.state.tmp-1"), []byte("v"), 0o600))

	assert.Equal(t, 1, removeStaleStateTemps(state), "it was 0: the path was a pattern")
	assert.NoFileExists(t, filepath.Join(dir, "m[x].state.tmp-1"))
	assert.FileExists(t, filepath.Join(dir, "mx.state.tmp-1"), "and another file's is not touched")
}

// A state file that is a symbolic link: rename replaces the link, not its target, so the first write
// turned it into a regular file in the link's own directory, the target kept its old votes, and the
// lock was on the target's name. The path is resolved once, at the start,
// and the lock, the read and the write all use it.
func TestAStateFileThatIsASymbolicLinkIsResolvedSoTheLockAndTheWriteAgree(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no flock")
	}
	dir := t.TempDir()
	vol := filepath.Join(dir, "vol")
	require.NoError(t, os.Mkdir(vol, 0o700))
	realPath := filepath.Join(vol, "real.state")
	require.NoError(t, os.WriteFile(realPath, []byte("old"), 0o600))
	link := filepath.Join(dir, "link.state")
	require.NoError(t, os.Symlink(realPath, link))
	realResolved, err := filepath.EvalSymlinks(realPath)
	require.NoError(t, err)

	got, err := resolveStatePath(link, "m")
	require.NoError(t, err)
	assert.Equal(t, realResolved, got, "the link is followed")

	require.NoError(t, writeFileAtomic(got, []byte("new"), 0o600))
	info, err := os.Lstat(link)
	require.NoError(t, err)
	assert.NotZero(t, info.Mode()&os.ModeSymlink, "the link is still a link")
	data, err := os.ReadFile(realPath)
	require.NoError(t, err)
	assert.Equal(t, "new", string(data), "and the votes landed in the file it names, on the volume")

	_, err = acquireStateLock(got)
	require.NoError(t, err)
	again, err := resolveStatePath(realPath, "m") // the other spelling of the same file
	require.NoError(t, err)
	_, err = acquireStateLock(again)
	assert.Error(t, err, "two names of one file, one lock")
	assert.NoFileExists(t, link+".lock", "it is beside the file, not the link")
	assert.FileExists(t, realPath+".lock")
}

func TestAStateFileLinkIsFollowedWhateverItPointsAt(t *testing.T) {
	dir := t.TempDir()
	vol := filepath.Join(dir, "vol")
	require.NoError(t, os.Mkdir(vol, 0o700))
	volResolved, err := filepath.EvalSymlinks(vol)
	require.NoError(t, err)

	t.Run("a link to a file that does not exist yet", func(t *testing.T) {
		link := filepath.Join(dir, "dangling.state")
		require.NoError(t, os.Symlink(filepath.Join(vol, "new.state"), link))
		got, err := resolveStatePath(link, "m")
		require.NoError(t, err)
		assert.Equal(t, filepath.Join(volResolved, "new.state"), got)
		require.NoError(t, writeFileAtomic(got, []byte("v"), 0o600))
		info, _ := os.Lstat(link)
		assert.NotZero(t, info.Mode()&os.ModeSymlink, "the link is still a link, to a file that now exists")
		assert.FileExists(t, filepath.Join(vol, "new.state"))
	})
	t.Run("a relative link, and a chain of links", func(t *testing.T) {
		require.NoError(t, os.WriteFile(filepath.Join(vol, "chain.state"), nil, 0o600))
		require.NoError(t, os.Symlink(filepath.Join("vol", "chain.state"), filepath.Join(dir, "hop1")))
		require.NoError(t, os.Symlink("hop1", filepath.Join(dir, "hop2")))
		got, err := resolveStatePath(filepath.Join(dir, "hop2"), "m")
		require.NoError(t, err)
		assert.Equal(t, filepath.Join(volResolved, "chain.state"), got)
	})
	t.Run("a directory that is a link", func(t *testing.T) {
		require.NoError(t, os.Symlink(vol, filepath.Join(dir, "voldir")))
		got, err := resolveStatePath(filepath.Join(dir, "voldir", "in.state"), "m")
		require.NoError(t, err)
		assert.Equal(t, filepath.Join(volResolved, "in.state"), got, "it did not exist, and its directory was resolved")
	})
	t.Run("a loop, and a chain too long, are errors", func(t *testing.T) {
		require.NoError(t, os.Symlink(filepath.Join(dir, "loopb"), filepath.Join(dir, "loopa")))
		require.NoError(t, os.Symlink(filepath.Join(dir, "loopa"), filepath.Join(dir, "loopb")))
		_, err := resolveStatePath(filepath.Join(dir, "loopa"), "m")
		assert.ErrorContains(t, err, "symbolic links")

		prev := filepath.Join(vol, "end.state")
		for i := 0; i < maxSymlinkHops+2; i++ {
			next := filepath.Join(dir, fmt.Sprintf("long%d", i))
			require.NoError(t, os.Symlink(prev, next))
			prev = next
		}
		_, err = resolveStatePath(prev, "m")
		assert.ErrorContains(t, err, "symbolic links")
	})
	t.Run("a plain path, an absent file and the off value are as they were", func(t *testing.T) {
		got, err := resolveStatePath(filepath.Join(vol, "plain.state"), "m")
		require.NoError(t, err)
		assert.Equal(t, filepath.Join(volResolved, "plain.state"), got)
		off, err := resolveStatePath(stateFileOff, "m")
		require.NoError(t, err)
		assert.Empty(t, off)
	})
}

// A relative link was read against the directory it is lexically in, but the operating system reads
// its ".." against the directory it is physically in: with a directory on the way that is itself a
// link, the two named different files, and the sentinel locked, read and wrote one the link did not
// name, forgetting its votes if a file by that name existed.
// /var/lib/app -> /mnt/vol/app, with state -> ../persistent/state inside it, is that layout.
func TestARelativeLinkInsideALinkedDirectoryIsReadAgainstThePhysicalDirectory(t *testing.T) {
	base := t.TempDir()
	d1 := filepath.Join(base, "deep", "d1")
	store := filepath.Join(base, "deep", "store")
	decoy := filepath.Join(base, "store") // what joining the link's target to the lexical directory names
	for _, dir := range []string{d1, store, decoy} {
		require.NoError(t, os.MkdirAll(dir, 0o700))
	}
	require.NoError(t, os.WriteFile(filepath.Join(store, "state.json"), []byte("the real one"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(decoy, "state.json"), []byte("a file elsewhere"), 0o600))
	require.NoError(t, os.Symlink(d1, filepath.Join(base, "lnkdir")))
	require.NoError(t, os.Symlink(filepath.Join("..", "store", "state.json"), filepath.Join(d1, "state-link")))
	opened, err := os.ReadFile(filepath.Join(base, "lnkdir", "state-link")) // what the operating system opens
	require.NoError(t, err)
	require.Equal(t, "the real one", string(opened))

	got, err := resolveStatePath(filepath.Join(base, "lnkdir", "state-link"), "m")

	require.NoError(t, err)
	data, err := os.ReadFile(got)
	require.NoError(t, err)
	assert.Equal(t, "the real one", string(data), "the file the link names, not one that joining its target to the wrong directory names: %s", got)
	storeResolved, err := filepath.EvalSymlinks(store)
	require.NoError(t, err)
	assert.Equal(t, filepath.Join(storeResolved, "state.json"), got)

	// The same through a link to a link, in a linked directory, and for a target that does not exist yet.
	require.NoError(t, os.Symlink("state-link", filepath.Join(d1, "again")))
	got2, err := resolveStatePath(filepath.Join(base, "lnkdir", "again"), "m")
	require.NoError(t, err)
	assert.Equal(t, got, got2)
	require.NoError(t, os.Symlink(filepath.Join("..", "store", "fresh.json"), filepath.Join(d1, "fresh-link")))
	got3, err := resolveStatePath(filepath.Join(base, "lnkdir", "fresh-link"), "m")
	require.NoError(t, err)
	assert.Equal(t, filepath.Join(storeResolved, "fresh.json"), got3, "a file to be created, in the right directory")
}

// "Permission denied" on the way is not "not a link": the path was left unresolved, and the lock
// and the data free to disagree. It is an error, with the path in it.
func TestAStateFileThatCannotBeLookedAtIsAnErrorNotAnUnresolvedPath(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can look at anything")
	}
	dir := t.TempDir()
	closed := filepath.Join(dir, "closed")
	require.NoError(t, os.Mkdir(closed, 0o700))
	require.NoError(t, os.Chmod(closed, 0))
	t.Cleanup(func() { _ = os.Chmod(closed, 0o700) })

	_, err := resolveStatePath(filepath.Join(closed, "state"), "m")

	require.Error(t, err)
	assert.Contains(t, err.Error(), "closed")
	assert.ErrorIs(t, err, fs.ErrPermission)

	// A directory that is not there is still fine: the first write says so.
	got, err := resolveStatePath(filepath.Join(dir, "no", "such", "dir", "state"), "m")
	require.NoError(t, err)
	assert.Equal(t, filepath.Join(dir, "no", "such", "dir", "state"), got)
}

// Two sentinels in one directory, the second named so that its state file looks like the first's temp
// file: the first's cleanup deleted it.
func TestStaleTempCleanupLeavesAnotherSentinelsStateFileAlone(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "x.state")
	others := []string{"x.state.tmp-1.state", "x.state.tmp-1.state.lock", "x.state.tmp-1.state.tmp-77", "x.state.tmp-", "x.state.tmp-12ab"}
	for _, f := range append([]string{"x.state.tmp-1", "x.state.tmp-20481"}, others...) {
		require.NoError(t, os.WriteFile(filepath.Join(dir, f), []byte("v"), 0o600))
	}

	assert.Equal(t, 2, removeStaleStateTemps(state), "its own two temp files")

	for _, f := range others {
		assert.FileExists(t, filepath.Join(dir, f))
	}
	assert.NoFileExists(t, filepath.Join(dir, "x.state.tmp-1"))
}

// A symbolic link planted at <state>.lock made the sentinel open its target read-write .
func TestTheStateLockIsNotOpenedThroughALink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no flock")
	}
	dir := t.TempDir()
	state := filepath.Join(dir, "mymaster.state")
	target := filepath.Join(dir, "precious")
	require.NoError(t, os.WriteFile(target, []byte("keep"), 0o600))
	require.NoError(t, os.Symlink(target, state+".lock"))

	_, err := acquireStateLock(state)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "symbolic link")
	got, _ := os.ReadFile(target)
	assert.Equal(t, "keep", string(got))

	_, err = acquireStateLock(filepath.Join(dir, "other.state"))
	assert.NoError(t, err, "an ordinary lock file is still made and taken")
}

// --- the directory is synced, and a failure to is a failure ------

// writeFileAtomic ignored a directory sync that failed, so a vote could be answered "granted" with the
// rename not yet durable: a power loss brought back the old state file, and the sentinel voted again in
// that epoch.
func TestAFailedDirectorySyncIsAFailedWriteAndSoARefusedVote(t *testing.T) {
	old := syncDir
	t.Cleanup(func() { syncDir = old })

	dir := t.TempDir()
	candidate, _ := startRecordingRESPServer(t, nil)
	s := pendingSentinel(t, dir, "127.0.0.1:1", candidate) // with the real sync: starting writes the state

	failing := errors.New("input/output error")
	syncDir = func(string) error { return failing }
	require.ErrorIs(t, writeFileAtomic(filepath.Join(dir, "other"), []byte("x"), 0o600), failing)
	assert.False(t, s.handleVoteRequest(9, "other#1"), "the vote could not be made durable, so it is not granted")
	s.mu.Lock()
	_, voted := s.votedFor[9]
	s.mu.Unlock()
	assert.False(t, voted, "and it is not remembered either")

	syncDir = old
	assert.True(t, s.handleVoteRequest(9, "other#1"), "once it can be, the same request is granted")
	restarted := pendingSentinel(t, dir, "127.0.0.1:1", candidate)
	restarted.mu.Lock()
	assert.Equal(t, "other#1", restarted.votedFor[9], "and it is on disk")
	restarted.mu.Unlock()
}

// What the real syncDir does with a directory: it syncs it, fails for one that cannot be opened, and
// passes a file system that says it cannot sync a directory.
func TestSyncDirFailsOnlyWhenTheDirectoryCannotBeSynced(t *testing.T) {
	assert.NoError(t, syncDir(t.TempDir()))
	if runtime.GOOS != "windows" {
		assert.Error(t, syncDir(filepath.Join(t.TempDir(), "gone")), "a directory that is not there")
	}
	// The classification the real syncDir uses (the shared one: filecheck.DirSyncUnsupported, R13-N5).
	for _, err := range []error{syscall.EINVAL, errors.ErrUnsupported, syscall.ENOSYS, syscall.ENOTSUP, syscall.EBADF, syscall.ENOTTY} {
		assert.True(t, filecheck.DirSyncUnsupported(err), "%v is one a file system answers a directory sync with", err)
	}
	assert.False(t, filecheck.DirSyncUnsupported(syscall.EIO), "an I/O error is a failure")
}

// A directory that really cannot be synced fails the write, and says why and what to do, since at start-up
// that is fatal and the operator has only the message to go on.
func TestAFailedDirectorySyncSaysWhatToDo(t *testing.T) {
	old := syncDir
	t.Cleanup(func() { syncDir = old })
	syncDir = func(string) error { return syscall.EIO }

	err := writeFileAtomic(filepath.Join(t.TempDir(), "state"), []byte("v"), 0o600)

	require.Error(t, err)
	assert.ErrorIs(t, err, syscall.EIO)
	assert.Contains(t, err.Error(), "--state-file can be put on")
}

// A state directory that can be written to but not read (mode 0300) cannot be opened to be synced; that was
// ignored before the sync was checked, and failing it would have refused to start the sentinel over a
// directory it can write to (found in the regression read of review round 12).
func TestAStateDirectoryThatCannotBeOpenedStillTakesTheWrite(t *testing.T) {
	if os.Geteuid() == 0 || runtime.GOOS == "windows" {
		t.Skip("root reads any directory; Windows has no such mode")
	}
	dir := filepath.Join(t.TempDir(), "write-only")
	require.NoError(t, os.Mkdir(dir, 0o700))
	require.NoError(t, os.Chmod(dir, 0o300))
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

	name := filepath.Join(dir, "state")
	require.NoError(t, writeFileAtomic(name, []byte("v"), 0o600), "the file is written, and only its directory cannot be synced")
	require.NoError(t, os.Chmod(dir, 0o700))
	data, err := os.ReadFile(name)
	require.NoError(t, err)
	assert.Equal(t, "v", string(data))

	// Any other open or sync error is still a failure.
	assert.Error(t, syncDir(filepath.Join(t.TempDir(), "gone")))
}

// "/a/link/../state" is the parent of where the link points, which is what the shell and the kernel mean by it.
// filepath.Abs, Dir and Clean collapsed the ".." first, lexically, so the sentinel locked, read and wrote
// "/a/state", a different file.
func TestADotDotAfterALinkIsResolvedAgainstWhereTheLinkPoints(t *testing.T) {
	dir := t.TempDir()
	realPath := filepath.Join(dir, "real")
	require.NoError(t, os.MkdirAll(filepath.Join(realPath, "sub"), 0o700))
	require.NoError(t, os.Symlink(filepath.Join(realPath, "sub"), filepath.Join(dir, "link")))
	realResolved, err := filepath.EvalSymlinks(realPath)
	require.NoError(t, err)
	want := filepath.Join(realResolved, "state") // real/sub/.. is real
	lexical := filepath.Join(dir, "state")
	require.NotEqual(t, want, lexical)

	got, err := resolveStatePath(filepath.Join(dir, "link")+"/../state", "m")
	require.NoError(t, err)
	assert.Equal(t, want, got, "an absolute path: the link's parent, not the directory the link is in")

	t.Run("relative", func(t *testing.T) {
		t.Chdir(dir)
		got, err := resolveStatePath("link/../state", "m")
		require.NoError(t, err)
		assert.Equal(t, want, got)
	})

	t.Run("a link whose target has a dot-dot through another link", func(t *testing.T) {
		require.NoError(t, os.Symlink(filepath.Join(dir, "link")+"/../other", filepath.Join(dir, "ptr")))
		got, err := resolveStatePath(filepath.Join(dir, "ptr"), "m")
		require.NoError(t, err)
		assert.Equal(t, filepath.Join(realResolved, "other"), got, "the target's .. is read against the real directory too")
	})

	t.Run("ordinary paths are as they were", func(t *testing.T) {
		got, err := resolveStatePath(filepath.Join(dir, "a", "..", "plain.state"), "m") // no links: ".." is only lexical
		require.NoError(t, err)
		dirResolved, err := filepath.EvalSymlinks(dir)
		require.NoError(t, err)
		assert.Equal(t, filepath.Join(dirResolved, "plain.state"), got)
	})

	t.Run("a path that does not name a file", func(t *testing.T) {
		for _, p := range []string{dir + "/..", dir + "/.", dir + "/"} {
			_, err := resolveStatePath(p, "m")
			assert.Error(t, err, p)
		}
	})
}

// Moved from production code: nothing outside the tests calls it.
// oldPrimaryOrEmpty reports the rejoin-detection target pollOldPrimary is
// still waiting to demote, or "" once it's been handled (or none is
// pending) — a safe way for a caller on another goroutine (tests) to read
// this field instead of racing the monitor loop's own access to it.
func (s *sentinel) oldPrimaryOrEmpty() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.oldPrimaryAddr
}

// Moved from production code: nothing outside the tests calls it.
// loadState restores state saved by persistLocked. A missing file is a first
// start and not an error. A file that exists but cannot be trusted — unreadable,
// corrupt, written for another monitored set, or naming nodes this sentinel is
// no longer configured to monitor — is an error rather than something to start
// over from: forgetting votes silently is the very thing this file prevents.
func (s *sentinel) loadState() error {
	_, err := s.loadStateFound()
	return err
}
