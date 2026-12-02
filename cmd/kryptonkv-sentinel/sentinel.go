package main

import (
	"sync"
	"time"

	kryptonkvsentinelv1 "github.com/fluxodesign/krypton-v/gen/kryptonkv-sentinel/v1"
)

// sentinel is the complete monitoring/election/failover state for one
// sentinel process's one configured --monitor-name. All fields are guarded
// by mu; every gRPC handler and the monitor loop go through it — a single
// process monitors exactly one primary/replica set (per the design doc's
// own scope), so one instance is the whole process's state.
type sentinel struct {
	mu sync.Mutex

	name   string // --monitor-name
	quorum int    // --quorum
	selfID string // this sentinel's own gRPC listen address — its identity in RequestVote/Announce

	downAfter int

	// dialRESP/dialPeer are injectable so every layer above them
	// (monitor/election/failover) is testable without any real network —
	// main.go wires the real dialers, tests substitute scripted ones.
	dialRESP func(addr string) (*respClient, error)
	dialPeer func(addr string) (kryptonkvsentinelv1.SentinelClient, error)

	primaryAddr    string
	oldPrimaryAddr string // set once a failover promotes a replica; cleared once the old primary is confirmed demoted
	// oldPrimaryRefusedAt is when pollOldPrimary last declined to demote a rejoined old primary
	// for want of a quorum; it does not ask the peers again for oldPrimaryRetryAfter,
	// and oldPrimaryRefusedFor is the pair (old primary, current primary) it
	// declined for: a different pair is a different question. Guarded by mu.
	oldPrimaryRefusedAt  time.Time
	oldPrimaryRefusedFor [2]string

	knownReplicas   []string
	replicaPriority []string
	peers           []string

	// monitored is the fixed set of nodes this sentinel was configured to
	// watch (--monitor-addr plus --monitor-replicas). An Announce may only
	// name one of them as the new primary; it is never extended at runtime.
	monitored map[string]struct{}
	// resolver is what localNodeAddr uses to tell two spellings of a node apart; the
	// zero value means the operating system's (see systemResolver).
	resolver addrResolver
	// lookups remembers recent answers of resolver.lookup, for lookupCacheTTL, so
	// that the same names are not resolved on every peer view or Announce (see
	// cachedResolver). Guarded by lookupMu, not mu: it is used with mu not held.
	lookupMu sync.Mutex
	lookups  map[string]lookupEntry
	// peerLookups bounds the lookups of names a peer supplied (see localNodeAddr).
	peerLookups lookupBudget

	consecutiveFailures int
	// failingSince is when the current streak of failed pings began; it means
	// nothing while consecutiveFailures is 0. pingInterval is --ping-interval.
	// Together with downAfter they bound how stale a failover candidate may be
	// (see maxCandidateLinkDownLocked).
	failingSince time.Time
	// primaryAnsweredAddr is the primary's address once this sentinel has seen it
	// answer, and "" from the moment the primary changes until it answers again.
	// Only then is failingSince when the primary really began to fail. It is not
	// persisted: a restarted sentinel has not watched anything.
	primaryAnsweredAddr string
	// lastAnswered is when lastAnsweredAddr was last seen answering, which is saved
	// (at most once a minute) so that a restarted sentinel, which has not watched
	// anything, can still bound how long the primary has been gone: from then, not
	// from its own start. Guarded by mu.
	lastAnswered     time.Time
	lastAnsweredAddr string
	lastAnsweredSave time.Time // when it was last written to the state file
	// misconfigured is set while the primary answers connections but refuses this
	// sentinel's credentials or certificate; it only keeps the alert from being
	// logged on every tick. See isNodeMisconfigured.
	misconfigured    bool
	pingInterval     time.Duration
	sdown            bool
	odown            bool
	failoverInFlight bool // guards against re-electing every tick while already ODOWN

	configEpoch int64
	votedFor    map[int64]string // epoch -> candidate id already voted for

	// adoptedEpoch is the epoch of the last failover this sentinel ran or
	// accepted an Announce for. That epoch's election is over: no vote may be
	// granted for it, or for anything before it, again.
	adoptedEpoch int64

	// lastVoteForOther is when this sentinel last granted its vote to another
	// candidate. For voteCooldown after that it does not start an election of its
	// own (see runElection): the candidate it backed is probably mid-failover.
	// Zero disables the cooldown (--failover-cooldown=0).
	lastVoteForOther time.Time
	voteCooldown     time.Duration
	// lastVoteCandidate/lastVoteEpoch are who that vote went to, and for which
	// epoch. For voteCooldown after it, a newer epoch is not granted to anyone
	// else unless that epoch's failover has been adopted (see handleVoteRequest).
	lastVoteCandidate string
	lastVoteEpoch     int64
	// unboundVoteLogAt is when a vote request from an address that is none of the peers' was last logged
	// (see noteUnboundVoteRequest), so that a flood of them is one line a minute.
	unboundVoteLogAt time.Time

	// epochCredit is how many epochs configEpoch may still be raised by, on the
	// word of another node (a vote request, an Announce, a peer's state), and
	// epochCreditAt the time it was last topped up. It refills at one epoch per
	// epochCreditEvery up to maxEpochJump, so a peer cannot push the epoch up by
	// a million a message — and with it every later legitimate vote and Announce
	// out of range — but a sentinel that is genuinely behind can still catch up.
	// A zero value starts full. This sentinel's own election bumps are not charged.
	epochCredit   int64
	epochCreditAt time.Time

	// announceDialTokens and announceDialAt are the bucket that limits how many Announces may make this
	// sentinel dial a monitored node (checkPrimaryRole, checkSittingPrimaryGone): announceDialBurst at most,
	// refilled one per announceDialEvery. A zero value starts full.
	announceDialTokens int
	announceDialAt     time.Time

	// lastElectionEpoch/electionUnanswered: the last election fell short of
	// quorum and no peer answered it at all, so nobody can hold a vote for that
	// epoch but this sentinel. The next attempt then reuses the epoch instead of
	// bumping it, so a sentinel cut off from its peers does not drift further
	// ahead of them than they will ever accept.
	lastElectionEpoch  int64
	electionUnanswered bool

	// voteMu serialises RequestVote handling so a vote can be saved to disk
	// outside mu (see handleVoteRequest). persistMu orders writes of the state
	// file: stateSeq numbers each snapshot taken under mu, persistedSeq is the
	// newest one on disk, and an older snapshot is never written over it. Lock
	// order: voteMu, then mu, then persistMu; persistMu is never held while
	// taking either of the others.
	voteMu       sync.Mutex
	persistMu    sync.Mutex
	stateSeq     uint64
	persistedSeq uint64

	// statePath is where the state that must survive a restart is saved (see
	// state.go); empty disables persistence. roleCheckEvery makes every Nth
	// tick also ask the believed primary for its role, so a sentinel that
	// missed a failover notices (see reconcilePrimaryRole); 0 disables it.
	statePath      string
	roleCheckEvery int
	ticks          int

	// resyncEvery makes the sentinel ask its peers for their state on the first
	// tick and every Nth after (see resync.go); 0 disables it.
	resyncEvery int
	resyncTicks int

	// masterSightings counts, per replica address, the consecutive reconcileReplicas
	// rounds in which that node answered as a writable master (see
	// reconcileReplicas); demoting it takes masterSightingsNeeded of them.
	masterSightings map[string]int

	// pending is a promotion this sentinel has begun (REPLICAOF NO ONE is about to
	// be, or has been, sent) and not yet recorded as the new primary; it is saved
	// before the command goes out (see pendingPromotion).
	pending *pendingPromotion

	// voteHoldoffUntil: until then this sentinel grants no votes and starts no
	// election. It is set when the sentinel starts without a state file — a first
	// start, or the loss of the volume that held its votes, which look the same —
	// so that it cannot give a second vote in an epoch it has already voted in and
	// forgotten. holdoffEpochFloor is the highest epoch asked for meanwhile; the
	// holdoff's end does not reopen it, or anything below.
	voteHoldoffUntil  time.Time
	holdoffEpochFloor int64

	// electionRetryBase is the delay after a first failed election before
	// the next attempt; it doubles with each further failure up to
	// maxElectionBackoff. Zero (the default for a struct built without it)
	// retries on every tick. electionFailures and nextElectionAt are the
	// running backoff state.
	electionRetryBase time.Duration
	electionFailures  int
	nextElectionAt    time.Time
}

const (
	// defaultFailoverCooldown is the --failover-cooldown default: how long after
	// voting for another candidate a sentinel stays out of elections itself.
	// Without it, a sentinel whose Announce from the winner is late or lost would
	// start its own election at the next epoch and promote a second replica.
	defaultFailoverCooldown = 10 * time.Second

	// defaultVoteHoldoff is the --vote-holdoff default: longer than a failover
	// normally takes, so an election in progress when a sentinel came back
	// without its votes has finished or moved on to a later epoch before it votes.
	defaultVoteHoldoff = 30 * time.Second

	// epochCreditEvery is how often one epoch of credit comes back.
	epochCreditEvery = time.Second

	// maxElectionBackoff bounds the delay between failed election attempts. A
	// long outage retries at this pace, so the epoch advances slowly enough
	// that it never outruns validateEpoch's window on the peers.
	maxElectionBackoff = 30 * time.Second

	// votedForRetain is how many epochs behind configEpoch a recorded vote is
	// kept. Older votes can no longer matter: an election is only ever
	// started at an epoch above the candidate's own.
	votedForRetain = 64
	// maxVotedFor is a hard cap on recorded votes, whatever the epochs, so a
	// peer sending RequestVotes can never grow the map without bound.
	maxVotedFor = 1024
)

// grantVoteLocked records and grants candidateID's vote for epoch unless a
// different candidate already holds it, keeping votedFor bounded. The caller
// holds s.mu. A vote is granted at most once per epoch, and a granted vote is
// always recorded; when the table is full a request may be refused instead.
func (s *sentinel) grantVoteLocked(epoch int64, candidateID string) bool {
	if s.votedFor == nil {
		s.votedFor = make(map[int64]string)
	}
	if existing, voted := s.votedFor[epoch]; voted {
		return existing == candidateID
	}

	for e := range s.votedFor {
		if e < s.configEpoch-votedForRetain {
			delete(s.votedFor, e)
		}
	}
	// At the cap, make room only by dropping a vote for an epoch further from
	// the current one than the vote being asked for. If this request is itself
	// the furthest, refuse it: a refusal can never produce two winners for one
	// epoch, whereas evicting a nearer vote could, and a flood of bogus requests
	// (ascending, descending, or scattered) only ever reaches the far ends.
	dist := func(e int64) int64 {
		d := e - s.configEpoch
		if d < 0 {
			d = -d
		}
		return d
	}
	for len(s.votedFor) >= maxVotedFor {
		var farthest int64
		found := false
		for e := range s.votedFor {
			if !found || dist(e) > dist(farthest) {
				farthest, found = e, true
			}
		}
		if dist(epoch) >= dist(farthest) {
			return false
		}
		delete(s.votedFor, farthest)
	}

	s.votedFor[epoch] = candidateID
	return true
}

// inVoteHoldoffLocked reports whether the startup holdoff (see voteHoldoffUntil)
// is still running. The caller holds s.mu.
func (s *sentinel) inVoteHoldoffLocked() bool {
	return !s.voteHoldoffUntil.IsZero() && time.Now().Before(s.voteHoldoffUntil)
}

// restoreVoteHoldoff bounds a holdoff deadline loaded from the state file by
// the configured holdoff (--vote-holdoff): a clock that jumped back, or an
// edited file, cannot keep the sentinel out of votes for longer than one
// holdoff from now, and with the holdoff turned off a saved one is dropped. It
// reports whether a restored holdoff is still running.
func (s *sentinel) restoreVoteHoldoff(holdoff time.Duration) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if holdoff <= 0 {
		s.voteHoldoffUntil = time.Time{}
		return false
	}
	if limit := time.Now().Add(holdoff); s.voteHoldoffUntil.After(limit) {
		s.voteHoldoffUntil = limit
	}
	return s.inVoteHoldoffLocked()
}

// refillEpochCreditLocked tops up epochCredit for the time that has passed.
// The caller holds s.mu.
func (s *sentinel) refillEpochCreditLocked() {
	now := time.Now()
	if s.epochCreditAt.IsZero() {
		s.epochCredit, s.epochCreditAt = maxEpochJump, now
		return
	}
	n := int64(now.Sub(s.epochCreditAt) / epochCreditEvery)
	if n <= 0 {
		return
	}
	s.epochCredit = min(maxEpochJump, s.epochCredit+n)
	if s.epochCredit >= maxEpochJump {
		s.epochCreditAt = now
	} else {
		s.epochCreditAt = s.epochCreditAt.Add(time.Duration(n) * epochCreditEvery)
	}
}

// epochAdvanceCostLocked is what raising configEpoch to epoch on another node's
// word costs in epochCredit, and whether it can be afforded. Moving to an epoch
// at or below the current one is free. The caller holds s.mu.
func (s *sentinel) epochAdvanceCostLocked(epoch int64) (cost int64, ok bool) {
	if epoch <= s.configEpoch {
		return 0, true
	}
	s.refillEpochCreditLocked()
	cost = epoch - s.configEpoch // both are >= 0, so this cannot overflow
	return cost, cost <= s.epochCredit
}

// advanceEpochLocked raises configEpoch to epoch if the credit allows,
// spending it, and reports whether configEpoch is now at least epoch. The
// caller holds s.mu.
func (s *sentinel) advanceEpochLocked(epoch int64) bool {
	cost, ok := s.epochAdvanceCostLocked(epoch)
	if !ok {
		return false
	}
	if cost > 0 {
		s.epochCredit -= cost
		s.configEpoch = epoch
	}
	return true
}

// noteElectionFailureLocked schedules the next attempt after a failed
// election or failover. The caller holds s.mu.
func (s *sentinel) noteElectionFailureLocked() {
	s.electionFailures++
	if s.electionRetryBase <= 0 {
		return
	}
	delay := s.electionRetryBase
	for i := 1; i < s.electionFailures && delay < maxElectionBackoff; i++ {
		delay *= 2
	}
	s.nextElectionAt = time.Now().Add(min(delay, maxElectionBackoff))
}

// resetElectionBackoffLocked forgets past failures: the situation they were
// about has been resolved one way or another. The caller holds s.mu.
func (s *sentinel) resetElectionBackoffLocked() {
	s.electionFailures = 0
	s.nextElectionAt = time.Time{}
}

// electionDue reports whether a (re)try of the election is allowed yet.
func (s *sentinel) electionDue() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return !time.Now().Before(s.nextElectionAt)
}

// newMonitoredSet builds the fixed set of nodes a sentinel may accept as a
// primary: the configured primary and replicas.
func newMonitoredSet(primary string, replicas []string) map[string]struct{} {
	set := make(map[string]struct{}, len(replicas)+1)
	set[primary] = struct{}{}
	for _, r := range replicas {
		set[r] = struct{}{}
	}
	return set
}

// IsDown reports this sentinel's own last-known opinion of addr — true
// only if addr is the primary it's currently monitoring and that primary
// is SDOWN. Never triggers a fresh check: an opinion is a fact about this
// sentinel's own observations, not something it re-verifies on request —
// a slow partition must never let one sentinel stall another's decision.
func (s *sentinel) IsDown(addr string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return addr == s.primaryAddr && s.sdown
}

// MasterAddr returns this sentinel's current converged primary address.
func (s *sentinel) MasterAddr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.primaryAddr
}

// Replicas returns a snapshot of the statically-configured replica list.
func (s *sentinel) Replicas() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, len(s.knownReplicas))
	copy(out, s.knownReplicas)
	return out
}

// HealthView reports this sentinel's current sdown/odown opinion — a safe
// way for a caller on another goroutine (tests) to read these fields
// instead of racing the monitor loop's own access to them.
func (s *sentinel) HealthView() (sdown, odown bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sdown, s.odown
}
