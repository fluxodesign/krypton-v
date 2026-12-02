package main

import (
	"context"
	"fmt"
	"log"
	mathrand "math/rand"
	"time"

	kryptonkvsentinelv1 "github.com/fluxodesign/krypton-v/gen/kryptonkv-sentinel/v1"
)

// electionJitterMax bounds runElection's randomized pre-contention delay —
// a var, not a const, so tests can shrink it for fast, deterministic runs
// (set to 0 to disable jitter entirely).
var electionJitterMax = 300 * time.Millisecond

// handleVoteRequest is handleVoteRequestFrom for a request that holds this sentinel's cooldown if it is granted.
func (s *sentinel) handleVoteRequest(epoch int64, candidateID string) bool {
	return s.handleVoteRequestFrom(epoch, candidateID, true)
}

// handleVoteRequestFrom grants candidateID's vote for epoch if no other
// candidate has already been granted a vote for that epoch — at most one
// grant per epoch, for whichever candidate asks first — and the epoch is
// still open: one below anything this sentinel has already seen, or at or
// below the last failover it adopted, belongs to a finished election, so a
// stale candidate asking for it is refused. A grant is saved to disk before
// it is returned, so a restart cannot forget it and vote again in the same
// epoch; if it cannot be saved it is not granted. A grant also raises
// configEpoch to the granted epoch, in the same write, so the sentinel can
// never go on to grant an older epoch to someone else; the raise is paid for
// from epochCredit, so a peer cannot walk the epoch up without bound. While
// its own election or failover is running it grants nobody else a newer epoch,
// so two candidates cannot hold quorum for different epochs at once; for the
// same reason, for voteCooldown after backing one candidate it backs no other at
// a newer epoch until that failover has been adopted.
//
// The save happens with s.mu released, so a flood of requests does not hold up
// the monitor loop and the other handlers behind an fsync each. voteMu keeps
// requests in order meanwhile, so a repeat of a request whose save is in
// flight waits for its outcome.
//
// holdsCooldown is whether a grant sets the cooldown, which
// refuses every other candidate at a newer epoch and keeps this sentinel from an election of its own for
// voteCooldown (see above): the grant is for a candidate the sentinel has reason to take for a peer. One
// that came from an address that is none of the --sentinel-peers (RequestVote decides, see
// sourceIsAPeer) is still granted, so that a peer reaching this sentinel from an address that was not
// foreseen cannot be kept from winning, but it holds nothing. A candidate id is a claim, not an identity,
// and one that asked for a vote at each new epoch once per cooldown, and never announced, kept
// every real candidate refused, and this sentinel from electing, for as long as it went on.
func (s *sentinel) handleVoteRequestFrom(epoch int64, candidateID string, holdsCooldown bool) bool {
	s.voteMu.Lock()
	defer s.voteMu.Unlock()

	s.mu.Lock()
	// Repeating an answer already given is always fine, whatever the epoch.
	if existing, voted := s.votedFor[epoch]; voted {
		s.mu.Unlock()
		return existing == candidateID
	}
	if epoch < s.configEpoch || epoch <= s.adoptedEpoch {
		s.mu.Unlock()
		return false
	}
	// A sentinel that began without its saved votes may already have voted in this
	// epoch. It refuses until the holdoff ends, and afterwards still refuses
	// every epoch it was asked about meanwhile: those are the ones an earlier,
	// forgotten vote could belong to.
	// The floor is saved when it rises, so a restart inside or after the holdoff
	// does not reopen those epochs.
	if s.inVoteHoldoffLocked() {
		if epoch <= s.holdoffEpochFloor {
			s.mu.Unlock()
			return false
		}
		// Not further ahead than an election of this sentinel's own could be: a request
		// at config+1024, which validateVoteRequest lets through, put the floor there,
		// and the next election then jumped to floor+1, which peers refuse as more than
		// 1,024 ahead, and went on asking for it forever.
		// The epochs an earlier, forgotten vote could belong to are the near ones an honest
		// candidate asks for.
		s.holdoffEpochFloor = max(s.holdoffEpochFloor, min(epoch, s.configEpoch+maxEpochJump/2))
		data, seq, err := s.encodeStateLocked()
		s.mu.Unlock()
		if err == nil {
			err = s.writeState(data, seq)
		}
		if err != nil {
			log.Printf("sentinel(%s): WARNING: %v — a restart now would forget that epoch %d is closed to this sentinel's vote", s.name, err, epoch)
		}
		return false
	}
	if epoch <= s.holdoffEpochFloor {
		s.mu.Unlock()
		return false
	}
	// This sentinel's own vote is cast by runElection, never through here, and its id
	// is handed to every caller in VoterId. A request naming it was not sent by this
	// sentinel, and used to skip the two checks below, which is how a holder of the
	// peer credential could have a vote at any newer epoch even in the middle of a
	// failover. The repeat of a vote it really did cast for itself was answered above.
	if candidateID == s.selfID {
		s.mu.Unlock()
		return false
	}
	if s.failoverInFlight && epoch > s.configEpoch {
		s.mu.Unlock()
		return false
	}
	// Having just backed one candidate, do not back a different one at a newer
	// epoch while the first is probably still failing over:
	// granting A@4 and then B@5 a moment later let both hold quorum at
	// once, and a slow A could then promote a second primary. Once A's failover
	// has been adopted, or the cooldown has passed (A died, say), anyone may ask.
	if s.voteCooldown > 0 && s.lastVoteCandidate != "" &&
		candidateID != s.lastVoteCandidate && s.lastVoteEpoch > s.adoptedEpoch &&
		time.Since(s.lastVoteForOther) < s.voteCooldown {
		s.mu.Unlock()
		return false
	}
	prevEpoch, prevCredit, prevCreditAt, prevVoteAt := s.configEpoch, s.epochCredit, s.epochCreditAt, s.lastVoteForOther
	prevVoteCandidate, prevVoteEpoch := s.lastVoteCandidate, s.lastVoteEpoch
	if _, affordable := s.epochAdvanceCostLocked(epoch); !affordable {
		s.mu.Unlock()
		return false
	}
	if !s.grantVoteLocked(epoch, candidateID) {
		s.mu.Unlock()
		return false
	}
	s.advanceEpochLocked(epoch) // affordable, checked above
	if holdsCooldown {
		s.lastVoteForOther = time.Now()
		s.lastVoteCandidate, s.lastVoteEpoch = candidateID, epoch
	}
	data, seq, err := s.encodeStateLocked()
	s.mu.Unlock()
	if err == nil {
		err = s.writeState(data, seq)
	}
	if err == nil {
		return true
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.votedFor[epoch] == candidateID {
		delete(s.votedFor, epoch)
	}
	if s.configEpoch == epoch { // nothing has moved it since
		s.configEpoch, s.epochCredit, s.epochCreditAt = prevEpoch, prevCredit, prevCreditAt
	}
	s.lastVoteForOther = prevVoteAt
	s.lastVoteCandidate, s.lastVoteEpoch = prevVoteCandidate, prevVoteEpoch
	log.Printf("sentinel(%s): refusing vote for %s at epoch %d: %v", s.name, candidateID, epoch, err)
	return false
}

// checkAnnounceCandidate is the part of an Announce's validation that is about who
// won. It must say, and if this sentinel voted at that epoch the winner is the
// candidate it voted for: an Announce naming anyone else contradicts a vote this
// sentinel cast, so it cannot have come from the election's winner. Where this
// sentinel did not vote, or did not hear the election, there is nothing here to
// check it against: the candidate id is a claim, no stronger than a vote's, until
// ids are bound to an authenticated identity.
func (s *sentinel) checkAnnounceCandidate(epoch int64, candidateID string) error {
	if candidateID == "" || len(candidateID) > maxCandidateIDLen {
		return fmt.Errorf("candidate_id must be 1-%d bytes", maxCandidateIDLen)
	}
	if err := rejectControlOrSpace(candidateID); err != nil {
		return fmt.Errorf("candidate_id %w", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if voted, ok := s.votedFor[epoch]; ok && voted != candidateID {
		return fmt.Errorf("this sentinel voted for a different candidate at epoch %d", epoch)
	}
	return nil
}

// checkSittingPrimaryGone refuses an Announce that replaces a primary this sentinel can still reach as a
// master. A failover only follows the loss of the primary it replaces, so a sentinel that finds that
// primary alive and serving contradicts the Announce with what it sees itself. Without this, one Announce
// from a holder of the peer credential, at a newer epoch, naming a configured node that answers
// role:master (an old primary that came back writable, or a replica promoted by hand), was adopted, and
// reconcileReplicas then demoted the real primary after three sightings, discarding its writes.
// The check is of this sentinel's own observation; it needs no vote, which a sentinel
// that was not asked cannot have. A primary that cannot be reached, or is not a master (it was demoted),
// is gone as far as this sentinel can tell: the Announce goes on to the other checks. A sentinel that
// refuses a true Announce because it can still reach the old primary (a partition that cut the others off
// from it) catches up through peerView, which is a poll of every peer and not one message from one:
// it is refused over a live master only when the other sentinels contradict it
// (adoptPeerView, peersOutvote; review round 15, R15-8). Runs without s.mu held: it does network I/O.
func (s *sentinel) checkSittingPrimaryGone(announced string, epoch int64) error {
	s.mu.Lock()
	current, adopted := s.primaryAddr, s.adoptedEpoch
	s.mu.Unlock()
	if current == "" || current == announced || epoch <= adopted {
		return nil // a repeat, or not a replacement
	}
	c, err := s.dialRESP(current)
	if err != nil {
		return nil
	}
	defer func() { _ = c.Close() }()
	info, err := c.Info()
	if err != nil || info.role != "master" {
		return nil
	}
	return fmt.Errorf("this sentinel can still reach the primary it has, %s, and it reports role master: a failover to %s for epoch %d would have followed its loss", current, announced, epoch)
}

// announceDialBurst and announceDialEvery bound the Announces that may each make this sentinel open a
// connection to a monitored node and send it the monitor credentials. A failover sends each peer one Announce,
// so the burst is generous; what it stops is a holder of the peer credential making the sentinel dial the
// primary over and over.
const (
	announceDialBurst = 10
	announceDialEvery = time.Second
)

// allowAnnounceDial spends one token of the dial bucket, reporting false when there is none.
func (s *sentinel) allowAnnounceDial() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if s.announceDialAt.IsZero() {
		s.announceDialTokens, s.announceDialAt = announceDialBurst, now
	} else if n := int(now.Sub(s.announceDialAt) / announceDialEvery); n > 0 {
		s.announceDialTokens = min(announceDialBurst, s.announceDialTokens+n)
		if s.announceDialTokens >= announceDialBurst {
			s.announceDialAt = now
		} else {
			s.announceDialAt = s.announceDialAt.Add(time.Duration(n) * announceDialEvery)
		}
	}
	if s.announceDialTokens <= 0 {
		return false
	}
	s.announceDialTokens--
	return true
}

// announceIsRepeat reports whether an Announce of primary at epoch says only what this sentinel has already
// adopted: the same epoch and the same primary. It is answered from that state, with no dial of the node, and
// is not applied again: applying it changed nothing but cleared the failure streak, the SDOWN/ODOWN marks and
// the election backoff, which a repeat has no business doing.
func (s *sentinel) announceIsRepeat(epoch int64, primary string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return epoch == s.adoptedEpoch && primary == s.primaryAddr
}

// checkEpochPlausible is validateEpoch against this sentinel's own epoch, for a handler that wants to refuse an
// implausible one before doing anything that costs.
func (s *sentinel) checkEpochPlausible(epoch int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return validateEpoch(epoch, s.configEpoch)
}

// validateAnnounce is the gate every incoming Announce passes before
// applyAnnounce: the address must be a well-formed node this sentinel was
// configured to monitor, and the epoch must be plausible. Pure and
// network-free; checkPrimaryRole is the live half of the same check.
func (s *sentinel) validateAnnounce(epoch int64, newPrimaryAddr string) error {
	if err := validateNodeAddr(newPrimaryAddr); err != nil {
		return fmt.Errorf("invalid new_primary_addr: %w", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.monitored[newPrimaryAddr]; !ok {
		return fmt.Errorf("new_primary_addr %q is not a node this sentinel monitors", newPrimaryAddr)
	}
	// Refused here too, before checkPrimaryRole dials the named node.
	if epoch <= s.adoptedEpoch && !s.announceAcceptableLocked(epoch, newPrimaryAddr) {
		return fmt.Errorf("the failover for epoch %d was already adopted, with a different primary", s.adoptedEpoch)
	}
	return validateEpoch(epoch, s.configEpoch)
}

// checkPrimaryRole confirms addr is really serving as a primary before an
// Announce naming it is adopted. A legitimate Announce is only sent after the
// winner's REPLICAOF NO ONE succeeded, so an address that doesn't answer or
// still reports itself a replica means the claim is false (or stale). Runs
// without s.mu held: it does network I/O.
func (s *sentinel) checkPrimaryRole(addr string) error {
	c, err := s.dialRESP(addr)
	if err != nil {
		return fmt.Errorf("cannot reach announced primary: %w", err)
	}
	defer func() { _ = c.Close() }()
	info, err := c.Info()
	if err != nil {
		return fmt.Errorf("cannot read role of announced primary: %w", err)
	}
	if info.role != "master" {
		return fmt.Errorf("announced primary reports role %q, not master", info.role)
	}
	return nil
}

// validateVoteRequest bounds a RequestVote's epoch and candidate id, the two
// attacker-controlled values stored in votedFor.
func (s *sentinel) validateVoteRequest(epoch int64, candidateID string) error {
	if candidateID == "" || len(candidateID) > maxCandidateIDLen {
		return fmt.Errorf("candidate_id must be 1-%d bytes", maxCandidateIDLen)
	}
	if err := rejectControlOrSpace(candidateID); err != nil {
		return fmt.Errorf("candidate_id %w", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return validateEpoch(epoch, s.configEpoch)
}

// applyAnnounce adopts newPrimaryAddr as the converged result of a
// completed failover, if epoch is at least as new as this sentinel's own
// view — never regresses to an older epoch's announcement. Every sentinel
// that receives this converges onto the same answer without independently
// re-deriving it.
//
// An epoch's election has one winner, so a failover already adopted at epoch
// is settled: an Announce for that same epoch is only a repeat, and is let
// through only if it names the primary already adopted. Accepting a different
// one let a holder of the peer credential send Announce(adoptedEpoch, old
// primary) and, if the old primary had come back writable, flip the fleet back
// to it — after which reconcileReplicas repointed the promoted node at it and
// its writes since the promotion were lost. adoptPeerView demands a strictly
// newer epoch for the same reason.
func (s *sentinel) applyAnnounce(epoch int64, newPrimaryAddr string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if epoch < s.configEpoch {
		return
	}
	if !s.announceAcceptableLocked(epoch, newPrimaryAddr) {
		log.Printf("sentinel(%s): ignoring Announce of %s for epoch %d: the failover for epoch %d was already adopted, with primary %s", s.name, newPrimaryAddr, epoch, s.adoptedEpoch, s.primaryAddr)
		return
	}
	if !s.advanceEpochLocked(epoch) {
		log.Printf("sentinel(%s): ignoring Announce for epoch %d: it is further ahead of epoch %d than this sentinel will move at once", s.name, epoch, s.configEpoch)
		return
	}
	s.adoptedEpoch = max(s.adoptedEpoch, epoch)
	if s.pending != nil && s.pending.Epoch <= epoch {
		s.pending = nil // that failover, or a later one, has been settled
	}
	previous := s.primaryAddr
	s.primaryAddr = newPrimaryAddr
	s.primaryAnsweredAddr = ""
	// The new primary is no longer a replica. Left in the list, a later
	// election here could pick the sitting primary as its own candidate. The
	// primary it replaced is one now (see commitFailover).
	s.knownReplicas = s.withDemotedLocked(withoutAddr(s.knownReplicas, newPrimaryAddr), previous, newPrimaryAddr)
	s.sdown, s.odown, s.failoverInFlight = false, false, false
	s.consecutiveFailures = 0 // the streak was for the primary just replaced
	s.resetElectionBackoffLocked()
	s.persistBestEffortLocked()
}

// announceAcceptableLocked reports whether an Announce of newPrimaryAddr at
// epoch may be adopted as far as the adopted epoch goes (see applyAnnounce): a
// newer epoch than the adopted one, or the same epoch naming the same primary.
// The caller holds s.mu.
func (s *sentinel) announceAcceptableLocked(epoch int64, newPrimaryAddr string) bool {
	return epoch > s.adoptedEpoch || (epoch == s.adoptedEpoch && newPrimaryAddr == s.primaryAddr)
}

// withoutAddr returns list without addr, as a new slice.
func withoutAddr(list []string, addr string) []string {
	out := make([]string, 0, len(list))
	for _, a := range list {
		if a != addr {
			out = append(out, a)
		}
	}
	return out
}

// learnVoterEpochLocked raises configEpoch, which an election just asked for votes at
// as electedAt, to an epoch a voter that refused reported as its own, so that the next
// attempt asks for one that voter can grant. A voter refuses an epoch below its own, and
// a candidate raises its epoch by one a try, so voters whose epochs had been walked
// ahead of the candidate's by forged requests (granting each costs the voter epoch
// credit, but a handful of requests spends it) kept every honest candidate behind for
// good. Like the candidate's own bump, this is not charged
// epoch credit; it is bounded by one maxEpochJump a try, the farthest ahead a peer
// accepts a request, so a voter that lies about its epoch cannot send the candidate
// further than that, and only moves the epoch this sentinel asks at, never one it
// has voted in. Nothing is learned if something else moved configEpoch meanwhile.
// The caller holds s.mu.
func (s *sentinel) learnVoterEpochLocked(electedAt, voterEpoch int64) {
	if voterEpoch <= electedAt || s.configEpoch != electedAt {
		return
	}
	s.configEpoch = min(voterEpoch, electedAt+maxEpochJump)
	if err := s.persistLocked(); err != nil {
		log.Printf("sentinel(%s): could not save epoch %d learned from a voter: %v", s.name, s.configEpoch, err)
	}
}

// runElection is called once this sentinel's own view reaches ODOWN and no
// failover is already in flight (the caller — monitor.go's tick — doesn't
// need to check that itself; this method's own lock-guarded check at the
// top makes calling it a safe no-op if one is already running). It bumps
// configEpoch, asks every peer to vote for this sentinel as the leader of
// this failover attempt, and — on reaching quorum votes, counting its own
// — runs the failover itself. Falling short of quorum leaves
// failoverInFlight cleared so the next tick (if still ODOWN) retries with
// a fresh epoch, bounding the damage of an election that simply didn't
// reach quorum to "retry," not "stall forever."
func (s *sentinel) runElection(ctx context.Context) {
	// A randomized delay before actually contending — mirrors real Raft's
	// randomized election timeout. Without it, a fleet of sentinels
	// ticking in lockstep (identical --ping-interval, started within the
	// same instant of each other, exactly what a symmetric deployment
	// looks like) would all reach this point and self-vote at effectively
	// the same instant on every single retry: every candidate would find
	// every peer already self-committed elsewhere, forever — a livelock
	// where nobody ever wins, not just an occasional split vote.
	if electionJitterMax > 0 {
		time.Sleep(time.Duration(mathrand.Int63n(int64(electionJitterMax))))
	}

	s.mu.Lock()
	// Re-check odown (not just failoverInFlight) after the jitter sleep
	// above: the situation this election was triggered to resolve may
	// already be resolved by the time it wakes up — a peer's Announce (or
	// this sentinel's own primary recovering) clears both odown and
	// failoverInFlight together. Without this check, a stale attempt whose
	// jitter delay outlasted a peer's already-completed failover would
	// barge in and run a second, unnecessary one right after — exactly the
	// "two sentinels reach ODOWN and each try to fail over" scenario this
	// whole mechanism exists to prevent, just staggered by jitter instead
	// of simultaneous.
	if s.failoverInFlight || !s.odown {
		s.mu.Unlock()
		return
	}
	// Its own vote is a vote too: one for an epoch it forgot having voted in
	// would be the second.
	if s.inVoteHoldoffLocked() {
		s.mu.Unlock()
		return
	}
	// Having just voted for someone else, leave the failover to them; if they
	// fail, this sentinel's next tick finds it ODOWN again once the cooldown ends.
	if s.voteCooldown > 0 && !s.lastVoteForOther.IsZero() && time.Since(s.lastVoteForOther) < s.voteCooldown {
		s.mu.Unlock()
		return
	}
	s.failoverInFlight = true
	// If the last attempt reached nobody, no other node holds a vote for its
	// epoch: asking again for it is safe, and keeps the epoch from running away
	// from peers that will accept only a bounded jump.
	reuseEpoch := s.electionUnanswered && s.lastElectionEpoch == s.configEpoch && s.configEpoch > s.adoptedEpoch
	if !reuseEpoch {
		s.configEpoch++
	}
	// Its own vote is bound by the holdoff floor like any other:
	// an epoch it was asked about while it could not remember its votes
	// may hold one of them already. Its own election bumps are not charged
	// epochCredit, and the floor is at most an accepted request ahead.
	if s.configEpoch <= s.holdoffEpochFloor {
		s.configEpoch = s.holdoffEpochFloor + 1
	}
	s.electionUnanswered = false
	epoch := s.configEpoch
	startPrimary := s.primaryAddr
	candidateID := s.selfID
	// Record this sentinel's own self-vote in the same votedFor bookkeeping
	// handleVoteRequest checks, not just as a local counter — otherwise a
	// concurrent candidate elsewhere that happens to land on the same
	// epoch number (very likely on a fleet's very first election, since
	// every sentinel starts from configEpoch 0 independently) could still
	// collect this sentinel's vote too, letting two candidates both reach
	// quorum for what should be one mutually-exclusive epoch. Checked, not
	// just overwritten: this sentinel may have already granted this exact
	// epoch number to a different candidate's incoming RequestVote (the
	// jitter above makes that timing possible) — self-voting must respect
	// that prior grant exactly like any other candidate's request would.
	selfVoteGranted := s.grantVoteLocked(epoch, candidateID)
	// Save the bumped epoch and the self-vote before asking anyone: a restart
	// mid-election must not reuse this epoch for a different candidate.
	if err := s.persistLocked(); err != nil {
		log.Printf("sentinel(%s): abandoning election for epoch %d: %v", s.name, epoch, err)
		s.failoverInFlight = false
		s.noteElectionFailureLocked()
		s.mu.Unlock()
		return
	}
	peers := append([]string(nil), s.peers...)
	s.mu.Unlock()

	// Votes are counted by the voter's own id, not by the address that answered:
	// a VIP, a NAT or a name that did not resolve when the peer list was checked
	// can make two addresses reach one sentinel, or reach this one.
	// This sentinel's own id is taken from the start, so an alias of
	// itself never adds a second vote. A peer that sends no id (it predates the
	// field) is counted by its address, as before.
	votes, answered := 0, 0
	counted := map[string]bool{s.selfID: true}
	// The highest epoch a refusing voter reported, so a candidate held behind by voters
	// whose epochs were walked ahead of it can catch up.
	var refusedAtEpoch int64
	if selfVoteGranted {
		votes = 1
	}
	for _, peerAddr := range peers {
		client, err := s.dialPeer(peerAddr)
		if err != nil {
			continue
		}
		reqCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		resp, err := client.RequestVote(reqCtx, &kryptonkvsentinelv1.RequestVoteRequest{
			MonitorName: s.name,
			Epoch:       epoch,
			CandidateId: candidateID,
		})
		cancel()
		if err != nil {
			continue
		}
		answered++
		if !resp.GetGranted() {
			refusedAtEpoch = max(refusedAtEpoch, resp.GetConfigEpoch())
		}
		if resp.GetGranted() {
			voter := resp.GetVoterId()
			if voter == "" {
				voter = "addr:" + peerAddr
			}
			if !counted[voter] {
				counted[voter] = true
				votes++
			}
		}
	}

	if votes < s.quorum {
		log.Printf("sentinel(%s): election for epoch %d got %d/%d votes, short of quorum — will retry next tick", s.name, epoch, votes, s.quorum)
		s.mu.Lock()
		s.failoverInFlight = false
		s.lastElectionEpoch, s.electionUnanswered = epoch, answered == 0
		s.learnVoterEpochLocked(epoch, refusedAtEpoch)
		s.noteElectionFailureLocked()
		s.mu.Unlock()
		return
	}

	// Collecting votes took network round trips. Before acting on the win,
	// confirm the situation it was won for still holds: the primary may have
	// answered again, or another sentinel's failover may have been announced.
	if !s.electionStillCurrent(epoch, startPrimary) {
		log.Printf("sentinel(%s): election for epoch %d won with %d votes but is no longer current — not promoting", s.name, epoch, votes)
		return
	}

	log.Printf("sentinel(%s): won election for epoch %d with %d votes", s.name, epoch, votes)
	s.runFailover(ctx, epoch)
}

// electionStillCurrent reports whether the election this sentinel started for
// epoch is still the live one: still marked in flight and ODOWN (a ping
// success or an Announce clears both), no newer epoch has been seen, and the
// primary is still the one it set out to replace.
func (s *sentinel) electionStillCurrent(epoch int64, startPrimary string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.failoverInFlight && s.odown && s.configEpoch == epoch && s.primaryAddr == startPrimary
}

// noteUnboundVoteRequest says, at most once a minute, that a vote request came from an address that is none of
// the --sentinel-peers', and so does not hold this sentinel's cooldown. A real peer that connects from an
// address its configured name does not stand for (behind NAT, or a service address that is not the pod's)
// is granted its vote all the same; this is how an operator learns that it is not protected, and what to do.
func (s *sentinel) noteUnboundVoteRequest(source, candidateID string) {
	s.mu.Lock()
	if time.Since(s.unboundVoteLogAt) < time.Minute {
		s.mu.Unlock()
		return
	}
	s.unboundVoteLogAt = time.Now()
	name := s.name
	s.mu.Unlock()
	log.Printf("sentinel(%s): a vote request for candidate %.80q came from %s, which is none of the addresses --sentinel-peers stands for: it is answered as ever, but it does not hold this sentinel's cooldown, so it does not keep other candidates out. If it is a real peer, list that sentinel by the address it connects from", name, candidateID, source)
}
