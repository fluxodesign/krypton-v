package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"slices"
	"strings"
	"time"

	kryptonkvsentinelv1 "github.com/fluxodesign/krypton-v/gen/kryptonkv-sentinel/v1"
)

// runFailover executes a completed election's win: picks a healthy
// candidate replica, promotes it, repoints every other known replica at
// it, updates this sentinel's own converged view, and broadcasts the
// result to every peer via Announce. Called only by an election's winner
// (election.go's runElection), never directly by monitor.go.
func (s *sentinel) runFailover(ctx context.Context, epoch int64) {
	oldPrimary, replicas, priority, window := s.snapshotForFailover()
	// The sitting primary is never a candidate to replace itself, whatever
	// state the replica lists are in: promoting it is a no-op that would then
	// be recorded as "old primary == new primary", and the rejoin handling
	// would end up pointing a node at itself.
	replicas = withoutAddr(replicas, oldPrimary)
	priority = withoutAddr(priority, oldPrimary)

	// A failover whose leader died after promoting a replica and before recording
	// it leaves a master among the replicas, with the others already following
	// it: nothing is eligible to promote, and the dead primary stays published.
	// That node is adopted rather than a second one
	// promoted, and what is left of the failover is finished from here. A master
	// is adopted only on evidence that a failover made it one: a
	// replica follows it, or this sentinel or a peer has a record of promoting it.
	// A master with neither may be the old primary come back without --replicaof,
	// and adopting it repointed every replica at its stale data.
	found := s.findPromotedReplica(oldPrimary, replicas)
	if found.ambiguous {
		log.Printf("sentinel(%s): failover for epoch %d: more than one replica (%s) already answers as a master — promoting nothing, will retry next tick", s.name, epoch, strings.Join(found.masters, ", "))
		s.clearFailoverInFlight()
		return
	}
	candidate, ok := "", false
	promoted := false // candidate is already a master: there is nothing to promote
	if found.addr != "" && found.followers > 0 {
		candidate, ok, promoted = found.addr, true, true
	}
	if !ok {
		candidate, ok = s.pickCandidate(candidateCriteria{oldPrimary: oldPrimary, maxLinkDown: window.maxLinkDown, relativeSlack: window.relativeSlack}, replicas, priority)
	}
	if !ok && found.addr != "" {
		// Nothing else can be promoted. This node is what promoting would have
		// produced only if someone recorded promoting it.
		if who, evidenced := s.promotionEvidence(ctx, oldPrimary, found.addr, epoch); evidenced {
			log.Printf("sentinel(%s): %s answers as a master with no replica following it, and %s recorded promoting it", s.name, found.addr, who)
			candidate, ok, promoted = found.addr, true, true
		} else {
			log.Printf("sentinel(%s): %s answers as a master but nothing shows a failover promoted it (no replica follows it and no sentinel recorded promoting it): not adopting it", s.name, found.addr)
		}
	}
	if !ok {
		log.Printf("sentinel(%s): failover for epoch %d found no healthy candidate replica — aborting, will retry next tick", s.name, epoch)
		s.clearFailoverInFlight()
		return
	}

	candidateHost, candidatePort, err := net.SplitHostPort(candidate)
	if err != nil {
		log.Printf("sentinel(%s): candidate %q is not a valid host:port — aborting failover for epoch %d", s.name, candidate, epoch)
		s.clearFailoverInFlight()
		return
	}

	// Last look before an irreversible step. The vote and the candidate search
	// both took time; if the primary answers now it was a false alarm, and if
	// a newer epoch or a different primary was adopted meanwhile this attempt
	// is stale.
	// A primary that answers but refuses our credentials is alive too (S-M1).
	if err := s.pingAddr(oldPrimary); err == nil || isNodeMisconfigured(err) {
		log.Printf("sentinel(%s): primary %s answered just before promoting %s — aborting failover for epoch %d", s.name, oldPrimary, candidate, epoch)
		s.clearFailoverInFlight()
		return
	}
	if !s.failoverNotSuperseded(epoch, oldPrimary) {
		log.Printf("sentinel(%s): failover for epoch %d was superseded before promoting %s — aborting", s.name, epoch, candidate)
		return
	}

	if promoted {
		log.Printf("sentinel(%s): %s was already promoted by a failover that did not finish (%d replicas follow it) — completing it for epoch %d", s.name, candidate, found.followers, epoch)
	} else {
		// REPLICAOF NO ONE cannot be undone, and the record of its result is a
		// separate write that a crash can separate from it. So the intent is made
		// durable first; if it cannot be, the node is not promoted.
		if err := s.recordPromotion(epoch, oldPrimary, candidate); err != nil {
			log.Printf("sentinel(%s): not promoting %s for epoch %d: %v", s.name, candidate, epoch, err)
			s.clearFailoverInFlight()
			return
		}
		if err := s.replicaOfNoOne(candidate); err != nil {
			// The command may have reached the node before the connection failed, so
			// the intent stays: resolvePendingPromotion asks the node what it is.
			log.Printf("sentinel(%s): promoting %s failed: %v — aborting failover for epoch %d", s.name, candidate, err, epoch)
			s.clearFailoverInFlight()
			return
		}
	}

	// Promoting and repointing take round trips, during which an Announce or a
	// peer's state can settle a newer epoch elsewhere.
	// Each repoint, and the commit, checks again: a superseded failover must not
	// move replicas onto its candidate, or record it over the fleet's primary.
	for _, r := range replicas {
		if r == candidate || (promoted && found.following[r]) {
			continue // a replica already following it is not made to resync
		}
		if !s.failoverNotSuperseded(epoch, oldPrimary) {
			break // commitFailover below sees it too, and gives up
		}
		if err := s.replicaOf(r, candidateHost, candidatePort); err != nil {
			log.Printf("sentinel(%s): repointing %s at new primary %s failed: %v", s.name, r, candidate, err)
		}
	}

	peers, committed := s.commitFailover(oldPrimary, candidate, replicas, epoch)
	if !committed {
		log.Printf("sentinel(%s): failover for epoch %d was superseded after promoting %s — not recording or announcing it; %s will be made to follow the fleet's primary", s.name, epoch, candidate, candidate)
		return
	}
	log.Printf("sentinel(%s): failover for epoch %d complete — new primary %s", s.name, epoch, candidate)

	s.announceToPeers(ctx, peers, epoch, candidate)
}

// announceToPeers tells every peer that candidate is the primary as of epoch. A
// peer that refuses is logged, not retried: the usual reason is a spelling of
// the node the peer cannot match to one it monitors, or a configuration that
// differs from this sentinel's, and nobody knew when the answer was thrown away.
// The peer catches up from GetState in any case.
func (s *sentinel) announceToPeers(ctx context.Context, peers []string, epoch int64, primary string) {
	for _, peerAddr := range peers {
		client, err := s.dialPeer(peerAddr)
		if err != nil {
			continue
		}
		reqCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		_, err = client.Announce(reqCtx, &kryptonkvsentinelv1.AnnounceRequest{
			MonitorName:    s.name,
			Epoch:          epoch,
			NewPrimaryAddr: primary,
			CandidateId:    s.selfID,
		})
		cancel()
		if err != nil {
			log.Printf("sentinel(%s): peer %s did not accept the announcement of %s as the primary for epoch %d: %q", s.name, peerAddr, primary, epoch, err.Error())
		}
	}
}

// promotedReplica is what findPromotedReplica saw among the replicas.
type promotedReplica struct {
	// addr is the one replica answering as a master, "" if none.
	addr string
	// following is the replicas replicating from addr, and followers their count.
	following map[string]bool
	followers int
	// masters lists every replica answering as a master, and ambiguous is set when
	// that is more than one.
	masters   []string
	ambiguous bool
}

// findPromotedReplica looks for a replica that has already been promoted. The
// leader of a failover promotes a replica, repoints the others at it, and only
// then records the result and tells its peers; if it dies in between, the node
// is a master, the other replicas follow it, and no one else knows. The
// sentinels' own view still names the dead primary, and every replica now
// replicates from something else, so none of them passes as a candidate.
//
// Only replicas this sentinel monitors are asked, and only about their role.
// The primary being replaced is down (this runs in a won election), so a master
// among them was promoted by someone: a failover's leader, or an operator, and
// either way it is what the next failover would produce. A replica following it
// is the evidence of the first kind. Several masters cannot be told apart, and
// are reported rather than chosen between.
func (s *sentinel) findPromotedReplica(oldPrimary string, replicas []string) promotedReplica {
	infos := make(map[string]replicationInfo, len(replicas))
	var found promotedReplica
	for _, addr := range replicas {
		if addr == oldPrimary {
			continue
		}
		info, err := s.roleOf(addr)
		if err != nil {
			continue
		}
		infos[addr] = info
		if info.role == "master" {
			found.masters = append(found.masters, addr)
		}
	}
	if len(found.masters) == 0 {
		return found
	}
	// Which replicas follow each master. With several masters, the one a replica
	// follows is the one a failover promoted; one that nobody follows is a stale
	// primary, or a node an operator promoted, and is no one's candidate (a
	// failover used to stall here for as long as two answered as masters).
	followingOf := make(map[string]map[string]bool, len(found.masters))
	var followed []string
	for _, m := range found.masters {
		host, port, err := net.SplitHostPort(m)
		if err != nil {
			continue
		}
		set := make(map[string]bool)
		for addr, info := range infos {
			if addr != m && info.role == "slave" && s.sameEndpoint(info.masterHost, info.masterPort, host, port) {
				set[addr] = true
			}
		}
		followingOf[m] = set
		if len(set) > 0 {
			followed = append(followed, m)
		}
	}
	switch {
	case len(found.masters) == 1:
		found.addr = found.masters[0]
	case len(followed) == 1:
		found.addr = followed[0]
	case len(followed) > 1:
		found.ambiguous = true
		found.masters = followed
		return found
	default:
		return found // several masters and no evidence for any
	}
	found.following = followingOf[found.addr]
	if found.following == nil {
		found.following = make(map[string]bool)
	}
	found.followers = len(found.following)
	return found
}

// promotionEvidence reports whether this sentinel, or a peer, has a record of
// promoting candidate in place of oldPrimary at an epoch up to epoch (the
// pending promotion saved before REPLICAOF NO ONE is sent, see
// pendingPromotion), and says whose it is. It is what separates a node a dead
// failover leader promoted from a stale primary that returned as a master. The
// peers' records are their own claims, no stronger than their votes; the match
// is on the node and the primary replaced, in this sentinel's spellings.
func (s *sentinel) promotionEvidence(ctx context.Context, oldPrimary, candidate string, epoch int64) (string, bool) {
	matches := func(p *pendingPromotion, local bool) bool {
		if p == nil || p.Epoch <= 0 || p.Epoch > epoch {
			return false
		}
		same := func(theirs, ours string) bool {
			if theirs == ours {
				return true
			}
			if local {
				return false
			}
			if mapped, ok := s.localNodeAddr(theirs); ok {
				return mapped == ours
			}
			return false
		}
		return same(p.Candidate, candidate) && same(p.OldPrimary, oldPrimary)
	}
	if matches(s.snapshotPending(), true) {
		return "this sentinel", true
	}
	for _, v := range s.fetchPeerViews(ctx) {
		if matches(v.pending, false) {
			return "peer " + v.peer, true
		}
	}
	return "", false
}

// recordPromotion saves the intent to promote candidate in place of oldPrimary.
// It refuses if the failover has been superseded since runFailover last looked,
// checked under the same lock as the record, so nothing can land in between.
func (s *sentinel) recordPromotion(epoch int64, oldPrimary, candidate string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.failoverNotSupersededLocked(epoch, oldPrimary) {
		return fmt.Errorf("the failover for epoch %d was superseded", epoch)
	}
	prev := s.pending
	s.pending = &pendingPromotion{Epoch: epoch, OldPrimary: oldPrimary, Candidate: candidate}
	if err := s.persistLocked(); err != nil {
		s.pending = prev
		return err
	}
	return nil
}

// resolvePendingPromotion settles a promotion that was begun and never recorded
// as done — the sentinel died or lost the connection between sending REPLICAOF
// NO ONE and saving the result. It asks the candidate what it is now:
//
//   - a master: the promotion took effect. The failover is completed from here,
//     as runFailover would have — the new primary recorded, the others repointed
//     (reconcileReplicas does that on its next round) and the peers told;
//   - a replica: it never took effect, and the record is dropped;
//   - unreachable: nothing is decided; the record stays and it is asked again.
//
// A record the sentinel has since moved past (a newer failover adopted, or the
// primary no longer the one it was begun from) is dropped without asking.
func (s *sentinel) resolvePendingPromotion(ctx context.Context) {
	s.mu.Lock()
	p := s.pending
	if p == nil || s.failoverInFlight {
		s.mu.Unlock()
		return
	}
	if s.adoptedEpoch >= p.Epoch || s.primaryAddr != p.OldPrimary {
		s.pending = nil
		s.persistBestEffortLocked()
		s.mu.Unlock()
		return
	}
	replicas := append([]string(nil), s.knownReplicas...)
	s.mu.Unlock()

	info, err := s.roleOf(p.Candidate)
	if err != nil {
		return
	}
	if info.role != "master" {
		s.mu.Lock()
		if s.pending != nil && *s.pending == *p {
			s.pending = nil
			s.persistBestEffortLocked()
		}
		s.mu.Unlock()
		return
	}

	s.mu.Lock()
	still := s.pending != nil && *s.pending == *p && s.primaryAddr == p.OldPrimary && s.adoptedEpoch < p.Epoch && !s.failoverInFlight
	s.mu.Unlock()
	if !still {
		return
	}
	peers, committed := s.commitFailover(p.OldPrimary, p.Candidate, replicas, p.Epoch)
	if !committed {
		log.Printf("sentinel(%s): %s was promoted for epoch %d, but a newer epoch has been seen since — not completing that failover", s.name, p.Candidate, p.Epoch)
		return
	}
	log.Printf("sentinel(%s): %s was promoted for epoch %d before this sentinel recorded it — completing that failover", s.name, p.Candidate, p.Epoch)
	s.announceToPeers(ctx, peers, p.Epoch, p.Candidate)
}

// failoverNotSuperseded reports whether nothing has been adopted since this
// failover began from oldPrimary at epoch: the primary is unchanged and no
// newer epoch has been seen.
func (s *sentinel) failoverNotSuperseded(epoch int64, oldPrimary string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.failoverNotSupersededLocked(epoch, oldPrimary)
}

// failoverNotSupersededLocked is failoverNotSuperseded for a caller holding s.mu.
func (s *sentinel) failoverNotSupersededLocked(epoch int64, oldPrimary string) bool {
	return s.primaryAddr == oldPrimary && s.configEpoch <= epoch
}

func (s *sentinel) snapshotForFailover() (oldPrimary string, replicas, priority []string, window candidateWindow) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.primaryAddr, append([]string(nil), s.knownReplicas...), append([]string(nil), s.replicaPriority...), s.candidateWindowLocked()
}

// candidateWindow is how fresh a failover candidate must be: either an absolute
// bound on how long its link to the primary has been down, or, when this
// sentinel cannot say when the primary failed, how much staler than the freshest
// replica it may be. Exactly one is set.
type candidateWindow struct {
	maxLinkDown   time.Duration
	relativeSlack time.Duration
}

// candidateWindowLocked chooses between the two. The absolute bound counts from
// the start of this sentinel's failing streak, which is the primary's failure
// only if the sentinel saw the primary answer before it stopped. One started or
// restarted after the primary died has a streak that begins at its own start, so
// the bound is a few seconds while every replica's link has been down for
// minutes, and the failover is refused for as long as the primary stays down.
// Then the replicas are ranked against each other: one
// within the usual allowance of the freshest is as current as any replica can be
// shown to be. The caller holds s.mu.
func (s *sentinel) candidateWindowLocked() candidateWindow {
	if s.primaryAnsweredAddr != "" && s.primaryAnsweredAddr == s.primaryAddr {
		return candidateWindow{maxLinkDown: s.maxCandidateLinkDownLocked()}
	}
	// A sentinel started after the primary died has not seen it answer, but the one
	// before it did, and saved when: no replica's link may have been down longer than
	// since then, plus the usual allowance. Without it every replica staler than the
	// freshest was refused only relative to the others, and a replica whose link had
	// been down for three days was promoted because it was the only one reachable.
	if s.lastAnsweredAddr != "" && s.lastAnsweredAddr == s.primaryAddr && !s.lastAnswered.IsZero() {
		interval := s.pingInterval
		if interval <= 0 {
			interval = time.Second
		}
		slack := time.Duration(candidateLinkDownFactor*max(s.downAfter, 1)) * interval
		return candidateWindow{maxLinkDown: slack + max(time.Since(s.lastAnswered), 0)}
	}
	interval := s.pingInterval
	if interval <= 0 {
		interval = time.Second
	}
	return candidateWindow{relativeSlack: time.Duration(candidateLinkDownFactor*max(s.downAfter, 1)) * interval}
}

// candidateLinkDownFactor is how many down-after periods longer than the primary
// has been failing a candidate's link to it may have been down — the same rule
// Redis Sentinel applies (down-after-milliseconds * 10, plus the time in SDOWN).
const candidateLinkDownFactor = 10

// maxCandidateLinkDownLocked is the longest a failover candidate's link to the
// primary may have been down: as long as the primary has been failing pings,
// plus candidateLinkDownFactor down-after periods for the replica to have
// noticed. A replica whose link went down long before that lost touch with the
// primary on its own, and holds whatever the primary had back then. The
// caller holds s.mu.
func (s *sentinel) maxCandidateLinkDownLocked() time.Duration {
	interval := s.pingInterval
	if interval <= 0 {
		interval = time.Second // --ping-interval's default, for a sentinel built without one
	}
	limit := time.Duration(candidateLinkDownFactor*max(s.downAfter, 1)) * interval
	if s.consecutiveFailures > 0 && !s.failingSince.IsZero() {
		limit += time.Since(s.failingSince)
	}
	return limit
}

// candidateCriteria is what a replica must satisfy, beyond being a synced
// replica, to be promoted in place of oldPrimary.
type candidateCriteria struct {
	// oldPrimary is the primary being replaced; a candidate must be replicating
	// from it.
	oldPrimary string
	// maxLinkDown bounds how long the candidate's link to it may have been
	// down (see maxCandidateLinkDownLocked); 0 means no bound.
	maxLinkDown time.Duration
	// relativeSlack, when set, replaces maxLinkDown: a candidate's link may have
	// been down at most this much longer than the freshest eligible replica's.
	// Used when there is no telling when the primary failed (see
	// candidateWindowLocked). Replicas that were all cut off long before the
	// primary failed cannot be told apart from the rest this way; the alternative
	// is no failover at all.
	relativeSlack time.Duration
}

// replicaCandidate is a replica that is fit to be promoted, with what its
// INFO said about how fresh its data is.
type replicaCandidate struct {
	addr string
	// downFor is how long its link to the (now failed) primary has been down;
	// 0 when the link is still up, which is the freshest a replica can be.
	downFor int64
}

// pickCandidate chooses the replica to promote: the first eligible entry in
// priority, else the eligible entry in replicas whose link to the primary was
// lost most recently (ties go to the earlier in the list).
//
// Eligible means more than answering PING. Promoting publishes that node's
// dataset as the primary's, so it must be a replica (not an empty standalone
// node or one still mid-REPLICAOF NO ONE from an earlier attempt) that has
// completed a full sync with the primary it is replacing — one that never did,
// or is stuck re-syncing, holds nothing or something stale. It must also be
// replicating from that primary, and not have lost its link to it long before
// the primary failed (see candidateCriteria): a replica detached for days, or
// following some other master, was promoted when it was the only one left.
// The link itself is legitimately down for every
// replica once the primary has died, so link status alone cannot decide; how
// long it has been down is bounded, and used to order candidates. There is
// still no replication-offset comparison: this codebase's replication has no
// offset to compare.
func (s *sentinel) pickCandidate(want candidateCriteria, replicas, priority []string) (string, bool) {
	if want.relativeSlack > 0 {
		return s.pickCandidateRelative(want, replicas, priority)
	}
	for _, addr := range priority {
		if c, ok := s.candidateInfo(want, addr); ok {
			return c.addr, true
		}
	}
	var best replicaCandidate
	found := false
	for _, addr := range replicas {
		c, ok := s.candidateInfo(want, addr)
		if !ok {
			continue
		}
		if !found || c.downFor < best.downFor {
			best, found = c, true
		}
	}
	return best.addr, found
}

// pickCandidateRelative is pickCandidate when there is no absolute bound: every
// replica is asked, and those whose link has been down no more than
// want.relativeSlack longer than the freshest one's are eligible. Among them the
// choice is as in pickCandidate.
func (s *sentinel) pickCandidateRelative(want candidateCriteria, replicas, priority []string) (string, bool) {
	reports := make(map[string]replicaCandidate)
	for _, addr := range append(slices.Clone(priority), replicas...) {
		if _, done := reports[addr]; done {
			continue
		}
		if c, ok := s.candidateReport(want, addr); ok {
			reports[addr] = c
		}
	}
	if len(reports) == 0 {
		return "", false
	}
	freshest := int64(-1)
	for _, c := range reports {
		if freshest < 0 || c.downFor < freshest {
			freshest = c.downFor
		}
	}
	// INFO reports whole seconds; one second of slack keeps rounding from
	// refusing a replica right at the bound.
	limit := freshest + int64((want.relativeSlack+time.Second)/time.Second)
	for addr, c := range reports {
		if c.downFor > limit {
			log.Printf("sentinel(%s): not promoting %s: its link to the primary has been down for %ds, more than %s longer than the freshest replica's (%ds) — its data is older", s.name, addr, c.downFor, want.relativeSlack.Round(time.Second), freshest)
			delete(reports, addr)
		}
	}
	for _, addr := range priority {
		if c, ok := reports[addr]; ok {
			return c.addr, true
		}
	}
	var best replicaCandidate
	found := false
	for _, addr := range replicas {
		if c, ok := reports[addr]; ok && (!found || c.downFor < best.downFor) {
			best, found = c, true
		}
	}
	return best.addr, found
}

// candidateInfo reports whether addr is eligible for promotion (see
// pickCandidate) and how fresh it is.
func (s *sentinel) candidateInfo(want candidateCriteria, addr string) (replicaCandidate, bool) {
	c, ok := s.candidateReport(want, addr)
	if !ok {
		return replicaCandidate{}, false
	}
	// INFO reports whole seconds; one second of slack keeps rounding from
	// refusing a replica right at the bound.
	// Compared in seconds: a Duration of downFor seconds wraps negative from 9223372037, and a
	// report of that passed the bound.
	if want.maxLinkDown > 0 && c.downFor > int64((want.maxLinkDown+time.Second)/time.Second) {
		log.Printf("sentinel(%s): not promoting %s: its link to the primary has been down for %ds, longer than the %s allowed — its data is older than the primary's failure", s.name, addr, c.downFor, want.maxLinkDown.Round(time.Second))
		return replicaCandidate{}, false
	}
	return c, true
}

// candidateReport is candidateInfo without any bound on how long the link has
// been down.
func (s *sentinel) candidateReport(want candidateCriteria, addr string) (replicaCandidate, bool) {
	c, err := s.dialRESP(addr)
	if err != nil {
		return replicaCandidate{}, false
	}
	defer func() { _ = c.Close() }()
	if c.Ping() != nil {
		return replicaCandidate{}, false
	}
	info, err := c.Info()
	if err != nil {
		return replicaCandidate{}, false
	}
	if info.role != "slave" || !info.initialSyncDone {
		log.Printf("sentinel(%s): not promoting %s: role %q, initial sync done: %t", s.name, addr, info.role, info.initialSyncDone)
		return replicaCandidate{}, false
	}
	oldHost, oldPort, err := net.SplitHostPort(want.oldPrimary)
	relation := endpointsDiffer
	if err == nil {
		relation = s.compareEndpoints(info.masterHost, info.masterPort, oldHost, oldPort)
	}
	switch relation {
	case endpointsMatch:
	case endpointsUnknown:
		// Still refused: a replica that is not shown to follow the primary may follow
		// another, and promoting it would publish that one's data. But said as it is, so
		// that a failover that stalls here can be told from one with no replica to offer.
		log.Printf("sentinel(%s): not promoting %s: it replicates from %q, and %s does not resolve, so this sentinel cannot tell whether that is the primary being replaced", s.name, addr, net.JoinHostPort(info.masterHost, info.masterPort), want.oldPrimary)
		return replicaCandidate{}, false
	default:
		log.Printf("sentinel(%s): not promoting %s: it replicates from %q, not from the primary being replaced (%s)", s.name, addr, net.JoinHostPort(info.masterHost, info.masterPort), want.oldPrimary)
		return replicaCandidate{}, false
	}
	return replicaCandidate{addr: addr, downFor: min(max(0, info.linkDownSeconds), maxReportedLinkDown)}, true
}

// maxReportedLinkDown caps a replica's reported link-down time, in seconds (about 35,000 years): the
// relative bound adds a slack to the freshest report, and a node's figure is whatever it chooses to say.
const maxReportedLinkDown = 1 << 40

func (s *sentinel) replicaOfNoOne(addr string) error {
	c, err := s.dialRESP(addr)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	return c.ReplicaOfNoOne()
}

func (s *sentinel) replicaOf(addr, host, port string) error {
	if addr == net.JoinHostPort(host, port) {
		return fmt.Errorf("refusing to point %s at itself", addr)
	}
	c, err := s.dialRESP(addr)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	return c.ReplicaOf(host, port)
}

// clearFailoverInFlight abandons a failover that could not complete and
// schedules the retry. Every caller is a failure path.
func (s *sentinel) clearFailoverInFlight() {
	s.mu.Lock()
	s.failoverInFlight = false
	s.noteElectionFailureLocked()
	s.mu.Unlock()
}

// commitFailover records the promoted candidate as the new primary and the
// demoted old primary for pollOldPrimary's rejoin-detection to track,
// drops the candidate from knownReplicas (it's the primary now) and adds the
// old primary to it, clears the SDOWN/ODOWN/in-flight flags and the failure
// streak, and returns a snapshot of peers to broadcast Announce to.
//
// The old primary stays in knownReplicas as a node that should replicate from
// the new one. Without that a one-primary, one-replica fleet got exactly one
// failover — nothing was left to promote the second time — and a primary
// that had been down through an earlier failover was forgotten and, coming
// back writable, never demoted. reconcileReplicas points it at the primary
// whenever it is up and not already following it. A peer sentinel that learns
// of the failover by Announce does the same (applyAnnounce).
//
// It commits only if the failover has not been superseded, checked under the
// lock that the commit itself is made under. The
// check before promoting is seconds older: an Announce or a peer's state for a
// newer epoch can arrive meanwhile, and committing over it left this sentinel
// naming a different primary from the fleet, with two writable nodes. A
// superseded failover is dropped — its pending record cleared, nothing
// announced — and committed reports false. The node it promoted is in
// knownReplicas, so reconcileReplicas makes it follow the fleet's primary.
func (s *sentinel) commitFailover(oldPrimary, newPrimary string, replicas []string, epoch int64) (peers []string, committed bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.failoverNotSupersededLocked(epoch, oldPrimary) {
		if s.pending != nil && s.pending.Epoch == epoch && s.pending.Candidate == newPrimary {
			s.pending = nil
		}
		// Elections only ever run on the monitor goroutine, which is the one
		// here, so this flag is not some newer attempt's.
		s.failoverInFlight = false
		s.persistBestEffortLocked()
		return nil, false
	}
	if oldPrimary != newPrimary { // never track a node as its own demotion target
		s.oldPrimaryAddr = oldPrimary
	}
	s.adoptedEpoch = max(s.adoptedEpoch, epoch)
	s.primaryAddr = newPrimary
	s.primaryAnsweredAddr = ""
	s.pending = nil // what it was waiting to learn is now known
	newReplicas := make([]string, 0, len(replicas)+1)
	for _, r := range replicas {
		if r != newPrimary {
			newReplicas = append(newReplicas, r)
		}
	}
	s.knownReplicas = s.withDemotedLocked(newReplicas, oldPrimary, newPrimary)
	s.sdown, s.odown, s.failoverInFlight = false, false, false
	// The streak was for the primary just replaced. Left alone, one missed ping
	// of the new primary would reach --down-after at once and mark it SDOWN.
	s.consecutiveFailures = 0
	s.resetElectionBackoffLocked()
	s.persistBestEffortLocked()
	return append([]string(nil), s.peers...), true
}

// withDemotedLocked returns replicas with demoted added, when it is a node this
// sentinel monitors, is not the new primary and is not there already. The
// caller holds s.mu.
func (s *sentinel) withDemotedLocked(replicas []string, demoted, newPrimary string) []string {
	if demoted == "" || demoted == newPrimary {
		return replicas
	}
	if _, ok := s.monitored[demoted]; !ok {
		return replicas
	}
	for _, r := range replicas {
		if r == demoted {
			return replicas
		}
	}
	return append(replicas, demoted)
}
