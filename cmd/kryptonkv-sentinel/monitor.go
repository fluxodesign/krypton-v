package main

import (
	"context"
	"log"
	"net"
	"runtime/debug"
	"strings"
	"time"

	kryptonkvsentinelv1 "github.com/fluxodesign/krypton-v/gen/kryptonkv-sentinel/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
)

// runMonitorLoop is this sentinel's main health-checking loop for its one
// configured primary: PING every tick, SDOWN after downAfter consecutive
// misses (this sentinel's own, purely local opinion), then ask every peer
// for theirs and transition to ODOWN once quorum agrees. Returns when ctx
// is cancelled.
func runMonitorLoop(ctx context.Context, s *sentinel, tick time.Duration) {
	ticker := time.NewTicker(tick)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.safeTick(ctx)
		}
	}
}

// safeTick runs tick and contains a panic in it. Everything tick touches
// ends in bytes from a monitored node or a peer, which may be hostile; one bad
// reply must cost one cycle, not the process that is supposed to keep a
// fleet's failover working.
func (s *sentinel) safeTick(ctx context.Context) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("sentinel(%s): panic in monitor tick, continuing: %v\n%s", s.name, r, debug.Stack())
		}
	}()
	s.tick(ctx)
}

// tick runs one health-check cycle. Kept as its own method (rather than
// inlined in the ticker loop) so tests can call it directly, deterministically,
// without waiting on a real ticker.
func (s *sentinel) tick(ctx context.Context) {
	// Before anything is decided from the current view: catch up with a failover
	// this sentinel may have missed, so it does not act on a stale primary.
	s.maybeResyncFromPeers(ctx)
	s.resolvePendingPromotion(ctx)
	addr := s.MasterAddr()
	if err := s.pingAddr(addr); isNodeMisconfigured(err) {
		// The node answered, so it is not down: alert, and never count it toward
		// SDOWN (S-M1). Failing over a live primary replaces it with a replica
		// while it keeps taking writes, and the same bad credentials stop it from
		// ever being demoted.
		s.recordPrimaryMisconfigured(addr, err)
		s.notePrimaryAnswered(addr)
	} else if err != nil {
		s.recordPingFailure(addr)
		// While SDOWN, every tick (once any retry backoff has elapsed)
		// re-asks the peers and tries an election: an election that fell
		// short of quorum, or found no healthy replica, leaves ODOWN set, and
		// must not leave the failover stuck until the old primary answers.
		// runElection itself is a no-op if one is already in flight.
		if s.isSDown() && s.electionDue() && s.checkODOWN(ctx) {
			s.runElection(ctx)
		}
	} else {
		s.recordPingSuccess()
		s.notePrimaryAnswered(addr)
		s.maybeReconcilePrimaryRole()
	}

	// Independent of whether the current primary just answered or not: a
	// previously-demoted primary rejoining is a separate concern any
	// sentinel that reaches it handles, on its own schedule.
	s.pollOldPrimary()
}

// reconcileEveryTicks is how often (in ticks) main has a sentinel confirm that
// the node it believes is the primary still says it is one.
const reconcileEveryTicks = 5

// maybeReconcilePrimaryRole runs reconcilePrimaryRole on every roleCheckEvery-th
// tick (never when that is 0).
func (s *sentinel) maybeReconcilePrimaryRole() {
	s.mu.Lock()
	s.ticks++
	due := s.roleCheckEvery > 0 && s.ticks%s.roleCheckEvery == 0
	s.mu.Unlock()
	if due {
		s.reconcilePrimaryRole()
		s.reconcileReplicas()
	}
}

// reconcileReplicas makes every node this sentinel knows as a replica follow the
// primary. A failover repoints the other replicas once, and an old primary is
// told to follow the new one when it is next seen; but a REPLICAOF that failed
// (the node was down, or briefly unreachable) was logged and never tried again,
// and a node that came back writable after an earlier failover than the latest
// was never demoted. So now and then each known replica is asked its role: one
// that is a master, or follows something other than the current primary, is
// pointed at it. Only done while the primary is answering and is itself a
// master, so nothing is ever pointed at a node that is down or is not in charge,
// and never during a failover.
//
// Pointing a node that answers as a master at the primary discards its writes,
// and that is exactly what a sentinel that has not yet heard of a failover would
// do to the replica just promoted by it. So a master is
// only demoted after this sentinel has asked its peers what they know (which
// adopts the failover if there was one, and ends the round), and has then seen
// the same node as a master in masterSightingsNeeded consecutive rounds. And
// only if it could reach enough peers to make a quorum with itself, none of them
// ahead of it: a sentinel cut off from the rest hears nothing newer because it
// hears nothing.
func (s *sentinel) reconcileReplicas() {
	s.mu.Lock()
	skip := s.failoverInFlight || s.sdown
	primary := s.primaryAddr
	replicas := append([]string(nil), s.knownReplicas...)
	s.mu.Unlock()
	if skip || len(replicas) == 0 {
		return
	}
	if info, err := s.roleOf(primary); err != nil || info.role != "master" {
		return
	}
	host, port, err := net.SplitHostPort(primary)
	if err != nil {
		return
	}
	resynced, heardQuorum := false, false
	for _, r := range replicas {
		if r == primary {
			continue
		}
		if s.MasterAddr() != primary || s.isFailoverInFlight() {
			return // the primary changed under us; the next round starts from the new one
		}
		info, err := s.roleOf(r)
		if err != nil {
			continue // down: tried again next round
		}
		// A replica that may well be right is left alone: when the primary's name does
		// not resolve there is no telling, and a REPLICAOF to one that is already right
		// restarts its sync, every time this runs.
		if info.role == "slave" && s.compareEndpoints(info.masterHost, info.masterPort, host, port) != endpointsDiffer {
			s.clearMasterSighting(r)
			continue
		}
		if info.role == "master" {
			if !resynced {
				resynced = true
				adopted, answered := s.resyncFromPeersViews(context.Background())
				if adopted || s.MasterAddr() != primary {
					return // a failover this sentinel had missed; judge again from the new view
				}
				heardQuorum = s.quorumSeesNothingNewer(answered)
				if !heardQuorum {
					log.Printf("sentinel(%s): %s answers as a master, but fewer than a quorum of sentinels (%d) could be reached, or one is ahead of this one — not demoting it", s.name, r, s.quorum)
				}
			}
			if !heardQuorum {
				// A node that may have been promoted by a failover this sentinel
				// cannot hear about is left alone, and the count of consecutive
				// sightings starts again.
				s.clearMasterSighting(r)
				continue
			}
			if !s.sawMasterOften(r) {
				continue
			}
		} else {
			s.clearMasterSighting(r)
		}
		if err := s.replicaOf(r, host, port); err != nil {
			log.Printf("sentinel(%s): repointing %s at primary %s failed: %v — will try again", s.name, r, primary, err)
			continue
		}
		log.Printf("sentinel(%s): %s was %s; it now replicates from %s", s.name, r, describeRole(info), primary)
	}
}

// masterSightingsNeeded is how many consecutive reconcileReplicas rounds a known
// replica must answer as a master before it is demoted.
const masterSightingsNeeded = 3

// sawMasterOften records one more round in which r answered as a master and
// reports whether that has now happened masterSightingsNeeded times running.
func (s *sentinel) sawMasterOften(r string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.masterSightings == nil {
		s.masterSightings = make(map[string]int)
	}
	s.masterSightings[r]++
	return s.masterSightings[r] >= masterSightingsNeeded
}

func (s *sentinel) clearMasterSighting(r string) {
	s.mu.Lock()
	delete(s.masterSightings, r)
	s.mu.Unlock()
}

func (s *sentinel) isFailoverInFlight() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.failoverInFlight
}

func describeRole(info replicationInfo) string {
	if info.role == "slave" {
		return "replicating from " + net.JoinHostPort(info.masterHost, info.masterPort)
	}
	return "a master"
}

// endpointRelation is what is known about whether two host:port pairs name the same
// node.
type endpointRelation int

const (
	endpointsDiffer endpointRelation = iota
	endpointsMatch
	// endpointsUnknown is for an expected node whose name does not resolve, now or
	// within lookupStaleMax: nothing says whose address it is, so nothing says the
	// other is not it.
	endpointsUnknown
)

// compareEndpoints reports whether reported, a node's idea of the node it replicates
// from, is expected, the one this sentinel means. The strings are compared first;
// hosts spelled differently (a name and its address) are resolved, because mistaking
// one for the other would have every round re-point a replica that is already right,
// which restarts its sync. The lookups go through the sentinel's cache and may fall
// back on an older answer (see cachedResolverServingStale): they used to be made
// afresh, one second at most each, on every call, and any failure made the nodes
// different, so a primary whose name had stopped resolving was followed by nobody.
// A name of the reported node that does not resolve makes it
// a different node, as it always did; an expected one that does not resolve makes the
// answer unknown. It may look names up, so the caller holds no lock.
func (s *sentinel) compareEndpoints(reportedHost, reportedPort, expectedHost, expectedPort string) endpointRelation {
	if reportedPort != expectedPort {
		return endpointsDiffer
	}
	if strings.EqualFold(strings.Trim(reportedHost, "[]"), strings.Trim(expectedHost, "[]")) {
		return endpointsMatch
	}
	s.mu.Lock()
	r := s.resolver
	s.mu.Unlock()
	if r.lookup == nil {
		r = systemResolver
	}
	r = s.cachedResolverServingStale(r)
	reported := make(map[string]bool)
	for _, ip := range r.canonicalIPs(reportedHost) {
		reported[ip] = true
	}
	unresolved := false
	for _, ip := range r.canonicalIPs(expectedHost) {
		if reported[ip] {
			return endpointsMatch
		}
		unresolved = unresolved || strings.HasPrefix(ip, unresolvedNamePrefix)
	}
	if unresolved {
		return endpointsUnknown
	}
	return endpointsDiffer
}

// sameEndpoint is compareEndpoints for callers that need the nodes shown to be the
// same: one whose name could not be resolved is not.
func (s *sentinel) sameEndpoint(reportedHost, reportedPort, expectedHost, expectedPort string) bool {
	return s.compareEndpoints(reportedHost, reportedPort, expectedHost, expectedPort) == endpointsMatch
}

// reconcilePrimaryRole catches a sentinel up with a failover it missed. An
// Announce is sent once, at the moment of a failover, so a sentinel that was
// down or partitioned then never hears it — and since the old primary comes
// back as a replica and keeps answering PING, nothing else would ever tell it.
// So, now and then, it asks the node it believes is the primary for its role.
// A node that has become a replica names its upstream: if that is a node this
// sentinel monitors and it really reports itself a primary, adopt it.
// Anything else (an unmonitored upstream, an upstream that is not itself a
// master) changes nothing.
func (s *sentinel) reconcilePrimaryRole() {
	addr := s.MasterAddr()
	info, err := s.roleOf(addr)
	if err != nil || info.role == "master" {
		return
	}
	// The upstream as the node spells it, in this sentinel's own spelling of the nodes: it
	// said "primary.internal" and the sentinel was started with the address, and an exact
	// match found no node monitored, so a sentinel that had missed a failover never caught
	// up in a fleet that spells its nodes two ways.
	target := net.JoinHostPort(info.masterHost, info.masterPort)
	local, monitored := s.localNodeAddr(target)
	if monitored {
		target = local
	}
	s.mu.Lock()
	inFlight := s.failoverInFlight
	s.mu.Unlock()
	if !monitored || target == addr || inFlight {
		return
	}
	if tinfo, err := s.roleOf(target); err != nil || tinfo.role != "master" {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.primaryAddr != addr || s.failoverInFlight {
		return // something else moved while the network calls ran
	}
	log.Printf("sentinel(%s): %s now reports itself a replica of %s, which is a master — following it (a failover was missed)", s.name, addr, target)
	s.primaryAddr = target
	s.primaryAnsweredAddr = ""
	s.knownReplicas = withoutAddr(s.knownReplicas, target)
	if _, ok := s.monitored[addr]; ok {
		s.knownReplicas = append(s.knownReplicas, addr)
	}
	if s.oldPrimaryAddr == target {
		s.oldPrimaryAddr = ""
	}
	s.sdown, s.odown = false, false
	s.consecutiveFailures = 0
	s.persistBestEffortLocked()
}

func (s *sentinel) roleOf(addr string) (replicationInfo, error) {
	c, err := s.dialRESP(addr)
	if err != nil {
		return replicationInfo{}, err
	}
	defer func() { _ = c.Close() }()
	return c.Info()
}

// pollOldPrimary checks whether a previously-demoted primary has come back
// and, if it still believes it's the primary, redirects it at the current
// converged primary — closing the "stale primary still accepting writes"
// gap. Any sentinel that reaches it does this, not just the failover's
// original leader.
func (s *sentinel) pollOldPrimary() {
	oldAddr, currentPrimary := s.snapshotForOldPrimaryPoll()
	if oldAddr == "" {
		return
	}
	if oldAddr == currentPrimary {
		// Nothing to demote: the node being tracked is the sitting primary
		// (a stale or confused record). REPLICAOF to its own address would
		// have it replicate from itself.
		s.clearOldPrimaryIfUnchanged(oldAddr, currentPrimary)
		return
	}
	c, err := s.dialRESP(oldAddr)
	if err != nil {
		return // still down, or unreachable — nothing to do yet, try again next tick
	}
	defer func() { _ = c.Close() }()

	info, err := c.Info()
	if err != nil {
		return
	}
	if info.role == "master" {
		// Only point it at a primary that is up and in charge. The old primary may
		// hold the only live copy of the data, and sending it to follow a node
		// that is down (or is not a master) would leave it nothing to serve.
		if pinfo, err := s.roleOf(currentPrimary); err != nil || pinfo.role != "master" {
			return // try again next tick, with oldPrimaryAddr still recorded
		}
		// What reconcileReplicas requires before it demotes a node that answers as a
		// master: that this sentinel is not behind. One that sees both nodes and none of
		// its peers cannot tell the old primary that came back from the fleet's primary
		// after a second failover, and would send REPLICAOF to the real one, discarding
		// its writes.
		// Not at every tick once it has been refused: asking each peer for its state costs the
		// monitor loop a fixed 2 s when they cannot be heard, every tick, and every sentinel
		// does it to every other, with a line of log each time.
		if s.oldPrimaryBackingOff(oldAddr, currentPrimary) {
			return
		}
		adopted, answered := s.resyncFromPeersViews(context.Background())
		if adopted {
			return // a failover this sentinel had missed; the next tick judges from the new view
		}
		if !s.quorumSeesNothingNewer(answered) {
			s.mu.Lock()
			s.oldPrimaryRefusedAt, s.oldPrimaryRefusedFor = time.Now(), [2]string{oldAddr, currentPrimary}
			s.mu.Unlock()
			log.Printf("sentinel(%s): rejoined old primary %s answers as a master, but fewer than a quorum of sentinels (%d) could be reached, or one is ahead of this one — not demoting it (asking again in %s)", s.name, oldAddr, s.quorum, oldPrimaryRetryAfter)
			return
		}
		// The calls above took network time, during which a failover may have
		// moved the primary. REPLICAOF must name the primary as it is now, not as
		// it was when this poll began.
		if nowOld, nowPrimary := s.snapshotForOldPrimaryPoll(); nowOld != oldAddr || nowPrimary != currentPrimary {
			return // next tick starts again from the current view
		}
		if host, port, err := net.SplitHostPort(currentPrimary); err == nil {
			if err := c.ReplicaOf(host, port); err != nil {
				log.Printf("sentinel(%s): demoting rejoined old primary %s failed: %v", s.name, oldAddr, err)
				return
			}
			log.Printf("sentinel(%s): demoted rejoined old primary %s to replicate from %s", s.name, oldAddr, currentPrimary)
		}
	}

	s.clearOldPrimaryIfUnchanged(oldAddr, currentPrimary)
}

// oldPrimaryBackingOff reports whether pollOldPrimary declined, less than oldPrimaryRetryAfter ago, to
// demote old while current was the primary. After a failover, or with another old primary rejoining,
// the pair is a different one and the wait of the last does not apply: a stale writable master lived
// that much longer.
func (s *sentinel) oldPrimaryBackingOff(old, current string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.oldPrimaryRefusedFor == [2]string{old, current} && time.Since(s.oldPrimaryRefusedAt) < oldPrimaryRetryAfter
}

// oldPrimaryRetryAfter is how long pollOldPrimary waits, after declining to demote a rejoined
// old primary for want of a quorum, before asking the peers again.
const oldPrimaryRetryAfter = 10 * time.Second

// clearOldPrimaryIfUnchanged forgets oldAddr as a pending demotion, but only if
// the sentinel's view is still the one the poll was made against. Clearing it
// unconditionally lost a demotion that a failover during the poll had recorded
// for another node.
func (s *sentinel) clearOldPrimaryIfUnchanged(oldAddr, primaryAtStart string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.oldPrimaryAddr != oldAddr || s.primaryAddr != primaryAtStart {
		return
	}
	s.oldPrimaryAddr = ""
	s.persistBestEffortLocked()
}

func (s *sentinel) snapshotForOldPrimaryPoll() (oldAddr, currentPrimary string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.oldPrimaryAddr, s.primaryAddr
}

func (s *sentinel) pingAddr(addr string) error {
	c, err := s.dialRESP(addr)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	return c.Ping()
}

// recordPingFailure bumps the local failure streak and transitions to
// SDOWN — this sentinel's own opinion — once it reaches downAfter.
func (s *sentinel) recordPingFailure(addr string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.consecutiveFailures++
	if s.consecutiveFailures == 1 {
		s.failingSince = time.Now()
	}
	if s.consecutiveFailures >= s.downAfter && !s.sdown {
		s.sdown = true
		log.Printf("sentinel(%s): %s appears down (%d consecutive failed pings)", s.name, addr, s.consecutiveFailures)
	}
}

// notePrimaryAnswered records that this sentinel has seen addr, the primary it
// monitors, answer. Until it has, the start of a failing streak is only where
// this process began looking, not when the primary died (see
// candidateWindowLocked).
func (s *sentinel) notePrimaryAnswered(addr string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.primaryAddr == addr {
		s.primaryAnsweredAddr = addr
		now := time.Now()
		s.lastAnswered, s.lastAnsweredAddr = now, addr
		if now.Sub(s.lastAnsweredSave) >= lastAnsweredSaveEvery {
			s.lastAnsweredSave = now
			s.persistBestEffortLocked()
		}
	}
}

// lastAnsweredSaveEvery is how often, while the primary answers, the time it last
// did is written to the state file.
const lastAnsweredSaveEvery = time.Minute

// recordPrimaryMisconfigured handles a primary that is reachable but refuses this
// sentinel (see isNodeMisconfigured). It is evidence of life, so any SDOWN/ODOWN
// view is dropped as for a successful ping; but it is not a healthy answer, so the
// role reconciliation that follows one is not run (it would dial with the same
// credentials and fail), and it does not end the streak of dead pings, only
// pauses it. A front end whose backends alternate between refusing and not
// answering never reached SDOWN when each refusal zeroed the count.
// The condition is logged when it starts, not on every tick.
func (s *sentinel) recordPrimaryMisconfigured(addr string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.misconfigured {
		s.misconfigured = true
		log.Printf("sentinel(%s): ALERT: %s is reachable but refuses this sentinel (%v) — not treating it as down; check its certificate, password or ACL user against --monitor-password, --monitor-username and the --monitor-tls-* flags", s.name, addr, err)
	}
	s.sdown, s.odown = false, false
	s.resetElectionBackoffLocked()
}

// recordPingSuccess resets the failure streak and abandons any in-progress
// SDOWN/ODOWN/election view — the primary answered, so whatever this
// sentinel (or its peers) believed a moment ago no longer applies. A stray
// vote already cast for an old epoch elsewhere is harmless (see the design
// doc's Known Gaps on unpersisted vote state).
func (s *sentinel) recordPingSuccess() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sdown || s.odown || s.failoverInFlight {
		log.Printf("sentinel(%s): primary recovered, clearing SDOWN/ODOWN", s.name)
	}
	if s.misconfigured {
		log.Printf("sentinel(%s): primary accepts this sentinel's credentials again", s.name)
		s.misconfigured = false
	}
	s.consecutiveFailures = 0
	s.sdown, s.odown, s.failoverInFlight = false, false, false
	s.resetElectionBackoffLocked()
}

func (s *sentinel) isSDown() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sdown
}

// checkODOWN asks every peer for its own opinion of the monitored primary
// and transitions this sentinel to ODOWN if at least quorum sentinels
// (including this one) agree it's down. Reports whether ODOWN was reached.
// An unreachable peer counts as neither a down nor an up vote — the same
// treatment real Sentinel gives a peer it can't currently reach.
func (s *sentinel) checkODOWN(ctx context.Context) bool {
	addr, peers := s.snapshotForODOWNCheck()

	downCount := 1 // this sentinel's own SDOWN — the caller only reaches here when s.sdown is already true
	// Opinions are counted by the voter's id, not by the address that answered, as
	// votes are (see runElection): two addresses can reach one sentinel, or reach
	// this one, and neither may count twice. The id comes in
	// a response header, so no sentinel needs to be upgraded for it; one that does not
	// send it is counted by its address, as before.
	//
	// The id is the peer's own word, so a peer can answer under another's. An id is counted as
	// down if any answer under it said so, and not by whichever answered first: that let a peer
	// that used an honest sentinel's id, saying "up", keep that sentinel's "down" out of the
	// count and with it ODOWN. It cannot add a vote this way: the
	// most it gets for an id is the one it could have cast under its own.
	downUnder := map[string]bool{}
	for _, peerAddr := range peers {
		client, err := s.dialPeer(peerAddr)
		if err != nil {
			continue
		}
		reqCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		var header metadata.MD
		resp, err := client.IsMasterDownByAddr(reqCtx, &kryptonkvsentinelv1.IsMasterDownByAddrRequest{MonitorName: s.name, Addr: addr}, grpc.Header(&header))
		cancel()
		if err != nil {
			continue
		}
		voter := voterOf(header, peerAddr)
		if voter == s.selfID {
			continue
		}
		if resp.GetDown() {
			downUnder[voter] = true
		}
	}
	downCount += len(downUnder)

	reached := downCount >= s.quorum
	s.mu.Lock()
	newlyDown := reached && !s.odown
	// Peers may have recovered since the last look, so agreement is
	// re-evaluated each time rather than only ever set.
	s.odown = reached
	s.mu.Unlock()
	if newlyDown {
		log.Printf("sentinel(%s): ODOWN reached for %s (%d/%d)", s.name, addr, downCount, s.quorum)
	}
	return reached
}

func (s *sentinel) snapshotForODOWNCheck() (addr string, peers []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.primaryAddr, append([]string(nil), s.peers...)
}
