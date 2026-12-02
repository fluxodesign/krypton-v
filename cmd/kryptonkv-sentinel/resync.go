package main

import (
	"context"
	"log"
	"slices"
	"sync"
	"time"

	kryptonkvsentinelv1 "github.com/fluxodesign/krypton-v/gen/kryptonkv-sentinel/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
)

// An Announce is sent once, at the moment a failover completes, to whichever
// peers are reachable then. A sentinel that was down or partitioned at that
// moment — or that restarted with no state file — never hears it, and because
// the demoted old primary comes back as a replica and keeps answering PING,
// nothing else would tell it. So sentinels also ask each other: on the first
// tick after start and every resyncEveryTicks after, a sentinel fetches each
// peer's GetState and adopts the newest completed failover any of them reports
// (see resyncFromPeers). Observation of the primary's own role
// (reconcilePrimaryRole) stays as a second line, for when no peer is reachable.

const (
	// resyncEveryTicks is how often (in ticks) main has a sentinel resync from
	// its peers. The first tick always does.
	resyncEveryTicks = 10
	// resyncPeerTimeout bounds each peer's answer; peers are asked in parallel.
	resyncPeerTimeout = 2 * time.Second
	// maxSpellingLookups bounds how many of a peer's node addresses are matched to
	// this sentinel's own spelling of them (see localNodeAddr).
	maxSpellingLookups = 32
	// spellingBudget bounds the time one view may spend on those lookups in all:
	// each is bounded alone (2 s), and 32 of them from a slow resolver were minutes.
	spellingBudget = 3 * time.Second
)

// snapshotState returns this sentinel's converged view for GetState.
func (s *sentinel) snapshotState() (adoptedEpoch, configEpoch int64, primary string, replicas []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.adoptedEpoch, s.configEpoch, s.primaryAddr, append([]string(nil), s.knownReplicas...)
}

// snapshotPending returns a copy of the promotion this sentinel has begun and not
// recorded as done, nil if there is none.
func (s *sentinel) snapshotPending() *pendingPromotion {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pending == nil {
		return nil
	}
	p := *s.pending
	return &p
}

// peerView is one peer's answer to GetState.
type peerView struct {
	peer string
	// voter is the id the peer answered under (voterOf): the peer's own word, so two views
	// under one id may be one sentinel reached by two addresses, or one peer using another's
	// id. Empty in a view not made by fetchPeerViews; see voterKey.
	voter        string
	adoptedEpoch int64
	configEpoch  int64
	primary      string
	replicas     []string
	// pending is the promotion the peer has begun and not recorded, nil if none.
	pending *pendingPromotion
}

// voterKey is what the view's sender counts as in a quorum: the id it gave, or its address.
func (v peerView) voterKey() string {
	if v.voter != "" {
		return v.voter
	}
	return "addr:" + v.peer
}

// maybeResyncFromPeers runs resyncFromPeers on the first tick and every
// resyncEvery-th after it (never when resyncEvery is 0).
func (s *sentinel) maybeResyncFromPeers(ctx context.Context) {
	s.mu.Lock()
	s.resyncTicks++
	due := s.resyncEvery > 0 && (s.resyncTicks-1)%s.resyncEvery == 0 && len(s.peers) > 0
	s.mu.Unlock()
	if due {
		s.resyncFromPeers(ctx)
	}
}

// fetchPeerViews asks every peer for its state, in parallel, and returns the
// answers of those that gave one.
func (s *sentinel) fetchPeerViews(ctx context.Context) []peerView {
	s.mu.Lock()
	peers := append([]string(nil), s.peers...)
	s.mu.Unlock()

	var (
		mu    sync.Mutex
		views []peerView
		wg    sync.WaitGroup
	)
	for _, peerAddr := range peers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			client, err := s.dialPeer(peerAddr)
			if err != nil {
				return
			}
			reqCtx, cancel := context.WithTimeout(ctx, resyncPeerTimeout)
			defer cancel()
			var header metadata.MD
			resp, err := client.GetState(reqCtx, &kryptonkvsentinelv1.GetStateRequest{MonitorName: s.name}, grpc.Header(&header))
			if err != nil {
				return
			}
			mu.Lock()
			defer mu.Unlock()
			// An address that reaches this sentinel itself is no other sentinel's word. Two
			// views under one id, though, are all kept: they count as one voice in a quorum
			// (quorumSeesNothingNewer counts distinct ids; R11-L14), but dropping the second
			// let a peer that used another's id hide that sentinel's answer, a newer failover
			// with it.
			voter := voterOf(header, peerAddr)
			if voter == s.selfID {
				return
			}
			v := peerView{
				peer:         peerAddr,
				voter:        voter,
				adoptedEpoch: resp.GetAdoptedEpoch(),
				configEpoch:  resp.GetConfigEpoch(),
				primary:      resp.GetPrimaryAddr(),
				replicas:     resp.GetReplicaAddrs(),
			}
			if resp.GetPendingEpoch() > 0 {
				v.pending = &pendingPromotion{Epoch: resp.GetPendingEpoch(), OldPrimary: resp.GetPendingOldPrimary(), Candidate: resp.GetPendingCandidate()}
			}
			views = append(views, v)
		}()
	}
	wg.Wait()
	return views
}

// resyncFromPeers asks every peer for its state and adopts the one reporting
// the newest completed failover, if that is newer than this sentinel's own.
// Reports whether it adopted anything.
func (s *sentinel) resyncFromPeers(ctx context.Context) bool {
	adopted, _ := s.resyncFromPeersViews(ctx)
	return adopted
}

// resyncFromPeersViews is resyncFromPeers that also returns what the peers that
// answered said, for a caller that needs to know how much of the fleet it heard
// from and not only whether anything was newer.
func (s *sentinel) resyncFromPeersViews(ctx context.Context) (adopted bool, answered []peerView) {
	views := s.fetchPeerViews(ctx)
	answered = append([]peerView(nil), views...)

	// Newest first: a peer with a bad claim must not hide a good one behind it.
	// (Ties keep the first seen; equal epochs mean the same failover.)
	for len(views) > 0 {
		best := 0
		for i, v := range views {
			if v.adoptedEpoch > views[best].adoptedEpoch {
				best = i
			}
		}
		v := views[best]
		views = append(views[:best], views[best+1:]...)
		if s.adoptPeerView(v, answered) {
			return true, answered
		}
	}
	return false, answered
}

// quorumSeesNothingNewer reports whether the peers in answered, with this
// sentinel, make a quorum, and none of them has a failover, or an election, this
// sentinel has not caught up with. It is what must hold before a node that
// answers as a master is demoted: a sentinel cut off from
// its peers sees no newer failover only because it can hear nothing, and would
// otherwise discard the writes of the replica they have just promoted.
func (s *sentinel) quorumSeesNothingNewer(answered []peerView) bool {
	s.mu.Lock()
	ownAdopted, ownConfig, quorum := s.adoptedEpoch, s.configEpoch, s.quorum
	// A sentinel that backed a candidate whose failover it has not heard adopted may
	// have missed the Announce: nothing newer is not what it sees, it is what it has
	// not heard. It holds off for as long as the vote counts (voteCooldown).
	votedForAFailoverNotYetAdopted := s.lastVoteCandidate != "" && s.lastVoteEpoch > s.adoptedEpoch &&
		(s.voteCooldown <= 0 || time.Since(s.lastVoteForOther) < s.voteCooldown)
	s.mu.Unlock()
	voters := map[string]struct{}{}
	for _, v := range answered {
		voters[v.voterKey()] = struct{}{}
	}
	if len(voters)+1 < quorum { // this sentinel counts as one, and each id once however many addresses
		return false
	}
	if votedForAFailoverNotYetAdopted {
		return false
	}
	for _, v := range answered {
		if v.adoptedEpoch > ownAdopted {
			return false
		}
		// A config epoch is the highest a peer has seen, elections that did not
		// complete included, and it is the peer's word: one that claimed a huge one
		// blocked demotion on every sentinel for as long as it kept saying so. A claim
		// further ahead than an Announce could be (validateEpoch) is not weighed.
		if v.configEpoch > ownConfig && v.configEpoch-ownConfig <= maxEpochJump {
			return false
		}
	}
	return true
}

// peersOutvote reports whether more distinct sentinels report the failover v does (the same adopted epoch,
// naming the same primary; v itself is one) than report the primary this sentinel has, at an older epoch. Each
// id counts once, however many addresses it is reached by, as in quorumSeesNothingNewer, and an id that appears
// on both sides counts on both. It is the test a view must pass to replace a primary this sentinel can still
// reach as a master: a failover that the sentinels completed is adopted by one that missed it, whose peers
// that took part say so and whose other peers have not heard of it yet, and one that a single peer made up
// meets every honest peer that has the real state and is not. A tie is a refusal, and so is a view that is
// all that was heard of when others answered with the old primary; a view that is the only answer is not
// outvoted by anything, as a failover this sentinel cannot check at all has to be adopted sooner or later.
func (s *sentinel) peersOutvote(v peerView, answered []peerView) bool {
	s.mu.Lock()
	current := s.primaryAddr
	s.mu.Unlock()
	local := func(addr string) string {
		if l, ok := s.localNodeAddr(addr); ok {
			return l
		}
		return addr
	}
	agree := map[string]struct{}{v.voterKey(): {}}
	dissent := map[string]struct{}{}
	for _, w := range answered {
		switch {
		case w.adoptedEpoch == v.adoptedEpoch && local(w.primary) == v.primary:
			agree[w.voterKey()] = struct{}{}
		case w.adoptedEpoch < v.adoptedEpoch && local(w.primary) == current:
			dissent[w.voterKey()] = struct{}{}
		}
	}
	return len(agree) > len(dissent)
}

// adoptPeerView adopts v as this sentinel's view if it describes a failover
// newer than the last one this sentinel knows of, naming a node it monitors that
// really is serving as a primary. Every field is peer-supplied, so it is
// checked like an Announce, plus the epoch must be strictly newer: an equal one
// is the same failover this sentinel already has. Reports whether it adopted.
//
// answered is what every peer that answered said, for the one case that needs more than one voice: the primary
// this sentinel has still answers as a master. A single peer's word is then not enough to replace it if the
// others contradict it (see peersOutvote); with answered nil, nothing contradicts v.
func (s *sentinel) adoptPeerView(v peerView, answered []peerView) bool {
	if validateNodeAddr(v.primary) != nil || v.adoptedEpoch <= 0 {
		return false
	}
	// A view that is not newer is refused before any name in it is looked up: the
	// lookups used to come first, so a stale view naming a hundred bogus replicas
	// cost a hundred of them.
	s.mu.Lock()
	staleOwnAdopted, staleOwnConfig := s.adoptedEpoch, s.configEpoch
	s.mu.Unlock()
	if v.adoptedEpoch <= staleOwnAdopted || validateEpoch(v.adoptedEpoch, staleOwnConfig) != nil {
		return false
	}
	// The peer's spellings of the nodes, in this sentinel's own.
	if local, ok := s.localNodeAddr(v.primary); ok {
		v.primary = local
	}
	// A name lookup each, so only so many: more entries than that cannot all be
	// nodes this sentinel monitors.
	lookups, started := 0, time.Now()
	for i, r := range v.replicas {
		if lookups++; lookups > maxSpellingLookups || time.Since(started) > spellingBudget {
			break
		}
		if validateNodeAddr(r) == nil {
			if local, ok := s.localNodeAddr(r); ok && local != r {
				v.replicas = slices.Clone(v.replicas)
				v.replicas[i] = local
			}
		}
	}
	s.mu.Lock()
	_, monitored := s.monitored[v.primary]
	ownAdopted, ownConfig := s.adoptedEpoch, s.configEpoch
	s.mu.Unlock()
	if !monitored || v.adoptedEpoch <= ownAdopted || validateEpoch(v.adoptedEpoch, ownConfig) != nil {
		return false
	}
	// A failover is only real if the node it made primary is one: this is the
	// same live check an Announce gets, and it is what stops a peer that is wrong
	// (or lying) from pointing this sentinel at a replica.
	if err := s.checkPrimaryRole(v.primary); err != nil {
		log.Printf("sentinel(%s): not adopting peer %s's view (primary %s, epoch %d): %v", s.name, v.peer, v.primary, v.adoptedEpoch, err)
		return false
	}
	// The push path (Announce) refuses to replace a primary that still answers role:master (R13-L6); the
	// pull path did not, and one peer's GetState naming another master at a newer epoch was adopted, after
	// which reconcileReplicas demoted the real primary and its writes were lost.
	// Unlike an Announce, a poll hears every peer: a sentinel that was cut off from the others, and still
	// sees the old primary as a master, must be able to catch up with a failover they did (the old primary is
	// then demoted as the failover's sentinel would have). So the view is adopted over a live master unless
	// the other sentinels contradict it: when no more of them report this failover than report the primary
	// this sentinel has, a single peer's word is not taken.
	if err := s.checkSittingPrimaryGone(v.primary, v.adoptedEpoch); err != nil && !s.peersOutvote(v, answered) {
		log.Printf("sentinel(%s): not adopting peer %s's view (primary %s, epoch %d): %v, and the other sentinels do not bear it out", s.name, v.peer, v.primary, v.adoptedEpoch, err)
		return false
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if v.adoptedEpoch <= s.adoptedEpoch {
		return false // adopted something at least as new while the check ran
	}
	previous := s.primaryAddr
	log.Printf("sentinel(%s): peer %s reports a newer failover (epoch %d, primary %s); this sentinel had epoch %d, primary %s — adopting", s.name, v.peer, v.adoptedEpoch, v.primary, s.adoptedEpoch, previous)

	if !s.advanceEpochLocked(v.adoptedEpoch) {
		log.Printf("sentinel(%s): not adopting peer %s's view (epoch %d): further ahead of epoch %d than this sentinel will move at once", s.name, v.peer, v.adoptedEpoch, s.configEpoch)
		return false
	}
	s.adoptedEpoch = v.adoptedEpoch
	if v.configEpoch > s.configEpoch && validateEpoch(v.configEpoch, s.configEpoch) == nil {
		s.advanceEpochLocked(v.configEpoch) // never behind the fleet's elections, so ours are not refused as stale; skipped if too far
	}
	s.primaryAddr = v.primary
	s.primaryAnsweredAddr = ""
	replicas := make([]string, 0, len(v.replicas))
	for _, r := range v.replicas {
		if _, ok := s.monitored[r]; ok && r != v.primary {
			replicas = append(replicas, r)
		}
	}
	// Kept: a replica this sentinel monitored that the peer did not list (peers' configurations
	// can differ), and the primary it replaces, as commitFailover and applyAnnounce keep it: out
	// of the list it is no promotion candidate, and reconcileReplicas does not re-point it once
	// oldPrimaryAddr is cleared.
	for _, r := range s.knownReplicas {
		if r != v.primary && !slices.Contains(replicas, r) {
			replicas = append(replicas, r)
		}
	}
	replicas = s.withDemotedLocked(replicas, previous, v.primary)
	s.knownReplicas = replicas
	// What this sentinel took to be the primary may still be one: have it
	// demoted when it is seen, as the sentinel that ran the failover would.
	if _, ok := s.monitored[previous]; ok && previous != v.primary {
		s.oldPrimaryAddr = previous
	} else if s.oldPrimaryAddr == v.primary {
		s.oldPrimaryAddr = ""
	}
	s.sdown, s.odown, s.failoverInFlight = false, false, false
	s.consecutiveFailures = 0
	s.resetElectionBackoffLocked()
	s.persistBestEffortLocked()
	return true
}
