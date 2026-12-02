package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/fluxodesign/krypton-v/internal/filecheck"
)

// What a sentinel must not forget across a restart:
//
//   - the votes it has granted — a sentinel that restarts and forgets it voted
//     for A in epoch 7 can vote for B in epoch 7 as well, and both can win;
//   - the epochs it has seen and the failovers it has adopted, so a stale
//     candidate cannot collect votes for old epochs again;
//   - who the primary is now. Without it a restarted sentinel goes back to the
//     --monitor-addr it was started with, which after a failover is the
//     demoted old primary: it would report the wrong primary to applications
//     (GetMasterAddr) and, being unable to tell, could later promote over the
//     real one;
//   - a promotion it had begun. REPLICAOF NO ONE cannot be undone, and the write
//     that records its result can be lost to a crash right after it, which would
//     leave a promoted node nobody remembers promoting (see pendingPromotion);
//   - a vote holdoff still running, and the epochs it was asked about meanwhile
//     (see voteHoldoffUntil). The holdoff starts when no state file is found,
//     and the first thing main does is write one: a sentinel restarted inside
//     the holdoff found that file, and voted at once in the very epochs the
//     holdoff was there to keep it out of.
//
// The state is one small JSON file, rewritten atomically (temp file, fsync,
// rename, directory fsync) on every change, and a vote is made durable before
// it is granted.

const (
	stateFileVersion = 1
	// stateFileOff is the --state-file value that turns persistence off.
	stateFileOff = "off"
)

// sentinelState is the on-disk form of the parts of *sentinel that must survive
// a restart. Health opinions (SDOWN/ODOWN) and election backoff are deliberately
// not saved: they are re-derived from fresh pings within a few ticks.
type sentinelState struct {
	Version        int              `json:"version"`
	Monitor        string           `json:"monitor_name"`
	ConfigEpoch    int64            `json:"config_epoch"`
	AdoptedEpoch   int64            `json:"adopted_epoch"`
	VotedFor       map[int64]string `json:"voted_for"`
	PrimaryAddr    string           `json:"primary_addr"`
	OldPrimaryAddr string           `json:"old_primary_addr,omitempty"`
	KnownReplicas  []string         `json:"known_replicas"`
	// Pending is a promotion begun and not yet recorded as the new primary.
	Pending *pendingPromotion `json:"pending_promotion,omitempty"`
	// PrimaryLastAnswered is when PrimaryLastAnsweredAddr was last seen answering
	// (see sentinel.lastAnswered).
	PrimaryLastAnswered     time.Time `json:"primary_last_answered,omitzero"`
	PrimaryLastAnsweredAddr string    `json:"primary_last_answered_addr,omitempty"`
	// VoteHoldoffUntil is saved only while the holdoff is running;
	// HoldoffEpochFloor outlasts it (see voteHoldoffUntil, holdoffEpochFloor).
	VoteHoldoffUntil  time.Time `json:"vote_holdoff_until,omitzero"`
	HoldoffEpochFloor int64     `json:"holdoff_epoch_floor,omitempty"`
	// The last vote given to another candidate, which keeps this sentinel out of
	// elections, and from backing a different candidate at a newer epoch, for
	// --failover-cooldown (see handleVoteRequest). Saved so that a restart in the
	// middle of a failover does not reopen it.
	LastVoteAt        time.Time `json:"last_vote_at,omitzero"`
	LastVoteCandidate string    `json:"last_vote_candidate,omitempty"`
	LastVoteEpoch     int64     `json:"last_vote_epoch,omitempty"`
}

// pendingPromotion is written, and made durable, before a candidate is sent
// REPLICAOF NO ONE. If the sentinel dies after the node has been promoted but
// before the new primary is recorded, the next start finds this, asks the
// candidate what it is now, and either finishes the failover or drops the
// record (see resolvePendingPromotion). Without it that failover was lost until
// another election: the promoted node is not a replica, so it is never picked
// again, and the old primary being down means nothing else would look.
type pendingPromotion struct {
	Epoch      int64  `json:"epoch"`
	OldPrimary string `json:"old_primary"`
	Candidate  string `json:"candidate"`
}

var unsafeStateNameChars = regexp.MustCompile(`[^A-Za-z0-9._-]`)

// defaultStateFile names the state file for a monitored set, in the working
// directory, with the monitor name made filename-safe.
func defaultStateFile(monitorName string) string {
	return "kryptonkv-sentinel-" + unsafeStateNameChars.ReplaceAllString(monitorName, "_") + ".state"
}

// resolveStatePath turns the --state-file value into the path the sentinel
// uses: "" is the default name, "off" is no file (returned as ""), and anything
// else is the given path. It is made absolute, so that what the log reports and
// what a backup or a container volume has to cover do not depend on the
// directory the process happened to be started from; a relative default used to
// land in an ephemeral working directory, quietly turning persistence into
// nothing.
//
// Symbolic links are followed too, once, here, and the result is what the lock, the
// read, the write and the cleanup all use. The atomic write renames a temporary file
// over the state file, and rename replaces a symbolic link and not its target: with a
// state file that was a link to a file on a persistent volume, the first write turned
// the link into a regular file in the link's own (typically ephemeral) directory, the
// target kept its old votes, and the lock was on the target's name.
func resolveStatePath(flagValue, monitorName string) (string, error) {
	switch flagValue {
	case stateFileOff:
		return "", nil
	case "":
		flagValue = defaultStateFile(monitorName)
	}
	// Made absolute without cleaning it: filepath.Abs collapses a "..", lexically, before any link in
	// front of it is resolved, and "/a/link/../state" is the parent of where the link points, not
	// "/a/state".
	abs := flagValue
	switch {
	case filepath.IsAbs(abs):
	case runtime.GOOS == "windows" && (filepath.VolumeName(abs) != "" || os.IsPathSeparator(abs[0])):
		// A rooted path with no drive (\state) or a drive with no root (C:state) is not absolute on
		// Windows, and joining it to the working directory is wrong for both: left to filepath.Abs, which
		// knows them (a ".." after a link is rare there).
		var err error
		if abs, err = filepath.Abs(abs); err != nil {
			return "", fmt.Errorf("resolving --state-file %q: %w", flagValue, err)
		}
	default:
		wd, err := os.Getwd()
		if err != nil {
			return "", fmt.Errorf("resolving --state-file %q: %w", flagValue, err)
		}
		abs = wd + string(os.PathSeparator) + abs
	}
	realPath, err := followSymlinks(abs)
	if err != nil {
		return "", fmt.Errorf("resolving --state-file %q: %w", flagValue, err)
	}
	return realPath, nil
}

// maxSymlinkHops bounds the links followed to the state file, so that a loop is an error and
// not an endless walk.
const maxSymlinkHops = 16

// followSymlinks is path with every symbolic link in it resolved: the file itself, hop by hop,
// even when what the last one points at does not exist yet (a state file that is to be created
// on a volume, through a link to it), and then the directory it is in. Unlike
// filepath.EvalSymlinks it does not need the file to exist.
//
// A relative link is read against the directory the link is PHYSICALLY in, with the links in that
// directory's own path resolved first: the operating system resolves the ".." of a target against
// the real directory, and joining it to the lexical one named a different file whenever a directory
// on the way was itself a link (/var/lib/app -> /mnt/vol/app, with state -> ../persistent/state
// inside it), so the sentinel locked, read and wrote a file the link did not name.
// An error other than "does not exist" is returned: treating "permission denied" as "not a link"
// left the path unresolved, and the lock and the data free to disagree.
func followSymlinks(path string) (string, error) {
	for hops := 0; ; hops++ {
		info, err := os.Lstat(path)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				break // missing: this is the file, to be created
			}
			return "", err
		}
		if info.Mode()&os.ModeSymlink == 0 {
			break
		}
		if hops == maxSymlinkHops {
			return "", fmt.Errorf("%s is a chain of more than %d symbolic links", path, maxSymlinkHops)
		}
		target, err := os.Readlink(path)
		if err != nil {
			return "", err
		}
		if !filepath.IsAbs(target) {
			linkDir, _ := filepath.Split(path) // not filepath.Dir, which cleans: see resolveStatePath
			dir, err := resolveDir(linkDir)
			if err != nil {
				return "", err
			}
			target = dir + string(os.PathSeparator) + target
		}
		path = target // not cleaned: the operating system resolves its ".." against the real directory
	}
	dirPart, base := filepath.Split(path)
	if base == "" || base == "." || base == ".." {
		return "", fmt.Errorf("%s does not name a file", path)
	}
	dir, err := resolveDir(dirPart)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, base), nil
}

// resolveDir is dir with its symbolic links resolved. A directory that does not exist is returned
// as it is: there is nothing to resolve, and the first write will say so. Any other error is the
// caller's.
func resolveDir(dir string) (string, error) {
	realPath, err := filepath.EvalSymlinks(dir)
	if err == nil {
		return realPath, nil
	}
	if errors.Is(err, fs.ErrNotExist) {
		return dir, nil
	}
	return "", err
}

// encodeStateLocked snapshots the current state for writeState and numbers the
// snapshot. It returns nil data when persistence is off. The caller holds s.mu.
func (s *sentinel) encodeStateLocked() (data []byte, seq uint64, err error) {
	if s.statePath == "" {
		return nil, 0, nil
	}
	st := sentinelState{
		Version:        stateFileVersion,
		Monitor:        s.name,
		ConfigEpoch:    s.configEpoch,
		AdoptedEpoch:   s.adoptedEpoch,
		VotedFor:       s.votedFor,
		PrimaryAddr:    s.primaryAddr,
		OldPrimaryAddr: s.oldPrimaryAddr,
		KnownReplicas:  s.knownReplicas,
		Pending:        s.pending,

		PrimaryLastAnswered:     s.lastAnswered,
		PrimaryLastAnsweredAddr: s.lastAnsweredAddr,

		HoldoffEpochFloor: s.holdoffEpochFloor,

		LastVoteAt:        s.lastVoteForOther,
		LastVoteCandidate: s.lastVoteCandidate,
		LastVoteEpoch:     s.lastVoteEpoch,
	}
	if s.inVoteHoldoffLocked() {
		st.VoteHoldoffUntil = s.voteHoldoffUntil
	}
	data, err = json.Marshal(st)
	if err != nil {
		return nil, 0, fmt.Errorf("encoding sentinel state: %w", err)
	}
	s.stateSeq++
	return data, s.stateSeq, nil
}

// writeState writes a snapshot from encodeStateLocked to s.statePath. It does
// not need s.mu, so a caller can release it first and keep the fsync out of
// the way of everything else. A snapshot older than one already on disk is
// skipped: the newer one holds everything the older did.
func (s *sentinel) writeState(data []byte, seq uint64) error {
	if data == nil {
		return nil
	}
	s.persistMu.Lock()
	defer s.persistMu.Unlock()
	if seq < s.persistedSeq {
		return nil
	}
	if err := writeFileAtomic(s.statePath, data, 0o600); err != nil {
		return fmt.Errorf("saving sentinel state to %s: %w", s.statePath, err)
	}
	s.persistedSeq = seq
	return nil
}

// persistLocked writes the current state to s.statePath, a no-op when
// persistence is off. The caller holds s.mu. A failure is returned, not logged
// away, because the caller decides what it means (a vote that is not durable
// must not be granted).
func (s *sentinel) persistLocked() error {
	data, seq, err := s.encodeStateLocked()
	if err != nil {
		return err
	}
	return s.writeState(data, seq)
}

// persistBestEffortLocked is persistLocked for changes that are already true in
// memory and safe to keep running on if the disk write fails: it logs instead
// of returning. The caller holds s.mu.
func (s *sentinel) persistBestEffortLocked() {
	if err := s.persistLocked(); err != nil {
		log.Printf("sentinel(%s): WARNING: %v — a restart now would forget this change", s.name, err)
	}
}

// loadStateFound is loadState that also reports whether a saved state was there
// to load. A sentinel that finds none cannot tell a first start from a lost
// volume, and in the second case it has forgotten votes it gave; main holds it
// out of votes and elections for a while (see --vote-holdoff).
func (s *sentinel) loadStateFound() (found bool, err error) {
	if s.statePath == "" {
		return false, nil
	}
	data, err := os.ReadFile(s.statePath)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("reading sentinel state %s: %w", s.statePath, err)
	}
	return true, s.applyState(data)
}

// maxStateEpoch is the largest epoch a saved state may hold. No fleet gets near it by
// electing: a thousand elections a second for a century is under 2^42. What the cap
// is for is the two bits it leaves, so that the increment that starts an election and
// the floor plus one (election.go) cannot wrap to a negative epoch that every peer
// refuses, which a value near the top of an int64 in the file used to do.
const maxStateEpoch int64 = 1 << 62

// validStateEpoch reports whether e is an epoch a saved state may hold.
func validStateEpoch(e int64) bool { return e >= 0 && e <= maxStateEpoch }

// applyState validates a saved state and installs it.
func (s *sentinel) applyState(data []byte) error {
	var st sentinelState
	if err := json.Unmarshal(data, &st); err != nil {
		return fmt.Errorf("sentinel state %s is corrupt: %w", s.statePath, err)
	}
	if st.Version != stateFileVersion {
		return fmt.Errorf("sentinel state %s has version %d, this build reads version %d", s.statePath, st.Version, stateFileVersion)
	}
	if st.Monitor != s.name {
		return fmt.Errorf("sentinel state %s belongs to monitor %q, not %q", s.statePath, st.Monitor, s.name)
	}
	if !validStateEpoch(st.ConfigEpoch) || !validStateEpoch(st.AdoptedEpoch) || !validStateEpoch(st.HoldoffEpochFloor) || !validStateEpoch(st.LastVoteEpoch) {
		return fmt.Errorf("sentinel state %s has an epoch that is negative or above %d", s.statePath, maxStateEpoch)
	}
	if _, ok := s.monitored[st.PrimaryAddr]; !ok {
		return fmt.Errorf("sentinel state %s names %q as the primary, which this sentinel is not configured to monitor (add it to --monitor-addr/--monitor-replicas, or remove the state file to start from the configuration)", s.statePath, st.PrimaryAddr)
	}
	// Each address once, in the order the file has them: a node listed twice was probed and
	// re-pointed twice, and a re-encode kept both. The primary is
	// in have from the start, so it is never one of its own replicas.
	have := map[string]bool{st.PrimaryAddr: true}
	replicas := make([]string, 0, len(st.KnownReplicas))
	for _, r := range st.KnownReplicas {
		if _, ok := s.monitored[r]; ok && !have[r] {
			have[r] = true
			replicas = append(replicas, r)
		}
	}
	// A replica added to --monitor-replicas since the state was saved is not in
	// it, and would otherwise never be promoted or re-pointed:
	// s.knownReplicas still holds the configured list at this point.
	s.mu.Lock()
	configured := append([]string(nil), s.knownReplicas...)
	s.mu.Unlock()
	for _, r := range configured {
		if !have[r] {
			have[r] = true
			replicas = append(replicas, r)
			log.Printf("sentinel(%s): %s is in --monitor-replicas but not in the saved state; adding it to the replicas this sentinel manages", s.name, r)
		}
	}
	oldPrimary := st.OldPrimaryAddr
	if _, ok := s.monitored[oldPrimary]; !ok || oldPrimary == st.PrimaryAddr {
		oldPrimary = ""
	}
	votes := make(map[int64]string, len(st.VotedFor))
	for e, c := range st.VotedFor {
		if !validStateEpoch(e) || c == "" || len(c) > maxCandidateIDLen {
			return fmt.Errorf("sentinel state %s has an invalid vote (epoch %d)", s.statePath, e)
		}
		votes[e] = c
	}

	if len(st.LastVoteCandidate) > maxCandidateIDLen {
		return fmt.Errorf("sentinel state %s has an invalid last vote", s.statePath)
	}
	// A time ahead of the clock (it was set back, or the file edited) would hold the
	// cooldown for longer than --failover-cooldown; it counts from now at the latest.
	lastVoteAt := st.LastVoteAt
	if now := time.Now(); lastVoteAt.After(now) {
		lastVoteAt = now
	}

	var pending *pendingPromotion
	if p := st.Pending; p != nil {
		_, candOK := s.monitored[p.Candidate]
		_, oldOK := s.monitored[p.OldPrimary]
		if candOK && oldOK && p.Candidate != p.OldPrimary && p.Epoch > 0 && validStateEpoch(p.Epoch) {
			pending = &pendingPromotion{Epoch: p.Epoch, OldPrimary: p.OldPrimary, Candidate: p.Candidate}
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.pending = pending
	s.configEpoch = max(st.ConfigEpoch, st.AdoptedEpoch)
	s.adoptedEpoch = st.AdoptedEpoch
	s.votedFor = votes
	s.primaryAddr = st.PrimaryAddr
	s.oldPrimaryAddr = oldPrimary
	s.knownReplicas = replicas
	// main bounds a restored deadline by --vote-holdoff (see restoreVoteHoldoff).
	s.voteHoldoffUntil = st.VoteHoldoffUntil
	s.holdoffEpochFloor = st.HoldoffEpochFloor
	s.lastVoteForOther, s.lastVoteCandidate, s.lastVoteEpoch = lastVoteAt, st.LastVoteCandidate, st.LastVoteEpoch
	// A time ahead of the clock is no later than now.
	if st.PrimaryLastAnsweredAddr == st.PrimaryAddr && !st.PrimaryLastAnswered.IsZero() {
		s.lastAnswered, s.lastAnsweredAddr = st.PrimaryLastAnswered, st.PrimaryLastAnsweredAddr
		if now := time.Now(); s.lastAnswered.After(now) {
			s.lastAnswered = now
		}
	}
	return nil
}

// removeStaleStateTemps removes the "<state>.tmp-*" files a crash between the temp file's
// creation and its rename left beside the state file, one per crash, each holding the votes
// of the moment. Called once the state lock is held, so that none
// of them belongs to a write that is under way. Returns how many it removed.
func removeStaleStateTemps(statePath string) int {
	// A directory listing and a prefix, not filepath.Glob: a state path with a [, * or ?
	// in it is a pattern there, and the cleanup silently did nothing.
	dir, base := filepath.Split(statePath)
	entries, err := os.ReadDir(filepath.Clean(dir))
	if err != nil {
		return 0
	}
	removed := 0
	for _, e := range entries {
		if !isStateTempName(e.Name(), base) || !e.Type().IsRegular() {
			continue
		}
		if os.Remove(filepath.Join(dir, e.Name())) == nil {
			removed++
		}
	}
	return removed
}

// isStateTempName reports whether name is a temp file writeFileAtomic made for the state file base:
// base.tmp- and the digits os.CreateTemp adds, nothing else. A prefix match took in another sentinel's
// state file in the same directory, whose name begins with this one's temp pattern (a monitor named
// "x.state.tmp-1"), and deleted it under this sentinel's lock only.
func isStateTempName(name, base string) bool {
	digits, ok := strings.CutPrefix(name, base+".tmp-")
	if !ok || digits == "" {
		return false
	}
	for _, c := range digits {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// writeFileAtomic writes data to a temp file beside name, fsyncs it, renames it
// over name and fsyncs the directory, so name is only ever absent, the previous
// contents, or the complete new ones — never a truncated file after a crash.
func writeFileAtomic(name string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(name)
	f, err := os.CreateTemp(dir, filepath.Base(name)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	fail := func(err error) error {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Chmod(perm); err != nil {
		return fail(err)
	}
	if _, err := f.Write(data); err != nil {
		return fail(err)
	}
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, name); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	// The rename is not durable until the directory is: a power loss after a vote was answered
	// could bring back the old file, and the sentinel would vote again in that epoch. So a
	// failure is an error (the vote is then refused), where it used to be dropped.
	if err := syncDir(dir); err != nil {
		return fmt.Errorf("syncing directory %s: %w (the file system would not flush the directory entry of the state file, so a vote could not be made durable; a local disk does, and --state-file can be put on one)", dir, err)
	}
	return nil
}

// syncDir flushes the entries of directory dir to disk. It is a variable so that a test can make it
// fail. Not every platform or file system can: Windows has no way to, and some file systems answer a
// directory fsync with "invalid" or "unsupported"; those are not failures of this directory, and
// are passed. Any other error, a failed open or an I/O error, is.
var syncDirDeniedOnce sync.Once

var syncDir = func(dir string) (err error) {
	if runtime.GOOS == "windows" {
		return nil
	}
	d, err := os.Open(dir)
	if errors.Is(err, fs.ErrPermission) {
		// A directory that can be written to and renamed into but not read (mode 0300): it cannot be
		// opened to be synced, which is no failure of the write that has just been made, and what
		// sentinels did before the sync was checked. Said once, since durability is then the file system's.
		syncDirDeniedOnce.Do(func() {
			log.Printf("sentinel: WARNING: cannot open %s to sync it (%v): the state file is synced but not its directory entry", dir, err)
		})
		return nil
	}
	if err != nil {
		return err
	}
	defer func() {
		// Keep the sync error if there is one: it is the root cause, and a close error after it is not.
		if cErr := d.Close(); cErr != nil && err == nil {
			err = fmt.Errorf("closing directory %s: %w", dir, cErr)
		}
	}()
	if sErr := d.Sync(); sErr != nil && !filecheck.DirSyncUnsupported(sErr) {
		return sErr
	}
	return nil
}
