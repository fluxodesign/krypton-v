package kryptonkv

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dgraph-io/badger/v4"
)

// ConnectionPool manages persistent Badger DB connections with lifecycle management
type ConnectionPool struct {
	mu       sync.RWMutex
	storages map[string]*poolEntry
	// opening holds the databases some goroutine is in the middle of opening.
	// Opening a badger database can take seconds, so it happens outside mu; a
	// second Get for the same path waits on the first instead of opening it
	// twice.
	opening map[string]*openCall
	// closingDBs holds the databases some goroutine is in the middle of closing.
	// Closing a badger database flushes its memtables and can take seconds (or, when
	// something is wrong, much longer), so it happens outside mu, which every Get
	// takes: a close under it stalled every database's Gets behind one slow close
	// (review round 5, P1). The entry is already out of storages, and a Get for the
	// same path waits for the close, since opening the directory before it is done
	// would fail on its lock.
	closingDBs map[string]*closeCall
	// abandoned holds the databases whose close did not finish within closeTimeout and was given up on
	// (see closeBounded): this process still holds a Badger handle on the directory, and its flush goes on
	// in the background. Opening the same path again would put a second handle beside it, and the old one's
	// flush, retried for ever, writes into whatever directory is there once it exists (review round 13,
	// R13-L3). A Get for such a path is refused until, if ever, the close finishes.
	abandoned map[string]struct{}
	timeout   time.Duration // How long before closing idle connections
	ctx       context.Context
	cancel    context.CancelFunc
	// janitorOn is whether a janitor goroutine is running for this pool. CloseAll
	// stops it, and the next database the pool opens starts it again (review
	// round 6, G-N12): the context used to be cancelled for good, so a pool used
	// after CloseWhenIdle (which Shutdown's callers do) never swept an idle entry.
	janitorOn bool

	// closing is set while CloseWhenIdle waits for what is in use to be released,
	// and refuses every Get for that time: with no new reference possible the wait
	// can only end, and nothing can take a reference on a database that is about
	// to be closed. (The pool works as before once CloseWhenIdle returns: tests, and
	// Shutdown's own callers, read the meta database afterwards.)
	closing bool

	// maxOpen caps how many databases are open at once (0 = no cap). Every open
	// badger database holds file descriptors, memory-mapped tables and caches
	// (IndexCacheSize is 100 MB each), and CreateDatabase is open to any full-role
	// caller, so without a cap the number a process could be made to hold was
	// limited only by its file-descriptor limit. The keyring and the catalog are
	// not counted, and are never closed to make room or refused: the cap is on the
	// databases callers ask for, and every one of those needs the two of them.
	maxOpen int
}

// defaultMaxOpenDatabases is the cap when POOL_MAX_OPEN is not set. An open
// database costs about 5 MB (200 of them took a process from 105 MB to 1,086 MB),
// so the old default of 1,024 let a caller with CreateDatabase pin about 5 GB
// (review round 6, G-N4); 256 is about 1.3 GB, and what is over it is closed, least
// recently used first, not refused, unless every one is in use at that moment.
const defaultMaxOpenDatabases = 256

var errTooManyOpen = errors.New("too many databases open at once")

// errDatabaseMissing is what GetExisting returns for a directory that is not there.
var errDatabaseMissing = errors.New("database directory is missing")

// maxOpenFromEnv reads POOL_MAX_OPEN; 0 or a negative value means no cap.
func maxOpenFromEnv() int {
	if v := os.Getenv("POOL_MAX_OPEN"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return max(n, 0)
		}
	}
	return defaultMaxOpenDatabases
}

const defaultPoolTimeout = 30 * time.Second

// maxPoolTimeout bounds POOL_TIMEOUT_MS. The value was multiplied by
// time.Millisecond unchecked, so 9223372036854775807 overflowed to -1 ms and
// time.NewTicker, given a non-positive interval, panicked in the janitor.
const maxPoolTimeout = 24 * time.Hour

var errPoolClosing = errors.New("connection pool is shutting down")

// errCloseTimedOut is closeBounded giving up on a close: the handle is left behind.
var errCloseTimedOut = errors.New("a close did not finish in time")

// errDatabaseAbandoned is a Get for a path whose last close was given up on (see ConnectionPool.abandoned).
var errDatabaseAbandoned = errors.New("this process still holds a handle on the database from a close that did not finish")

// openDB is how Get opens a database; a var so tests can slow it down.
var openDB = OpenDatabase

// closeDB is how the pool closes one; a var so tests can slow it down.
var closeDB = func(db *badger.DB) error { return db.Close() }

// closeTimeout is how long the pool waits for one database to close before it gives up on it. Badger
// retries a failed memtable flush for ever, so a database whose directory was removed while it held
// unflushed data (an operator, a restore, another process, a failing disk) never finishes closing; and
// the pool closes under its lock, so the one close stopped every Get, for every database, and a
// shutdown, until the process was killed (review round 12, R12-L15). A var so tests can shorten it.
var closeTimeout = 30 * time.Second

// closeBounded closes db, trying up to attempts times on an error (a close can fail for a moment
// and succeed), and returns once it is closed or closeTimeout has passed, whichever is first. On a
// timeout the close goes on in its goroutine, which ends if it ever finishes, and the handle, with
// its directory lock, stays held until the process exits: a loud log line is all that can be done.
func closeBounded(path string, db *badger.DB, attempts int) error {
	return closeBoundedNotify(path, db, attempts, nil)
}

// closeBoundedNotify is closeBounded that calls late, if it is not nil, when a close it gave up on does
// finish, with no error: the handle is then gone and its path can be opened again.
func closeBoundedNotify(path string, db *badger.DB, attempts int, late func()) error {
	done := make(chan error, 1)
	closeFn := closeDB // read here, not in the goroutine, which may outlive a test that replaces it
	go func() {
		var err error
		for i := 0; i < attempts; i++ {
			if err = closeFn(db); err == nil {
				break
			}
			if i+1 < attempts {
				time.Sleep(50 * time.Millisecond)
			}
		}
		done <- err
	}()
	timer := time.NewTimer(closeTimeout)
	defer timer.Stop()
	select {
	case err := <-done:
		return err
	case <-timer.C:
		if late != nil {
			go func() {
				if err := <-done; err == nil {
					late()
				}
			}()
		}
		return fmt.Errorf("closing %s did not finish within %s: its directory may have been removed while it held unflushed data, which Badger retries for ever; the handle is left behind and its directory lock stays held until the process exits: %w", path, closeTimeout, errCloseTimedOut)
	}
}

// markAbandonedLocked records that the close of path was given up on. The caller holds p.mu.
func (p *ConnectionPool) markAbandonedLocked(path string) {
	if p.abandoned == nil {
		p.abandoned = make(map[string]struct{})
	}
	p.abandoned[path] = struct{}{}
}

// clearAbandoned is what a close that was given up on does when it does finish.
func (p *ConnectionPool) clearAbandoned(path string) {
	p.mu.Lock()
	delete(p.abandoned, path)
	p.mu.Unlock()
	log.Printf("The close of database %s that had been given up on has finished; it can be opened again", path)
}

// closeCall is one in-flight close; done is closed once the database is closed
// and its path forgotten.
type closeCall struct {
	done chan struct{}
}

// openCall is one in-flight open; done is closed once its outcome is recorded
// in the pool (a failed open leaves nothing there and waiters retry).
type openCall struct {
	done   chan struct{}
	system bool // the keyring or the catalog: not counted against maxOpen
}

type poolEntry struct {
	db         *badger.DB
	lastAccess time.Time
	refCount   int
	system     bool // the keyring or the catalog: not counted against maxOpen, never evicted for room
}

// NewConnectionPool creates a new connection pool with configurable timeout
func NewConnectionPool(timeout time.Duration) *ConnectionPool {
	if timeout <= 0 {
		timeout = defaultPoolTimeout // a non-positive interval would panic time.NewTicker
	}
	p := &ConnectionPool{
		storages:   make(map[string]*poolEntry),
		opening:    make(map[string]*openCall),
		closingDBs: make(map[string]*closeCall),
		maxOpen:    maxOpenFromEnv(),
		timeout:    timeout,
	}
	// A single background janitor sweeps idle connections, rather than spawning a
	// goroutine per zero-crossing in Release. It stops when the pool is closed, and
	// starts again if the pool is used after that.
	p.mu.Lock()
	p.startJanitorLocked()
	p.mu.Unlock()
	return p
}

// startJanitorLocked starts the janitor if it is not running. The caller holds p.mu.
func (p *ConnectionPool) startJanitorLocked() {
	if p.janitorOn {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	p.ctx, p.cancel = ctx, cancel
	p.janitorOn = true
	go p.janitor(ctx)
}

// GetDefaultTimeout returns the configured timeout based on environment
func GetDefaultTimeout() time.Duration {
	if envTimeout := os.Getenv("POOL_TIMEOUT_MS"); envTimeout != "" {
		val, err := strconv.ParseInt(envTimeout, 10, 64)
		if err == nil && val > 0 {
			if val > int64(maxPoolTimeout/time.Millisecond) {
				return maxPoolTimeout
			}
			return time.Duration(val) * time.Millisecond
		}
	}
	return defaultPoolTimeout
}

// Get retrieves or creates a database connection for the given path and key.
//
// The pool lock is held only to look at and update the map, never while a
// database is being opened: opening can take seconds, and doing it under the
// lock used to stall every other Get — including ones for databases that were
// already open — behind it. Concurrent Gets of the same path share one open.
func (p *ConnectionPool) Get(dbPath string, key []byte) (*badger.DB, error) {
	return p.get(dbPath, key, false)
}

// GetExisting is Get for a database that is already in the catalog: if it has to
// be opened and its directory is not there, it fails with errDatabaseMissing
// instead of letting badger create an empty one. Get is for the one caller that
// makes a database, CreateDatabase. For every other, a missing directory (a
// partial restore, a volume that did not mount) was silently recreated empty:
// GetEntry then answered "Key not found" for data that was only absent, and an
// InsertEntry succeeded into a database nothing else knew about (review round 6,
// G-N3).
func (p *ConnectionPool) GetExisting(dbPath string, key []byte) (*badger.DB, error) {
	return p.get(dbPath, key, true)
}

// requireDatabaseDir reports whether dbPath holds a badger database: a directory
// with the MANIFEST badger writes the first time it opens one.
func requireDatabaseDir(dbPath string) error {
	info, err := os.Stat(dbPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: %s (a partial restore, or a volume that is not mounted?); refusing to create an empty database in its place", errDatabaseMissing, dbPath)
		}
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%w: %s is not a directory", errDatabaseMissing, dbPath)
	}
	if _, err := os.Stat(filepath.Join(dbPath, "MANIFEST")); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: %s has no MANIFEST (a partial restore?); refusing to create an empty database in its place", errDatabaseMissing, dbPath)
		}
		return err
	}
	return nil
}

func (p *ConnectionPool) get(dbPath string, key []byte, mustExist bool) (*badger.DB, error) {
	system := isSystemDbPath(dbPath)
	for {
		p.mu.Lock()
		// While a shutdown waits for work in flight, no new database is opened, but
		// the keyring and the catalog stay available: an operation already under way
		// (a CreateDatabase, say) reads and writes them as it goes, and when one of
		// its steps failed, undoes the earlier ones through them. Refusing those
		// failed it half way and left an orphan catalog entry (review round 4, A8).
		// They are short uses, released at once, so the wait is not prolonged; new
		// operations are refused earlier, by IsShuttingDown.
		if p.closing && !system {
			p.mu.Unlock()
			return nil, errPoolClosing
		}
		entry := p.storages[dbPath]
		if entry != nil && !entry.db.IsClosed() {
			// Badger doesn't let us "re-open" an already-open DB to verify a key, so we
			// compare against the key it was actually opened with (exposed via Opts()).
			// This must run unconditionally, not just when the caller supplies a
			// non-empty key: an empty key against a DB that was opened encrypted is
			// itself a mismatch, and skipping the check there would silently hand back
			// an encrypted connection to a caller that provided no key at all.
			// bytes.Equal treats nil and empty slices as equal, so unencrypted databases
			// (both sides empty) are unaffected.
			opts := entry.db.Opts()
			if !bytes.Equal(key, opts.EncryptionKey) {
				p.mu.Unlock()
				return nil, errors.New("encryption key mismatch for already open database")
			}

			entry.refCount++
			entry.lastAccess = time.Now()
			db := entry.db
			p.mu.Unlock()
			return db, nil
		}

		if call := p.closingDBs[dbPath]; call != nil {
			// The database was taken out of the pool and is being closed: opening it
			// before that is done would fail on the directory's lock. Wait, then look
			// again, and open it afresh.
			p.mu.Unlock()
			<-call.done
			continue
		}

		if _, gaveUp := p.abandoned[dbPath]; gaveUp {
			p.mu.Unlock()
			return nil, fmt.Errorf("%w: %s (it was being closed, the close did not finish, and this process still holds the directory's lock; a restart, or the close finishing, clears it)", errDatabaseAbandoned, dbPath)
		}

		if call := p.opening[dbPath]; call != nil {
			// Someone else is opening this path: wait for them, then look again
			// (their open may have failed, or a different key may have been used).
			p.mu.Unlock()
			<-call.done
			continue
		}

		// A new database is about to be opened. At the cap, make room by closing the
		// connection nothing has used for longest; if every one is in use there is
		// nothing to give back and the open is refused.
		if !system && p.maxOpen > 0 && p.userOpenLocked() >= p.maxOpen {
			path, entry, call, ok := p.detachLeastRecentlyIdleLocked()
			if !ok {
				p.mu.Unlock()
				return nil, fmt.Errorf("%w (limit %d, POOL_MAX_OPEN)", errTooManyOpen, p.maxOpen)
			}
			p.mu.Unlock()
			p.finishClose(path, entry, call) // not under the lock
			continue                         // and look again: it has room now, unless someone took it
		}

		call := &openCall{done: make(chan struct{}), system: system}
		p.opening[dbPath] = call
		p.mu.Unlock()

		var db *badger.DB
		var err error
		if mustExist {
			err = requireDatabaseDir(dbPath)
		}
		if err == nil {
			db, err = openDB(dbPath, key)
		}

		p.mu.Lock()
		delete(p.opening, dbPath)
		if err == nil {
			// A closed entry may still be held by callers that have yet to Release
			// it. Release works by path, so those releases will land on this new
			// entry: count them here, or they would drive it to zero while it is in
			// use and let the janitor close it.
			carried := 0
			if prev := p.storages[dbPath]; prev != nil {
				carried = prev.refCount
			}
			p.storages[dbPath] = &poolEntry{db: db, lastAccess: time.Now(), refCount: 1 + carried, system: system}
			// A pool that was closed and is in use again needs its janitor back
			// (review round 6, G-N12).
			p.startJanitorLocked()
		}
		p.mu.Unlock()
		close(call.done)

		if err != nil {
			if errors.Is(err, errDatabaseMissing) {
				missingFileLog.printf("Not opening database %s: %v", dbPath, err)
			} else {
				log.Printf("Error opening database %s: %v", dbPath, err)
			}
			return nil, err
		}
		return db, nil
	}
}

// userOpenLocked is how many databases are open or being opened that count against
// maxOpen: everything but the keyring and the catalog. The caller holds p.mu.
func (p *ConnectionPool) userOpenLocked() int {
	n := 0
	for _, e := range p.storages {
		if !e.system {
			n++
		}
	}
	for _, c := range p.opening {
		if !c.system {
			n++
		}
	}
	return n
}

// detachLeastRecentlyIdleLocked takes the idle (unreferenced) connection that was
// used longest ago out of the pool, and says what to close: finishClose does that,
// and must be called without p.mu. ok is false if every connection is in use. The
// caller holds p.mu.
func (p *ConnectionPool) detachLeastRecentlyIdleLocked() (path string, entry *poolEntry, call *closeCall, ok bool) {
	var oldest string
	var oldestAt time.Time
	for path, e := range p.storages {
		if e.refCount > 0 || e.system {
			continue
		}
		if oldest == "" || e.lastAccess.Before(oldestAt) {
			oldest, oldestAt = path, e.lastAccess
		}
	}
	if oldest == "" {
		return "", nil, nil, false
	}
	entry, call = p.detachLocked(oldest)
	return oldest, entry, call, true
}

// detachLocked takes path's connection out of the pool and records that it is
// being closed, so that a Get for the path waits for the close instead of opening
// a second instance beside it. The caller holds p.mu, releases it, and calls
// finishClose with what this returns.
func (p *ConnectionPool) detachLocked(path string) (entry *poolEntry, call *closeCall) {
	entry = p.storages[path]
	delete(p.storages, path)
	call = &closeCall{done: make(chan struct{})}
	p.closingDBs[path] = call
	return entry, call
}

// finishClose closes what detachLocked took out, without holding p.mu, then
// forgets the path and lets the Gets that waited for it go on. The caller must not
// hold p.mu.
func (p *ConnectionPool) finishClose(path string, entry *poolEntry, call *closeCall) {
	abandon := false
	var finished atomic.Bool
	if entry != nil && !entry.db.IsClosed() {
		late := func() { finished.Store(true); p.clearAbandoned(path) }
		if err := closeBoundedNotify(path, entry.db, 1, late); err != nil {
			log.Printf("Error closing database %s: %v", path, err)
			abandon = errors.Is(err, errCloseTimedOut)
		}
	}
	p.mu.Lock()
	if abandon && !finished.Load() { // not if it finished in the instant since it was given up on
		p.markAbandonedLocked(path) // before the Gets waiting on this close look again: they must not reopen it
	}
	delete(p.closingDBs, path)
	p.mu.Unlock()
	close(call.done)
}

// closeVictim is a connection detachLocked took out of the pool, to be closed.
type closeVictim struct {
	path  string
	entry *poolEntry
	call  *closeCall
}

// finishAll closes every victim at once and returns when all are done. Each is bounded by
// closeTimeout, so databases that cannot be closed cost one wait between them and not one each: in
// turn, four stuck ones made a sweep, and a CloseAll that waits for it, four timeouts long (review
// round 12, R12-L15). The caller must not hold p.mu.
func (p *ConnectionPool) finishAll(victims []closeVictim) {
	var wg sync.WaitGroup
	for _, v := range victims {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p.finishClose(v.path, v.entry, v.call)
		}()
	}
	wg.Wait()
}

// Release decreases the reference count for a connection. Connections that reach
// zero references are not closed here; the background janitor reclaims them once
// they have been idle for at least the pool timeout.
func (p *ConnectionPool) Release(dbPath string) {
	p.mu.Lock()
	defer p.mu.Unlock()

	entry := p.storages[dbPath]
	if entry == nil {
		return
	}

	entry.refCount--
	if entry.refCount < 0 {
		entry.refCount = 0
	}
	// A database in use for one long operation was last "accessed" when it was got, and looked as
	// idle as that operation was long: the sweep or the LRU could take it the moment it was
	// released (review round 11, R11-L12).
	entry.lastAccess = time.Now()
}

// Evict closes and forgets the connection for dbPath regardless of its
// reference count. It is for abandoning a database the caller just created and
// is the sole user of (so it can then delete the directory); do not call it for
// a database other goroutines may be using.
func (p *ConnectionPool) Evict(dbPath string) {
	p.mu.Lock()
	if p.storages[dbPath] == nil {
		p.mu.Unlock()
		return
	}
	entry, call := p.detachLocked(dbPath)
	p.mu.Unlock()
	// Closed by the time this returns, as the caller (which then deletes the
	// directory) needs, but not under the lock.
	p.finishClose(dbPath, entry, call)
}

// janitor periodically sweeps idle connections until the pool is closed. Using one
// long-lived goroutine avoids spawning (and leaking) a timer goroutine per Release.
func (p *ConnectionPool) janitor(ctx context.Context) {
	ticker := time.NewTicker(p.timeout)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			p.sweepIdle()
		case <-ctx.Done():
			return
		}
	}
}

// sweepIdle closes and removes every connection that currently has no references
// and has been idle for at least the pool timeout. They are taken out of the pool
// under the lock and closed after it is let go: this used to close each under the
// pool-wide lock, so a close that took long, or never finished (seen once, in a
// run of the tests under the race detector), held every Get, for every database,
// until it did (review round 5, P1). Now it holds up only the Gets for its own
// path, which wait for it (see closingDBs).
func (p *ConnectionPool) sweepIdle() {
	var victims []closeVictim

	p.mu.Lock()
	for dbPath, entry := range p.storages {
		if entry.refCount == 0 && !entry.db.IsClosed() && time.Since(entry.lastAccess) >= p.timeout {
			e, c := p.detachLocked(dbPath)
			victims = append(victims, closeVictim{dbPath, e, c})
		}
	}
	p.mu.Unlock()

	p.finishAll(victims)
}

// CloseWhenIdle waits for every connection to be released — nothing is using a
// database — and then closes them all, as CloseAll does. If ctx ends first it
// closes only the connections that are idle and leaves the busy ones open
// (closing a database out from under an operation fails that operation, or
// worse), returning how many were left. Used by Shutdown, whose callers
// otherwise had in-flight reads and writes cut off.
func (p *ConnectionPool) CloseWhenIdle(ctx context.Context) (busy int) {
	p.mu.Lock()
	p.closing = true // no new reference from here on, so the count below can only fall
	p.mu.Unlock()
	for {
		// The check and the close are one step under the lock. Done as two, a Get
		// could take a reference between them and have its database closed under it.
		p.mu.Lock()
		busy = len(p.opening) + len(p.closingDBs) // a database being opened, or closed, is in use too
		for _, entry := range p.storages {
			if entry.refCount > 0 && !entry.db.IsClosed() {
				busy++
			}
		}
		if busy == 0 {
			p.closeAllLocked()
			p.closing = false
			p.mu.Unlock()
			return 0
		}
		p.mu.Unlock()
		select {
		case <-ctx.Done():
			p.closeIdle()
			p.mu.Lock()
			p.closing = false
			p.mu.Unlock()
			return busy
		case <-time.After(10 * time.Millisecond):
		}
	}
}

// closeIdle closes and forgets every connection nothing holds a reference to,
// outside the pool lock (see sweepIdle).
func (p *ConnectionPool) closeIdle() {
	var victims []closeVictim

	p.mu.Lock()
	for dbPath, entry := range p.storages {
		if entry.refCount > 0 {
			continue
		}
		e, c := p.detachLocked(dbPath)
		victims = append(victims, closeVictim{dbPath, e, c})
	}
	p.mu.Unlock()

	p.finishAll(victims)
}

// CloseAll closes all managed connections immediately and cancels pending cleanups
func (p *ConnectionPool) CloseAll() {
	p.mu.Lock()
	p.closeAllLocked()
	// What the janitor or an eviction took out of the pool before this ran is being closed outside
	// the lock, and is no longer in p.storages: wait for it too. Returning with it still closing let a
	// caller that then deletes the directories (the tests' teardown) remove them under a database that
	// was closing, which failed the next test, or the whole package (review round 12, R12-L13).
	pending := make([]*closeCall, 0, len(p.closingDBs))
	for _, c := range p.closingDBs {
		pending = append(pending, c)
	}
	p.mu.Unlock()
	for _, c := range pending {
		<-c.done
	}
}

// closeAllLocked is CloseAll with p.mu already held.
func (p *ConnectionPool) closeAllLocked() {
	p.cancel()
	p.janitorOn = false // the next open starts a fresh one (review round 6, G-N12)

	// All at once, so that databases that cannot be closed (see closeTimeout) cost one wait between
	// them and not one each, with the lock held.
	var wg sync.WaitGroup
	var gaveUpMu sync.Mutex
	type gaveUpOn struct {
		path     string
		finished *atomic.Bool
	}
	var gaveUp []gaveUpOn
	for path, entry := range p.storages {
		if entry.db.IsClosed() {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			finished := new(atomic.Bool)
			late := func() { finished.Store(true); p.clearAbandoned(path) }
			if err := closeBoundedNotify(path, entry.db, 3, late); err != nil {
				log.Printf("Error closing database %s: %v", path, err)
				if errors.Is(err, errCloseTimedOut) {
					gaveUpMu.Lock()
					gaveUp = append(gaveUp, gaveUpOn{path, finished})
					gaveUpMu.Unlock()
				}
			} else {
				log.Printf("Successfully closed connection for %s", path)
			}
		}()
	}
	wg.Wait()
	for _, g := range gaveUp {
		if !g.finished.Load() {
			p.markAbandonedLocked(g.path) // p.mu is held by the caller: the closes above did not touch it
		}
	}

	p.storages = make(map[string]*poolEntry)

	// ⚡ Small delay to ensure all filesystem operations complete
	time.Sleep(100 * time.Millisecond)
}
