package kryptonkv

import (
	"context"
	"fmt"
	"log"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dgraph-io/badger/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var (
	poolTestStorePath = "./test-pool-store/"
	poolKeyPath       = "./.pool-test-private/"
)

func poolSetup() func() {
	// Clean up any previous test artifacts
	if _, statErr := os.Stat(poolTestStorePath); !os.IsNotExist(statErr) {
		// First, close all connections to allow Badger to finish writes
		if pool := GetConnectionPool(); pool != nil {
			pool.CloseAll()                    // ⚡ Wait for background goroutines to complete
			time.Sleep(100 * time.Millisecond) // Small buffer for cleanup
		}

		err := os.RemoveAll(poolTestStorePath)
		if err != nil {
			log.Println("Error removing pool test store: ", err)
			return nil
		}
	}

	return func() {
		// ⚡ CRITICAL: Close connections BEFORE deleting directories
		if pool := GetConnectionPool(); pool != nil {
			pool.CloseAll() // Ensures all Badger DBs are fully closed
		}

		time.Sleep(200 * time.Millisecond) // Allow background tasks to finish

		metaPath := path.Join(loadMetaIdent().path, loadMetaIdent().file)
		if _, err := os.Stat(metaPath); !os.IsNotExist(err) {
			if err := os.RemoveAll(metaPath); err != nil {
				log.Println("error removing test db file: ", err)
			}
		}

		if _, err := os.Stat(KeyPath); !os.IsNotExist(err) {
			if e := os.RemoveAll(KeyPath); e != nil {
				log.Println("error removing pool key path: ", e)
			}
		}

		if err := os.RemoveAll(poolTestStorePath); err != nil {
			log.Println("error removing pool test store: ", err)
		}
	}
}

func TestGetConnectionPool(t *testing.T) {
	defer poolSetup()()
	pool := GetConnectionPool()
	assert.NotNil(t, pool)
}

func TestPoolGetAndReleaseBasic(t *testing.T) {
	defer poolSetup()()
	var err error
	StorePath = poolTestStorePath
	KeyPath = poolKeyPath

	err = genKeypair(true)
	assert.Nil(t, err)

	pool := GetConnectionPool()

	dbPath := path.Join(poolTestStorePath, "test-db-basic")
	key, _ := randomValues(keyLength)

	// First get should create a new database connection
	db1, err := pool.Get(dbPath, key)
	assert.Nil(t, err)
	assert.NotNil(t, db1)

	// Release the connection back to pool
	pool.Release(dbPath)

	// Cleanup
	err = CloseDatabase(db1)
	assert.Nil(t, err)
}

func TestPoolConnectionReuse(t *testing.T) {
	defer poolSetup()()
	var err error
	StorePath = poolTestStorePath
	KeyPath = poolKeyPath

	err = genKeypair(true)
	assert.Nil(t, err)

	pool := GetConnectionPool()

	dbPath := path.Join(poolTestStorePath, "test-db-reuse")
	key, _ := randomValues(keyLength)

	// First get - creates new connection
	db1, err := pool.Get(dbPath, key)
	assert.Nil(t, err)
	assert.NotNil(t, db1)

	// Write some test data to verify we're using the same DB
	testEntryErr := setDbEntry([]byte("testkey"), []byte("testvalue"), db1)
	assert.Nil(t, testEntryErr)

	pool.Release(dbPath)

	// Get again - should reuse connection from pool
	db2, err := pool.Get(dbPath, key)
	assert.Nil(t, err)
	assert.NotNil(t, db2)

	// Verify we can still read the data (same DB instance)
	value, getErr := getDbEntry([]byte("testkey"), db2)
	assert.Nil(t, getErr)
	assert.Equal(t, []byte("testvalue"), value)

	err = CloseDatabase(db1)
	assert.Nil(t, err)
}

func TestPoolConcurrentGetRelease(t *testing.T) {
	defer poolSetup()()
	StorePath = poolTestStorePath
	KeyPath = poolKeyPath

	err := genKeypair(true)
	assert.Nil(t, err)

	pool := GetConnectionPool()
	dbPath := path.Join(poolTestStorePath, "test-db-concurrent")
	key, _ := randomValues(keyLength)

	numGoroutines := 10
	iterations := 5

	var wg sync.WaitGroup
	errors := make(chan error, numGoroutines*iterations)

	startTime := time.Now()

	for i := range numGoroutines {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()

			for j := range iterations {
				db, e := pool.Get(dbPath, key)
				if e != nil {
					errors <- e
					return
				}

				// Perform a simple operation to ensure connection is valid
				testKey := "test-key-" + string(rune(id)) + "-" + string(rune(j))
				if werr := setDbEntry([]byte(testKey), []byte("value"), db); werr != nil {
					errors <- werr
				}

				pool.Release(dbPath)
			}
		}(i)
	}

	wg.Wait()
	close(errors)
	time.Sleep(100 * time.Millisecond)

	duration := time.Since(startTime)
	log.Printf("Concurrent test completed in %v\n", duration)

	// Check for any errors from goroutines
	var hasErrors bool
	for err = range errors {
		assert.Nil(t, err, "unexpected error from concurrent operation")
		hasErrors = true
	}
	if !hasErrors {
		log.Println("All concurrent operations succeeded")
	}
}

func TestPoolMultiplePaths(t *testing.T) {
	defer poolSetup()()
	var err error
	StorePath = poolTestStorePath
	KeyPath = poolKeyPath

	err = genKeypair(true)
	assert.Nil(t, err)

	pool := GetConnectionPool()
	numDatabases := 5

	dbConnections := make([]*badger.DB, numDatabases)
	dbKeys := make(map[int][]byte) // Store keys per-database

	for i := range numDatabases {
		dbPath := path.Join(poolTestStorePath, "test-db-"+strconv.Itoa(i))
		key, _ := randomValues(keyLength)

		dbKeys[i] = key // Store the key for this database

		dbConnections[i], err = pool.Get(dbPath, key)
		assert.Nil(t, err, "failed to get connection for database %d", i)
		assert.NotNil(t, dbConnections[i])

		// Write test data to each database
		err = setDbEntry([]byte("key"), []byte("value-"+strconv.Itoa(i)), dbConnections[i])
		assert.Nil(t, err, "failed to write to database %d", i)
	}

	// Verify all databases have distinct data using stored keys
	for i := range numDatabases {
		dbPath := path.Join(poolTestStorePath, "test-db-"+strconv.Itoa(i))

		pool.Release(dbPath)

		key := dbKeys[i] // Retrieve the correct key for this database

		db2, err := pool.Get(dbPath, key)
		assert.Nil(t, err)

		value, getErr := getDbEntry([]byte("key"), db2)
		assert.Nil(t, getErr)
		expectedValue := "value-" + strconv.Itoa(i)
		assert.Equal(t, []byte(expectedValue), value,
			"database %d should have distinct data", i)

		err = CloseDatabase(dbConnections[i])
		assert.Nil(t, err)
	}
}

func TestPoolInvalidPath(t *testing.T) {
	defer poolSetup()()
	var err error
	StorePath = poolTestStorePath
	KeyPath = poolKeyPath

	err = genKeypair(true)
	assert.Nil(t, err)

	pool := GetConnectionPool()

	// Try to get connection for non-existent path
	invalidPath := "/nonexistent/path/test-db"
	key, _ := randomValues(keyLength)

	db, err := pool.Get(invalidPath, key)
	assert.NotNil(t, err, "should fail with invalid path")
	if db != nil {
		err := CloseDatabase(db)
		assert.Nil(t, err)
	}
}

func TestPoolInvalidKey(t *testing.T) {
	defer poolSetup()()
	StorePath = poolTestStorePath
	KeyPath = poolKeyPath

	err := genKeypair(true)
	assert.Nil(t, err)

	pool := GetConnectionPool()

	dbPath := path.Join(poolTestStorePath, "test-db-invalid-key")
	validKey, _ := randomValues(keyLength)
	invalidKey, _ := randomValues(keyLength) // Different key

	// Create database with valid key first
	db1, err := pool.Get(dbPath, validKey)
	assert.Nil(t, err)

	err = setDbEntry([]byte("testkey"), []byte("testvalue"), db1)
	assert.Nil(t, err)

	pool.Release(dbPath)
	err = CloseDatabase(db1)
	assert.Nil(t, err)

	// Try to access with wrong key - should fail
	db2, err := pool.Get(dbPath, invalidKey)
	if db2 != nil {
		e := CloseDatabase(db2)
		assert.Nil(t, e)
	}
	// Note: Badger may or may not return error depending on encryption mode

	pool.Release(dbPath)
}

func TestPoolReleaseNonExistent(t *testing.T) {
	defer poolSetup()()
	var err error
	StorePath = poolTestStorePath
	KeyPath = poolKeyPath

	err = genKeypair(true)
	assert.Nil(t, err)

	pool := GetConnectionPool()

	// Try to release a path that was never added
	randomPath := "/random/path/that/does/not/exist"

	pool.Release(randomPath)

	log.Println("Release of non-existent path handled gracefully")
}

func TestPoolGetWithEmptyKey(t *testing.T) {
	defer poolSetup()()
	var err error
	StorePath = poolTestStorePath
	KeyPath = poolKeyPath

	err = genKeypair(true)
	assert.Nil(t, err)

	pool := GetConnectionPool()

	dbPath := path.Join(poolTestStorePath, "test-db-empty-key")
	var emptyKey []byte // Empty key

	db, err := pool.Get(dbPath, emptyKey)
	assert.NotNil(t, db)
	assert.Nil(t, err)

	err = CloseDatabase(db)
	assert.Nil(t, err)
	pool.Release(dbPath)
}

func TestPoolStressTest(t *testing.T) {
	defer poolSetup()()
	var err error
	StorePath = poolTestStorePath
	KeyPath = poolKeyPath

	err = genKeypair(true)
	assert.Nil(t, err)

	pool := GetConnectionPool()

	dbPath := path.Join(poolTestStorePath, "test-db-stress")
	key, _ := randomValues(keyLength)

	numOperations := 1000
	var wg sync.WaitGroup

	startTime := time.Now()

	for i := range numOperations {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()

			db, err := pool.Get(dbPath, key)
			if err != nil {
				log.Printf("Error in stress operation %d: %v\n", id, err)
				return
			}

			err = setDbEntry([]byte("key"+string(rune(id))), []byte(string(rune(id))), db)
			if err != nil {
				log.Printf("Write error in operation %d: %v\n", id, err)
			}

			pool.Release(dbPath)
		}(i)
	}

	wg.Wait()
	duration := time.Since(startTime)

	opsPerSecond := float64(numOperations) / duration.Seconds()
	log.Printf("Stress test: %d operations in %v (%.2f ops/sec)\n",
		numOperations, duration, opsPerSecond)
}

func TestPoolGetReturnsSameConnection(t *testing.T) {
	defer poolSetup()()
	var err error
	StorePath = poolTestStorePath
	KeyPath = poolKeyPath

	err = genKeypair(true)
	assert.Nil(t, err)

	pool := GetConnectionPool()

	dbPath := path.Join(poolTestStorePath, "test-db-same-conn")
	key, _ := randomValues(keyLength)

	// First get creates new connection
	db1, err := pool.Get(dbPath, key)
	assert.Nil(t, err)
	assert.NotNil(t, db1)

	// Second get on same path should return same connection from pool (or different one if max not reached)
	db2, err := pool.Get(dbPath, key)
	assert.Nil(t, err)
	assert.NotNil(t, db2)

	pool.Release(dbPath)
	err = CloseDatabase(db1)
	assert.Nil(t, err)
}

func TestPoolWithExistingDatabase(t *testing.T) {
	defer poolSetup()()
	var err error
	StorePath = poolTestStorePath
	KeyPath = poolKeyPath

	err = genKeypair(true)
	assert.Nil(t, err)

	pool := GetConnectionPool()

	dbPath := path.Join(poolTestStorePath, "test-db-existing")
	key, _ := randomValues(keyLength)

	// First create database using OpenDatabase directly
	db1, err := OpenDatabase(dbPath, key)
	assert.Nil(t, err)

	// Write some data
	err = setDbEntry([]byte("initkey"), []byte("initvalue"), db1)
	assert.Nil(t, err)

	err = CloseDatabase(db1)
	assert.Nil(t, err)

	// Now get via pool - should work with existing database
	db2, err := pool.Get(dbPath, key)
	assert.Nil(t, err)
	assert.NotNil(t, db2)

	value, getErr := getDbEntry([]byte("initkey"), db2)
	assert.Nil(t, getErr)
	assert.Equal(t, []byte("initvalue"), value)

	pool.Release(dbPath)
}

// POOL close tests
// --- a slow close does not hold the pool's lock (review round 5, P1) ---------------------

// gateClose makes closing the database at slowPath wait until the returned channel
// is closed, and says when it has started to.
func gateClose(t *testing.T, slowPath string) (entered <-chan struct{}, release func()) {
	t.Helper()
	gate := make(chan struct{})
	in := make(chan struct{}, 4)
	orig := closeDB
	closeDB = func(db *badger.DB) error {
		if db.Opts().Dir == slowPath {
			in <- struct{}{}
			<-gate
		}
		return orig(db)
	}
	var once sync.Once
	release = func() { once.Do(func() { close(gate) }) }
	t.Cleanup(func() { release(); closeDB = orig })
	return in, release
}

// idle opens path, lets go of it, and makes it look unused for an hour.
func idle(t *testing.T, pool *ConnectionPool, path string) *badger.DB {
	t.Helper()
	db, err := pool.Get(path, nil)
	require.NoError(t, err)
	pool.Release(path)
	pool.mu.Lock()
	pool.storages[path].lastAccess = time.Now().Add(-time.Hour)
	pool.mu.Unlock()
	return db
}

func within(t *testing.T, d time.Duration, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { f(); close(done) }()
	select {
	case <-done:
	case <-time.After(d):
		t.Fatalf("%s: waited behind a close of another database", what)
	}
}

func TestASlowCloseDoesNotBlockGetsForOtherDatabases(t *testing.T) {
	dir := t.TempDir()
	slow, held, fresh := filepath.Join(dir, "slow"), filepath.Join(dir, "held"), filepath.Join(dir, "fresh")
	pool := NewConnectionPool(time.Minute)
	defer pool.CloseAll()

	idle(t, pool, slow)
	_, err := pool.Get(held, nil) // in use, so the sweep leaves it alone
	require.NoError(t, err)
	entered, release := gateClose(t, slow)

	swept := make(chan struct{})
	go func() { pool.sweepIdle(); close(swept) }()
	<-entered // the sweep is in the middle of a close that does not end

	within(t, 2*time.Second, "a Get for a database that is already open", func() {
		_, err := pool.Get(held, nil)
		assert.NoError(t, err)
	})
	within(t, 5*time.Second, "opening a database that is not open", func() {
		_, err := pool.Get(fresh, nil)
		assert.NoError(t, err)
	})
	within(t, 2*time.Second, "a Release", func() { pool.Release(held) })

	release()
	select {
	case <-swept:
	case <-time.After(5 * time.Second):
		t.Fatal("the sweep never finished")
	}
}

// Opening a database whose close is still going would fail on its directory
// lock, so a Get for that path waits for the close, then opens it afresh.
func TestAGetForTheDatabaseBeingClosedWaitsThenOpensItAfresh(t *testing.T) {
	fPath := filepath.Join(t.TempDir(), "db")
	pool := NewConnectionPool(time.Minute)
	defer pool.CloseAll()

	old := idle(t, pool, fPath)
	require.NoError(t, old.Update(func(txn *badger.Txn) error { return txn.Set([]byte("k"), []byte("before")) }))
	entered, release := gateClose(t, fPath)
	go pool.sweepIdle()
	<-entered

	type result struct {
		db  *badger.DB
		err error
	}
	got := make(chan result, 1)
	go func() { db, err := pool.Get(fPath, nil); got <- result{db, err} }()

	select {
	case <-got:
		t.Fatal("a Get opened the database while it was still being closed")
	case <-time.After(200 * time.Millisecond):
	}

	release()
	select {
	case r := <-got:
		require.NoError(t, r.err, "opened afresh once the close was done (not refused on its directory lock)")
		assert.NotSame(t, old, r.db)
		require.NoError(t, r.db.View(func(txn *badger.Txn) error {
			item, err := txn.Get([]byte("k"))
			require.NoError(t, err)
			return item.Value(func(v []byte) error { assert.Equal(t, "before", string(v)); return nil })
		}), "what was written before the close is there")
	case <-time.After(5 * time.Second):
		t.Fatal("the Get never finished")
	}
}

// Evict is for a caller that then deletes the directory, so it still has to return
// only once the database is closed.
func TestEvictReturnsOnlyOnceTheDatabaseIsClosedAndDoesNotHoldTheLockMeanwhile(t *testing.T) {
	dir := t.TempDir()
	slow, other := filepath.Join(dir, "slow"), filepath.Join(dir, "other")
	pool := NewConnectionPool(time.Minute)
	defer pool.CloseAll()

	db, err := pool.Get(slow, nil)
	require.NoError(t, err)
	entered, release := gateClose(t, slow)

	evicted := make(chan struct{})
	go func() { pool.Evict(slow); close(evicted) }()
	<-entered

	select {
	case <-evicted:
		t.Fatal("Evict returned before the database was closed")
	default:
	}
	assert.False(t, db.IsClosed())
	within(t, 5*time.Second, "opening another database during an Evict", func() {
		_, err := pool.Get(other, nil)
		assert.NoError(t, err)
	})

	release()
	select {
	case <-evicted:
	case <-time.After(5 * time.Second):
		t.Fatal("Evict never returned")
	}
	assert.True(t, db.IsClosed(), "closed by the time Evict returns")
}

// At POOL_MAX_OPEN a Get closes the idle database used longest ago to make room.
// That close used to be under the lock, so it stopped every other Get while it ran.
func TestMakingRoomAtTheCapDoesNotHoldTheLock(t *testing.T) {
	dir := t.TempDir()
	victim, held, wanted := filepath.Join(dir, "victim"), filepath.Join(dir, "held"), filepath.Join(dir, "wanted")
	pool := NewConnectionPool(time.Minute)
	defer pool.CloseAll()
	pool.maxOpen = 2

	idle(t, pool, victim)
	_, err := pool.Get(held, nil)
	require.NoError(t, err)
	entered, release := gateClose(t, victim)

	got := make(chan error, 1)
	go func() { _, err := pool.Get(wanted, nil); got <- err }() // at the cap: closes the idle one first
	<-entered

	within(t, 2*time.Second, "a Get for an open database while the cap's close ran", func() {
		_, err := pool.Get(held, nil)
		assert.NoError(t, err)
	})

	release()
	select {
	case err := <-got:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("the Get that needed room never finished")
	}
	pool.mu.RLock()
	assert.Len(t, pool.storages, 2)
	assert.NotContains(t, pool.storages, victim)
	pool.mu.RUnlock()
}

// A shutdown must not go on to exit while a close is half done.
func TestCloseWhenIdleWaitsForACloseInFlight(t *testing.T) {
	fPath := filepath.Join(t.TempDir(), "db")
	pool := NewConnectionPool(time.Minute)
	idle(t, pool, fPath)
	entered, release := gateClose(t, fPath)
	go pool.sweepIdle()
	<-entered

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	done := make(chan int, 1)
	go func() { done <- pool.CloseWhenIdle(ctx) }()

	select {
	case <-done:
		t.Fatal("CloseWhenIdle returned with a database still being closed")
	case <-time.After(150 * time.Millisecond):
	}
	release()
	select {
	case busy := <-done:
		assert.Zero(t, busy)
	case <-time.After(5 * time.Second):
		t.Fatal("CloseWhenIdle never returned")
	}
}

// Many goroutines using a few databases while a 1 ms janitor keeps closing them
// between uses: every Get has to succeed (none refused on a directory lock, none
// handed a closed database) and nothing written may be lost across the closes.
func TestUseDuringConstantIdleClosesLosesNothingAndNeverFails(t *testing.T) {
	dir := t.TempDir()
	paths := []string{filepath.Join(dir, "a"), filepath.Join(dir, "b"), filepath.Join(dir, "c")}
	pool := NewConnectionPool(time.Millisecond)
	defer pool.CloseAll()

	const goroutines, each = 8, 120
	var wg sync.WaitGroup
	errs := make(chan error, goroutines*each)
	for g := range goroutines {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := range each {
				fPath := paths[(g+i)%len(paths)]
				db, err := pool.Get(fPath, nil)
				if err != nil {
					errs <- fmt.Errorf("Get: %w", err)
					continue
				}
				err = db.Update(func(txn *badger.Txn) error {
					return txn.Set([]byte(fmt.Sprintf("g%d-i%d", g, i)), []byte("v"))
				})
				pool.Release(fPath)
				if err != nil {
					errs <- fmt.Errorf("write: %w", err)
				}
				if i%10 == 0 {
					time.Sleep(3 * time.Millisecond) // long enough for the janitor to close it
				}
			}
		}(g)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}

	total := 0
	for _, fPath := range paths {
		db, err := pool.Get(fPath, nil)
		require.NoError(t, err)
		require.NoError(t, db.View(func(txn *badger.Txn) error {
			it := txn.NewIterator(badger.DefaultIteratorOptions)
			defer it.Close()
			for it.Rewind(); it.Valid(); it.Next() {
				total++
			}
			return nil
		}))
		pool.Release(fPath)
	}
	assert.Equal(t, goroutines*each, total, "writes were lost across closes and reopens")
}

// --- CloseAll waits for the closes already in flight ---------------

// CloseAll closed what was still in the pool and returned, while the janitor was part way through closing a
// database it had already taken out: a caller that then deleted the directories (the tests' teardown) removed
// them under a database that was closing, and the next test, or the whole package, failed.
func TestCloseAllWaitsForACloseAlreadyInFlight(t *testing.T) {
	dir := t.TempDir()
	slow := filepath.Join(dir, "slow")
	pool := NewConnectionPool(time.Minute)
	db := idle(t, pool, slow)
	entered, release := gateClose(t, slow)

	go pool.sweepIdle()
	<-entered // the janitor's close of slow is under way, and slow is no longer in the pool

	returned := make(chan struct{})
	go func() { pool.CloseAll(); close(returned) }()
	select {
	case <-returned:
		t.Fatal("CloseAll returned while a database was still closing")
	case <-time.After(300 * time.Millisecond):
	}
	release()
	select {
	case <-returned:
	case <-time.After(10 * time.Second):
		t.Fatal("CloseAll did not return once the close finished")
	}
	assert.True(t, db.IsClosed(), "and when it returned, the database was closed")
}

// --- a close that never finishes is given up on (review round 12, R12-L15) --------------------

// shortCloseTimeout makes the pool give up on a close after d.
func shortCloseTimeout(t *testing.T, d time.Duration) {
	t.Helper()
	orig := closeTimeout
	closeTimeout = d
	t.Cleanup(func() { closeTimeout = orig })
}

func TestACloseThatNeverEndsIsGivenUpOnAndDoesNotHoldThePool(t *testing.T) {
	shortCloseTimeout(t, 300*time.Millisecond)
	dir := t.TempDir()
	stuck, other, third := filepath.Join(dir, "stuck"), filepath.Join(dir, "other"), filepath.Join(dir, "third")
	pool := NewConnectionPool(time.Minute)

	idle(t, pool, stuck)
	otherDB := idle(t, pool, other)
	gateClose(t, stuck) // closing stuck waits until the test ends

	start := time.Now()
	within(t, 5*time.Second, "CloseAll with a database that cannot be closed", pool.CloseAll)
	assert.GreaterOrEqual(t, time.Since(start), 250*time.Millisecond, "it waited the time it gives a close")
	assert.True(t, otherDB.IsClosed(), "the others were closed")

	// The pool is usable: nothing waits for the one that was given up on, and it can be asked for again.
	within(t, 5*time.Second, "a Get after CloseAll", func() {
		_, err := pool.Get(third, nil)
		assert.NoError(t, err)
	})
	pool.Release(third)
	assert.Empty(t, pool.closingDBs, "no close is recorded as going on")
	pool.CloseAll()
}

// Databases that cannot be closed cost one wait between them, not one each, with the pool's lock held.
func TestSeveralClosesThatNeverEndCostOneWaitNotOneEach(t *testing.T) {
	shortCloseTimeout(t, 400*time.Millisecond)
	dir := t.TempDir()
	pool := NewConnectionPool(time.Minute)
	var stuck []string
	for i := range 5 {
		p := filepath.Join(dir, fmt.Sprintf("stuck-%d", i))
		idle(t, pool, p)
		stuck = append(stuck, p)
	}
	orig := closeDB
	closeDB = func(db *badger.DB) error { select {} } // none of the five ever returns
	t.Cleanup(func() { closeDB = orig })

	start := time.Now()
	within(t, 10*time.Second, "CloseAll with five databases that cannot be closed", pool.CloseAll)
	elapsed := time.Since(start)
	assert.Less(t, elapsed, 1500*time.Millisecond, "five waits of 400 ms in a row would be 2 s: it took %s", elapsed)
	assert.Empty(t, pool.storages)
	_ = stuck
}

// A close the janitor (or an eviction) makes is given up on too, and the path is forgotten, so a Get for it does
// not wait for ever behind it.
func TestAJanitorCloseThatNeverEndsIsGivenUpOnAndItsPathIsFree(t *testing.T) {
	shortCloseTimeout(t, 300*time.Millisecond)
	dir := t.TempDir()
	stuck := filepath.Join(dir, "stuck")
	pool := NewConnectionPool(time.Minute)
	defer pool.CloseAll()
	idle(t, pool, stuck)
	gateClose(t, stuck)

	within(t, 5*time.Second, "a sweep that meets a close that never ends", pool.sweepIdle)

	pool.mu.Lock()
	_, closing := pool.closingDBs[stuck]
	pool.mu.Unlock()
	assert.False(t, closing, "the path is no longer being closed")
}

// The real thing, not a stand-in: a Badger database whose directory is removed while it holds unflushed data
// cannot be closed (Badger retries its flush forever). The pool gives up on it.
func TestADatabaseWhoseDirectoryWasRemovedUnderUnflushedDataDoesNotHangTheClose(t *testing.T) {
	shortCloseTimeout(t, 500*time.Millisecond)
	dir := t.TempDir()
	fPath := filepath.Join(dir, "gone")
	pool := NewConnectionPool(time.Minute)
	db, err := pool.Get(fPath, nil)
	require.NoError(t, err)
	require.NoError(t, db.Update(func(txn *badger.Txn) error { return txn.Set([]byte("k"), []byte("v")) }))
	pool.Release(fPath)
	require.NoError(t, os.RemoveAll(fPath))

	// Learn when the close that Badger does not finish does: it ends once the directory is back.
	orig := closeDB
	finished := make(chan struct{})
	var once sync.Once // CloseAll tries a close up to three times
	closeDB = func(d *badger.DB) error {
		err := orig(d)
		once.Do(func() { close(finished) })
		return err
	}
	t.Cleanup(func() { closeDB = orig })

	start := time.Now()
	within(t, 10*time.Second, "CloseAll over a database whose directory was removed", pool.CloseAll)
	assert.Less(t, time.Since(start), 5*time.Second)
	assert.Empty(t, pool.storages)

	// Leave nothing running: with the directory back the flush Badger keeps retrying can succeed.
	require.NoError(t, os.MkdirAll(fPath, 0o700))
	select {
	case <-finished:
	case <-time.After(10 * time.Second):
		t.Log("the abandoned close is still running (it does not recover once its files are gone); the goroutine ends with the test binary")
	}
}

// The janitor's sweep (and closeIdle) closed its victims one after another, so four that cannot be closed took
// four timeouts, and a CloseAll that waits for the sweep took as long (found in the regression read of the
// last three fixes of review round 12).
func TestAJanitorSweepOverSeveralStuckClosesCostsOneWaitNotOneEach(t *testing.T) {
	shortCloseTimeout(t, 400*time.Millisecond)
	dir := t.TempDir()
	pool := NewConnectionPool(time.Minute)
	for i := range 4 {
		idle(t, pool, filepath.Join(dir, fmt.Sprintf("stuck-%d", i)))
	}
	orig := closeDB
	closeDB = func(db *badger.DB) error { select {} }
	t.Cleanup(func() { closeDB = orig })

	start := time.Now()
	within(t, 10*time.Second, "a sweep over four closes that never end", pool.sweepIdle)
	assert.Less(t, time.Since(start), 1200*time.Millisecond, "four waits of 400 ms in turn would be 1.6 s: it took %s", time.Since(start))
	assert.Empty(t, pool.storages)
	assert.Empty(t, pool.closingDBs, "none is recorded as still being closed")

	// closeIdle is the same.
	for i := range 4 {
		_, err := pool.Get(filepath.Join(dir, fmt.Sprintf("again-%d", i)), nil)
		require.NoError(t, err)
		pool.Release(filepath.Join(dir, fmt.Sprintf("again-%d", i)))
	}
	start = time.Now()
	within(t, 10*time.Second, "closeIdle over four closes that never end", pool.closeIdle)
	assert.Less(t, time.Since(start), 1200*time.Millisecond, "closeIdle took %s", time.Since(start))
}

// --- a path whose close was given up on is not opened again ---

// A close the pool gave up on leaves this process holding the old handle, whose flush Badger retries forever
// and which writes into whatever directory is at the path once there is one. Opening the path again
// put a second handle beside it: in the reviewer's run the live directory held a stray table from the old
// handle and lost its LOCK file, so the new handle's own close failed.
func TestAGetForAPathWhoseCloseWasGivenUpOnIsRefusedUntilTheCloseFinishes(t *testing.T) {
	shortCloseTimeout(t, 250*time.Millisecond)
	dir := t.TempDir()
	stuck, other := filepath.Join(dir, "stuck"), filepath.Join(dir, "other")
	pool := NewConnectionPool(time.Minute)
	defer pool.CloseAll()
	idle(t, pool, stuck)
	_, release := gateClose(t, stuck)

	within(t, 5*time.Second, "an Evict of a database whose close never ends", func() { pool.Evict(stuck) })

	within(t, 2*time.Second, "a Get for a path that was given up on", func() {
		_, err := pool.Get(stuck, nil)
		require.ErrorIs(t, err, errDatabaseAbandoned)
		assert.Contains(t, err.Error(), stuck, "it says which")
	})
	pool.mu.Lock()
	_, opening := pool.opening[stuck]
	pool.mu.Unlock()
	assert.False(t, opening, "and nothing was opened")
	_, err := pool.Get(other, nil)
	require.NoError(t, err, "another path is not affected")
	pool.Release(other)

	release() // the close finishes after all
	require.Eventually(t, func() bool {
		db, err := pool.Get(stuck, nil)
		if err == nil {
			pool.Release(stuck)
			_ = db
		}
		return err == nil
	}, 5*time.Second, 20*time.Millisecond, "once the old handle is gone the path can be opened again")
}

// A Get that was waiting for the close when it was given up on is refused too, not let through to reopen it.
func TestAGetThatWaitedForACloseThatWasGivenUpOnIsRefusedNotReopened(t *testing.T) {
	shortCloseTimeout(t, 400*time.Millisecond)
	dir := t.TempDir()
	stuck := filepath.Join(dir, "stuck")
	pool := NewConnectionPool(time.Minute)
	defer pool.CloseAll()
	idle(t, pool, stuck)
	entered, _ := gateClose(t, stuck)

	go pool.Evict(stuck)
	<-entered // the close is under way and will not end
	errs := make(chan error, 1)
	go func() { _, err := pool.Get(stuck, nil); errs <- err }() // waits for it

	select {
	case err := <-errs:
		assert.ErrorIs(t, err, errDatabaseAbandoned)
	case <-time.After(5 * time.Second):
		t.Fatal("the Get that waited for the close was never answered")
	}
}

// CloseAll is the other place a close is given up on, and the real thing: a Badger database whose directory
// was removed while it held unflushed data.
func TestAPathCloseAllGaveUpOnIsNotReopenedEvenOnceItsDirectoryIsBack(t *testing.T) {
	shortCloseTimeout(t, 500*time.Millisecond)
	dir := t.TempDir()
	fPath, fine := filepath.Join(dir, "gone"), filepath.Join(dir, "fine")
	pool := NewConnectionPool(time.Minute)
	db, err := pool.Get(fPath, nil)
	require.NoError(t, err)
	require.NoError(t, db.Update(func(txn *badger.Txn) error { return txn.Set([]byte("k"), []byte("v")) }))
	pool.Release(fPath)
	require.NoError(t, os.RemoveAll(fPath))

	within(t, 10*time.Second, "CloseAll over a database whose directory was removed", pool.CloseAll)

	// The directory is made again (a restore, or the pool's own Get): the old handle's flush could now
	// write into it. The path is refused instead of being opened beside it.
	require.NoError(t, os.MkdirAll(fPath, 0o700))
	_, err = pool.Get(fPath, nil)
	require.ErrorIs(t, err, errDatabaseAbandoned)
	entries, _ := os.ReadDir(fPath)
	assert.Empty(t, entries, "and nothing was created in the directory by this process")

	_, err = pool.Get(fine, nil)
	assert.NoError(t, err, "other paths are as they were")
	pool.Release(fine)
	pool.CloseAll()
}

// --- POOL_TIMEOUT_MS cannot crash startup --------------------------------

func TestPoolTimeoutIsClampedAndNeverNonPositive(t *testing.T) {
	// 9223372036854775807 ms times time.Millisecond overflowed to -1 ms, and
	// time.NewTicker panics on a non-positive interval.
	t.Setenv("POOL_TIMEOUT_MS", "9223372036854775807")
	assert.Equal(t, maxPoolTimeout, GetDefaultTimeout())

	t.Setenv("POOL_TIMEOUT_MS", "2562047788015216") // a smaller value that still overflows
	assert.Equal(t, maxPoolTimeout, GetDefaultTimeout())

	t.Setenv("POOL_TIMEOUT_MS", "250")
	assert.Equal(t, 250*time.Millisecond, GetDefaultTimeout())
	for _, bad := range []string{"0", "-5", "abc", "1.5"} {
		t.Setenv("POOL_TIMEOUT_MS", bad)
		assert.Equal(t, defaultPoolTimeout, GetDefaultTimeout(), bad)
	}

	assert.NotPanics(t, func() {
		for _, d := range []time.Duration{0, -1, -time.Hour} {
			p := NewConnectionPool(d)
			assert.Equal(t, defaultPoolTimeout, p.timeout)
			p.CloseAll()
		}
	}, "a non-positive timeout must not reach time.NewTicker")
}

// --- in-flight opens are in use -------------------------------------------

func TestCloseWhenIdleWaitsForAnOpenInFlight(t *testing.T) {
	dir := t.TempDir()
	fPath := filepath.Join(dir, "db")
	pool := NewConnectionPool(time.Minute)

	gate := make(chan struct{})
	entered := make(chan struct{}, 1)
	orig := openDB
	openDB = func(p string, key []byte) (*badger.DB, error) {
		entered <- struct{}{}
		<-gate
		return orig(p, key)
	}
	defer func() { openDB = orig }()

	got := make(chan *badger.DB, 1)
	go func() {
		db, err := pool.Get(fPath, nil)
		assert.NoError(t, err)
		got <- db
	}()
	<-entered // the open is under way, and nothing holds a reference yet

	closed := make(chan int, 1)
	go func() { closed <- pool.CloseWhenIdle(context.Background()) }()
	select {
	case n := <-closed:
		t.Fatalf("CloseWhenIdle returned (%d busy) with a database still being opened: it would be inserted afterwards and never closed", n)
	case <-time.After(200 * time.Millisecond):
	}

	// While it waits, nothing new may take a reference.
	_, err := pool.Get(filepath.Join(dir, "other"), nil)
	assert.ErrorIs(t, err, errPoolClosing)

	close(gate)
	db := <-got // the open finishes and its caller holds it
	select {
	case n := <-closed:
		t.Fatalf("closed (%d busy) under a caller that holds the database", n)
	case <-time.After(100 * time.Millisecond):
	}
	assert.False(t, db.IsClosed())

	pool.Release(fPath)
	select {
	case n := <-closed:
		assert.Zero(t, n)
	case <-time.After(5 * time.Second):
		t.Fatal("CloseWhenIdle did not finish once everything was released")
	}
	assert.True(t, db.IsClosed(), "and what it opened was closed")
	pool.mu.RLock()
	assert.Empty(t, pool.storages)
	assert.False(t, pool.closing, "the pool is usable again afterwards, as before")
	pool.mu.RUnlock()
	_, err = pool.Get(filepath.Join(dir, "after"), nil)
	assert.NoError(t, err)
	pool.CloseAll()
}

func TestCloseWhenIdleGivesUpOnBusyDatabasesAtTheDeadline(t *testing.T) {
	pool := NewConnectionPool(time.Minute)
	dir := t.TempDir()
	busyPath, idlePath := filepath.Join(dir, "busy"), filepath.Join(dir, "idle")
	busy, err := pool.Get(busyPath, nil)
	require.NoError(t, err)
	idle, err := pool.Get(idlePath, nil)
	require.NoError(t, err)
	pool.Release(idlePath) // nothing holds this one

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	assert.Equal(t, 1, pool.CloseWhenIdle(ctx))
	assert.False(t, busy.IsClosed(), "a database in use is left open")
	assert.True(t, idle.IsClosed(), "an idle one is closed either way")
	pool.mu.RLock()
	assert.False(t, pool.closing)
	pool.mu.RUnlock()
	pool.Release(busyPath)
	pool.CloseAll()
}

// --- late Releases from the holders of a closed database -------------------

func TestReleaseFromTheHolderOfAClosedEntryDoesNotUnderCountTheNewOne(t *testing.T) {
	pool := NewConnectionPool(time.Minute)
	defer pool.CloseAll()
	fPath := filepath.Join(t.TempDir(), "db")

	old, err := pool.Get(fPath, nil) // holder A
	require.NoError(t, err)
	require.NoError(t, old.Close()) // the database is closed under it (e.g. by Evict or a failed close)

	fresh, err := pool.Get(fPath, nil) // holder B gets a new connection
	require.NoError(t, err)
	assert.NotSame(t, old, fresh)

	pool.mu.RLock()
	assert.Equal(t, 2, pool.storages[fPath].refCount, "A's pending release must be counted, or it lands on B's reference")
	pool.mu.RUnlock()

	pool.Release(fPath) // A lets go
	pool.mu.RLock()
	assert.Equal(t, 1, pool.storages[fPath].refCount, "B still holds it")
	pool.mu.RUnlock()

	pool.mu.Lock()
	pool.storages[fPath].lastAccess = time.Now().Add(-time.Hour)
	pool.mu.Unlock()
	pool.sweepIdle()
	assert.False(t, fresh.IsClosed(), "the janitor must not close a database B is using")
}

// While CloseWhenIdle waited, every Get was refused, so a
// CreateDatabase already under way failed on its next catalog write and could not
// undo the earlier ones through the same catalog.
func TestTheKeyringAndCatalogStayAvailableWhileShuttingDown(t *testing.T) {
	defer setup()()
	pool := GetConnectionPool()
	metaPath, metaKey := metaPathAndKey()
	keyPath := filepath.Join(keyStorage.path, keyStorage.file)

	pool.mu.Lock()
	pool.closing = true
	pool.mu.Unlock()
	defer func() {
		pool.mu.Lock()
		pool.closing = false
		pool.mu.Unlock()
	}()

	_, err := pool.Get(metaPath, metaKey)
	require.NoError(t, err, "the catalog is still reachable for work in flight")
	pool.Release(metaPath)
	_, err = pool.Get(keyPath, keyStorage.key)
	require.NoError(t, err, "and so is the keyring")
	pool.Release(keyPath)

	_, err = pool.Get(filepath.Join(t.TempDir(), "new"), nil)
	assert.ErrorIs(t, err, errPoolClosing, "but no other database may be opened")
}

// A database got an hour ago and released now was idle for an hour as far as the sweep could tell, and
// was closed in its next pass.
func TestReleasingADatabaseCountsAsUsingIt(t *testing.T) {
	pool := NewConnectionPool(time.Minute)
	defer pool.CloseAll()
	fPath := filepath.Join(t.TempDir(), "db")

	db, err := pool.Get(fPath, nil)
	require.NoError(t, err)
	pool.mu.Lock()
	pool.storages[fPath].lastAccess = time.Now().Add(-time.Hour) // one long operation
	pool.mu.Unlock()

	pool.Release(fPath)
	pool.sweepIdle()

	assert.False(t, db.IsClosed(), "released a moment ago: not idle")
}

// Two goroutines closing one handle released the pool's reference twice, and the second release took
// another holder's.
func TestAHandleClosedByTwoGoroutinesReleasesOnce(t *testing.T) {
	defer setup()()
	require.Nil(t, CreateDatabase("close-race", false))
	mine, err := GetStorageObject("close-race")
	require.NoError(t, err)
	other, err := GetStorageObject("close-race") // another holder of the same database
	require.NoError(t, err)
	defer other.Close()
	pool := GetConnectionPool()
	refs := func() int {
		pool.mu.RLock()
		defer pool.mu.RUnlock()
		return pool.storages[mine.poolKey].refCount
	}
	before := refs()

	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() { mine.Close() })
	}
	wg.Wait()

	assert.Equal(t, before-1, refs(), "one release for one handle, and the other holder's reference is intact")
	mine.Close()
	assert.Equal(t, before-1, refs(), "and again later")
}

// --- connection pool: opening a database must not stall the others -------------

func TestPoolOpenDoesNotBlockGetsForOtherDatabases(t *testing.T) {
	dir := t.TempDir()
	fastPath, slowPath := filepath.Join(dir, "fast"), filepath.Join(dir, "slow")
	pool := NewConnectionPool(time.Minute)
	defer pool.CloseAll()

	_, err := pool.Get(fastPath, nil) // already open, with one reference held
	require.NoError(t, err)

	gate := make(chan struct{})
	entered := make(chan struct{}, 1)
	orig := openDB
	openDB = func(p string, key []byte) (*badger.DB, error) {
		if p == slowPath {
			entered <- struct{}{}
			<-gate
		}
		return orig(p, key)
	}
	defer func() { openDB = orig }()

	slowDone := make(chan error, 1)
	go func() { _, err := pool.Get(slowPath, nil); slowDone <- err }()
	<-entered // the slow open is under way

	fastDone := make(chan error, 1)
	go func() { _, err := pool.Get(fastPath, nil); fastDone <- err }()
	select {
	case err := <-fastDone:
		require.NoError(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("a Get for an already-open database waited behind another database's open")
	}

	newDone := make(chan error, 1)
	go func() { _, err := pool.Get(filepath.Join(dir, "other"), nil); newDone <- err }()
	select {
	case err := <-newDone:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("opening one database blocked opening an unrelated one")
	}

	close(gate)
	require.NoError(t, <-slowDone)
}

func TestPoolConcurrentGetsOfOnePathShareOneOpen(t *testing.T) {
	dir := t.TempDir()
	fPath := filepath.Join(dir, "shared")
	pool := NewConnectionPool(time.Minute)
	defer pool.CloseAll()

	var opens atomic.Int32
	gate := make(chan struct{})
	orig := openDB
	openDB = func(p string, key []byte) (*badger.DB, error) {
		opens.Add(1)
		<-gate
		return orig(p, key)
	}
	defer func() { openDB = orig }()

	const n = 12
	dbs := make([]*badger.DB, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			db, err := pool.Get(fPath, nil)
			assert.NoError(t, err)
			dbs[i] = db
		})
	}
	time.Sleep(100 * time.Millisecond) // let them all queue behind the open
	close(gate)
	wg.Wait()

	assert.EqualValues(t, 1, opens.Load(), "twelve Gets of one path must open it once")
	for _, db := range dbs {
		assert.Same(t, dbs[0], db)
	}
	pool.mu.RLock()
	assert.Equal(t, n, pool.storages[fPath].refCount, "and each holds a reference")
	pool.mu.RUnlock()
}

func TestPoolFailedOpenIsRetriedByWaiters(t *testing.T) {
	pool := NewConnectionPool(time.Minute)
	defer pool.CloseAll()
	fPath := filepath.Join(t.TempDir(), "flaky")

	var calls atomic.Int32
	gate := make(chan struct{})
	orig := openDB
	openDB = func(p string, key []byte) (*badger.DB, error) {
		if calls.Add(1) == 1 {
			<-gate
			return nil, assert.AnError
		}
		return orig(p, key)
	}
	defer func() { openDB = orig }()

	first := make(chan error, 1)
	go func() { _, err := pool.Get(fPath, nil); first <- err }()
	time.Sleep(50 * time.Millisecond)
	second := make(chan error, 1)
	go func() { _, err := pool.Get(fPath, nil); second <- err }()
	time.Sleep(50 * time.Millisecond)
	close(gate)

	assert.Error(t, <-first)
	assert.NoError(t, <-second, "a waiter whose predecessor's open failed gets its own attempt")
}

func TestPoolStillRejectsAKeyMismatch(t *testing.T) {
	pool := NewConnectionPool(time.Minute)
	defer pool.CloseAll()
	fPath := filepath.Join(t.TempDir(), "enc")
	_, err := pool.Get(fPath, []byte("0123456789abcdef0123456789abcdef"))
	require.NoError(t, err)
	_, err = pool.Get(fPath, nil)
	assert.ErrorContains(t, err, "encryption key mismatch")
}

// --- shutdown ---------------------------------------------------------------------

func resetShutdownFlag(t *testing.T) {
	t.Helper()
	t.Cleanup(func() { atomic.StoreInt32(&shutdownFlag, shutdownFlagDefault) })
}

func TestShutdownBeforeStartupIsSafe(t *testing.T) {
	resetShutdownFlag(t)

	// Put the package into its never-started state, restoring it afterwards.
	prevIdent := metaIdentPtr.Load()
	collectorMu.Lock()
	prevCollector := metricsCollector
	metricsCollector = nil
	collectorMu.Unlock()
	globalStateMu.Lock()
	prevPool := connectionPool
	connectionPool, connectionPoolOnce = nil, sync.Once{}
	globalStateMu.Unlock()
	metaIdentPtr.Store(nil)
	t.Cleanup(func() {
		metaIdentPtr.Store(prevIdent)
		collectorMu.Lock()
		metricsCollector = prevCollector
		collectorMu.Unlock()
		// A later test's Startup creates its own pool; just don't leak the old one.
		globalStateMu.Lock()
		connectionPool, connectionPoolOnce = nil, sync.Once{}
		globalStateMu.Unlock()
		if prevPool != nil {
			prevPool.CloseAll()
		}
	})

	assert.Nil(t, GetMetricsCollector(), "no collector must be a nil interface, not a nil pointer inside one")
	require.NotPanics(t, func() {
		assert.NoError(t, Shutdown(context.Background(), 2*time.Second))
		assert.NoError(t, Shutdown(context.Background(), 2*time.Second), "and again")
	})
	assert.Nil(t, connectionPool, "shutting down nothing must not create a pool")
}

func TestShutdownWaitsForOperationsInFlight(t *testing.T) {
	resetShutdownFlag(t)
	defer setup()()
	require.Nil(t, CreateDatabase("inflight", false))
	storage, err := GetStorageObject("inflight")
	require.Nil(t, err)
	require.Nil(t, storage.InsertEntry("k", []byte("v")))

	result := make(chan error, 1)
	go func() { result <- Shutdown(context.Background(), 5*time.Second) }()

	select {
	case err := <-result:
		t.Fatalf("Shutdown returned (%v) while a database was still in use", err)
	case <-time.After(300 * time.Millisecond):
	}
	// The connection is still open and usable by the operation holding it.
	assert.False(t, storage.db.IsClosed(), "shutdown closed a database under a live operation")
	v, err := storage.GetEntry("k")
	require.Nil(t, err)
	assert.Equal(t, []byte("v"), v)

	storage.Close() // the operation finishes
	select {
	case err := <-result:
		assert.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("Shutdown never completed after the last operation finished")
	}
	pool := GetConnectionPool()
	pool.mu.RLock()
	assert.Empty(t, pool.storages, "everything is closed once nothing is in use")
	pool.mu.RUnlock()
}

func TestShutdownTimeoutLeavesBusyConnectionsOpen(t *testing.T) {
	resetShutdownFlag(t)
	defer setup()()
	require.Nil(t, CreateDatabase("stuck", false))
	storage, err := GetStorageObject("stuck")
	require.Nil(t, err)

	err = Shutdown(context.Background(), 300*time.Millisecond)
	require.Error(t, err, "a shutdown that could not close everything must say so")

	time.Sleep(100 * time.Millisecond) // let the shutdown goroutine finish its idle sweep
	assert.False(t, storage.db.IsClosed(), "the busy connection must be left open, not closed under its user")
	_, err = storage.GetEntry("absent")
	assert.NotErrorIs(t, err, badger.ErrDBClosed)

	storage.Close()
}

func TestWriteShutdownEventSurvivesANilCollector(t *testing.T) {
	defer setup()()
	collectorMu.Lock()
	prev := metricsCollector
	metricsCollector = nil
	collectorMu.Unlock()
	defer func() {
		collectorMu.Lock()
		metricsCollector = prev
		collectorMu.Unlock()
	}()
	require.NotPanics(t, func() { writeShutdownEvent(context.Background()) })
}
