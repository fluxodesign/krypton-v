package kryptonkv

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/dgraph-io/badger/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func currentMetrics(t *testing.T) Metrics {
	t.Helper()
	collector, ok := GetMetricsCollector().(*SimpleMetricsCollector)
	require.True(t, ok)
	return collector.GetMetrics()
}

func TestRemoveEntryCountsAsADelete(t *testing.T) {
	defer setup()()
	require.Nil(t, CreateDatabase("deletes", false))
	require.Nil(t, InsertEntry("deletes", "a", []byte("1")))
	require.Nil(t, InsertEntry("deletes", "b", []byte("2")))

	before := currentMetrics(t)
	require.Nil(t, RemoveEntry("deletes", "a"))
	require.Nil(t, RemoveEntry("deletes", "b"))
	after := currentMetrics(t)

	assert.Equal(t, before.Deletes+2, after.Deletes, "Deletes was always 0: RemoveEntry reported itself as \"remove_entry\", a name nothing counted")
}

// --- audit events --------------------------------------------------------------

func TestEventKeysAreUniqueAndOrdered(t *testing.T) {
	const n = 2000
	keys := make([]string, n)
	// All from one millisecond, as a burst of writes would be.
	for i := range keys {
		keys[i] = eventKey(1_700_000_000_000)
	}
	seen := map[string]bool{}
	for i, k := range keys {
		assert.True(t, strings.HasPrefix(k, prefixMetaEvent))
		assert.False(t, seen[k], "duplicate key %q", k)
		seen[k] = true
		if i > 0 {
			assert.Less(t, keys[i-1], k, "keys within a millisecond stay in write order")
		}
	}
	assert.Less(t, eventKey(1_700_000_000_000), eventKey(1_700_000_000_001), "and later milliseconds sort after")
	assert.Less(t, prefixMetaEvent+"1700000000000", eventKey(1_700_000_000_000), "keys written by older versions sort alongside the new ones")
}

func TestEventKeysAreUniqueUnderConcurrency(t *testing.T) {
	var mu sync.Mutex
	seen := map[string]bool{}
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			for range 500 {
				k := eventKey(1_700_000_000_000)
				mu.Lock()
				assert.False(t, seen[k])
				seen[k] = true
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	assert.Len(t, seen, 16*500)
}

func TestEventsWrittenInTheSameMillisecondAreAllKept(t *testing.T) {
	defer setup()()

	count := func() int {
		metaPath, metaKey := metaPathAndKey()
		db, err := GetConnectionPool().Get(metaPath, metaKey)
		require.Nil(t, err)
		defer GetConnectionPool().Release(metaPath)
		n := 0
		require.Nil(t, db.View(func(txn *badger.Txn) error {
			it := txn.NewIterator(badger.DefaultIteratorOptions)
			defer it.Close()
			prefix := []byte(prefixMetaEvent)
			for it.Seek(prefix); it.ValidForPrefix(prefix); it.Next() {
				n++
			}
			return nil
		}))
		return n
	}

	before := count()
	const burst = 200
	for range burst {
		require.Nil(t, writeMetaEvent(EventTypeUpdate, "burst"))
	}
	assert.Equal(t, before+burst, count(), "events sharing a millisecond used to overwrite one another")
}

// --- permissions ---------------------------------------------------------------

func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prev) })
	return &buf
}

func TestValidatePermissionsWarnsAboutOverlyOpenPaths(t *testing.T) {
	mk := func(mode os.FileMode) string {
		dir := filepath.Join(t.TempDir(), "d")
		require.Nil(t, os.Mkdir(dir, 0o700))
		require.Nil(t, os.Chmod(dir, mode)) // Mkdir's mode is filtered by umask; Chmod is not
		return dir
	}

	t.Run("world-writable", func(t *testing.T) {
		out := captureLog(t)
		require.Nil(t, validatePermissions(mk(0o777)))
		assert.Contains(t, out.String(), "world-writable", "the old check compared \"-rwxrwxrwx\" with \"777\" and never fired")
	})
	t.Run("world-writable but not 777", func(t *testing.T) {
		out := captureLog(t)
		require.Nil(t, validatePermissions(mk(0o702)))
		assert.Contains(t, out.String(), "world-writable")
	})
	t.Run("readable by group/other", func(t *testing.T) {
		out := captureLog(t)
		require.Nil(t, validatePermissions(mk(0o755)))
		assert.Contains(t, out.String(), "group/other")
		assert.NotContains(t, out.String(), "world-writable")
	})
	t.Run("0700 is clean", func(t *testing.T) {
		out := captureLog(t)
		require.Nil(t, validatePermissions(mk(0o700)))
		assert.Empty(t, out.String())
	})
	t.Run("missing path is an error", func(t *testing.T) {
		assert.NotNil(t, validatePermissions(filepath.Join(t.TempDir(), "absent")))
	})
}

func TestStoreAndKeyDirectoriesAreCreatedPrivate(t *testing.T) {
	defer setup()()
	for _, dir := range []string{StorePath, KeyPath} {
		info, err := os.Stat(dir)
		require.Nil(t, err, dir)
		assert.Equal(t, os.FileMode(0o700), info.Mode().Perm(), "%s was created 0744 (world-traversable)", dir)
	}
}

func TestKMSKeyDirectoryIsCreatedPrivate(t *testing.T) {
	kmsTestSetup(t)
	KeyPath = filepath.Join(KeyPath, "fresh", "keys")
	require.Nil(t, writeKMSWrappedKeyAtomic(kmsWrappedKey{Provider: "p", KeyID: "k", Ciphertext: []byte("c")}, false))
	for _, dir := range []string{KeyPath, filepath.Dir(KeyPath)} {
		info, err := os.Stat(dir)
		require.Nil(t, err)
		assert.Equal(t, os.FileMode(0o700), info.Mode().Perm(), dir)
	}
	info, err := os.Stat(path.Join(KeyPath, kmsWrappedKeyFile))
	require.Nil(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
}

func TestStartupLeavesTheProcessUmaskAlone(t *testing.T) {
	prev := syscall.Umask(0o022)
	defer syscall.Umask(prev)

	defer setup()()

	got := syscall.Umask(0o022)
	assert.Equal(t, 0o022, got, "Startup used to zero the whole process's umask, widening every file any code later created")
}

func TestEncryptionSelfTestIsSkippedInKMSMode(t *testing.T) {
	kmsTestSetup(t) // KeyPath is an empty directory: no cvc-key.pem, as in KMS mode

	prev := KMSKeyConfig
	t.Cleanup(func() { KMSKeyConfig = prev })

	KMSKeyConfig = nil
	assert.NotNil(t, validateEncryptionCapability(), "without KMS the PEM is required")

	KMSKeyConfig = &KMSConfig{Provider: "aws-kms", Region: "us-east-1", KeyID: "k"}
	assert.Nil(t, validateEncryptionCapability(), "in KMS mode there is no PEM to test, and its absence is not a failure")
}

// --- cleanup found by staticcheck and the round-9 readers ---

func TestValidateStorePathReportsAPathItCannotInspectInsteadOfDereferencingNil(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can inspect anything")
	}
	parent := t.TempDir()
	require.NoError(t, os.Mkdir(path.Join(parent, "inner"), 0o700))
	require.NoError(t, os.Chmod(parent, 0)) // nothing below can be looked at
	t.Cleanup(func() { _ = os.Chmod(parent, 0o700) })

	var err error
	require.NotPanics(t, func() { err = validateStorePath(path.Join(parent, "inner")) })
	var verr *ValidationError
	require.ErrorAs(t, err, &verr)
	assert.Contains(t, verr.Message, "cannot be inspected")
}

func TestAKeyringWithASecretAndNoKDFParametersIsWarnedAbout(t *testing.T) {
	var buf strings.Builder
	prev := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prev) })

	warnIfNoKDF(nil, "")
	warnIfNoKDF(&kdfParams{}, "a secret")
	assert.Empty(t, buf.String(), "no secret, or a stretched one: nothing to say")

	warnIfNoKDF(nil, "a secret")
	assert.Contains(t, buf.String(), "before the operator secret was stretched with Argon2id")
}

// RACE tests
func TestConcurrentGlobalStateAccess(t *testing.T) {
	defer setup()()

	dbName := "race-test-db"
	err := CreateDatabase(dbName, true)
	assert.Nil(t, err)

	numGoroutines := 100
	var wg sync.WaitGroup
	errors := make(chan error, numGoroutines)
	results := make(chan struct {
		key   string
		value []byte
	}, numGoroutines)

	startTime := time.Now()

	for i := range numGoroutines {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()

			key := "key" + string(rune(id))
			value := []byte("value")

			err := InsertEntry(dbName, key, value)
			if err != nil {
				errors <- fmt.Errorf("goroutine %d insert error: %w", id, err)
				return
			}

			getValue, getErr := GetEntry(dbName, key)
			if getErr != nil {
				errors <- fmt.Errorf("goroutine %d get error: %w", id, err)
				return
			}

			results <- struct {
				key   string
				value []byte
			}{key, getValue}
		}(i)
	}

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(errors)
		close(results)
		close(done)
	}()

	select {
	case <-done:
		// All goroutines completed successfully
	case <-time.After(30 * time.Second):
		t.Fatal("Test timed out after 30 seconds - possible deadlock")
	}

	duration := time.Since(startTime)

	var hasErrors bool
	for err = range errors {
		hasErrors = true
		t.Errorf("Error in concurrent operation: %v", err)
	}

	for result := range results {
		expectedValue := []byte("value")
		if !bytes.Equal(result.value, expectedValue) {
			hasErrors = true
			t.Errorf("Assertion failed for key %s: got %v, want %v",
				result.key, string(result.value), string(expectedValue))
		}
	}

	assert.False(t, hasErrors, "no race conditions should occur")
	log.Printf("Concurrent test completed in %v\n", duration)
}

// SHUTDOWN test
func TestShutdownAndWriteEvent(t *testing.T) {
	// Setup similar to db_test.go's setup()
	defer setup()()

	// Capture the current meta database path and key
	metaPath := path.Join(loadMetaIdent().path, loadMetaIdent().file)
	metaKey := loadMetaIdent().key

	// Run Shutdown
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	err := Shutdown(ctx, 2*time.Second)
	assert.Nil(t, err)

	// M2: the shutdown event is written before CloseAll, and CloseAll runs last, so
	// no connection must be left open on the pool afterwards. Under the old ordering
	// (event written after CloseAll) the reopened meta connection leaked into the map.
	pool := GetConnectionPool()
	pool.mu.RLock()
	leaked := len(pool.storages)
	pool.mu.RUnlock()
	assert.Equal(t, 0, leaked, "shutdown left a leaked pool connection")

	// After shutdown, we should be able to verify the shutdown event was written to the meta database.
	// Since Shutdown calls GetConnectionPool().CloseAll(), we need to use a new pool or re-open the DB.
	// Actually, GetConnectionPool() returns a singleton, but CloseAll() clears its internal map.

	db, err := pool.Get(metaPath, metaKey)
	assert.Nil(t, err)
	defer pool.Release(metaPath)

	// Shutdown events are prefixed with prefixMetaEvent + timestamp (ms)
	// We'll search for keys with that prefix
	found := false
	err = db.View(func(txn *badger.Txn) error {
		it := txn.NewIterator(badger.DefaultIteratorOptions)
		defer it.Close()
		prefix := []byte(prefixMetaEvent)
		for it.Seek(prefix); it.ValidForPrefix(prefix); it.Next() {
			item := it.Item()
			err := item.Value(func(val []byte) error {
				var event Event
				if err := json.Unmarshal(val, &event); err == nil {
					if event.Comment == "System shutdown" {
						found = true
					}
				}
				return nil
			})
			if err != nil {
				return err
			}
		}
		return nil
	})
	assert.Nil(t, err)
	assert.True(t, found, "Shutdown event not found in meta database")
}

// VALUE LOG tests
// --- ReclaimValueLog -------------------------------------------

func valueLogBytes(t *testing.T, dir string) int64 {
	t.Helper()
	var n int64
	require.NoError(t, filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() && filepath.Ext(p) == ".vlog" {
			n += info.Size()
		}
		return nil
	}))
	return n
}

// churn fills a database the way a persisted cache store ages: a few values over
// Badger's 1 MiB threshold (so they live in the value log) rewritten over and
// over, and a lot of small keys rewritten beside them. The small ones are what
// make the LSM tree compact, and compaction is what tells Badger which value-log
// files hold garbage.
func churn(t *testing.T, db *badger.DB, rounds int) (liveBytes int64) {
	t.Helper()
	big := make([]byte, 2<<20)
	small := make([]byte, 100)
	for i := range rounds {
		big[0] = byte(i)
		require.NoError(t, db.Update(func(txn *badger.Txn) error {
			return txn.Set([]byte(fmt.Sprintf("big%02d", i%20)), big)
		}))
		wb := db.NewWriteBatch()
		for j := range 3000 {
			small[0] = byte(i)
			require.NoError(t, wb.Set([]byte(fmt.Sprintf("small%05d", j)), small))
		}
		require.NoError(t, wb.Flush())
	}
	return 20 * int64(len(big))
}

func openForValueLogTest(t *testing.T) (*badger.DB, string) {
	t.Helper()
	dir := t.TempDir()
	// Small files and memtables, so that a test needs tens of megabytes of churn
	// to do what a real store does over days.
	db, err := badger.Open(badger.DefaultOptions(dir).WithValueLogFileSize(16 << 20).WithMemTableSize(8 << 20).WithLoggingLevel(badger.ERROR))
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	return db, dir
}

func TestReclaimValueLogGivesBackTheSpaceOfOverwrittenValues(t *testing.T) {
	if testing.Short() {
		t.Skip("writes a few hundred megabytes")
	}
	db, dir := openForValueLogTest(t)
	storage := &Storage{db: db}
	live := churn(t, db, 200) // 400 MB of big values written, 40 MB of them live

	before := valueLogBytes(t, dir)
	require.Greater(t, before, 5*live, "the value log holds every earlier copy: that is the problem")

	// A bounded call at a time, as a caller that saves regularly makes them.
	total := 0
	for range 40 {
		n, err := storage.ReclaimValueLog(2)
		require.NoError(t, err)
		require.LessOrEqual(t, n, 2, "a call rewrites at most maxFiles")
		total += n
		if n == 0 {
			break
		}
	}

	// How much comes back depends on how far Badger's background compactions had
	// got, which varies with the speed of the run (432 MB fell to 144 MB, or under
	// the race detector to 288 MB), and the files are 16 MB each. So the check is
	// that a good part of it did, not an exact figure.
	after := valueLogBytes(t, dir)
	t.Logf("value log: %d MB before, %d MB after %d files rewritten, %d MB live", before>>20, after>>20, total, live>>20)
	assert.Greater(t, total, 0)
	assert.Less(t, after, before*3/4, "the value log went from %d MB to %d MB for %d MB of live values", before>>20, after>>20, live>>20)

	// What is live is still there, and is the last value written to each key (the
	// first byte of a value is the round that wrote it: key i was last written in
	// round 180+i).
	require.NoError(t, db.View(func(txn *badger.Txn) error {
		for i := range 20 {
			item, err := txn.Get([]byte(fmt.Sprintf("big%02d", i)))
			require.NoError(t, err)
			val, err := item.ValueCopy(nil)
			require.NoError(t, err)
			require.Len(t, val, 2<<20)
			require.Equal(t, byte(180+i), val[0], "key %d", i)
		}
		return nil
	}))
}

func TestReclaimValueLogIsBoundedAndHarmlessWithNothingToDo(t *testing.T) {
	db, _ := openForValueLogTest(t)
	storage := &Storage{db: db}
	require.NoError(t, db.Update(func(txn *badger.Txn) error { return txn.Set([]byte("k"), []byte("v")) }))

	n, err := storage.ReclaimValueLog(5)
	assert.NoError(t, err)
	assert.Zero(t, n)

	n, err = storage.ReclaimValueLog(0)
	assert.NoError(t, err)
	assert.Zero(t, n, "maxFiles 0 does no work")
}
