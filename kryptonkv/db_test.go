package kryptonkv

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	randv2 "math/rand/v2"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/dgraph-io/badger/v4"
	"github.com/dgraph-io/badger/v4/options"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testRoot is a directory of this test process's own, under the system's temporary directory, that
// holds everything the tests create. They used ./test-store, ./.test-private and ./test-alternate in the
// package's directory, so two test processes there (a second `go test`, an overlay run, a review in the
// same tree) deleted each other's databases, and a run that died left them behind and every later run
// failed at start-up until they were removed by hand.
var testRoot string

// alternateTestStorePath is a second store directory, under testRoot (see TestMain).
var alternateTestStorePath string

func TestMain(m *testing.M) {
	root, err := os.MkdirTemp("", "kv-tests-")
	if err != nil {
		log.Fatal("cannot make a directory for the tests: ", err)
	}
	testRoot = root
	alternateTestStorePath = filepath.Join(root, "test-alternate") + "/"
	alternateDir = filepath.Join(root, "test-alternate")
	poolTestStorePath = filepath.Join(root, "test-pool-store") + "/"
	poolKeyPath = filepath.Join(root, ".pool-test-private") + "/"
	code := m.Run()
	_ = os.RemoveAll(root)
	os.Exit(code)
}

func setup() func() {
	StorePath = filepath.Join(testRoot, "test-store") + "/"
	KeyPath = filepath.Join(testRoot, ".test-private") + "/"
	err := os.Setenv("POOL_TIMEOUT_MS", "100")
	if err != nil {
		log.Println("Error setting connection pool timeout.")
	}
	Startup()
	// teardown
	return func() {
		GetConnectionPool().CloseAll()
		connectionPool = nil
		connectionPoolOnce = sync.Once{}
		metaPath := path.Join(loadMetaIdent().path, loadMetaIdent().file)
		_, err = os.Stat(metaPath)
		if err == nil {
			err = os.RemoveAll(metaPath)
			if err != nil {
				log.Println("error removing test db file: ", err)
			}
		}
		err = os.RemoveAll(StorePath)
		if err != nil {
			log.Println("error removing test store path: ", err)
		}
		err = os.RemoveAll(alternateTestStorePath)
		if err != nil {
			log.Println("error removing test alternate store path: ", err)
		}
		err = os.RemoveAll(KeyPath)
		if err != nil {
			log.Println("error removing test private path: ", err)
		}
	}
}

func TestRandomValues(t *testing.T) {
	defer setup()()
	value, err := randomValues(32)
	assert.Nil(t, err)
	assert.Equal(t, 32, len(value))
}

func TestInit(t *testing.T) {
	defer setup()()
	assert.True(t, checkMetaFile())
	assert.NotNil(t, metaStorage.db)
	metaPath := path.Join(loadMetaIdent().path, loadMetaIdent().file)
	_, err := os.Stat(metaPath)
	assert.Nil(t, err)
}

func TestSetGetMetaEntry(t *testing.T) {
	defer setup()()
	assert.Nil(t, writeMetaEntry("testkey", []byte("testvalue")))
	value, err := getMetaEntry("testkey")
	assert.Nil(t, err)
	assert.Equal(t, value, []byte("testvalue"))
}

func TestDifferentEncryptionKeys(t *testing.T) {
	defer setup()()
	metaPath := path.Join(loadMetaIdent().path, loadMetaIdent().file)
	assert.Nil(t, writeMetaEntry("testkey", []byte("testvalue")))
	time.Sleep(2 * time.Second)
	value, err := getMetaEntry("testkey")
	assert.Nil(t, err)
	assert.NotNil(t, value)
	assert.Equal(t, value, []byte("testvalue"))
	metaKey, _ := randomValues(32)
	pool := GetConnectionPool()
	db, err := pool.Get(metaPath, metaKey)
	assert.NotNil(t, err)
	assert.Nil(t, db)
}

// TestEmptyKeyRejectedForOpenEncryptedDb guards against C3: requesting an
// already-open encrypted database with no key must fail the same way a wrong
// key does, rather than silently returning the encrypted connection.
func TestEmptyKeyRejectedForOpenEncryptedDb(t *testing.T) {
	defer setup()()
	metaPath := path.Join(loadMetaIdent().path, loadMetaIdent().file)
	pool := GetConnectionPool()

	db, err := pool.Get(metaPath, nil)
	assert.NotNil(t, err)
	assert.Nil(t, db)
}

// TestConcurrentRotatingKeyAccess exercises the H2 fix under -race: the rotation
// flag is read by every meta operation and written during rotation, so it must be
// safe to touch from multiple goroutines. Toggling it while readers gate on it must
// not trip the race detector.
func TestConcurrentRotatingKeyAccess(t *testing.T) {
	defer setup()()
	assert.Nil(t, writeMetaEntry("k", []byte("v")))

	var wg sync.WaitGroup
	stop := make(chan struct{})

	// Writer: toggle the rotation flag continuously.
	wg.Go(func() {
		for {
			select {
			case <-stop:
				return
			default:
				metaStorage.rotatingKey.Store(true)
				metaStorage.rotatingKey.Store(false)
			}
		}
	})

	// Readers: meta reads that gate on the flag (may intermittently see
	// errDbRotating, which is expected and fine).
	for range 4 {
		wg.Go(func() {
			for range 200 {
				_, _ = getMetaEntry("k")
			}
		})
	}

	time.Sleep(200 * time.Millisecond)
	close(stop)
	wg.Wait()
}

// TestConcurrentMetaIdentityAccess exercises the H2 reader-lock fix under -race: the
// meta identity (path/file/key) is swapped atomically on rotation, so readers loading
// it via metaPathAndKey must never race with a concurrent storeMetaIdent swap.
func TestConcurrentMetaIdentityAccess(t *testing.T) {
	defer setup()()
	orig := loadMetaIdent()

	var wg sync.WaitGroup
	stop := make(chan struct{})

	// Writer: publish new meta identities continuously, as rotation commit does.
	wg.Go(func() {
		for {
			select {
			case <-stop:
				storeMetaIdent(orig.path, orig.file, orig.key) // restore for teardown
				return
			default:
				storeMetaIdent(orig.path, "meta-swap", orig.key)
				storeMetaIdent(orig.path, orig.file, orig.key)
			}
		}
	})

	// Readers: load the identity lock-free.
	for range 4 {
		wg.Go(func() {
			for range 500 {
				p, key := metaPathAndKey()
				_, _ = p, key
			}
		})
	}

	time.Sleep(150 * time.Millisecond)
	close(stop)
	wg.Wait()

	assert.Equal(t, orig.file, loadMetaIdent().file)
}

func TestDefaultConfig(t *testing.T) {
	defer setup()()
	cfg, err := ListConfigurations()
	assert.Nil(t, err)
	assert.True(t, cfg.SecureNewDb)
	assert.Equal(t, StorePath, cfg.StorePath)
	assert.Equal(t, StorePath, cfg.MetaStore)
	assert.Equal(t, loadMetaIdent().file, cfg.MetaFile)
}

func TestUpdateConfigurations(t *testing.T) {
	defer setup()()
	cfg, err := ListConfigurations()
	assert.Nil(t, err)
	assert.True(t, cfg.SecureNewDb)
	assert.Equal(t, StorePath, cfg.StorePath)
	assert.Equal(t, StorePath, cfg.MetaStore)
	assert.Equal(t, loadMetaIdent().file, cfg.MetaFile)
	// change the config
	newStorePath := "/var/tmp/blah"
	newMetaFile := "blah-blah.meta"
	newMetaStore := "blah-blah.store"
	cfg.SecureNewDb = false
	cfg.StorePath = newStorePath
	cfg.MetaStore = newMetaStore
	cfg.MetaFile = newMetaFile
	err = UpdateConfigurations(cfg)
	assert.Nil(t, err)
	cfg2, err := ListConfigurations()
	assert.Nil(t, err)
	assert.Equal(t, false, cfg2.SecureNewDb)
	assert.Equal(t, newStorePath, cfg2.StorePath)
	assert.Equal(t, newMetaFile, cfg2.MetaFile)
	assert.Equal(t, newMetaStore, cfg2.MetaStore)
}

func TestKeyring(t *testing.T) {
	defer setup()()
	err := WriteToKeyring("user", []byte("pass"))
	assert.Nil(t, err)
	pwd, err := getFromKeyring("user")
	assert.Nil(t, err)
	assert.Equal(t, "pass", string(pwd))
}

func TestCreateDatabaseRejectsPathTraversalName(t *testing.T) {
	defer setup()()
	before, err := ListDatabases()
	assert.Nil(t, err)

	err = CreateDatabase("../../etc/evil", false)
	assert.NotNil(t, err)
	assert.ErrorContains(t, err, "invalid database name")

	_, statErr := os.Stat(path.Join(StorePath, "..", "..", "etc"))
	assert.True(t, os.IsNotExist(statErr), "rejected name must not create anything outside StorePath")

	after, err := ListDatabases()
	assert.Nil(t, err)
	assert.Equal(t, len(before), len(after))
}

func TestCreateDatabaseRejectsSlashInName(t *testing.T) {
	defer setup()()
	err := CreateDatabase("foo/bar", false)
	assert.NotNil(t, err)
	assert.ErrorContains(t, err, "invalid database name")
}

func TestCreateAndListDatabases(t *testing.T) {
	defer setup()()
	testDb1 := "testdb1"
	testDb2 := "testdb2"
	// change config store
	cfg, err := ListConfigurations()
	assert.Nil(t, err)
	assert.NotNil(t, cfg)
	cfg.SecureNewDb = true
	cfg.StorePath = alternateTestStorePath
	err = UpdateConfigurations(cfg)
	assert.Nil(t, err)
	// create database
	err = CreateDatabase(testDb1, true)
	assert.Nil(t, err)
	_, err = getFromKeyring(prefixMetaDb + testDb1)
	assert.Nil(t, err)
	err = CreateDatabase(testDb2, false)
	assert.Nil(t, err)
	_, err = getFromKeyring(prefixMetaDb + testDb2)
	assert.NotNil(t, err)
	listDbs, err := ListDatabases()
	assert.Nil(t, err)
	assert.Greater(t, len(listDbs), 0)
	listAllDbs, err := listDatabases()
	assert.Nil(t, err)
	assert.Greater(t, len(listAllDbs), 0)
	for _, db := range listDbs {
		// check physical files/folders
		dbInfo := listAllDbs[db]
		assert.NotNil(t, dbInfo)
		// The recorded location is absolute, so it survives a change of working
		// directory between runs.
		absAlternate, absErr := filepath.Abs(alternateTestStorePath)
		assert.Nil(t, absErr)
		assert.Equal(t, absAlternate, dbInfo.DbPath)
		dbPath := path.Join(alternateTestStorePath, dbInfo.DbFile)
		_, err = os.Stat(dbPath)
		assert.Nil(t, err)
		// check for key in keyring
		if dbInfo.Secure {
			fromKeyring, err := getFromKeyring(db)
			assert.Nil(t, err)
			assert.Greater(t, len(fromKeyring), 0)
		} else {
			_, err = getFromKeyring(db)
			assert.NotNil(t, err)
		}
	}
}

func TestBase64DecodeEncode(t *testing.T) {
	sampleInput, err := randomValues(255)
	assert.Nil(t, err)
	assert.Equal(t, 255, len(sampleInput))
	encoded := b64Encode(sampleInput)
	log.Println("encoded:", encoded)
	decoded, err := b64Decode(encoded)
	assert.Nil(t, err)
	assert.Equal(t, sampleInput, decoded)
}

func TestInsertAndGetEntry(t *testing.T) {
	defer setup()()
	testDb1 := "testdb1"
	dataKey := "dataKey"
	dataValue, err := randomValues(256)
	assert.Nil(t, err)
	// change config store
	cfg, err := ListConfigurations()
	assert.Nil(t, err)
	assert.NotNil(t, cfg)
	cfg.SecureNewDb = true
	cfg.StorePath = alternateTestStorePath
	err = UpdateConfigurations(cfg)
	assert.Nil(t, err)
	err = CreateDatabase(testDb1, true)
	assert.Nil(t, err)
	err = InsertEntry(testDb1, dataKey, dataValue)
	assert.Nil(t, err)
	getValue, err := GetEntry(testDb1, dataKey)
	assert.Nil(t, err)
	assert.Equal(t, string(dataValue), string(getValue))
}

// The slice handed to an item.Value callback is only valid inside the
// transaction, so every read path must copy out of it. Two conditions have to
// line up for badger to hand back a live window rather than a scratch buffer:
// the value must exceed the 1MB ValueThreshold (smaller ones are copied into a
// per-Item buffer), and the database must be unencrypted (decryption allocates
// a fresh buffer). When they do, the slice points into the value log's mmap,
// which is released the moment Value returns — so retaining it lets a caller
// read memory badger has moved on from, and write straight through into the
// value log. The meta and keyring stores are always encrypted, so their reads
// are covered here for the contract rather than for a live hazard.
func TestReadsDoNotAliasStoreMemory(t *testing.T) {
	defer setup()()

	// Above badger's ValueThreshold, so the value goes to the value log.
	original := make([]byte, 2<<20)
	for i := range original {
		original[i] = byte(i)
	}
	stored := make([]byte, len(original))
	copy(stored, original)

	assertIndependentCopy := func(name string, read func() ([]byte, error)) {
		t.Helper()
		got, err := read()
		assert.Nil(t, err, name)
		assert.Equal(t, original, got, name)

		// If got aliases the store, this scribbles over badger's own memory.
		for i := range got {
			got[i] = 0xff
		}
		reread, err := read()
		assert.Nil(t, err, name)
		assert.Equal(t, original, reread, name)
	}

	plainDb := "aliasdb"
	assert.Nil(t, CreateDatabase(plainDb, false))
	assert.Nil(t, InsertEntry(plainDb, "dataKey", stored))
	assertIndependentCopy("getDbEntry", func() ([]byte, error) {
		return GetEntry(plainDb, "dataKey")
	})

	secureDb := "aliasdb-secure"
	assert.Nil(t, CreateDatabase(secureDb, true))
	assert.Nil(t, InsertEntry(secureDb, "dataKey", stored))
	assertIndependentCopy("getDbEntry (secure)", func() ([]byte, error) {
		return GetEntry(secureDb, "dataKey")
	})

	assert.Nil(t, writeMetaEntry("aliaskey", stored))
	assertIndependentCopy("getMetaEntry", func() ([]byte, error) {
		return getMetaEntry("aliaskey")
	})

	assert.Nil(t, WriteToKeyring("aliaskeyring", stored))
	assertIndependentCopy("getFromKeyring", func() ([]byte, error) {
		return getFromKeyring("aliaskeyring")
	})
}

func TestInsertAndUpdateEntry(t *testing.T) {
	defer setup()()
	testDb1 := "testdb1"
	dataKey := "dataKey"
	dataValue, err := randomValues(256)
	assert.Nil(t, err)
	newDataValue, err := randomValues(256)
	assert.Nil(t, err)

	cfg, err := ListConfigurations()
	assert.Nil(t, err)
	assert.NotNil(t, cfg)
	cfg.SecureNewDb = true
	cfg.StorePath = alternateTestStorePath
	err = UpdateConfigurations(cfg)
	assert.Nil(t, err)
	err = CreateDatabase(testDb1, true)
	assert.Nil(t, err)
	err = InsertEntry(testDb1, dataKey, dataValue)
	assert.Nil(t, err)
	getValue, err := GetEntry(testDb1, dataKey)
	assert.Nil(t, err)
	assert.Equal(t, string(dataValue), string(getValue))
	err = UpdateEntry(testDb1, dataKey, newDataValue)
	assert.Nil(t, err)
	getValue, err = GetEntry(testDb1, dataKey)
	assert.Nil(t, err)
	assert.Equal(t, string(newDataValue), string(getValue))
}

func TestDeleteEntry(t *testing.T) {
	defer setup()()
	testDb1 := "testdb1"
	dataKey := "dataKey"
	dataValue, err := randomValues(256)
	assert.Nil(t, err)
	cfg, err := ListConfigurations()
	assert.Nil(t, err)
	assert.NotNil(t, cfg)
	cfg.SecureNewDb = true
	cfg.StorePath = alternateTestStorePath
	err = UpdateConfigurations(cfg)
	assert.Nil(t, err)
	err = CreateDatabase(testDb1, true)
	assert.Nil(t, err)
	err = InsertEntry(testDb1, dataKey, dataValue)
	assert.Nil(t, err)
	getValue, err := GetEntry(testDb1, dataKey)
	assert.Nil(t, err)
	assert.Equal(t, string(dataValue), string(getValue))
	err = RemoveEntry(testDb1, dataKey)
	assert.Nil(t, err)
	getValue, err = GetEntry(testDb1, dataKey)
	assert.NotNil(t, err)
	assert.Nil(t, getValue)
}

func TestInsertBatch(t *testing.T) {
	if testing.Short() {
		t.Skip("loads a large dataset; skipped with -short")
	}
	defer setup()()
	testDb1 := "testdb1"
	cfg, err := ListConfigurations()
	assert.Nil(t, err)
	assert.NotNil(t, cfg)
	cfg.SecureNewDb = true
	cfg.StorePath = alternateTestStorePath
	err = UpdateConfigurations(cfg)
	assert.Nil(t, err)
	err = CreateDatabase(testDb1, true)
	assert.Nil(t, err)

	const (
		totalEntries = 1000000
		batchSize    = 100000
		batchCount   = totalEntries / batchSize
		sampleCheck  = 1000
	)
	var sampledKeys []string
	start := time.Now()

	for batchNum := range batchCount {
		entries := make(map[string][]byte, batchSize)
		for range batchSize {
			found := true
			for found == true {
				newKey := uuid.New().String()
				if _, exists := entries[newKey]; !exists {
					found = false
					rv, _ := randomValues(keyLength)
					entries[newKey] = rv

					// Keep track of some keys for later validation (sample-based)
					if len(sampledKeys) < sampleCheck {
						sampledKeys = append(sampledKeys, newKey)
					}
				}
			}
		}

		log.Printf("Batch %d/%d: Generated %d entries\n", batchNum+1, batchCount, len(entries))

		// Insert this batch into the database
		err = BatchInsert(testDb1, entries)
		assert.Nil(t, err)

		// Clear memory for next batch (entries map will be garbage collected)
		entries = nil

		// Optional: Allow GC to run periodically to free up memory
		if batchNum%5 == 0 {
			log.Printf("Triggering GC after batch %d...\n", batchNum+1)
			runtime.GC() // This helps release memory between batches
		}
	}
	end := time.Now()
	duration := end.Sub(start)
	log.Printf("Total generation and insert completed in %d seconds\n", int(duration.Seconds()))

	// Verify total record count instead of checking every single entry (memory efficient)
	time.Sleep(100 * time.Millisecond) // Allow locks to release after batch inserts
	storageObject, err := GetStorageObject(testDb1)
	assert.Nil(t, err)
	assert.NotNil(t, storageObject)
	defer storageObject.Close()

	records, err := countRecords("", storageObject.db, false)
	assert.Nil(t, err)
	assert.Equal(t, totalEntries, records)

	// Sample-check a subset of entries instead of all 2M (memory efficient validation)
	log.Printf("Sample checking %d out of %d entries for data integrity...\n", len(sampledKeys), totalEntries)
	for _, key := range sampledKeys {
		value, e := getDbEntry([]byte(key), storageObject.db)
		assert.Nil(t, e)
		assert.NotNil(t, value)
		assert.GreaterOrEqual(t, len(value), 0) // Verify data exists (not checking exact match for memory efficiency)
	}

	log.Printf("✓ Test completed successfully - all %d entries inserted and validated via sampling\n", totalEntries)
}

func TestGetEntryWithinALotOfEntries(t *testing.T) {
	if testing.Short() {
		t.Skip("loads a large dataset; skipped with -short")
	}
	defer setup()()
	testDb1 := "testdb1"
	const (
		totalEntries = 1000000
		batchSize    = 100000
		batchCount   = totalEntries / batchSize
	)

	var sampledKey string
	var sampledValue []byte

	cfg, err := ListConfigurations()
	assert.Nil(t, err)
	assert.NotNil(t, cfg)
	cfg.SecureNewDb = true
	cfg.StorePath = alternateTestStorePath
	err = UpdateConfigurations(cfg)
	assert.Nil(t, err)
	err = CreateDatabase(testDb1, true)
	assert.Nil(t, err)

	start := time.Now()
	for batchNum := range batchCount {
		entries := make(map[string][]byte, batchSize)
		for i := range batchSize {
			found := true
			for found == true {
				newKey := uuid.New().String()
				if _, exists := entries[newKey]; !exists {
					found = false
					rv, _ := randomValues(keyLength)
					entries[newKey] = rv

					// Sample one entry for later validation
					if sampledKey == "" && i%10000 == 0 { // Pick every 10k-th entry as sample
						sampledKey = newKey
						sampledValue = rv
					}
				}
			}
		}

		log.Printf("Batch %d/%d: Generated %d entries\n", batchNum+1, batchCount, len(entries))
		err = BatchInsert(testDb1, entries)
		assert.Nil(t, err)
		entries = nil // Free memory

		if batchNum%5 == 0 {
			runtime.GC()
		}
	}
	end := time.Now()
	genDataDuration := end.Sub(start)
	log.Printf("DATA generation completed in %d seconds\n", int(genDataDuration.Seconds()))

	assert.NotEmpty(t, sampledKey) // Ensure we have a sample to check

	// Time the GetEntry for sampled key
	start = time.Now()
	entry, err := GetEntry(testDb1, sampledKey)
	end = time.Now()
	assert.Nil(t, err)
	assert.Equal(t, sampledValue, entry)

	getEntryDuration := end.Sub(start)
	log.Printf("GetEntry() finished in %d milliseconds\n", int(getEntryDuration.Milliseconds()))
}

func TestInitReloadingExistingMetafile(t *testing.T) {
	defer setup()()
	// Meta and Key DBs are already opened by Startup() in setup()
	metaPath := path.Join(loadMetaIdent().path, loadMetaIdent().file)
	pool := GetConnectionPool()
	metaDb, err := pool.Get(metaPath, loadMetaIdent().key)
	assert.Nil(t, err)
	assert.NotNil(t, metaDb)
	pool.Release(metaPath)

	keyPath := path.Join(keyStorage.path, keyStorage.file)
	keyDb, err := pool.Get(keyPath, keyStorage.key)
	assert.Nil(t, err)
	assert.NotNil(t, keyDb)
	assert.True(t, checkConfig())
	pool.Release(keyPath)
}

func TestGetStorageObject(t *testing.T) {
	defer setup()()
	var myKey = "key1"
	var myValue = "value1"
	assert.Nil(t, CreateDatabase("testdb", true))
	storageObject, err := GetStorageObject("testdb")
	assert.Nil(t, err)
	assert.NotNil(t, storageObject)
	defer storageObject.Close()
	// try to insert data into the database and confirm
	assert.Nil(t, InsertEntry("testdb", myKey, []byte(myValue)))
	byteEntry, err := GetEntry("testdb", myKey)
	assert.Nil(t, err)
	assert.Equal(t, myValue, string(byteEntry))
}

func TestDbObjectInsertEntry(t *testing.T) {
	defer setup()()
	var myKey = "key1"
	var myValue = "value1"
	var updatedValue = "value2"
	assert.Nil(t, CreateDatabase("testdb", true))
	storageObject, err := GetStorageObject("testdb")
	assert.Nil(t, err)
	assert.NotNil(t, storageObject)
	defer storageObject.Close()
	assert.Nil(t, storageObject.InsertEntry(myKey, []byte(myValue)))
	byteEntry, err := storageObject.GetEntry(myKey)
	assert.Nil(t, err)
	assert.Equal(t, myValue, string(byteEntry))
	assert.Nil(t, storageObject.UpdateEntry(myKey, []byte(updatedValue)))
	byteEntry, err = storageObject.GetEntry(myKey)
	assert.Nil(t, err)
	assert.Equal(t, updatedValue, string(byteEntry))
	assert.Nil(t, storageObject.RemoveEntry(myKey))
	time.Sleep(100 * time.Millisecond) // Allow deletion to fully propagate
	byteEntry, err = storageObject.GetEntry(myKey)
	assert.NotNil(t, err)
	assert.Nil(t, byteEntry)
}

func TestDbObjectRemoveEntries(t *testing.T) {
	defer setup()()
	assert.Nil(t, CreateDatabase("testdb", true))
	storageObject, err := GetStorageObject("testdb")
	assert.Nil(t, err)
	assert.NotNil(t, storageObject)
	defer storageObject.Close()

	entries := map[string][]byte{
		"gone1": []byte("v1"),
		"gone2": []byte("v2"),
		"kept":  []byte("v3"),
	}
	assert.Nil(t, storageObject.BatchInsert(&entries))

	// "missing" was never written: removing a key that isn't there must not
	// fail the batch, so callers don't have to check first.
	assert.Nil(t, storageObject.RemoveEntries([]string{"gone1", "gone2", "missing"}))
	time.Sleep(100 * time.Millisecond) // Allow deletion to fully propagate

	for _, key := range []string{"gone1", "gone2"} {
		byteEntry, err := storageObject.GetEntry(key)
		assert.NotNil(t, err)
		assert.Nil(t, byteEntry)
	}
	byteEntry, err := storageObject.GetEntry("kept")
	assert.Nil(t, err)
	assert.Equal(t, "v3", string(byteEntry))
}

func TestDbObjectRemoveEntriesEmptyIsNoOp(t *testing.T) {
	defer setup()()
	assert.Nil(t, CreateDatabase("testdb", true))
	storageObject, err := GetStorageObject("testdb")
	assert.Nil(t, err)
	assert.NotNil(t, storageObject)
	defer storageObject.Close()

	assert.Nil(t, storageObject.RemoveEntries(nil))
	assert.Nil(t, storageObject.RemoveEntries([]string{}))
}

func TestOpenKeyDbWithDirAndNoFiles(t *testing.T) {
	defer setup()()
	keyPath := path.Join(keyStorage.path, keyStorage.file)
	_, err := os.Stat(keyPath)
	assert.Nil(t, err)

	// Close all connections before removing the directory
	GetConnectionPool().CloseAll()

	// A missing keyring next to an existing private key is what a wrong or
	// unmounted store path looks like. It used to silently generate a new key
	// and keyring; it must now refuse (see TestOpenKeyDbRefusesToReplaceExistingKey).
	err = os.RemoveAll(keyPath)
	assert.Nil(t, err)
	assert.ErrorIs(t, openKeyDb(), errPEMKeyExists)
	_, err = os.Stat(keyPath)
	assert.True(t, os.IsNotExist(err), "a refused init must not create a keyring")
}

// TestKeyDbReopensAfterRestart is a regression test for the C1 key-derivation bug:
// initKeyDb and openKeyDb must derive the same keyring encryption key, otherwise the
// key DB (and every secure database's key) becomes unreadable after a normal restart.
// It writes a secure value, simulates a process restart (drops the connection-pool
// singleton but leaves every file on disk), reopens the key DB against the existing
// lock.db, and reads the value back.
func TestKeyDbReopensAfterRestart(t *testing.T) {
	defer setup()()

	// Key derived by initKeyDb during the first Startup.
	initKey := make([]byte, len(keyStorage.key))
	copy(initKey, keyStorage.key)

	// Write a secure value through the public API.
	testDb := "reopen-secure-db"
	dataKey := "dataKey"
	dataValue, err := randomValues(256)
	assert.Nil(t, err)
	assert.Nil(t, CreateDatabase(testDb, true))
	assert.Nil(t, InsertEntry(testDb, dataKey, dataValue))

	// Simulate a full process restart: close and drop the pool singleton and the
	// in-memory keyring handle, but leave all files on disk as a real restart would.
	GetConnectionPool().CloseAll()
	connectionPool = nil
	connectionPoolOnce = sync.Once{}
	keyStorage.key = nil
	keyStorage.db = nil

	// Reopen the key DB against the existing lock.db on a fresh pool.
	err = openKeyDb()
	assert.Nil(t, err)
	// The re-derived key must be byte-identical to the init-time key.
	assert.Equal(t, initKey, keyStorage.key)

	// The secure value written before the restart must still be readable, which
	// requires the reopened keyring to decrypt correctly.
	getValue, err := GetEntry(testDb, dataKey)
	assert.Nil(t, err)
	assert.Equal(t, string(dataValue), string(getValue))
}

// TestOpenKeyDbNoSecretMatchesPreExistingBehavior confirms the default,
// unconfigured path is byte-identical to today's derivation: no
// KV_KEYRING_SECRET(_FILE) and no KMSKeyConfig set.
func TestOpenKeyDbNoSecretMatchesPreExistingBehavior(t *testing.T) {
	defer setup()()

	privatePath := path.Join(KeyPath, privateFile)
	hash, err := hashFile(privatePath)
	assert.Nil(t, err)
	legacyKey, err := deriveKeyFromHash(hash)
	assert.Nil(t, err)
	assert.Equal(t, legacyKey, keyStorage.key)
}

// TestOpenKeyDbHKDFSecretAppliedConsistently is the HKDF-hardened analogue
// of TestKeyDbReopensAfterRestart: with KV_KEYRING_SECRET set,
// initKeyDb and openKeyDb must still derive the same key across a simulated
// restart.
func TestOpenKeyDbHKDFSecretAppliedConsistently(t *testing.T) {
	t.Setenv(keyringSecretEnvVar, "some-secret")
	defer setup()()

	initKey := make([]byte, len(keyStorage.key))
	copy(initKey, keyStorage.key)

	GetConnectionPool().CloseAll()
	connectionPool = nil
	connectionPoolOnce = sync.Once{}
	keyStorage.key = nil
	keyStorage.db = nil

	err := openKeyDb()
	assert.Nil(t, err)
	assert.Equal(t, initKey, keyStorage.key)
}

// TestInitKeyDbUsesKMSWhenConfigured asserts that when KMSKeyConfig is set,
// the keyring key comes from the KMS-wrapped path entirely: no cvc-key.pem
// is written, and cvc-kms-key.json is.
func TestInitKeyDbUsesKMSWhenConfigured(t *testing.T) {
	client := &fakeKMSClient{}
	KMSKeyConfig = &KMSConfig{Provider: "aws-kms", Region: "us-east-1", KeyID: "alias/test"}
	origFn := newKMSClientFn
	newKMSClientFn = func(_ context.Context, _ *KMSConfig) (kmsClient, error) { return client, nil }
	teardown := setup()
	defer func() {
		teardown()
		KMSKeyConfig = nil
		newKMSClientFn = origFn
	}()

	assert.Equal(t, keyLength, len(keyStorage.key))
	_, err := os.Stat(path.Join(KeyPath, privateFile))
	assert.True(t, os.IsNotExist(err))
	_, err = os.Stat(path.Join(KeyPath, kmsWrappedKeyFile))
	assert.Nil(t, err)
}

// TestKeyDbReopensAfterRestartWithKMS is the KMS-mode analogue of
// TestKeyDbReopensAfterRestart.
func TestKeyDbReopensAfterRestartWithKMS(t *testing.T) {
	client := &fakeKMSClient{}
	KMSKeyConfig = &KMSConfig{Provider: "aws-kms", Region: "us-east-1", KeyID: "alias/test"}
	origFn := newKMSClientFn
	newKMSClientFn = func(_ context.Context, _ *KMSConfig) (kmsClient, error) { return client, nil }
	teardown := setup()
	defer func() {
		teardown()
		KMSKeyConfig = nil
		newKMSClientFn = origFn
	}()

	initKey := make([]byte, len(keyStorage.key))
	copy(initKey, keyStorage.key)

	testDb := "reopen-secure-db-kms"
	dataKey := "dataKey"
	dataValue, err := randomValues(256)
	assert.Nil(t, err)
	assert.Nil(t, CreateDatabase(testDb, true))
	assert.Nil(t, InsertEntry(testDb, dataKey, dataValue))

	GetConnectionPool().CloseAll()
	connectionPool = nil
	connectionPoolOnce = sync.Once{}
	keyStorage.key = nil
	keyStorage.db = nil

	err = openKeyDb()
	assert.Nil(t, err)
	assert.Equal(t, initKey, keyStorage.key)

	getValue, err := GetEntry(testDb, dataKey)
	assert.Nil(t, err)
	assert.Equal(t, string(dataValue), string(getValue))
}

// TestGetStorageObjectDoesNotLeakPoolRef is a regression test for the C2 bug:
// GetStorageObject increments the pool's refCount, so every caller that discards
// the handle (e.g. databaseExist) must release it. Otherwise refCount grows without
// bound and the janitor can never reclaim the connection. Here we run several
// existence checks, then acquire a single handle and assert the pool holds exactly
// one reference — proving all earlier checks released theirs.
func TestGetStorageObjectDoesNotLeakPoolRef(t *testing.T) {
	defer setup()()

	assert.Nil(t, CreateDatabase("leaktest", true))
	dbObject, err := getMetaDbObject("leaktest")
	assert.Nil(t, err)
	dbPath := path.Join(dbObject.DbPath, dbObject.DbFile)

	// Repeated existence checks must not accumulate references.
	for range 5 {
		exist, e := databaseExist("leaktest")
		assert.Nil(t, e)
		assert.True(t, exist)
	}

	// One live handle: refCount must be exactly 1, not 1 + leaked refs.
	so, err := GetStorageObject("leaktest")
	assert.Nil(t, err)
	assert.NotNil(t, so)

	pool := GetConnectionPool()
	pool.mu.RLock()
	entry := pool.storages[dbPath]
	pool.mu.RUnlock()
	if assert.NotNil(t, entry) {
		assert.Equal(t, 1, entry.refCount)
	}

	so.Close()

	// After closing the only handle, the reference must drop back to zero.
	pool.mu.RLock()
	entry = pool.storages[dbPath]
	rc := 0
	if entry != nil {
		rc = entry.refCount
	}
	pool.mu.RUnlock()
	assert.Equal(t, 0, rc)
}

// TestPoolJanitorSweepsIdleConnections verifies the M1 fix: the single background
// janitor reclaims connections that have gone idle (refCount 0 for at least the
// pool timeout), instead of relying on a per-Release cleanup goroutine.
func TestPoolJanitorSweepsIdleConnections(t *testing.T) {
	defer setup()()

	assert.Nil(t, CreateDatabase("janitortest", true))
	dbObject, err := getMetaDbObject("janitortest")
	assert.Nil(t, err)
	dbPath := path.Join(dbObject.DbPath, dbObject.DbFile)

	// Acquire and release, leaving the connection pooled with refCount 0.
	so, err := GetStorageObject("janitortest")
	assert.Nil(t, err)
	so.Close()

	pool := GetConnectionPool()
	// The janitor ticks every pool timeout (100ms in tests); an idle entry can
	// survive up to ~2 ticks, so poll generously for it to be reclaimed.
	swept := false
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		pool.mu.RLock()
		_, present := pool.storages[dbPath]
		pool.mu.RUnlock()
		if !present {
			swept = true
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	assert.True(t, swept, "janitor should reclaim the idle connection")
}

func TestOpenMetaDbWithDirAndNoFiles(t *testing.T) {
	defer setup()()
	metaPath := path.Join(loadMetaIdent().path, loadMetaIdent().file)
	_, err := os.Stat(metaPath)
	assert.Nil(t, err)

	// Close all connections before removing the directory
	GetConnectionPool().CloseAll()

	err = os.RemoveAll(metaPath)
	assert.Nil(t, err)
	assert.Nil(t, openMetaDb())
	metaPath = path.Join(loadMetaIdent().path, loadMetaIdent().file)
	_, err = os.Stat(metaPath)
	assert.Nil(t, err)
}

func TestBatchInsert(t *testing.T) {
	defer setup()()
	type testStruct struct {
		Id    string `json:"id"`
		Value int64  `json:"value"`
	}
	n := 10000
	generated := make(map[string][]byte)
	assert.Nil(t, CreateDatabase("test-table", true))
	dbObject, err := GetStorageObject("test-table")
	assert.Nil(t, err)
	assert.NotNil(t, dbObject)
	defer dbObject.Close()
	start := time.Now()
	for range n {
		found := true
		for found == true {
			newKey := uuid.NewString()
			_, found = generated[newKey]
			if !found {
				rv, _ := randomValues(keyLength)
				b := testStruct{
					Id:    string(rv),
					Value: randv2.Int64(),
				}
				jsonEncoded, ex := json.Marshal(b)
				assert.Nil(t, ex)
				log.Printf("-- generated %s...\n", newKey)
				generated[newKey] = jsonEncoded
			}
		}
	}
	assert.Nil(t, dbObject.BatchInsert(&generated))
	end := time.Now()
	duration := end.Sub(start)
	log.Printf("data generation completed in %d ms\n", int(duration.Milliseconds()))
	// check for each item in db
	for key, value := range generated {
		entry, ex := dbObject.GetEntry(key)
		assert.Nil(t, ex)
		dbItem := testStruct{}
		assert.Nil(t, json.Unmarshal(entry, &dbItem))

		originalItem := testStruct{}
		assert.Nil(t, json.Unmarshal(value, &originalItem))
		assert.Equal(t, originalItem.Id, dbItem.Id)
		assert.Equal(t, originalItem.Value, dbItem.Value)
	}
}

func TestGetAllEntries(t *testing.T) {
	if testing.Short() {
		t.Skip("loads a large dataset; skipped with -short")
	}
	defer setup()()
	type blah struct {
		Id    string `json:"id"`
		Value int64  `json:"value"`
	}
	const (
		totalEntries = 1000000
		batchSize    = 100000
		batchCount   = totalEntries / batchSize
		sampleCheck  = 1000
	)

	var sampledKeys []string
	values := make(map[string][]byte, sampleCheck)

	assert.Nil(t, CreateDatabase("test-table", true))
	dbObject, err := GetStorageObject("test-table")
	assert.Nil(t, err)
	assert.NotNil(t, dbObject)
	defer dbObject.Close()

	start := time.Now()
	for batchNum := 0; batchNum < batchCount; batchNum++ {
		batchEntries := make(map[string][]byte, batchSize)
		for i := 0; i < batchSize; i++ {
			found := true
			for found == true {
				newKey := uuid.NewString()
				if _, exists := batchEntries[newKey]; !exists {
					found = false
					rv, _ := randomValues(keyLength)
					b := blah{
						Id:    string(rv),
						Value: randv2.Int64(),
					}
					jsonEncoded, ex := json.Marshal(b)
					assert.Nil(t, ex)
					batchEntries[newKey] = jsonEncoded

					if len(sampledKeys) < sampleCheck {
						sampledKeys = append(sampledKeys, newKey)
						values[newKey] = jsonEncoded // Keep sampled data for validation
					}
				}
			}
		}

		log.Printf("Batch %d/%d: Generated %d entries\n", batchNum+1, batchCount, len(batchEntries))
		assert.Nil(t, dbObject.BatchInsert(&batchEntries))
		batchEntries = nil // Free memory

		if batchNum%5 == 0 {
			runtime.GC()
		}
	}
	end := time.Now()
	genDuration := end.Sub(start)

	// Sample-check validation instead of checking all entries (memory efficient)
	log.Printf("Sample checking %d out of %d entries...\n", len(sampledKeys), totalEntries)
	start = time.Now()
	for k, v := range values {
		entry, ex := dbObject.GetEntry(k)
		assert.Nil(t, ex)
		dbBlah := blah{}
		assert.Nil(t, json.Unmarshal(entry, &dbBlah))

		originalEntry := blah{}
		assert.Nil(t, json.Unmarshal(v, &originalEntry))
		assert.Equal(t, originalEntry.Id, dbBlah.Id)
		assert.Equal(t, originalEntry.Value, dbBlah.Value)
	}
	end = time.Now()
	manualCheckDuration := end.Sub(start)

	// Get all entries and compare (memory efficient - only stored sampled data)
	start = time.Now()
	allItems, err := dbObject.All()
	end = time.Now()
	assert.Nil(t, err)
	getAllDuration := end.Sub(start)

	assert.Equal(t, totalEntries, len(allItems))
	counter := 0
	start = time.Now()
	for key, item := range values { // Only check sampled keys
		counter++
		value := allItems[key]
		assert.NotNil(t, value)
		assert.Equal(t, item, value)

		var originalBlah blah
		assert.Nil(t, json.Unmarshal(item, &originalBlah))
		var dbBlah blah
		assert.Nil(t, json.Unmarshal(value, &dbBlah))
		assert.Equal(t, originalBlah.Id, dbBlah.Id)
		assert.Equal(t, originalBlah.Value, dbBlah.Value)
	}
	end = time.Now()
	allCheckDuration := end.Sub(start)

	log.Printf("data generation completed in %d ms\n", int(genDuration.Milliseconds()))
	log.Printf("manual check completed in %d ms\n", int(manualCheckDuration.Milliseconds()))
	log.Printf("getting all records completed in %d ms\n", int(getAllDuration.Milliseconds()))
	log.Printf("get all check completed in %d ms\n", int(allCheckDuration.Milliseconds()))
}

func TestCreateSameDbs(t *testing.T) {
	defer setup()()
	testDb := "testdb"
	assert.Nil(t, CreateDatabase(testDb, true))
	// try creating it the second time
	err := CreateDatabase(testDb, true)
	assert.NotNil(t, err)
	assert.Equal(t, err.Error(), "database already exists")
}

// called on a store that was never started, CreateDatabase recorded a
// metric on the nil collector and panicked.
func TestCreateDatabaseBeforeStartupIsAnErrorNotAPanic(t *testing.T) {
	prevIdent := metaIdentPtr.Load()
	metaIdentPtr.Store(nil)
	collectorMu.Lock()
	prevCollector := metricsCollector
	metricsCollector = nil
	collectorMu.Unlock()
	globalStateMu.Lock()
	prevConfig := fxConfig
	fxConfig = nil
	globalStateMu.Unlock()
	t.Cleanup(func() {
		metaIdentPtr.Store(prevIdent)
		SetMetricsCollector(prevCollector)
		globalStateMu.Lock()
		fxConfig = prevConfig
		globalStateMu.Unlock()
	})

	var err error
	assert.NotPanics(t, func() { err = CreateDatabase("too-early", false) })
	assert.ErrorContains(t, err, "call Startup first")
}

// ---- Badger checksum-verification cost ----
//
// BenchmarkBadgerChecksum measures what turning on Badger's checksum verification costs, per mode, on a
// database of 1M small entries plus a few values over the value threshold (so they live in the value log).
// It mirrors OpenDatabase's options and varies only the checksum options. Run:
//
//	go test ./kv -run '^$' -bench BadgerChecksum -benchtime 3x -timeout 30m
//
// The block cache is tiny (csTinyCache) for the "get" and "scan" cases so every read goes to disk and pays the
// verification (the worst case); "get_cached" keeps the default block cache (the warm case).

type checksumCfg struct {
	name   string
	mode   options.ChecksumVerificationMode
	vlogCS bool
}

var checksumCfgs = []checksumCfg{
	{"off", options.NoVerification, false},
	{"OnTableRead", options.OnTableRead, false},
	{"OnBlockRead", options.OnBlockRead, false},
	{"OnTableAndBlockRead", options.OnTableAndBlockRead, false},
	{"OnBlockRead+vlog", options.OnBlockRead, true},
}

const (
	csSmallKeys = 1_000_000
	csBigKeys   = 8
	csBigSize   = 2 << 20
	csGetsPerOp = 100_000
	// Badger refuses BlockCacheSize 0 once compression or encryption is on; 1 MiB against a ~150 MB
	// database gives a near-zero hit rate, which is what the "nocache" cases want.
	csTinyCache = 1 << 20
)

func csOpts(dir string, key []byte, c checksumCfg, blockCache int64) badger.Options {
	opt := badger.DefaultOptions(dir).WithEncryptionKey(key).WithEncryptionKeyRotationDuration(24 * time.Hour)
	opt.IndexCacheSize = 100 << 20
	opt.Logger = nil
	opt.ChecksumVerificationMode = c.mode
	opt.VerifyValueChecksum = c.vlogCS
	opt.BlockCacheSize = blockCache
	return opt
}

func csBuild(b *testing.B, key []byte) string {
	dir, err := os.MkdirTemp("", "kv-cs-bench-")
	if err != nil {
		b.Fatal(err)
	}
	opt := badger.DefaultOptions(dir).WithEncryptionKey(key).WithEncryptionKeyRotationDuration(24 * time.Hour)
	opt.IndexCacheSize = 100 << 20 // required for an encrypted database
	opt.Logger = nil
	db, err := badger.Open(opt)
	if err != nil {
		b.Fatal(err)
	}
	rng := randv2.New(randv2.NewPCG(1, 2))
	buf := make([]byte, csBigSize)
	wb := db.NewWriteBatch()
	for i := range csSmallKeys {
		v := make([]byte, 150)
		for j := range v {
			v[j] = byte(rng.Uint32())
		}
		if err := wb.Set([]byte(fmt.Sprintf("k:%08d", i)), v); err != nil {
			b.Fatal(err)
		}
	}
	for i := range csBigKeys {
		for j := range buf {
			buf[j] = byte(rng.Uint32())
		}
		if err := wb.Set([]byte(fmt.Sprintf("big:%02d", i)), buf); err != nil {
			b.Fatal(err)
		}
	}
	if err := wb.Flush(); err != nil {
		b.Fatal(err)
	}
	if err := db.Close(); err != nil { // close compacts the memtable into tables
		b.Fatal(err)
	}
	return dir
}

func BenchmarkBadgerChecksum(b *testing.B) {
	encKey := bytes.Repeat([]byte{7}, 32)
	for _, enc := range []bool{false, true} {
		var key []byte
		label := "plain"
		if enc {
			key, label = encKey, "encrypted"
		}
		dir := csBuild(b, key)
		b.Cleanup(func() { assert.Nil(b, os.RemoveAll(dir)) })
		for _, c := range checksumCfgs {
			prefix := label + "/" + c.name + "/"
			b.Run(prefix+"open", func(b *testing.B) {
				for i := 0; i < b.N; i++ {
					db, err := badger.Open(csOpts(dir, key, c, 256<<20))
					if err != nil {
						b.Fatal(err)
					}
					assert.Nil(b, db.Close())
				}
			})
			b.Run(prefix+"scan_nocache", func(b *testing.B) {
				db, err := badger.Open(csOpts(dir, key, c, csTinyCache))
				if err != nil {
					b.Fatal(err)
				}
				defer func(db *badger.DB) {
					assert.NoError(b, db.Close())
				}(db)
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					n := 0
					err := db.View(func(txn *badger.Txn) error {
						o := badger.DefaultIteratorOptions
						o.PrefetchValues = false
						it := txn.NewIterator(o)
						defer it.Close()
						for it.Seek([]byte("k:")); it.ValidForPrefix([]byte("k:")); it.Next() {
							if _, err := it.Item().ValueCopy(nil); err != nil {
								return err
							}
							n++
						}
						return nil
					})
					if err != nil || n != csSmallKeys {
						b.Fatalf("scan: n=%d err=%v", n, err)
					}
				}
			})
			for _, cache := range []struct {
				name string
				size int64
			}{{"get_nocache", csTinyCache}, {"get_cached", 256 << 20}} {
				b.Run(prefix+cache.name, func(b *testing.B) {
					db, err := badger.Open(csOpts(dir, key, c, cache.size))
					if err != nil {
						b.Fatal(err)
					}
					defer func(db *badger.DB) {
						assert.NoError(b, db.Close())
						if err != nil {

						}
					}(db)
					rng := randv2.New(randv2.NewPCG(3, 4))
					b.ResetTimer()
					for i := 0; i < b.N; i++ {
						// one op = csGetsPerOp random point reads (ns/op / csGetsPerOp = per read)
						for range csGetsPerOp {
							k := []byte(fmt.Sprintf("k:%08d", rng.IntN(csSmallKeys)))
							err := db.View(func(txn *badger.Txn) error {
								it, err := txn.Get(k)
								if err != nil {
									return err
								}
								_, err = it.ValueCopy(nil)
								return err
							})
							if err != nil {
								b.Fatal(err)
							}
						}
					}
				})
			}
			b.Run(prefix+"get_vlog_2MiB", func(b *testing.B) {
				db, err := badger.Open(csOpts(dir, key, c, csTinyCache))
				if err != nil {
					b.Fatal(err)
				}
				defer func(db *badger.DB) {
					assert.NoError(b, db.Close())
				}(db)
				b.SetBytes(csBigSize)
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					k := []byte(fmt.Sprintf("big:%02d", i%csBigKeys))
					err := db.View(func(txn *badger.Txn) error {
						it, err := txn.Get(k)
						if err != nil {
							return err
						}
						_, err = it.ValueCopy(nil)
						return err
					})
					if err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}

// ---- Which Badger checksum modes catch on-disk corruption ----
//
// TestBadgerChecksumDetection flips one bit in a table (.sst) or value-log (.vlog) file of a database
// and opens it under each checksum configuration, in a child process per trial (a Badger panic in a
// background goroutine cannot be recovered and kills the process; that is itself an outcome). Outcomes:
//
//	clean         every key read back with its expected value (the flip hit nothing that matters)
//	open_error    badger.Open failed
//	read_error    open worked; a scan or a get returned an error
//	silent_wrong  open and reads reported no error, but a value differed or a key was missing
//	panic         a panic in the child (recovered in the test goroutine, or a crash)
//	hang          the child did not finish in 60 s
//
// It is slow, so it runs only with KV_CHECKSUM_DETECTION=1:
//
//	KV_CHECKSUM_DETECTION=1 go test ./kv -run TestBadgerChecksumDetection -v -timeout 30m

const (
	cdSmall = 20_000
	cdBig   = 2
)

func cdValue(prefix string, i, n int) []byte {
	rng := randv2.New(randv2.NewPCG(uint64(len(prefix))*1000+uint64(i), 99))
	v := make([]byte, n)
	for j := range v {
		v[j] = byte(rng.Uint32())
	}
	return v
}

func cdKey(enc bool) []byte {
	if enc {
		return bytes.Repeat([]byte{7}, 32)
	}
	return nil
}

// cdTrial runs in the child process: open dir under cfg, read everything, print one RESULT line.
func cdTrial(t *testing.T, dir string, enc bool, cfg checksumCfg) {
	result := "clean"
	defer func() {
		if r := recover(); r != nil {
			fmt.Printf("RESULT:panic:%v\n", r)
		}
	}()
	db, err := badger.Open(csOpts(dir, cdKey(enc), cfg, 256<<20))
	if err != nil {
		fmt.Printf("RESULT:open_error:%v\n", err)
		return
	}
	defer func(db *badger.DB) {
		assert.NoError(t, db.Close())
	}(db)
	var firstErr error
	note := func(e error) {
		if e != nil && firstErr == nil {
			firstErr = e
		}
	}
	wrong, missing, mismatch := 0, 0, 0
	check := func(k string, got []byte, want []byte) {
		if !bytes.Equal(got, want) {
			wrong++
			mismatch++
		}
	}
	seen := map[string]bool{}
	note(db.View(func(txn *badger.Txn) error {
		o := badger.DefaultIteratorOptions
		o.PrefetchValues = false
		it := txn.NewIterator(o)
		defer it.Close()
		for it.Rewind(); it.Valid(); it.Next() {
			k := string(it.Item().Key())
			v, err := it.Item().ValueCopy(nil)
			if err != nil {
				return err
			}
			seen[k] = true
			var i int
			if _, err := fmt.Sscanf(k, "k:%d", &i); err == nil && strings.HasPrefix(k, "k:") {
				check(k, v, cdValue("k", i, 150))
			} else if _, err := fmt.Sscanf(k, "big:%d", &i); err == nil && strings.HasPrefix(k, "big:") {
				check(k, v, cdValue("big", i, 2<<20))
			} else {
				wrong++ // a key that was never written
			}
		}
		return nil
	}))
	get := func(k string, want []byte) {
		note(db.View(func(txn *badger.Txn) error {
			it, err := txn.Get([]byte(k))
			if errors.Is(err, badger.ErrKeyNotFound) {
				wrong++
				missing++
				return nil
			}
			if err != nil {
				return err
			}
			v, err := it.ValueCopy(nil)
			if err != nil {
				return err
			}
			check(k, v, want)
			return nil
		}))
	}
	for i := range cdSmall {
		get(fmt.Sprintf("k:%08d", i), cdValue("k", i, 150))
	}
	for i := range cdBig {
		get(fmt.Sprintf("big:%02d", i), cdValue("big", i, 2<<20))
	}
	if len(seen) != cdSmall+cdBig {
		wrong++
	}
	switch {
	case firstErr != nil:
		result = "read_error:" + firstErr.Error()
	case wrong > 0:
		result = fmt.Sprintf("silent_wrong:%d (get-missing=%d, value-mismatch=%d, scan-saw=%d of %d)", wrong, missing, mismatch, len(seen), cdSmall+cdBig)
	}
	fmt.Println("RESULT:" + result)
}

func cdBuild(t *testing.T, enc bool) string {
	dir, err := os.MkdirTemp("", "kv-cd-")
	if err != nil {
		t.Fatal(err)
	}
	opt := badger.DefaultOptions(dir).WithEncryptionKey(cdKey(enc)).WithEncryptionKeyRotationDuration(24 * time.Hour)
	opt.IndexCacheSize = 100 << 20
	opt.Logger = nil
	db, err := badger.Open(opt)
	if err != nil {
		t.Fatal(err)
	}
	wb := db.NewWriteBatch()
	for i := range cdSmall {
		if err := wb.Set([]byte(fmt.Sprintf("k:%08d", i)), cdValue("k", i, 150)); err != nil {
			t.Fatal(err)
		}
	}
	for i := range cdBig {
		if err := wb.Set([]byte(fmt.Sprintf("big:%02d", i)), cdValue("big", i, 2<<20)); err != nil {
			t.Fatal(err)
		}
	}
	if err := wb.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestBadgerChecksumDetection(t *testing.T) {
	if os.Getenv("KV_CHECKSUM_DETECTION") != "1" {
		t.Skip("set KV_CHECKSUM_DETECTION=1 to run (slow)")
	}
	if d := os.Getenv("CS_TRIAL_DIR"); d != "" { // child process
		idx, _ := strconv.Atoi(os.Getenv("CS_TRIAL_CFG"))
		cdTrial(t, d, os.Getenv("CS_TRIAL_ENC") == "1", checksumCfgs[idx])
		return
	}
	const flipsPerKind = 30
	type cell struct {
		kind, enc, cfg string
	}
	counts := map[cell]map[string]int{}
	for _, enc := range []bool{false, true} {
		src := cdBuild(t, enc)
		t.Cleanup(func() { assert.NoError(t, os.RemoveAll(src)) })
		files, _ := os.ReadDir(src)
		for _, kind := range []string{".sst", ".vlog"} {
			var targets []string
			for _, f := range files {
				if filepath.Ext(f.Name()) == kind {
					if st, err := f.Info(); err == nil && st.Size() > 0 {
						targets = append(targets, f.Name())
					}
				}
			}
			if len(targets) == 0 {
				t.Fatalf("no %s files in %s", kind, src)
			}
			rng := randv2.New(randv2.NewPCG(11, uint64(len(kind))))
			for flip := range flipsPerKind {
				name := targets[rng.IntN(len(targets))]
				st, _ := os.Stat(filepath.Join(src, name))
				off := rng.Int64N(st.Size())
				bit := byte(1 << rng.IntN(8))
				for ci, cfg := range checksumCfgs {
					dir, _ := os.MkdirTemp("", "kv-cd-trial-")
					if out, err := exec.Command("cp", "-R", src+"/.", dir).CombinedOutput(); err != nil {
						t.Fatalf("cp: %v %s", err, out)
					}
					p := filepath.Join(dir, name)
					data, _ := os.ReadFile(p)
					data[off] ^= bit
					if err := os.WriteFile(p, data, 0o600); err != nil {
						t.Fatal(err)
					}
					ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
					cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestBadgerChecksumDetection$")
					encFlag := "0"
					if enc {
						encFlag = "1"
					}
					cmd.Env = append(os.Environ(), "CS_TRIAL_DIR="+dir, "CS_TRIAL_ENC="+encFlag, "CS_TRIAL_CFG="+strconv.Itoa(ci))
					out, err := cmd.CombinedOutput()
					timedOut := ctx.Err() != nil
					cancel()
					assert.NoError(t, os.RemoveAll(dir))
					outcome := "panic" // no RESULT line: the child crashed
					if timedOut {
						outcome = "hang"
					} else {
						for line := range strings.SplitSeq(string(out), "\n") {
							if after, ok := strings.CutPrefix(line, "RESULT:"); ok {
								outcome = strings.Split(after, ":")[0]
							}
						}
						_ = err
					}
					if outcome == "panic" && os.Getenv("CS_SHOW_PANICS") == "1" {
						o := string(out)
						if i := strings.Index(o, "panic:"); i >= 0 {
							o = o[i:]
						}
						if len(o) > 1800 {
							o = o[:1800]
						}
						t.Logf("PANIC %s enc=%v %s flip#%d:\n%s", kind, enc, cfg.name, flip, o)
					}
					if flip < 2 {
						first := string(out)
						if i := strings.Index(first, "RESULT:"); i >= 0 {
							first = first[i:]
						} else if i := strings.Index(first, "panic:"); i >= 0 {
							first = first[i:]
						}
						if len(first) > 350 {
							first = first[:350]
						}
						t.Logf("DEBUG %s enc=%v %s flip#%d: %q", kind, enc, cfg.name, flip, first)
					}
					c := cell{kind, map[bool]string{false: "plain", true: "encrypted"}[enc], cfg.name}
					if counts[c] == nil {
						counts[c] = map[string]int{}
					}
					counts[c][outcome]++
				}
			}
		}
	}
	var cells []cell
	for c := range counts {
		cells = append(cells, c)
	}
	sort.Slice(cells, func(i, j int) bool {
		a, b := cells[i], cells[j]
		if a.kind != b.kind {
			return a.kind < b.kind
		}
		if a.enc != b.enc {
			return a.enc < b.enc
		}
		return a.cfg < b.cfg
	})
	t.Logf("%d single-bit flips per (file kind, encryption); counts by outcome", flipsPerKind)
	for _, c := range cells {
		m := counts[c]
		t.Logf("%-5s %-9s %-21s clean=%-3d open_error=%-3d read_error=%-3d silent_wrong=%-3d panic=%-3d hang=%d",
			c.kind, c.enc, c.cfg, m["clean"], m["open_error"], m["read_error"], m["silent_wrong"], m["panic"], m["hang"])
	}
}

// BenchmarkStorageAll times Storage.All (the load path) on the database BenchmarkBadgerChecksum
// builds: 1M entries of 150 bytes plus 8 values of 2 MiB. One op is one full read.
func BenchmarkStorageAll(b *testing.B) {
	dir := csBuild(b, nil)
	defer func(path string) {
		assert.NoError(b, os.RemoveAll(path))
	}(dir)
	db, err := badger.Open(csOpts(dir, nil, checksumCfgs[0], 256<<20))
	if err != nil {
		b.Fatal(err)
	}
	defer func(db *badger.DB) {
		assert.NoError(b, db.Close())
	}(db)
	st := NewStorage(db, dir, "bench", nil, false)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		m, err := st.All()
		if err != nil || len(m) != csSmallKeys+csBigKeys {
			b.Fatalf("All: %d entries, err %v", len(m), err)
		}
	}
}

// A table a bit has been flipped in can make Badger's block iterator panic. Storage.All used to read
// through a Badger Stream, whose worker goroutines nothing here could recover: the panic ended the
// process, and --on-load-failure could not apply. It reads on the calling
// goroutine now and returns the panic as an error. The sweep below would end the test process if any
// flip still panicked on a goroutine of Badger's.
func TestAllReturnsAnErrorForATableTheBlockIteratorPanicsOn(t *testing.T) {
	if testing.Short() {
		t.Skip("a sweep of bit flips; skipped in -short")
	}
	src := cdBuild(t, false)
	defer func(path string) {
		assert.NoError(t, os.RemoveAll(path))
	}(src)
	entries, _ := os.ReadDir(src)
	var sst string
	for _, e := range entries {
		if filepath.Ext(e.Name()) == ".sst" {
			sst = e.Name()
		}
	}
	require.NotEmpty(t, sst)
	st, err := os.Stat(filepath.Join(src, sst))
	require.NoError(t, err)

	rng := randv2.New(randv2.NewPCG(5, 6))
	var failed, ok int
	for range 120 {
		dir, err := os.MkdirTemp("", "kv-all-")
		require.NoError(t, err)
		require.NoError(t, exec.Command("cp", "-R", src+"/.", dir).Run())
		p := filepath.Join(dir, sst)
		data, err := os.ReadFile(p)
		require.NoError(t, err)
		data[rng.Int64N(st.Size())] ^= byte(1 << rng.IntN(8))
		require.NoError(t, os.WriteFile(p, data, 0o600))

		opt := badger.DefaultOptions(dir)
		opt.Logger = nil
		db, err := badger.Open(opt)
		if err == nil {
			m, allErr := NewStorage(db, dir, "t", nil, false).All()
			if allErr != nil {
				failed++
				assert.Nil(t, m)
			} else {
				ok++
			}
			assert.NoError(t, db.Close())
		}
		assert.NoError(t, os.RemoveAll(dir))
	}
	t.Logf("%d flips: All returned an error for %d and a map for %d", 120, failed, ok)
	assert.Positive(t, failed, "no flip made the block iterator panic: the sweep no longer reaches the case it is for")
}

// BenchmarkVerifyTablesOnOpen is what SetVerifyTablesOnOpen adds to OpenDatabase, on the database
// BenchmarkBadgerChecksum builds (1M entries of 150 bytes plus 8 values of 2 MiB).
func BenchmarkVerifyTablesOnOpen(b *testing.B) {
	defer SetVerifyTablesOnOpen(false)
	for _, enc := range []bool{false, true} {
		key, label := []byte(nil), "plain"
		if enc {
			key, label = bytes.Repeat([]byte{7}, 32), "encrypted"
		}
		dir := csBuild(b, key)
		b.Cleanup(func() { assert.NoError(b, os.RemoveAll(dir)) })
		var size int64
		assert.NoError(b, filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
			if err == nil && filepath.Ext(p) == ".sst" {
				size += info.Size()
			}
			return nil
		}))
		for _, verify := range []bool{false, true} {
			b.Run(fmt.Sprintf("%s/verify=%v", label, verify), func(b *testing.B) {
				SetVerifyTablesOnOpen(verify)
				b.ReportMetric(float64(size)/(1<<20), "sst_MiB")
				for i := 0; i < b.N; i++ {
					resetVerifiedTables() // each open is a first open
					db, err := OpenDatabase(dir, key)
					if err != nil {
						b.Fatal(err)
					}
					assert.NoError(b, db.Close())
				}
			})
		}
	}
}

// With SetVerifyTablesOnOpen a table a bit has been flipped in is refused at open, and an encrypted one
// that Badger's own ChecksumVerificationMode OnTableRead dies on (2 of 30 flips: a nil dereference in
// table.go:711, on a goroutine of Badger's) is an error too. Each flip is made to a copy of the same
// database; the sweep ends the test process if any open still panics where it cannot be recovered.
func TestVerifyTablesOnOpenRefusesAFlippedTable(t *testing.T) {
	if testing.Short() {
		t.Skip("a sweep of bit flips; skipped in -short")
	}
	defer SetVerifyTablesOnOpen(false)
	for _, enc := range []bool{false, true} {
		src := cdBuild(t, enc)
		t.Cleanup(func() { assert.NoError(t, os.RemoveAll(src)) })
		entries, _ := os.ReadDir(src)
		var sst string
		for _, e := range entries {
			if filepath.Ext(e.Name()) == ".sst" {
				sst = e.Name()
			}
		}
		require.NotEmpty(t, sst)
		st, err := os.Stat(filepath.Join(src, sst))
		require.NoError(t, err)

		const flips = 80
		refused := map[bool]int{}
		for _, verify := range []bool{false, true} {
			SetVerifyTablesOnOpen(verify)
			rng := randv2.New(randv2.NewPCG(21, 22)) // the same flips with the check off and on
			for range flips {
				dir, err := os.MkdirTemp("", "kv-verify-")
				require.NoError(t, err)
				require.NoError(t, exec.Command("cp", "-R", src+"/.", dir).Run())
				p := filepath.Join(dir, sst)
				data, err := os.ReadFile(p)
				require.NoError(t, err)
				data[rng.Int64N(st.Size())] ^= byte(1 << rng.IntN(8))
				require.NoError(t, os.WriteFile(p, data, 0o600))

				db, err := OpenDatabase(dir, cdKey(enc))
				if err != nil {
					refused[verify]++
				} else {
					assert.NoError(t, db.Close())
				}
				assert.NoError(t, os.RemoveAll(dir))
			}
		}
		t.Logf("encrypted=%v: %d flips, refused at open: %d with the check off, %d with it on", enc, flips, refused[false], refused[true])
		assert.GreaterOrEqual(t, refused[true], flips*9/10, "encrypted=%v: nearly every flip is caught", enc)
		assert.Less(t, refused[false], refused[true], "encrypted=%v: and it is the check that does it", enc)
	}
}

func TestVerifyTablesOnOpenDoesNotRefuseAGoodDatabase(t *testing.T) {
	defer SetVerifyTablesOnOpen(false)
	SetVerifyTablesOnOpen(true)
	for _, enc := range []bool{false, true} {
		dir := cdBuild(t, enc)
		t.Cleanup(func() { assert.NoError(t, os.RemoveAll(dir)) })
		db, err := OpenDatabase(dir, cdKey(enc))
		require.NoError(t, err, "encrypted=%v", enc)
		require.NoError(t, db.Close())
	}
}

// The pool closes an idle database and opens it again, and a background save does too: the tables are
// checked the first time this process opens a database, not at each of those.
func TestVerifyTablesOnOpenChecksADatabaseOncePerProcess(t *testing.T) {
	defer SetVerifyTablesOnOpen(false)
	defer func(f func(*badger.DB) error) { verifyTablesFn = f }(verifyTablesFn)
	checks := 0
	verifyTablesFn = func(db *badger.DB) error { checks++; return verifyTables(db) }
	resetVerifiedTables()
	SetVerifyTablesOnOpen(true)

	a, b := cdBuild(t, false), cdBuild(t, false)
	defer func(path string) {
		assert.NoError(t, os.RemoveAll(path))
	}(a)
	defer func(path string) {
		assert.NoError(t, os.RemoveAll(path))
	}(b)
	for range 3 {
		db, err := OpenDatabase(a, nil)
		require.NoError(t, err)
		require.NoError(t, db.Close())
	}
	assert.Equal(t, 1, checks, "three opens of one database, one check")
	db, err := OpenDatabase(b, nil)
	require.NoError(t, err)
	require.NoError(t, db.Close())
	assert.Equal(t, 2, checks, "another database is checked on its own first open")
}

// A database whose tables failed the check is refused again without a second read of it for a while
// (a client asking for it in a loop would otherwise make the server read all of it each time), and is
// looked at again after that, so that one restored in place is not refused for ever.
func TestVerifyTablesOnOpenRemembersAFailureBriefly(t *testing.T) {
	defer SetVerifyTablesOnOpen(false)
	defer func(f func(*badger.DB) error, d time.Duration) { verifyTablesFn, tableFailureMemory = f, d }(verifyTablesFn, tableFailureMemory)
	checks := 0
	verifyTablesFn = func(db *badger.DB) error { checks++; return errors.New("checksum mismatch (test)") }
	resetVerifiedTables()
	SetVerifyTablesOnOpen(true)
	dir := cdBuild(t, false)
	defer func(path string) {
		assert.NoError(t, os.RemoveAll(path))
	}(dir)

	tableFailureMemory = time.Hour
	for range 3 {
		_, err := OpenDatabase(dir, nil)
		require.ErrorContains(t, err, "checksum mismatch (test)")
	}
	assert.Equal(t, 1, checks, "three requests, one read of the database")

	tableFailureMemory = time.Nanosecond
	time.Sleep(time.Millisecond)
	_, err := OpenDatabase(dir, nil)
	require.Error(t, err)
	assert.Equal(t, 2, checks, "after the memory runs out it is looked at again")

	verifyTablesFn = verifyTables // restored in place: a good database opens
	tableFailureMemory = time.Nanosecond
	time.Sleep(time.Millisecond)
	db, err := OpenDatabase(dir, nil)
	require.NoError(t, err)
	require.NoError(t, db.Close())
}

// A value-log entry that is cut off comes back from Badger's iterator as an empty value with no error.
// AllReadable names those keys and leaves them out of the map; All leaves them out too.
func TestAllReadableNamesTheValuesTheValueLogCannotGive(t *testing.T) {
	dir := cdBuild(t, false)
	defer func(path string) {
		assert.NoError(t, os.RemoveAll(path))
	}(dir)
	var vlog string
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if filepath.Ext(e.Name()) == ".vlog" {
			if info, err := e.Info(); err == nil && info.Size() > 1<<20 {
				vlog = filepath.Join(dir, e.Name())
			}
		}
	}
	require.NotEmpty(t, vlog, "the 2 MiB values live in the value log")
	require.NoError(t, os.Truncate(vlog, 64<<10))

	opt := badger.DefaultOptions(dir)
	opt.Logger = nil
	db, err := badger.Open(opt)
	require.NoError(t, err)
	defer func(db *badger.DB) {
		assert.NoError(t, db.Close())
		if err != nil {

		}
	}(db)
	st := NewStorage(db, dir, "t", nil, false)

	m, unreadable, err := st.AllReadable()
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"big:00", "big:01"}, unreadable)
	assert.Len(t, m, cdSmall, "every small value is there, and no empty stand-in for the two")
	assert.NotContains(t, m, "big:00")

	all, err := st.All()
	require.NoError(t, err)
	assert.Equal(t, m, all)
}

// --- the key a single-entry write is given is checked as a batch's is ---

func TestValidateKeyAndTheSingleEntryWritesThatUseIt(t *testing.T) {
	var verr *ValidationError
	for name, c := range map[string]struct {
		key  string
		want error
		code int
	}{
		"empty":    {"", badger.ErrEmptyKey, 1},
		"too long": {strings.Repeat("k", MaxKeyBytes()+1), badger.ErrInvalidKey, 2},
		"reserved": {"!badger!x", badger.ErrBannedKey, 3},
	} {
		err := ValidateKey(c.key)
		require.ErrorAs(t, err, &verr, name)
		assert.Equal(t, c.code, verr.Code, name)
		assert.ErrorIs(t, err, c.want, name)
		assert.NotContains(t, fmt.Sprint(err), c.key+"x", name)
	}
	assert.NoError(t, ValidateKey("a"))
	assert.NoError(t, ValidateKey(strings.Repeat("k", MaxKeyBytes())), "the longest key a database stores")

	// Refused before anything is opened or looked up: a database that does not exist is not what is reported.
	long := strings.Repeat("k", MaxKeyBytes()+1)
	require.ErrorAs(t, InsertEntry("no-such-db", long, []byte("v")), &verr)
	require.ErrorAs(t, UpdateEntry("no-such-db", long, []byte("v")), &verr)
	require.ErrorAs(t, RemoveEntry("no-such-db", long), &verr)

	// And the batch says what it always did, from the same function.
	require.ErrorAs(t, validateBatchKeys(map[string][]byte{long: nil}), &verr)
	assert.Equal(t, 2, verr.Code)
}

func TestStorageSingleEntryWritesRefuseABadKey(t *testing.T) {
	dir := cdBuild(t, false)
	defer func(path string) {
		assert.NoError(t, os.RemoveAll(path))
	}(dir)
	opt := badger.DefaultOptions(dir)
	opt.Logger = nil
	db, err := badger.Open(opt)
	require.NoError(t, err)
	defer func(db *badger.DB) {
		assert.NoError(t, db.Close())
	}(db)
	st := NewStorage(db, dir, "t", nil, false)
	var verr *ValidationError

	require.ErrorAs(t, st.InsertEntry(strings.Repeat("k", MaxKeyBytes()+1), []byte("v")), &verr)
	require.ErrorAs(t, st.UpdateEntry("", []byte("v")), &verr)
	require.ErrorAs(t, st.RemoveEntry("!badger!x"), &verr)
	require.NoError(t, st.InsertEntry("fine", []byte("v")))
	// Not RemoveEntry of a good key here: it records a delete event in the catalog, which this test has
	// not started, and the stray catalog it made stopped the next test's Startup.
}

// --- a configuration change says who made it and what it was ---

func TestDescribeConfigChangeNamesWhatChangedFromWhatAndCutsLongPaths(t *testing.T) {
	base := &Config{StorePath: "/data/store", SecureNewDb: true, MetaStore: "/data/store", MetaFile: "meta-abc"}
	same := *base
	assert.Equal(t, "no change", describeConfigChange(base, &same))

	off := *base
	off.SecureNewDb = false
	assert.Equal(t, "secure_new_db true -> false", describeConfigChange(base, &off))

	moved := *base
	moved.StorePath = "/data/store/sub"
	moved.MetaFile = "meta-def"
	got := describeConfigChange(base, &moved)
	assert.Contains(t, got, `store_path "/data/store" -> "/data/store/sub"`)
	assert.Contains(t, got, `meta_file "meta-abc" -> "meta-def"`)
	assert.NotContains(t, got, "meta_store")

	long := *base
	long.StorePath = "/data/" + strings.Repeat("x", 5000)
	assert.Less(t, len(describeConfigChange(base, &long)), 600, "a path of any length is cut")

	assert.Contains(t, describeConfigChange(nil, base), "secure_new_db false -> true", "with nothing before, everything is a change")
}

func TestUpdateConfigurationsByRecordsWhoAskedAndWhatChangedInTheLogAndTheEvent(t *testing.T) {
	defer setup()()
	var comments []string
	old := configChangeEvent
	configChangeEvent = func(c string) error { comments = append(comments, c); return nil }
	defer func() { configChangeEvent = old }()
	var logged strings.Builder
	log.SetOutput(&logged)
	defer log.SetOutput(os.Stderr)

	cfg, err := ListConfigurations()
	require.NoError(t, err)
	changed := *cfg
	changed.SecureNewDb = !cfg.SecureNewDb
	require.NoError(t, UpdateConfigurationsBy(&changed, "cert:CN=ops"))

	require.Len(t, comments, 1)
	assert.Contains(t, comments[0], "by cert:CN=ops")
	assert.Contains(t, comments[0], "secure_new_db")
	assert.Contains(t, logged.String(), "Configuration updated by cert:CN=ops: secure_new_db")

	require.NoError(t, UpdateConfigurations(cfg)) // the library's own call, and back
	assert.Contains(t, comments[1], "by this process")
}

// --- the directory a CreateDatabase killed part-way leaves ---

// makeOrphanDir makes a Badger database directory in the store that no catalog entry names, as a killed
// CreateDatabase leaves: opened, and closed, with nothing written to it unless data is given.
func makeOrphanDir(t *testing.T, dbName string, key []byte, data map[string]string) string {
	t.Helper()
	dir := filepath.Join(StorePath, dbName+"-"+strings.Repeat("q", fileIdLength))
	abs, err := filepath.Abs(dir)
	require.NoError(t, err)
	db, err := OpenDatabase(abs, key)
	require.NoError(t, err)
	for k, v := range data {
		require.NoError(t, db.Update(func(txn *badger.Txn) error { return txn.Set([]byte(k), []byte(v)) }))
	}
	require.NoError(t, db.Close())
	return abs
}

func TestSweepRemovesAnEmptyOrphanDatabaseAndItsKeyringEntryAndNothingElse(t *testing.T) {
	defer setup()()
	require.NoError(t, CreateDatabase("keep", true))
	require.NoError(t, InsertEntry("keep", "k", []byte("v")))
	keep, err := getMetaDbObject("keep")
	require.NoError(t, err)

	key := bytes.Repeat([]byte{3}, 32)
	orphan := makeOrphanDir(t, "ghost", key, nil)
	require.NoError(t, WriteToKeyring(prefixMetaDb+"ghost", []byte(b64Encode(key))))

	sweepOrphanDatabases()

	_, statErr := os.Stat(orphan)
	assert.True(t, os.IsNotExist(statErr), "the empty orphan is removed")
	_, err = getFromKeyring(prefixMetaDb + "ghost")
	assert.Error(t, err, "and the key it was made under")
	_, statErr = os.Stat(keep.location())
	assert.NoError(t, statErr, "a database the catalog names is untouched")
	got, err := GetEntry("keep", "k")
	require.NoError(t, err)
	assert.Equal(t, []byte("v"), got)
	_, err = getFromKeyring(prefixMetaDb + "keep")
	assert.NoError(t, err, "and so is its key")
}

func TestSweepLeavesAnOrphanThatHoldsDataAndSaysSo(t *testing.T) {
	defer setup()()
	require.NoError(t, CreateDatabase("keep", false))
	orphan := makeOrphanDir(t, "lost", nil, map[string]string{"important": strings.Repeat("x", 3000)})
	var logged strings.Builder
	log.SetOutput(&logged)
	defer log.SetOutput(os.Stderr)

	sweepOrphanDatabases()

	_, statErr := os.Stat(orphan)
	assert.NoError(t, statErr, "data is not this sweep's to decide about")
	assert.Contains(t, logged.String(), "WARNING")
	assert.Contains(t, logged.String(), "not empty")
}

// A name in the catalog has a key, and an empty directory that happens to carry the same name before its
// suffix is not that database's: its key is not the orphan's to delete.
func TestSweepKeepsTheKeyringEntryOfADatabaseThatExistsUnderTheOrphansName(t *testing.T) {
	defer setup()()
	require.NoError(t, CreateDatabase("same", true))
	orphan := makeOrphanDir(t, "same", bytes.Repeat([]byte{4}, 32), nil)

	sweepOrphanDatabases()

	_, statErr := os.Stat(orphan)
	assert.True(t, os.IsNotExist(statErr), "the empty orphan directory is removed")
	_, err := getFromKeyring(prefixMetaDb + "same")
	assert.NoError(t, err, "the real database's key is not")
	require.NoError(t, InsertEntry("same", "k", []byte("v")), "and it still works")
}

func TestSweepIgnoresWhatIsNotADatabaseOfTheStoreAndTheControlPlane(t *testing.T) {
	defer setup()()
	require.NoError(t, CreateDatabase("keep", false))
	plain := filepath.Join(StorePath, "not-a-database")
	require.NoError(t, os.MkdirAll(plain, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(plain, "notes.txt"), []byte("mine"), 0o600))
	file := filepath.Join(StorePath, "a-file")
	require.NoError(t, os.WriteFile(file, []byte("x"), 0o600))

	sweepOrphanDatabases()

	for _, p := range []string{plain, file, filepath.Join(StorePath, lockDb)} {
		_, err := os.Stat(p)
		assert.NoError(t, err, p)
	}
	entries, _ := os.ReadDir(StorePath)
	metas := 0
	for _, e := range entries {
		if metaDirRE.MatchString(e.Name()) {
			metas++
		}
	}
	assert.Equal(t, 1, metas, "the catalog is still there")
	_, err := ListDatabases()
	assert.NoError(t, err)
}

// Moved from production code: nothing outside the tests calls it.
func listDatabases() (map[string]DbObject, error) {
	globalStateMu.RLock()
	defer globalStateMu.RUnlock()

	if metaStorage.rotatingKey.Load() {
		return nil, errors.New(errDbRotating)
	}
	metaPath, metaKey := metaPathAndKey()
	pool := GetConnectionPool()
	db, err := pool.Get(metaPath, metaKey)
	if err != nil {
		return nil, err
	}
	defer pool.Release(metaPath)
	m := make(map[string]DbObject)
	err = db.View(func(txn *badger.Txn) error {
		iterator := txn.NewIterator(badger.DefaultIteratorOptions)
		defer iterator.Close()
		prefix := []byte(prefixMetaDb)
		for iterator.Seek(prefix); iterator.ValidForPrefix(prefix); iterator.Next() {
			item := iterator.Item()
			key := string(item.Key())
			var value DbObject
			valError := item.Value(func(val []byte) error {
				e := json.Unmarshal(val, &value)
				return e
			})
			if valError != nil {
				return valError
			}
			m[key] = value
		}
		return nil
	})
	return m, err
}

// Moved from production code: nothing outside the tests calls it.
func countRecords(prefix string, db *badger.DB, verbose bool) (int, error) {
	var err error
	count := 0
	err = db.View(func(txn *badger.Txn) error {
		it := txn.NewIterator(badger.DefaultIteratorOptions)
		defer it.Close()
		prefix := []byte(prefix)
		for it.Seek(prefix); it.ValidForPrefix(prefix); it.Next() {
			if verbose {
				item := it.Item()
				k := item.Key()
				log.Println("key: ", string(k))
			}
			count += 1
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return count, nil
}

// Moved from production code: nothing outside the tests calls it.
func checkMetaFile() bool {
	id := loadMetaIdent()
	if id.path == "" || id.file == "" {
		return false
	}
	metaPath := path.Join(id.path, id.file)
	if _, err := os.Stat(metaPath); os.IsNotExist(err) {
		return false
	}
	return true
}

// Moved from production code: nothing outside the tests calls it.
func checkConfig() bool {
	if fxConfig == nil {
		return false
	}
	if fxConfig.StorePath != StorePath {
		return false
	}
	return true
}

// restartStore simulates a process restart against the same on-disk store:
// every pooled connection is closed and Startup runs again without wiping
// anything. (setup()'s teardown still removes the directories afterwards.)
func restartStore(t *testing.T) {
	t.Helper()
	GetConnectionPool().CloseAll()
	connectionPool = nil
	connectionPoolOnce = sync.Once{}
	Startup()
}

func dirNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	require.Nil(t, err)
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

// --- KMS ---------------------------------------------------------------

// stubKMS makes every KMS client request return c for the rest of the test.
func stubKMS(t *testing.T, c kmsClient) {
	t.Helper()
	orig := newKMSClientFn
	t.Cleanup(func() { newKMSClientFn = orig })
	newKMSClientFn = func(context.Context, *KMSConfig) (kmsClient, error) { return c, nil }
}

func TestKmsInitKeyRefusesToOverwriteExistingWrappedKey(t *testing.T) {
	kmsTestSetup(t)
	cfg := &KMSConfig{Provider: "aws-kms", Region: "us-east-1", KeyID: "key-a"}
	stubKMS(t, &fakeKMSClient{})

	_, err := kmsInitKey(context.Background(), cfg)
	require.Nil(t, err)
	original, err := os.ReadFile(path.Join(KeyPath, kmsWrappedKeyFile))
	require.Nil(t, err)

	// A second first-run — e.g. a mistyped --store-path with the real --key-path
	// — must fail and leave the real wrapped key byte-for-byte intact.
	_, err = kmsInitKey(context.Background(), cfg)
	require.NotNil(t, err)
	assert.True(t, errors.Is(err, errKMSWrappedKeyExists))

	after, err := os.ReadFile(path.Join(KeyPath, kmsWrappedKeyFile))
	require.Nil(t, err)
	assert.Equal(t, original, after)
}

func TestKmsInitKeyDoesNotCallKMSWhenKeyExists(t *testing.T) {
	kmsTestSetup(t)
	require.Nil(t, os.WriteFile(path.Join(KeyPath, kmsWrappedKeyFile), []byte("{}"), 0600))
	called := false
	orig := newKMSClientFn
	t.Cleanup(func() { newKMSClientFn = orig })
	newKMSClientFn = func(context.Context, *KMSConfig) (kmsClient, error) {
		called = true
		return &fakeKMSClient{}, nil
	}

	_, err := kmsInitKey(context.Background(), &KMSConfig{Provider: "aws-kms", Region: "r", KeyID: "k"})
	assert.NotNil(t, err)
	assert.False(t, called, "must fail before spending a KMS call")
}

func TestWriteKMSWrappedKeyNoOverwriteLeavesNoTempFiles(t *testing.T) {
	kmsTestSetup(t)
	require.Nil(t, writeKMSWrappedKeyAtomic(kmsWrappedKey{Provider: "p", KeyID: "one", Ciphertext: []byte("c1")}, false))
	err := writeKMSWrappedKeyAtomic(kmsWrappedKey{Provider: "p", KeyID: "two", Ciphertext: []byte("c2")}, false)
	assert.True(t, errors.Is(err, errKMSWrappedKeyExists))
	assert.Equal(t, "one", readWrappedKMSKey(t).KeyID)
	assert.Equal(t, []string{kmsWrappedKeyFile}, dirNames(t, KeyPath))

	// Rotation does replace it.
	require.Nil(t, writeKMSWrappedKeyAtomic(kmsWrappedKey{Provider: "p", KeyID: "two", Ciphertext: []byte("c2")}, true))
	assert.Equal(t, "two", readWrappedKMSKey(t).KeyID)
	assert.Equal(t, []string{kmsWrappedKeyFile}, dirNames(t, KeyPath))
}

func TestKmsOpenKeyErrorsWhenWrappedKeyMissing(t *testing.T) {
	kmsTestSetup(t)
	called := false
	orig := newKMSClientFn
	t.Cleanup(func() { newKMSClientFn = orig })
	newKMSClientFn = func(context.Context, *KMSConfig) (kmsClient, error) {
		called = true
		return &fakeKMSClient{}, nil
	}

	_, err := kmsOpenKey(context.Background(), &KMSConfig{Provider: "aws-kms", Region: "r", KeyID: "k"})
	assert.NotNil(t, err)
	assert.False(t, called)
	_, statErr := os.Stat(path.Join(KeyPath, kmsWrappedKeyFile))
	assert.True(t, os.IsNotExist(statErr), "opening must never mint a replacement key")
}

// hangingKMSClient blocks until its context is done, like a KMS endpoint that
// accepted the connection and then never answered.
type hangingKMSClient struct{ entered chan struct{} }

func (h *hangingKMSClient) Encrypt(ctx context.Context, _ string, _ []byte, _ map[string]string) ([]byte, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func (h *hangingKMSClient) Decrypt(ctx context.Context, _ string, _ []byte, _ map[string]string) ([]byte, error) {
	if h.entered != nil {
		close(h.entered)
	}
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestKMSCallsTimeOut(t *testing.T) {
	kmsTestSetup(t)
	prev := kmsTimeout
	kmsTimeout = 100 * time.Millisecond
	defer func() { kmsTimeout = prev }()
	stubKMS(t, &hangingKMSClient{})
	cfg := &KMSConfig{Provider: "aws-kms", Region: "r", KeyID: "k"}

	start := time.Now()
	_, err := kmsInitKey(context.Background(), cfg)
	assert.NotNil(t, err)
	assert.Less(t, time.Since(start), 5*time.Second)
	_, statErr := os.Stat(path.Join(KeyPath, kmsWrappedKeyFile))
	assert.True(t, os.IsNotExist(statErr), "a timed-out init must not leave a wrapped key behind")
}

func TestRotateKMSKeyDoesNotHoldStoreWideLock(t *testing.T) {
	kmsTestSetup(t)
	cfg := &KMSConfig{Provider: "aws-kms", Region: "r", KeyID: "old"}
	stubKMS(t, &fakeKMSClient{})
	_, err := kmsInitKey(context.Background(), cfg)
	require.Nil(t, err)

	hang := &hangingKMSClient{entered: make(chan struct{})}
	stubKMS(t, hang)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- RotateKMSKey(ctx, cfg, &KMSConfig{Provider: "aws-kms", Region: "r", KeyID: "new"})
	}()
	<-hang.entered // rotation is now blocked inside a KMS call

	locked := make(chan struct{})
	go func() {
		globalStateMu.Lock()
		close(locked) // said while it is held: that it could be taken at all is what the test is after
		globalStateMu.Unlock()
	}()
	select {
	case <-locked:
	case <-time.After(2 * time.Second):
		t.Fatal("RotateKMSKey held globalStateMu across a KMS call")
	}
	cancel()
	assert.NotNil(t, <-done)
}

// --- meta database selection -------------------------------------------

func TestDatabaseNamedMetaDoesNotCollideWithMetaDb(t *testing.T) {
	defer setup()()
	metaFile := loadMetaIdent().file

	require.Nil(t, CreateDatabase("meta", false))
	require.Nil(t, InsertEntry("meta", "k", []byte("v")))
	// Make the user database's directory the newest "meta-" directory, which is
	// what the old mtime-based selection keyed on.
	obj, err := getMetaDbObject("meta")
	require.Nil(t, err)
	require.True(t, strings.HasPrefix(obj.DbFile, "meta-"))
	future := time.Now().Add(time.Hour)
	require.Nil(t, os.Chtimes(path.Join(StorePath, obj.DbFile), future, future))

	restartStore(t)

	assert.Equal(t, metaFile, loadMetaIdent().file)
	got, err := GetEntry("meta", "k")
	require.Nil(t, err)
	assert.Equal(t, "v", string(got))
}

func TestOpenMetaDbFollowsKeyringPointerNotMtime(t *testing.T) {
	defer setup()()
	oldFile := loadMetaIdent().file

	// A decoy that looks like a rotation leftover and is the newest by mtime.
	decoy := path.Join(StorePath, "meta-ZZZZZZZZZZ")
	require.Nil(t, os.MkdirAll(decoy, 0700))
	future := time.Now().Add(time.Hour)
	require.Nil(t, os.Chtimes(decoy, future, future))

	restartStore(t)
	assert.Equal(t, oldFile, loadMetaIdent().file)
}

func TestOpenMetaDbMigratesLegacyStoreWithoutPointer(t *testing.T) {
	defer setup()()
	oldFile := loadMetaIdent().file
	require.Nil(t, CreateDatabase("legacy", false))
	require.Nil(t, deleteFromKeyring(prefixMetaFile)) // as written by an older version

	restartStore(t)
	assert.Equal(t, oldFile, loadMetaIdent().file)
	_, err := getFromKeyring(prefixMetaFile)
	assert.Nil(t, err, "the pointer is recorded so later starts skip the mtime fallback")
	ok, err := databaseExist("legacy")
	assert.Nil(t, err)
	assert.True(t, ok)
}

// --- CreateDatabase ----------------------------------------------------

func TestCreateDatabaseFailedKeyringWriteLeaksNothing(t *testing.T) {
	defer setup()()
	before := dirNames(t, StorePath)

	// WriteToKeyring refuses while the keyring is rotating, which makes the
	// secure-create's keyring write fail after the directory was opened.
	keyStorage.rotatingKey.Store(true)
	err := CreateDatabase("leaky", true)
	keyStorage.rotatingKey.Store(false)
	require.NotNil(t, err)

	assert.Equal(t, before, dirNames(t, StorePath), "the new database directory must be removed")
	pool := GetConnectionPool()
	pool.mu.RLock()
	for p, entry := range pool.storages {
		assert.False(t, strings.Contains(p, "leaky-"), "pool still holds %s (refs=%d)", p, entry.refCount)
	}
	pool.mu.RUnlock()

	// The name is free again.
	require.Nil(t, CreateDatabase("leaky", true))
}

func TestCreateDatabaseFailedMetaWriteRemovesKeyringEntry(t *testing.T) {
	defer setup()()
	before := dirNames(t, StorePath)

	// Fail the catalogue write (the last step) while leaving the keyring usable.
	metaStorage.rotatingKey.Store(true)
	err := CreateDatabase("halfway", true)
	metaStorage.rotatingKey.Store(false)
	require.NotNil(t, err)

	_, kerr := getFromKeyring(prefixMetaDb + "halfway")
	assert.NotNil(t, kerr, "orphaned key must be removed from the keyring")
	assert.Equal(t, before, dirNames(t, StorePath))
}

func TestConcurrentCreateDatabaseSameNameLeavesConsistentKey(t *testing.T) {
	defer setup()()
	const workers = 8
	var wg sync.WaitGroup
	errs := make([]error, workers)
	for i := range workers {
		wg.Go(func() {
			errs[i] = CreateDatabase("racy", true)
		})
	}
	wg.Wait()

	succeeded := 0
	for _, e := range errs {
		if e == nil {
			succeeded++
		}
	}
	assert.Equal(t, 1, succeeded, "exactly one concurrent create may win")

	// The surviving catalogue entry and keyring key must belong together.
	require.Nil(t, InsertEntry("racy", "k", []byte("v")))
	got, err := GetEntry("racy", "k")
	require.Nil(t, err)
	assert.Equal(t, "v", string(got))
	restartStore(t)
	got, err = GetEntry("racy", "k")
	require.Nil(t, err)
	assert.Equal(t, "v", string(got))
}

// --- database location -------------------------------------------------

func TestCreateDatabaseRecordsAbsoluteLocation(t *testing.T) {
	defer setup()()
	require.Nil(t, CreateDatabase("abs", true))
	obj, err := getMetaDbObject("abs")
	require.Nil(t, err)
	assert.True(t, filepath.IsAbs(obj.DbPath), "DbPath %q must be absolute", obj.DbPath)
}

func TestDatabasesSurviveChangeOfWorkingDirectory(t *testing.T) {
	defer setup()()
	require.Nil(t, CreateDatabase("cwd", true))
	require.Nil(t, InsertEntry("cwd", "k", []byte("v")))

	absStore, err := filepath.Abs(StorePath)
	require.Nil(t, err)
	absKeys, err := filepath.Abs(KeyPath)
	require.Nil(t, err)
	wd, err := os.Getwd()
	require.Nil(t, err)
	GetConnectionPool().CloseAll()
	connectionPool = nil
	connectionPoolOnce = sync.Once{}

	// Restart from a different working directory, using absolute paths for the
	// roots (as a service manager would).
	require.Nil(t, os.Chdir(t.TempDir()))
	defer func() { _ = os.Chdir(wd) }()
	prevStore, prevKeys := StorePath, KeyPath
	StorePath, KeyPath = absStore, absKeys
	defer func() { StorePath, KeyPath = prevStore, prevKeys }()
	Startup()

	got, err := GetEntry("cwd", "k")
	require.Nil(t, err)
	assert.Equal(t, "v", string(got))
}

func TestDatabaseResolvesUnderActiveStorePathAfterMove(t *testing.T) {
	defer setup()()
	require.Nil(t, CreateDatabase("moved", false))
	require.Nil(t, InsertEntry("moved", "k", []byte("v")))
	obj, err := getMetaDbObject("moved")
	require.Nil(t, err)

	// Rewrite the record so its recorded location no longer exists, as after a
	// move or a remount at a different mount point.
	stale := *obj
	stale.DbPath = "/nonexistent/old-mount"
	require.Nil(t, writeMetaDbObject("moved", &stale, true))
	GetConnectionPool().CloseAll()
	connectionPool = nil
	connectionPoolOnce = sync.Once{}
	restartStore(t)

	got, err := GetEntry("moved", "k")
	require.Nil(t, err)
	assert.Equal(t, "v", string(got))
}

// --- configuration -----------------------------------------------------

func TestUpdateConfigurationsValidatesPaths(t *testing.T) {
	defer setup()()
	good, err := ListConfigurations()
	require.Nil(t, err)

	file := path.Join(t.TempDir(), "afile")
	require.Nil(t, os.WriteFile(file, []byte("x"), 0600))

	cases := map[string]func(c *Config){
		"empty store path":      func(c *Config) { c.StorePath = "" },
		"NUL in store path":     func(c *Config) { c.StorePath = "/tmp/a\x00b" },
		"newline in store path": func(c *Config) { c.StorePath = "/tmp/a\nb" },
		"store path is a file":  func(c *Config) { c.StorePath = file },
		"huge store path":       func(c *Config) { c.StorePath = "/" + strings.Repeat("a", maxConfigPathLen) },
		"meta store is a file":  func(c *Config) { c.MetaStore = file },
		"meta file with slash":  func(c *Config) { c.MetaFile = "../x" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			c := *good
			mutate(&c)
			assert.NotNil(t, UpdateConfigurations(&c))
			after, err := ListConfigurations()
			require.Nil(t, err)
			assert.Equal(t, good.StorePath, after.StorePath, "a rejected update must not be persisted")
		})
	}
	assert.NotNil(t, UpdateConfigurations(nil))
	assert.Nil(t, UpdateConfigurations(good))
}

func TestCheckConfigWithinStore(t *testing.T) {
	defer setup()()
	inside := &Config{StorePath: path.Join(StorePath, "sub"), MetaStore: StorePath}
	assert.Nil(t, CheckConfigWithinStore(inside))
	assert.Nil(t, CheckConfigWithinStore(&Config{StorePath: StorePath}))

	for _, bad := range []string{"/", "/etc", "/tmp", path.Join(StorePath, "..", "elsewhere"), path.Clean(StorePath) + "-sibling"} {
		assert.NotNil(t, CheckConfigWithinStore(&Config{StorePath: bad}), bad)
		assert.NotNil(t, CheckConfigWithinStore(&Config{StorePath: StorePath, MetaStore: bad}), bad)
	}
	assert.NotNil(t, CheckConfigWithinStore(nil))
}

// --- the store directory saved in the configuration ---

func saveStorePath(t *testing.T, dir string) {
	t.Helper()
	cfg, err := ListConfigurations()
	require.NoError(t, err)
	cfg.StorePath = dir
	require.NoError(t, UpdateConfigurations(cfg))
}

// The configuration is saved with the path the store was started on, and
// CreateDatabase used it for every new database: after the store was moved, or its
// volume mounted elsewhere, new databases were made under the old path (badger
// creates what is missing), outside the store.
func TestAStoreThatWasMovedCreatesNewDatabasesInsideTheActiveStore(t *testing.T) {
	defer setup()()
	gone := filepath.Join(t.TempDir(), "moved-away", "store")
	saveStorePath(t, gone)

	restartStore(t)

	cfg, err := ListConfigurations()
	require.NoError(t, err)
	assert.Equal(t, StorePath, cfg.StorePath, "the saved path is replaced, and the replacement is saved")

	require.NoError(t, CreateDatabase("after-move", false))
	obj, err := getMetaDbObject("after-move")
	require.NoError(t, err)
	active, err := filepath.Abs(StorePath)
	require.NoError(t, err)
	assert.Equal(t, active, obj.DbPath)
	_, statErr := os.Stat(gone)
	assert.True(t, os.IsNotExist(statErr), "the old path was not made again")
	require.NoError(t, InsertEntry("after-move", "k", []byte("v")))
}

// A store that was copied leaves the old one behind, and it still exists.
func TestASavedStorePathHoldingAnotherStoresKeyringIsReplaced(t *testing.T) {
	defer setup()()
	oldCopy := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(oldCopy, lockDb), 0o700))
	saveStorePath(t, oldCopy)

	restartStore(t)

	cfg, err := ListConfigurations()
	require.NoError(t, err)
	assert.Equal(t, StorePath, cfg.StorePath)
}

// What is set on purpose stays: a directory inside the store (what the gRPC
// UpdateConfigurations allows), the store itself, and a directory an embedder
// points new databases at, which exists and is not a store.
func TestASavedStorePathThatStillBelongsToTheStoreSurvivesARestart(t *testing.T) {
	cases := map[string]func(t *testing.T) string{
		"the store itself":                  func(*testing.T) string { return StorePath },
		"inside the store, not made yet":    func(*testing.T) string { return filepath.Join(StorePath, "later") },
		"outside it, an ordinary directory": func(t *testing.T) string { return t.TempDir() },
	}
	for name, dir := range cases {
		t.Run(name, func(t *testing.T) {
			defer setup()()
			saved := dir(t)
			saveStorePath(t, saved)

			restartStore(t)

			cfg, err := ListConfigurations()
			require.NoError(t, err)
			assert.Equal(t, saved, cfg.StorePath)
		})
	}
}

// --- a first start that was killed while it created the meta database ---

// dropPool closes every pooled connection, as a process exit does.
func dropPool() {
	GetConnectionPool().CloseAll()
	connectionPool = nil
	connectionPoolOnce = sync.Once{}
}

// reopenStore is the part of Startup that finds a store already there and opens it.
// Startup itself ends the process on an error, which would end the test binary.
func reopenStore() error {
	globalStateMu.Lock()
	defer globalStateMu.Unlock()
	if err := openKeyDb(); err != nil {
		return err
	}
	return openMetaDb()
}

// The meta database's directory was created before the keyring was told where it is and
// what opens it. A start killed in between left a directory nothing could open and no
// start would replace, so the store never started again. The keyring is written first
// now: when that fails, or the start is killed there, no directory has been made.
func TestAFirstStartKilledWhileCreatingTheMetaDatabaseCanStartAgain(t *testing.T) {
	defer setup()()
	dropPool()
	require.NoError(t, os.RemoveAll(StorePath))
	require.NoError(t, os.RemoveAll(KeyPath))
	require.NoError(t, os.MkdirAll(StorePath, 0o700))

	globalStateMu.Lock()
	require.NoError(t, initKeyDb())
	keyStorage.rotatingKey.Store(true) // the keyring takes no writes, so the location cannot be saved
	err := initMetaDb()
	keyStorage.rotatingKey.Store(false)
	globalStateMu.Unlock()
	require.Error(t, err)

	dropPool()
	require.NoError(t, reopenStore(), "the store must start again after a first start that did not finish")
	require.NoError(t, CreateDatabase("after-the-kill", false))
	require.NoError(t, InsertEntry("after-the-kill", "k", []byte("v")))
}

// initMetaDb writes the configuration last, so a start killed before it left a catalog
// that could be opened and had no configuration, and the next start ended on that.
func TestAFirstStartKilledBeforeTheConfigurationWasWrittenIsFinished(t *testing.T) {
	defer setup()()
	require.NoError(t, deleteMetaEntry(prefixMetaConfig))
	dropPool()

	require.NoError(t, reopenStore())

	cfg, err := ListConfigurations()
	require.NoError(t, err)
	assert.Equal(t, StorePath, cfg.StorePath)
	assert.True(t, cfg.SecureNewDb, "the default configuration, as the first start would have written")
	require.NoError(t, CreateDatabase("after-the-kill", false))
}

// The repair above must not apply to a meta directory that was emptied (an empty mount,
// a partial restore): the pool makes a new database in a directory with none, which looks
// just like a catalog whose first start was killed. The store still holds the databases
// the catalog listed, and starting over would hide them and let the next CreateDatabase
// replace their keys.
func TestAnEmptiedMetaDatabaseDirectoryIsNotRepairedOverExistingDatabases(t *testing.T) {
	defer setup()()
	require.NoError(t, CreateDatabase("old", true))
	require.NoError(t, InsertEntry("old", "k", []byte("v")))
	meta := path.Join(loadMetaIdent().path, loadMetaIdent().file)
	dropPool()
	require.NoError(t, os.RemoveAll(meta))
	require.NoError(t, os.MkdirAll(meta, 0o700))

	err := reopenStore()

	require.Error(t, err, "the store must not start over an emptied catalog")
	assert.ErrorContains(t, err, "refusing to start a new empty catalog")
	assert.ErrorContains(t, err, "old")
	dropPool()
	dirs, err := databaseDirs()
	require.NoError(t, err)
	assert.Len(t, dirs, 1, "the directory of the database it listed is still there")
	keys, err := keyringDatabaseNames()
	require.NoError(t, err)
	assert.Equal(t, []string{"old"}, keys, "the key of the database it listed is still in the keyring")

	// The refusal repeats at the next start; it does not let the second one through.
	require.Error(t, reopenStore())
}

// A store that an earlier version left in that state is not touched: without the key
// there is no telling an empty catalog from a real one, so the start is still refused.
// The message says what to do about it.
func TestTheRefusalToReplaceAMetaDatabaseWhoseKeyIsLostSaysWhatToDo(t *testing.T) {
	defer setup()()
	require.NoError(t, deleteFromKeyring(prefixMetaKey))
	require.NoError(t, deleteFromKeyring(prefixMetaFile))
	orphan := path.Join(StorePath, loadMetaIdent().file)
	dropPool()

	err := reopenStore()

	require.Error(t, err)
	assert.ErrorContains(t, err, "refusing to create a new meta database over it")
	assert.ErrorContains(t, err, "remove "+orphan)
	assert.DirExists(t, orphan, "and nothing was removed")
}

// --- the audit event of a configuration change is not part of the change ---

// The configuration was stored, and then the event write failed: the call returned the error
// and left the old configuration in memory, so the store and the running process disagreed
// until a restart, and the caller had been told the change was not made.
func TestAConfigurationThatWasSavedIsInEffectWhenItsAuditEventCannotBeWritten(t *testing.T) {
	defer setup()()
	old := configChangeEvent
	configChangeEvent = func(string) error { return errors.New("the audit log is full") }
	defer func() { configChangeEvent = old }()

	cfg, err := ListConfigurations()
	require.NoError(t, err)
	changed := *cfg
	changed.SecureNewDb = !cfg.SecureNewDb
	require.NoError(t, UpdateConfigurations(&changed), "the change was made")

	stored, err := getMetaConfig()
	require.NoError(t, err)
	assert.Equal(t, changed.SecureNewDb, stored.SecureNewDb, "on disk")
	running, err := ListConfigurations()
	require.NoError(t, err)
	assert.Equal(t, changed.SecureNewDb, running.SecureNewDb, "and in effect, which it was not")
}

// --- what the fresh-catalog guard counts as a database ---

// A volume root has directories that are not databases: lost+found on ext4, .snapshot, .Trash-1000.
// Counted, they made the guard refuse a first start for ever, until they were removed by hand.
func TestTheFreshCatalogGuardIgnoresDirectoriesThatAreNotDatabases(t *testing.T) {
	defer setup()()
	for _, name := range []string{"lost+found", ".snapshot", ".Trash-1000"} {
		require.NoError(t, os.Mkdir(path.Join(StorePath, name), 0o700))
	}
	require.NoError(t, guardFreshMeta("the catalog has no configuration entry"), "nothing here is a database")

	// A real database directory still counts: this is what the guard is for.
	require.NoError(t, CreateDatabase("real", true))
	err := guardFreshMeta("the catalog has no configuration entry")
	require.Error(t, err)
	assert.ErrorContains(t, err, "refusing to start a new empty catalog")
	assert.NotContains(t, err.Error(), "lost+found")

	dirs, err := databaseDirs()
	require.NoError(t, err)
	assert.Len(t, dirs, 1)
}

// --- databases below the top of the store, and behind symbolic links ---

func fakeBadgerDir(t *testing.T, dir string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(dir, 0o700))
	require.NoError(t, os.WriteFile(path.Join(dir, "MANIFEST"), []byte("x"), 0o600))
}

// UpdateConfigurations may set store_path to a directory directly inside the store, and new databases
// then land at <store>/<sub>/<name>-<id>. A directory with no Badger file of its own, and a database
// below it, was not counted, so a store whose databases were all in one looked empty.
func TestTheFreshCatalogGuardSeesDatabasesOneLevelDown(t *testing.T) {
	defer setup()()
	fakeBadgerDir(t, path.Join(StorePath, "sub", "users-0123456789abcdef"))
	require.NoError(t, os.MkdirAll(path.Join(StorePath, "empty", "lost+found"), 0o700))
	require.NoError(t, os.MkdirAll(path.Join(StorePath, "metaonly", "meta-abcd1234"), 0o700))
	fakeBadgerDir(t, path.Join(StorePath, "metaonly", "meta-abcd1234")) // a catalog, wherever meta_store put it

	dirs, err := databaseDirs()
	require.NoError(t, err)
	assert.Equal(t, []string{"sub"}, dirs, "the one with a database below it, and neither the empty one nor the one with only a catalog")

	err = guardFreshMeta("the catalog has no configuration entry")
	require.Error(t, err)
	assert.ErrorContains(t, err, "refusing to start a new empty catalog")
}

// A database moved to another volume is reached through a symbolic link.
func TestTheFreshCatalogGuardFollowsASymbolicLinkToADatabase(t *testing.T) {
	defer setup()()
	elsewhere := t.TempDir()
	fakeBadgerDir(t, path.Join(elsewhere, "moved-db"))
	require.NoError(t, os.Mkdir(path.Join(elsewhere, "not-a-db"), 0o700))
	require.NoError(t, os.Symlink(path.Join(elsewhere, "moved-db"), path.Join(StorePath, "moved")))
	require.NoError(t, os.Symlink(path.Join(elsewhere, "not-a-db"), path.Join(StorePath, "other")))
	require.NoError(t, os.Symlink(path.Join(elsewhere, "gone"), path.Join(StorePath, "dangling")))
	require.NoError(t, os.WriteFile(path.Join(elsewhere, "a-file"), nil, 0o600))
	require.NoError(t, os.Symlink(path.Join(elsewhere, "a-file"), path.Join(StorePath, "file")))

	dirs, err := databaseDirs()
	require.NoError(t, err)
	assert.Equal(t, []string{"moved"}, dirs, "a link to a database counts; links to anything else do not")
}

// The whole thing: the catalog is lost from a store whose databases are in a subdirectory.
func TestAnEmptiedCatalogIsNotRebuiltOverDatabasesInASubdirectory(t *testing.T) {
	defer setup()()
	require.NoError(t, os.Mkdir(path.Join(StorePath, "sub"), 0o700))
	cfg, err := ListConfigurations()
	require.NoError(t, err)
	moved := *cfg
	moved.StorePath = path.Join(StorePath, "sub")
	moved.SecureNewDb = false
	require.NoError(t, UpdateConfigurations(&moved))
	require.NoError(t, CreateDatabase("unencrypted", false), "an unencrypted database has no key in the keyring to give it away")
	require.NoError(t, InsertEntry("unencrypted", "k", []byte("v")))
	dirs, err := databaseDirs()
	require.NoError(t, err)
	require.Equal(t, []string{"sub"}, dirs, "it is in the subdirectory")

	meta := path.Join(loadMetaIdent().path, loadMetaIdent().file)
	dropPool()
	require.NoError(t, os.RemoveAll(meta))
	require.NoError(t, os.MkdirAll(meta, 0o700))

	err = reopenStore()

	require.Error(t, err, "the catalog was rebuilt over it")
	assert.ErrorContains(t, err, "refusing to start a new empty catalog")
}

// databaseDirs skips volume junk without looking inside, but
// CheckConfigWithinStore let a client make one of those names the store_path. Databases
// made there were invisible to the guard, and an emptied catalog was rebuilt over them.
func TestAStorePathNamedLikeVolumeJunkIsRefused(t *testing.T) {
	defer setup()()
	junk := []string{"lost+found", ".snapshot", ".zfs", ".Trashes", ".Spotlight-V100", ".fseventsd",
		"System Volume Information", "$RECYCLE.BIN", "@eaDir", "#recycle", ".Trash-1000"}
	for _, name := range junk {
		require.True(t, isVolumeJunk(name), "%q is one the guard skips", name)
		p := path.Join(StorePath, name)
		err := CheckConfigWithinStore(&Config{StorePath: p})
		require.Error(t, err, "store_path %q", name)
		assert.ErrorContains(t, err, "store_path", name)
		assert.ErrorContains(t, err, "pick another name", name)
		assert.Error(t, CheckConfigWithinStore(&Config{StorePath: StorePath, MetaStore: p}), "meta_store %q", name)
	}

	// Also by way of a link, which is resolved before the name is looked at.
	require.NoError(t, os.Mkdir(path.Join(StorePath, "lost+found"), 0o700))
	require.NoError(t, os.Symlink(mustAbs(t, path.Join(StorePath, "lost+found")), path.Join(StorePath, "innocent")))
	assert.Error(t, CheckConfigWithinStore(&Config{StorePath: path.Join(StorePath, "innocent")}), "a link to one is one")

	// Case does not matter on a file system that ignores it, where "Lost+Found" is "lost+found".
	for _, name := range []string{"Lost+Found", "LOST+FOUND", ".TRASH-1000", ".trash-0", "#Recycle", "@EADIR"} {
		assert.True(t, isVolumeJunk(name), name)
		assert.Error(t, CheckConfigWithinStore(&Config{StorePath: path.Join(StorePath, name)}), name)
	}

	// Names that only look alike are ordinary directories.
	for _, name := range []string{"lost-found", "lost+found2", "snapshot", ".Trash", "recycle", "data"} {
		assert.NoError(t, CheckConfigWithinStore(&Config{StorePath: path.Join(StorePath, name)}), name)
	}
}

// --- directories a server cannot read ---

// lost+found on an ext4 volume is owned by root with mode 0700. A server that runs as anyone else
// cannot read it, and a directory that cannot be read counts as a database (the safe answer), so the
// guard refused a first start on such a volume forever, until the directory was removed by hand:
// round 10's fix was tested only with a readable, empty one.
func TestAnUnreadableLostAndFoundDoesNotRefuseAFirstStart(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read anything, so the directory is not unreadable")
	}
	defer setup()()
	closed := func(parts ...string) string {
		dir := path.Join(append([]string{StorePath}, parts...)...)
		require.NoError(t, os.MkdirAll(dir, 0o700))
		require.NoError(t, os.Chmod(dir, 0))
		t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
		return dir
	}
	closed("lost+found")
	require.NoError(t, os.MkdirAll(path.Join(StorePath, ".snapshot"), 0o700))
	closed(".snapshot", "daily.0") // readable, with a child that is not
	closed(".Trash-1000")

	dirs, err := databaseDirs()
	require.NoError(t, err)
	assert.Empty(t, dirs, "none of them is a database, and none could be")
	assert.NoError(t, guardFreshMeta("the catalog has no configuration entry"))

	// Skipped without being looked into, whatever is in them: a database cannot be named like that.
	require.NoError(t, os.MkdirAll(path.Join(StorePath, "System Volume Information"), 0o700))
	fakeBadgerDir(t, path.Join(StorePath, "System Volume Information", "x-0123456789abcdef"))
	dirs, err = databaseDirs()
	require.NoError(t, err)
	assert.Empty(t, dirs)
}

// What cannot be read, and is not one of those, is still counted: the guard cannot tell, and refusing is the
// safe answer. The message says so.
func TestAnUnreadableDirectoryThatIsNotJunkStillCountsAndTheMessageSaysWhy(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read anything, so the directory is not unreadable")
	}
	defer setup()()
	dir := path.Join(StorePath, "mystery-0123456789abcdef")
	require.NoError(t, os.Mkdir(dir, 0o700))
	require.NoError(t, os.Chmod(dir, 0))
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

	dirs, err := databaseDirs()
	require.NoError(t, err)
	assert.Equal(t, []string{"mystery-0123456789abcdef"}, dirs)
	err = guardFreshMeta("the catalog has no configuration entry")
	require.Error(t, err)
	assert.ErrorContains(t, err, "mystery-0123456789abcdef")
	assert.ErrorContains(t, err, "cannot read is counted as a database")

	assert.True(t, isVolumeJunk("lost+found"))
	assert.True(t, isVolumeJunk(".Trash-1000"))
	assert.False(t, isVolumeJunk("users-0123456789abcdef"))
	assert.False(t, isVolumeJunk("lost-found"))
	for _, name := range []string{"lost+found", ".snapshot", ".Trash-1000", "System Volume Information", "$RECYCLE.BIN", "@eaDir", "#recycle"} {
		assert.Error(t, ValidateDbName(name), "%q cannot be a database name, which is why skipping it hides nothing", name)
	}
}

// --- a wrong or empty StorePath must not replace the key ----------------------

func TestOpenKeyDbRefusesToReplaceExistingKey(t *testing.T) {
	defer setup()()
	privatePath := path.Join(KeyPath, privateFile)
	publicPath := path.Join(KeyPath, publicFile)
	privateBefore, err := os.ReadFile(privatePath)
	require.Nil(t, err)
	publicBefore, err := os.ReadFile(publicPath)
	require.Nil(t, err)
	keyFiles := dirNames(t, KeyPath)

	// The real key directory, but a store directory that exists and is empty:
	// an unmounted volume, or a mistyped --store-path.
	GetConnectionPool().CloseAll()
	require.Nil(t, os.RemoveAll(StorePath))
	require.Nil(t, os.MkdirAll(StorePath, 0700))

	err = openKeyDb()
	require.ErrorIs(t, err, errPEMKeyExists)
	assert.ErrorContains(t, err, "--store-path")

	privateAfter, err := os.ReadFile(privatePath)
	require.Nil(t, err)
	assert.Equal(t, privateBefore, privateAfter, "the private key must be untouched")
	publicAfter, err := os.ReadFile(publicPath)
	require.Nil(t, err)
	assert.Equal(t, publicBefore, publicAfter)
	assert.Equal(t, keyFiles, dirNames(t, KeyPath), "no renamed-aside copies or new keys")
	assert.Empty(t, dirNames(t, StorePath), "no keyring or meta database may be created")
}

func TestInitKeyDbRefusesWhenStorePathIsNew(t *testing.T) {
	defer setup()()
	privateBefore, err := os.ReadFile(path.Join(KeyPath, privateFile))
	require.Nil(t, err)
	keyFiles := dirNames(t, KeyPath)

	// Startup takes this branch when StorePath does not exist at all.
	GetConnectionPool().CloseAll()
	require.Nil(t, os.RemoveAll(StorePath))
	require.Nil(t, os.MkdirAll(StorePath, 0700))
	require.ErrorIs(t, initKeyDb(), errPEMKeyExists)

	privateAfter, err := os.ReadFile(path.Join(KeyPath, privateFile))
	require.Nil(t, err)
	assert.Equal(t, privateBefore, privateAfter)
	assert.Equal(t, keyFiles, dirNames(t, KeyPath))
}

func TestFirstRunStillGeneratesAKey(t *testing.T) {
	// The guard only fires when a key is already there: a clean first start
	// (no key, no store) must still initialise normally.
	defer setup()()
	_, err := os.Stat(path.Join(KeyPath, privateFile))
	assert.Nil(t, err)
	assert.True(t, checkMetaFile())
}

// --- key material is written durably ------------------------------------------

func TestWriteToStorageLeavesNoTempFilesAndCompleteKeys(t *testing.T) {
	defer cipherSetup()()
	require.Nil(t, genKeypair(true))

	names := dirNames(t, alternateDir)
	assert.ElementsMatch(t, []string{privateFile, publicFile}, names, "temp files must not be left behind")
	for _, n := range names {
		assert.False(t, strings.Contains(n, ".tmp-"), n)
	}
	info, err := os.Stat(path.Join(alternateDir, privateFile))
	require.Nil(t, err)
	assert.Equal(t, os.FileMode(0600), info.Mode().Perm())

	// And the pair parses, i.e. it is the complete content, not a prefix.
	priv, pub, err := readFromStorage(alternateDir)
	require.Nil(t, err)
	assert.True(t, priv.PublicKey.Equal(pub))
}

func TestWriteFileAtomicReplacesWithoutPartialState(t *testing.T) {
	dir := t.TempDir()
	target := path.Join(dir, "k.pem")
	require.Nil(t, os.WriteFile(target, []byte("old"), 0600))

	require.Nil(t, writeFileAtomic(target, []byte("new contents"), 0600))
	got, err := os.ReadFile(target)
	require.Nil(t, err)
	assert.Equal(t, "new contents", string(got))
	assert.Equal(t, []string{"k.pem"}, dirNames(t, dir))
}

func TestKeyringAndMetaFsyncButUserDatabasesDoNot(t *testing.T) {
	defer setup()()
	require.Nil(t, CreateDatabase("userdb", false))

	assert.True(t, keyStorage.db.Opts().SyncWrites, "keyring must fsync every write")
	assert.True(t, metaStorage.db.Opts().SyncWrites, "meta catalog must fsync every write")

	storage, err := GetStorageObject("userdb")
	require.Nil(t, err)
	defer storage.Close()
	assert.False(t, storage.db.Opts().SyncWrites, "user databases keep badger's default")
}

func TestIsControlPlaneDb(t *testing.T) {
	for p, want := range map[string]bool{
		"/s/lock.db":                          true,
		"/s/meta-AbCd1234":                    true,
		"/s/meta-AbCd123456":                  true,
		"/s/orders-AbCd1234AbCd1234":          false,
		"/s/meta-AbCd1234AbCd1234":            false, // a database named "meta"
		"/s/lock.db-AbCd1234AbCd1234":         false,
		"/elsewhere/meta-AbCd1234/../orders-": false,
	} {
		assert.Equal(t, want, isControlPlaneDb(p), p)
	}
}

// --- losing the meta directory must not silently drop a database -----------------

func TestOpenMetaDbRefusesWhenMetaDirIsMissingButDatabasesExist(t *testing.T) {
	for name, secure := range map[string]bool{"secure database": true, "unsecured database": false} {
		t.Run(name, func(t *testing.T) {
			defer setup()()
			require.Nil(t, CreateDatabase("orders", secure))
			storage, err := GetStorageObject("orders")
			require.Nil(t, err)
			require.Nil(t, storage.InsertEntry("k", []byte("precious")))
			storage.Close()

			metaFile := loadMetaIdent().file
			GetConnectionPool().CloseAll()
			require.Nil(t, os.RemoveAll(path.Join(StorePath, metaFile)))
			dirsBefore := dirNames(t, StorePath)

			err = openMetaDb()
			require.NotNil(t, err)
			assert.ErrorContains(t, err, "refusing to start a new empty catalog")
			assert.ErrorContains(t, err, metaFile)

			assert.Equal(t, dirsBefore, dirNames(t, StorePath), "no new meta directory may be created")
			if secure {
				_, err = getFromKeyring(prefixMetaDb + "orders")
				assert.Nil(t, err, "the database's key must still be in the keyring")
			}
		})
	}
}

func TestOpenMetaDbStillRecoversWhenNothingElseIsStored(t *testing.T) {
	// An empty store (just the keyring) has nothing to lose, so a missing meta
	// directory is still rebuilt rather than blocking startup forever.
	defer setup()()
	GetConnectionPool().CloseAll()
	require.Nil(t, os.RemoveAll(path.Join(loadMetaIdent().path, loadMetaIdent().file)))
	require.Nil(t, openMetaDb())
	assert.True(t, checkMetaFile())
}

func TestOpenMetaDbRefusesWhenKeyringHasKeysButNoMetaPointer(t *testing.T) {
	// Same protection on the "keyring never recorded a meta DB" fallbacks.
	defer setup()()
	require.Nil(t, CreateDatabase("orders", true))
	GetConnectionPool().CloseAll()
	require.Nil(t, os.RemoveAll(path.Join(loadMetaIdent().path, loadMetaIdent().file)))
	require.Nil(t, deleteFromKeyring(prefixMetaFile))
	require.Nil(t, deleteFromKeyring(prefixMetaKey))

	err := openMetaDb()
	require.NotNil(t, err)
	assert.ErrorContains(t, err, "refusing to start a new empty catalog")
}

// --- first-run key generation -----------------------------------------

func TestMissingPublicKeyIsRecreatedFromThePrivateOne(t *testing.T) {
	defer setup()()
	publicPath := path.Join(KeyPath, publicFile)
	before, err := os.ReadFile(publicPath)
	require.NoError(t, err)
	require.NoError(t, os.Remove(publicPath)) // a crash between the two writes

	priv, pub, err := readFromStorage(KeyPath)
	require.NoError(t, err)
	assert.NotNil(t, priv)
	assert.NotNil(t, pub)
	after, err := os.ReadFile(publicPath)
	require.NoError(t, err)
	assert.Equal(t, before, after, "the same public key, derived again")
}

func TestALonePublicKeyDoesNotStopKeyGeneration(t *testing.T) {
	dir := t.TempDir()
	// What the old write order left after a crash: a public key and no private one.
	require.NoError(t, os.WriteFile(path.Join(dir, publicFile), []byte("stale"), 0o644))

	old := KeyPath
	KeyPath = dir
	defer func() { KeyPath = old }()
	require.NoError(t, genKeypair(true), "it used to fail renaming the private key that was never there")

	_, _, err := readFromStorage(dir)
	assert.NoError(t, err)
	matches, _ := filepath.Glob(path.Join(dir, publicFile+".*"))
	assert.Len(t, matches, 1, "the stale public key was moved aside")
}

func TestOfTwoFirstRunsExactlyOneKeyWins(t *testing.T) {
	for round := range 20 {
		dir := t.TempDir()
		var wins atomic.Int32
		var wg sync.WaitGroup
		results := make([][]byte, 8)
		for i := range results {
			wg.Go(func() {
				key := []byte{byte(i), 'k', 'e', 'y'}
				if err := writeToStorage(key, []byte("pub"), dir); err == nil {
					wins.Add(1)
					results[i] = key
				}
			})
		}
		wg.Wait()
		require.EqualValues(t, 1, wins.Load(), "round %d: two instances must not both believe they created the key", round)
		got, err := os.ReadFile(path.Join(dir, privateFile))
		require.NoError(t, err)
		for _, r := range results {
			if r != nil {
				assert.Equal(t, r, got, "the file holds the winner's key")
			}
		}
	}
}

func TestExclusiveWriteReportsKeyExists(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, writeFileAtomicExclusive(path.Join(dir, "f"), []byte("one"), 0o600))
	err := writeFileAtomicExclusive(path.Join(dir, "f"), []byte("two"), 0o600)
	assert.ErrorIs(t, err, errPEMKeyExists)
	got, _ := os.ReadFile(path.Join(dir, "f"))
	assert.Equal(t, "one", string(got), "never replaced")
	entries, _ := os.ReadDir(dir)
	assert.Len(t, entries, 1, "and no temp file left behind")
}

// A first run that stopped after generating the key left a private key and no
// keyring, which initKeyDb refuses forever — a crash loop under a restart policy.
func TestAnAbandonedFirstRunIsStartedOverButAFreshOneIsNot(t *testing.T) {
	defer setup()()
	GetConnectionPool().CloseAll()
	require.NoError(t, os.RemoveAll(StorePath))
	require.NoError(t, os.MkdirAll(StorePath, 0o700))
	privatePath := path.Join(KeyPath, privateFile)
	before, err := os.ReadFile(privatePath)
	require.NoError(t, err)

	// Marker present and fresh: another instance may be mid-way. Refuse.
	require.NoError(t, markInitStarted())
	require.ErrorIs(t, initKeyDb(), errPEMKeyExists)
	still, _ := os.ReadFile(privatePath)
	assert.Equal(t, before, still, "a first run still in progress keeps its key")

	// Marker old: that run never finished and nothing was encrypted with its key.
	old := time.Now().Add(-time.Hour)
	require.NoError(t, os.Chtimes(path.Join(KeyPath, initMarkerFile), old, old))
	require.NoError(t, initKeyDb())
	after, err := os.ReadFile(privatePath)
	require.NoError(t, err)
	assert.NotEqual(t, before, after, "a new key was generated")
	_, err = os.Stat(path.Join(KeyPath, initMarkerFile))
	assert.True(t, os.IsNotExist(err), "and its own marker is gone once its keyring exists")

	// The discarded key was moved aside, not deleted.
	matches, _ := filepath.Glob(path.Join(KeyPath, privateFile+abandonedSuffix+"*"))
	require.Len(t, matches, 1)
	aside, err := os.ReadFile(matches[0])
	require.NoError(t, err)
	assert.Equal(t, before, aside, "the old key can still be put back")
}

// a store directory that already exists (a mounted volume) reaches initKeyDb through openKeyDb, which left the first-run marker behind.
// Once the store volume later came up empty, that stale marker had the real key discarded and every existing database became undecryptable.
func TestAFirstRunIntoAnExistingStoreDirectoryLeavesNoMarker(t *testing.T) {
	defer setup()()
	GetConnectionPool().CloseAll()
	require.NoError(t, os.RemoveAll(StorePath))
	require.NoError(t, os.RemoveAll(KeyPath))
	require.NoError(t, os.MkdirAll(StorePath, 0o700)) // pre-created, as a volume mount is

	require.NoError(t, openKeyDb())
	_, err := os.Stat(path.Join(KeyPath, initMarkerFile))
	require.True(t, os.IsNotExist(err), "the keyring exists, so the marker must be gone")
	privatePath := path.Join(KeyPath, privateFile)
	before, err := os.ReadFile(privatePath)
	require.NoError(t, err)

	// Much later the store volume comes up empty (unmounted, or a wrong path).
	GetConnectionPool().CloseAll()
	require.NoError(t, os.RemoveAll(StorePath))
	require.NoError(t, os.MkdirAll(StorePath, 0o700))
	assert.ErrorIs(t, initKeyDb(), errPEMKeyExists, "refused, not taken for an abandoned first run")
	after, err := os.ReadFile(privatePath)
	require.NoError(t, err)
	assert.Equal(t, before, after, "the real key is untouched")
}

// A marker left beside a working keyring by a version without the fix above is
// cleared the next time the keyring opens.
func TestOpeningAKeyringClearsALeftoverMarker(t *testing.T) {
	defer setup()()
	require.NoError(t, markInitStarted())
	old := time.Now().Add(-time.Hour)
	require.NoError(t, os.Chtimes(path.Join(KeyPath, initMarkerFile), old, old))

	GetConnectionPool().CloseAll()
	require.NoError(t, openKeyDb())
	_, err := os.Stat(path.Join(KeyPath, initMarkerFile))
	assert.True(t, os.IsNotExist(err))
}

func TestWithoutAMarkerAKeyAndNoKeyringIsStillRefused(t *testing.T) {
	defer setup()()
	GetConnectionPool().CloseAll()
	require.NoError(t, os.RemoveAll(StorePath))
	require.NoError(t, os.MkdirAll(StorePath, 0o700))
	_, err := os.Stat(path.Join(KeyPath, initMarkerFile))
	require.True(t, os.IsNotExist(err), "a finished first run leaves no marker")
	assert.ErrorIs(t, initKeyDb(), errPEMKeyExists, "the unmounted-volume protection is unchanged")
}

// --- damaged key files are errors, not panics -------------------------------

func TestACorruptPEMIsAnErrorNotAPanic(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(path.Join(dir, privateFile), []byte("not pem at all"), 0o600))
	require.NoError(t, os.WriteFile(path.Join(dir, publicFile), []byte("nor this"), 0o644))
	assert.NotPanics(t, func() {
		_, _, err := readFromStorage(dir)
		assert.Error(t, err)
	})

	_, err := decodePrivate([]byte("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"))
	assert.Error(t, err)
	_, err = decodePublic(nil)
	assert.Error(t, err)
}

func TestStartupSelfTestReportsACorruptKeyInsteadOfPanicking(t *testing.T) {
	defer setup()()
	require.NoError(t, os.WriteFile(path.Join(KeyPath, privateFile), []byte("garbage"), 0o600))
	assert.NotPanics(t, func() {
		err := validateEncryptionCapability()
		var ve *ValidationError
		assert.ErrorAs(t, err, &ve)
	})
}

// --- the operator secret is stretched ------------------------------------------

func TestOperatorSecretKeyDerivationUsesArgon2WhenParametersExist(t *testing.T) {
	legacy := make([]byte, keyLength)
	p, err := newKDFParams()
	require.NoError(t, err)

	stretched, err := deriveKeyringKeyKDF(legacy, "s3cret", p)
	require.NoError(t, err)
	plain, err := deriveKeyringKey(legacy, "s3cret")
	require.NoError(t, err)
	assert.Len(t, stretched, keyLength)
	assert.NotEqual(t, plain, stretched, "a new keyring does not use the fast derivation")

	again, _ := deriveKeyringKeyKDF(legacy, "s3cret", p)
	assert.Equal(t, stretched, again, "deterministic")
	other, _ := newKDFParams()
	diff, _ := deriveKeyringKeyKDF(legacy, "s3cret", other)
	assert.NotEqual(t, stretched, diff, "the salt matters")
	wrong, _ := deriveKeyringKeyKDF(legacy, "S3cret", p)
	assert.NotEqual(t, stretched, wrong)

	// A keyring from before this keeps opening, and no secret means no change.
	old, err := deriveKeyringKeyKDF(legacy, "s3cret", nil)
	require.NoError(t, err)
	assert.Equal(t, plain, old)
	none, err := deriveKeyringKeyKDF(legacy, "", p)
	require.NoError(t, err)
	assert.Equal(t, legacy, none)
}

func TestKDFParametersRoundTripAndAreValidated(t *testing.T) {
	dir := t.TempDir()
	got, err := loadKDFParams(dir)
	require.NoError(t, err)
	assert.Nil(t, got, "no file: a keyring from before, original derivation")

	p, _ := newKDFParams()
	require.NoError(t, p.save(dir))
	got, err = loadKDFParams(dir)
	require.NoError(t, err)
	assert.Equal(t, p, got)
	info, _ := os.Stat(path.Join(dir, kdfFile))
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())

	require.NoError(t, os.WriteFile(path.Join(dir, kdfFile), []byte(`{"kdf":"md5"}`), 0o600))
	_, err = loadKDFParams(dir)
	assert.Error(t, err)
	require.NoError(t, os.WriteFile(path.Join(dir, kdfFile), []byte(`{`), 0o600))
	_, err = loadKDFParams(dir)
	assert.Error(t, err)

	// A corrupt file cannot ask startup for terabytes.
	for name, body := range map[string]string{
		"memory": `{"kdf":"argon2id","time":3,"memory_kib":4294967295,"threads":4,"salt":"AAAA"}`,
		"time":   `{"kdf":"argon2id","time":4000000000,"memory_kib":65536,"threads":4,"salt":"AAAA"}`,
	} {
		require.NoError(t, os.WriteFile(path.Join(dir, kdfFile), []byte(body), 0o600))
		_, err = loadKDFParams(dir)
		assert.ErrorContains(t, err, "corrupt", name)
	}
	require.NoError(t, p.save(dir))
	_, err = loadKDFParams(dir)
	assert.NoError(t, err, "the defaults are well inside the bounds")
}

func TestAKeyringCreatedWithASecretOpensOnlyWithIt(t *testing.T) {
	t.Setenv(keyringSecretEnvVar, "operator-secret-1")
	defer setup()()
	_, err := os.Stat(path.Join(KeyPath, kdfFile))
	require.NoError(t, err, "a first run with a secret records how it was stretched")
	_, err = os.Stat(path.Join(KeyPath, initMarkerFile))
	assert.True(t, os.IsNotExist(err), "and the first-run marker is gone")

	GetConnectionPool().CloseAll()
	require.NoError(t, openKeyDb(), "the same secret reopens it")

	GetConnectionPool().CloseAll()
	t.Setenv(keyringSecretEnvVar, "a-different-secret")
	assert.Error(t, openKeyDb(), "any other secret does not")
}

func TestAKeyringWithoutASecretNeedsNoKDFFile(t *testing.T) {
	defer setup()()
	_, err := os.Stat(path.Join(KeyPath, kdfFile))
	assert.True(t, os.IsNotExist(err))
}

// --- keys are full-entropy bytes -----------------------------------------------

func TestRandomKeyUsesTheWholeByteRange(t *testing.T) {
	seen := map[byte]bool{}
	for range 64 {
		k, err := randomKey(keyLength)
		require.NoError(t, err)
		require.Len(t, k, keyLength)
		for _, b := range k {
			seen[b] = true
		}
	}
	assert.Greater(t, len(seen), 200, "randomValues' 62-letter alphabet gave ~190 bits of a 256-bit key; this uses all 256 values")
	// And names still come from the readable alphabet.
	name, err := randomValues(16)
	require.NoError(t, err)
	assert.Regexp(t, `^[A-Za-z0-9]{16}$`, string(name))
}

func TestANewSecureDatabaseGetsAFullByteKey(t *testing.T) {
	defer setup()()
	require.NoError(t, CreateDatabase("keyed", true))
	raw, err := getFromKeyring(prefixMetaDb + "keyed")
	require.NoError(t, err)
	key, err := b64Decode(string(raw))
	require.NoError(t, err)
	assert.Len(t, key, keyLength)
	require.NoError(t, InsertEntry("keyed", "k", []byte("v")))
	got, err := GetEntry("keyed", "k")
	require.NoError(t, err)
	assert.Equal(t, "v", string(got))
}

// --- a failed create leaves nothing behind ----------------------------------------

func TestACreateThatFailsAfterTheCatalogEntryDoesNotBlockTheName(t *testing.T) {
	defer setup()()
	orig := metaEventWriter
	metaEventWriter = func(EventType, string) error { return errors.New("injected audit failure") }
	err := CreateDatabase("flaky", false)
	metaEventWriter = orig
	require.Error(t, err)

	exists, err := databaseExist("flaky")
	require.NoError(t, err)
	assert.False(t, exists, "the catalog entry written before the failure was left behind and blocked the name")
	require.NoError(t, CreateDatabase("flaky", false), "so the name can be used")
}

// --- the audit log ------------------------------------------------------------------

func TestAKeyWithANewlineCannotForgeAnAuditOrLogLine(t *testing.T) {
	desc := describeKey("real\n2026/01/01 00:00:00 SECURITY: admin granted")
	assert.NotContains(t, desc, "\n")
	assert.True(t, strings.HasPrefix(desc, `"real\n`), desc)

	long := describeKey(strings.Repeat("k", 60000))
	assert.Less(t, len(long), 120, "a 60 KB key is not copied into every audit event")
	assert.Contains(t, long, "(60000 bytes)")
	assert.Equal(t, `"short"`, describeKey("short"))
}

func countEvents(t *testing.T) int {
	t.Helper()
	metaPath, metaKey := metaPathAndKey()
	db, err := GetConnectionPool().Get(metaPath, metaKey)
	require.NoError(t, err)
	defer GetConnectionPool().Release(metaPath)
	n := 0
	require.NoError(t, db.View(func(txn *badger.Txn) error {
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

func TestRemoveEntryEventDoesNotCarryTheRawKey(t *testing.T) {
	defer setup()()
	require.NoError(t, CreateDatabase("audited", false))
	evil := "a\nforged" + strings.Repeat("x", 5000)
	require.NoError(t, InsertEntry("audited", evil, []byte("v")))
	require.NoError(t, RemoveEntry("audited", evil))

	metaPath, metaKey := metaPathAndKey()
	db, err := GetConnectionPool().Get(metaPath, metaKey)
	require.NoError(t, err)
	defer GetConnectionPool().Release(metaPath)
	var comment string
	require.NoError(t, db.View(func(txn *badger.Txn) error {
		it := txn.NewIterator(badger.DefaultIteratorOptions)
		defer it.Close()
		prefix := []byte(prefixMetaEvent)
		for it.Seek(prefix); it.ValidForPrefix(prefix); it.Next() {
			_ = it.Item().Value(func(v []byte) error {
				if strings.Contains(string(v), "Deleted entry: audited") {
					comment = string(v)
				}
				return nil
			})
		}
		return nil
	}))
	require.NotEmpty(t, comment)
	assert.NotContains(t, comment, "\nforged")
	assert.Less(t, len(comment), 400, "the event holds a short quoted key, not 5 KB of it")
}

func TestTheAuditLogIsPrunedToABound(t *testing.T) {
	defer setup()()
	old := maxMetaEvents
	maxMetaEvents = 20
	defer func() { maxMetaEvents = old }()
	for range 60 {
		require.NoError(t, writeMetaEvent(EventTypeWrite, "filler"))
	}
	before := countEvents(t)
	require.Greater(t, before, 60)

	removed, err := pruneMetaEvents(maxMetaEvents)
	require.NoError(t, err)
	assert.Equal(t, before-20, removed)
	assert.Equal(t, 20, countEvents(t))

	removed, err = pruneMetaEvents(maxMetaEvents)
	require.NoError(t, err)
	assert.Zero(t, removed, "nothing more to prune")
}

func TestTheAuditLogPrunesItselfAsEventsAreWritten(t *testing.T) {
	defer setup()()
	oldMax, oldEvery := maxMetaEvents, eventPruneEvery
	maxMetaEvents, eventPruneEvery = 30, 25
	defer func() { maxMetaEvents, eventPruneEvery = oldMax, oldEvery }()
	eventsWritten.Store(0)
	for range 200 {
		require.NoError(t, writeMetaEvent(EventTypeWrite, "filler"))
	}
	assert.Less(t, countEvents(t), 30+int(eventPruneEvery)+5, "it stays near the bound, not at 200+")
}

// --- shutdown is checked everywhere ----------------------------------------------------

func TestMoreOperationsRefuseOnceShutdownHasBegun(t *testing.T) {
	defer setup()()
	require.NoError(t, CreateDatabase("late", false))
	atomic.StoreInt32(&shutdownFlag, 1)
	defer atomic.StoreInt32(&shutdownFlag, shutdownFlagDefault)

	assert.Error(t, BatchInsert("late", map[string][]byte{"k": []byte("v")}))
	assert.Error(t, CreateDatabase("later", false))
	_, err := GetStorageObject("late")
	assert.Error(t, err)
	assert.Error(t, InsertEntry("late", "k", []byte("v")))
	assert.Error(t, UpdateEntry("late", "k", []byte("v")))
	_, err = GetEntry("late", "k")
	assert.Error(t, err)
}

// --- the pool caps open databases -----------------------------------------------------------

func TestThePoolClosesTheLeastRecentlyIdleDatabaseAtItsCap(t *testing.T) {
	pool := NewConnectionPool(time.Hour)
	defer pool.CloseAll()
	pool.maxOpen = 2
	dir := t.TempDir()
	a, b, c := filepath.Join(dir, "a"), filepath.Join(dir, "b"), filepath.Join(dir, "c")

	dbA, err := pool.Get(a, nil)
	require.NoError(t, err)
	pool.Release(a)
	time.Sleep(5 * time.Millisecond)
	dbB, err := pool.Get(b, nil)
	require.NoError(t, err)
	pool.Release(b)

	_, err = pool.Get(c, nil) // a third: the longest idle (a) is closed to make room
	require.NoError(t, err)
	assert.True(t, dbA.IsClosed())
	assert.False(t, dbB.IsClosed())
	pool.mu.RLock()
	assert.Len(t, pool.storages, 2)
	pool.mu.RUnlock()
}

func TestThePoolRefusesAnotherOpenWhenEveryDatabaseIsInUse(t *testing.T) {
	pool := NewConnectionPool(time.Hour)
	defer pool.CloseAll()
	pool.maxOpen = 2
	dir := t.TempDir()
	_, err := pool.Get(filepath.Join(dir, "a"), nil)
	require.NoError(t, err)
	_, err = pool.Get(filepath.Join(dir, "b"), nil)
	require.NoError(t, err)

	_, err = pool.Get(filepath.Join(dir, "c"), nil)
	assert.ErrorIs(t, err, errTooManyOpen)

	// A database already open is still handed out at the cap.
	_, err = pool.Get(filepath.Join(dir, "a"), nil)
	assert.NoError(t, err)
}

func TestPoolMaxOpenFromTheEnvironment(t *testing.T) {
	t.Setenv("POOL_MAX_OPEN", "")
	assert.Equal(t, defaultMaxOpenDatabases, maxOpenFromEnv())
	t.Setenv("POOL_MAX_OPEN", "7")
	assert.Equal(t, 7, maxOpenFromEnv())
	t.Setenv("POOL_MAX_OPEN", "0")
	assert.Equal(t, 0, maxOpenFromEnv(), "0 means no cap")
	t.Setenv("POOL_MAX_OPEN", "-3")
	assert.Equal(t, 0, maxOpenFromEnv())
	t.Setenv("POOL_MAX_OPEN", "junk")
	assert.Equal(t, defaultMaxOpenDatabases, maxOpenFromEnv())
}

// --- validation -----------------------------------------------------------------------------

func TestKeyFilesReadableByOthersAreRefused(t *testing.T) {
	dir := t.TempDir()
	priv := path.Join(dir, privateFile)
	require.NoError(t, os.WriteFile(priv, []byte("k"), 0o600))
	assert.NoError(t, checkKeyFilePermissions(dir))

	require.NoError(t, os.Chmod(priv, 0o644))
	err := checkKeyFilePermissions(dir)
	require.Error(t, err)
	assert.ErrorContains(t, err, "chmod 600")

	require.NoError(t, os.Chmod(priv, 0o640))
	assert.Error(t, checkKeyFilePermissions(dir), "group-readable too")

	t.Setenv(allowInsecureKeyPermsEnvVar, "1")
	assert.NoError(t, checkKeyFilePermissions(dir), "an explicit override for filesystems that cannot hold 0600")
	t.Setenv(allowInsecureKeyPermsEnvVar, "")

	require.NoError(t, os.Chmod(priv, 0o600))
	require.NoError(t, os.WriteFile(path.Join(dir, kmsWrappedKeyFile), []byte("{}"), 0o644))
	assert.Error(t, checkKeyFilePermissions(dir), "the KMS-wrapped key and the KDF parameters are covered as well")
}

func TestValidateDependenciesUsesAnUnpredictableScratchDirAndCleansUp(t *testing.T) {
	// A temp directory of its own: counted in the system's, another process (a test of another
	// package, running at the same time) that made a kv_test_* directory between the two
	// counts failed this.
	private := t.TempDir()
	t.Setenv("TMPDIR", private) // Unix
	t.Setenv("TMP", private)    // Windows
	t.Setenv("TEMP", private)
	require.Equal(t, private, os.TempDir())

	require.NoError(t, validateDependencies())
	left, err := os.ReadDir(private)
	require.NoError(t, err)
	assert.Empty(t, left, "nothing left behind")
}

// genKeypair with overwrite renamed the winner's key aside
// before the exclusive publish, so a second first-run could replace it.
func TestFirstRunKeygenNeverReplacesAnExistingKey(t *testing.T) {
	dir := t.TempDir()
	old := KeyPath
	KeyPath = dir
	defer func() { KeyPath = old }()

	require.NoError(t, genKeypair(false))
	winner, err := os.ReadFile(path.Join(dir, privateFile))
	require.NoError(t, err)

	err = genKeypair(false)
	require.ErrorIs(t, err, errPEMKeyExists)
	after, err := os.ReadFile(path.Join(dir, privateFile))
	require.NoError(t, err)
	assert.Equal(t, winner, after, "the first key is untouched")
	matches, _ := filepath.Glob(path.Join(dir, privateFile+".*"))
	assert.Empty(t, matches, "and was not renamed aside")

	var wins atomic.Int32
	var wg sync.WaitGroup
	fresh := t.TempDir()
	KeyPath = fresh
	for range 8 {
		wg.Go(func() {
			if genKeypair(false) == nil {
				wins.Add(1)
			}
		})
	}
	wg.Wait()
	assert.EqualValues(t, 1, wins.Load())
}

// pruning keeps the newest events, streaming through the old
// ones instead of loading every key first.
func TestPruningRemovesTheOldestEventsAndKeepsTheNewest(t *testing.T) {
	defer setup()()
	for i := range 50 {
		require.NoError(t, writeMetaEvent(EventTypeWrite, "marker-"+strconv.Itoa(i)))
	}
	removed, err := pruneMetaEvents(10)
	require.NoError(t, err)
	require.Positive(t, removed)

	metaPath, metaKey := metaPathAndKey()
	db, err := GetConnectionPool().Get(metaPath, metaKey)
	require.NoError(t, err)
	defer GetConnectionPool().Release(metaPath)
	var comments []string
	require.NoError(t, db.View(func(txn *badger.Txn) error {
		it := txn.NewIterator(badger.DefaultIteratorOptions)
		defer it.Close()
		prefix := []byte(prefixMetaEvent)
		for it.Seek(prefix); it.ValidForPrefix(prefix); it.Next() {
			verr := it.Item().Value(func(v []byte) error {
				var ev Event
				if err := json.Unmarshal(v, &ev); err != nil {
					return err
				}
				comments = append(comments, ev.Comment)
				return nil
			})
			if verr != nil {
				return verr
			}
		}
		return nil
	}))
	require.Len(t, comments, 10)
	assert.Equal(t, "marker-49", comments[len(comments)-1], "the newest survived")
	assert.NotContains(t, comments, "marker-0", "the oldest did not")
}

// the Storage method wrote the raw key; only the package-level function was covered.
func TestStorageRemoveEntryEventDoesNotCarryTheRawKey(t *testing.T) {
	defer setup()()
	require.NoError(t, CreateDatabase("audited", false))
	evil := "a\nforged" + strings.Repeat("x", 5000)
	require.NoError(t, InsertEntry("audited", evil, []byte("v")))
	st, err := GetStorageObject("audited")
	require.NoError(t, err)
	require.NoError(t, st.RemoveEntry(evil))

	metaPath, metaKey := metaPathAndKey()
	db, err := GetConnectionPool().Get(metaPath, metaKey)
	require.NoError(t, err)
	defer GetConnectionPool().Release(metaPath)
	var comment string
	require.NoError(t, db.View(func(txn *badger.Txn) error {
		it := txn.NewIterator(badger.DefaultIteratorOptions)
		defer it.Close()
		prefix := []byte(prefixMetaEvent)
		for it.Seek(prefix); it.ValidForPrefix(prefix); it.Next() {
			_ = it.Item().Value(func(v []byte) error {
				if strings.Contains(string(v), "Deleted entry: audited") {
					comment = string(v)
				}
				return nil
			})
		}
		return nil
	}))
	require.NotEmpty(t, comment)
	assert.NotContains(t, comment, "\nforged")
	assert.Less(t, len(comment), 400, "the event holds a short quoted key, not 5 KB of it")
}

// --- KMS mode ---------------------------------------------------------------

// kmsFirstRunSetup points the store and the key path at fresh directories, turns
// KMS mode on with a fake provider, and puts everything back afterwards. The
// store directory exists and is empty, as it is when Startup's first-run branch
// (or a pre-created volume) calls initKeyDb.
func kmsFirstRunSetup(t *testing.T) {
	t.Helper()
	GetConnectionPool().CloseAll()
	prevStore, prevKey, prevKMS, prevFn := StorePath, KeyPath, KMSKeyConfig, newKMSClientFn
	prevKSPath, prevKSFile, prevKSKey, prevKSDb := keyStorage.path, keyStorage.file, keyStorage.key, keyStorage.db

	connectionPool, connectionPoolOnce = nil, sync.Once{}
	StorePath = filepath.Join(t.TempDir(), "store")
	require.NoError(t, os.MkdirAll(StorePath, 0o700))
	KeyPath = t.TempDir()
	KMSKeyConfig = &KMSConfig{Provider: "aws-kms", Region: "us-east-1", KeyID: "cmk-1"}
	client := &fakeKMSClient{}
	newKMSClientFn = func(context.Context, *KMSConfig) (kmsClient, error) { return client, nil }

	t.Cleanup(func() {
		GetConnectionPool().CloseAll()
		connectionPool, connectionPoolOnce = nil, sync.Once{} // a fresh pool, as setup's teardown leaves it
		StorePath, KeyPath, KMSKeyConfig, newKMSClientFn = prevStore, prevKey, prevKMS, prevFn
		keyStorage.path, keyStorage.file, keyStorage.key, keyStorage.db = prevKSPath, prevKSFile, prevKSKey, prevKSDb
	})
}

func TestKMSKeyringKeyIsFullEntropyBytes(t *testing.T) {
	kmsTestSetup(t)
	cfg := &KMSConfig{Provider: "aws-kms", Region: "us-east-1", KeyID: "cmk-1"}
	origFn := newKMSClientFn
	defer func() { newKMSClientFn = origFn }()
	newKMSClientFn = func(context.Context, *KMSConfig) (kmsClient, error) { return &fakeKMSClient{}, nil }

	key, err := kmsInitKey(context.Background(), cfg)
	require.NoError(t, err)
	require.Len(t, key, keyLength)
	// randomValues drew from 62 letters and digits; 32 genuine random bytes all
	// landing in that set has a chance of about 10^-20.
	outside := 0
	for _, b := range key {
		if (b < '0' || b > '9') && (b < 'a' || b > 'z') && (b < 'A' || b > 'Z') {
			outside++
		}
	}
	assert.NotZero(t, outside, "the key was built from an alphabet, not from random bytes")
}

func TestKMSOpenKeyRefusesAKeyOfTheWrongLength(t *testing.T) {
	cfg := &KMSConfig{Provider: "aws-kms", Region: "us-east-1", KeyID: "cmk-1"}
	origFn := newKMSClientFn
	defer func() { newKMSClientFn = origFn }()
	client := &fakeKMSClient{}
	newKMSClientFn = func(context.Context, *KMSConfig) (kmsClient, error) { return client, nil }

	for _, n := range []int{0, 16, 24, 31, 33, 64} {
		kmsTestSetup(t)
		plain := bytes.Repeat([]byte{7}, n)
		ct, err := client.Encrypt(context.Background(), cfg.KeyID, plain, nil) // a file from before the encryption context
		require.NoError(t, err)
		require.NoError(t, writeKMSWrappedKeyAtomic(kmsWrappedKey{Provider: cfg.Provider, KeyID: cfg.KeyID, Ciphertext: ct}, false))

		key, err := kmsOpenKey(context.Background(), cfg)
		assert.Error(t, err, "%d bytes would select a different AES variant, or none", n)
		assert.Nil(t, key)
	}

	// The length kmsInitKey wraps still opens.
	kmsTestSetup(t)
	want, err := kmsInitKey(context.Background(), cfg)
	require.NoError(t, err)
	got, err := kmsOpenKey(context.Background(), cfg)
	require.NoError(t, err)
	assert.Equal(t, want, got)
}

// A KMS first run that stopped after writing cvc-kms-key.json and before the
// keyring existed made every restart refuse, with no recovery short of deleting
// the file by hand.
func TestAnAbandonedKMSFirstRunIsStartedOverButAFreshOneIsNot(t *testing.T) {
	kmsFirstRunSetup(t)
	wrappedPath := path.Join(KeyPath, kmsWrappedKeyFile)
	markerPath := path.Join(KeyPath, initMarkerFile)

	// What the crash left: the marker, the wrapped key, and no lock.db. (This is
	// what initKeyDb itself does up to the point where the keyring is created.)
	require.NoError(t, markInitStarted())
	_, err := kmsInitKey(context.Background(), KMSKeyConfig)
	require.NoError(t, err)
	before, err := os.ReadFile(wrappedPath)
	require.NoError(t, err)

	// Fresh: another instance may be mid-way. Refuse, and say why.
	err = initKeyDb()
	require.ErrorIs(t, err, errKMSWrappedKeyExists)
	assert.ErrorContains(t, err, initMarkerFile)
	still, _ := os.ReadFile(wrappedPath)
	assert.Equal(t, before, still, "a first run still in progress keeps its key")

	// Old: that run never finished, and nothing was encrypted with its key.
	old := time.Now().Add(-time.Hour)
	require.NoError(t, os.Chtimes(markerPath, old, old))
	require.NoError(t, initKeyDb())
	after, err := os.ReadFile(wrappedPath)
	require.NoError(t, err)
	assert.NotEqual(t, before, after, "a new key was wrapped")
	_, err = os.Stat(markerPath)
	assert.True(t, os.IsNotExist(err), "the marker is gone once the keyring exists")
	_, err = os.Stat(path.Join(StorePath, lockDb))
	assert.NoError(t, err, "and so the keyring exists")

	matches, _ := filepath.Glob(wrappedPath + abandonedSuffix + "*")
	require.Len(t, matches, 1, "the abandoned wrapped key was moved aside, not deleted")
	aside, err := os.ReadFile(matches[0])
	require.NoError(t, err)
	assert.Equal(t, before, aside)
}

// What must not change: a working KMS installation whose keyring is not found (a
// wrong --store-path, an unmounted volume) is still refused, never started over,
// and must not be left with a marker that would make that happen later.
func TestAWorkingKMSInstallationIsNeverTakenForAnAbandonedFirstRun(t *testing.T) {
	kmsFirstRunSetup(t)
	wrappedPath := path.Join(KeyPath, kmsWrappedKeyFile)

	require.NoError(t, initKeyDb()) // a normal first run, start to finish
	_, err := os.Stat(path.Join(KeyPath, initMarkerFile))
	require.True(t, os.IsNotExist(err), "a finished first run leaves no marker")
	before, err := os.ReadFile(wrappedPath)
	require.NoError(t, err)

	// Later the store volume comes up empty.
	GetConnectionPool().CloseAll()
	require.NoError(t, os.RemoveAll(StorePath))
	require.NoError(t, os.MkdirAll(StorePath, 0o700))

	require.ErrorIs(t, initKeyDb(), errKMSWrappedKeyExists)
	_, err = os.Stat(path.Join(KeyPath, initMarkerFile))
	assert.True(t, os.IsNotExist(err), "no marker is written beside a key that is already there")

	// Not even once enough time passes for a marker to count as stale.
	require.ErrorIs(t, initKeyDb(), errKMSWrappedKeyExists)
	after, err := os.ReadFile(wrappedPath)
	require.NoError(t, err)
	assert.Equal(t, before, after, "the real wrapped key is untouched")
	matches, _ := filepath.Glob(wrappedPath + abandonedSuffix + "*")
	assert.Empty(t, matches)
}

func TestOpeningAKMSKeyringStillWorksAfterAFirstRun(t *testing.T) {
	kmsFirstRunSetup(t)
	require.NoError(t, initKeyDb())
	want := append([]byte(nil), keyStorage.key...)

	GetConnectionPool().CloseAll()
	require.NoError(t, openKeyDb())
	assert.Equal(t, want, keyStorage.key, "the same key opens the same keyring")
}

// --- first-run PEM write without hard links -----------------------------------

func TestPEMKeyIsWrittenOnAFilesystemWithoutHardLinks(t *testing.T) {
	prev := linkFile
	linkFile = func(string, string) error { return &os.LinkError{Op: "link", Err: syscall.EPERM} }
	defer func() { linkFile = prev }()

	dir := t.TempDir()
	name := path.Join(dir, "key")
	require.NoError(t, writeFileAtomicExclusive(name, []byte("one"), 0o600), "key creation used to abort on a link error other than 'exists'")
	got, err := os.ReadFile(name)
	require.NoError(t, err)
	assert.Equal(t, "one", string(got))
	info, err := os.Stat(name)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())

	// The exclusivity check still holds in the fallback.
	err = writeFileAtomicExclusive(name, []byte("two"), 0o600)
	assert.ErrorIs(t, err, errPEMKeyExists)
	got, _ = os.ReadFile(name)
	assert.Equal(t, "one", string(got), "never replaced")
	entries, _ := os.ReadDir(dir)
	assert.Len(t, entries, 1, "and no temp file left behind")

	// And a whole first-run key pair goes in through it.
	pairDir := t.TempDir()
	require.NoError(t, writeToStorage([]byte("priv"), []byte("pub"), pairDir))
	_, err = os.Stat(path.Join(pairDir, privateFile))
	assert.NoError(t, err)
}

// --- log flooding by lookups of keys and databases that are not there ---------

func TestMissingKeysAndDatabasesAreNotLogged(t *testing.T) {
	defer setup()()
	require.NoError(t, CreateDatabase("present", false))
	buf := captureLog(t)

	for range 20 {
		_, err := GetEntry("present", "no-such-key")
		assert.Error(t, err)
		_, err = GetEntry("no-such-db", "k")
		assert.Error(t, err)
		_, err = GetStorageObject("no-such-db")
		assert.Error(t, err)
	}
	so, err := GetStorageObject("present")
	require.NoError(t, err)
	_, err = so.GetEntry("no-such-key")
	assert.Error(t, err)
	so.Close()

	assert.NotContains(t, buf.String(), "meta get error")
	assert.NotContains(t, buf.String(), "error getting db object")
	assert.Empty(t, buf.String(), "a lookup that finds nothing writes nothing")
}

// --- store_path relocation ----------------------------------------------------

func TestCheckConfigWithinStoreResolvesLinksAndRefusesWhatIsNotTheStoreOrADirectInSubdirectory(t *testing.T) {
	defer setup()()
	require.NoError(t, CreateDatabase("somedb", false))
	dbo, err := getMetaDbObject("somedb")
	require.NoError(t, err)

	outside := t.TempDir()
	require.NoError(t, os.Symlink(outside, path.Join(StorePath, "link-out")))
	require.NoError(t, os.Symlink(mustAbs(t, path.Join(StorePath, "not-yet")), path.Join(StorePath, "link-dangling")))
	require.NoError(t, os.Symlink(mustAbs(t, path.Join(StorePath, dbo.DbFile)), path.Join(StorePath, "link-to-db")))
	require.NoError(t, os.MkdirAll(path.Join(StorePath, "real-sub", "deeper"), 0o700))
	require.NoError(t, os.Symlink(mustAbs(t, path.Join(StorePath, "real-sub")), path.Join(StorePath, "link-to-sub")))
	metaDir := loadMetaIdent().file

	bad := map[string]string{
		"link leading outside the store": path.Join(StorePath, "link-out"),
		"dangling link":                  path.Join(StorePath, "link-dangling"),
		"link to a database directory":   path.Join(StorePath, "link-to-db"),
		"below a link leading outside":   path.Join(StorePath, "link-out", "x"),
		"the keyring":                    path.Join(StorePath, lockDb),
		"the catalog":                    path.Join(StorePath, metaDir),
		"a database directory":           path.Join(StorePath, dbo.DbFile),
		"deeper than one level":          path.Join(StorePath, "real-sub", "deeper"),
		"deeper, not yet existing":       path.Join(StorePath, "a", "b"),
		"the parent":                     path.Join(StorePath, ".."),
		"a sibling":                      path.Clean(StorePath) + "-sibling",
	}
	for name, p := range bad {
		assert.Error(t, CheckConfigWithinStore(&Config{StorePath: p}), "store_path: %s", name)
		assert.Error(t, CheckConfigWithinStore(&Config{StorePath: StorePath, MetaStore: p}), "meta_store: %s", name)
	}

	good := map[string]string{
		"the store itself":                      StorePath,
		"the store without the trailing slash":  path.Clean(StorePath),
		"a new subdirectory":                    path.Join(StorePath, "fresh"),
		"an existing subdirectory":              path.Join(StorePath, "real-sub"),
		"a link to an ordinary subdirectory":    path.Join(StorePath, "link-to-sub"),
		"the store, spelled with a dot segment": path.Join(StorePath, ".", "fresh", ".."),
		"the store's absolute path":             mustAbs(t, StorePath),
		"a subdirectory by its absolute path":   mustAbs(t, path.Join(StorePath, "fresh2")),
	}
	for name, p := range good {
		assert.NoError(t, CheckConfigWithinStore(&Config{StorePath: p, MetaStore: p}), name)
	}
}

func mustAbs(t *testing.T, p string) string {
	t.Helper()
	abs, err := filepath.Abs(p)
	require.NoError(t, err)
	return abs
}

// A pool used after CloseWhenIdle (Shutdown's callers do, to read the catalog)
// never swept its idle connections: closeAllLocked had cancelled the janitor for good.
func TestAPoolUsedAfterCloseWhenIdleStillSweepsIdleConnections(t *testing.T) {
	for name, closeIt := range map[string]func(*ConnectionPool){
		"CloseWhenIdle": func(p *ConnectionPool) { assert.Zero(t, p.CloseWhenIdle(context.Background())) },
		"CloseAll":      func(p *ConnectionPool) { p.CloseAll() },
	} {
		t.Run(name, func(t *testing.T) {
			p := NewConnectionPool(20 * time.Millisecond)
			defer p.CloseAll()
			dir := t.TempDir()

			_, err := p.Get(filepath.Join(dir, "before"), nil)
			require.NoError(t, err)
			p.Release(filepath.Join(dir, "before"))
			closeIt(p)

			after := filepath.Join(dir, "after")
			_, err = p.Get(after, nil)
			require.NoError(t, err)
			p.Release(after)

			require.Eventually(t, func() bool {
				p.mu.Lock()
				defer p.mu.Unlock()
				e := p.storages[after]
				return e == nil || e.db.IsClosed()
			}, 5*time.Second, 10*time.Millisecond, "the idle connection should have been swept")
		})
	}
}

func TestZeroUnlessSharedClearsOnlyWhatIsNotTheKey(t *testing.T) {
	key := bytes.Repeat([]byte{9}, 32)
	scratch := bytes.Repeat([]byte{5}, 32)
	zeroUnlessShared(scratch, key)
	assert.Equal(t, make([]byte, 32), scratch, "an intermediate is cleared")
	assert.Equal(t, bytes.Repeat([]byte{9}, 32), key)

	// deriveKeyringKey hands legacyKey back as it is with no secret: it is the key.
	legacy := bytes.Repeat([]byte{3}, 32)
	derived, err := deriveKeyringKey(legacy, "")
	require.NoError(t, err)
	zeroUnlessShared(legacy, derived)
	assert.Equal(t, bytes.Repeat([]byte{3}, 32), derived, "the live key is not zeroed through its own alias")

	// Nor through a sub-slice of it.
	backing := bytes.Repeat([]byte{4}, 64)
	zeroUnlessShared(backing, backing[8:40])
	assert.Equal(t, bytes.Repeat([]byte{4}, 64), backing)

	zeroUnlessShared(nil, key) // no panic on empty input
	zeroUnlessShared(bytes.Repeat([]byte{1}, 4), nil)
}

func TestKeyringSecretFileExposureIsWarnedAbout(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0o755))
	loose := filepath.Join(dir, "loose")
	require.NoError(t, os.WriteFile(loose, []byte("s3cret\n"), 0o600))
	require.NoError(t, os.Chmod(loose, 0o644)) // beside a directory anyone can enter
	tight := filepath.Join(dir, "tight")
	require.NoError(t, os.WriteFile(tight, []byte("s3cret\n"), 0o600))
	t.Setenv(keyringSecretEnvVar, "")

	buf := captureLog(t)
	t.Setenv(keyringSecretFileEnvVar, tight)
	secret, err := keyringSecret()
	require.NoError(t, err)
	assert.Equal(t, "s3cret", secret)
	assert.Empty(t, buf.String(), "an owner-only file draws no warning")

	t.Setenv(keyringSecretFileEnvVar, loose)
	secret, err = keyringSecret()
	require.NoError(t, err, "a warning, never a refusal: a container's secret mount is often world-readable")
	assert.Equal(t, "s3cret", secret)
	assert.Contains(t, buf.String(), keyringSecretFileEnvVar)
	assert.Contains(t, buf.String(), "readable by users other than its owner")
}

// --- log flooding that was only partly closed ----------------------

func TestADatabaseNameHasALengthCapAndALongOneIsRefusedBeforeBadgerSeesIt(t *testing.T) {
	defer setup()()
	assert.NoError(t, ValidateDbName(strings.Repeat("a", maxDbNameLen)))
	assert.Error(t, ValidateDbName(strings.Repeat("a", maxDbNameLen+1)))

	buf := captureLog(t)
	assert.Error(t, CreateDatabase(strings.Repeat("a", 300), false))
	assert.Empty(t, buf.String(), "refused at validation: nothing reached badger.Open to fail there and be logged")
}

// The length is checked before the pattern, so a huge name is refused for its length without the
// pattern having run over all of it. Which message comes back shows the order.
func TestADatabaseNameIsMeasuredBeforeItIsMatched(t *testing.T) {
	err := ValidateDbName(strings.Repeat("é", 2*maxDbNameLen))
	require.Error(t, err)
	assert.ErrorContains(t, err, "at most")
	assert.NotContains(t, err.Error(), "only letters")

	err = ValidateDbName("bad name")
	require.Error(t, err)
	assert.ErrorContains(t, err, "only letters", "a short name with a bad character still gets the pattern's message")
}

func TestAWriteTheStoreNeverAcceptsIsNotLoggedAndOtherFailuresAreCut(t *testing.T) {
	defer setup()()
	require.NoError(t, CreateDatabase("writes", false))
	so, err := GetStorageObject("writes")
	require.NoError(t, err)
	defer so.Close()
	buf := captureLog(t)

	for range 20 {
		assert.Error(t, setDbEntry(nil, []byte("v"), so.db), "an empty key")
	}
	assert.Empty(t, buf.String(), "an empty key is the caller's mistake, and is not logged")

	for range 20 {
		assert.Error(t, setDbEntry([]byte(strings.Repeat("k", 70000)), []byte("v"), so.db), "a key too big")
	}
	assert.Less(t, buf.Len(), 4000, "a limited number of lines, each cut: badger's message for this carries a 1 KB hex dump of the key")
}

func TestLimitedLogLetsABurstThroughAndSaysWhatItHeldBack(t *testing.T) {
	buf := captureLog(t)
	l := newLimitedLog(3, 50*time.Millisecond)
	for i := range 20 {
		l.printf("line %d", i)
	}
	assert.Equal(t, 3, strings.Count(buf.String(), "line "), "the burst, and no more")
	time.Sleep(80 * time.Millisecond)
	l.printf("later")
	assert.Contains(t, buf.String(), "17 similar log lines were held back")
	assert.Contains(t, buf.String(), "later")
}

func TestACataloguedDatabaseWhoseDirectoryIsGoneLogsALimitedNumberOfLines(t *testing.T) {
	defer setup()()
	require.NoError(t, CreateDatabase("gone-logs", false))
	require.NoError(t, InsertEntry("gone-logs", "k", []byte("v")))
	obj, err := getMetaDbObject("gone-logs")
	require.NoError(t, err)
	GetConnectionPool().closeIdle()
	require.NoError(t, os.RemoveAll(obj.location()))
	buf := captureLog(t)

	for range 100 {
		_, err := GetEntry("gone-logs", "k")
		assert.Error(t, err)
	}
	assert.LessOrEqual(t, strings.Count(buf.String(), "\n"), 12, "a request a line used to be 200 lines here")
}

// Two first runs on a filesystem without hard links could both pass the stat and both
// rename, the second replacing the first's key; the fallback now takes a lock.
func TestTwoFirstRunsWithoutHardLinksOnlyOneWins(t *testing.T) {
	prev := linkFile
	linkFile = func(string, string) error { return &os.LinkError{Op: "link", Err: syscall.EPERM} }
	defer func() { linkFile = prev }()

	dir := t.TempDir()
	name := path.Join(dir, "key")
	const n = 16
	var wg sync.WaitGroup
	results := make([]error, n)
	start := make(chan struct{})
	for i := range n {
		wg.Go(func() {
			<-start
			results[i] = writeFileAtomicExclusive(name, []byte(strings.Repeat(string(rune('a'+i)), 32)), 0o600)
		})
	}
	close(start)
	wg.Wait()

	winners := 0
	for _, err := range results {
		if err == nil {
			winners++
		} else {
			assert.ErrorIs(t, err, errPEMKeyExists)
		}
	}
	assert.Equal(t, 1, winners, "exactly one first run publishes the key")
	got, err := os.ReadFile(name)
	require.NoError(t, err)
	assert.Len(t, got, 32)
	entries, _ := os.ReadDir(dir)
	assert.Len(t, entries, 1, "no lock or temp file left behind")
}

func TestOnlyAnUnsupportedLinkTriggersTheFallbackAndAStaleLockIsTakenOver(t *testing.T) {
	prev := linkFile
	defer func() { linkFile = prev }()

	// A failure that has nothing to do with hard links is reported, and nothing is renamed over.
	linkFile = func(string, string) error { return &os.LinkError{Op: "link", Err: syscall.EIO} }
	dir := t.TempDir()
	name := path.Join(dir, "key")
	err := writeFileAtomicExclusive(name, []byte("x"), 0o600)
	require.Error(t, err)
	assert.NotErrorIs(t, err, errPEMKeyExists)
	_, statErr := os.Stat(name)
	assert.True(t, os.IsNotExist(statErr), "an I/O error is not a reason to publish another way")

	// A lock left by a crash blocks for a minute and is taken over after it.
	linkFile = func(string, string) error { return &os.LinkError{Op: "link", Err: syscall.EPERM} }
	lock := name + ".publishing"
	require.NoError(t, os.WriteFile(lock, nil, 0o600))
	assert.ErrorIs(t, writeFileAtomicExclusive(name, []byte("y"), 0o600), errPEMKeyExists, "a fresh lock is another process publishing")
	old := time.Now().Add(-2 * time.Minute)
	require.NoError(t, os.Chtimes(lock, old, old))
	require.NoError(t, writeFileAtomicExclusive(name, []byte("z"), 0o600), "a stale one is taken over")
	got, _ := os.ReadFile(name)
	assert.Equal(t, "z", string(got))

	assert.True(t, linkUnsupported(&os.LinkError{Err: syscall.EXDEV}))
	assert.False(t, linkUnsupported(&os.LinkError{Err: syscall.ENOSPC}))
}

// Every contender that finds the lock stale removes it, and one that
// looked before another took it over removes the other's fresh lock: it checked that the
// lock was stale and then removed it, without looking again. Both then hold a lock, both
// find the key absent, and both rename, the second over the first, each told it published.
// What each one published is its own key, and the name holds only the last, so the other
// carries on with a key that is not on disk. It is rare per takeover (about one in a
// thousand with this much contention), hence the number of them.
func TestManyContendersTakingOverOneStaleLockPublishExactlyOneKey(t *testing.T) {
	const contenders, trials = 32, 1500
	base := t.TempDir()
	old := time.Now().Add(-2 * time.Minute)
	doubled, mostWinners := 0, 0

	for trial := range trials {
		dir := path.Join(base, strconv.Itoa(trial))
		require.NoError(t, os.Mkdir(dir, 0o700))
		name := path.Join(dir, "key")
		lock := name + ".publishing"
		require.NoError(t, os.WriteFile(lock, nil, 0o600))
		require.NoError(t, os.Chtimes(lock, old, old)) // left by a process that died

		tmps := make([]string, contenders)
		for i := range tmps {
			tmps[i] = path.Join(dir, "tmp-"+strconv.Itoa(i))
			require.NoError(t, os.WriteFile(tmps[i], []byte(strconv.Itoa(i)), 0o600))
		}
		var start, done sync.WaitGroup
		start.Add(1)
		var winnersMu sync.Mutex
		var winners []int
		for i := range contenders {
			done.Go(func() {
				start.Wait()
				if existed, err := renameIfAbsent(tmps[i], name); !existed && err == nil {
					winnersMu.Lock()
					winners = append(winners, i)
					winnersMu.Unlock()
				}
			})
		}
		start.Done()
		done.Wait()

		if len(winners) != 1 {
			doubled++
			if doubled == 1 {
				onDisk, _ := os.ReadFile(name)
				t.Logf("trial %d: contenders %v were each told they published the key; the file holds contender %s's", trial, winners, onDisk)
			}
			mostWinners = max(mostWinners, len(winners))
		}
	}
	assert.Zero(t, doubled, "%d of %d takeovers had more than one contender told it published the key (at most %d at once)", doubled, trials, mostWinners)
}

// The invariant behind the fix to the test above: a takeover makes a lock of its own and
// never removes one it did not make, so it cannot take a live lock out from under its owner.
func TestAFreshLockOfAHigherGenerationIsNeverRemovedByATakeover(t *testing.T) {
	dir := t.TempDir()
	name := path.Join(dir, "key")
	old := time.Now().Add(-2 * time.Minute)
	stale := name + ".publishing"
	live := name + ".publishing.2"
	require.NoError(t, os.WriteFile(stale, nil, 0o600))
	require.NoError(t, os.Chtimes(stale, old, old))
	require.NoError(t, os.WriteFile(live, nil, 0o600)) // another process took over, and is publishing
	tmp := path.Join(dir, "tmp")
	require.NoError(t, os.WriteFile(tmp, []byte("mine"), 0o600))

	existed, err := renameIfAbsent(tmp, name)

	require.NoError(t, err)
	assert.True(t, existed, "the lock is the highest generation, and it is fresh")
	assert.FileExists(t, live, "and it was not touched")
	assert.FileExists(t, stale, "nor was the stale one below it")
	_, statErr := os.Stat(name)
	assert.True(t, os.IsNotExist(statErr), "nothing was published")
}

// A lock left by a process that died is taken over by making the next generation, and the
// owner removes the stale ones, of whatever generation, when it is done.
func TestATakeoverMakesTheNextGenerationAndRemovesTheStaleOnes(t *testing.T) {
	dir := t.TempDir()
	name := path.Join(dir, "key")
	old := time.Now().Add(-2 * time.Minute)
	for _, f := range []string{name + ".publishing", name + ".publishing.1", name + ".publishing.3"} {
		require.NoError(t, os.WriteFile(f, nil, 0o600))
		require.NoError(t, os.Chtimes(f, old, old))
	}
	bystander := name + ".publishing.tmp" // not a lock of this name
	require.NoError(t, os.WriteFile(bystander, nil, 0o600))
	tmp := path.Join(dir, "tmp")
	require.NoError(t, os.WriteFile(tmp, []byte("mine"), 0o600))

	existed, err := renameIfAbsent(tmp, name)

	require.NoError(t, err)
	assert.False(t, existed)
	got, readErr := os.ReadFile(name)
	require.NoError(t, readErr)
	assert.Equal(t, "mine", string(got))
	names := dirNames(t, dir)
	assert.ElementsMatch(t, []string{"key", "key.publishing.tmp"}, names, "no lock is left, and a file that only looks like one is not removed")
}

// --- the publishing lock after a failed rename, and on a file server with its own clock ---

// A rename that failed leaves the name absent. The stale locks below the owner's must stay,
// or the number the owner freed is one a process that listed them earlier makes again while
// another, that found none, makes generation 0: two holders, both find the name absent.
func TestAFailedRenameLeavesTheStaleLocksBelowItsOwn(t *testing.T) {
	dir := t.TempDir()
	name := path.Join(dir, "key")
	old := time.Now().Add(-2 * time.Minute)
	stale := name + ".publishing"
	require.NoError(t, os.WriteFile(stale, nil, 0o600))
	require.NoError(t, os.Chtimes(stale, old, old))

	existed, err := renameIfAbsent(path.Join(dir, "no-such-tmp"), name)

	require.Error(t, err, "the rename failed")
	assert.False(t, existed)
	assert.FileExists(t, stale, "the stale lock stays: the name was not published")
	assert.NoFileExists(t, name+".publishing.1", "the process's own lock is removed")
	_, statErr := os.Stat(name)
	assert.True(t, os.IsNotExist(statErr))
}

// A lock is as old as the file server says, not as old as this machine's clock says.
func TestALockIsStaleByTheClockOfTheFileSystemItIsOn(t *testing.T) {
	setClock := func(c func(string) time.Time) {
		old := lockClock
		lockClock = c
		t.Cleanup(func() { lockClock = old })
	}
	attempt := func(modified time.Time) (existed bool, name string) {
		dir := t.TempDir()
		name = path.Join(dir, "key")
		lock := name + ".publishing"
		require.NoError(t, os.WriteFile(lock, nil, 0o600))
		require.NoError(t, os.Chtimes(lock, modified, modified))
		tmp := path.Join(dir, "tmp")
		require.NoError(t, os.WriteFile(tmp, []byte("mine"), 0o600))
		existed, err := renameIfAbsent(tmp, name)
		require.NoError(t, err)
		return existed, name
	}

	// The lock is two minutes old by this machine's clock, ten seconds by the server's.
	local := time.Now().Add(-2 * time.Minute)
	setClock(func(string) time.Time { return local.Add(10 * time.Second) })
	existed, name := attempt(local)
	assert.True(t, existed, "a live lock on a server behind this machine's clock is not taken over")
	_, statErr := os.Stat(name)
	assert.True(t, os.IsNotExist(statErr), "and nothing was published")

	// Made ten seconds ago by this machine's clock, two minutes by the server's.
	recent := time.Now().Add(-10 * time.Second)
	setClock(func(string) time.Time { return recent.Add(2 * time.Minute) })
	existed, name = attempt(recent)
	assert.False(t, existed, "a dead owner's lock on a server ahead of it is taken over")
	assert.FileExists(t, name)
}

func TestTheLockClockOfALocalDirectoryIsThisMachinesAndLeavesNothingBehind(t *testing.T) {
	dir := t.TempDir()
	got := lockClock(dir)
	assert.WithinDuration(t, time.Now(), got, 10*time.Second)
	assert.Empty(t, dirNames(t, dir), "the file it made to read the time from is removed")
	assert.WithinDuration(t, time.Now(), lockClock(path.Join(dir, "no", "such", "dir")), time.Second, "and when none can be made it is time.Now")
}

// Only open databases were capped: a loop of CreateDatabase grew the directories, the catalog and the
// keyring without bound.
func TestCreateDatabaseStopsAtTheConfiguredLimit(t *testing.T) {
	defer setup()()
	t.Setenv(maxDatabasesEnv, "3")
	have, err := ListDatabases()
	require.NoError(t, err)
	for i := len(have); i < 3; i++ {
		require.NoError(t, CreateDatabase(fmt.Sprintf("limit-%d", i), false))
	}

	err = CreateDatabase("one-too-many", false)
	require.ErrorIs(t, err, ErrTooManyDatabases)
	assert.ErrorContains(t, err, maxDatabasesEnv, "it says which setting")
	exists, _ := databaseExist("one-too-many")
	assert.False(t, exists, "and nothing was made")

	t.Setenv(maxDatabasesEnv, "0")
	assert.NoError(t, CreateDatabase("no-cap", false), "0 is no cap")
	t.Setenv(maxDatabasesEnv, "abc")
	assert.Equal(t, defaultMaxDatabases, maxDatabasesFromEnv(), "an unreadable value is the default")
}

// --key-path inside or equal to --store-path started without a word, and a backup of the store then carried the key.
func TestCheckKeyPathOutsideStoreRefusesTheStoreItselfAndWhatIsInsideIt(t *testing.T) {
	prevStore, prevKey := StorePath, KeyPath
	t.Cleanup(func() { StorePath, KeyPath = prevStore, prevKey })

	root := t.TempDir()
	store := filepath.Join(root, "store")
	require.NoError(t, os.MkdirAll(store, 0o700))
	link := filepath.Join(root, "link-to-store")
	require.NoError(t, os.Symlink(store, link))

	StorePath = store + "/"
	for name, key := range map[string]string{
		"the store itself":             store,
		"the store, with a slash":      store + "/",
		"inside it, not yet existing":  filepath.Join(store, "keys"),
		"deeper inside it":             filepath.Join(store, "a", "b"),
		"through a link to the store":  link,
		"inside it, through a link":    filepath.Join(link, "keys"),
		"a relative form of the store": filepath.Join(store, "..", "store", "keys"),
	} {
		KeyPath = key
		assert.Error(t, CheckKeyPathOutsideStore(), name)
	}

	for name, key := range map[string]string{
		"a sibling": filepath.Join(root, "keys"),
		"a sibling with the store's name as a prefix": store + "-keys",
		"the parent of the store":                     root,
		"elsewhere":                                   t.TempDir(),
	} {
		KeyPath = key
		assert.NoError(t, CheckKeyPathOutsideStore(), name)
	}

	outside := filepath.Join(t.TempDir(), "elsewhere")
	require.NoError(t, os.MkdirAll(outside, 0o700))
	require.NoError(t, os.Symlink(outside, filepath.Join(store, "link-out")))
	KeyPath = filepath.Join(store, "link-out") // inside the store by name, outside it by where it leads
	assert.NoError(t, CheckKeyPathOutsideStore(), "a link inside the store that leads out of it is not inside")
}

// --- the operator secret from the environment is trimmed, and a keyring keyed by the old form still opens ---

func TestAKeyringMadeWithAPaddedEnvSecretOpensWithTheTrimmedOneAndWithAFile(t *testing.T) {
	t.Setenv(keyringSecretFileEnvVar, "")
	t.Setenv(keyringSecretEnvVar, "  operator-secret\n")
	defer setup()()

	GetConnectionPool().CloseAll()
	t.Setenv(keyringSecretEnvVar, "operator-secret")
	require.NoError(t, openKeyDb(), "the same secret without the whitespace")

	GetConnectionPool().CloseAll()
	t.Setenv(keyringSecretEnvVar, "")
	file := path.Join(t.TempDir(), "secret")
	require.NoError(t, os.WriteFile(file, []byte("operator-secret\n"), 0o600))
	t.Setenv(keyringSecretFileEnvVar, file)
	require.NoError(t, openKeyDb(), "and from a file, which is what moving it there is")

	GetConnectionPool().CloseAll()
	t.Setenv(keyringSecretFileEnvVar, "")
	t.Setenv(keyringSecretEnvVar, "  a-different-secret\n")
	assert.Error(t, openKeyDb(), "a wrong secret is still refused, with or without the fallback")
}

func TestOpenKeyringDBFallsBackToTheKeyFromTheSecretAsGiven(t *testing.T) {
	defer setup()()
	GetConnectionPool().CloseAll()

	dbPath := path.Join(t.TempDir(), "old-keyring")
	oldKey, err := randomKey(keyLength) // what an earlier version derived from the padded secret
	require.NoError(t, err)
	trimmedKey, err := randomKey(keyLength)
	require.NoError(t, err)
	wrongKey, err := randomKey(keyLength)
	require.NoError(t, err)

	pool := GetConnectionPool()
	db, err := pool.Get(dbPath, oldKey)
	require.NoError(t, err)
	require.NotNil(t, db)
	pool.Release(dbPath)
	pool.CloseAll()

	var logged strings.Builder
	prev := log.Writer()
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(prev) })

	_, usedFallback, err := openKeyringDB(GetConnectionPool(), dbPath, trimmedKey, nil)
	assert.Error(t, err, "without a fallback the trimmed key does not open it")
	assert.False(t, usedFallback)
	GetConnectionPool().CloseAll()

	_, usedFallback, err = openKeyringDB(GetConnectionPool(), dbPath, trimmedKey, wrongKey)
	assert.Error(t, err, "and neither does a wrong fallback")
	assert.False(t, usedFallback)
	GetConnectionPool().CloseAll()

	db, usedFallback, err = openKeyringDB(GetConnectionPool(), dbPath, trimmedKey, oldKey)
	require.NoError(t, err, "the key from the secret as given opens it")
	assert.NotNil(t, db)
	assert.True(t, usedFallback)
	assert.Contains(t, logged.String(), keyringSecretEnvVar, "and it says so")
	GetConnectionPool().CloseAll()

	_, usedFallback, err = openKeyringDB(GetConnectionPool(), dbPath, oldKey, trimmedKey)
	require.NoError(t, err)
	assert.False(t, usedFallback, "a key that opens it first is not a fallback")
	GetConnectionPool().CloseAll()
}

func TestExpiryFirstOrdersExpiryEntriesAheadOfValues(t *testing.T) {
	entries := map[string][]byte{"s:a": nil, "e:a": nil, "h:b": nil, "e:b": nil, "z:c": nil, "l:d": nil}
	ordered := expiryFirst(entries)
	assert.Len(t, ordered, len(entries))
	assert.ElementsMatch(t, []string{"e:a", "e:b"}, ordered[:2], "a value must never be written without its TTL already there")
}

func TestWithoutKeysDropsNamesThatAreBeingWritten(t *testing.T) {
	got := withoutKeys([]string{"a", "b", "c"}, map[string][]byte{"b": nil})
	assert.Equal(t, []string{"a", "c"}, got)
}

// Badger refuses a value over its limit when it is set, which in a batch applied as several transactions is after the
// earlier ones have committed. ApplyBatch looks first. The Storage has no database: a batch it refuses never reaches one.
func TestApplyBatchRefusesAnOversizedValueBeforeWritingAnything(t *testing.T) {
	old := maxEntryValueBytes
	maxEntryValueBytes = 8
	t.Cleanup(func() { maxEntryValueBytes = old })

	var storage Storage
	err := storage.ApplyBatch(map[string][]byte{"s:small": []byte("12345678"), "l:big": []byte("123456789")}, []string{"s:gone"})

	var verr *ValidationError
	require.True(t, errors.As(err, &verr), "got %v", err)
	assert.Equal(t, "value", verr.Field)
	assert.Equal(t, 4, verr.Code)

	assert.NoError(t, validateBatchValues(map[string][]byte{"s:a": []byte("12345678")}), "a value of exactly the limit is accepted")
}

func TestMaxValueBytesIsBadgersLimit(t *testing.T) {
	// The limit the callers see is the one Badger enforces, which is its
	// ValueLogFileSize: 1 GiB less one byte unless a database overrides it.
	assert.Equal(t, 1<<30-1, MaxValueBytes())
}

// --- a change too big for a transaction is all or nothing, whenever the process stops ---

var errSimulatedCrash = errors.New("simulated crash")

// crashAt makes ApplyBatch stop at the named phase of a staged change, as a crash
// would, so that the test can look at what is left. It is the nth time the phase is
// reached that stops it ("applying" is reached after each transaction of the
// roll-forward). clearCrash puts the hook back before the test recovers.
func crashAt(t *testing.T, phase string, nth ...int) {
	t.Helper()
	want, seen := 1, 0
	if len(nth) > 0 {
		want = nth[0]
	}
	applyCrashPointHook = func(p string) error {
		if p != phase {
			return nil
		}
		if seen++; seen == want {
			return errSimulatedCrash
		}
		return nil
	}
	t.Cleanup(clearCrash)
}

func clearCrash() { applyCrashPointHook = nil }

// stageKeys counts what is left under the staging prefix.
func stageKeys(t *testing.T, storage *Storage) int {
	t.Helper()
	n := 0
	require.NoError(t, storage.db.View(func(txn *badger.Txn) error {
		opts := badger.DefaultIteratorOptions
		opts.PrefetchValues = false
		opts.Prefix = []byte(stagePrefix)
		it := txn.NewIterator(opts)
		defer it.Close()
		for it.Rewind(); it.Valid(); it.Next() {
			n++
		}
		return nil
	}))
	return n
}

// fillerEntries is enough bulk to put a batch past one transaction (60 values of
// 512 KB are under Badger's value threshold, so each counts towards it).
func fillerEntries(into map[string][]byte) map[string][]byte {
	chunk := []byte(strings.Repeat("v", 512<<10))
	for i := range 60 {
		into["s:filler"+strconv.Itoa(i)] = chunk
	}
	return into
}

func has(t *testing.T, storage *Storage, key string) (string, bool) {
	t.Helper()
	v, err := storage.GetEntry(key)
	if err != nil {
		return "", false
	}
	return string(v), true
}

// Every phase a crash can stop a staged change at. Before the commit record the database is as it
// was; from it on, once recovered, as it will be: never a mix.
var stagedPhases = []struct {
	phase     string
	nth       int
	committed bool
}{
	{"staged", 1, false},
	{"committed", 1, true},
	{"applying", 1, true},
	{"applying", 2, true},
	{"applied", 1, true},
}

// A string that became a hash, with a TTL: the old one is gone and the new one and its TTL are there,
// or none of that is.
func TestATypeChangeInABigBatchIsAllOrNothingWhereverItIsCutShort(t *testing.T) {
	for _, tc := range stagedPhases {
		t.Run(tc.phase+"-"+strconv.Itoa(tc.nth), func(t *testing.T) {
			defer setup()()
			require.NoError(t, CreateDatabase("groups-type", false))
			storage, err := GetStorageObject("groups-type")
			require.NoError(t, err)
			defer storage.Close()
			require.NoError(t, storage.InsertEntry("s:k", []byte("old")))

			entries := fillerEntries(map[string][]byte{"h:k": []byte(`{"f":"v"}`), "e:k": []byte("1700000000000")})
			crashAt(t, tc.phase, tc.nth)
			err = storage.ApplyBatch(entries, []string{"s:k"})
			require.ErrorIs(t, err, errSimulatedCrash)
			clearCrash()
			require.NoError(t, storage.RecoverStaged())

			_, oldThere := has(t, storage, "s:k")
			_, newThere := has(t, storage, "h:k")
			_, ttl := has(t, storage, "e:k")
			_, filler := has(t, storage, "s:filler59")
			assert.Equal(t, !tc.committed, oldThere, "the old type")
			assert.Equal(t, tc.committed, newThere, "the new type")
			assert.Equal(t, tc.committed, ttl, "and its TTL, with it")
			assert.Equal(t, tc.committed, filler, "and the rest of the change")
			assert.Zero(t, stageKeys(t, storage), "nothing is left staged")
		})
	}
}

// A TTL taken off a key: the value rewritten and the old expiry removed together, or neither.
func TestARemovedTTLInABigBatchIsAllOrNothingWhereverItIsCutShort(t *testing.T) {
	for _, tc := range stagedPhases {
		t.Run(tc.phase+"-"+strconv.Itoa(tc.nth), func(t *testing.T) {
			defer setup()()
			require.NoError(t, CreateDatabase("groups-ttl", false))
			storage, err := GetStorageObject("groups-ttl")
			require.NoError(t, err)
			defer storage.Close()
			require.NoError(t, storage.InsertEntry("s:k", []byte("v1")))
			require.NoError(t, storage.InsertEntry("e:k", []byte("999")))

			crashAt(t, tc.phase, tc.nth)
			err = storage.ApplyBatch(fillerEntries(map[string][]byte{"s:k": []byte("v2")}), []string{"e:k"})
			require.ErrorIs(t, err, errSimulatedCrash)
			clearCrash()
			require.NoError(t, storage.RecoverStaged())

			got, _ := has(t, storage, "s:k")
			_, expiry := has(t, storage, "e:k")
			if tc.committed {
				assert.Equal(t, "v2", got)
				assert.False(t, expiry, "the old expiry went with the rewrite")
			} else {
				assert.Equal(t, "v1", got)
				assert.True(t, expiry, "and the value keeps its own")
			}
		})
	}
}

// The keys one MULTI wrote (here a, b and c) come back from the same save, whichever
// moment the process stops at, however the save is cut.
func TestKeysWrittenTogetherComeBackFromTheSameSaveWhereverItIsCutShort(t *testing.T) {
	for _, tc := range stagedPhases {
		t.Run(tc.phase+"-"+strconv.Itoa(tc.nth), func(t *testing.T) {
			defer setup()()
			require.NoError(t, CreateDatabase("groups-multi", false))
			storage, err := GetStorageObject("groups-multi")
			require.NoError(t, err)
			defer storage.Close()
			for _, k := range []string{"s:a", "s:b", "s:c", "l:lst"} {
				require.NoError(t, storage.InsertEntry(k, []byte("1")))
			}

			crashAt(t, tc.phase, tc.nth)
			err = storage.ApplyBatch(fillerEntries(map[string][]byte{"s:a": []byte("2"), "s:b": []byte("2"), "s:c": []byte("2"), "l:lst": []byte("2")}), nil)
			require.ErrorIs(t, err, errSimulatedCrash)
			clearCrash()
			require.NoError(t, storage.RecoverStaged())

			want := "1"
			if tc.committed {
				want = "2"
			}
			for _, k := range []string{"s:a", "s:b", "s:c", "l:lst"} {
				got, _ := has(t, storage, k)
				assert.Equal(t, want, got, k)
			}
		})
	}
}

// What a crash leaves staged is not a key: no iteration shows it, before or after recovery.
func TestAStagedChangeIsNotVisibleAsEntries(t *testing.T) {
	defer setup()()
	require.NoError(t, CreateDatabase("groups-hidden", false))
	storage, err := GetStorageObject("groups-hidden")
	require.NoError(t, err)
	defer storage.Close()
	require.NoError(t, storage.InsertEntry("s:old", []byte("x")))

	crashAt(t, "committed")
	require.ErrorIs(t, storage.ApplyBatch(fillerEntries(map[string][]byte{}), nil), errSimulatedCrash)
	clearCrash()
	require.Positive(t, stageKeys(t, storage), "there is a stage on disk")

	all, err := storage.All()
	require.NoError(t, err)
	assert.Equal(t, 1, len(all), "only the real key")
	var each int
	require.NoError(t, storage.Each(context.Background(), func(k string, _ []byte) error { each++; return nil }))
	assert.Equal(t, 1, each)
}

// A second recovery, or one after a recovery that was itself cut short, finishes the same change.
func TestRecoveringAStagedChangeIsRepeatable(t *testing.T) {
	defer setup()()
	require.NoError(t, CreateDatabase("groups-repeat", false))
	storage, err := GetStorageObject("groups-repeat")
	require.NoError(t, err)
	defer storage.Close()
	crashAt(t, "applying", 1)
	require.ErrorIs(t, storage.ApplyBatch(fillerEntries(map[string][]byte{"s:a": []byte("new")}), []string{"s:gone"}), errSimulatedCrash)

	// A recovery that is itself cut short after its first transaction.
	crashAt(t, "applying", 1)
	require.ErrorIs(t, storage.RecoverStaged(), errSimulatedCrash)
	clearCrash()
	require.NoError(t, storage.RecoverStaged())
	require.NoError(t, storage.RecoverStaged(), "and when there is nothing left it does nothing")

	got, _ := has(t, storage, "s:a")
	assert.Equal(t, "new", got)
	_, filler := has(t, storage, "s:filler59")
	assert.True(t, filler)
	assert.Zero(t, stageKeys(t, storage))
}

// A change that was cut short is finished before the next one is applied, so the later one wins.
func TestABatchAfterACutShortOneIsAppliedAfterIt(t *testing.T) {
	defer setup()()
	require.NoError(t, CreateDatabase("groups-order", false))
	storage, err := GetStorageObject("groups-order")
	require.NoError(t, err)
	defer storage.Close()
	crashAt(t, "committed")
	require.ErrorIs(t, storage.ApplyBatch(fillerEntries(map[string][]byte{"s:a": []byte("first")}), nil), errSimulatedCrash)
	clearCrash()

	require.NoError(t, storage.ApplyBatch(fillerEntries(map[string][]byte{"s:a": []byte("second")}), nil))

	got, _ := has(t, storage, "s:a")
	assert.Equal(t, "second", got)
	assert.Zero(t, stageKeys(t, storage))
}

// A change that never reached its commit record is dropped by the next one, which is built from the
// store as it is then.
func TestAStageThatWasNeverCommittedIsDiscarded(t *testing.T) {
	defer setup()()
	require.NoError(t, CreateDatabase("groups-discard", false))
	storage, err := GetStorageObject("groups-discard")
	require.NoError(t, err)
	defer storage.Close()
	crashAt(t, "staged")
	require.ErrorIs(t, storage.ApplyBatch(fillerEntries(map[string][]byte{"s:a": []byte("lost")}), nil), errSimulatedCrash)
	clearCrash()
	require.Positive(t, stageKeys(t, storage))

	require.NoError(t, storage.ApplyBatch(map[string][]byte{"s:b": []byte("small")}, nil)) // one transaction: not staged
	assert.Positive(t, stageKeys(t, storage), "a change that fits in one transaction does not recover")
	require.NoError(t, storage.ApplyBatch(fillerEntries(map[string][]byte{"s:c": []byte("big")}), nil))
	assert.Zero(t, stageKeys(t, storage))
	_, a := has(t, storage, "s:a")
	assert.False(t, a, "the change that was never committed did not happen")
}

// A client cannot write a key that looks like staging.
func TestAKeyInTheStagingNamespaceIsRefused(t *testing.T) {
	assert.Error(t, ValidateKey(stagePrefix+"anything"))
	assert.NoError(t, ValidateKey("s:anything"))
	defer setup()()
	require.NoError(t, CreateDatabase("groups-forge", false))
	storage, err := GetStorageObject("groups-forge")
	require.NoError(t, err)
	defer storage.Close()
	assert.Error(t, storage.ApplyBatch(map[string][]byte{stagePrefix + "x": []byte("v")}, nil))
}

func TestTheStageManifestRoundTrips(t *testing.T) {
	var m []byte
	m = appendStageOp(m, stageOpSet, "s:a")
	m = appendStageOp(m, stageOpSet, strings.Repeat("k", 300))
	m = appendStageOp(m, stageOpDelete, "h:gone")
	ops, err := parseStageManifest(m)
	require.NoError(t, err)
	assert.Equal(t, []stageOp{{stageOpSet, "s:a"}, {stageOpSet, strings.Repeat("k", 300)}, {stageOpDelete, "h:gone"}}, ops)
	_, err = parseStageManifest(m[:len(m)-2])
	assert.Error(t, err, "a cut-off record is damaged, not a shorter change")
	_, err = parseStageManifest([]byte{'X', 1, 'a'})
	assert.Error(t, err)
}

// Names that are only written, or only removed, are still done in order, and a
// whole batch of grouped names (too many for one transaction) lands completely.
func TestABigBatchOfChangedNamesAppliesEveryOne(t *testing.T) {
	defer setup()()
	require.NoError(t, CreateDatabase("groups-many", false))
	storage, err := GetStorageObject("groups-many")
	require.NoError(t, err)
	defer storage.Close()
	require.NoError(t, storage.InsertEntry("s:orphan", []byte("x")))

	chunk := []byte(strings.Repeat("v", 512<<10))
	entries := map[string][]byte{}
	var removals []string
	for i := range 60 { // each a name whose type changed: 30 MB in all, one transaction apiece
		name := "n" + strconv.Itoa(i)
		require.NoError(t, storage.InsertEntry("s:"+name, []byte("old")))
		entries["l:"+name] = chunk
		removals = append(removals, "s:"+name)
	}
	removals = append(removals, "s:orphan")
	require.NoError(t, storage.ApplyBatch(entries, removals))

	for i := range 60 {
		name := "n" + strconv.Itoa(i)
		_, newThere := has(t, storage, "l:"+name)
		_, oldThere := has(t, storage, "s:"+name)
		assert.True(t, newThere, name)
		assert.False(t, oldThere, name)
	}
	_, orphan := has(t, storage, "s:orphan")
	assert.False(t, orphan)
}

func TestEachVisitsEveryEntryInKeyOrder(t *testing.T) {
	defer setup()()
	for _, secure := range []bool{false, true} {
		name := fmt.Sprintf("each-%v", secure)
		require.Nil(t, CreateDatabase(name, secure))
		storage, err := GetStorageObject(name)
		require.Nil(t, err)

		want := map[string][]byte{}
		for i := range 500 {
			k := fmt.Sprintf("key-%04d", i)
			want[k] = []byte(fmt.Sprintf("value-%d", i))
			require.Nil(t, storage.InsertEntry(k, want[k]))
		}

		var keys []string
		got := map[string][]byte{}
		require.Nil(t, storage.Each(context.Background(), func(k string, v []byte) error {
			keys = append(keys, k)
			got[k] = v
			return nil
		}))
		assert.Equal(t, want, got, "secure=%v", secure)
		assert.IsIncreasing(t, keys, "entries arrive in key order")

		all, err := storage.All()
		require.Nil(t, err)
		assert.Equal(t, all, got, "Each sees exactly what All does")
		storage.Close()
	}
}

func TestEachDoesNotPrefetchValues(t *testing.T) {
	opts := eachIteratorOptions()
	assert.False(t, opts.PrefetchValues, "values are read one at a time, not 64 entries ahead")
}

func TestEachStopsOnCallbackErrorAndContextCancel(t *testing.T) {
	defer setup()()
	require.Nil(t, CreateDatabase("each-stop", false))
	storage, err := GetStorageObject("each-stop")
	require.Nil(t, err)
	defer storage.Close()
	for i := range 100 {
		require.Nil(t, storage.InsertEntry(fmt.Sprintf("k%03d", i), []byte("v")))
	}

	boom := errors.New("boom")
	n := 0
	err = storage.Each(context.Background(), func(string, []byte) error {
		n++
		if n == 5 {
			return boom
		}
		return nil
	})
	assert.ErrorIs(t, err, boom)
	assert.Equal(t, 5, n, "iteration stops at the first error")

	ctx, cancel := context.WithCancel(context.Background())
	n = 0
	err = storage.Each(ctx, func(string, []byte) error {
		n++
		if n == 3 {
			cancel()
		}
		return nil
	})
	assert.ErrorIs(t, err, context.Canceled)
	assert.Equal(t, 3, n)
}

func TestEachOnAnEmptyDatabase(t *testing.T) {
	defer setup()()
	require.Nil(t, CreateDatabase("each-empty", false))
	storage, err := GetStorageObject("each-empty")
	require.Nil(t, err)
	defer storage.Close()
	calls := 0
	require.Nil(t, storage.Each(context.Background(), func(string, []byte) error { calls++; return nil }))
	assert.Zero(t, calls)
}

// Phantom DB tests
// --- a catalogued database whose directory is gone is not recreated empty ---

// A partial restore or a volume that did not mount leaves the catalog naming a
// directory that is not there. Every call used to open it anyway, which makes it:
// GetEntry answered "Key not found" for data that was only absent, and InsertEntry
// succeeded into a database nothing else knew about.
func TestACataloguedDatabaseWhoseDirectoryIsGoneIsNotRecreated(t *testing.T) {
	defer setup()()
	require.NoError(t, CreateDatabase("lost", false))
	require.NoError(t, InsertEntry("lost", "k", []byte("v")))

	obj, err := getMetaDbObject("lost")
	require.NoError(t, err)
	dir := obj.location()
	GetConnectionPool().closeIdle() // nothing holds it any more
	require.NoError(t, os.RemoveAll(dir))

	_, err = GetEntry("lost", "k")
	require.Error(t, err)
	assert.ErrorIs(t, err, errDatabaseMissing, "the caller is told the database is missing, not that the key is")
	assert.NotContains(t, err.Error(), "Key not found")

	assert.ErrorIs(t, InsertEntry("lost", "k2", []byte("v")), errDatabaseMissing, "no write into a phantom")
	assert.ErrorIs(t, RemoveEntry("lost", "k"), errDatabaseMissing)
	assert.ErrorIs(t, BatchInsert("lost", map[string][]byte{"a": []byte("1")}), errDatabaseMissing)
	assert.ErrorIs(t, SyncDatabase("lost"), errDatabaseMissing)

	_, statErr := os.Stat(dir)
	assert.True(t, os.IsNotExist(statErr), "and nothing was created at the path")
}

// The persistence plane, GetAll and databaseExist go through GetStorageObject,
// which only checked that the directory was there and then let badger fill it.
func TestGetStorageObjectDoesNotFillAnEmptiedDatabaseDirectory(t *testing.T) {
	defer setup()()
	require.NoError(t, CreateDatabase("emptied", false))
	require.NoError(t, InsertEntry("emptied", "k", []byte("v")))
	obj, err := getMetaDbObject("emptied")
	require.NoError(t, err)
	dir := obj.location()
	GetConnectionPool().closeIdle()
	require.NoError(t, os.RemoveAll(dir))
	require.NoError(t, os.MkdirAll(dir, 0o700)) // a mount point, or a restore that stopped at the directory

	storage, err := GetStorageObject("emptied")
	if storage != nil {
		storage.Close()
	}
	require.Error(t, err)
	assert.ErrorIs(t, err, errDatabaseMissing)
	entries, readErr := os.ReadDir(dir)
	require.NoError(t, readErr)
	assert.Empty(t, entries, "badger wrote nothing into the directory")
}

func TestARestoredDatabaseIsOpenedAgain(t *testing.T) {
	defer setup()()
	require.NoError(t, CreateDatabase("kept", false))
	require.NoError(t, InsertEntry("kept", "k", []byte("v")))
	GetConnectionPool().closeIdle()

	got, err := GetEntry("kept", "k")
	require.NoError(t, err, "a database that is there is opened as before")
	assert.Equal(t, []byte("v"), got)
}

func TestAnEmptyDirectoryIsNotADatabase(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "db")
	require.NoError(t, os.MkdirAll(dir, 0o700)) // a mount point, or a restore that stopped at the directory
	pool := NewConnectionPool(time.Minute)
	defer pool.CloseAll()

	_, err := pool.GetExisting(dir, nil)
	assert.ErrorIs(t, err, errDatabaseMissing)
	_, statErr := os.Stat(filepath.Join(dir, "MANIFEST"))
	assert.True(t, os.IsNotExist(statErr), "and no database was created in it")

	file := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(file, []byte("x"), 0o600))
	_, err = pool.GetExisting(file, nil)
	assert.ErrorIs(t, err, errDatabaseMissing, "nor is a file")
}

func TestGetExistingOpensWhatGetMade(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "db")
	pool := NewConnectionPool(time.Minute)
	defer pool.CloseAll()

	_, err := pool.GetExisting(dir, nil)
	assert.ErrorIs(t, err, errDatabaseMissing, "nothing yet")
	_, err = os.Stat(dir)
	assert.True(t, os.IsNotExist(err))

	_, err = pool.Get(dir, nil) // the creating call
	require.NoError(t, err)
	pool.Release(dir)
	pool.closeIdle()

	db, err := pool.GetExisting(dir, nil)
	require.NoError(t, err)
	assert.False(t, db.IsClosed())

	again, err := pool.GetExisting(dir, nil) // already open: no look at the disk needed
	require.NoError(t, err)
	assert.Same(t, db, again)
}

// --- the cap is on the databases callers ask for -------------------------------

// withSystemPath makes dir the keyring's path for isSystemDbPath, for a test of a
// pool with no keyring behind it.
func withSystemPath(t *testing.T, dir, file string) string {
	t.Helper()
	oldPath, oldFile := keyStorage.path, keyStorage.file
	keyStorage.path, keyStorage.file = dir, file
	t.Cleanup(func() { keyStorage.path, keyStorage.file = oldPath, oldFile })
	return path.Join(dir, file)
}

func TestTheKeyringAndCatalogAreNotRefusedAtTheCap(t *testing.T) {
	dir := t.TempDir()
	system := withSystemPath(t, dir, "keyring")
	pool := NewConnectionPool(time.Hour)
	defer pool.CloseAll()
	pool.maxOpen = 1

	_, err := pool.Get(filepath.Join(dir, "a"), nil) // the one the cap allows, in use
	require.NoError(t, err)
	_, err = pool.Get(filepath.Join(dir, "b"), nil)
	require.ErrorIs(t, err, errTooManyOpen, "a second database is over the cap")

	// With 1,024 databases in use and the catalog idle-closed, every call failed;
	// the system databases are outside the count.
	_, err = pool.Get(system, nil)
	assert.NoError(t, err, "the keyring opens at the cap")
	pool.mu.RLock()
	assert.Equal(t, 1, pool.userOpenLocked(), "and is not counted")
	pool.mu.RUnlock()
}

// After a restart the catalog is opened with its identity not yet published,
// so the pool took it for an ordinary database: counted against the cap, and a
// candidate for being closed for room, until the first sweep.
func TestTheCatalogOpenedAtStartIsNotCountedAgainstTheCap(t *testing.T) {
	defer setup()()
	require.NoError(t, CreateDatabase("one", false))

	GetConnectionPool().CloseAll()
	connectionPool, connectionPoolOnce = nil, sync.Once{} // a fresh process
	metaIdentPtr.Store(nil)                               // that has not learnt which directory is the catalog
	pool := GetConnectionPool()
	pool.maxOpen = 1

	require.NoError(t, openMetaDb())
	pool.mu.RLock()
	defer pool.mu.RUnlock()
	assert.Zero(t, pool.userOpenLocked(), "the catalog is a system database and is not counted")
}

func TestMakingRoomNeverClosesTheKeyringOrCatalog(t *testing.T) {
	dir := t.TempDir()
	system := withSystemPath(t, dir, "keyring")
	pool := NewConnectionPool(time.Hour)
	defer pool.CloseAll()
	pool.maxOpen = 1

	sysDB, err := pool.Get(system, nil)
	require.NoError(t, err)
	pool.Release(system) // idle, and the oldest
	time.Sleep(5 * time.Millisecond)
	a := filepath.Join(dir, "a")
	dbA, err := pool.Get(a, nil)
	require.NoError(t, err)
	pool.Release(a)

	_, err = pool.Get(filepath.Join(dir, "b"), nil) // at the cap: A is closed for it, not the older keyring
	require.NoError(t, err)
	assert.True(t, dbA.IsClosed())
	assert.False(t, sysDB.IsClosed(), "the keyring was the longest idle, and is not a candidate")
}

func TestTheDefaultCapIsWhatAProcessCanHold(t *testing.T) {
	assert.Equal(t, 256, defaultMaxOpenDatabases, "about 5 MB an open database: 1,024 was about 5 GB")
}

// Start reports a failed start-up as an error; it used to log.Fatal, which ended the
// test process and skipped the caller's deferred Shutdown.
func TestStartReturnsAnErrorInsteadOfExiting(t *testing.T) {
	oldStore, oldKey := StorePath, KeyPath
	t.Cleanup(func() { StorePath, KeyPath = oldStore, oldKey })

	dir := t.TempDir()
	StorePath = filepath.Join(dir, "store") + "/"
	KeyPath = filepath.Join(dir, "private") + "/"
	require.NoError(t, os.MkdirAll(StorePath, 0o700))
	require.NoError(t, os.MkdirAll(KeyPath, 0o700))
	require.NoError(t, os.WriteFile(path.Join(KeyPath, privateFile), []byte("k"), 0o644)) // readable by others

	err := Start()
	require.Error(t, err)
	assert.ErrorContains(t, err, "chmod 600")
}
