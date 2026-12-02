package main

import (
	"encoding/json"
	"fmt"
	"log"
	"math"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fluxodesign/krypton-v/kryptonkv"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	require.NoError(t, err)
	return b
}

func TestReconcileThreeWayCollisionPrefersString(t *testing.T) {
	entries := map[string][]byte{
		stringPrefix + "x": []byte("winner"),
		hashPrefix + "x":   mustJSON(t, map[string]string{"f": "v"}),
		setPrefix + "x":    mustJSON(t, []string{"m"}),
	}

	store, losers, skipped, _ := reconcile(entries)

	require.Contains(t, store.keys, "x")
	assert.Equal(t, typeString, store.keys["x"].kind)
	assert.Equal(t, "winner", store.keys["x"].str)
	assert.Equal(t, []string{hashPrefix + "x", setPrefix + "x"}, losers)
	assert.Empty(t, skipped)
}

func TestReconcileIsDeterministic(t *testing.T) {
	entries := map[string][]byte{
		stringPrefix + "x": []byte("winner"),
		hashPrefix + "x":   mustJSON(t, map[string]string{"f": "v"}),
		setPrefix + "x":    mustJSON(t, []string{"m"}),
	}

	_, wantLosers, wantSkipped, _ := reconcile(entries)
	for i := 0; i < 20; i++ {
		store, losers, skipped, _ := reconcile(entries)
		assert.Equal(t, typeString, store.keys["x"].kind)
		assert.Equal(t, wantLosers, losers)
		assert.Equal(t, wantSkipped, skipped)
	}
}

func TestReconcileHashOverSetCollision(t *testing.T) {
	entries := map[string][]byte{
		hashPrefix + "x": mustJSON(t, map[string]string{"f": "v"}),
		setPrefix + "x":  mustJSON(t, []string{"m"}),
	}

	store, losers, skipped, _ := reconcile(entries)

	require.Contains(t, store.keys, "x")
	assert.Equal(t, typeHash, store.keys["x"].kind)
	assert.Equal(t, []string{setPrefix + "x"}, losers)
	assert.Empty(t, skipped)
}

func TestReconcileSkipsUnknownPrefixAndUndecodableEntries(t *testing.T) {
	entries := map[string][]byte{
		"x:foo":          []byte("bar"),      // unknown prefix
		hashPrefix + "y": []byte("not json"), // undecodable
		setPrefix + "z":  []byte("not json"), // undecodable
	}

	store, losers, skipped, _ := reconcile(entries)

	assert.Empty(t, store.keys)
	assert.Empty(t, losers)
	assert.Equal(t, []string{hashPrefix + "y", "x:foo", setPrefix + "z"}, skipped)
}

func TestReconcileNoCollisionKeepsSingleEntry(t *testing.T) {
	entries := map[string][]byte{
		stringPrefix + "a": []byte("v"),
		hashPrefix + "b":   mustJSON(t, map[string]string{"f": "v"}),
		setPrefix + "c":    mustJSON(t, []string{"m"}),
	}

	store, losers, skipped, _ := reconcile(entries)

	assert.Len(t, store.keys, 3)
	assert.Empty(t, losers)
	assert.Empty(t, skipped)
}

func TestDescribeCollisionsNamesWinnerAndDroppedSizesPerKey(t *testing.T) {
	entries := map[string][]byte{
		stringPrefix + "x": []byte("winner"),                         // 6 bytes
		hashPrefix + "x":   mustJSON(t, map[string]string{"f": "v"}), // 9 bytes
		setPrefix + "x":    mustJSON(t, []string{"m"}),               // 5 bytes
	}
	store, losers, _, _ := reconcile(entries)
	require.Equal(t, []string{hashPrefix + "x", setPrefix + "x"}, losers)

	lines := describeCollisions(store, entries, losers)

	require.Len(t, lines, 1)
	line := lines[0]
	assert.Contains(t, line, `key collision on "x"`)
	assert.Contains(t, line, "keeping string")
	assert.Contains(t, line, fmt.Sprintf("hash (%d bytes)", len(entries[hashPrefix+"x"])))
	assert.Contains(t, line, fmt.Sprintf("set (%d bytes)", len(entries[setPrefix+"x"])))
}

func TestDescribeCollisionsOneLinePerCollidingKey(t *testing.T) {
	entries := map[string][]byte{
		stringPrefix + "a": []byte("v1"),
		hashPrefix + "a":   mustJSON(t, map[string]string{"f": "v"}),
		stringPrefix + "b": []byte("v2"),
		setPrefix + "b":    mustJSON(t, []string{"m"}),
	}
	store, losers, _, _ := reconcile(entries)

	lines := describeCollisions(store, entries, losers)

	assert.Len(t, lines, 2)
	assert.Contains(t, lines[0], `"a"`)
	assert.Contains(t, lines[1], `"b"`)
}

func TestDescribeCollisionsEmptyWhenNoLosers(t *testing.T) {
	store := NewDatastore()
	assert.Empty(t, describeCollisions(store, nil, nil))
}

func TestSnapshotReconcileRoundTripsTTL(t *testing.T) {
	store := NewDatastore()
	store.keys["k"] = &value{kind: typeString, str: "v", expireAt: 1234567890123}
	store.keys["nottl"] = &value{kind: typeString, str: "v2"}

	entries := snapshot(store)
	assert.Contains(t, entries, expirePrefix+"k")
	assert.NotContains(t, entries, expirePrefix+"nottl")

	reconciled, losers, skipped, orphanedExpiry := reconcile(entries)
	require.Contains(t, reconciled.keys, "k")
	assert.Equal(t, int64(1234567890123), reconciled.keys["k"].expireAt)
	assert.Zero(t, reconciled.keys["nottl"].expireAt)
	assert.Empty(t, losers)
	assert.Empty(t, skipped)
	assert.Empty(t, orphanedExpiry)
}

func TestReconcileOrphanedExpiryEntryHasNoLiveKey(t *testing.T) {
	entries := map[string][]byte{
		expirePrefix + "gone": []byte("1234567890123"),
	}

	store, losers, skipped, orphanedExpiry := reconcile(entries)

	assert.Empty(t, store.keys)
	assert.Empty(t, losers)
	assert.Empty(t, skipped)
	assert.Equal(t, []string{expirePrefix + "gone"}, orphanedExpiry)

	// Confirm this never reaches describeCollisions's store.keys[name].kind
	// dereference the way a type-collision loser would.
	assert.NotPanics(t, func() { describeCollisions(store, entries, losers) })
}

func TestReconcileUnparseableExpiryEntryIsSkipped(t *testing.T) {
	entries := map[string][]byte{
		expirePrefix + "k": []byte("not a number"),
	}

	store, losers, skipped, orphanedExpiry := reconcile(entries)

	assert.Empty(t, store.keys)
	assert.Empty(t, losers)
	assert.Empty(t, orphanedExpiry)
	assert.Equal(t, []string{expirePrefix + "k"}, skipped)
}

func TestSnapshotReconcileRoundTripsList(t *testing.T) {
	store := NewDatastore()
	store.keys["k"] = &value{kind: typeList, list: []string{"c", "b", "a"}}

	entries := snapshot(store)
	assert.Contains(t, entries, listPrefix+"k")

	reconciled, losers, skipped, _ := reconcile(entries)
	require.Contains(t, reconciled.keys, "k")
	assert.Equal(t, typeList, reconciled.keys["k"].kind)
	assert.Equal(t, []string{"c", "b", "a"}, reconciled.keys["k"].list)
	assert.Empty(t, losers)
	assert.Empty(t, skipped)
}

func TestSnapshotReconcileRoundTripsZSet(t *testing.T) {
	store := NewDatastore()
	store.keys["k"] = &value{kind: typeZSet, zset: map[string]float64{"a": 1.5, "b": 2}}

	entries := snapshot(store)
	assert.Contains(t, entries, zsetPrefix+"k")

	reconciled, losers, skipped, _ := reconcile(entries)
	require.Contains(t, reconciled.keys, "k")
	assert.Equal(t, typeZSet, reconciled.keys["k"].kind)
	assert.Equal(t, map[string]float64{"a": 1.5, "b": 2}, reconciled.keys["k"].zset)
	assert.Empty(t, losers)
	assert.Empty(t, skipped)
}

func TestReconcileSkipsUndecodableListAndZSetEntries(t *testing.T) {
	entries := map[string][]byte{
		listPrefix + "l": []byte("not json"),
		zsetPrefix + "z": []byte("not json"),
	}

	store, losers, skipped, _ := reconcile(entries)

	assert.Empty(t, store.keys)
	assert.Empty(t, losers)
	assert.Equal(t, []string{listPrefix + "l", zsetPrefix + "z"}, skipped)
}

func TestTypeFromPrefixRecognizesListAndZSet(t *testing.T) {
	assert.Equal(t, typeList, typeFromPrefix(listPrefix))
	assert.Equal(t, typeZSet, typeFromPrefix(zsetPrefix))
}

// setupTempKryptonKv points kryptonkv at a fresh, never-before-seen store/key
// directory pair under a per-test temp dir and creates dbName on it, so
// BGSAVE has a real database to write to. The directories themselves must
// not already exist when kryptonkv.Startup runs — that's how it decides
// between initializing fresh and reopening existing — so this creates only
// the parent via t.TempDir() and leaves the store/private subdirs to
// Startup itself.
func setupTempKryptonKv(t *testing.T, dbName string) {
	t.Helper()
	initTempKryptonKv(t)
	require.NoError(t, kryptonkv.CreateDatabase(dbName, false))
}

// initTempKryptonv starts kryptonkv on a fresh store and key directory under a
// per-test temp dir, and returns that dir. Every test that starts kryptonkv has to
// come through here.
//
// The pool is shared by every test, and a database it still holds open when its
// directory is deleted makes Badger retry a memtable flush into the missing
// directory once a second for the rest of the run, and makes any later Close of it
// wait forever: a hang seen in a -race run of this package,
// found to be a test that started kryptonkv by hand and left its keyring open. So the
// cleanup below closes everything in the pool, and it is registered after
// t.TempDir's own, so that it runs before the directory is removed.
func initTempKryptonKv(t *testing.T) (dir string) {
	t.Helper()
	dir = t.TempDir()
	kryptonkv.StorePath = filepath.Join(dir, "store") + "/"
	kryptonkv.KeyPath = filepath.Join(dir, "private")
	t.Cleanup(func() {
		// A background save reclaims value-log space after it has reported, and it
		// reopens the database to do so: if the pool is closed and the directory
		// removed under it, the removal fails with "directory not empty".
		if !waitForBackgroundSaves(30 * time.Second) {
			t.Error("a background save was still running 30 s after the test")
		}
		done := make(chan struct{})
		go func() { kryptonkv.GetConnectionPool().CloseAll(); close(done) }()
		select {
		case <-done:
		case <-time.After(30 * time.Second):
			t.Error("closing the shared connection pool did not finish in 30 s: a database was left open under a directory that has been deleted (Badger then retries its flush for ever and Close never returns), most likely by a test that started kryptonkv without initTempKryptonKv")
		}
	})
	kryptonkv.Startup()
	return dir
}

// awaitBgsaveSettled polls INFO until rdb_bgsave_in_progress reports 0,
// meaning stateProcessor's saveDone case has already run for the most
// recently launched BGSAVE/AUTOSAVE.
func awaitBgsaveSettled(t *testing.T, cmdChan chan CkvCommand) {
	t.Helper()
	require.Eventually(t, func() bool {
		infoResp := make(chan string, 1)
		cmdChan <- CkvCommand{Op: "INFO", Resp: infoResp}
		return !strings.Contains(<-infoResp, "rdb_bgsave_in_progress:1")
	}, 5*time.Second, time.Millisecond)
}

// TestBgsaveRealDatabaseRepliesImmediatelyThenCompletes proves BGSAVE's reply
// is no longer gated on the disk write itself: it comes back well before a
// real write to a real database could plausibly have finished, and the write
// still actually lands shortly after (observable via LASTSAVE).
func TestBgsaveRealDatabaseRepliesImmediatelyThenCompletes(t *testing.T) {
	dbName := "bgsave-real"
	setupTempKryptonKv(t, dbName)

	store := NewDatastore()
	setCommand(store, []string{"k", "v"})

	cmdChan := make(chan CkvCommand)
	go stateProcessor(cmdChan, store, dbName, 1<<30)
	defer close(cmdChan)

	lsResp := make(chan string, 1)
	cmdChan <- CkvCommand{Op: "LASTSAVE", Resp: lsResp}
	require.Equal(t, integer64(0), <-lsResp)

	bgResp := make(chan string, 1)
	cmdChan <- CkvCommand{Op: "BGSAVE", Resp: bgResp}
	assert.Equal(t, "+Background saving started\r\n", <-bgResp)

	require.Eventually(t, func() bool {
		lsResp := make(chan string, 1)
		cmdChan <- CkvCommand{Op: "LASTSAVE", Resp: lsResp}
		return <-lsResp != integer64(0)
	}, 5*time.Second, time.Millisecond)
}

// TestBgsaveRejectsSecondCallWhileFirstInFlight proves at most one
// background save runs at a time — a second BGSAVE issued before the first
// settles gets Redis's own "already in progress" error rather than being
// queued or clobbering the first save's in-flight entries/orphaned. The
// store is seeded large enough that the real disk write takes measurably
// longer than the near-instant channel round trip the second BGSAVE needs.
func TestBgsaveRejectsSecondCallWhileFirstInFlight(t *testing.T) {
	dbName := "bgsave-in-flight"
	setupTempKryptonKv(t, dbName)

	store := NewDatastore()
	for i := 0; i < 20000; i++ {
		setCommand(store, []string{fmt.Sprintf("k%d", i), strings.Repeat("x", 200)})
	}

	cmdChan := make(chan CkvCommand)
	go stateProcessor(cmdChan, store, dbName, 1<<30)
	defer close(cmdChan)

	firstResp := make(chan string, 1)
	cmdChan <- CkvCommand{Op: "BGSAVE", Resp: firstResp}
	assert.Equal(t, "+Background saving started\r\n", <-firstResp)

	secondResp := make(chan string, 1)
	cmdChan <- CkvCommand{Op: "BGSAVE", Resp: secondResp}
	assert.Equal(t, errBgsaveInProgress, <-secondResp)

	awaitBgsaveSettled(t, cmdChan)
}

// TestBgsaveDoesNotBlockOtherCommands is the regression test for the actual
// point of this change: a command sent right after a BGSAVE against a
// large, real database gets its reply without waiting on that disk write.
func TestBgsaveDoesNotBlockOtherCommands(t *testing.T) {
	dbName := "bgsave-concurrent"
	setupTempKryptonKv(t, dbName)

	store := NewDatastore()
	for i := 0; i < 20000; i++ {
		setCommand(store, []string{fmt.Sprintf("k%d", i), strings.Repeat("x", 200)})
	}

	cmdChan := make(chan CkvCommand)
	go stateProcessor(cmdChan, store, dbName, 1<<30)
	defer close(cmdChan)

	bgResp := make(chan string, 1)
	cmdChan <- CkvCommand{Op: "BGSAVE", Resp: bgResp}
	assert.Equal(t, "+Background saving started\r\n", <-bgResp)

	getResp := make(chan string, 1)
	start := time.Now()
	cmdChan <- CkvCommand{Op: "GET", Args: []string{"k1"}, Resp: getResp}
	<-getResp
	assert.Less(t, time.Since(start), 200*time.Millisecond, "GET waited on BGSAVE's disk write")

	awaitBgsaveSettled(t, cmdChan)
}

// TestBgsaveFailureRestoresStaleAndReportsViaInfo proves a failed background
// save doesn't silently drop the orphaned keys it was about to delete: they
// were cleared from store.stale eagerly (so the next AUTOSAVE/BGSAVE doesn't
// redundantly wait on them mid-flight), and must come back once the write
// actually fails, exactly like stateProcessor's saveDone case documents.
func TestBgsaveFailureRestoresStaleAndReportsViaInfo(t *testing.T) {
	store := NewDatastore()
	setCommand(store, []string{"k", "v"})
	store.stale["h:orphaned"] = struct{}{}

	cmdChan := make(chan CkvCommand)
	go stateProcessor(cmdChan, store, "no-such-persist-db", 1<<30)
	defer close(cmdChan)

	bgResp := make(chan string, 1)
	cmdChan <- CkvCommand{Op: "BGSAVE", Resp: bgResp}
	assert.Equal(t, "+Background saving started\r\n", <-bgResp)

	awaitBgsaveSettled(t, cmdChan)

	// Safe to read store.stale directly here: stateProcessor's saveDone case
	// (the only other writer) ran, in program order, strictly before it sent
	// the INFO reply that awaitBgsaveSettled just received — channel
	// send/receive is itself a happens-before edge, so there's no race.
	assert.Contains(t, store.stale, "h:orphaned")
}

// TestRunPeriodicSaveSendsAutosaveNotSave proves the periodic tick now sends
// the async pseudo-op (AUTOSAVE) rather than the synchronous one (SAVE) —
// the actual mechanism that keeps the automatic save tick from blocking
// stateProcessor the way it used to.
func TestRunPeriodicSaveSendsAutosaveNotSave(t *testing.T) {
	cmdChan := make(chan CkvCommand, 1)
	go runPeriodicSave(5*time.Millisecond, cmdChan)

	select {
	case cmd := <-cmdChan:
		assert.Equal(t, "AUTOSAVE", cmd.Op)
		assert.Nil(t, cmd.Resp)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for the periodic save tick")
	}
}

// TestSaveWaitsForInFlightBgsave proves a synchronous SAVE issued while a
// BGSAVE is still writing can't be overwritten by it: the older snapshot
// must land first, so the newer SAVE is what ends up on disk.
func TestSaveWaitsForInFlightBgsave(t *testing.T) {
	dbName := "save-after-bgsave"
	setupTempKryptonKv(t, dbName)

	// Heavy BGSAVE, cheap SAVE: the big values are deleted before the SAVE,
	// so the SAVE only has to write one small key and drop the orphans,
	// while the BGSAVE is still pushing ~50 MB. Without the wait the
	// BGSAVE finishes last and resurrects everything the SAVE removed.
	store := NewDatastore()
	big := strings.Repeat("x", 500*1024)
	for i := 0; i < 100; i++ {
		setCommand(store, []string{fmt.Sprintf("big%d", i), big})
	}
	setCommand(store, []string{"race", "old"})

	cmdChan := make(chan CkvCommand)
	go stateProcessor(cmdChan, store, dbName, 1<<30)
	defer close(cmdChan)

	send := func(op string, args ...string) string {
		resp := make(chan string, 1)
		cmdChan <- CkvCommand{Op: op, Args: args, Resp: resp}
		return <-resp
	}

	require.Equal(t, "+Background saving started\r\n", send("BGSAVE"))
	require.Equal(t, okReply, send("FLUSHALL"))
	require.Equal(t, okReply, send("SET", "race", "new"))
	require.Equal(t, okReply, send("SAVE", "force"))

	got, err := kryptonkv.GetEntry(dbName, stringPrefix+"race")
	require.NoError(t, err)
	body, err := openString(got) // a string on disk carries its header
	require.NoError(t, err)
	assert.Equal(t, "new", string(body))

	_, err = kryptonkv.GetEntry(dbName, stringPrefix+"big0")
	assert.Error(t, err, "a flushed key was resurrected by the older snapshot")
}

// TestPersistedZSetSurvivesRejectedNaN proves the full path a poisoned ZADD
// used to take: NaN is refused up front, so the sorted set's good members
// are still there after a save and reload.
func TestPersistedZSetSurvivesRejectedNaN(t *testing.T) {
	dbName := "zset-nan"
	setupTempKryptonKv(t, dbName)

	store := NewDatastore()
	require.Equal(t, integer(1), zaddCommand(store, []string{"z", "1", "good"}))
	assert.Equal(t, errNotFloat, zaddCommand(store, []string{"z", "nan", "bad"}))
	require.NoError(t, saveToDisk(dbName, store))

	loaded, err := loadFromDisk(dbName, collisionPolicyWarn)
	require.NoError(t, err)
	assert.Equal(t, map[string]float64{"good": 1}, loaded.keys["z"].zset)
}

// A non-positive interval used to panic in time.NewTicker after the listeners
// were bound.
func TestBackgroundLoopsWithANonPositiveIntervalReturnInsteadOfPanicking(t *testing.T) {
	ch := make(chan CkvCommand)
	done := make(chan struct{})
	go func() {
		runPeriodicSave(0, ch)
		runActiveExpire(0, ch)
		runActiveExpire(-time.Second, ch)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("a loop with no interval kept running")
	}
}

// --- null elements in a persisted collection ---

// The encoders never write a null, and encoding/json reads one into a string or a number
// as its zero value, in every one of the forms below.
func TestTheCollectionDecodersRefuseANullElement(t *testing.T) {
	cases := map[string]struct {
		decode  func([]byte) error
		payload string
	}{
		"list":                       {func(b []byte) error { _, err := decodeStrings(b); return err }, `["a",null,"b"]`},
		"list, base64 form":          {func(b []byte) error { _, err := decodeStrings(b); return err }, `{"b64":["YQ==",null]}`},
		"hash":                       {func(b []byte) error { _, err := decodeHash(b); return err }, `{"f":null}`},
		"hash, base64 form":          {func(b []byte) error { _, err := decodeHash(b); return err }, `[["Zg==",null]]`},
		"hash, a null pair":          {func(b []byte) error { _, err := decodeHash(b); return err }, `[null]`},
		"sorted set":                 {func(b []byte) error { _, err := decodeZSet(b); return err }, `{"m":null}`},
		"sorted set, base64 form":    {func(b []byte) error { _, err := decodeZSet(b); return err }, `[["bQ==",null]]`},
		"sorted set, a null pair":    {func(b []byte) error { _, err := decodeZSet(b); return err }, `[null]`},
		"a null after a long prefix": {func(b []byte) error { _, err := decodeStrings(b); return err }, `[` + strings.Repeat(`"x",`, 1000) + `null]`},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			assert.ErrorIs(t, tc.decode([]byte(tc.payload)), errNullElement)
		})
	}
}

// The word in a string is not a null, and a value that holds it must still load.
func TestAMemberThatContainsTheWordNullStillDecodes(t *testing.T) {
	got, err := decodeStrings([]byte(`["null","a null b","nullnull"]`))
	require.NoError(t, err)
	assert.Equal(t, []string{"null", "a null b", "nullnull"}, got)

	h, err := decodeHash([]byte(`{"null":"null"}`))
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"null": "null"}, h)

	z, err := decodeZSet([]byte(`{"null":1.5}`))
	require.NoError(t, err)
	assert.Equal(t, map[string]float64{"null": 1.5}, z)
}

// A primary could send a list of nothing but nulls: 5 bytes on the wire each, a 16-byte
// string in the replica's slice, and none of it counted by snapshotEntryCost, which counts
// quotes. The whole slice was allocated before the snapshot was refused for its size.
func TestAListOfNullsIsNotAllocatedWhenASnapshotIsLoaded(t *testing.T) {
	const members = 2_000_000
	payload := []byte("[" + strings.Repeat("null,", members-1) + "null]")
	entries := map[string][]byte{listPrefix + "hostile": payload, stringPrefix + "ordinary": []byte("v")}

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	keys, _ := prepareReplLoad(entries)
	runtime.ReadMemStats(&after)

	assert.NotContains(t, keys, "hostile", "the damaged entry is dropped, as any other that does not decode")
	assert.Contains(t, keys, "ordinary", "and the rest of the snapshot is not affected")
	assert.Less(t, after.TotalAlloc-before.TotalAlloc, uint64(8<<20), "it was about 170 MB when the nulls were read as 2,000,000 empty strings")
}

// --- elements of a shape the encoders never write ---

// Whatever the encoders write must still load, in every form there is.
func TestEveryFormTheEncodersWriteStillPassesTheShapeCheck(t *testing.T) {
	for name, payload := range map[string][]byte{
		"list":                     encodeStrings([]string{"a", "b", "c"}),
		"empty list":               encodeStrings(nil),
		"list, base64 form":        encodeStrings([]string{"a", "\xff\xfe"}),
		"set":                      encodeStrings([]string{"x"}),
		"hash":                     encodeHash(map[string]string{"f": "v", "g": `a "quoted" \ value, with: punctuation [x]`}),
		"hash, base64 form":        encodeHash(map[string]string{"\xff": "v", "g": "\xfe"}),
		"empty hash":               encodeHash(map[string]string{}),
		"sorted set":               encodeZSet(map[string]float64{"a": 1.5, "b": -2, "c": 1e21, "d": 1e-7}),
		"sorted set, pairs":        encodeZSet(map[string]float64{"\xff": 1, "inf": math.Inf(1)}),
		"empty sorted set":         encodeZSet(map[string]float64{}),
		"a member that is a digit": encodeStrings([]string{"0", "null", "true", "[]", "{}"}),
	} {
		t.Run(name, func(t *testing.T) {
			shape := listShape
			switch {
			case strings.Contains(name, "sorted"):
				shape = zsetShape
			case strings.Contains(name, "hash"):
				shape = hashShape
			}
			assert.NoError(t, checkCollectionShape(payload, shape), string(payload))
		})
	}
}

func TestTheCollectionDecodersRefuseAnElementOfAShapeNeverWritten(t *testing.T) {
	list := func(b []byte) error { _, err := decodeStrings(b); return err }
	hash := func(b []byte) error { _, err := decodeHash(b); return err }
	zset := func(b []byte) error { _, err := decodeZSet(b); return err }
	for name, tc := range map[string]struct {
		decode  func([]byte) error
		payload string
	}{
		"list of numbers":              {list, `[0,0,0]`},
		"list with a boolean":          {list, `["a",true]`},
		"list of empty arrays":         {list, `[[],[]]`},
		"list with an object":          {list, `["a",{}]`},
		"base64 list of numbers":       {list, `{"b64":[1,2]}`},
		"base64 list of arrays":        {list, `{"b64":[["a"]]}`},
		"base64 list, an object":       {list, `{"b64":{"a":"b"}}`},
		"hash with a number value":     {hash, `{"f":1}`},
		"hash with an array value":     {hash, `{"f":["a"]}`},
		"hash pairs, empty":            {hash, `[[],[],[]]`},
		"hash pairs, one string":       {hash, `[["a"]]`},
		"hash pairs, three strings":    {hash, `[["a","b","c"]]`},
		"hash pairs, a bare string":    {hash, `["a","b"]`},
		"hash pairs, nested deeper":    {hash, `[[["a"],"b"]]`},
		"sorted set, a number member":  {zset, `[1,2]`},
		"sorted set, a number as pair": {zset, `[[1,2]]`},
		"sorted set pairs, empty":      {zset, `[[],[]]`},
		"sorted set pairs, one string": {zset, `[["bQ=="]]`},
		"sorted set pairs, three":      {zset, `[["bQ==","1","2"]]`},
		"sorted set, an array score":   {zset, `{"m":[1]}`},
		"sorted set, a boolean score":  {zset, `{"m":true}`},
		"too deep":                     {list, `[[[["a","b"]]]]`},
		"list of pairs":                {list, `[["a","b"]]`},
		"base64 list, a pair":          {list, `{"b64":["a",["b","c"]]}`},
		"hash object, an empty array":  {hash, `{"f":[],"g":[]}`},
		"sorted set, a string as pair": {zset, `["a","b"]`},
	} {
		t.Run(name, func(t *testing.T) {
			err := tc.decode([]byte(tc.payload))
			require.Error(t, err)
			assert.ErrorIs(t, err, errBadElement)
		})
	}
	// A number is only a sorted set's score, as the value of a member.
	_, err := decodeStrings([]byte(`{"b64":["YQ=="]}`))
	assert.NoError(t, err)
	_, err = decodeZSet([]byte(`{"m":1.5,"n":-2e3}`))
	assert.NoError(t, err)
}

// 60 MiB of `0,` as a list or of `[],` as a hash was charged what it weighs on the wire and
// allocated about 30 times that before the snapshot was refused (1.9 and 2.3 GiB).
func TestAHostileSnapshotEntryIsNotAllocatedBeforeItIsRefused(t *testing.T) {
	for name, entry := range map[string][2]string{
		"list of numbers": {listPrefix + "hostile", "[" + strings.Repeat("0,", 2_000_000) + "0]"},
		"set of numbers":  {setPrefix + "hostile", "[" + strings.Repeat("0,", 2_000_000) + "0]"},
		"hash of empties": {hashPrefix + "hostile", "[" + strings.Repeat("[],", 2_000_000) + "[]]"},
		"zset of empties": {zsetPrefix + "hostile", "[" + strings.Repeat("[],", 2_000_000) + "[]]"},
	} {
		t.Run(name, func(t *testing.T) {
			entries := map[string][]byte{entry[0]: []byte(entry[1]), stringPrefix + "ordinary": []byte("v")}
			var before, after runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&before)
			keys, _ := prepareReplLoad(entries)
			runtime.ReadMemStats(&after)

			assert.NotContains(t, keys, "hostile")
			assert.Contains(t, keys, "ordinary")
			assert.Less(t, after.TotalAlloc-before.TotalAlloc, uint64(8<<20), "it was several hundred MB when the elements were read as zero values")
		})
	}
}

// A replica that leaves entries out of a snapshot says so.
func TestAReplicaSaysWhichSnapshotEntriesItLeftOut(t *testing.T) {
	var buf strings.Builder
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	prepareReplLoad(map[string][]byte{
		listPrefix + "bad":            []byte(`[0,0]`),
		hashPrefix + "also\x1b[2Jbad": []byte(`[[]]`),
		stringPrefix + "ordinary":     []byte("v"),
	})

	out := buf.String()
	assert.Contains(t, out, "2 entries of the snapshot could not be loaded")
	assert.Contains(t, out, `"`+listPrefix+`bad"`)
	assert.NotContains(t, out, "\x1b", "a name from the primary is quoted, not printed raw")
}

// Whatever the encoders write passes the shape check and decodes back to what was written, for
// strings with every awkward byte in them (the readers' version of this ran 200,000
// payloads and found no false rejection; this keeps it in the suite).
func TestEverythingTheEncodersWritePassesTheShapeCheckAndRoundTrips(t *testing.T) {
	rng := rand.New(rand.NewPCG(7, 11))
	alphabet := []string{"a", "b", "0", "1", `"`, `\`, "[", "]", "{", "}", ",", ":", " ", "\n", "\t", "\x00", "\xff", "\xfe", "é", " ", "null", "true", "-", "e", ".", "/"}
	word := func() string {
		var b strings.Builder
		for range rng.IntN(8) {
			b.WriteString(alphabet[rng.IntN(len(alphabet))])
		}
		return b.String()
	}
	scores := []float64{0, 1.5, -2, 1e21, 1e-7, 5e-324, math.MaxFloat64, math.Inf(1), math.Inf(-1)}

	for range 3000 {
		var items []string
		hash := map[string]string{}
		zset := map[string]float64{}
		for range rng.IntN(6) {
			items = append(items, word())
			hash[word()] = word()
			zset[word()] = scores[rng.IntN(len(scores))]
		}

		list := encodeStrings(items)
		require.NoError(t, checkCollectionShape(list, listShape), "%q", list)
		gotList, err := decodeStrings(list)
		require.NoError(t, err, "%q", list)
		if len(items) > 0 {
			assert.Equal(t, items, gotList)
		}

		h := encodeHash(hash)
		require.NoError(t, checkCollectionShape(h, hashShape), "%q", h)
		gotHash, err := decodeHash(h)
		require.NoError(t, err, "%q", h)
		assert.Equal(t, hash, gotHash)

		z := encodeZSet(zset)
		require.NoError(t, checkCollectionShape(z, zsetShape), "%q", z)
		gotZ, err := decodeZSet(z)
		require.NoError(t, err, "%q", z)
		assert.Equal(t, zset, gotZ)
	}
}

// --- a failed save is reported, and stops writes that would not be kept ---

// logCapture is a log destination a test can read while the state processor is still writing to it.
type logCapture struct {
	mu sync.Mutex
	b  strings.Builder
}

func (c *logCapture) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.b.Write(p)
}

func (c *logCapture) String() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.b.String()
}

// saveFailureRig starts a state processor whose database does not exist, so that every save of it fails,
// and the retry delays short. The database is made later by the test to let a retry succeed.
func saveFailureRig(t *testing.T, dbName string, autoSave, stopWrites bool) (*Datastore, func(op string, args ...string) string, chan CkvCommand) {
	t.Helper()
	initTempKryptonKv(t) // started, with no database of this name
	oldInit, oldMax := saveRetryInitial, saveRetryMax
	saveRetryInitial, saveRetryMax = 20*time.Millisecond, 60*time.Millisecond
	t.Cleanup(func() { saveRetryInitial, saveRetryMax = oldInit, oldMax })

	store := NewDatastore()
	store.autoSave = autoSave
	store.stopWritesOnSaveError = stopWrites
	cmdChan := make(chan CkvCommand)
	go stateProcessor(cmdChan, store, dbName, 1)
	t.Cleanup(func() { close(cmdChan) })
	send := func(op string, args ...string) string {
		resp := make(chan string, 1)
		cmdChan <- CkvCommand{Op: op, Args: args, Resp: resp}
		return <-resp
	}
	return store, send, cmdChan
}

// infoField is the value of one line of an INFO reply.
func infoField(info, name string) string {
	for _, l := range strings.Split(info, "\r\n") {
		if v, ok := strings.CutPrefix(l, name+":"); ok {
			return v
		}
	}
	return "<missing>"
}

func TestAFailedSaveIsReportedAndRefusesWritesUntilOneSucceeds(t *testing.T) {
	dbName := "save-fails"
	_, send, cmdChan := saveFailureRig(t, dbName, true, true)

	require.Equal(t, okReply, send("SET", "a", "1"))
	assert.Equal(t, "ok", infoField(send("INFO"), "rdb_last_bgsave_status"), "nothing has failed yet")
	assert.Contains(t, send("SAVE"), "-ERR save failed")

	info := send("INFO")
	assert.Equal(t, "err", infoField(info, "rdb_last_bgsave_status"))
	assert.NotEmpty(t, infoField(info, "rdb_last_save_error"))
	assert.NotContains(t, infoField(info, "rdb_last_save_error"), "\n")
	assert.Equal(t, "1", infoField(info, "rdb_writes_stopped"))

	// The write that would be acknowledged and not kept is refused, with Redis's name for it.
	assert.Equal(t, errMisconf, send("SET", "b", "2"))
	assert.Equal(t, errMisconf, send("DEL", "a"))
	assert.Equal(t, "$1\r\n1\r\n", send("GET", "a"), "reads are not")
	assert.Equal(t, "$-1\r\n", send("GET", "b"))
	assert.Equal(t, "2", infoField(send("INFO"), "rdb_writes_refused"))

	// Saving is not refused: it is how this gets better.
	assert.Equal(t, "+Background saving started\r\n", send("BGSAVE"))

	// A transaction that holds a write is refused whole; one that only reads is not.
	resp := make(chan string, 1)
	cmdChan <- CkvCommand{Op: "EXECBATCH", Batch: []queuedCommand{{Op: "GET", Args: []string{"a"}}, {Op: "SET", Args: []string{"c", "3"}}}, Resp: resp}
	assert.Equal(t, errMisconf, <-resp)
	cmdChan <- CkvCommand{Op: "EXECBATCH", Batch: []queuedCommand{{Op: "GET", Args: []string{"a"}}}, Resp: resp}
	assert.Equal(t, "*1\r\n$1\r\n1\r\n", <-resp)
	assert.Equal(t, "$-1\r\n", send("GET", "c"))

	// The cause goes away (the database is made): a retry succeeds without anyone asking, and writes are back.
	require.NoError(t, kryptonkv.CreateDatabase(dbName, false))
	require.Eventually(t, func() bool { return infoField(send("INFO"), "rdb_last_bgsave_status") == "ok" },
		5*time.Second, 20*time.Millisecond, "the save is retried on its own")
	info = send("INFO")
	assert.Equal(t, "", infoField(info, "rdb_last_save_error"))
	assert.Equal(t, "0", infoField(info, "rdb_writes_stopped"))
	assert.Equal(t, okReply, send("SET", "b", "2"))
	assert.NotEqual(t, "0", infoField(info, "rdb_last_save_time"), "and what was held is on disk")
	loaded, err := loadFromDisk(dbName, collisionPolicyWarn)
	require.NoError(t, err)
	assert.Equal(t, "1", loaded.keys["a"].str)
}

func TestAFailedSaveDoesNotRefuseWritesWhenTheFlagIsOffButIsStillReported(t *testing.T) {
	_, send, _ := saveFailureRig(t, "save-fails-flag-off", true, false)
	require.Equal(t, okReply, send("SET", "a", "1"))
	assert.Contains(t, send("SAVE"), "-ERR save failed")

	info := send("INFO")
	assert.Equal(t, "err", infoField(info, "rdb_last_bgsave_status"))
	assert.Equal(t, "0", infoField(info, "rdb_writes_stopped"))
	assert.Equal(t, okReply, send("SET", "b", "2"), "accepted, as before")
	assert.Equal(t, "0", infoField(send("INFO"), "rdb_writes_refused"))
}

// A write from the primary's stream is applied: this replica has to end up the same as its primary, and
// the failed save is in INFO.
func TestAFailedSaveDoesNotRefuseWhatThePrimaryStreams(t *testing.T) {
	_, send, cmdChan := saveFailureRig(t, "save-fails-replicated", true, true)
	require.Contains(t, send("SAVE"), "-ERR save failed")
	require.Equal(t, errMisconf, send("SET", "client", "x"))

	cmdChan <- CkvCommand{Op: "SET", Args: []string{"streamed", "v"}, Replicated: true} // nil Resp, as the stream's are

	assert.Equal(t, "$1\r\nv\r\n", send("GET", "streamed"))
	assert.Equal(t, "1", infoField(send("INFO"), "rdb_writes_refused"), "only the client's was refused")
}

// Values that are too large for a database leave the rest saved: nothing about that gets better by
// refusing writes, so it is "incomplete" and not "err".
func TestASaveThatLeftValuesOutIsIncompleteAndDoesNotStopWrites(t *testing.T) {
	dbName := "save-incomplete"
	setupTempKryptonKv(t, dbName)
	shrinkPersistLimit(t, 200)
	store := NewDatastore()
	store.autoSave, store.stopWritesOnSaveError = true, true
	cmdChan := make(chan CkvCommand)
	go stateProcessor(cmdChan, store, dbName, 1)
	defer close(cmdChan)
	send := func(op string, args ...string) string {
		resp := make(chan string, 1)
		cmdChan <- CkvCommand{Op: op, Args: args, Resp: resp}
		return <-resp
	}
	members := []string{"huge"}
	for i := 0; i < 100; i++ {
		members = append(members, strings.Repeat("m", 20))
	}
	require.Equal(t, integer(100), send("RPUSH", members...))

	assert.Contains(t, send("SAVE"), "-ERR save failed")

	info := send("INFO")
	assert.Equal(t, "incomplete", infoField(info, "rdb_last_bgsave_status"))
	assert.Contains(t, infoField(info, "rdb_last_save_error"), "larger than 200 bytes")
	assert.Equal(t, "0", infoField(info, "rdb_writes_stopped"))
	assert.Equal(t, okReply, send("SET", "small", "v"))
}

// With periodic saving off nothing promises that anything is saved but a SAVE, so a failed one neither
// stops writes nor starts retrying behind the operator's back.
func TestWithPeriodicSavingOffAFailedSaveIsReportedAndNotRetried(t *testing.T) {
	var logged logCapture
	log.SetOutput(&logged)
	defer log.SetOutput(os.Stderr)
	// main sets both from --save-interval 0.
	_, send, _ := saveFailureRig(t, "save-fails-no-auto", false, false)
	require.Contains(t, send("SAVE"), "-ERR save failed")
	time.Sleep(200 * time.Millisecond) // many of the retry delays the rig sets

	assert.Equal(t, "err", infoField(send("INFO"), "rdb_last_bgsave_status"))
	assert.Equal(t, okReply, send("SET", "a", "1"))
	assert.NotContains(t, logged.String(), "trying the failed save", "no retry")
}

// Left to itself a save that keeps failing is tried again, on a delay that grows to a limit.
func TestAFailedSaveThatKeepsFailingIsRetriedOnItsOwn(t *testing.T) {
	var logged logCapture
	log.SetOutput(&logged)
	defer log.SetOutput(os.Stderr)
	_, send, _ := saveFailureRig(t, "save-keeps-failing", true, true)
	require.Contains(t, send("SAVE"), "-ERR save failed")

	require.Eventually(t, func() bool {
		send("PING") // the processor's log is read through it
		return strings.Count(logged.String(), "trying the failed save") >= 3
	}, 5*time.Second, 20*time.Millisecond)
	assert.Equal(t, "err", infoField(send("INFO"), "rdb_last_bgsave_status"))
}

func TestRecordSaveBooksOneShortLineAndTheRightStatus(t *testing.T) {
	d := NewDatastore()
	assert.Equal(t, "ok", d.saveStatus(), "before any save")

	d.recordSave(fmt.Errorf("a path\nwith a newline\r and %s", strings.Repeat("x", 500)))
	assert.Equal(t, "err", d.saveStatus())
	assert.NotContains(t, d.lastSaveError, "\n")
	assert.NotContains(t, d.lastSaveError, "\r")
	assert.LessOrEqual(t, len(d.lastSaveError), 303)

	d.recordSave(&oversizedValuesError{count: 1, limit: 10})
	assert.Equal(t, "incomplete", d.saveStatus())

	d.recordSave(nil)
	assert.Equal(t, "ok", d.saveStatus())
	assert.Empty(t, d.lastSaveError)

	d.stopWritesOnSaveError = true
	assert.False(t, d.writesStopped())
	d.recordSave(fmt.Errorf("boom"))
	assert.True(t, d.writesStopped())
	d.stopWritesOnSaveError = false
	assert.False(t, d.writesStopped())
}

// Moved from production code: nothing outside the tests calls it.
// reconcile demultiplexes persisted entries into a unified keyspace. When a
// logical key was persisted under more than one prefix, the
// highest-precedence kind (string > hash > set) wins and the losing prefixed
// keys are returned in sorted order for purging. Unparseable and
// unknown-prefix entries are reported as skipped rather than dropped
// silently.
//
// "e:"-prefixed entries carry TTLs and are applied to their winning key
// separately from the type-precedence logic above — a key has at most one
// TTL regardless of kind. One with no matching live key (stale data left
// over from a deleted key, not a type collision) comes back as
// orphanedExpiry rather than losers: losers feeds describeCollisions, which
// assumes every name has a live winner, and unlike a type collision this
// doesn't drop any real data or need an operator's --on-key-collision call.
func reconcile(entries map[string][]byte) (store *Datastore, losers []string, skipped []string, orphanedExpiry []string) {
	r := reconcileDetailed(entries)
	return r.store, r.losers, r.skipped, r.orphanedExpiry
}

// INFO is open to every role, and the save error in it carried the directory an I/O or permission error names.
// The text in INFO has no path; the error itself is still the reply to SAVE.
func TestRecordSaveKeepsPathsOutOfTheTextInfoShows(t *testing.T) {
	d := NewDatastore()

	d.recordSave(&os.PathError{Op: "open", Path: "/var/lib/kryptonkv/store/000001.sst", Err: os.ErrPermission})
	assert.Equal(t, "err", d.saveStatus())
	assert.Equal(t, "open: permission denied", d.lastSaveError)

	d.recordSave(fmt.Errorf("writing the snapshot to /srv/secret-dir/kryptonkv/store/meta-x: %w", os.ErrPermission))
	assert.NotContains(t, d.lastSaveError, "secret-dir")
	assert.Contains(t, d.lastSaveError, "permission denied", "the cause is still there")

	info := infoCommand(d, nil)
	assert.NotContains(t, info, "secret-dir")
	assert.Contains(t, infoField(info, "rdb_last_save_error"), "permission denied")
}
