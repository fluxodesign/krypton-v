package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"log"
	"math"
	"math/rand"
	randv2 "math/rand/v2"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unsafe"

	kryptonkvv1 "github.com/fluxodesign/krypton-v/gen/kryptonkv/v1"
	"github.com/fluxodesign/krypton-v/internal/grpcguard"
	"github.com/fluxodesign/krypton-v/kryptonkv"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

/*
 * oversized save tests
 */

// --- one value too large to store must not stop everything else saving ---

// shrinkPersistLimit lowers the largest value a save will hand to the database,
// so a test does not need a gigabyte to cross it.
func shrinkPersistLimit(t *testing.T, limit int) {
	t.Helper()
	old := maxPersistValueBytes
	maxPersistValueBytes = func() int { return limit }
	t.Cleanup(func() { maxPersistValueBytes = old })
}

// bigList is a list whose encoded form is well over the limits these tests set.
func bigList(store *Datastore, key string) {
	members := make([]string, 0, 100)
	for range 100 {
		members = append(members, strings.Repeat("m", 20))
	}
	rpushCommand(store, append([]string{key}, members...))
}

func TestPersistSnapshotSetsAsideAnOversizedValueAndSavesTheRest(t *testing.T) {
	dbName := "oversized-set-aside"
	setupTempKryptonKv(t, dbName)
	shrinkPersistLimit(t, 64)

	entries := map[string][]byte{
		stringPrefix + "small": []byte("v"),
		listPrefix + "huge":    []byte(strings.Repeat("x", 65)),
		stringPrefix + "edge":  []byte(strings.Repeat("y", 64)), // exactly the limit still goes in
	}
	err := persistSnapshot(dbName, entries, nil)

	var tooLarge *oversizedValuesError
	require.Error(t, err)
	require.ErrorAs(t, err, &tooLarge)
	assert.Equal(t, 1, tooLarge.count)
	assert.NotContains(t, err.Error(), "huge", "key names go to the log, not to whoever ran SAVE")
	assert.NotContains(t, entries, listPrefix+"huge", "the caller's batch no longer holds it")

	loaded, err := loadFromDisk(dbName, collisionPolicyWarn)
	require.NoError(t, err)
	assert.Contains(t, loaded.keys, "small")
	assert.Contains(t, loaded.keys, "edge")
	assert.NotContains(t, loaded.keys, "huge")
}

func TestPersistSnapshotStillAppliesRemovalsAroundAnOversizedValue(t *testing.T) {
	dbName := "oversized-removals"
	setupTempKryptonKv(t, dbName)
	shrinkPersistLimit(t, 64)
	require.NoError(t, persistSnapshot(dbName, map[string][]byte{stringPrefix + "old": []byte("v")}, nil))

	err := persistSnapshot(dbName, map[string][]byte{listPrefix + "huge": []byte(strings.Repeat("x", 65))}, []string{stringPrefix + "old"})
	var tooLarge *oversizedValuesError
	require.True(t, errors.As(err, &tooLarge), "got %v", err)

	loaded, err := loadFromDisk(dbName, collisionPolicyWarn)
	require.NoError(t, err)
	assert.NotContains(t, loaded.keys, "old", "the deletion in the same save was applied")
}

func TestSaveToDiskReportsAnOversizedValueAndDoesNotRequeueIt(t *testing.T) {
	dbName := "oversized-savetodisk"
	setupTempKryptonKv(t, dbName)
	shrinkPersistLimit(t, 200)

	store := NewDatastore()
	setCommand(store, []string{"small", "v"})
	bigList(store, "huge")
	delCommand(store, []string{"small-gone"})

	err := saveToDisk(dbName, store)
	var tooLarge *oversizedValuesError
	require.True(t, errors.As(err, &tooLarge), "got %v", err)

	// Everything else is on disk, so there is nothing to retry.
	assert.Empty(t, store.takeChanged(), "the oversized key must not be re-queued: every later save would copy and encode it again")
	loaded, err := loadFromDisk(dbName, collisionPolicyWarn)
	require.NoError(t, err)
	assert.Contains(t, loaded.keys, "small")
	assert.NotContains(t, loaded.keys, "huge")

	// A full save is still honest about it.
	assert.Error(t, saveToDisk(dbName, store))
}

func TestFinalSaveFailsWhenAValueCouldNotBeSaved(t *testing.T) {
	dbName := "oversized-finalsave"
	setupTempKryptonKv(t, dbName)
	shrinkPersistLimit(t, 200)

	store := NewDatastore()
	setCommand(store, []string{"small", "v"})
	bigList(store, "huge")
	cmdChan := make(chan CkvCommand)
	go stateProcessor(cmdChan, store, dbName, 1<<30)
	defer close(cmdChan)
	resp := make(chan string, 1)
	cmdChan <- CkvCommand{Op: "FINALSAVE", Resp: resp}
	ack := <-resp

	assert.True(t, strings.HasPrefix(ack, "-ERR save failed"), "the shutdown save must not say it saved everything: %q", ack)
	assert.Contains(t, ack, "were not saved")
	assert.NotContains(t, ack, "huge")

	loaded, err := loadFromDisk(dbName, collisionPolicyWarn)
	require.NoError(t, err)
	assert.Contains(t, loaded.keys, "small", "what could be saved was")
}

func TestBackgroundSaveWithAnOversizedValueClearsTheDirtyCountAndDoesNotRetry(t *testing.T) {
	dbName := "oversized-bgsave"
	setupTempKryptonKv(t, dbName)
	shrinkPersistLimit(t, 200)

	store := NewDatastore()
	cmdChan := make(chan CkvCommand)
	go stateProcessor(cmdChan, store, dbName, 1)
	defer close(cmdChan)
	send := func(op string, args ...string) string {
		resp := make(chan string, 1)
		cmdChan <- CkvCommand{Op: op, Args: args, Resp: resp}
		return <-resp
	}

	require.Equal(t, okReply, send("SET", "small", "v"))
	members := []string{"huge"}
	for range 100 {
		members = append(members, strings.Repeat("m", 20))
	}
	require.Equal(t, integer(100), send("RPUSH", members...))
	send("BGSAVE")
	awaitBgsaveSettled(t, cmdChan)
	send("PING")

	assert.Empty(t, store.changed, "the oversized key is not re-queued for the next save")
	loaded, err := loadFromDisk(dbName, collisionPolicyWarn)
	require.NoError(t, err)
	assert.Contains(t, loaded.keys, "small")
	assert.NotContains(t, loaded.keys, "huge")

	// Changing it puts it back in line, to be tried again.
	require.Equal(t, integer(101), send("RPUSH", "huge", "more"))
	assert.Contains(t, store.changed, "huge")
}

// The limit in force is the database's own, not only the shrunk one the tests use.
func TestPersistSnapshotSetsAsideAValueOverTheRealLimit(t *testing.T) {
	if testing.Short() {
		t.Skip("allocates a gigabyte of address space")
	}
	dbName := "oversized-real-limit"
	setupTempKryptonKv(t, dbName)

	// Never written to, so it costs address space, not memory: persistSnapshot
	// sets it aside by length alone.
	huge := make([]byte, kryptonkv.MaxValueBytes()+1)
	err := persistSnapshot(dbName, map[string][]byte{stringPrefix + "small": []byte("v"), listPrefix + "huge": huge}, nil)

	var tooLarge *oversizedValuesError
	require.True(t, errors.As(err, &tooLarge), "got %v", err)
	loaded, err := loadFromDisk(dbName, collisionPolicyWarn)
	require.NoError(t, err)
	assert.Contains(t, loaded.keys, "small", "before the fix this batch failed whole, so nothing in it was saved")
}

// --- the shutdown exit code ------------------------------------

func TestFinalSaveReportsWhetherTheDataIsOnDisk(t *testing.T) {
	// answer plays the command loop: it takes FINALSAVE and replies with reply,
	// or takes it and says nothing when silent.
	answer := func(reply string, silent bool) chan CkvCommand {
		ch := make(chan CkvCommand)
		go func() {
			cmd, ok := <-ch
			if !ok || silent {
				return
			}
			cmd.Resp <- reply
		}()
		return ch
	}

	assert.True(t, finalSave(answer(okReply, false), time.Second))
	assert.False(t, finalSave(answer("-ERR save failed: disk full\r\n", false), time.Second), "a failed save is not a clean shutdown")
	assert.False(t, finalSave(answer("", true), 50*time.Millisecond), "a save that never finishes is not one either")
	assert.False(t, finalSave(make(chan CkvCommand), 50*time.Millisecond), "nor is a command loop that never takes the command")
}

// --- a key too long to store must not stop everything else saving ---

// longKey is a key one byte past what a database can store with its two-byte type prefix on.
func longKey() string { return strings.Repeat("k", kryptonkv.MaxKeyBytes()-1) } // 64,999 + "s:" = 65,001

// A replica was sent a snapshot with a 70,000-byte key (a primary that accepts longer ones than this
// build does): it held the key, every save after that failed, since the database refused the key and the
// batch with it, and a good key sent with it was never saved. The key does not come in now, and the save
// has nothing to leave out.
func TestASnapshotKeyTooLongToStoreIsLeftOutAndTheReplicaSavesEverythingElse(t *testing.T) {
	dbName := "long-key-snapshot"
	setupTempKryptonKv(t, dbName)
	huge := strings.Repeat("k", 70_000)

	keys, _ := prepareReplLoad(map[string][]byte{"s:good": []byte("1"), "s:" + huge: []byte("x"), "e:" + huge: []byte("4000000000000")})
	require.Contains(t, keys, "good")
	assert.NotContains(t, keys, huge, "the key does not come into the replica's keyspace")
	store := NewDatastore()
	store.keys = keys

	require.NoError(t, saveToDisk(dbName, store), "and so nothing is left out of the save")

	loaded, lerr := loadFromDisk(dbName, collisionPolicyWarn)
	require.NoError(t, lerr)
	assert.Equal(t, "1", loaded.keys["good"].str)
	assert.Len(t, loaded.keys, 1)
}

// The save goes on round a key that is in the keyspace though no command or snapshot load admits it: a bug
// that has not been written yet. (The tests below put one there directly.)

func TestAKeyTooLongAndItsTTLAreBothSetAsideAndNamedInTheLog(t *testing.T) {
	dbName := "long-key-ttl"
	setupTempKryptonKv(t, dbName)
	var logged strings.Builder
	log.SetOutput(&logged)
	defer log.SetOutput(os.Stderr)

	huge := longKey() + "Z"
	store := NewDatastore()
	store.keys["good"] = &value{kind: typeString, str: "1"}
	store.keys[huge] = &value{kind: typeString, str: "x", expireAt: 4_000_000_000_000}
	err := saveToDisk(dbName, store)

	var tooLong *oversizedValuesError
	require.True(t, errors.As(err, &tooLong))
	assert.Equal(t, 2, tooLong.keys, "the value and its e: entry")
	assert.Contains(t, logged.String(), "NOT SAVED")
	assert.Contains(t, logged.String(), strconv.Quote(truncate("s:"+huge)), "the key is named, cut to a readable length")
	loaded, lerr := loadFromDisk(dbName, collisionPolicyWarn)
	require.NoError(t, lerr)
	assert.Equal(t, "1", loaded.keys["good"].str)
}

// A key held in memory only can be deleted (after a promotion, say) and its name is then queued for removal
// from disk: the database refuses a key that long even to delete, and that failed the batch the same way.
func TestDeletingAKeyTooLongToStoreDoesNotFailTheNextSave(t *testing.T) {
	dbName := "long-key-delete"
	setupTempKryptonKv(t, dbName)
	huge := longKey() + "Z"
	store := NewDatastore()
	store.keys["good"] = &value{kind: typeString, str: "1"}
	store.keys[huge] = &value{kind: typeString, str: "x"}
	var tooLong *oversizedValuesError
	require.True(t, errors.As(saveToDisk(dbName, store), &tooLong))

	store.remove(huge) // marks "s:" + huge stale
	store.keys["good"].str = "2"
	require.NoError(t, saveToDisk(dbName, store), "nothing is left out now, and the stale name is not sent to the database")

	loaded, err := loadFromDisk(dbName, collisionPolicyWarn)
	require.NoError(t, err)
	assert.Equal(t, "2", loaded.keys["good"].str)
}

func TestBackgroundSaveWithAKeyTooLongSavesTheRestAndDoesNotRetryIt(t *testing.T) {
	dbName := "long-key-bgsave"
	setupTempKryptonKv(t, dbName)
	huge := longKey() + "Z"

	store := NewDatastore()
	store.keys[huge] = &value{kind: typeString, str: "x"} // as a snapshot loads it
	cmdChan := make(chan CkvCommand)
	go stateProcessor(cmdChan, store, dbName, 1)
	defer close(cmdChan)
	send := func(op string, args ...string) string {
		resp := make(chan string, 1)
		cmdChan <- CkvCommand{Op: op, Args: args, Resp: resp}
		return <-resp
	}
	require.Equal(t, okReply, send("SET", "small", "v"))
	send("BGSAVE")
	awaitBgsaveSettled(t, cmdChan)
	send("PING")

	loaded, err := loadFromDisk(dbName, collisionPolicyWarn)
	require.NoError(t, err)
	assert.Equal(t, "v", loaded.keys["small"].str, "the save went through round the key")
	assert.NotContains(t, loaded.keys, huge)
	assert.NotContains(t, store.changed, huge, "not queued again: an incremental save does not carry it, and so succeeds")

	// The periodic save is incremental: a change to something else is saved, and the whole save is a
	// success. (BGSAVE and SAVE are full saves, and carry the key every time.)
	require.Equal(t, okReply, send("SET", "other", "v"))
	send("AUTOSAVE")
	awaitBgsaveSettled(t, cmdChan)
	send("PING")
	assert.NotZero(t, store.lastSaveUnix, "a complete save: the key left out is no longer in the way")
}

func TestTakeOversizedSeparatesValuesFromKeysAndWithoutLongKeysKeepsTheRest(t *testing.T) {
	shrinkPersistLimit(t, 10)
	long := "s:" + longKey()
	entries := map[string][]byte{"s:a": []byte("1"), "s:b": []byte(strings.Repeat("v", 11)), long: []byte("x"), "e:" + longKey(): []byte("1")}

	tooLarge, tooLong := takeOversized(entries)

	assert.Equal(t, []string{"s:b"}, tooLarge)
	assert.Equal(t, []string{"e:" + longKey(), long}, tooLong)
	assert.Equal(t, map[string][]byte{"s:a": []byte("1")}, entries)

	assert.Equal(t, []string{"s:a", "s:c"}, withoutLongKeys([]string{"s:a", long, "s:c"}))
	same := []string{"s:a", "s:c"}
	assert.Equal(t, same, withoutLongKeys(same))
	assert.Empty(t, withoutLongKeys([]string{long}))
}

// A key of exactly the longest length a database stores (with its prefix) is saved, as before.
func TestAKeyOfTheLongestStorableLengthIsStillSaved(t *testing.T) {
	dbName := "long-key-exact"
	setupTempKryptonKv(t, dbName)
	exact := strings.Repeat("k", maxKeyLen) // the longest a client may use: with "s:" it is 65,000
	store := NewDatastore()
	store.keys[exact] = &value{kind: typeString, str: "x"}

	require.NoError(t, saveToDisk(dbName, store))

	loaded, err := loadFromDisk(dbName, collisionPolicyWarn)
	require.NoError(t, err)
	assert.Equal(t, "x", loaded.keys[exact].str)
}

/*
 * watch release tests
 */
// --- a WATCH is let go of however busy the writer is --------------

// releaseHarness is a store, a registry wired to it, and a running processor.
func releaseHarness(t *testing.T) (store *Datastore, registry *clientRegistry, cmdChan chan CkvCommand) {
	t.Helper()
	store = NewDatastore()
	registry = newClientRegistry()
	store.takeWatchReleases = registry.watchReleases.take
	store.watchReleaseWake = registry.watchReleases.wake
	cmdChan = make(chan CkvCommand)
	go stateProcessor(cmdChan, store, "unused-db", 1<<30)
	t.Cleanup(func() { close(cmdChan) })
	return store, registry, cmdChan
}

// barrier returns once the processor has finished every command sent before it,
// which also makes what it did visible to the test.
func barrier(cmdChan chan CkvCommand) {
	resp := make(chan string, 1)
	cmdChan <- CkvCommand{Op: "PING", Resp: resp}
	<-resp
}

func TestWatchedKeysAreReleasedEvenIfTheWriterIsBusyWhenTheConnectionEnds(t *testing.T) {
	store, registry, cmdChan := releaseHarness(t)

	clientConn, serverConn := net.Pipe()
	connDone := make(chan struct{})
	go func() {
		defer close(connDone)
		handleConnection(serverConn, cmdChan, "", nil, registry, func() {}, nil)
	}()
	reader := bufio.NewReader(clientConn)
	_, err := clientConn.Write([]byte("WATCH alpha beta\r\n"))
	require.NoError(t, err)
	reply, err := reader.ReadString('\n')
	require.NoError(t, err)
	require.Equal(t, okReply, reply)

	// Stop the processor in the middle of a command: it is trying to send a reply
	// nobody reads, as it would be partway through a long SAVE or EXEC.
	stuck := make(chan string)
	cmdChan <- CkvCommand{Op: "PING", Resp: stuck}

	// The client goes away. The connection used to wait a second for the processor
	// to take its release, then give up, and the keys stayed watched for good.
	start := time.Now()
	require.NoError(t, clientConn.Close())
	select {
	case <-connDone:
	case <-time.After(5 * time.Second):
		t.Fatal("the connection did not end")
	}
	assert.Less(t, time.Since(start), 500*time.Millisecond, "a connection ending must not wait for the writer")

	<-stuck // the writer is free again
	barrier(cmdChan)
	assert.Empty(t, store.watchRefs, "the keys it watched are still counted as watched")
	assert.Empty(t, store.versions, "and their versions are still tracked")
}

func TestUnwatchAndExecReleaseWithoutWaitingForTheWriter(t *testing.T) {
	store, registry, cmdChan := releaseHarness(t)
	state := &connState{release: registry.watchReleases.add}

	for name, end := range map[string]func(){
		"UNWATCH": func() { require.Equal(t, okReply, handleUnwatch(nil, state, cmdChan)) },
		"EXEC that aborts": func() {
			state.inMulti, state.multiError = true, true
			require.Contains(t, handleExec(state, cmdChan), "EXECABORT")
		},
	} {
		t.Run(name, func(t *testing.T) {
			versions := make(chan map[string]int64, 1)
			cmdChan <- CkvCommand{Op: "WATCHVERSIONS", Args: []string{"k1", "k2"}, VersionsResp: versions}
			state.watching = <-versions

			stuck := make(chan string)
			cmdChan <- CkvCommand{Op: "PING", Resp: stuck}
			released := make(chan struct{})
			go func() { end(); close(released) }()
			select {
			case <-released:
			case <-time.After(500 * time.Millisecond):
				t.Fatal("waited for the writer")
			}
			<-stuck
			barrier(cmdChan)
			assert.Empty(t, store.watchRefs)
		})
	}
}

func TestWatchReleasesAreTakenWhileTheProcessorIsIdle(t *testing.T) {
	// No command follows, so only the wake-up can get the keys released.
	store := NewDatastore()
	registry := newClientRegistry()
	applied := make(chan []string, 1)
	store.takeWatchReleases = func() []string {
		keys := registry.watchReleases.take()
		if len(keys) > 0 {
			applied <- keys
		}
		return keys
	}
	store.watchReleaseWake = registry.watchReleases.wake
	cmdChan := make(chan CkvCommand)
	go stateProcessor(cmdChan, store, "unused-db", 1<<30)
	t.Cleanup(func() { close(cmdChan) })

	registry.watchReleases.add([]string{"idle-key"})

	select {
	case keys := <-applied:
		assert.Equal(t, []string{"idle-key"}, keys)
	case <-time.After(5 * time.Second):
		t.Fatal("an idle processor never took the release")
	}
}

func TestWatchReleasesLoseNothingUnderConcurrentUse(t *testing.T) {
	w := newWatchReleases()
	const goroutines, each = 16, 500

	var wg sync.WaitGroup
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < each; i++ {
				w.add([]string{fmt.Sprintf("g%d-%d", g, i)})
			}
		}()
	}
	taken := map[string]int{}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	for finished := false; !finished; {
		select {
		case <-done:
			finished = true
		default:
		}
		for _, k := range w.take() {
			taken[k]++
		}
	}

	assert.Len(t, taken, goroutines*each, "every key added comes out")
	for k, n := range taken {
		require.Equal(t, 1, n, "%s taken more than once", k)
	}
	assert.Nil(t, w.take(), "and nothing is left")
}

// A key two connections watch stays watched until both let go.
func TestAReleaseFromOneOfTwoWatchersKeepsTheKeyWatched(t *testing.T) {
	store, registry, cmdChan := releaseHarness(t)
	for i := 0; i < 2; i++ {
		versions := make(chan map[string]int64, 1)
		cmdChan <- CkvCommand{Op: "WATCHVERSIONS", Args: []string{"shared"}, VersionsResp: versions}
		<-versions
	}

	registry.watchReleases.add([]string{"shared"})
	barrier(cmdChan)
	assert.Equal(t, 1, store.watchRefs["shared"])

	registry.watchReleases.add([]string{"shared"})
	barrier(cmdChan)
	assert.NotContains(t, store.watchRefs, "shared")
	assert.NotContains(t, store.versions, "shared")
}

/*
 * auth exposure tests
 */
// --- gRPC roles are an allow-list -------------------------------------------

func TestReadonlyMayCallOnlyTheReadMethods(t *testing.T) {
	var allowed []string
	for _, m := range kryptonkvv1.KryptonKV_ServiceDesc.Methods {
		if !grpcMethodRequiresFullRole("/" + kryptonkvv1.KryptonKV_ServiceDesc.ServiceName + "/" + m.MethodName) {
			allowed = append(allowed, m.MethodName)
		}
	}
	for _, s := range kryptonkvv1.KryptonKV_ServiceDesc.Streams {
		if !grpcMethodRequiresFullRole("/" + kryptonkvv1.KryptonKV_ServiceDesc.ServiceName + "/" + s.StreamName) {
			allowed = append(allowed, s.StreamName)
		}
	}
	sort.Strings(allowed)
	assert.Equal(t, []string{"GetAll", "GetEntry", "GetMetrics", "ListDatabases", "Ping"}, allowed,
		"a readonly user gets exactly these; ListConfigurations returns the server's absolute paths")
}

func TestAMethodNobodyClassifiedNeedsTheFullRole(t *testing.T) {
	for _, m := range []string{
		"/kryptonkv.v1.KryptonKV/SomeFutureRPC",
		"/grpc.reflection.v1.ServerReflection/ServerReflectionInfo",
		"/kryptonkv.v1.KryptonKV/",
		"",
	} {
		assert.True(t, grpcMethodRequiresFullRole(m), "%q: unlisted must mean full-role, not open", m)
	}
}

func TestReadonlyUserCannotListConfigurationsOverGRPC(t *testing.T) {
	acl := testACLConfigForGRPC(t)
	ctx := grpcMetadataCtx("monitor", "monitor-secret")
	err := checkGRPCAuth(ctx, "", acl, kryptonkvv1.KryptonKV_ListConfigurations_FullMethodName)
	assert.Error(t, err)
	assert.NoError(t, checkGRPCAuth(grpcMetadataCtx("app", "app-secret"), "", acl, kryptonkvv1.KryptonKV_ListConfigurations_FullMethodName))
	assert.NoError(t, checkGRPCAuth(ctx, "", acl, kryptonkvv1.KryptonKV_GetEntry_FullMethodName))
}

// --- ACL LIST and CLIENT LIST are for the full role ------------------------------

func TestReadonlyUserCannotListUsersOrConnections(t *testing.T) {
	env := newTxnEnv(t)
	acl := testACLConfig(t)
	ro := env.client("", acl)
	require.Equal(t, okReply, ro.send("AUTH monitor monitor-secret"))

	assert.Equal(t, errNoPerm("acl|list"), ro.send("ACL LIST"))
	assert.Equal(t, errNoPerm("client|list"), ro.send("CLIENT LIST"))
	// Their own identity and name are still theirs to read and set.
	assert.Equal(t, bulkString("monitor"), ro.send("ACL WHOAMI"))
	assert.Equal(t, okReply, ro.send("CLIENT SETNAME probe"))
	assert.Equal(t, bulkString("probe"), ro.send("CLIENT GETNAME"))

	full := env.client("", acl)
	require.Equal(t, okReply, full.send("AUTH app app-secret"))
	assert.Contains(t, full.send("ACL LIST"), "user monitor role:readonly")
	assert.Contains(t, full.send("CLIENT LIST"), "name=")
}

func TestWithoutACLsEveryoneIsFullRoleSoListStillWorks(t *testing.T) {
	env := newTxnEnv(t)
	c := env.client("", nil)
	assert.True(t, strings.HasPrefix(c.send("ACL LIST"), "$"))
	assert.True(t, strings.HasPrefix(c.send("CLIENT LIST"), "$"))
}

// --- guessing a RESP password is throttled ----------------------------------------

func throttledEnv(t *testing.T) (*txnEnv, *fakeClock) {
	t.Helper()
	env := newTxnEnv(t)
	th, clock := throttleWithClock()
	env.registry.authThrottle = th
	return env, clock
}

func TestAStalePasswordIsBlockedAloneOverRESP(t *testing.T) {
	env, clock := throttledEnv(t)
	c := env.client("secret", nil)

	for i := 0; i < grpcguard.ThrottleFreeFailures+1; i++ {
		assert.Equal(t, "-ERR invalid password\r\n", c.send("AUTH stale"))
	}
	blocked := c.send("AUTH stale")
	assert.Contains(t, blocked, "too many failed authentication attempts", "the stale password is blocked")
	assert.Contains(t, blocked, "retry in")

	// The right password is a different identity, so the stale client's failures
	// do not lock out the others behind its address...
	assert.Equal(t, okReply, c.send("AUTH secret"))
	again := env.client("secret", nil)
	assert.Equal(t, okReply, again.send("AUTH secret"), "...on a fresh connection too")
	// ...and the block on the stale one is not lifted by that.
	assert.Contains(t, again.send("AUTH stale"), "too many failed authentication attempts")

	clock.t = clock.t.Add(2 * time.Second)
	assert.Equal(t, "-ERR invalid password\r\n", again.send("AUTH stale"), "answered again once the delay has passed")
}

func TestGuessingDifferentPasswordsOverRESPHitsThePerAddressCap(t *testing.T) {
	env, _ := throttledEnv(t)
	c := env.client("secret", nil)
	for i := 0; i < grpcguard.ThrottleHostFreeFailures+1; i++ {
		assert.Equal(t, "-ERR invalid password\r\n", c.send(fmt.Sprintf("AUTH guess-%d", i)), "each guess is its own identity, so only the address count bounds them")
	}
	assert.Contains(t, c.send("AUTH guess-next"), "too many failed authentication attempts")
	assert.Contains(t, c.send("AUTH secret"), "too many failed authentication attempts", "past the address cap the right password waits too: it cannot be told from a guess")
}

func TestHelloAuthIsThrottledToo(t *testing.T) {
	env, _ := throttledEnv(t)
	c := env.client("secret", nil)
	for i := 0; i < grpcguard.ThrottleFreeFailures+1; i++ {
		assert.Equal(t, errWrongPass, c.send("HELLO 2 AUTH default wrong"))
	}
	assert.Contains(t, c.send("HELLO 2 AUTH default wrong"), "too many failed authentication attempts")
	assert.Contains(t, c.send("HELLO 2 AUTH default secret"), "kryptonkv", "the right password is not blocked by the wrong one's failures")
}

func TestACLLoginsAreThrottledToo(t *testing.T) {
	env, _ := throttledEnv(t)
	c := env.client("", testACLConfig(t))
	for i := 0; i < grpcguard.ThrottleFreeFailures+1; i++ {
		assert.Equal(t, errWrongPass, c.send("AUTH app wrong"))
	}
	assert.Contains(t, c.send("AUTH app app-secret"), "too many failed")
}

func TestASuccessfulRESPLoginClearsTheCount(t *testing.T) {
	env, _ := throttledEnv(t)
	c := env.client("", testACLConfig(t))
	for round := 0; round < 3; round++ {
		for i := 0; i < grpcguard.ThrottleFreeFailures-1; i++ {
			assert.Equal(t, errWrongPass, c.send("AUTH app wrong"))
		}
		assert.Equal(t, okReply, c.send("AUTH app app-secret"), "round %d: the count restarts after a success", round)
	}
}

func TestOrdinaryRESPTrafficIsNotThrottled(t *testing.T) {
	env, _ := throttledEnv(t)
	c := env.client("secret", nil)
	assert.Equal(t, okReply, c.send("AUTH secret"))
	for i := 0; i < 50; i++ {
		assert.Equal(t, pongReply, c.send("PING"))
	}
}

// --- an unknown username costs what a known one does ------------------------------

func TestUnknownUsernameTakesAsLongAsAWrongPassword(t *testing.T) {
	acl := testACLConfig(t)
	measure := func(user string) time.Duration {
		best := time.Hour
		for round := 0; round < 7; round++ {
			start := time.Now()
			for i := 0; i < 3000; i++ {
				acl.authenticate(user, "not-the-password")
			}
			best = min(best, time.Since(start))
		}
		return best
	}
	known, unknown := measure("app"), measure("nobody")
	ratio := float64(unknown) / float64(known)
	assert.Greater(t, ratio, 0.5, "an unknown user must not be answered measurably sooner (%v vs %v)", unknown, known)
	assert.Less(t, ratio, 2.0)

	_, ok := acl.authenticate("nobody", unknownUserPassword)
	assert.False(t, ok, "and the dummy password can never log anyone in")
}

func TestRESPSuccessAsAnotherUserDoesNotResetGuessesAtApp(t *testing.T) {
	env, _ := throttledEnv(t)
	c := env.client("", testACLConfig(t))
	for round := 0; round < 3; round++ {
		for i := 0; i < grpcguard.ThrottleFreeFailures-1; i++ {
			c.send("AUTH app wrong")
		}
		c.send("AUTH monitor monitor-secret")
	}
	assert.Contains(t, c.send("AUTH app app-secret"), "too many failed", "monitor's logins did not clear the count against app")
	assert.Equal(t, okReply, c.send("AUTH monitor monitor-secret"), "monitor is not locked out by failures against app")
}

// A wrong password over RESP left no trace, where gRPC has logged them.
func TestFailedAndThrottledRESPAuthenticationsAreLogged(t *testing.T) {
	logs := &lockedBuilder{}
	log.SetOutput(logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	prev := connLog
	connLog = newLogLimiter(10*time.Second, 50)
	t.Cleanup(func() { connLog = prev })

	t.Run("with a password", func(t *testing.T) {
		env, _ := throttledEnv(t)
		c := env.client("secret", nil)
		for i := 0; i < grpcguard.ThrottleFreeFailures+2; i++ {
			c.send("AUTH stale")
		}
		out := logs.String()
		assert.Contains(t, out, "failed authentication from")
		assert.Contains(t, out, "refused for", "and the refusals")
		assert.NotContains(t, out, "stale", "never the password")
		assert.NotContains(t, out, " as user ", "there are no names without ACLs")
	})

	t.Run("with accounts, the name is quoted and cut", func(t *testing.T) {
		env, _ := throttledEnv(t)
		c := env.client("", testACLConfig(t))
		c.send("AUTH app\x1b[2J" + strings.Repeat("N", 100) + " wrong-password")
		out := logs.String()
		assert.Contains(t, out, `as user "app\x1b[2J`)
		assert.NotContains(t, out, "\x1b", "a name the client chose is not printed raw")
		assert.NotContains(t, out, strings.Repeat("N", 70), "and is cut")
		assert.NotContains(t, out, "wrong-password")
	})
}

/*
 * concurrency tests
 */
// readReplyOrErr is readReply's (main_test.go) error-returning twin. Safe to
// call from a worker goroutine — require.NoError/t.Fatalf may only run on
// the goroutine executing the test itself, which none of
// TestCacheHandlesManyConcurrentConnections's simulated clients are.
func readReplyOrErr(reader *bufio.Reader) (string, error) {
	line, err := reader.ReadString('\n')
	if err != nil {
		return "", err
	}
	switch line[0] {
	case '+', '-', ':':
		return line, nil
	case '$':
		n, err := strconv.Atoi(strings.TrimSpace(line[1:]))
		if err != nil {
			return "", err
		}
		if n < 0 {
			return line, nil
		}
		buf := make([]byte, n+2) // payload plus trailing CRLF
		if _, err := io.ReadFull(reader, buf); err != nil {
			return "", err
		}
		return line + string(buf), nil
	case '*':
		n, err := strconv.Atoi(strings.TrimSpace(line[1:]))
		if err != nil {
			return "", err
		}
		var reply strings.Builder
		reply.WriteString(line)
		for range n {
			nested, err := readReplyOrErr(reader)
			if err != nil {
				return "", err
			}
			reply.WriteString(nested)
		}
		return reply.String(), nil
	default:
		return "", fmt.Errorf("unexpected reply prefix in %q", line)
	}
}

// TestCacheHandlesManyConcurrentConnections seeds the shared Datastore with a
// batch of pre-existing keys, then drives numConnections simulated client
// connections at it concurrently, each doing the usual GET/SET-modify/DEL mix
// a real client would — through the exact same handleConnection +
// stateProcessor path production traffic uses (net.Pipe stands in for the
// real TCP socket, the same trick main_test.go's txnEnv uses for
// multi-connection transaction tests). The point is catching data races or
// deadlocks in the shared Datastore/registry under real concurrency; any
// single command's own behavior is already covered elsewhere.
func TestCacheHandlesManyConcurrentConnections(t *testing.T) {
	const numConnections = 10000
	const numSeedKeys = 500

	store := NewDatastore()
	seeded := make(map[string]string, numSeedKeys)
	for i := range numSeedKeys {
		key := fmt.Sprintf("seed:%d", i)
		val := fmt.Sprintf("initial-value-%d", i)
		setCommand(store, []string{key, val})
		seeded[key] = val
	}

	cmdChan := make(chan CkvCommand)
	go stateProcessor(cmdChan, store, "unused-db-for-concurrency-test", 1<<30)
	t.Cleanup(func() { close(cmdChan) })

	registry := newClientRegistry()

	var wg sync.WaitGroup
	errs := make(chan error, numConnections)

	for i := range numConnections {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()

			clientConn, serverConn := net.Pipe()
			deadline := time.Now().Add(30 * time.Second)
			_ = clientConn.SetDeadline(deadline)
			_ = serverConn.SetDeadline(deadline)

			connDone := make(chan struct{})
			go func() {
				defer close(connDone)
				handleConnection(serverConn, cmdChan, "", nil, registry, func() {}, nil)
			}()
			defer func() {
				_ = clientConn.Close()
				<-connDone
			}()

			reader := bufio.NewReader(clientConn)
			send := func(cmdLine string) (string, error) {
				if _, err := clientConn.Write([]byte(cmdLine + "\r\n")); err != nil {
					return "", err
				}
				return readReplyOrErr(reader)
			}
			fail := func(format string, a ...any) {
				errs <- fmt.Errorf("connection %d: "+format, append([]any{id}, a...)...)
			}

			seedKey := fmt.Sprintf("seed:%d", id%numSeedKeys)
			wantSeedVal := seeded[seedKey]
			ownKey := fmt.Sprintf("conn:%d:key", id)
			ownVal := fmt.Sprintf("conn:%d:value", id)

			if reply, err := send("GET " + seedKey); err != nil || reply != bulkString(wantSeedVal) {
				fail("GET %s = %q, err %v; want %q", seedKey, reply, err, bulkString(wantSeedVal))
				return
			}

			if reply, err := send(fmt.Sprintf("SET %s %s", ownKey, ownVal)); err != nil || reply != okReply {
				fail("SET %s = %q, err %v; want %q", ownKey, reply, err, okReply)
				return
			}

			if reply, err := send("GET " + ownKey); err != nil || reply != bulkString(ownVal) {
				fail("GET %s after SET = %q, err %v; want %q", ownKey, reply, err, bulkString(ownVal))
				return
			}

			modifiedVal := ownVal + "-modified"
			if reply, err := send(fmt.Sprintf("SET %s %s", ownKey, modifiedVal)); err != nil || reply != okReply {
				fail("modify SET %s = %q, err %v; want %q", ownKey, reply, err, okReply)
				return
			}

			if reply, err := send("GET " + ownKey); err != nil || reply != bulkString(modifiedVal) {
				fail("GET %s after modify = %q, err %v; want %q", ownKey, reply, err, bulkString(modifiedVal))
				return
			}

			if reply, err := send("DEL " + ownKey); err != nil || reply != integer(1) {
				fail("DEL %s = %q, err %v; want %q", ownKey, reply, err, integer(1))
				return
			}

			if reply, err := send("GET " + ownKey); err != nil || reply != nilBulk {
				fail("GET %s after DEL = %q, err %v; want %q", ownKey, reply, err, nilBulk)
				return
			}

			// The seed key this connection read earlier must still be intact —
			// no other connection's own-key traffic should ever touch it.
			if reply, err := send("GET " + seedKey); err != nil || reply != bulkString(wantSeedVal) {
				fail("final GET %s = %q, err %v; want %q", seedKey, reply, err, bulkString(wantSeedVal))
			}
		}(i)
	}

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(90 * time.Second):
		t.Fatal("test timed out after 90s — possible deadlock under concurrent load")
	}
	close(errs)

	var failed int
	for err := range errs {
		if failed < 20 { // avoid flooding output if something systemic broke
			t.Error(err)
		}
		failed++
	}
	if failed > 20 {
		t.Errorf("... and %d more failures", failed-20)
	}

	// Every seed key must have survived the entire stress run untouched.
	for key, want := range seeded {
		resp := make(chan string, 1)
		cmdChan <- CkvCommand{Op: "GET", Args: []string{key}, Resp: resp}
		assert.Equal(t, bulkString(want), <-resp, "seed key %q was modified by the concurrent load", key)
	}

	dbsizeResp := make(chan string, 1)
	cmdChan <- CkvCommand{Op: "DBSIZE", Args: nil, Resp: dbsizeResp}
	assert.Equal(t, integer(numSeedKeys), <-dbsizeResp, "all per-connection keys should have been deleted, leaving only the seed keys")
}

/*
 * durability tests
 */
// --- a client's SAVE saves ------------------------------------------

func TestPlainSaveWritesEvenBelowTheMinChangesThreshold(t *testing.T) {
	dbName := "save-forced"
	setupTempKryptonKv(t, dbName)
	store := NewDatastore()
	cmdChan := make(chan CkvCommand)
	go stateProcessor(cmdChan, store, dbName, 100) // --save-min-changes 100
	defer close(cmdChan)
	send := func(op string, args ...string) string {
		resp := make(chan string, 1)
		cmdChan <- CkvCommand{Op: op, Args: args, Resp: resp}
		return <-resp
	}

	require.Equal(t, okReply, send("SET", "k", "v")) // one dirty key, far under the threshold
	assert.Equal(t, okReply, send("SAVE"))
	assert.NotEqual(t, integer64(0), send("LASTSAVE"), "LASTSAVE stayed 0 after an OK SAVE")

	loaded, err := loadFromDisk(dbName, collisionPolicyWarn)
	require.NoError(t, err)
	assert.Equal(t, "v", loaded.keys["k"].str, "SAVE answered +OK without saving")

	// The periodic tick, by contrast, is still held to the threshold.
	require.Equal(t, okReply, send("SET", "k2", "v2"))
	require.Equal(t, okReply, send("AUTOSAVE"))
	loaded, err = loadFromDisk(dbName, collisionPolicyWarn)
	require.NoError(t, err)
	assert.NotContains(t, loaded.keys, "k2")
}

// --- a save cannot lose a value that moved ---------------------------

func TestSaveAfterRenameKeepsTheValueUnderItsNewName(t *testing.T) {
	dbName := "save-rename"
	setupTempKryptonKv(t, dbName)
	store := NewDatastore()
	setCommand(store, []string{"old", "value", "EX", "1000"})
	require.NoError(t, saveToDisk(dbName, store))

	renameCommand(store, []string{"old", "new"})
	require.NoError(t, saveToDisk(dbName, store))

	loaded, err := loadFromDisk(dbName, collisionPolicyWarn)
	require.NoError(t, err)
	assert.NotContains(t, loaded.keys, "old")
	require.Contains(t, loaded.keys, "new")
	assert.Equal(t, "value", loaded.keys["new"].str)
	assert.NotZero(t, loaded.keys["new"].expireAt, "its TTL travelled with it")
}

func TestApplyBatchWritesANameThatIsAlsoRemoved(t *testing.T) {
	dbName := "apply-both"
	setupTempKryptonKv(t, dbName)
	storage, err := kryptonkv.GetStorageObject(dbName)
	require.NoError(t, err)
	defer storage.Close()
	require.NoError(t, storage.InsertEntry("s:gone", []byte("1")))
	require.NoError(t, storage.InsertEntry("s:both", []byte("old")))

	// A key deleted and then re-created between two saves is both orphaned and
	// in the snapshot; the value must win, whatever order they would run in.
	require.NoError(t, storage.ApplyBatch(map[string][]byte{"s:both": []byte("new")}, []string{"s:gone", "s:both"}))

	got, err := storage.GetEntry("s:both")
	require.NoError(t, err)
	assert.Equal(t, "new", string(got))
	_, err = storage.GetEntry("s:gone")
	assert.Error(t, err)
}

// A change too big for one transaction still lands completely, by the
// insert-first path.
func TestApplyBatchBeyondOneTransactionStillAppliesEverything(t *testing.T) {
	dbName := "apply-big"
	setupTempKryptonKv(t, dbName)
	storage, err := kryptonkv.GetStorageObject(dbName)
	require.NoError(t, err)
	defer storage.Close()
	require.NoError(t, storage.InsertEntry("s:orphan", []byte("x")))

	entries := map[string][]byte{}
	chunk := []byte(strings.Repeat("v", 512<<10)) // under badger's 1 MB value threshold, so it counts toward the transaction
	for i := 0; i < 60; i++ {                     // ~30 MB, well past one transaction
		entries["s:big"+strconv.Itoa(i)] = chunk
	}
	entries["e:big0"] = []byte("123")
	require.NoError(t, storage.ApplyBatch(entries, []string{"s:orphan"}))

	for _, k := range []string{"s:big0", "s:big59", "e:big0"} {
		v, err := storage.GetEntry(k)
		require.NoError(t, err, k)
		assert.NotEmpty(t, v)
	}
	_, err = storage.GetEntry("s:orphan")
	assert.Error(t, err, "and the removal still happens, after the inserts")
}

func TestPersistSnapshotNeverDeletesBeforeItInserts(t *testing.T) {
	// Seen from outside: a value that moved from one name to another is on disk
	// under at least one of them at every point. persistSnapshot now inserts
	// with the deletion in one change (or inserts first), so after any prefix of
	// it the new name exists; here, after the whole of it, only the new one does.
	dbName := "persist-order"
	setupTempKryptonKv(t, dbName)
	require.NoError(t, persistSnapshot(dbName, map[string][]byte{stringPrefix + "a": []byte("v")}, nil))
	require.NoError(t, persistSnapshot(dbName, map[string][]byte{stringPrefix + "b": []byte("v")}, []string{stringPrefix + "a"}))

	loaded, err := loadFromDisk(dbName, collisionPolicyWarn)
	require.NoError(t, err)
	assert.Equal(t, 1, len(loaded.keys))
	assert.Contains(t, loaded.keys, "b")
}

// --- shutdown loses nothing it acknowledged --------------------------

func TestNothingIsAcknowledgedAfterTheFinalSave(t *testing.T) {
	dbName := "final-save"
	setupTempKryptonKv(t, dbName)
	store := NewDatastore()
	cmdChan := make(chan CkvCommand)
	go stateProcessor(cmdChan, store, dbName, 1<<30)
	defer close(cmdChan)
	send := func(op string, args ...string) string {
		resp := make(chan string, 1)
		cmdChan <- CkvCommand{Op: op, Args: args, Resp: resp}
		return <-resp
	}

	require.Equal(t, okReply, send("SET", "before", "1"))
	require.Equal(t, okReply, send("FINALSAVE"))

	assert.Equal(t, errShuttingDownReply, send("SET", "after", "2"), "a write after the final save must not be acknowledged")
	assert.Equal(t, errShuttingDownReply, send("GET", "before"))
	assert.Equal(t, errShuttingDownReply, send("SAVE"))
	cmdChan <- CkvCommand{Op: "AUTOSAVE"} // ignored, not started and killed part-way
	repl := replSync(cmdChan, "")
	assert.Equal(t, errShuttingDownReply, repl.err)
	versions := make(chan map[string]int64, 1)
	cmdChan <- CkvCommand{Op: "WATCHVERSIONS", Args: []string{"k"}, VersionsResp: versions}
	assert.Empty(t, <-versions, "a WATCH racing shutdown must not hang")

	loaded, err := loadFromDisk(dbName, collisionPolicyWarn)
	require.NoError(t, err)
	assert.Contains(t, loaded.keys, "before")
	assert.NotContains(t, loaded.keys, "after")
}

// The real property: whatever was acknowledged before the final save was
// answered is on disk, and whatever was not, was not acknowledged.
func TestEveryAcknowledgedWriteSurvivesTheFinalSave(t *testing.T) {
	dbName := "final-save-race"
	setupTempKryptonKv(t, dbName)
	store := NewDatastore()
	cmdChan := make(chan CkvCommand)
	go stateProcessor(cmdChan, store, dbName, 1<<30)
	defer close(cmdChan)

	var mu sync.Mutex
	acked := map[string]bool{}
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; ; i++ {
				select {
				case <-stop:
					return
				default:
				}
				key := "w" + strconv.Itoa(w) + "-" + strconv.Itoa(i)
				resp := make(chan string, 1)
				cmdChan <- CkvCommand{Op: "SET", Args: []string{key, "v"}, Resp: resp}
				if <-resp == okReply {
					mu.Lock()
					acked[key] = true
					mu.Unlock()
				}
			}
		}()
	}

	time.Sleep(100 * time.Millisecond)
	final := make(chan string, 1)
	cmdChan <- CkvCommand{Op: "FINALSAVE", Resp: final}
	require.Equal(t, okReply, <-final)
	time.Sleep(50 * time.Millisecond) // writers keep trying, and are refused
	close(stop)
	wg.Wait()

	loaded, err := loadFromDisk(dbName, collisionPolicyWarn)
	require.NoError(t, err)
	mu.Lock()
	defer mu.Unlock()
	require.NotEmpty(t, acked)
	missing := 0
	for key := range acked {
		if _, ok := loaded.keys[key]; !ok {
			missing++
		}
	}
	assert.Zero(t, missing, "%d of %d acknowledged writes were not in the final save", missing, len(acked))
}

func TestFinalSaveWaitsForABackgroundSaveToLand(t *testing.T) {
	dbName := "final-after-bg"
	setupTempKryptonKv(t, dbName)
	store := NewDatastore()
	for i := 0; i < 20000; i++ {
		store.keys["k"+strconv.Itoa(i)] = &value{kind: typeString, str: strings.Repeat("x", 200)}
	}
	cmdChan := make(chan CkvCommand)
	go stateProcessor(cmdChan, store, dbName, 1<<30)
	defer close(cmdChan)
	send := func(op string) string {
		resp := make(chan string, 1)
		cmdChan <- CkvCommand{Op: op, Resp: resp}
		return <-resp
	}
	require.Equal(t, "+Background saving started\r\n", send("BGSAVE"))
	require.Equal(t, okReply, send("FINALSAVE"))
	assert.Contains(t, infoCommand(store, nil), "rdb_bgsave_in_progress:0")

	loaded, err := loadFromDisk(dbName, collisionPolicyWarn)
	require.NoError(t, err)
	assert.Len(t, loaded.keys, 20000)
}

// --- a save is on disk when it says so --------------------------------

func TestSyncDatabase(t *testing.T) {
	dbName := "sync-db"
	setupTempKryptonKv(t, dbName)
	require.NoError(t, persistSnapshot(dbName, map[string][]byte{stringPrefix + "k": []byte("v")}, nil))
	assert.NoError(t, kryptonkv.SyncDatabase(dbName))
	assert.Error(t, kryptonkv.SyncDatabase("no-such-database"))

	storage, err := kryptonkv.GetStorageObject(dbName)
	require.NoError(t, err)
	defer storage.Close()
	assert.NoError(t, storage.Sync())
}

// --- the persisted cache store can be encrypted at rest -----------------

// filesContain reports whether any file under dir holds needle.
func filesContain(t *testing.T, dir, needle string) bool {
	t.Helper()
	found := false
	require.NoError(t, filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(path)
		if err == nil && bytes.Contains(data, []byte(needle)) {
			found = true
		}
		return nil
	}))
	return found
}

func TestSecurePersistedCacheStoreIsNotPlaintextOnDisk(t *testing.T) {
	const marker = "MARKER-the-quick-brown-fox-jumps-over-the-lazy-dog-0123456789"
	for _, tc := range []struct {
		name   string
		secure bool
	}{{"plain", false}, {"secure", true}} {
		t.Run(tc.name, func(t *testing.T) {
			initTempKryptonKv(t)
			dbName := "persist-" + tc.name
			require.NoError(t, kryptonkv.CreateDatabase(dbName, tc.secure))

			store := NewDatastore()
			setCommand(store, []string{"k", marker})
			require.NoError(t, saveToDisk(dbName, store))

			isSecure, err := kryptonkv.IsDatabaseSecure(dbName)
			require.NoError(t, err)
			assert.Equal(t, tc.secure, isSecure)

			// It loads back the same either way.
			loaded, err := loadFromDisk(dbName, collisionPolicyWarn)
			require.NoError(t, err)
			assert.Equal(t, marker, loaded.keys["k"].str)

			// saveToDisk has fsynced the database, so what it wrote is in the files
			// already; nothing needs closing to see it.
			assert.Equal(t, !tc.secure, filesContain(t, kryptonkv.StorePath, marker),
				"plaintext database: the value is readable in the files; secure: it must not be")
		})
	}
}

// --- a save too big for one transaction is all or nothing ---

// The keys a MULTI wrote (a, b, c and a list) were restored from different saves when the process
// stopped part-way through a save too big for one transaction: "a" was 6,962 transactions newer than
// the rest. A crash at any point of the save now leaves them from one save, once the load has
// recovered, whichever it is.
func TestKeysOfOneTransactionComeBackFromOneSaveWhereverABigSaveIsCutShort(t *testing.T) {
	for _, tc := range []struct {
		phase     string
		nth       int
		committed bool
	}{
		{"staged", 1, false},
		{"committed", 1, true},
		{"applying", 1, true},
		{"applying", 2, true},
		{"applied", 1, true},
	} {
		t.Run(tc.phase+"-"+strconv.Itoa(tc.nth), func(t *testing.T) {
			dbName := "big-save-" + tc.phase + strconv.Itoa(tc.nth)
			setupTempKryptonKv(t, dbName)
			pad := strings.Repeat("p", 512<<10) // under Badger's 1 MB value threshold, so each counts toward the transaction
			build := func(n string) *Datastore {
				store := NewDatastore()
				for _, k := range []string{"a", "b", "c"} {
					store.keys[k] = &value{kind: typeString, str: n}
				}
				store.keys["lst"] = &value{kind: typeList, list: []string{n}}
				for i := 0; i < 80; i++ { // 40 MB: well past one transaction
					store.keys["pad"+strconv.Itoa(i)] = &value{kind: typeString, str: pad + n}
				}
				return store
			}
			require.NoError(t, saveToDisk(dbName, build("1")))

			var crashes int
			previous := kryptonkv.SetApplyCrashPoint(func(p string) error {
				if p == tc.phase {
					if crashes++; crashes == tc.nth {
						return errors.New("simulated crash")
					}
				}
				return nil
			})
			err := saveToDisk(dbName, build("2"))
			kryptonkv.SetApplyCrashPoint(previous)
			require.Error(t, err, "the save was cut short")

			loaded, err := loadFromDisk(dbName, collisionPolicyWarn)
			require.NoError(t, err)
			want := "1"
			if tc.committed {
				want = "2"
			}
			for _, k := range []string{"a", "b", "c"} {
				assert.Equal(t, want, loaded.keys[k].str, k)
			}
			assert.Equal(t, []string{want}, loaded.keys["lst"].list)
			assert.Equal(t, pad+want, loaded.keys["pad79"].str, "the rest of the save is from the same one")
			assert.Len(t, loaded.keys, 84, "and nothing is missing or extra")
			assert.Zero(t, loaded.quarantinedEntries+loaded.unreadableEntries, "the staging is not read as entries")
		})
	}
}

/*
 * evict random tests
 */
// --- eviction after a mass delete ---------------------------------

// allkeys-random took the first key it found ranging over the keyspace map, and
// after a mass delete most of that map's buckets are empty, so a pick walked a lot
// of nothing. The keyspace is rebuilt between commands now (see shrinkMaps).
func TestRandomEvictionPicksQuicklyAfterAMassDelete(t *testing.T) {
	if raceEnabled {
		t.Skip("asserts how fast it is, which the race detector makes meaningless")
	}
	const keys = 400_000
	store := NewDatastore()
	store.evictionPolicy = "allkeys-random"
	for i := 0; i < keys; i++ {
		store.keys["k"+strconv.Itoa(i)] = &value{kind: typeString, str: "v"}
	}
	store.shrinkMaps() // a command boundary with all of it there
	for i := 1; i < keys; i++ {
		delete(store.keys, "k"+strconv.Itoa(i)) // a mass delete
	}

	pick := func() time.Duration {
		start := time.Now()
		for i := 0; i < 2000; i++ {
			_, ok := store.pickEvictionCandidate()
			require.True(t, ok)
		}
		return time.Since(start)
	}
	sparse := pick()
	store.shrinkMaps() // the next command
	rebuilt := pick()

	t.Logf("2000 picks: %s over the emptied map, %s once it was rebuilt", sparse, rebuilt)
	assert.Less(t, rebuilt, 50*time.Millisecond)
	assert.Less(t, rebuilt, sparse/2, "rebuilding made no difference")
}

/*
 * eviction index tests
 */
// --- the volatile-* eviction policies do not scan the keyspace ---------------

func storeWithKeys(plain, volatile int) *Datastore {
	store := NewDatastore()
	for i := 0; i < plain; i++ {
		store.keys["plain"+strconv.Itoa(i)] = &value{kind: typeString, str: "v"}
	}
	for i := 0; i < volatile; i++ {
		k := "vol" + strconv.Itoa(i)
		store.keys[k] = &value{kind: typeString, str: "v", expireAt: int64(1_000_000 + i)}
	}
	store.rebuildVolatile()
	return store
}

func TestVolatileIndexFollowsTTLChanges(t *testing.T) {
	store := NewDatastore()
	setCommand(store, []string{"a", "1", "EX", "100"})
	setCommand(store, []string{"b", "1"})
	assert.Contains(t, store.volatile, "a")
	assert.NotContains(t, store.volatile, "b")

	expireCommand(store, []string{"b", "50"})
	assert.Contains(t, store.volatile, "b")
	persistCommand(store, []string{"a"})
	assert.NotContains(t, store.volatile, "a")

	renameCommand(store, []string{"b", "c"})
	assert.Contains(t, store.volatile, "c", "the TTL moves with the value")
	assert.NotContains(t, store.volatile, "b")
	delCommand(store, []string{"c"})
	assert.Empty(t, store.volatile)
}

func TestVolatileIndexIsBuiltWhenAKeyspaceIsLoaded(t *testing.T) {
	store, _, _, _ := reconcile(map[string][]byte{
		stringPrefix + "a": []byte("v"), expirePrefix + "a": []byte("9999999999999"), stringPrefix + "b": []byte("v"),
	})
	assert.Equal(t, map[string]struct{}{"a": {}}, store.volatile)

	live := NewDatastore()
	setCommand(live, []string{"old", "v", "EX", "100"})
	reply, _ := live.replLoad(CkvCommand{Op: "REPLLOAD", Entries: map[string][]byte{
		stringPrefix + "n": []byte("v"), expirePrefix + "n": []byte("9999999999999"),
	}})
	require.Equal(t, okReply, reply)
	assert.Equal(t, map[string]struct{}{"n": {}}, live.volatile, "the old keyspace's TTLs are gone with it")
}

func TestVolatileRandomPicksOnlyVolatileKeysWithoutAScan(t *testing.T) {
	store := storeWithKeys(300000, 3)
	store.evictionPolicy = "volatile-random"

	start := time.Now()
	for i := 0; i < 5000; i++ {
		key, ok := store.pickEvictionCandidate()
		require.True(t, ok)
		require.Contains(t, []string{"vol0", "vol1", "vol2"}, key)
	}
	// It used to range over all 300k keys until it hit one of three: ~100k per
	// pick, about a second for this loop.
	assert.Less(t, time.Since(start), 200*time.Millisecond)

	store.evictionPolicy = "volatile-ttl"
	key, _ := store.pickEvictionCandidate()
	assert.Equal(t, "vol0", key, "the soonest to expire")
}

func TestVolatileIndexHealsWhenItDisagreesWithTheKeys(t *testing.T) {
	store := storeWithKeys(10, 2)
	store.evictionPolicy = "volatile-random"
	store.volatile["ghost"] = struct{}{} // a name that is not a key
	store.keys["vol0"].expireAt = 0      // a TTL cleared behind the index's back

	for i := 0; i < 50; i++ {
		key, ok := store.pickEvictionCandidate()
		require.True(t, ok)
		assert.Equal(t, "vol1", key)
	}
	assert.NotContains(t, store.volatile, "ghost")
	assert.NotContains(t, store.volatile, "vol0")
}

func TestVolatileTTLEvictsSoonestFirstAcrossAPassInNLogNTime(t *testing.T) {
	store := storeWithKeys(300000, 1000)
	store.evictionPolicy = "volatile-ttl"
	store.maxMemory = 1 << 40
	rebuildSizes(store)
	// Evict until about 800 volatile keys are gone.
	target := store.memUsed - 800*(approxSize("vol0", store.keys["vol0"]))

	start := time.Now()
	require.True(t, store.evictUntil(target))
	// One full scan per key evicted: 800 x 300k. Now one scan, then a sorted walk.
	assert.Less(t, time.Since(start), 1500*time.Millisecond)

	removed := 0
	var maxRemoved, minLeft int64 = 0, 1 << 62
	for i := 0; i < 1000; i++ {
		k := "vol" + strconv.Itoa(i)
		if v, ok := store.keys[k]; ok {
			minLeft = min(minLeft, v.expireAt)
		} else {
			removed++
			maxRemoved = max(maxRemoved, int64(1_000_000+i))
		}
	}
	assert.GreaterOrEqual(t, removed, 790)
	assert.Less(t, maxRemoved, minLeft, "everything evicted expires sooner than everything left")
	assert.Len(t, store.keys, 300000+1000-removed, "no plain key was touched")
}

func TestVolatileEvictionStopsWhenNothingVolatileIsLeft(t *testing.T) {
	store := storeWithKeys(100, 5)
	store.evictionPolicy = "volatile-ttl"
	store.maxMemory = 1 << 40
	rebuildSizes(store)
	assert.False(t, store.evictUntil(0), "it cannot reach the limit with volatile keys alone")
	assert.Len(t, store.keys, 100, "all five volatile keys went, and no plain one")
	assert.Empty(t, store.volatile)
}

/*
 * exec budget tests
 */
// --- EXEC cannot hold the writer for as long as its reads take --------

// registerSlowRead adds a read that takes d to run, so that a test spends an EXEC's
// time budget without depending on how fast KEYS runs on the machine. It is not in
// writeOps, so EXEC treats it as the read it is.
func registerSlowRead(t *testing.T, name string, d time.Duration) {
	t.Helper()
	require.NotContains(t, commandRegistry, name)
	commandRegistry[name] = func(store *Datastore, args []string) string {
		time.Sleep(d)
		return okReply
	}
	t.Cleanup(func() { delete(commandRegistry, name) })
}

func runExec(t *testing.T, store *Datastore, batch []queuedCommand) (replies []string, elapsed time.Duration) {
	t.Helper()
	cmdChan := make(chan CkvCommand)
	go stateProcessor(cmdChan, store, "unused-db", 1<<30)
	t.Cleanup(func() { close(cmdChan) })

	resp := make(chan string, 1)
	start := time.Now()
	cmdChan <- CkvCommand{Op: "EXECBATCH", Batch: batch, Resp: resp}
	reply := <-resp
	elapsed = time.Since(start)

	// An array of replies: split it back into them.
	require.True(t, strings.HasPrefix(reply, "*"), "got %q", reply)
	for _, line := range strings.SplitAfter(reply, "\r\n") {
		if line != "" && !strings.HasPrefix(line, "*") && !strings.HasPrefix(line, "$") {
			replies = append(replies, line)
		}
	}
	return replies, elapsed
}

func TestExecStopsRunningReadsOnceItsTimeIsSpentButStillRunsEveryWrite(t *testing.T) {
	registerSlowRead(t, "ZZSLOWREAD", 30*time.Millisecond)
	store := NewDatastore()
	store.execMaxTime = 50 * time.Millisecond

	batch := []queuedCommand{
		{Op: "ZZSLOWREAD"}, {Op: "ZZSLOWREAD"}, // 60 ms: the budget is gone
		{Op: "SET", Args: []string{"a", "1"}},
		{Op: "ZZSLOWREAD"}, {Op: "ZZSLOWREAD"},
		{Op: "SET", Args: []string{"b", "2"}},
		{Op: "GET", Args: []string{"a"}},
	}
	replies, _ := runExec(t, store, batch)

	require.Len(t, replies, len(batch))
	assert.Equal(t, okReply, replies[0])
	assert.Equal(t, okReply, replies[1])
	assert.Equal(t, okReply, replies[2], "a write after the budget is spent still runs")
	assert.Equal(t, errExecTimeBudget, replies[3], "a read after it does not")
	assert.Equal(t, errExecTimeBudget, replies[4])
	assert.Equal(t, okReply, replies[5])
	assert.Equal(t, errExecTimeBudget, replies[6], "GET is a read too")

	// Every write ran: the transaction is not left half done.
	assert.Equal(t, "1", store.keys["a"].str)
	assert.Equal(t, "2", store.keys["b"].str)
}

// The review's case: many queued reads, each cheap enough alone.
func TestAManyReadExecIsCutOffRatherThanHoldingTheWriter(t *testing.T) {
	registerSlowRead(t, "ZZSLOWREAD2", 20*time.Millisecond)
	store := NewDatastore()
	store.execMaxTime = 60 * time.Millisecond

	batch := make([]queuedCommand, 200) // 4 s if they all ran
	for i := range batch {
		batch[i] = queuedCommand{Op: "ZZSLOWREAD2"}
	}
	replies, elapsed := runExec(t, store, batch)

	assert.Less(t, elapsed, time.Second, "the writer was held for %s by one EXEC", elapsed)
	ran, cut := 0, 0
	for _, r := range replies {
		switch r {
		case okReply:
			ran++
		case errExecTimeBudget:
			cut++
		}
	}
	assert.Greater(t, ran, 0, "the reads that fit in the budget ran")
	assert.Equal(t, len(batch), ran+cut)
	assert.Greater(t, cut, 150)
}

func TestExecWithNoTimeLimitRunsEverything(t *testing.T) {
	registerSlowRead(t, "ZZSLOWREAD3", 15*time.Millisecond)
	store := NewDatastore()
	store.execMaxTime = 0

	batch := make([]queuedCommand, 8)
	for i := range batch {
		batch[i] = queuedCommand{Op: "ZZSLOWREAD3"}
	}
	replies, _ := runExec(t, store, batch)

	for i, r := range replies {
		assert.Equal(t, okReply, r, "command %d", i)
	}
}

func TestOrdinaryTransactionsAreUnaffectedByTheDefaultBudget(t *testing.T) {
	store := NewDatastore()
	assert.Equal(t, defaultExecMaxTime, store.execMaxTime)

	batch := []queuedCommand{
		{Op: "SET", Args: []string{"k", "1"}},
		{Op: "INCR", Args: []string{"k"}},
		{Op: "GET", Args: []string{"k"}},
		{Op: "KEYS", Args: []string{"*"}},
	}
	replies, _ := runExec(t, store, batch)

	require.Len(t, replies, 4)
	assert.Equal(t, okReply, replies[0])
	assert.Equal(t, ":2\r\n", replies[1])
	for _, r := range replies {
		assert.NotEqual(t, errExecTimeBudget, r)
	}
}

func TestBinaryRejectsANegativeExecMaxTime(t *testing.T) {
	bin := buildServerBinary(t)

	out, err := exec.Command(bin, serverArgs(t, freeAddr(t), "--exec-max-time=-1s")...).CombinedOutput()

	require.Error(t, err)
	assert.Contains(t, string(out), "invalid --exec-max-time")
	assert.NotContains(t, string(out), "goroutine", "a clean refusal, not a panic")
}

// --- the writes of an EXEC are bounded before any runs ---------------

// execRaw runs batch as an EXEC and returns the raw reply, whatever it is.
func execRaw(t *testing.T, store *Datastore, batch []queuedCommand) string {
	t.Helper()
	cmdChan := make(chan CkvCommand)
	go stateProcessor(cmdChan, store, "unused-db", 1<<30)
	t.Cleanup(func() { close(cmdChan) })
	resp := make(chan string, 1)
	cmdChan <- CkvCommand{Op: "EXECBATCH", Batch: batch, Resp: resp}
	return <-resp
}

func TestExecRefusesAWholeTransactionWhoseWritesAreEstimatedOverTheLimit(t *testing.T) {
	store := NewDatastore()
	assert.EqualValues(t, defaultExecMaxWork, store.execMaxWork)
	store.execMaxWork = 4 << 20
	runCmd(store, "SET", "big", strings.Repeat("x", 1<<20))

	// COPY reads the whole of its source: ten of them are 10 MiB against a 4 MiB limit.
	var batch []queuedCommand
	for range 10 {
		batch = append(batch, queuedCommand{Op: "COPY", Args: []string{"big", "t", "REPLACE"}})
	}
	batch = append(batch, queuedCommand{Op: "SET", Args: []string{"marker", "1"}})
	assert.Equal(t, errExecTooExpensive, execRaw(t, store, batch))
	assert.NotContains(t, store.keys, "t", "nothing ran: the transaction is refused whole, not half done")
	assert.NotContains(t, store.keys, "marker")

	store.execMaxWork = 0 // no limit
	assert.True(t, strings.HasPrefix(execRaw(t, store, batch), "*"))
	assert.Contains(t, store.keys, "t")
}

func TestExecDoesNotCountEditsThatHappenInPlace(t *testing.T) {
	store := NewDatastore()
	store.execMaxWork = 4 << 20
	runCmd(store, "SETRANGE", "bits", "0", strings.Repeat("a", 1<<20))
	runCmd(store, "SETBIT", "bits", "0", "1")
	require.True(t, store.keys["bits"].strOwned)

	var batch []queuedCommand
	for i := range 10000 {
		batch = append(batch, queuedCommand{Op: "SETBIT", Args: []string{"bits", strconv.Itoa(i), "1"}})
	}
	reply := execRaw(t, store, batch)
	assert.True(t, strings.HasPrefix(reply, "*10000\r\n"), "10,000 in-place edits of a 1 MiB bitmap are cheap and run: %.40q", reply)
}

func TestExecCountsTheOneCopyAnEditOfASharedStringMakes(t *testing.T) {
	store := NewDatastore()
	runCmd(store, "SET", "s", strings.Repeat("x", 1<<20)) // not owned: the first edit copies it
	require.False(t, store.keys["s"].strOwned)

	batch := []queuedCommand{
		{Op: "SETBIT", Args: []string{"s", "1", "1"}},
		{Op: "SETBIT", Args: []string{"s", "2", "1"}},
		{Op: "SETRANGE", Args: []string{"s", "0", "ab"}},
	}
	store.execMaxWork = 1 << 19 // half a MiB
	assert.Equal(t, errExecTooExpensive, execRaw(t, store, batch), "the copy is 1 MiB")
	store.execMaxWork = 3 << 19 // a MiB and a half
	assert.True(t, strings.HasPrefix(execRaw(t, store, batch), "*3\r\n"), "and it is counted once, not for each edit")
}

// --- writes that cost the size of the key whatever their arguments ---

// LTRIM, the sorted-set range removals and the bulk ZADD/ZREM were not counted, so 10,000 of them
// queued in one EXEC held the writer for 14 to 23 s, the other clients waiting.
func TestExecCountsTheWritesThatCostTheSizeOfTheKey(t *testing.T) {
	store := NewDatastore()
	store.execMaxWork = 4 << 20
	elems := make([]string, 100_000)
	for i := range elems {
		elems[i] = "x"
	}
	store.keys["list"] = &value{kind: typeList, list: elems} // 3.2 MB by execWork's reckoning
	z := make(map[string]float64, 100_000)
	for i := range 100_000 {
		z["m"+strconv.Itoa(i)] = float64(i)
	}
	store.keys["z"] = &value{kind: typeZSet, zset: z} // 6.4 MB

	many := []string{"z"}
	for i := range 20 {
		many = append(many, strconv.Itoa(i), "n"+strconv.Itoa(i))
	}
	cases := map[string]queuedCommand{
		"LTRIM":            {Op: "LTRIM", Args: []string{"list", "0", "-1"}},
		"ZREMRANGEBYSCORE": {Op: "ZREMRANGEBYSCORE", Args: []string{"z", "-inf", "-1"}},
		"ZREMRANGEBYRANK":  {Op: "ZREMRANGEBYRANK", Args: []string{"z", "0", "-1"}},
		"ZADD, 20 members": {Op: "ZADD", Args: many},
		"ZREM, 20 members": {Op: "ZREM", Args: append([]string{"z"}, many[1:]...)},
	}
	for name, qc := range cases {
		t.Run(name, func(t *testing.T) {
			var batch []queuedCommand
			for range 10 {
				batch = append(batch, qc)
			}
			assert.EqualValues(t, errExecTooExpensive, execRaw(t, store, batch), "ten of them are over 4 MiB")
		})
	}

	t.Run("a small ZADD or ZREM is cheap and is not counted", func(t *testing.T) {
		var batch []queuedCommand
		for i := range 10_000 {
			batch = append(batch, queuedCommand{Op: "ZADD", Args: []string{"z", "1", "a" + strconv.Itoa(i%10)}})
		}
		reply := execRaw(t, store, batch)
		assert.True(t, strings.HasPrefix(reply, "*10000\r\n"), "%.40q", reply)
	})
}

/*
 * float inputs tests
 */
// --- NaN and Inf never get into a counter or a score range -------------

func TestIncrbyfloatRefusesNaNAndInfinity(t *testing.T) {
	t.Run("a NaN increment is not a float", func(t *testing.T) {
		store := NewDatastore()
		setCommand(store, []string{"k", "1.5"})
		assert.Equal(t, errNotFloat, incrbyfloatCommand(store, []string{"k", "nan"}))
		assert.Equal(t, "1.5", store.keys["k"].str)
	})

	t.Run("an infinite increment would poison the counter", func(t *testing.T) {
		for _, inc := range []string{"inf", "+inf", "-inf", "Infinity"} {
			store := NewDatastore()
			setCommand(store, []string{"k", "1.5"})
			assert.Equal(t, errNaNOrInfinity, incrbyfloatCommand(store, []string{"k", inc}), inc)
			assert.Equal(t, "1.5", store.keys["k"].str, "%s: the value is as it was", inc)
		}
	})

	t.Run("a result that overflows is refused and the value kept", func(t *testing.T) {
		store := NewDatastore()
		huge := formatScore(1e308) // written out in full, as every float here is
		require.Equal(t, bulkString(huge), incrbyfloatCommand(store, []string{"k", "1e308"}))
		assert.Equal(t, errNaNOrInfinity, incrbyfloatCommand(store, []string{"k", "1e308"}))
		assert.Equal(t, huge, store.keys["k"].str)
	})

	t.Run("a counter already infinite stays refused", func(t *testing.T) {
		// Written by an earlier version, or by SET: INCRBYFLOAT must not carry it on.
		store := NewDatastore()
		setCommand(store, []string{"k", "+Inf"})
		assert.Equal(t, errNaNOrInfinity, incrbyfloatCommand(store, []string{"k", "1"}))
		assert.Equal(t, "+Inf", store.keys["k"].str)
	})

	t.Run("a refusal leaves no key behind", func(t *testing.T) {
		store := NewDatastore()
		assert.Equal(t, errNaNOrInfinity, incrbyfloatCommand(store, []string{"absent", "inf"}))
		assert.Equal(t, errNotFloat, incrbyfloatCommand(store, []string{"absent", "nan"}))
		assert.NotContains(t, store.keys, "absent")
	})

	t.Run("ordinary increments still work", func(t *testing.T) {
		store := NewDatastore()
		assert.Equal(t, bulkString("10.5"), incrbyfloatCommand(store, []string{"k", "10.5"}))
		assert.Equal(t, bulkString("10.6"), incrbyfloatCommand(store, []string{"k", "0.1"}))
		assert.Equal(t, bulkString("-1"), incrbyfloatCommand(store, []string{"k", "-11.6"}))
	})
}

func TestHincrbyfloatRefusesNaNAndInfinity(t *testing.T) {
	store := NewDatastore()
	hsetCommand(store, []string{"h", "f", "2.5"})

	assert.Equal(t, errNotFloat, hincrbyfloatCommand(store, []string{"h", "f", "nan"}))
	for _, inc := range []string{"inf", "-inf"} {
		assert.Equal(t, errNaNOrInfinity, hincrbyfloatCommand(store, []string{"h", "f", inc}), inc)
	}
	assert.Equal(t, "2.5", store.keys["h"].hash["f"])

	hsetCommand(store, []string{"h", "big", "1e308"})
	assert.Equal(t, errNaNOrInfinity, hincrbyfloatCommand(store, []string{"h", "big", "1e308"}))
	assert.Equal(t, "1e308", store.keys["h"].hash["big"])

	hsetCommand(store, []string{"h", "poisoned", "-Inf"})
	assert.Equal(t, errNaNOrInfinity, hincrbyfloatCommand(store, []string{"h", "poisoned", "1"}))

	assert.Equal(t, errNaNOrInfinity, hincrbyfloatCommand(store, []string{"absent", "f", "inf"}))
	assert.NotContains(t, store.keys, "absent", "a refusal leaves no hash behind")

	assert.Equal(t, bulkString("3"), hincrbyfloatCommand(store, []string{"h", "f", "0.5"}), "ordinary increments still work")
}

func TestScoreRangesRefuseNaN(t *testing.T) {
	setup := func() *Datastore {
		store := NewDatastore()
		zaddCommand(store, []string{"z", "1", "a", "2", "b", "3", "c"})
		return store
	}

	for _, bound := range []string{"nan", "NaN", "(nan", "(NaN"} {
		for _, args := range [][]string{
			{"z", "-inf", bound}, // NaN as the upper bound: it used to exclude nothing
			{"z", bound, "+inf"},
		} {
			store := setup()
			assert.Equal(t, errMinMaxNotFloat, zremrangebyscoreCommand(store, args), "ZREMRANGEBYSCORE %v", args)
			assert.Len(t, store.keys["z"].zset, 3, "ZREMRANGEBYSCORE %v removed members", args)
			assert.Equal(t, errMinMaxNotFloat, zcountCommand(store, args), "ZCOUNT %v", args)
			assert.Equal(t, errMinMaxNotFloat, zrangebyscoreCommand(store, args), "ZRANGEBYSCORE %v", args)
		}
	}

	// Real bounds, infinite ones included, still work.
	store := setup()
	assert.Equal(t, integer(3), zcountCommand(store, []string{"z", "-inf", "+inf"}))
	assert.Equal(t, integer(3), zcountCommand(store, []string{"z", "-inf", "inf"}))
	assert.Equal(t, integer(1), zcountCommand(store, []string{"z", "(1", "(3"}))
	assert.Equal(t, integer(2), zremrangebyscoreCommand(store, []string{"z", "-inf", "2"}))
	assert.Len(t, store.keys["z"].zset, 1)
}

/*
 * in-place string tests
 */
// SETBIT and SETRANGE edit a string in place once the value owns its bytes.
// These tests are what that has to answer to: nothing that
// holds a string, a save's copy, a COPY, a propagated command, may ever see it
// change.

func ptrOf(v *value) *byte {
	if len(v.strbuf) == 0 {
		return nil
	}
	return &v.strbuf[0]
}

func TestSETBITAndSETRANGEEditInPlaceOnceTheValueOwnsItsBytes(t *testing.T) {
	store := NewDatastore()
	require.Equal(t, okReply, runCmd(store, "SET", "k", strings.Repeat("a", 1<<20)))
	assert.False(t, store.keys["k"].strOwned, "a string that came from a command argument is shared with it")

	runCmd(store, "SETBIT", "k", "0", "1") // the one copy ('a' has that bit clear)
	v := store.keys["k"]
	require.True(t, v.strOwned)
	first := ptrOf(v)

	for i := range 100 {
		runCmd(store, "SETBIT", "k", fmt.Sprint(8*i+3), "1")
		runCmd(store, "SETRANGE", "k", fmt.Sprint(5000+i), "xy")
	}
	assert.Same(t, first, ptrOf(store.keys["k"]), "no further copy: the same buffer was edited")
	assert.Equal(t, 1<<20, len(store.keys["k"].str))
	assert.Equal(t, ":1\r\n", runCmd(store, "GETBIT", "k", "0"))
	assert.Equal(t, ":1\r\n", runCmd(store, "GETBIT", "k", "795"))
	assert.Equal(t, bulkString("xy"), runCmd(store, "GETRANGE", "k", "5099", "5100"), "the last SETRANGE wrote at 5099")
}

func TestGrowingAnOwnedStringKeepsItZeroPadded(t *testing.T) {
	store := NewDatastore()
	runCmd(store, "SETRANGE", "k", "0", "ab")
	runCmd(store, "SETRANGE", "k", "10", "z") // grows with room to spare
	runCmd(store, "SETRANGE", "k", "3", "y")  // in place, inside what was the padding
	assert.Equal(t, bulkString("ab\x00y\x00\x00\x00\x00\x00\x00z"), runCmd(store, "GET", "k"))

	// Spare capacity is not content: a string grown into it reads zeros in the gap.
	runCmd(store, "SETRANGE", "k", "20", "q")
	assert.Equal(t, bulkString("ab\x00y"+strings.Repeat("\x00", 6)+"z"+strings.Repeat("\x00", 9)+"q"), runCmd(store, "GET", "k"))
}

func TestASavedCopyIsNeverEditedUnderIt(t *testing.T) {
	store := NewDatastore()
	runCmd(store, "SETRANGE", "k", "0", strings.Repeat("a", 4096))
	runCmd(store, "SETBIT", "k", "0", "1")
	require.True(t, store.keys["k"].strOwned)

	items := collectSave(store, false) // what a save, or a replica's snapshot, holds on to
	want := strings.Clone(items["k"].str)
	assert.False(t, store.keys["k"].strOwned, "handing the string out ends the value's claim to it")

	runCmd(store, "SETBIT", "k", "1", "1")
	runCmd(store, "SETRANGE", "k", "100", "zzzz")
	assert.Equal(t, want, items["k"].str, "the copy a save is writing did not change")
	assert.NotEqual(t, want, store.keys["k"].str, "the store's own string did")
}

// COPY used to share the bytes and disown the source, so the next edit of it
// copied the whole string again.
func TestCopyKeepsTheSourceAndTheCopyOwningTheirBytes(t *testing.T) {
	store := NewDatastore()
	runCmd(store, "SETRANGE", "k", "0", strings.Repeat("a", 1<<20))
	runCmd(store, "SETBIT", "k", "0", "1")
	require.True(t, store.keys["k"].strOwned)

	require.Equal(t, ":1\r\n", runCmd(store, "COPY", "k", "c"))
	assert.True(t, store.keys["k"].strOwned, "the source still owns its bytes: nothing else holds them")
	assert.True(t, store.keys["c"].strOwned, "and so does the copy, which has its own")
	assert.NotSame(t, unsafe.StringData(store.keys["k"].str), unsafe.StringData(store.keys["c"].str))
	assert.Equal(t, store.keys["k"].str, store.keys["c"].str)

	before := unsafe.StringData(store.keys["k"].str)
	for i := range 50 {
		require.Equal(t, ":1\r\n", runCmd(store, "COPY", "k", "c", "REPLACE"))
		runCmd(store, "SETBIT", "k", strconv.Itoa(i+1), "1")
	}
	assert.Same(t, before, unsafe.StringData(store.keys["k"].str), "SETBIT after COPY edits in place and does not copy the string again")
}

func TestACopyIsNeverEditedUnderIt(t *testing.T) {
	store := NewDatastore()
	runCmd(store, "SETRANGE", "k", "0", strings.Repeat("a", 4096))
	runCmd(store, "SETBIT", "k", "0", "1")
	require.True(t, store.keys["k"].strOwned)

	require.Equal(t, ":1\r\n", runCmd(store, "COPY", "k", "c"))
	copyBefore := strings.Clone(store.keys["c"].str)
	runCmd(store, "SETBIT", "k", "9", "1")
	runCmd(store, "SETRANGE", "k", "50", "QQ")
	assert.Equal(t, copyBefore, store.keys["c"].str, "the copy never saw the original's edits")

	origBefore := strings.Clone(store.keys["k"].str)
	runCmd(store, "SETBIT", "c", "20", "1") // and the other way round
	runCmd(store, "SETRANGE", "c", "70", "ZZ")
	assert.Equal(t, origBefore, store.keys["k"].str, "nor the original the copy's")
	assert.NotEqual(t, copyBefore, store.keys["c"].str, "while the copy's own edits did land")
}

func TestAPropagatedCommandIsNeverEditedUnderIt(t *testing.T) {
	store := NewDatastore()
	stream := newReplicaBacklog(1 << 30)
	store.replicas[1] = stream

	runCommand(store, commandRegistry["SETRANGE"], "SETRANGE", []string{"k", "0", "10"})
	runCommand(store, commandRegistry["SETBIT"], "SETBIT", []string{"k", "40", "1"}) // owned now
	runCommand(store, commandRegistry["INCRBYFLOAT"], "INCRBYFLOAT", []string{"k", "1"})
	runCommand(store, commandRegistry["SETEX"], "SETEX", []string{"k", "1000", "5"})

	var got []replicatedCmd
	var held []string
	for _, rc := range drain(stream) {
		got = append(got, rc)
		held = append(held, strings.Clone(strings.Join(rc.Args, "\x00")))
	}
	require.NotEmpty(t, got)

	for i := range 20 {
		runCommand(store, commandRegistry["SETBIT"], "SETBIT", []string{"k", fmt.Sprint(i), "1"})
		runCommand(store, commandRegistry["SETRANGE"], "SETRANGE", []string{"k", "0", "zz"})
	}
	for i, rc := range got {
		assert.Equal(t, held[i], strings.Join(rc.Args, "\x00"), "propagated command %d (%s) changed after it was queued", i, rc.Op)
	}
}

// A model of what the strings should hold, run against a random mix of everything
// that touches one, with every copy ever handed out checked after every step.
func TestInPlaceEditsNeverReachACopyOfTheString(t *testing.T) {
	keys := []string{"a", "b", "c"}
	for seed := range 60 {
		rng := rand.New(rand.NewSource(int64(seed)))
		store := NewDatastore()
		stream := newReplicaBacklog(1 << 30)
		store.replicas[1] = stream
		model := map[string][]byte{}

		type held struct {
			what string
			read func() string
			want string
		}
		var holds []held
		check := func(step int, op string) {
			t.Helper()
			for _, k := range keys {
				got := runCmd(store, "GET", k)
				if want, ok := model[k]; ok {
					require.Equal(t, bulkString(string(want)), got, "seed %d step %d after %s: key %s", seed, step, op, k)
				} else {
					require.Equal(t, nilBulk, got, "seed %d step %d after %s: key %s should be gone", seed, step, op, k)
				}
			}
			for _, h := range holds {
				require.Equal(t, h.want, h.read(), "seed %d step %d after %s: %s was changed after it was handed out", seed, step, op, h.what)
			}
		}

		for step := range 400 {
			k := keys[rng.Intn(len(keys))]
			var op string
			switch rng.Intn(11) {
			case 0:
				val := strings.Repeat(string(rune('a'+rng.Intn(26))), rng.Intn(60))
				op = "SET"
				runCommand(store, commandRegistry["SET"], "SET", []string{k, val})
				if val == "" {
					model[k] = []byte{}
				} else {
					model[k] = []byte(val)
				}
			case 1:
				val := strings.Repeat("p", 1+rng.Intn(20))
				op = "APPEND"
				runCommand(store, commandRegistry["APPEND"], "APPEND", []string{k, val})
				model[k] = append(model[k], val...)
			case 2, 3:
				off, val := rng.Intn(200), strings.Repeat(string(rune('A'+rng.Intn(26))), 1+rng.Intn(15))
				op = "SETRANGE"
				runCommand(store, commandRegistry["SETRANGE"], "SETRANGE", []string{k, fmt.Sprint(off), val})
				cur := model[k]
				if len(cur) < off+len(val) {
					cur = append(cur, make([]byte, off+len(val)-len(cur))...)
				}
				copy(cur[off:], val)
				model[k] = cur
			case 4, 5, 6:
				off, bit := rng.Intn(1600), rng.Intn(2)
				op = "SETBIT"
				runCommand(store, commandRegistry["SETBIT"], "SETBIT", []string{k, fmt.Sprint(off), fmt.Sprint(bit)})
				cur := model[k]
				idx, mask := off/8, byte(1)<<(7-off%8)
				if len(cur) < idx+1 {
					cur = append(cur, make([]byte, idx+1-len(cur))...)
				}
				if bit == 1 {
					cur[idx] |= mask
				} else {
					cur[idx] &^= mask
				}
				model[k] = cur
			case 7:
				dst := keys[rng.Intn(len(keys))]
				op = "COPY"
				if _, ok := model[k]; ok && dst != k {
					runCommand(store, commandRegistry["COPY"], "COPY", []string{k, dst, "REPLACE"})
					model[dst] = append([]byte{}, model[k]...)
				}
			case 8:
				op = "DEL"
				runCommand(store, commandRegistry["DEL"], "DEL", []string{k})
				delete(model, k)
			case 9: // a save (or a replica's snapshot) takes its copies and keeps them
				op = "SAVE"
				items := collectSave(store, false)
				for key, sv := range items {
					if sv.kind == typeString {
						key, sv := key, sv
						holds = append(holds, held{what: "the saved copy of " + key, read: func() string { return sv.str }, want: strings.Clone(sv.str)})
					}
				}
			case 10:
				op = "SETEX"
				if _, ok := model[k]; ok {
					val := strings.Repeat("e", 1+rng.Intn(10))
					runCommand(store, commandRegistry["SETEX"], "SETEX", []string{k, "1000", val})
					model[k] = []byte(val)
				}
			}
			// What was propagated is held too.
			for _, rc := range drain(stream) {
				joined := strings.Clone(strings.Join(rc.Args, "\x00"))
				holds = append(holds, held{what: "a propagated " + rc.Op, read: func() string { return strings.Join(rc.Args, "\x00") }, want: joined})
			}
			check(step, op)
		}
	}
}

/*
 * list front tests
 */
// --- LPUSH, LINSERT and LMOVE-to-left cost what they move, not the list ---

func TestPushFrontOrderAndRoom(t *testing.T) {
	t.Run("the last value comes first, as LPUSH leaves it", func(t *testing.T) {
		v := &value{kind: typeList, list: []string{"x", "y"}}
		v.pushFront([]string{"a", "b", "c"})
		assert.Equal(t, []string{"c", "b", "a", "x", "y"}, v.list)
	})

	t.Run("a push that fits in the room in front copies nothing", func(t *testing.T) {
		v := &value{kind: typeList, list: numbered(100)}
		v.pushFront([]string{"first"}) // no room yet: the list moves to a new array that has some
		require.True(t, v.listAliased())
		array := &v.listBuf[0]
		off := v.listOff
		require.Greater(t, off, 8, "room was left in front")

		v.pushFront([]string{"second"})

		assert.Same(t, array, &v.listBuf[0], "the same array")
		assert.Equal(t, off-1, v.listOff)
		assert.Equal(t, append([]string{"second", "first"}, numbered(100)...), v.list)
	})

	t.Run("a run of pushes moves the list a handful of times, not every time", func(t *testing.T) {
		v := &value{kind: typeList, list: numbered(1000)}
		moves := 0
		var array *string
		for i := 0; i < 5000; i++ {
			v.pushFront([]string{strconv.Itoa(i)})
			if array != &v.listBuf[0] {
				moves++
				array = &v.listBuf[0]
			}
		}
		assert.Len(t, v.list, 6000)
		assert.Less(t, moves, 25, "the room in front grows with the list")
		assert.Equal(t, "4999", v.list[0])
		assert.Equal(t, "e999", v.list[len(v.list)-1])
	})

	t.Run("the room LPOP leaves is used by the next LPUSH", func(t *testing.T) {
		v := &value{kind: typeList, list: numbered(200)}
		v.pushFront([]string{"p"}) // now in an array with 100 slots of room in front
		require.Equal(t, 100, v.listOff)
		v.dropListHead(60) // fewer than are left, so the array is kept
		array := &v.listBuf[0]
		require.True(t, v.listAliased(), "a head drop keeps the list where pushFront can use what it freed")
		require.Equal(t, 160, v.listOff, "the 60 slots just freed are room too")

		v.pushFront(numbered(150)) // more than the 100 pushFront made, no more than that and what LPOP freed

		assert.Same(t, array, &v.listBuf[0], "the slots LPOP freed took the push")
		assert.Len(t, v.list, 141+150)
	})

	t.Run("a list that has moved out of its array lets go of it", func(t *testing.T) {
		store := NewDatastore()
		rpushCommand(store, append([]string{"k"}, numbered(100)...))
		lpushCommand(store, []string{"k", "a"})
		v := store.keys["k"]
		require.NotNil(t, v.listBuf)

		ltrimCommand(store, []string{"k", "1", "10"}) // a new array

		assert.Nil(t, v.listBuf, "the old array, with its room, would be held for as long as the key")
		assert.Equal(t, numbered(100)[:10], v.list)
	})
}

// Every command that changes a list, in any order, against a plain slice, with
// what the tracking of room in front says about itself checked after each.
func TestListCommandsMatchAModelWhateverTheOrder(t *testing.T) {
	rng := rand.New(rand.NewSource(11))
	store := NewDatastore()
	var model, other []string
	next := 0
	val := func() string { next++; return "v" + strconv.Itoa(next%7) + "-" + strconv.Itoa(next) }

	for step := 0; step < 30000; step++ {
		switch op := rng.Intn(14); {
		case op == 0 || len(model) < 4: // RPUSH a run
			n := 1 + rng.Intn(30)
			vals := make([]string, n)
			for i := range vals {
				vals[i] = val()
			}
			require.Equal(t, integer(len(model)+n), rpushCommand(store, append([]string{"q"}, vals...)), "step %d", step)
			model = append(model, vals...)
		case op <= 3: // LPUSH one or several
			n := 1 + rng.Intn(4)
			vals := make([]string, n)
			for i := range vals {
				vals[i] = val()
			}
			require.Equal(t, integer(len(model)+n), lpushCommand(store, append([]string{"q"}, vals...)), "step %d", step)
			for _, v := range vals { // one at a time: the last ends up first
				model = append([]string{v}, model...)
			}
		case op == 4: // LPOP count
			n := 1 + rng.Intn(min(len(model), 12))
			want := append([]string(nil), model[:n]...)
			model = append([]string(nil), model[n:]...)
			require.Equal(t, arrayReply(bulks(want)...), lpopCommand(store, []string{"q", strconv.Itoa(n)}), "step %d", step)
		case op == 5: // RPOP count
			n := 1 + rng.Intn(min(len(model), 12))
			want := make([]string, 0, n)
			for i := 0; i < n; i++ {
				want = append(want, model[len(model)-1-i])
			}
			model = append([]string(nil), model[:len(model)-n]...)
			require.Equal(t, arrayReply(bulks(want)...), rpopCommand(store, []string{"q", strconv.Itoa(n)}), "step %d", step)
		case op == 6: // LINSERT
			pivot := model[rng.Intn(len(model))]
			at := 0
			for i, m := range model {
				if m == pivot {
					at = i
					break
				}
			}
			where, v := "BEFORE", val()
			if rng.Intn(2) == 0 {
				where = "AFTER"
				at++
			}
			require.Equal(t, integer(len(model)+1), linsertCommand(store, []string{"q", where, pivot, v}), "step %d", step)
			model = append(model[:at], append([]string{v}, model[at:]...)...)
		case op == 7: // LTRIM to a window
			a := rng.Intn(len(model) / 2)
			b := a + rng.Intn(len(model)-a)
			require.Equal(t, okReply, ltrimCommand(store, []string{"q", strconv.Itoa(a), strconv.Itoa(b)}), "step %d", step)
			model = append([]string(nil), model[a:b+1]...)
		case op == 8: // LREM one value
			target := model[rng.Intn(len(model))]
			kept := model[:0:0]
			removed := 0
			for _, m := range model {
				if m == target {
					removed++
					continue
				}
				kept = append(kept, m)
			}
			require.Equal(t, integer(removed), lremCommand(store, []string{"q", "0", target}), "step %d", step)
			model = kept
		case op == 9: // LSET
			i, v := rng.Intn(len(model)), val()
			require.Equal(t, okReply, lsetCommand(store, []string{"q", strconv.Itoa(i), v}), "step %d", step)
			model[i] = v
		case op <= 11: // LMOVE to another list, either end to either end
			from, to := []string{"LEFT", "RIGHT"}[rng.Intn(2)], []string{"LEFT", "RIGHT"}[rng.Intn(2)]
			var moved string
			if from == "LEFT" {
				moved, model = model[0], append([]string(nil), model[1:]...)
			} else {
				moved, model = model[len(model)-1], append([]string(nil), model[:len(model)-1]...)
			}
			if to == "LEFT" {
				other = append([]string{moved}, other...)
			} else {
				other = append(other, moved)
			}
			require.Equal(t, bulkString(moved), lmoveCommand(store, []string{"q", "other", from, to}), "step %d", step)
		default: // empty the other list back into this one, at the head
			for len(other) > 0 {
				moved := other[len(other)-1]
				other = other[:len(other)-1]
				require.Equal(t, bulkString(moved), lmoveCommand(store, []string{"other", "q", "RIGHT", "LEFT"}), "step %d", step)
				model = append([]string{moved}, model...)
			}
		}

		for name, want := range map[string][]string{"q": model, "other": other} {
			if len(want) == 0 {
				require.NotContains(t, store.keys, name, "step %d: an emptied list is not left behind", step)
				continue
			}
			v := store.keys[name]
			require.Equal(t, want, v.list, "step %d, %s", step, name)
			// payloadSize, not the field: LTRIM drops the incremental size and the next
			// query recounts it, so bytes is only meaningful while bytesOK.
			require.Equal(t, v.computePayload(), v.payloadSize(), "step %d, %s", step, name)
			if v.listBuf != nil {
				require.True(t, v.listAliased(), "step %d, %s: holding an array the list is not in", step, name)
			}
		}
	}
}

// The review's case: a list of a million elements, built with one RPUSH.
func TestLpushLinsertAndLmoveDoNotCopyTheListEveryTime(t *testing.T) {
	if raceEnabled {
		t.Skip("asserts how fast it is, which the race detector makes meaningless")
	}
	if testing.Short() {
		t.Skip("builds a list of a million elements")
	}
	const size = 1_000_000
	store := NewDatastore()
	args := make([]string, 0, size+1)
	args = append(args, "q")
	for i := 0; i < size; i++ {
		args = append(args, "e")
	}
	rpushCommand(store, args)
	args = nil

	timed := func(n int, f func(i int)) time.Duration {
		start := time.Now()
		for i := 0; i < n; i++ {
			f(i)
		}
		return time.Since(start)
	}

	lpush := timed(1000, func(i int) { lpushCommand(store, []string{"q", "x"}) }) // 5 ms each, 5 s in all, before
	assert.Less(t, lpush, 500*time.Millisecond, "1000 LPUSH onto a list of a million took %s", lpush)

	lmove := timed(1000, func(i int) { lmoveCommand(store, []string{"q", "q", "RIGHT", "LEFT"}) })
	t.Logf("M14: 1000 LPUSH onto a list of a million %s, 1000 LMOVE right to left %s", lpush, lmove)
	assert.Less(t, lmove, 500*time.Millisecond, "1000 LMOVE right to left took %s", lmove)

	// LINSERT moves the tail, as Redis walks to its pivot: O(n), but one move of
	// it, not a copy of the tail and then a copy of the whole list.
	insert := timed(50, func(i int) { linsertCommand(store, []string{"q", "BEFORE", "x", "y"}) })
	t.Logf("M14: 50 LINSERT into a list of a million %s", insert)
	assert.Less(t, insert, 500*time.Millisecond, "50 LINSERT into a list of a million took %s", insert)

	assert.Len(t, store.keys["q"].list, size+1000+50)
}

/*
 * list retention tests
 */
// --- popped list elements must not stay reachable ---------------

func numbered(n int) []string {
	list := make([]string, n)
	for i := range list {
		list[i] = "e" + strconv.Itoa(i)
	}
	return list
}

func TestDropListHeadReleasesWhatItDrops(t *testing.T) {
	t.Run("a small drop reslices, with the dropped slots cleared", func(t *testing.T) {
		old := numbered(10)
		v := &value{kind: typeList, list: old}
		v.dropListHead(3)

		assert.Equal(t, numbered(10)[3:], v.list)
		assert.Equal(t, []string{"", "", ""}, old[:3], "the dropped strings must not stay reachable through the array")
		assert.Same(t, &old[3], &v.list[0], "no copy while the dead slots are fewer than the elements left")
		assert.Equal(t, 3, v.deadHead)
	})

	t.Run("dropping half or more copies what is left, so the old array can go", func(t *testing.T) {
		old := numbered(10)
		v := &value{kind: typeList, list: old}
		v.dropListHead(6)

		assert.Equal(t, numbered(10)[6:], v.list)
		assert.NotSame(t, &old[6], &v.list[0])
		assert.Less(t, cap(v.list), 2*4, "sized to what is left, not to the old array (the allocator may round up a little)")
		assert.Zero(t, v.deadHead)
		for i, s := range old[:6] {
			assert.Empty(t, s, "slot %d", i)
		}
	})

	t.Run("dropping everything leaves nothing", func(t *testing.T) {
		old := numbered(5)
		v := &value{kind: typeList, list: old}
		v.dropListHead(5)
		assert.Empty(t, v.list)
		assert.Equal(t, make([]string, 5), old)
	})

	t.Run("a run of single drops copies once the dead slots outnumber the rest", func(t *testing.T) {
		// What a drained queue does: this used to leave every popped slot behind
		// until the list was empty, 16 bytes each, outside the accounting.
		orig := numbered(100)
		v := &value{kind: typeList, list: orig}
		for i := 1; i <= 49; i++ {
			v.dropListHead(1)
		}
		assert.Same(t, &orig[49], &v.list[0], "49 dead against 51 left: still the same array")

		v.dropListHead(1) // 50 dead against 50 left
		assert.NotSame(t, &orig[50], &v.list[0], "copied out of the array")
		assert.Equal(t, numbered(100)[50:], v.list)
		assert.Zero(t, v.deadHead)
	})

	t.Run("a stale count costs one early copy and no wrong answer", func(t *testing.T) {
		// Something else gave the list a new array without resetting deadHead.
		v := &value{kind: typeList, list: numbered(10), deadHead: 1000}
		v.dropListHead(1)

		assert.Equal(t, numbered(10)[1:], v.list)
		assert.Zero(t, v.deadHead)
	})
}

func TestListDropTailReleasesWhatItDrops(t *testing.T) {
	t.Run("a small drop reslices, with the dropped slots cleared", func(t *testing.T) {
		old := numbered(10)
		rest := listDropTail(old, 2)

		assert.Equal(t, numbered(8), rest)
		assert.Equal(t, []string{"", ""}, old[8:])
		assert.Same(t, &old[0], &rest[0])
	})

	t.Run("a list left at a quarter of its array or less is copied out of it", func(t *testing.T) {
		old := numbered(100)
		rest := listDropTail(old, 75) // 25 left: a quarter of the capacity

		assert.Equal(t, numbered(25), rest)
		assert.NotSame(t, &old[0], &rest[0])
		assert.Less(t, cap(rest), 2*25, "sized to what is left, not to the old array (the allocator may round up a little)")
		for i, s := range old[25:] {
			assert.Empty(t, s, "slot %d", i+25)
		}
	})

	t.Run("dropping everything leaves nothing", func(t *testing.T) {
		old := numbered(5)
		assert.Empty(t, listDropTail(old, 5))
		assert.Equal(t, make([]string, 5), old)
	})
}

// The list commands behave as a plain slice would, and the accounted size stays
// the sum of what is held, whichever way the storage is released underneath.
func TestListPopsAndMovesMatchAModel(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	store := NewDatastore()
	var model, other []string
	next := 0

	for step := 0; step < 20000; step++ {
		switch op := rng.Intn(8); {
		case op == 0 || len(model) < 3: // push a run, so that lists grow large enough to cross the copy thresholds
			n := 1 + rng.Intn(40)
			args := []string{"q"}
			for i := 0; i < n; i++ {
				next++
				args = append(args, "v"+strconv.Itoa(next))
			}
			require.Equal(t, integer(len(model)+n), rpushCommand(store, args), "step %d", step)
			model = append(model, args[1:]...)
		case op <= 2: // LPOP count
			n := 1 + rng.Intn(len(model))
			want := model[:n]
			model = append([]string(nil), model[n:]...)
			require.Equal(t, arrayReply(bulks(want)...), lpopCommand(store, []string{"q", strconv.Itoa(n)}), "step %d", step)
		case op <= 4: // RPOP count
			n := 1 + rng.Intn(len(model))
			want := make([]string, 0, n)
			for i := 0; i < n; i++ {
				want = append(want, model[len(model)-1-i])
			}
			model = append([]string(nil), model[:len(model)-n]...)
			require.Equal(t, arrayReply(bulks(want)...), rpopCommand(store, []string{"q", strconv.Itoa(n)}), "step %d", step)
		case op == 5: // LMOVE to another list, either end to either end
			from, to := []string{"LEFT", "RIGHT"}[rng.Intn(2)], []string{"LEFT", "RIGHT"}[rng.Intn(2)]
			var moved string
			if from == "LEFT" {
				moved, model = model[0], append([]string(nil), model[1:]...)
			} else {
				moved, model = model[len(model)-1], append([]string(nil), model[:len(model)-1]...)
			}
			if to == "LEFT" {
				other = append([]string{moved}, other...)
			} else {
				other = append(other, moved)
			}
			require.Equal(t, bulkString(moved), lmoveCommand(store, []string{"q", "other", from, to}), "step %d", step)
		default: // bring the other list back, so that it does not just grow
			for len(other) > 0 {
				moved := other[len(other)-1]
				other = other[:len(other)-1]
				require.Equal(t, bulkString(moved), lmoveCommand(store, []string{"other", "q", "RIGHT", "RIGHT"}), "step %d", step)
				model = append(model, moved)
			}
		}

		if len(model) == 0 {
			require.NotContains(t, store.keys, "q", "step %d: an emptied list is not left behind", step)
		} else {
			require.Equal(t, model, store.keys["q"].list, "step %d", step)
			v := store.keys["q"]
			require.Equal(t, v.computePayload(), v.bytes, "step %d", step)
		}
		if len(other) > 0 {
			v := store.keys["other"]
			require.Equal(t, other, v.list, "step %d", step)
			require.Equal(t, v.computePayload(), v.bytes, "step %d", step)
		}
	}
}

func bulks(items []string) []string {
	out := make([]string, len(items))
	for i, s := range items {
		out[i] = bulkString(s)
	}
	return out
}

// heapAfterGC is the live heap once the collector has run, which is what a popped
// element that is still reachable shows up in.
func heapAfterGC() uint64 {
	var m runtime.MemStats
	runtime.GC()
	runtime.GC()
	runtime.ReadMemStats(&m)
	return m.HeapAlloc
}

// The review's case: elements popped from a list stayed on the heap while the
// accounting said they were gone (100k elements of 10 KB: 978 MB held against
// 10 KB accounted), so a writer could get past --maxmemory.
func TestPoppedListElementsAreFreed(t *testing.T) {
	const (
		elems = 100
		size  = 256 << 10 // 25 MiB in all: far above any noise in the heap
		slack = 6 << 20
	)
	fill := func(store *Datastore, key string) {
		args := make([]string, 0, elems+1)
		args = append(args, key)
		for i := 0; i < elems; i++ {
			args = append(args, strings.Repeat(string(rune('a'+i%26)), size))
		}
		require.Equal(t, integer(elems), rpushCommand(store, args))
	}

	cases := []struct {
		name string
		pop  func(store *Datastore)
	}{
		{"LPOP with a count", func(s *Datastore) { lpopCommand(s, []string{"q", strconv.Itoa(elems - 1)}) }},
		{"RPOP with a count", func(s *Datastore) { rpopCommand(s, []string{"q", strconv.Itoa(elems - 1)}) }},
		{"LPOP one at a time", func(s *Datastore) {
			for i := 0; i < elems-1; i++ {
				lpopCommand(s, []string{"q"})
			}
		}},
		{"RPOP one at a time", func(s *Datastore) {
			for i := 0; i < elems-1; i++ {
				rpopCommand(s, []string{"q"})
			}
		}},
		{"LMOVE out of it, the destination then emptied", func(s *Datastore) {
			for i := 0; i < elems-1; i++ {
				lmoveCommand(s, []string{"q", "sink", "LEFT", "RIGHT"})
			}
			lpopCommand(s, []string{"sink", strconv.Itoa(elems)})
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := NewDatastore()
			before := heapAfterGC()
			fill(store, "q")
			require.Greater(t, heapAfterGC(), before+uint64(elems*size)/2, "the list is on the heap to begin with")

			tc.pop(store)

			assert.Equal(t, 1, len(store.keys["q"].list))
			assert.Less(t, heapAfterGC(), before+slack, "the popped elements are still reachable")
			runtime.KeepAlive(store)
		})
	}
}

// The headers a drained queue leaves in front of the list: 1M one-byte elements
// are 16 MB of them, and a run of single LPOPs used to keep all of it until the
// list was empty.
func TestDrainedListReleasesItsArray(t *testing.T) {
	const (
		elems = 1_000_000
		slack = 6 << 20
	)
	store := NewDatastore()
	before := heapAfterGC()
	args := make([]string, 0, elems+1)
	args = append(args, "q")
	for i := 0; i < elems; i++ {
		args = append(args, "x")
	}
	require.Equal(t, integer(elems), rpushCommand(store, args))
	args = nil
	require.Greater(t, heapAfterGC(), before+uint64(elems*16)/2, "the list's array is on the heap to begin with")

	// Down to a tenth, not to one: the last pops of a drain are each at least half
	// of what is left and copy on their own, which would hide the case.
	for i := 0; i < elems*9/10; i++ {
		lpopCommand(store, []string{"q"})
	}

	assert.Equal(t, elems/10, len(store.keys["q"].list))
	assert.Less(t, heapAfterGC(), before+slack, "the slots of the popped elements are still held")
	runtime.KeepAlive(store)
}

/*
 * load failure tests
 */
// --- a persisted store that cannot be loaded is not replaced by an empty one ---

// A database the catalogue does not know fails to load the way a real failure does
// (GetStorageObject cannot find it), without needing to damage one on disk.
const unloadableDb = "no-such-persisted-db"

func TestLoadPersistedStoreRefusesByDefault(t *testing.T) {
	setupTempKryptonKv(t, "load-failure-default")

	store, err := loadPersistedStore(unloadableDb, collisionPolicyWarn, loadFailureFail)

	require.Error(t, err, "starting empty over a store that could not be read acknowledges writes that may never be kept")
	assert.Nil(t, store)
	assert.Contains(t, err.Error(), unloadableDb, "the error says which database")
}

func TestLoadPersistedStoreStartsEmptyOnlyWhenAsked(t *testing.T) {
	setupTempKryptonKv(t, "load-failure-empty")

	store, err := loadPersistedStore(unloadableDb, collisionPolicyWarn, loadFailureEmpty)

	require.NoError(t, err)
	require.NotNil(t, store)
	assert.Empty(t, store.keys)
}

func TestLoadPersistedStoreLoadsAHealthyDatabaseUnderEitherPolicy(t *testing.T) {
	dbName := "load-failure-healthy"
	setupTempKryptonKv(t, dbName)

	// First run: the database was just created and holds nothing. That is not a
	// failure, and must not stop a first start.
	for _, policy := range []string{loadFailureFail, loadFailureEmpty} {
		store, err := loadPersistedStore(dbName, collisionPolicyWarn, policy)
		require.NoError(t, err, policy)
		assert.Empty(t, store.keys, policy)
	}

	// And what was saved is what comes back, with nothing replaced by the policy.
	saved := NewDatastore()
	setCommand(saved, []string{"k", "v"})
	require.NoError(t, saveToDisk(dbName, saved))
	for _, policy := range []string{loadFailureFail, loadFailureEmpty} {
		store, err := loadPersistedStore(dbName, collisionPolicyWarn, policy)
		require.NoError(t, err, policy)
		assert.Contains(t, store.keys, "k", policy)
	}
}

func TestBinaryRejectsAnUnknownOnLoadFailurePolicy(t *testing.T) {
	bin := buildServerBinary(t)

	out, err := exec.Command(bin, serverArgs(t, freeAddr(t), "--on-load-failure=ignore")...).CombinedOutput()

	require.Error(t, err)
	assert.Contains(t, string(out), `invalid --on-load-failure "ignore"`)
	assert.NotContains(t, string(out), "goroutine", "a clean refusal, not a panic")
}

/*
 * memory accounting tests
 */
// --- APPEND is bounded and does not copy the string each time ----

func TestAppendCannotGrowAStringPastTheBulkLimit(t *testing.T) {
	store := NewDatastore()
	setCommand(store, []string{"k", strings.Repeat("a", 40<<20)})

	assert.Equal(t, errStringTooLarge, appendCommand(store, []string{"k", strings.Repeat("b", 30<<20)}),
		"40 MB + 30 MB is past the 64 MiB limit SETRANGE and SETBIT already enforce")
	assert.Len(t, store.keys["k"].str, 40<<20, "a refused APPEND changes nothing")

	assert.Equal(t, integer(40<<20+1), appendCommand(store, []string{"k", "b"}))

	assert.Equal(t, errStringTooLarge, appendCommand(store, []string{"new", strings.Repeat("c", maxBulkLength+1)}))
	assert.Equal(t, noneReply, typeCommand(store, []string{"new"}), "and creates no key")
}

func TestAppendRepeatedlyOnABigStringIsNotQuadratic(t *testing.T) {
	store := NewDatastore()
	setCommand(store, []string{"k", strings.Repeat("a", 20<<20)})

	start := time.Now()
	for range 200000 { // copying 20 MB each time would be ~4 TB of copying
		appendCommand(store, []string{"k", "x"})
	}
	assert.Less(t, time.Since(start), 3*time.Second)
	assert.Len(t, store.keys["k"].str, 20<<20+200000)
}

func TestAppendNeverChangesAStringAlreadyHandedOut(t *testing.T) {
	store := NewDatastore()
	appendCommand(store, []string{"k", "hello"})
	appendCommand(store, []string{"k", " world"})   // now there is spare capacity behind it
	handedOut := collectSave(store, false)["k"].str // what a save's copy holds: handing it out ends the value's claim to the bytes
	copied := cloneValue(store.keys["k"])           // and a COPY now has bytes of its own

	appendCommand(store, []string{"k", "!!!"})
	assert.Equal(t, "hello world", handedOut)
	assert.Equal(t, "hello world", copied.str)
	assert.Equal(t, "hello world!!!", store.keys["k"].str)

	// Anything else that replaces the string breaks the alias; the next APPEND
	// must not write into the old buffer.
	incrbyCommand(store, []string{"n", "5"})
	appendCommand(store, []string{"n", "0"})
	assert.Equal(t, "50", store.keys["n"].str)
	setrangeCommand(store, []string{"k", "0", "J"})
	appendCommand(store, []string{"k", "?"})
	assert.Equal(t, "Jello world!!!?", store.keys["k"].str)
	assert.Equal(t, "hello world", handedOut)
}

// --- maxmemory is not bypassed ----------------------------------

func TestConfigSetMaxmemoryAccountsForWhatIsAlreadyStored(t *testing.T) {
	store := NewDatastore()
	for i := 0; i < 1000; i++ {
		setCommand(store, []string{"key" + strconv.Itoa(i), strings.Repeat("v", 100)})
	}
	require.EqualValues(t, 0, store.memUsed, "nothing is tracked while no budget is set")

	require.Equal(t, okReply, configCommand(store, []string{"SET", "maxmemory", "1gb"}))
	assert.Greater(t, store.memUsed, int64(1000*(keyOverhead+100)), "turning a budget on must count the existing data")
	assert.Len(t, store.sizes, 1000)

	// Over budget as soon as it is set: noeviction refuses growth from then on.
	require.Equal(t, okReply, configCommand(store, []string{"SET", "maxmemory", "100kb"}))
	assert.False(t, store.checkGrowthBudget("SET", []string{"x", "y"}))

	require.Equal(t, okReply, configCommand(store, []string{"SET", "maxmemory", "0"}))
	assert.True(t, store.checkGrowthBudget("SET", []string{"x", "y"}))
	assert.EqualValues(t, 0, store.memUsed)
}

func TestConfigSetMaxmemoryEvictsDownToANewLowerBudget(t *testing.T) {
	store := NewDatastore()
	store.evictionPolicy = "allkeys-random"
	for i := 0; i < 200; i++ {
		setCommand(store, []string{"key" + strconv.Itoa(i), strings.Repeat("v", 100)})
	}
	require.Equal(t, okReply, configCommand(store, []string{"SET", "maxmemory", "40kb"}))
	assert.LessOrEqual(t, store.memUsed, int64(40<<10))
	assert.Less(t, len(store.keys), 200)
	assert.Greater(t, len(store.keys), 0)
}

// The accounting has to track what the process really holds. Measured on this
// toolchain: ~300 bytes per tiny key, ~72 per 13-byte set member, ~116 per hash
// entry, ~34 per list element. Counting only payload put the budget 10-29x off.
func TestApproxSizeIsInTheRightRangeOfRealMemory(t *testing.T) {
	const n = 200000
	measure := func(build func() *Datastore) (counted, actual float64) {
		runtime.GC()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		store := build()
		runtime.GC()
		runtime.ReadMemStats(&after)
		for k, v := range store.keys {
			counted += float64(approxSize(k, v))
		}
		runtime.KeepAlive(store)
		return counted, float64(after.HeapAlloc - before.HeapAlloc)
	}
	check := func(name string, build func() *Datastore) {
		counted, actual := measure(build)
		ratio := counted / actual
		assert.Greater(t, ratio, 0.6, "%s: counted %.0f against %.0f really held", name, counted, actual)
		assert.Less(t, ratio, 2.5, "%s: counted %.0f against %.0f really held", name, counted, actual)
	}
	check("tiny keys", func() *Datastore {
		s := NewDatastore()
		s.maxMemory = 1 << 40
		for i := 0; i < n; i++ {
			k := "key-" + strconv.Itoa(1000000+i)
			s.keys[k] = &value{kind: typeString, str: "v"}
			s.touch(k)
		}
		s.drainTouched()
		return s
	})
	check("set members", func() *Datastore {
		s := NewDatastore()
		v := newEmptyValue(typeSet)
		for i := 0; i < n; i++ {
			v.setAdd("member-" + strconv.Itoa(1000000+i))
		}
		s.keys["s"] = v
		return s
	})
	check("hash entries", func() *Datastore {
		s := NewDatastore()
		v := newEmptyValue(typeHash)
		for i := 0; i < n; i++ {
			v.hashPut("field-"+strconv.Itoa(1000000+i), "value-"+strconv.Itoa(1000000+i))
		}
		s.keys["h"] = v
		return s
	})
}

func TestACommandCannotOvershootTheBudgetByItsOwnSize(t *testing.T) {
	store := NewDatastore()
	store.maxMemory = 100 << 10

	big := make([]string, 0, 50001)
	big = append(big, "s")
	for i := 0; i < 50000; i++ {
		big = append(big, "member-"+strconv.Itoa(i))
	}
	assert.False(t, store.checkGrowthBudget("SADD", big), "50,000 members cannot fit in 100 KB, however empty the store is right now")

	mset := make([]string, 0, 20000)
	for i := 0; i < 10000; i++ {
		mset = append(mset, "k"+strconv.Itoa(i), "v")
	}
	assert.False(t, store.checkGrowthBudget("MSET", mset))

	assert.True(t, store.checkGrowthBudget("SET", []string{"k", "v"}), "a small write still fits")
}

func TestCopyOfABigKeyIsCheckedAgainstTheBudget(t *testing.T) {
	store := NewDatastore()
	v := newEmptyValue(typeSet)
	for i := 0; i < 5000; i++ {
		v.setAdd("member-" + strconv.Itoa(i))
	}
	store.keys["src"] = v
	store.maxMemory = 600 << 10
	rebuildSizes(store)
	require.Less(t, store.memUsed, store.maxMemory)

	// The copy would double it; its arguments are a handful of bytes.
	assert.False(t, store.checkGrowthBudget("COPY", []string{"src", "dst"}))
}

// LMOVE and SMOVE relocate an element, but to a destination that may be a new key.
func TestMovesToNewKeysAreCheckedAgainstTheBudget(t *testing.T) {
	// as the server runs a command: the budget check, the command, the accounting
	run := func(store *Datastore, op string, args ...string) string {
		if !store.checkGrowthBudget(op, args) {
			return errOOM
		}
		reply, _ := runCommand(store, commandRegistry[op], op, args)
		store.drainTouched()
		return reply
	}

	t.Run("LMOVE", func(t *testing.T) {
		store := NewDatastore()
		elems := make([]string, 40000)
		for i := range elems {
			elems[i] = "x"
		}
		runCmd(store, "RPUSH", append([]string{"src"}, elems...)...) // built directly: a 40,000-element push is itself over the estimate
		store.maxMemory = 2 << 20
		store.evictionPolicy = "noeviction"
		store.noEvict = true
		rebuildSizes(store)
		require.Less(t, store.memUsed, store.maxMemory)

		refused := 0
		for i := range elems {
			if run(store, "LMOVE", "src", "dst"+strconv.Itoa(i), "LEFT", "LEFT") == errOOM {
				refused++
			}
		}
		assert.Positive(t, refused, "moving each element to a key of its own is refused once the budget is reached")
		assert.Less(t, store.memUsed, store.maxMemory+store.maxMemory/20, "memUsed stayed within a few percent of the budget, where it reached twelve times")
	})

	t.Run("SMOVE", func(t *testing.T) {
		store := NewDatastore()
		for i := range 20000 {
			runCmd(store, "SADD", "src", "m"+strconv.Itoa(i))
		}
		store.maxMemory = 2 << 20
		store.noEvict = true
		rebuildSizes(store)
		require.Less(t, store.memUsed, store.maxMemory)
		refused := 0
		for i := range 20000 {
			if run(store, "SMOVE", "src", "dst"+strconv.Itoa(i), "m"+strconv.Itoa(i)) == errOOM {
				refused++
			}
		}
		assert.Positive(t, refused)
		assert.Less(t, store.memUsed, store.maxMemory+store.maxMemory/20)
	})

	t.Run("a move into a key that exists adds nothing and is never refused", func(t *testing.T) {
		store := NewDatastore()
		runCmd(store, "RPUSH", "src", "a", "b")
		runCmd(store, "RPUSH", "dst", "c")
		store.maxMemory = 1 // far over budget already
		store.noEvict = true
		assert.True(t, store.checkGrowthBudget("LMOVE", []string{"src", "dst", "LEFT", "LEFT"}))
		assert.True(t, store.checkGrowthBudget("LMOVE", []string{"src", "src", "LEFT", "RIGHT"}), "a rotation")
		assert.False(t, store.checkGrowthBudget("LMOVE", []string{"src", "fresh", "LEFT", "LEFT"}), "a new destination key is growth")
	})
}

// RENAME relocates a value, and the name is part of what a key costs. Renaming to
// names of about 64 KB took memUsed from a 200 KB budget to 6 MB, in 118 commands.
func TestRenameToALongNameIsCheckedAgainstTheBudget(t *testing.T) {
	run := func(store *Datastore, op string, args ...string) string {
		if !store.checkGrowthBudget(op, args) {
			return errOOM
		}
		reply, _ := runCommand(store, commandRegistry[op], op, args)
		store.drainTouched()
		return reply
	}
	longName := func(i int) string { return strconv.Itoa(i) + strings.Repeat("n", 60_000) }

	for _, op := range []string{"RENAME", "RENAMENX"} {
		t.Run(op, func(t *testing.T) {
			store := NewDatastore()
			for i := range 200 {
				runCmd(store, "SET", "k"+strconv.Itoa(i), "v")
			}
			store.maxMemory = 200_000
			store.evictionPolicy = "noeviction"
			store.noEvict = true
			rebuildSizes(store)
			require.Less(t, store.memUsed, store.maxMemory)

			refused := 0
			for i := range 200 {
				if run(store, op, "k"+strconv.Itoa(i), longName(i)) == errOOM {
					refused++
				}
			}
			assert.Positive(t, refused, "renaming to names of 60 KB is refused once the budget is reached")
			assert.Less(t, store.memUsed, store.maxMemory+100_000, "memUsed stayed within about a key of the budget, where it reached 6 MB")
		})
	}

	t.Run("a rename that adds nothing is never refused", func(t *testing.T) {
		store := NewDatastore()
		runCmd(store, "SET", "aaaa", "v")
		runCmd(store, "SET", "bb", "v")
		store.maxMemory = 1 // far over budget already
		store.noEvict = true
		rebuildSizes(store)
		require.Greater(t, store.memUsed, store.maxMemory)
		assert.True(t, store.checkGrowthBudget("RENAME", []string{"aaaa", "cc"}), "to a shorter name")
		assert.True(t, store.checkGrowthBudget("RENAME", []string{"aaaa", "bb"}), "onto a key that exists")
		assert.False(t, store.checkGrowthBudget("RENAME", []string{"bb", strings.Repeat("n", 100)}), "to a longer one it is growth")
	})
}

func TestEnforceBudgetEvictsWhatTheEstimateLetThrough(t *testing.T) {
	store := NewDatastore()
	store.maxMemory = 50 << 10
	store.evictionPolicy = "allkeys-random"
	for i := 0; i < 500; i++ {
		store.keys["k"+strconv.Itoa(i)] = &value{kind: typeString, str: strings.Repeat("v", 100)}
		store.touch("k" + strconv.Itoa(i))
	}
	store.drainTouched() // recompute, then enforce
	assert.LessOrEqual(t, store.memUsed, store.maxMemory)

	store.evictionPolicy = "noeviction"
	store.keys["extra"] = &value{kind: typeString, str: strings.Repeat("v", 100<<10)}
	store.touch("extra")
	store.drainTouched()
	assert.Greater(t, store.memUsed, store.maxMemory, "noeviction cannot undo a write that is already done; it refuses the next one")
	assert.False(t, store.checkGrowthBudget("SET", []string{"a", "b"}))
}

func TestZRangeOrderCacheIsCounted(t *testing.T) {
	store := NewDatastore()
	store.maxMemory = 1 << 30
	for i := 0; i < 1000; i++ {
		zaddCommand(store, []string{"z", strconv.Itoa(i), "member" + strconv.Itoa(i)})
		store.drainTouched()
	}
	before := store.memUsed
	zrangeCommand(store, []string{"z", "0", "0"})
	store.drainTouched()
	assert.GreaterOrEqual(t, store.memUsed-before, int64(1000*zsetOrderOverhead))
}

// --- writes to a big collection no longer recount it -------------

func TestWriteToABigSetDoesNotRecountIt(t *testing.T) {
	store := NewDatastore()
	store.maxMemory = 1 << 40
	v := newEmptyValue(typeSet)
	for i := 0; i < 1000000; i++ {
		v.setAdd("member-" + strconv.Itoa(i))
	}
	store.keys["big"] = v
	store.touch("big")
	store.drainTouched()

	start := time.Now()
	for i := 0; i < 2000; i++ {
		saddCommand(store, []string{"big", "extra-" + strconv.Itoa(i)})
		store.drainTouched()
	}
	// recomputeSize walked all 1M members: 14.6 ms per SADD, ~29 s for this loop.
	assert.Less(t, time.Since(start), 2*time.Second)
	assert.Equal(t, v.computePayload(), v.bytes)
}

func TestIncrementalSizeTracksARandomWorkload(t *testing.T) {
	rng := rand.New(rand.NewSource(11))
	store := NewDatastore()
	store.maxMemory = 1 << 40
	word := func() string { return strings.Repeat("w", rng.Intn(20)) + strconv.Itoa(rng.Intn(30)) }
	keys := []string{"h", "s", "l", "z", "h2", "s2", "l2", "z2"}
	for step := 0; step < 6000; step++ {
		k := keys[rng.Intn(len(keys))]
		switch rng.Intn(24) {
		case 0:
			hsetCommand(store, []string{k, word(), word()})
		case 1:
			hmsetCommand(store, []string{k, word(), word(), word(), word()})
		case 2:
			hdelCommand(store, []string{k, word()})
		case 3:
			hsetnxCommand(store, []string{k, word(), word()})
		case 4:
			saddCommand(store, []string{k, word(), word()})
		case 5:
			sremCommand(store, []string{k, word()})
		case 6:
			spopCommand(store, []string{k})
		case 7:
			smoveCommand(store, []string{k, keys[rng.Intn(len(keys))], word()})
		case 8:
			lpushCommand(store, []string{k, word(), word()})
		case 9:
			rpushCommand(store, []string{k, word()})
		case 10:
			listPopGeneric(store, []string{k}, "lpop", rng.Intn(2) == 0)
		case 11:
			lremCommand(store, []string{k, strconv.Itoa(rng.Intn(5) - 2), word()})
		case 12:
			lsetCommand(store, []string{k, strconv.Itoa(rng.Intn(4)), word()})
		case 13:
			linsertCommand(store, []string{k, "BEFORE", word(), word()})
		case 14:
			ltrimCommand(store, []string{k, "0", strconv.Itoa(rng.Intn(8))})
		case 15:
			lmoveCommand(store, []string{k, keys[rng.Intn(len(keys))], "LEFT", "RIGHT"})
		case 16:
			zaddCommand(store, []string{k, strconv.Itoa(rng.Intn(9)), word()})
		case 17:
			zincrbyCommand(store, []string{k, "1", word()})
		case 18:
			zremCommand(store, []string{k, word()})
		case 19:
			zremrangebyrankCommand(store, []string{k, "0", strconv.Itoa(rng.Intn(3))})
		case 20:
			zremrangebyscoreCommand(store, []string{k, "0", strconv.Itoa(rng.Intn(9))})
		case 21:
			delCommand(store, []string{k})
		case 22:
			copyCommand(store, []string{k, keys[rng.Intn(len(keys))], "REPLACE"})
		default:
			zrangeCommand(store, []string{k, "0", "-1"})
		}
		store.drainTouched()
		for key, v := range store.keys {
			require.Equal(t, approxSize(key, v), store.sizes[key], "step %d: the tracked size of %q drifted", step, key)
			if v.kind != typeString && v.bytesOK {
				require.Equal(t, v.computePayload(), v.bytes, "step %d: %q", step, key)
			}
		}
	}
	var sum int64
	for _, n := range store.sizes {
		sum += n
	}
	assert.Equal(t, sum, store.memUsed)
	assertScanBytesTracked(t, store)
}

// assertScanBytesTracked checks the scan-log part of the tracked sizes: scanSizes has an entry for
// each key that has a log, with what the log holds, and scanUsed is their sum.
func assertScanBytesTracked(t *testing.T, store *Datastore) {
	t.Helper()
	var sum int64
	for key, v := range store.keys {
		want := scanBytes(v)
		assert.Equal(t, want, store.scanSizes[key], "the scan bytes tracked for %q", key)
		sum += want
	}
	assert.Len(t, store.scanSizes, func() int {
		n := 0
		for _, v := range store.keys {
			if scanBytes(v) > 0 {
				n++
			}
		}
		return n
	}(), "an entry for each key with a log and for no other")
	assert.Equal(t, sum, store.scanUsed)
}

// A read can make a key bigger (it builds an order cache), and the new size is
// counted, but only a write enforces the budget: reading must not evict other keys.
func TestAReadThatGrowsAKeyDoesNotEvictOtherKeys(t *testing.T) {
	store := NewDatastore()
	for i := range 3000 {
		runCmd(store, "ZADD", "z", strconv.Itoa(i), "member"+strconv.Itoa(i))
	}
	for i := range 50 {
		runCmd(store, "SET", "other"+strconv.Itoa(i), "v")
	}
	store.evictionPolicy = "allkeys-random"
	rebuildSizes(store)
	store.maxMemory = store.memUsed + 1<<10 // the order cache of the zset is 70 KB more
	require.False(t, store.keys["z"].zsortedOK)
	cmdChan := processor(t, store)
	before := len(store.keys)

	reply := run(cmdChan, "ZRANGE", "z", "0", "1")
	require.True(t, strings.HasPrefix(reply, "*2\r\n"), reply)

	assert.True(t, store.keys["z"].zsortedOK, "the order cache was built")
	assert.Greater(t, store.memUsed, store.maxMemory, "and counted, which takes the store over its budget")
	assert.Equal(t, before, len(store.keys), "but no key was evicted by a read")
	assert.Zero(t, store.evictedKeys)

	// The next write brings it back inside the budget, as it always has.
	run(cmdChan, "SET", "another", "v")
	assert.LessOrEqual(t, store.memUsed, store.maxMemory+1<<10)
	assert.Positive(t, store.evictedKeys, "a write is what evicts")
}

// APPEND keeps spare capacity behind the string, up to as much again, and the
// estimate before it ran did not count it.
func TestAppendIsChargedForTheCapacityItKeeps(t *testing.T) {
	store := NewDatastore()
	big := strings.Repeat("x", 1536<<10)
	runCmd(store, "SET", "s", big)
	store.maxMemory = 2<<20 + 100<<10 // room for the string and a little more, not for it twice
	store.evictionPolicy = "noeviction"
	store.noEvict = true
	rebuildSizes(store)
	require.Less(t, store.memUsed, store.maxMemory)

	assert.Greater(t, store.estimateGrowth("APPEND", []string{"s", "y"}), int64(len(big)/2),
		"a byte appended to 1.5 MiB can take that much again")
	assert.False(t, store.checkGrowthBudget("APPEND", []string{"s", "y"}), "and that does not fit")
	assert.True(t, store.checkGrowthBudget("APPEND", []string{"s", ""}), "an empty append adds nothing")
	assert.Less(t, store.estimateGrowth("APPEND", []string{"fresh", "ab"}), int64(1024), "a small new string is small")
}

// --- the estimates round 10 found short or long ---

// A string with spare capacity from an earlier append takes the next small one without growing;
// the estimate charged the whole reserve again, so under noeviction small appends were refused and
// under an eviction policy they evicted other keys, each sending a DEL to the replicas, for nothing.
func TestAppendThatFitsInCapacityAlreadyHeldIsNotCharged(t *testing.T) {
	store := NewDatastore()
	runCmd(store, "SET", "s", strings.Repeat("x", 600<<10))
	runCmd(store, "APPEND", "s", "y") // reallocates with room for as much again
	v := store.keys["s"]
	require.True(t, v.strAliased())
	require.Greater(t, v.strSlack(), int64(100<<10))

	assert.Zero(t, store.estimateGrowth("APPEND", []string{"s", "z"}), "it fits in the slack")
	assert.Positive(t, store.estimateGrowth("APPEND", []string{"s", strings.Repeat("z", int(v.strSlack())+10)}), "this one does not")
	assert.Zero(t, store.estimateGrowth("APPEND", []string{"s", ""}))
	runCmd(store, "HSET", "h", "f", "v")
	assert.Zero(t, store.estimateGrowth("APPEND", []string{"h", "x"}), "a wrong-type target is not charged as a new key")
}

func TestRenameOfAMissingSourceIsNotChargedAndSoNotRefusedAsOutOfMemory(t *testing.T) {
	store := NewDatastore()
	runCmd(store, "SET", "a", "v")
	store.maxMemory = 1 << 12
	store.evictionPolicy = "noeviction"
	store.noEvict = true
	rebuildSizes(store)

	assert.Zero(t, store.estimateGrowth("RENAME", []string{"missing", strings.Repeat("n", 60_000)}))
	assert.True(t, store.checkGrowthBudget("RENAME", []string{"missing", strings.Repeat("n", 60_000)}), "it answers no such key")
	assert.False(t, store.checkGrowthBudget("RENAME", []string{"a", strings.Repeat("n", 60_000)}), "a real one is still charged")
}

// Charged RENAME for the destination's name; COPY and the *STORE commands put a value under
// one too.
func TestCopyAndStoreCommandsAreChargedForTheDestinationName(t *testing.T) {
	store := NewDatastore()
	runCmd(store, "SET", "a", "v")
	runCmd(store, "SADD", "s1", "m")
	long := strings.Repeat("n", 60_000)

	for _, tc := range []struct {
		op   string
		args []string
	}{
		{"COPY", []string{"a", long}},
		{"SUNIONSTORE", []string{long, "s1"}},
		{"SINTERSTORE", []string{long, "s1"}},
		{"SDIFFSTORE", []string{long, "s1"}},
	} {
		assert.GreaterOrEqual(t, store.estimateGrowth(tc.op, tc.args), int64(60_000), tc.op)
	}
	assert.NotPanics(t, func() {
		for _, op := range []string{"COPY", "SUNIONSTORE", "SINTERSTORE", "SDIFFSTORE", "RENAME", "APPEND"} {
			store.estimateGrowth(op, nil) // the arguments are not validated yet
		}
	})

	// A new key made by APPEND, SETRANGE or SETBIT costs its name too.
	assert.GreaterOrEqual(t, store.estimateGrowth("APPEND", []string{long, "x"}), int64(60_000))
}

// MSET and MSETNX charged one keyOverhead for the whole command: 3,000 one-byte pairs were estimated at
// 554,190 bytes and added 913,890. The estimate must not be below what a
// command adds, and not a multiple of it.
func TestMsetIsChargedForEveryNewKey(t *testing.T) {
	for _, op := range []string{"MSET", "MSETNX"} {
		t.Run(op, func(t *testing.T) {
			store := NewDatastore()
			store.maxMemory = 1 << 40
			rebuildSizes(store)
			runCmd(store, "SET", "existing", "old")
			store.drainTouched()
			args := []string{"existing", "a-new-value"}
			for i := 0; i < 3000; i++ {
				args = append(args, "k"+strconv.Itoa(i), "v")
			}
			estimate := store.estimateGrowth(op, args)
			before := store.memUsed
			runCmd(store, op, args...)
			store.drainTouched()
			added := store.memUsed - before

			if op == "MSET" {
				assert.GreaterOrEqual(t, estimate, added, "never below what it added")
				assert.Less(t, estimate, 2*added, "and not a multiple of it")
			}
			assert.Zero(t, store.estimateGrowth(op, nil))
			assert.Zero(t, store.estimateGrowth(op, []string{"odd"}), "an odd argument list is the handler's error to give")
		})
	}
}

/*
 * persist integrity tests
 */
// --- payloads carry a version and a checksum, and a damaged one is set aside ---

func TestSealedPayloadsRoundTripAndLegacyOnesAreTheirOwnBody(t *testing.T) {
	for _, body := range []string{`{"f":"v"}`, `["a","b"]`, `[]`, `{"b64":["YQ=="]}`, ""} {
		sealed := sealPayload([]byte(body))
		assert.True(t, strings.HasPrefix(string(sealed), payloadMagic))
		got, err := openPayload(sealed)
		require.NoError(t, err, body)
		assert.Equal(t, body, string(got))

		legacy, err := openPayload([]byte(body))
		require.NoError(t, err)
		assert.Equal(t, body, string(legacy), "a payload from before the header is read as it is")
	}
}

func TestOpenPayloadTellsDamageFromANewerVersion(t *testing.T) {
	sealed := sealPayload([]byte(`{"f":"v"}`))

	flipped := append([]byte(nil), sealed...)
	flipped[len(flipped)-3] ^= 0x01
	_, err := openPayload(flipped)
	assert.ErrorIs(t, err, errPayloadDamaged, "a byte of the body changed")

	crcFlipped := append([]byte(nil), sealed...)
	crcFlipped[6] ^= 0xff
	_, err = openPayload(crcFlipped)
	assert.ErrorIs(t, err, errPayloadDamaged, "the checksum itself changed")

	_, err = openPayload(sealed[:6])
	assert.ErrorIs(t, err, errPayloadDamaged, "cut short inside the header")
	_, err = openPayload(sealed[:2])
	assert.ErrorIs(t, err, errPayloadDamaged, "cut short inside the magic")
	_, err = openPayload([]byte("\x00XYZ12345{}"))
	assert.ErrorIs(t, err, errPayloadDamaged, "a NUL start that is not this format")

	newer := append([]byte(nil), sealed...)
	newer[4] = payloadVersion + 1
	_, err = openPayload(newer)
	assert.ErrorIs(t, err, errPayloadTooNew)
	assert.NotErrorIs(t, err, errPayloadDamaged, "not damaged: it is left alone, not set aside")
}

func sealedEntries(t *testing.T) map[string][]byte {
	t.Helper()
	store := NewDatastore()
	store.keys["h"] = &value{kind: typeHash, hash: map[string]string{"f": "v"}}
	store.keys["s"] = &value{kind: typeSet, set: map[string]struct{}{"m": {}}}
	store.keys["l"] = &value{kind: typeList, list: []string{"a", "b"}}
	store.keys["z"] = &value{kind: typeZSet, zset: map[string]float64{"m": 1.5}}
	return snapshot(store)
}

func TestReconcileLoadsTaggedPayloadsOfEveryCollectionType(t *testing.T) {
	store, losers, skipped, _ := reconcile(sealedEntries(t))

	assert.Empty(t, losers)
	assert.Empty(t, skipped)
	assert.Equal(t, map[string]string{"f": "v"}, store.keys["h"].hash)
	assert.Contains(t, store.keys["s"].set, "m")
	assert.Equal(t, []string{"a", "b"}, store.keys["l"].list)
	assert.Equal(t, 1.5, store.keys["z"].zset["m"])
}

func TestReconcileDetailedSortsSkippedEntriesIntoDamagedNewerAndQuarantined(t *testing.T) {
	entries := sealedEntries(t)
	entries["h:crc"] = append([]byte(nil), entries["h:h"]...)
	entries["h:crc"][len(entries["h:crc"])-2] ^= 0x01 // the checksum no longer matches
	entries["l:json"] = []byte("not json at all")     // a legacy payload that does not parse
	entries["e:badttl"] = []byte("soon")
	entries["o:new"] = append([]byte(nil), entries["o:z"]...)
	entries["o:new"][4] = payloadVersion + 1
	entries["q:h:old"] = []byte("set aside earlier")
	entries["x:other"] = []byte("some other prefix")

	res := reconcileDetailed(entries)

	assert.Equal(t, []string{"e:badttl", "h:crc", "l:json"}, res.damaged)
	assert.Equal(t, []string{"o:new"}, res.tooNew)
	assert.Equal(t, 1, res.quarantined)
	assert.Equal(t, []string{"e:badttl", "h:crc", "l:json", "o:new", "x:other"}, res.skipped, "an unknown prefix is skipped and is neither damaged nor ours to move")
	assert.NotContains(t, res.store.keys, "crc")
	assert.Contains(t, res.store.keys, "h", "the good ones loaded")
}

func TestAReplicationSnapshotIsNotTaggedAndAReplicaReadsBoth(t *testing.T) {
	store := NewDatastore()
	store.keys["h"] = &value{kind: typeHash, hash: map[string]string{"f": "v"}}
	items := collectSave(store, false)

	bare := encodeSaved(items)
	assert.Equal(t, `{"f":"v"}`, string(bare["h:h"]), "an older replica could read this")

	for name, entries := range map[string]map[string][]byte{"bare": bare, "tagged": encodeSavedForDisk(items)} {
		keys, _ := prepareReplLoad(entries)
		require.Contains(t, keys, "h", name)
		assert.Equal(t, "v", keys["h"].hash["f"], name)
	}
}

// Against a real database: what cannot be read is moved to q:, byte for byte, and not
// tried again; what a newer build wrote is left where it is; the rest loads.
func TestLoadSetsAsideDamagedPayloadsAndLeavesNewerOnesAlone(t *testing.T) {
	dbName := "load-damaged"
	setupTempKryptonKv(t, dbName)
	entries := sealedEntries(t)
	damaged := append([]byte(nil), entries["h:h"]...)
	damaged[len(damaged)-2] ^= 0x01
	newer := append([]byte(nil), entries["o:z"]...)
	newer[4] = payloadVersion + 1
	entries["h:bad"], entries["o:future"] = damaged, newer
	delete(entries, "o:z")
	require.NoError(t, persistSnapshot(dbName, entries, nil))

	store, err := loadFromDisk(dbName, collisionPolicyWarn)
	require.NoError(t, err)

	assert.NotContains(t, store.keys, "bad")
	assert.Contains(t, store.keys, "h", "the others loaded")
	assert.Equal(t, 1, store.quarantinedEntries)
	storage, err := kryptonkv.GetStorageObject(dbName)
	require.NoError(t, err)
	defer storage.Close()
	kept, err := storage.GetEntry("q:h:bad")
	require.NoError(t, err, "the damaged payload is kept")
	assert.Equal(t, damaged, kept, "byte for byte")
	_, err = storage.GetEntry("h:bad")
	assert.Error(t, err, "and no longer where it was")
	future, err := storage.GetEntry("o:future")
	require.NoError(t, err, "what a newer build wrote is not touched")
	assert.Equal(t, newer, future)

	// Again: nothing to set aside, and the count is what is under q:.
	again, err := loadFromDisk(dbName, collisionPolicyWarn)
	require.NoError(t, err)
	assert.Equal(t, 1, again.quarantinedEntries)
	assert.Contains(t, infoCommand(again, nil), "rdb_quarantined_entries:1")
}

func TestPersistedPayloadsAreTagged(t *testing.T) {
	dbName := "tagged"
	setupTempKryptonKv(t, dbName)
	store := NewDatastore()
	store.keys["h"] = &value{kind: typeHash, hash: map[string]string{"f": "v"}}
	require.NoError(t, saveToDisk(dbName, store))

	storage, err := kryptonkv.GetStorageObject(dbName)
	require.NoError(t, err)
	raw, err := storage.GetEntry("h:h")
	require.NoError(t, err)
	storage.Close()
	assert.True(t, strings.HasPrefix(string(raw), payloadMagic))

	loaded, err := loadFromDisk(dbName, collisionPolicyWarn)
	require.NoError(t, err)
	assert.Equal(t, "v", loaded.keys["h"].hash["f"])
}

// --- the oversized-batch fallback, end to end ---

func TestAKeyThatChangedTypeAndGainedATTLSurvivesABatchTooBigForOneTransaction(t *testing.T) {
	dbName := "big-typechange"
	setupTempKryptonKv(t, dbName)
	store := NewDatastore()
	chunk := strings.Repeat("v", 512<<10)
	for i := 0; i < 60; i++ { // 30 MB: more than one transaction
		store.keys["filler"+strconv.Itoa(i)] = &value{kind: typeString, str: chunk}
	}
	store.keys["k"] = &value{kind: typeString, str: "old"}
	require.NoError(t, saveToDisk(dbName, store))

	store.markStale(stringPrefix + "k") // what replace does when a key changes type
	store.keys["k"] = &value{kind: typeHash, hash: map[string]string{"f": "v"}, expireAt: time.Now().Add(time.Hour).UnixMilli()}
	require.NoError(t, saveToDisk(dbName, store))

	loaded, err := loadFromDisk(dbName, collisionPolicyFail) // a leftover string would be a collision, fatal here
	require.NoError(t, err)
	require.Contains(t, loaded.keys, "k")
	assert.Equal(t, typeHash, loaded.keys["k"].kind)
	assert.NotZero(t, loaded.keys["k"].expireAt)
}

// --- the umask ---

func TestParseUmask(t *testing.T) {
	for in, want := range map[string]int{"077": 0o77, "022": 0o22, "0": 0, "777": 0o777, "27": 0o27} {
		got, inherit, err := parseUmask(in)
		require.NoError(t, err, in)
		assert.False(t, inherit)
		assert.Equal(t, want, got, in)
	}
	_, inherit, err := parseUmask("inherit")
	require.NoError(t, err)
	assert.True(t, inherit)
	for _, bad := range []string{"", "89", "1000", "-1", "rw", "0o77x"} {
		_, _, err := parseUmask(bad)
		assert.Error(t, err, bad)
	}
}

func TestTheUmaskDecidesWhatFilesTheServerMakes(t *testing.T) {
	previous, err := applyUmask("022")
	require.NoError(t, err)
	t.Cleanup(func() { syscall.Umask(previous) })

	create := func() os.FileMode {
		path := filepath.Join(t.TempDir(), "f")
		f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0o666) // as Badger asks
		require.NoError(t, err)
		assert.NoError(t, f.Close())
		info, err := os.Stat(path)
		require.NoError(t, err)
		return info.Mode().Perm()
	}
	assert.Equal(t, os.FileMode(0o644), create(), "the umask most shells start with")

	_, err = applyUmask("077")
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), create(), "the default: the owner's alone")

	_, err = applyUmask("inherit")
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), create(), "inherit leaves it as it was")
}

func TestTightenPermissionsRemovesGroupAndOtherAccessBelowTheRoot(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, os.Chmod(root, 0o755))
	sub := filepath.Join(root, "db")
	require.NoError(t, os.Mkdir(sub, 0o755))
	vlog := filepath.Join(sub, "000001.vlog")
	require.NoError(t, os.WriteFile(vlog, []byte("x"), 0o644))
	require.NoError(t, os.Chmod(vlog, 0o644))
	private := filepath.Join(sub, "MANIFEST")
	require.NoError(t, os.WriteFile(private, []byte("x"), 0o600))
	outside := filepath.Join(t.TempDir(), "elsewhere")
	require.NoError(t, os.WriteFile(outside, []byte("x"), 0o644))
	require.NoError(t, os.Symlink(outside, filepath.Join(root, "link")))

	changed, err := kryptonkv.TightenPermissions(root)

	require.NoError(t, err)
	assert.Equal(t, 2, changed, "the file and its directory")
	mode := func(p string) os.FileMode {
		info, err := os.Stat(p)
		require.NoError(t, err)
		return info.Mode().Perm()
	}
	assert.Equal(t, os.FileMode(0o600), mode(vlog))
	assert.Equal(t, os.FileMode(0o700), mode(sub))
	assert.Equal(t, os.FileMode(0o600), mode(private))
	assert.Equal(t, os.FileMode(0o755), mode(root), "the root is the operator's, and has its own warning")
	assert.Equal(t, os.FileMode(0o644), mode(outside), "a link is not followed")

	again, err := kryptonkv.TightenPermissions(root)
	require.NoError(t, err)
	assert.Zero(t, again)
}

func TestTightenPermissionsOnAMissingDirectoryReportsIt(t *testing.T) {
	changed, err := kryptonkv.TightenPermissions(filepath.Join(t.TempDir(), "nope"))
	assert.Error(t, err)
	assert.Zero(t, changed)
}

// What the review saw: under the usual umask Badger's own files are world-readable;
// under the server's default they are not.
func TestDatabaseFilesAreOwnerOnlyUnderTheDefaultUmask(t *testing.T) {
	looseFiles := func(umask, dbName string) []string {
		previous, err := applyUmask(umask)
		require.NoError(t, err)
		defer syscall.Umask(previous)
		setupTempKryptonKv(t, dbName)
		store := NewDatastore()
		store.keys["k"] = &value{kind: typeString, str: strings.Repeat("v", 1<<10)}
		require.NoError(t, saveToDisk(dbName, store))

		var loose []string
		require.NoError(t, filepath.WalkDir(kryptonkv.StorePath, func(path string, d os.DirEntry, err error) error {
			require.NoError(t, err)
			info, err := d.Info()
			require.NoError(t, err)
			if path != kryptonkv.StorePath && info.Mode().Perm()&0o077 != 0 {
				loose = append(loose, filepath.Base(path)+" "+info.Mode().Perm().String())
			}
			return nil
		}))
		return loose
	}

	assert.NotEmpty(t, looseFiles("022", "umask-022"), "the control: under 022 the files are readable by others")
	assert.Empty(t, looseFiles("077", "umask-077"))
}

// --- --on-key-collision=fail writes nothing ---

// A refusal leaves the database as it found it: the damaged payload is not moved to
// q: and the losing duplicate is not purged, though both would be under warn.
func TestKeyCollisionFailLeavesTheDatabaseByteIdentical(t *testing.T) {
	dbName := "collision-fail-identical"
	setupTempKryptonKv(t, dbName)
	entries := sealedEntries(t)
	damaged := append([]byte(nil), entries["h:h"]...)
	damaged[len(damaged)-2] ^= 0x01
	entries["h:bad"] = damaged
	entries["h:l"] = append([]byte(nil), entries["h:h"]...) // "l" is a list too, and a hash outranks it: l:l loses
	require.NoError(t, persistSnapshot(dbName, entries, nil))

	read := func() map[string][]byte {
		storage, err := kryptonkv.GetStorageObject(dbName)
		require.NoError(t, err)
		defer storage.Close()
		all, err := storage.All()
		require.NoError(t, err)
		return all
	}
	before := read()

	type refused struct{}
	previous := collisionFatalf
	collisionFatalf = func(string, ...any) { panic(refused{}) }
	t.Cleanup(func() { collisionFatalf = previous })
	require.Panics(t, func() { _, _ = loadFromDisk(dbName, collisionPolicyFail) }, "the collision is fatal")

	assert.Equal(t, before, read(), "the refusal wrote nothing")
	assert.NotContains(t, read(), "q:h:bad")

	collisionFatalf = previous
	store, err := loadFromDisk(dbName, collisionPolicyWarn)
	require.NoError(t, err)
	assert.Equal(t, 1, store.quarantinedEntries, "under warn the same database is cleaned up")
	assert.Contains(t, read(), "q:h:bad")
	assert.Contains(t, read(), "h:l")
	assert.NotContains(t, read(), "l:l", "the loser is purged")
}

// --- the TTL of a value that could not be read is not an orphan ---

func TestTheTTLOfAValueThatCouldNotBeReadIsNotAnOrphan(t *testing.T) {
	entries := sealedEntries(t)
	entries["h:crc"] = append([]byte(nil), entries["h:h"]...)
	entries["h:crc"][len(entries["h:crc"])-2] ^= 0x01 // damaged
	entries["o:newer"] = append([]byte(nil), entries["o:z"]...)
	entries["o:newer"][4] = payloadVersion + 1 // written by a newer build
	entries["q:l:back"] = []byte("set aside by an earlier start")
	for _, name := range []string{"crc", "newer", "back", "gone"} {
		entries["e:"+name] = []byte("9999999999999")
	}
	entries["e:h"] = []byte("9999999999999") // a value that did load

	res := reconcileDetailed(entries)

	assert.Equal(t, []string{"e:gone"}, res.orphanedExpiry, "only the one with no value anywhere is an orphan")
	assert.Equal(t, int64(9999999999999), res.store.keys["h"].expireAt, "and a loaded value still takes its TTL")
}

// Against a real database, over the restarts the damage goes through: a TTL stays
// through the start that sets the value aside and the one after it.
func TestADamagedValueKeepsItsTTLOnDiskThroughQuarantine(t *testing.T) {
	dbName := "damaged-ttl"
	setupTempKryptonKv(t, dbName)
	entries := sealedEntries(t)
	damaged := append([]byte(nil), entries["h:h"]...)
	damaged[len(damaged)-2] ^= 0x01
	entries["h:bad"], entries["e:bad"] = damaged, []byte("9999999999999")
	newer := append([]byte(nil), entries["o:z"]...)
	newer[4] = payloadVersion + 1
	entries["o:future"], entries["e:future"] = newer, []byte("9999999999998")
	require.NoError(t, persistSnapshot(dbName, entries, nil))

	for start := 1; start <= 2; start++ {
		_, err := loadFromDisk(dbName, collisionPolicyWarn)
		require.NoError(t, err, "start %d", start)
		storage, err := kryptonkv.GetStorageObject(dbName)
		require.NoError(t, err)
		for name, want := range map[string]string{"e:bad": "9999999999999", "e:future": "9999999999998"} {
			got, err := storage.GetEntry(name)
			require.NoError(t, err, "%s after start %d", name, start)
			assert.Equal(t, want, string(got))
		}
		storage.Close()
	}
}

// --store-path as a symbolic link to the real directory: the walk did not follow the link at
// its root, so it looked at one entry, the link, and tightened nothing.
func TestTightenPermissionsFollowsASymbolicLinkAtItsRoot(t *testing.T) {
	realPath := t.TempDir()
	vlog := filepath.Join(realPath, "000001.vlog")
	require.NoError(t, os.WriteFile(vlog, []byte("x"), 0o644))
	require.NoError(t, os.Chmod(vlog, 0o644))
	link := filepath.Join(t.TempDir(), "store")
	require.NoError(t, os.Symlink(realPath, link))

	changed, err := kryptonkv.TightenPermissions(link)

	require.NoError(t, err)
	assert.Equal(t, 1, changed, "it was 0 through the link")
	info, err := os.Stat(vlog)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())

	dangling := filepath.Join(t.TempDir(), "dangling")
	require.NoError(t, os.Symlink(filepath.Join(realPath, "nowhere"), dangling))
	_, err = kryptonkv.TightenPermissions(dangling)
	assert.Error(t, err, "a link that leads nowhere is reported, not passed over")
}

// The TTL kept for a value that could not be read is that value's. A new key of the same name
// inherited it at the next load and expired at the old deadline, at once if it had passed.
func TestANewKeyDoesNotInheritTheTTLKeptForAnUnreadableValueOfItsName(t *testing.T) {
	dbName := "kept-ttl-not-inherited"
	setupTempKryptonKv(t, dbName)
	entries := sealedEntries(t)
	damaged := append([]byte(nil), entries["h:h"]...)
	damaged[len(damaged)-2] ^= 0x01
	newer := append([]byte(nil), entries["o:z"]...)
	newer[4] = payloadVersion + 1
	entries["h:bad"], entries["e:bad"] = damaged, []byte("1000") // long past
	entries["o:future"], entries["e:future"] = newer, []byte("1000")
	entries["h:viahset"], entries["e:viahset"] = append([]byte(nil), damaged...), []byte("1000")
	require.NoError(t, persistSnapshot(dbName, entries, nil))

	store, err := loadFromDisk(dbName, collisionPolicyWarn)
	require.NoError(t, err)
	require.Contains(t, store.keptTTL, "bad", "the TTL was kept, with the value it belongs to")

	require.Equal(t, okReply, runCmd(store, "SET", "bad", "fresh"))
	require.Equal(t, integer(1), runCmd(store, "HSET", "viahset", "f", "v")) // createEmpty
	require.Equal(t, okReply, runCmd(store, "SET", "future", "fresh"))
	require.NoError(t, saveToDisk(dbName, store))

	again, err := loadFromDisk(dbName, collisionPolicyWarn)
	require.NoError(t, err)
	for _, name := range []string{"bad", "viahset", "future"} {
		require.Contains(t, again.keys, name, "%s was not expired by a deadline that was never its own", name)
		assert.Zero(t, again.keys[name].expireAt, name)
	}
	storage, err := kryptonkv.GetStorageObject(dbName)
	require.NoError(t, err)
	defer storage.Close()
	for _, name := range []string{"e:bad", "e:viahset", "e:future"} {
		_, err := storage.GetEntry(name)
		assert.Error(t, err, "%s is gone from disk", name)
	}
}

// ...and a TTL set on the new value is written, not dropped with the old one's.
func TestATTLSetOnANewKeyOverAKeptOneIsWritten(t *testing.T) {
	dbName := "kept-ttl-replaced"
	setupTempKryptonKv(t, dbName)
	entries := sealedEntries(t)
	damaged := append([]byte(nil), entries["h:h"]...)
	damaged[len(damaged)-2] ^= 0x01
	entries["h:bad"], entries["e:bad"] = damaged, []byte("1000")
	require.NoError(t, persistSnapshot(dbName, entries, nil))
	store, err := loadFromDisk(dbName, collisionPolicyWarn)
	require.NoError(t, err)

	require.Equal(t, okReply, runCmd(store, "SET", "bad", "fresh", "EX", "3600"))
	require.NoError(t, saveToDisk(dbName, store))

	again, err := loadFromDisk(dbName, collisionPolicyWarn)
	require.NoError(t, err)
	require.Contains(t, again.keys, "bad")
	assert.Greater(t, again.keys["bad"].expireAt, time.Now().UnixMilli(), "the new deadline, an hour out")
}

// A TTL that did not parse is set aside as "q:e:<name>". It was read as the quarantined value of
// <name>, so a later valid TTL for a name with no value was kept instead of purged.
func TestAQuarantinedTTLDoesNotMakeItsNameLookUnreadable(t *testing.T) {
	dbName := "quarantined-ttl"
	setupTempKryptonKv(t, dbName)
	entries := sealedEntries(t)
	entries["q:e:foo"] = []byte("not a number")
	entries["e:foo"] = []byte("1000") // a TTL with no value at all
	entries["q:h:real"] = []byte("a value set aside")
	entries["e:real"] = []byte("1000") // the TTL of a value that is set aside: kept, as before
	require.NoError(t, persistSnapshot(dbName, entries, nil))

	store, err := loadFromDisk(dbName, collisionPolicyWarn)
	require.NoError(t, err)

	assert.NotContains(t, store.keptTTL, "foo", "there is no value of that name, only a damaged TTL")
	assert.Contains(t, store.keptTTL, "real", "a quarantined value still keeps its TTL")
	storage, err := kryptonkv.GetStorageObject(dbName)
	require.NoError(t, err)
	defer storage.Close()
	_, err = storage.GetEntry("e:foo")
	assert.Error(t, err, "purged, not left on disk")
	_, err = storage.GetEntry("e:real")
	assert.NoError(t, err)
}

// --- strings and TTLs carry the header too ---

// Values that are any bytes: the binary ones, one that begins with a NUL, and ones that begin
// with the magic (or part of it), which a reader must not take for a header it did not write.
var awkwardStrings = []string{
	"plain", "", "smallvalue_unique_12345", "\x00", "\x00abc", "\x00CK", "\x00CKV", "\x00CKV\x01junk",
	payloadMagic + "\x01\x00\x00\x00\x00body", "\xff\xfe\x00binary",
}

func stringEntries(t *testing.T, tagged bool, withTTL bool) map[string][]byte {
	t.Helper()
	store := NewDatastore()
	for i, s := range awkwardStrings {
		v := &value{kind: typeString, str: s}
		if withTTL {
			v.expireAt = 4_000_000_000_000 + int64(i)
		}
		store.keys["k"+strconv.Itoa(i)] = v
	}
	return encodeSavedAs(collectSave(store, false), tagged)
}

func TestStringsAndTTLsRoundTripWhetherOrNotTheWriteIsTagged(t *testing.T) {
	for _, tagged := range []bool{true, false} {
		entries := stringEntries(t, tagged, true)
		res := reconcileDetailed(entries)
		assert.Empty(t, res.damaged, "tagged=%v", tagged)
		assert.Empty(t, res.skipped, "tagged=%v", tagged)
		for i, want := range awkwardStrings {
			v, ok := res.store.keys["k"+strconv.Itoa(i)]
			require.True(t, ok, "tagged=%v %q", tagged, want)
			assert.Equal(t, want, v.str, "tagged=%v", tagged)
			assert.Equal(t, 4_000_000_000_000+int64(i), v.expireAt, "tagged=%v", tagged)
		}
	}
}

func TestEveryStringAndTTLOnDiskIsSealedAndABareOneIsNotUnlessItWouldBeTakenForASealedOne(t *testing.T) {
	for i, s := range awkwardStrings {
		tagged := stringEntries(t, true, true)
		assert.True(t, strings.HasPrefix(string(tagged["s:k"+strconv.Itoa(i)]), payloadMagic), "%q", s)
		assert.True(t, strings.HasPrefix(string(tagged["e:k"+strconv.Itoa(i)]), payloadMagic))

		bare := stringEntries(t, false, true) // a replication snapshot
		raw := bare["s:k"+strconv.Itoa(i)]
		if strings.HasPrefix(s, payloadMagic) {
			assert.True(t, strings.HasPrefix(string(raw), payloadMagic), "sealed, or it would be read as a header: %q", s)
		} else {
			assert.Equal(t, s, string(raw), "an older build can read it as it is")
		}
		assert.Equal(t, strconv.FormatInt(4_000_000_000_000+int64(i), 10), string(bare["e:k"+strconv.Itoa(i)]))
	}
}

// A bit flipped in a stored string or TTL used to load as a different
// value, or a permanent key; now it is damaged, and set aside with its TTL kept.
func TestAFlippedBitInAStringOrATTLIsDamagedNotLoaded(t *testing.T) {
	entries := stringEntries(t, true, true)
	good := reconcileDetailed(entries)
	require.Empty(t, good.damaged)

	flip := func(key string, at int) map[string][]byte {
		out := make(map[string][]byte, len(entries))
		for k, v := range entries {
			out[k] = v
		}
		b := append([]byte(nil), entries[key]...)
		b[at] ^= 0x01
		out[key] = b
		return out
	}

	// a digit of the value: smallvalue_unique_12345 -> smallvalue_unique_02345
	value := entries["s:k2"]
	res := reconcileDetailed(flip("s:k2", len(value)-5))
	assert.Equal(t, []string{"s:k2"}, res.damaged)
	assert.NotContains(t, res.store.keys, "k2", "not loaded as a different string")
	assert.Contains(t, res.store.keptTTL, "k2", "its TTL is not an orphan, it is kept for the value")
	assert.Contains(t, res.store.keys, "k1", "the others loaded")

	// a bit of the stored checksum
	res = reconcileDetailed(flip("s:k2", payloadHeaderLen-1))
	assert.Equal(t, []string{"s:k2"}, res.damaged)

	// a digit of the TTL: about an hour became 4,000,003,511,561 ms, which is permanent
	ttl := entries["e:k2"]
	res = reconcileDetailed(flip("e:k2", len(ttl)-1))
	assert.Equal(t, []string{"e:k2", "s:k2"}, res.damaged, "the TTL, and the value it belongs to")
	assert.NotContains(t, res.store.keys, "k2", "a value whose TTL is unknown is not loaded: with none it would never expire")
	assert.Equal(t, []string{"s:k2"}, res.ttlHeld)
	assert.Contains(t, res.store.keys, "k1", "the others loaded")
}

func TestAStringOrTTLFromBeforeTheHeaderStillLoads(t *testing.T) {
	res := reconcileDetailed(map[string][]byte{
		"s:old":   []byte("smallvalue_unique_12345"),
		"s:nul":   []byte("\x00not-the-magic"),
		"e:old":   []byte("4000000000000"),
		"s:empty": {},
	})
	assert.Empty(t, res.damaged)
	assert.Equal(t, "smallvalue_unique_12345", res.store.keys["old"].str)
	assert.Equal(t, "\x00not-the-magic", res.store.keys["nul"].str)
	assert.Equal(t, int64(4000000000000), res.store.keys["old"].expireAt)
	assert.Equal(t, "", res.store.keys["empty"].str)
}

func TestAStringOrTTLFromANewerVersionIsLeftAloneNotSetAside(t *testing.T) {
	entries := stringEntries(t, true, true)
	entries["s:k0"] = append([]byte(nil), entries["s:k0"]...)
	entries["s:k0"][4] = payloadVersion + 1
	entries["e:k1"] = append([]byte(nil), entries["e:k1"]...)
	entries["e:k1"][4] = payloadVersion + 1

	res := reconcileDetailed(entries)

	assert.Equal(t, []string{"e:k1", "s:k0", "s:k1"}, res.tooNew, "s:k1 read fine, but its TTL is from a newer build, so it is held with it")
	assert.Empty(t, res.damaged, "not damaged, so not moved")
}

// Against a real database: a bit flipped in what a save wrote is set aside at the next load, with a
// count, and the string is not served changed.
func TestLoadSetsAsideAStringWhoseStoredBytesChanged(t *testing.T) {
	dbName := "load-flipped-string"
	setupTempKryptonKv(t, dbName)
	store := NewDatastore()
	store.keys["s"] = &value{kind: typeString, str: "smallvalue_unique_12345", expireAt: 4_000_000_000_000}
	store.keys["t"] = &value{kind: typeString, str: "untouched"}
	require.NoError(t, saveToDisk(dbName, store))

	storage, err := kryptonkv.GetStorageObject(dbName)
	require.NoError(t, err)
	raw, err := storage.GetEntry("s:s")
	require.NoError(t, err)
	flipped := append([]byte(nil), raw...)
	flipped[len(flipped)-5] ^= 0x01
	require.NoError(t, storage.InsertEntry("s:s", flipped))
	storage.Close()

	loaded, err := loadFromDisk(dbName, collisionPolicyWarn)
	require.NoError(t, err)

	assert.NotContains(t, loaded.keys, "s", "not served as smallvalue_unique_02345")
	assert.Equal(t, "untouched", loaded.keys["t"].str)
	assert.Equal(t, 1, loaded.quarantinedEntries)
	assert.Contains(t, infoCommand(loaded, nil), "rdb_quarantined_entries:1")
	storage, err = kryptonkv.GetStorageObject(dbName)
	require.NoError(t, err)
	defer storage.Close()
	kept, err := storage.GetEntry("q:s:s")
	require.NoError(t, err, "set aside byte for byte")
	assert.Equal(t, flipped, kept)
}

func TestStringsAndTTLsOnDiskAreSealedAndLoad(t *testing.T) {
	dbName := "string-tagged"
	setupTempKryptonKv(t, dbName)
	store := NewDatastore()
	store.keys["s"] = &value{kind: typeString, str: "v", expireAt: 4_000_000_000_000}
	require.NoError(t, saveToDisk(dbName, store))

	storage, err := kryptonkv.GetStorageObject(dbName)
	require.NoError(t, err)
	str, err := storage.GetEntry("s:s")
	require.NoError(t, err)
	ttl, err := storage.GetEntry("e:s")
	require.NoError(t, err)
	storage.Close()
	assert.True(t, strings.HasPrefix(string(str), payloadMagic))
	assert.True(t, strings.HasPrefix(string(ttl), payloadMagic))

	loaded, err := loadFromDisk(dbName, collisionPolicyWarn)
	require.NoError(t, err)
	assert.Equal(t, "v", loaded.keys["s"].str)
	assert.Equal(t, int64(4_000_000_000_000), loaded.keys["s"].expireAt)
}

// A replica takes a snapshot whose strings are bare, whatever they begin with.
func TestAReplicaLoadsSnapshotStringsThatBeginWithTheMagic(t *testing.T) {
	store := NewDatastore()
	for i, s := range awkwardStrings {
		store.keys["k"+strconv.Itoa(i)] = &value{kind: typeString, str: s}
	}
	keys, _ := prepareReplLoad(encodeSaved(collectSave(store, false)))
	for i, want := range awkwardStrings {
		require.Contains(t, keys, "k"+strconv.Itoa(i), "%q", want)
		assert.Equal(t, want, keys["k"+strconv.Itoa(i)].str)
	}
}

func TestSealStringMakesTheSameBytesAsSealPayloadInOneCopy(t *testing.T) {
	for _, s := range awkwardStrings {
		assert.Equal(t, sealPayload([]byte(s)), sealString(s, true), "%q", s)
	}
	big := strings.Repeat("x", 8<<20)
	var out []byte
	allocs := testing.AllocsPerRun(3, func() { out = sealString(big, true) })
	assert.LessOrEqual(t, allocs, 1.0, "one buffer, not a copy of the string and then a sealed copy of that")
	assert.Equal(t, len(big)+payloadHeaderLen, len(out))
}

// --- what a bit flipped in a stored table does to a load, with and without --verify-tables-on-open ---
//
// TestLoadDetection saves a database through the server's own save, flips one bit in a table (.sst) of a
// copy of it, and loads the copy with loadFromDisk in a child process (a crash inside Badger ends the
// process, and is itself an outcome). Outcomes, from what loaded against what was saved:
//
//	clean          every key, value and TTL as saved, nothing set aside
//	detected       the open or the load failed, or entries were set aside and everything else is as saved
//	silent_wrong   a value, a TTL or a key name differs, or a key is missing, with nothing set aside for it
//	crash          the child died, or did not finish in 2 minutes
//
// "keyname" flips are aimed at the bytes after "s:k" of a plain table, where the key names are. It is slow, so
// it runs only with KRYPTONKV_LOAD_DETECTION=1:
//
//	KRYPTONKV_LOAD_DETECTION=1 go test ./cmd/kryptonkv-server -run TestLoadDetection -v -timeout 30m

const ldDB = "load-detect"

func ldExpected() map[string]*value {
	want := map[string]*value{}
	for i := 0; i < 2000; i++ {
		v := &value{kind: typeString, str: fmt.Sprintf("smallvalue_unique_%05d", i)}
		if i%2 == 0 {
			v.expireAt = 4_000_000_000_000 + int64(i)
		}
		want[fmt.Sprintf("k%04d", i)] = v
	}
	for i := 0; i < 200; i++ {
		want[fmt.Sprintf("h%03d", i)] = &value{kind: typeHash, hash: map[string]string{"f": fmt.Sprintf("v%d", i), "g": "x"}}
	}
	return want
}

func ldChild(dir string, verify bool) {
	kryptonkv.StorePath = filepath.Join(dir, "store") + "/"
	kryptonkv.KeyPath = filepath.Join(dir, "private")
	kryptonkv.Startup()
	kryptonkv.SetVerifyTablesOnOpen(verify)
	store, err := loadFromDisk(ldDB, collisionPolicyWarn)
	if err != nil {
		fmt.Printf("RESULT:detected:load error: %.150s\n", err)
		return
	}
	want := ldExpected()
	wrong, missing, extra := 0, 0, 0
	var firstWrong string
	for k, w := range want {
		g, ok := store.keys[k]
		switch {
		case !ok:
			missing++
		case g.kind != w.kind || g.str != w.str || !reflect.DeepEqual(g.hash, w.hash) || g.expireAt != w.expireAt:
			wrong++
			if firstWrong == "" || k < firstWrong[:5] {
				firstWrong = fmt.Sprintf("%s: loaded %q ttl %d, saved %q ttl %d", k, g.str, g.expireAt, w.str, w.expireAt)
			}
		}
	}
	for k := range store.keys {
		if _, ok := want[k]; !ok {
			extra++
		}
	}
	q := store.quarantinedEntries
	switch {
	case wrong+missing+extra == 0 && q == 0:
		fmt.Println("RESULT:clean")
	case extra == 0 && wrong+missing <= q:
		fmt.Printf("RESULT:detected:set aside %d, wrong %d, missing %d\n", q, wrong, missing)
	default:
		fmt.Printf("RESULT:silent_wrong:wrong %d, missing %d, extra %d, set aside %d; first wrong %s\n", wrong, missing, extra, q, firstWrong)
	}
}

func TestLoadDetection(t *testing.T) {
	if os.Getenv("KRYPTONKV_LOAD_DETECTION") != "1" {
		t.Skip("set KRYPTONKV_LOAD_DETECTION=1 to run (slow)")
	}
	if d := os.Getenv("LD_TRIAL_DIR"); d != "" { // child process
		ldChild(d, os.Getenv("LD_TRIAL_VERIFY") == "1")
		return
	}

	type cell struct{ target, enc, verify string }
	counts := map[cell]map[string]int{}
	var examples []string
	const flips = 40
	for _, secure := range []bool{false, true} {
		root := initTempKryptonKv(t)
		require.NoError(t, kryptonkv.CreateDatabase(ldDB, secure))
		store := NewDatastore()
		store.keys = ldExpected()
		require.NoError(t, saveToDisk(ldDB, store))
		kryptonkv.GetConnectionPool().CloseAll()

		pristine := t.TempDir()
		require.NoError(t, exec.Command("cp", "-R", root+"/.", pristine).Run())
		var sst string
		require.NoError(t, filepath.Walk(filepath.Join(root, "store"), func(p string, info os.FileInfo, err error) error {
			if err == nil && filepath.Ext(p) == ".sst" && strings.Contains(p, ldDB) {
				sst = p
			}
			return nil
		}))
		require.NotEmpty(t, sst, "no table of the saved database")
		rel, _ := filepath.Rel(root, sst)
		data, err := os.ReadFile(sst)
		require.NoError(t, err)

		targets := []string{"random"}
		if !secure {
			targets = append(targets, "keyname")
		}
		for _, target := range targets {
			var offsets []int
			if target == "keyname" {
				for i := 0; i+7 <= len(data); i++ {
					if string(data[i:i+3]) == "s:k" {
						offsets = append(offsets, i+4+(len(offsets)%3)) // a digit of the name
					}
				}
				require.NotEmpty(t, offsets, "no key name found in the table")
			}
			rng := randv2.New(randv2.NewPCG(31, uint64(len(target))))
			for flip := 0; flip < flips; flip++ {
				var off int
				if target == "keyname" {
					off = offsets[rng.IntN(len(offsets))]
				} else {
					off = rng.IntN(len(data))
				}
				bit := byte(1 << rng.IntN(8))
				for _, verify := range []bool{false, true} {
					// In place, then put back: the catalog holds the database's absolute path, so a copy
					// elsewhere would be ignored and the original loaded.
					copyRoot := root
					require.NoError(t, os.RemoveAll(filepath.Join(root, "store")))
					require.NoError(t, os.RemoveAll(filepath.Join(root, "private")))
					require.NoError(t, exec.Command("cp", "-R", pristine+"/.", root).Run())
					p := filepath.Join(copyRoot, rel)
					d := append([]byte(nil), data...)
					d[off] ^= bit
					require.NoError(t, os.WriteFile(p, d, 0o600))

					ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
					cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestLoadDetection$")
					v := "0"
					if verify {
						v = "1"
					}
					cmd.Env = append(os.Environ(), "LD_TRIAL_DIR="+copyRoot, "LD_TRIAL_VERIFY="+v)
					out, _ := cmd.CombinedOutput()
					timedOut := ctx.Err() != nil
					cancel()

					outcome, detail := "crash", ""
					if timedOut {
						detail = "no result in 2 minutes"
					} else if i := strings.Index(string(out), "RESULT:"); i >= 0 {
						line := strings.SplitN(string(out)[i+len("RESULT:"):], "\n", 2)[0]
						parts := strings.SplitN(line, ":", 2)
						outcome = parts[0]
						if len(parts) > 1 {
							detail = parts[1]
						}
					} else if i := strings.Index(string(out), "panic:"); i >= 0 {
						detail = strings.SplitN(string(out)[i:], "\n", 2)[0]
					}
					c := cell{target, map[bool]string{false: "plain", true: "encrypted"}[secure], map[bool]string{false: "off", true: "on"}[verify]}
					if counts[c] == nil {
						counts[c] = map[string]int{}
					}
					counts[c][outcome]++
					if (outcome == "silent_wrong" || outcome == "crash") && len(examples) < 40 {
						examples = append(examples, fmt.Sprintf("%s %s verify=%s flip#%d: %s %.260s", c.target, c.enc, c.verify, flip, outcome, detail))
					}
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
		if a.target != b.target {
			return a.target < b.target
		}
		if a.enc != b.enc {
			return a.enc < b.enc
		}
		return a.verify < b.verify
	})
	t.Logf("%d single-bit flips per row, loaded through loadFromDisk", flips)
	for _, c := range cells {
		m := counts[c]
		t.Logf("%-8s %-9s verify=%-3s clean=%-3d detected=%-3d silent_wrong=%-3d crash=%d", c.target, c.enc, c.verify, m["clean"], m["detected"], m["silent_wrong"], m["crash"])
	}
	for _, e := range examples {
		t.Logf("example: %s", e)
	}
}

// --- a value the value log cannot give back is reported, not dropped ---

// ldVlogDB saves a string and a hash over Badger's 1 MiB value threshold (so they live in the value
// log), each with a TTL, and a small string, and returns the value-log file of the database.
func ldVlogDB(t *testing.T, dbName string) (vlog string) {
	t.Helper()
	root := initTempKryptonKv(t)
	require.NoError(t, kryptonkv.CreateDatabase(dbName, false))
	store := NewDatastore()
	store.keys["big"] = &value{kind: typeString, str: strings.Repeat("x", 2<<20), expireAt: 4_000_000_000_000}
	h := map[string]string{}
	for i := 0; i < 40; i++ {
		h[fmt.Sprintf("f%02d", i)] = strings.Repeat(strconv.Itoa(i%10), 60<<10)
	}
	store.keys["bighash"] = &value{kind: typeHash, hash: h, expireAt: 4_000_000_000_001}
	store.keys["small"] = &value{kind: typeString, str: "small"}
	require.NoError(t, saveToDisk(dbName, store))
	kryptonkv.GetConnectionPool().CloseAll()
	require.NoError(t, filepath.Walk(filepath.Join(root, "store"), func(p string, info os.FileInfo, err error) error {
		if err == nil && filepath.Ext(p) == ".vlog" && strings.Contains(p, dbName) && info.Size() > 1<<20 {
			vlog = p
		}
		return nil
	}))
	require.NotEmpty(t, vlog, "the large values should be in a value-log file")
	return vlog
}

func TestLoadReportsValuesTheValueLogCannotGiveAndKeepsTheirTTLs(t *testing.T) {
	dbName := "load-unreadable"
	vlog := ldVlogDB(t, dbName)
	require.NoError(t, os.Truncate(vlog, 64<<10)) // the large values are cut off

	loaded, err := loadFromDisk(dbName, collisionPolicyWarn)
	require.NoError(t, err, "the rest loads, as it does when a payload is damaged")

	assert.NotContains(t, loaded.keys, "big")
	assert.NotContains(t, loaded.keys, "bighash")
	assert.Equal(t, "small", loaded.keys["small"].str)
	assert.Equal(t, 2, loaded.unreadableEntries)
	assert.Equal(t, 0, loaded.quarantinedEntries, "nothing was moved: there were no bytes to move")
	assert.Contains(t, infoCommand(loaded, nil), "rdb_unreadable_entries:2")
	assert.Contains(t, loaded.keptTTL, "big", "the TTL is the TTL of a value that is still on disk")
	assert.Contains(t, loaded.keptTTL, "bighash")

	storage, err := kryptonkv.GetStorageObject(dbName)
	require.NoError(t, err)
	defer storage.Close()
	for _, k := range []string{"e:big", "e:bighash", "s:big", "h:bighash"} {
		_, err := storage.GetEntry(k)
		assert.NoError(t, err, "%s is left where it is, not purged", k)
	}

	// And at the next start, since they are still there.
	again, err := loadFromDisk(dbName, collisionPolicyWarn)
	require.NoError(t, err)
	assert.Equal(t, 2, again.unreadableEntries)
}

// A bit flipped inside a value in the last value-log file does not reach the payload checksum: Badger,
// replaying the log as it opens, finds the entry's own checksum wrong and cuts the log there, so the
// value, and every value after it in that file, is unreadable (ErrEOF). They are reported the same way.
func TestAFlippedBitInAValueLogValueMakesItAndWhatFollowsUnreadable(t *testing.T) {
	dbName := "load-vlog-flip"
	vlog := ldVlogDB(t, dbName)
	data, err := os.ReadFile(vlog)
	require.NoError(t, err)
	data[1<<20] ^= 0x01 // inside the first large value
	require.NoError(t, os.WriteFile(vlog, data, 0o600))

	loaded, err := loadFromDisk(dbName, collisionPolicyWarn)
	require.NoError(t, err)

	assert.Equal(t, "small", loaded.keys["small"].str, "what is not in the value log loads")
	assert.Len(t, loaded.keys, 1)
	assert.Equal(t, 2, loaded.unreadableEntries, "the flipped value and the one after it, which the cut took too")
	assert.Equal(t, 0, loaded.quarantinedEntries)
	assert.Contains(t, loaded.keptTTL, "big")
	assert.Contains(t, loaded.keptTTL, "bighash")
}

func TestAHealthyDatabaseHasNoUnreadableEntries(t *testing.T) {
	dbName := "load-vlog-healthy"
	ldVlogDB(t, dbName)

	loaded, err := loadFromDisk(dbName, collisionPolicyWarn)
	require.NoError(t, err)

	assert.Equal(t, 0, loaded.unreadableEntries)
	assert.Equal(t, 2<<20, len(loaded.keys["big"].str))
	assert.Len(t, loaded.keys["bighash"].hash, 40)
	assert.Contains(t, infoCommand(loaded, nil), "rdb_unreadable_entries:0")
}

// A value made under the name of one the database could not give back replaces it on disk, as it
// replaces a kept TTL, so that it is not reported at every start forever.
func TestAValueMadeUnderTheNameOfAnUnreadableOneClearsItFromDisk(t *testing.T) {
	dbName := "load-unreadable-replaced"
	vlog := ldVlogDB(t, dbName)
	require.NoError(t, os.Truncate(vlog, 64<<10))

	loaded, err := loadFromDisk(dbName, collisionPolicyWarn)
	require.NoError(t, err)
	require.Equal(t, 2, loaded.unreadableEntries)

	loaded.replace("big", &value{kind: typeString, str: "new"})            // the same type: written over
	loaded.replace("bighash", &value{kind: typeList, list: []string{"a"}}) // another type: the old one removed
	require.NoError(t, saveToDisk(dbName, loaded))

	again, err := loadFromDisk(dbName, collisionPolicyWarn)
	require.NoError(t, err)
	assert.Equal(t, 0, again.unreadableEntries, "nothing left to report")
	assert.Equal(t, "new", again.keys["big"].str)
	assert.Equal(t, []string{"a"}, again.keys["bighash"].list)
	assert.Zero(t, again.keys["big"].expireAt, "and the TTL of the old value did not come back onto the new one")
	assert.Zero(t, again.keys["bighash"].expireAt)
}

// --- a value whose TTL cannot be read is not loaded without one ---

// A damaged TTL used to leave the key loaded with none and the damaged entry moved aside, so a
// session that should have expired came back for good.
func TestAValueWithADamagedTTLIsNotLoadedPermanent(t *testing.T) {
	entries := stringEntries(t, true, true)
	for _, name := range []string{"k1", "k3"} {
		bad := append([]byte(nil), entries["e:"+name]...)
		bad[len(bad)-1] ^= 0x01
		entries["e:"+name] = bad
	}

	res := reconcileDetailed(entries)

	assert.NotContains(t, res.store.keys, "k1")
	assert.NotContains(t, res.store.keys, "k3")
	assert.Contains(t, res.store.keys, "k2", "a key whose TTL is fine loads, TTL and all")
	assert.Equal(t, int64(4_000_000_000_002), res.store.keys["k2"].expireAt)
	assert.Equal(t, []string{"e:k1", "e:k3", "s:k1", "s:k3"}, res.damaged, "all of it is moved aside together")
	assert.Equal(t, []string{"s:k1", "s:k3"}, res.ttlHeld)
	assert.Empty(t, res.tooNew)
}

func TestAValueWithATTLFromANewerVersionIsHeldNotLoadedPermanent(t *testing.T) {
	entries := stringEntries(t, true, true)
	entries["e:k1"] = append([]byte(nil), entries["e:k1"]...)
	entries["e:k1"][4] = payloadVersion + 1

	res := reconcileDetailed(entries)

	assert.NotContains(t, res.store.keys, "k1", "not loaded without the TTL a newer build wrote")
	assert.Equal(t, []string{"e:k1", "s:k1"}, res.tooNew, "both are left exactly as they are")
	assert.Empty(t, res.damaged, "so neither is moved")
	assert.Equal(t, []string{"s:k1"}, res.ttlHeld)
}

// Every type is held, not only strings; and a name that has two types (a collision) is held whole.
func TestEveryTypeWithAnUnusableTTLIsHeld(t *testing.T) {
	entries := sealedEntries(t)
	entries["e:h"] = []byte("soon")
	entries["e:s"] = []byte("soon")
	entries["e:l"] = []byte("soon")
	entries["e:z"] = []byte("soon")
	entries["s:h"] = sealString("loser", true) // a collision on the name "h"

	res := reconcileDetailed(entries)

	for _, name := range []string{"h", "s", "l", "z"} {
		assert.NotContains(t, res.store.keys, name)
	}
	assert.ElementsMatch(t, []string{"h:h", "s:h", "z:s", "l:l", "o:z"}, res.ttlHeld)
	assert.Empty(t, res.losers, "nothing is loaded, so nothing loses")
}

// The TTL entry stays on disk, and a value written under the name afterwards must not be held
// back by it at the next start: the first write drops it, as for a kept TTL.
func TestAWriteUnderAHeldNameDropsItsUnusableTTL(t *testing.T) {
	entries := stringEntries(t, true, true)
	entries["e:k1"] = append([]byte(nil), entries["e:k1"]...)
	entries["e:k1"][4] = payloadVersion + 1
	res := reconcileDetailed(entries)
	require.NotContains(t, res.store.keys, "k1")
	store := res.store
	require.Contains(t, store.keptTTL, "k1")

	store.claimName("k1")

	assert.Contains(t, store.stale, "e:k1", "the next save removes the TTL nothing can read")
	assert.Contains(t, store.stale, "s:k1", "and the held value, which a write of another type would otherwise bring back")
}

// An unusable TTL with no value (an orphan) is also kept, for the same reason.
func TestAWriteUnderANameWithOnlyAnUnusableTTLDropsIt(t *testing.T) {
	res := reconcileDetailed(map[string][]byte{"e:gone": []byte("soon")})
	require.Contains(t, res.store.keptTTL, "gone")
	res.store.claimName("gone")
	assert.Contains(t, res.store.stale, "e:gone")
}

// Against a real database: the expired session does not come back at the start, and not at the
// next start either, with the bytes of both kept under "q:".
func TestLoadDoesNotServeAnExpiredKeyWhoseTTLWasDamaged(t *testing.T) {
	dbName := "load-damaged-ttl"
	setupTempKryptonKv(t, dbName)
	store := NewDatastore()
	store.keys["session"] = &value{kind: typeString, str: "tok", expireAt: time.Now().Add(-time.Hour).UnixMilli()}
	store.keys["other"] = &value{kind: typeString, str: "fine"}
	require.NoError(t, saveToDisk(dbName, store))

	storage, err := kryptonkv.GetStorageObject(dbName)
	require.NoError(t, err)
	rawTTL, err := storage.GetEntry("e:session")
	require.NoError(t, err)
	rawValue, err := storage.GetEntry("s:session")
	require.NoError(t, err)
	flipped := append([]byte(nil), rawTTL...)
	flipped[len(flipped)-1] ^= 0x01
	require.NoError(t, storage.InsertEntry("e:session", flipped))
	storage.Close()

	for start := 1; start <= 2; start++ {
		loaded, err := loadFromDisk(dbName, collisionPolicyWarn)
		require.NoError(t, err)
		assert.NotContains(t, loaded.keys, "session", "start %d: not served, permanent", start)
		assert.Equal(t, "fine", loaded.keys["other"].str, "start %d", start)
		assert.Equal(t, 2, loaded.quarantinedEntries, "start %d: the TTL entry and the value, moved at the first and counted at the second", start)
	}

	storage, err = kryptonkv.GetStorageObject(dbName)
	require.NoError(t, err)
	defer storage.Close()
	keptValue, err := storage.GetEntry("q:s:session")
	require.NoError(t, err, "the value is set aside byte for byte")
	assert.Equal(t, rawValue, keptValue)
	keptTTL, err := storage.GetEntry("q:e:session")
	require.NoError(t, err, "and so is the damaged TTL")
	assert.Equal(t, flipped, keptTTL)
	_, err = storage.GetEntry("s:session")
	assert.Error(t, err, "nothing is left under the original name to load later without its TTL")
}

// --- the load does not apply --maxmemory, and says so ---

func TestALoadOverMaxmemoryIsLoadedWholeAndSaysSo(t *testing.T) {
	store := NewDatastore()
	for i := 0; i < 50; i++ {
		store.keys["k"+strconv.Itoa(i)] = &value{kind: typeString, str: strings.Repeat("x", 1000)}
	}
	var logged strings.Builder
	log.SetOutput(&logged)
	defer log.SetOutput(os.Stderr)

	store.maxMemory = 0
	rebuildSizes(store)
	assert.False(t, warnIfLoadedOverBudget(store), "no limit, nothing to be over")

	store.maxMemory = 1 << 30
	rebuildSizes(store)
	assert.False(t, warnIfLoadedOverBudget(store), "under the limit: quiet")
	assert.Empty(t, logged.String())

	store.maxMemory = 10_000
	rebuildSizes(store)
	require.Greater(t, store.memUsed, store.maxMemory)
	assert.True(t, warnIfLoadedOverBudget(store))
	assert.Contains(t, logged.String(), "over --maxmemory 10000")
	assert.Len(t, store.keys, 50, "it is loaded whole, not trimmed")

	// What the warning says happens: with noeviction a write that grows it is refused, with a
	// policy it evicts down to make room.
	store.evictionPolicy = "noeviction"
	assert.False(t, store.checkGrowthBudget("SET", []string{"new", "value"}))
	store.evictionPolicy = "allkeys-random"
	assert.True(t, store.checkGrowthBudget("SET", []string{"new", "value"}))
	assert.Less(t, len(store.keys), 50, "and made room by evicting")
}

/*
 * protocol fixes tests
 */
// --- LMOVE and SMOVE do not lose what they move -------------------------

func TestLMoveToADestinationTooLongToStoreKeepsTheElement(t *testing.T) {
	store := NewDatastore()
	rpushCommand(store, []string{"src", "a", "b"})
	tooLong := strings.Repeat("d", maxKeyLen+1)

	assert.Equal(t, errKeyTooLong, lmoveCommand(store, []string{"src", tooLong, "LEFT", "RIGHT"}))
	assert.Equal(t, []string{"a", "b"}, store.keys["src"].list, "the element was popped first and then lost when the destination was refused")
}

func TestSMoveToADestinationTooLongToStoreKeepsTheMember(t *testing.T) {
	store := NewDatastore()
	saddCommand(store, []string{"src", "m", "n"})
	tooLong := strings.Repeat("d", maxKeyLen+1)

	assert.Equal(t, errKeyTooLong, smoveCommand(store, []string{"src", tooLong, "m"}))
	assert.Contains(t, store.keys["src"].set, "m")

	// A source that is not there is still just nil/0, whatever the destination.
	assert.Equal(t, integer(0), smoveCommand(store, []string{"nope", tooLong, "m"}))
	assert.Equal(t, nilBulk, lmoveCommand(store, []string{"nope", tooLong, "LEFT", "RIGHT"}))
}

// --- error replies cannot be made to carry extra lines -----------------

func TestSafeEchoEscapesControlCharactersAndTruncates(t *testing.T) {
	assert.Equal(t, `FOO\r\n+PWNED`, safeEcho("FOO\r\n+PWNED"))
	assert.Equal(t, `a\x00b\x1bc\x7f`, safeEcho("a\x00b\x1bc\x7f"))
	assert.Equal(t, "plain ünïcode ok", safeEcho("plain ünïcode ok"))

	long := safeEcho(strings.Repeat("x", 100000))
	assert.Len(t, long, maxEchoLen+3, "a 64 MiB argument must not be sent back in full")
	assert.True(t, strings.HasSuffix(long, "..."))
}

func TestErrorRepliesThatEchoInputStayOnOneLine(t *testing.T) {
	hostile := "FOO\r\n+PWNED\r\n"
	store := NewDatastore()
	for name, reply := range map[string]string{
		"CONFIG subcommand": configCommand(store, []string{hostile}),
		"CONFIG parameter":  configCommand(store, []string{"SET", hostile, "1"}),
		"COMMAND":           commandCommand(store, []string{hostile}),
		"EXPIRE option":     expireCommand(store, []string{"k", "10", hostile}),
		"CLIENT":            handleClient([]string{hostile}, &connState{}, newClientRegistry()),
		"ACL":               handleACL([]string{hostile}, &connState{}, nil),
		"NOPERM":            errNoPerm(hostile),
	} {
		require.True(t, strings.HasPrefix(reply, "-"), name)
		assert.Equal(t, 1, strings.Count(reply, "\r\n"), "%s: %q must be a single line", name, reply)
	}
}

func TestCleanErrorLineIsTheBackstop(t *testing.T) {
	assert.Equal(t, "-ERR a  b c\r\n", cleanErrorLine("-ERR a\r\nb\nc\r\n"), "each CR and LF becomes a space")
	assert.Equal(t, "+OK\r\n", cleanErrorLine("+OK\r\n"))
	assert.Equal(t, "$5\r\nab\r\nc\r\n", cleanErrorLine("$5\r\nab\r\nc\r\n"), "a bulk reply legitimately holds CRLF")
	assert.Equal(t, ":1\r\n", cleanErrorLine(":1\r\n"))
	assert.Equal(t, "", cleanErrorLine(""))
}

// End to end: the hostile argument cannot make the next reply line anything but
// the reply to the next command.
func TestUnknownCommandWithCRLFCannotInjectAReplyLine(t *testing.T) {
	env := newTxnEnv(t)
	c := env.client("", nil)
	r := bufio.NewReader(c.clientConn)

	_, err := c.clientConn.Write([]byte(encodeCommand("FOO\r\n+PWNED") + encodeCommand("PING") + encodeCommand("CONFIG", "GET\r\n+PWNED2")))
	require.NoError(t, err)

	first, err := r.ReadString('\n')
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(first, "-ERR unknown command"), first)
	assert.NotContains(t, first[:len(first)-2], "\r\n")
	second, err := r.ReadString('\n')
	require.NoError(t, err)
	assert.Equal(t, pongReply, second, "the line after the error must be PING's reply, not text the client chose")
	third, err := r.ReadString('\n')
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(third, "-ERR"), third)
	assert.NotContains(t, third, "+PWNED2\r\n")
}

// --- command names are matched in ASCII ---------------------------------

func TestCommandNamesAreFoldedInAsciiOnly(t *testing.T) {
	assert.Equal(t, "SET", asciiUpper("set"))
	assert.Equal(t, "SET", asciiUpper("SeT"))
	// strings.ToUpper turned each of these into the ASCII command.
	// long s, dotless i, Kelvin sign
	for _, sneaky := range []string{"ſet", "fluſhall", "ıNFO", "\u212aEYS"} {
		_, ok := commandRegistry[asciiUpper(sneaky)]
		assert.False(t, ok, "%q must not resolve to a command", sneaky)
	}
	for _, folded := range []string{"ſet", "fluſhall", "ıNFO"} {
		assert.Equal(t, map[string]string{"ſet": "SET", "fluſhall": "FLUSHALL", "ıNFO": "INFO"}[folded], strings.ToUpper(folded),
			"strings.ToUpper really does turn %q into the ASCII command", folded)
	}
	assert.True(t, strings.EqualFold("\u212aEYS", "keys"), "and EqualFold matches the Kelvin sign to k")
	assert.False(t, asciiEqualFold("\u212aEYS", "keys"))
	assert.True(t, asciiEqualFold("one", "ONE"))
	assert.False(t, asciiEqualFold("ONE", "ONſ"))
	assert.Equal(t, "get", asciiLower("GeT"))
}

func TestAlternativeSpellingOfACommandIsUnknownOverTheWire(t *testing.T) {
	env := newTxnEnv(t)
	c := env.client("", nil)
	for _, sneaky := range []string{"ſet k v", "fluſhall", "ıNFO"} {
		assert.True(t, strings.HasPrefix(c.send(sneaky), "-ERR unknown command"), sneaky)
	}
	assert.Equal(t, okReply, c.send("set k v"))
}

// --- a command and a transaction are bounded -------------------------------

func TestACommandOverTheSizeLimitIsRefusedFromItsHeader(t *testing.T) {
	old := maxCommandBytes
	maxCommandBytes = 1000
	defer func() { maxCommandBytes = old }()

	// Three 400-byte arguments: the third pushes the command past 1000 bytes. The
	// header says so before its payload is read.
	rr := newRespReader(strings.NewReader(encodeCommand("SET", strings.Repeat("k", 400), strings.Repeat("v", 400))))
	_, err := rr.ReadCommand()
	assert.NoError(t, err, "800 bytes and change fits")

	rr = newRespReader(strings.NewReader(encodeCommand("MSET", strings.Repeat("a", 400), strings.Repeat("b", 400), strings.Repeat("c", 400))))
	_, err = rr.ReadCommand()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "too large")

	// And the budget is per command, not per connection.
	rr = newRespReader(strings.NewReader(
		encodeCommand("SET", strings.Repeat("k", 400), strings.Repeat("v", 400)) +
			encodeCommand("SET", strings.Repeat("k", 400), strings.Repeat("v", 400))))
	_, err = rr.ReadCommand()
	require.NoError(t, err)
	_, err = rr.ReadCommand()
	assert.NoError(t, err)
}

func TestAnOversizeCommandDropsTheConnection(t *testing.T) {
	old := maxCommandBytes
	maxCommandBytes = 100
	defer func() { maxCommandBytes = old }()
	env := newTxnEnv(t)
	c := env.client("", nil)
	r := bufio.NewReader(c.clientConn)

	_, err := c.clientConn.Write([]byte(encodeCommand("SET", "k", strings.Repeat("v", 200))))
	require.NoError(t, err)
	line, err := r.ReadString('\n')
	require.NoError(t, err)
	assert.Contains(t, line, "too large")
	_ = c.clientConn.SetReadDeadline(time.Now().Add(time.Second))
	_, err = r.ReadString('\n')
	assert.Error(t, err, "the stream is out of step, so the connection is closed")
}

func TestAMultiQueueIsBounded(t *testing.T) {
	old := maxQueuedCommands
	maxQueuedCommands = 5
	defer func() { maxQueuedCommands = old }()
	state := &connState{inMulti: true}

	for i := 0; i < 5; i++ {
		assert.Equal(t, "+QUEUED\r\n", handleQueue("SET", []string{"k" + strconv.Itoa(i), "v"}, state, nil))
	}
	assert.Equal(t, errTransactionTooLarge, handleQueue("SET", []string{"k", "v"}, state, nil))
	assert.Nil(t, state.queued, "the queue is dropped at once, returning its memory")
	assert.True(t, state.multiError)
	assert.Equal(t, errTransactionTooLarge, handleQueue("SET", []string{"k", "v"}, state, nil), "and later commands are not stored")
	assert.Nil(t, state.queued)

	execVar := handleExec(state, make(chan CkvCommand))
	assert.Contains(t, execVar, "EXECABORT")
	assert.False(t, state.queueFull, "EXEC ends the transaction and resets it")
	assert.Zero(t, state.queuedBytes)
}

func TestAMultiQueueIsBoundedInBytesToo(t *testing.T) {
	old := maxQueuedBytes
	maxQueuedBytes = 1000
	defer func() { maxQueuedBytes = old }()
	state := &connState{inMulti: true}
	assert.Equal(t, "+QUEUED\r\n", handleQueue("SET", []string{"k", strings.Repeat("v", 600)}, state, nil))
	assert.Equal(t, errTransactionTooLarge, handleQueue("SET", []string{"k2", strings.Repeat("v", 600)}, state, nil))
}

func TestAnOrdinaryTransactionIsUnaffected(t *testing.T) {
	env := newTxnEnv(t)
	c := env.client("", nil)
	assert.Equal(t, okReply, c.send("MULTI"))
	for i := 0; i < 200; i++ {
		assert.Equal(t, "+QUEUED\r\n", c.send("SET k"+strconv.Itoa(i)+" v"))
	}
	reply := c.send("EXEC")
	assert.True(t, strings.HasPrefix(reply, "*200\r\n"))
}

// --- CONFIG GET works on a replica ------------------------------------------

func TestConfigGetIsAllowedOnAReplica(t *testing.T) {
	env := newTxnEnv(t)
	c := env.client("", nil)
	env.repl.isReplica.Store(true)

	reply := c.send("CONFIG GET maxmemory")
	assert.True(t, strings.HasPrefix(reply, "*2\r\n"), "got %q", reply)
	assert.Equal(t, errReadOnly, c.send("CONFIG SET maxmemory 1mb"), "writing a setting is still refused")
	assert.Equal(t, errReadOnly, c.send("SET k v"))

	// And inside MULTI, where the same gate applies at queue time.
	assert.Equal(t, okReply, c.send("MULTI"))
	assert.Equal(t, "+QUEUED\r\n", c.send("CONFIG GET maxmemory"))
	assert.Equal(t, errReadOnly, c.send("CONFIG SET maxmemory 1mb"))
}

func TestReplicaRefusesOnlyWhatChangesState(t *testing.T) {
	assert.False(t, replicaRefuses("CONFIG", []string{"get", "x"}))
	assert.False(t, replicaRefuses("GET", []string{"k"}))
	assert.True(t, replicaRefuses("CONFIG", []string{"SET", "x", "1"}))
	assert.True(t, replicaRefuses("CONFIG", nil))
	assert.True(t, replicaRefuses("SET", []string{"k", "v"}))
}

// --- a long command name, subcommand or option is not copied ---

// A 60 MiB lowercase command name allocated 120 MiB more than the same name in upper case, outside the
// client-buffer budget, for any authenticated user; the same for CLIENT, ACL and CONFIG subcommands.
func TestAKeywordTooLongToBeOneIsNotCopiedByTheCaseHelpers(t *testing.T) {
	long := strings.Repeat("a", 16<<20)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	up, low := asciiUpper(long), asciiLower(strings.Repeat("A", 16<<20))
	runtime.ReadMemStats(&after)
	assert.Less(t, after.TotalAlloc-before.TotalAlloc, uint64(20<<20), "one 16 MiB string was made for the test; neither call copied one")
	assert.Equal(t, long, up, "returned as it is: it cannot match a keyword either way")
	assert.Equal(t, 16<<20, len(low))

	// What can be a keyword is changed as ever, up to the limit.
	assert.Equal(t, "SET", asciiUpper("set"))
	assert.Equal(t, strings.Repeat("A", maxKeywordLen), asciiUpper(strings.Repeat("a", maxKeywordLen)))
	assert.Equal(t, strings.Repeat("a", maxKeywordLen+1), asciiUpper(strings.Repeat("a", maxKeywordLen+1)))
	assert.Equal(t, "maxmemory-policy", asciiLower("MaxMemory-Policy"))
	assert.True(t, asciiEqualFold("Get", "gEt"))
}

// Through a connection: a long name is an unknown command, a long CLIENT or ACL subcommand is refused as
// any unknown one is, and nothing the size of the name is echoed back; and the commands that read their own
// subcommand and options (CONFIG, SET) refuse a long one as an unknown one too.
func TestALongCommandNameSubcommandOrOptionIsRefusedAsAnyUnknownOneIs(t *testing.T) {
	h := startHandleConnection(t, "", testACLConfigWithAdmin())
	require.Equal(t, okReply, h.send("AUTH ops ops-secret"))
	long := strings.Repeat("x", 1<<20)
	resp := func(args ...string) string {
		var b strings.Builder
		b.WriteString("*" + strconv.Itoa(len(args)) + "\r\n")
		for _, a := range args {
			b.WriteString("$" + strconv.Itoa(len(a)) + "\r\n" + a + "\r\n")
		}
		_, err := h.clientConn.Write([]byte(b.String()))
		require.NoError(t, err)
		return readReply(t, bufio.NewReader(h.clientConn))
	}

	for _, args := range [][]string{{long}, {"client", long}, {"acl", long}} {
		reply := resp(args...)
		assert.True(t, strings.HasPrefix(reply, "-"), "%.30q: %.80q", args[0], reply)
		assert.Less(t, len(reply), 400, "no part of the name is echoed beyond the cut")
	}
	assert.Equal(t, okReply, h.send("SET k v"), "and the connection carries on")

	store := NewDatastore()
	for _, reply := range []string{
		configCommand(store, []string{long}),
		configCommand(store, []string{"SET", long, "1"}),
		setCommand(store, []string{"k", "v", long}),
	} {
		assert.True(t, strings.HasPrefix(reply, "-"), "%.80q", reply)
		assert.Less(t, len(reply), 400)
	}
}

/*
 * random cap tests
 */
// SRANDMEMBER and HRANDFIELD with a negative count cost the writer in proportion to
// the count, which a client chooses.

func TestARepeatedPickCountPastTheCapIsRefused(t *testing.T) {
	store := NewDatastore()
	saddCommand(store, []string{"s", "a", "b", "c"})
	hsetCommand(store, []string{"h", "f", "v"})

	assert.Equal(t, errNotInteger, srandmemberCommand(store, []string{"s", strconv.Itoa(-maxRandomPicks - 1)}))
	assert.Equal(t, errNotInteger, hrandfieldCommand(store, []string{"h", strconv.Itoa(-1048576)}), "the old cap")
	assert.Equal(t, errNotInteger, srandmemberCommand(store, []string{"s", "-9223372036854775808"}))

	reply := srandmemberCommand(store, []string{"s", strconv.Itoa(-maxRandomPicks)})
	assert.True(t, strings.HasPrefix(reply, "*"+strconv.Itoa(maxRandomPicks)+"\r\n"), "the cap itself is allowed")
	assert.Equal(t, 1<<16, maxRandomPicks)
}

func TestACountThatCannotFitTheReplyLimitIsRefusedBeforeAnyPickIsMade(t *testing.T) {
	store := storeWithReplyLimit(1024) // room for fewer than 64 elements of even one byte
	for i := range 5000 {
		saddCommand(store, []string{"s", fmt.Sprintf("m%d", i)})
		hsetCommand(store, []string{"h", fmt.Sprintf("f%d", i), "v"})
	}
	assert.Equal(t, errReplyTooLarge, srandmemberCommand(store, []string{"s", "-1000"}))
	assert.Equal(t, errReplyTooLarge, hrandfieldCommand(store, []string{"h", "-1000"}))
	assert.True(t, strings.HasPrefix(srandmemberCommand(store, []string{"s", "-10"}), "*10\r\n"), "what fits is answered")
	assert.True(t, strings.HasPrefix(hrandfieldCommand(store, []string{"h", "-10", "WITHVALUES"}), "*20\r\n"))
}

func TestASinglePickIsStillUniform(t *testing.T) {
	const size, trials = 5, 10000
	elems := []string{"a", "b", "c", "d", "e"}
	visit := func(yield func(string) bool) {
		for _, e := range elems {
			if !yield(e) {
				return
			}
		}
	}
	counts := map[string]int{}
	for range trials {
		got := pickDistinct(size, 1, visit)
		require.Len(t, got, 1)
		counts[got[0]]++
	}
	for _, e := range elems {
		assert.InDelta(t, trials/size, counts[e], trials/size/4, "%s came up %d times of %d", e, counts[e], trials)
	}
	assert.Equal(t, []string{"only"}, pickDistinct(1, 1, func(yield func(string) bool) { yield("only") }))
}

func TestASinglePickStopsWalkingOnceItHasItsElement(t *testing.T) {
	steps := 0
	visit := func(yield func(string) bool) {
		for i := range 100000 {
			steps++
			if !yield(strconv.Itoa(i)) {
				return
			}
		}
	}
	total := 0
	for range 50 {
		steps = 0
		pickDistinct(100000, 1, visit)
		total += steps
	}
	assert.Less(t, total/50, 80000, "on average about half the collection is walked, not all of it")
}

/*
 * reclaim after save tests
 */
// --- a background save gives the disk back what it has made garbage ---

// watchReclaim replaces what a save does afterwards with a recorder, and returns
// the names it was called with.
func watchReclaim(t *testing.T, during func()) (calls func() []string) {
	t.Helper()
	var mu sync.Mutex
	var got []string
	old := reclaimAfterSave
	reclaimAfterSave = func(dbName string) {
		mu.Lock()
		got = append(got, dbName)
		mu.Unlock()
		if during != nil {
			during()
		}
	}
	t.Cleanup(func() { reclaimAfterSave = old })
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), got...)
	}
}

func startProcessor(t *testing.T, dbName string, store *Datastore) func(op string, args ...string) string {
	t.Helper()
	cmdChan := make(chan CkvCommand)
	go stateProcessor(cmdChan, store, dbName, 1)
	t.Cleanup(func() { close(cmdChan) })
	return func(op string, args ...string) string {
		resp := make(chan string, 1)
		cmdChan <- CkvCommand{Op: op, Args: args, Resp: resp}
		return <-resp
	}
}

// The reclaim runs after the save has reported, so waiting for the report
// does not wait for it, and it used to be left running when the test, or the
// process, went on to close the pool and remove the directory.
func TestWaitForBackgroundSavesJoinsTheReclaimThatFollowsASave(t *testing.T) {
	dbName := "reclaim-joined"
	setupTempKryptonKv(t, dbName)
	var finished atomic.Bool
	watchReclaim(t, func() {
		time.Sleep(300 * time.Millisecond)
		finished.Store(true)
	})
	send := startProcessor(t, dbName, NewDatastore())
	require.Equal(t, okReply, send("SET", "k", "v"))
	send("BGSAVE")
	require.Eventually(t, func() bool { return !strings.Contains(send("INFO"), "rdb_bgsave_in_progress:1") }, 5*time.Second, time.Millisecond)
	assert.False(t, finished.Load(), "the save has reported, and its reclaim is still going")

	assert.False(t, waitForBackgroundSaves(10*time.Millisecond), "a short wait gives up and says so")
	require.True(t, waitForBackgroundSaves(5*time.Second))
	assert.True(t, finished.Load(), "waiting for the background saves waits for the reclaim")
}

func TestBackgroundSaveReclaimsValueLogSpaceAfterWriting(t *testing.T) {
	dbName := "reclaim-after-save"
	setupTempKryptonKv(t, dbName)
	calls := watchReclaim(t, nil)
	send := startProcessor(t, dbName, NewDatastore())

	require.Equal(t, okReply, send("SET", "k", "v"))
	send("BGSAVE")

	require.Eventually(t, func() bool { return len(calls()) == 1 }, 5*time.Second, time.Millisecond)
	assert.Equal(t, []string{dbName}, calls())
}

func TestFailedBackgroundSaveDoesNotReclaim(t *testing.T) {
	setupTempKryptonKv(t, "reclaim-failed-save")
	calls := watchReclaim(t, nil)
	send := startProcessor(t, "no-such-database", NewDatastore())

	require.Equal(t, okReply, send("SET", "k", "v"))
	send("BGSAVE")
	time.Sleep(200 * time.Millisecond) // long enough for the save to fail and the goroutine to finish

	assert.Empty(t, calls(), "a save that wrote nothing left nothing to reclaim")
}

// A rewrite of value-log files can take a while. The save it follows has already
// reported, so a synchronous SAVE (or the shutdown save) behind it is not made to
// wait for it.
func TestAReclaimInProgressDoesNotHoldUpTheNextSave(t *testing.T) {
	dbName := "reclaim-not-blocking"
	setupTempKryptonKv(t, dbName)
	started, release := make(chan struct{}, 1), make(chan struct{})
	calls := watchReclaim(t, func() {
		started <- struct{}{}
		<-release // a rewrite that does not finish
	})
	defer close(release)
	send := startProcessor(t, dbName, NewDatastore())

	require.Equal(t, okReply, send("SET", "k", "v"))
	send("BGSAVE")
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("the reclaim never started")
	}

	done := make(chan string, 1)
	go func() { done <- send("SAVE") }()
	select {
	case reply := <-done:
		assert.Equal(t, okReply, reply)
	case <-time.After(5 * time.Second):
		t.Fatal("SAVE waited behind the reclaim of the save before it")
	}
	assert.Len(t, calls(), 1)
}

func TestReclaimValueLogOnAFreshDatabaseDoesNothing(t *testing.T) {
	dbName := "reclaim-fresh"
	setupTempKryptonKv(t, dbName)

	assert.NotPanics(t, func() { reclaimValueLog(dbName) })
	assert.NotPanics(t, func() { reclaimValueLog("no-such-database") }, "a failure to open it is not the save's failure")
}

/*
 * save tracking tests
 */
// --- WATCH keeps no memory for keys nobody watches ---------------

func watchHarness(t *testing.T) (store *Datastore, cmdChan chan CkvCommand) {
	t.Helper()
	store = NewDatastore()
	cmdChan = make(chan CkvCommand)
	go stateProcessor(cmdChan, store, "unused-db", 1<<30)
	t.Cleanup(func() { close(cmdChan) })
	return store, cmdChan
}

// settle waits for everything sent to the processor so far to have run.
func settle(cmdChan chan CkvCommand) {
	resp := make(chan string, 1)
	cmdChan <- CkvCommand{Op: "PING", Resp: resp}
	<-resp
}

func TestWatchedKeysAreForgottenWhenReleased(t *testing.T) {
	store, cmdChan := watchHarness(t)

	state := &connState{}
	require.Equal(t, okReply, handleWatch([]string{"a", "b", "a"}, state, cmdChan))
	other := &connState{}
	require.Equal(t, okReply, handleWatch([]string{"b"}, other, cmdChan))
	settle(cmdChan)
	assert.Len(t, store.versions, 2)
	assert.Equal(t, 2, store.watchRefs["b"], "two connections watch b")

	require.Equal(t, okReply, handleUnwatch(nil, state, cmdChan))
	settle(cmdChan)
	assert.Len(t, store.versions, 1, "b is still watched by the other connection")
	assert.Contains(t, store.versions, "b")

	releaseWatches(other, cmdChan)
	settle(cmdChan)
	assert.Empty(t, store.versions)
	assert.Empty(t, store.watchRefs)
}

func TestWatchChurnDoesNotAccumulate(t *testing.T) {
	store, cmdChan := watchHarness(t)
	longKey := strings.Repeat("k", 60000)
	for i := 0; i < 300; i++ {
		state := &connState{}
		require.Equal(t, okReply, handleWatch([]string{longKey + string(rune('a'+i%26)) + strings.Repeat("x", i)}, state, cmdChan))
		releaseWatches(state, cmdChan) // a connection that watched and went away
	}
	settle(cmdChan)
	assert.Empty(t, store.versions, "300 watched 60 KB names must not be retained once their connections are gone")
}

func TestExecAndDiscardEndTheWatch(t *testing.T) {
	store, cmdChan := watchHarness(t)

	state := &connState{}
	require.Equal(t, okReply, handleWatch([]string{"k"}, state, cmdChan))
	require.Equal(t, okReply, handleMulti(state))
	handleExec(state, cmdChan)
	settle(cmdChan)
	assert.Empty(t, store.versions, "EXEC releases what it watched")

	require.Equal(t, okReply, handleWatch([]string{"k"}, state, cmdChan))
	require.Equal(t, okReply, handleMulti(state))
	state.multiError = true // EXEC aborts before it is even sent
	assert.Contains(t, handleExec(state, cmdChan), "EXECABORT")
	settle(cmdChan)
	assert.Empty(t, store.versions)

	require.Equal(t, okReply, handleWatch([]string{"k"}, state, cmdChan))
	require.Equal(t, okReply, handleMulti(state))
	releaseWatches(state, cmdChan) // what the dispatcher does before DISCARD
	handleDiscard(state)
	settle(cmdChan)
	assert.Empty(t, store.versions)
}

func TestWatchingTheSameKeyAgainKeepsTheFirstBaseline(t *testing.T) {
	store, cmdChan := watchHarness(t)
	state := &connState{}
	require.Equal(t, okReply, handleWatch([]string{"k"}, state, cmdChan))
	first := state.watching["k"]

	setCommand(store, []string{"k", "v"}) // bumps k's version (processor is idle)
	require.Equal(t, okReply, handleWatch([]string{"k"}, state, cmdChan))
	assert.Equal(t, first, state.watching["k"], "a second WATCH must not move the baseline past a change")
	settle(cmdChan)
	assert.Equal(t, 1, store.watchRefs["k"], "and must not be counted twice")
}

func TestWatchIsBoundedPerConnection(t *testing.T) {
	_, cmdChan := watchHarness(t)
	state := &connState{}

	keys := make([]string, maxWatchedKeys+1)
	for i := range keys {
		keys[i] = "k" + strings.Repeat("x", i%7) + string(rune('0'+i%10)) + time.Duration(i).String()
	}
	assert.Equal(t, "-ERR too many watched keys\r\n", handleWatch(keys, state, cmdChan))
	assert.Empty(t, state.watching, "a refused WATCH watches nothing")

	assert.Equal(t, "-ERR too many watched keys\r\n",
		handleWatch([]string{strings.Repeat("k", maxWatchedKeyBytes+1)}, state, cmdChan))
	assert.Equal(t, okReply, handleWatch([]string{"fine"}, state, cmdChan))
}

func TestUnwatchRefusedInsideMulti(t *testing.T) {
	_, cmdChan := watchHarness(t)
	state := &connState{inMulti: true}
	assert.Contains(t, handleUnwatch(nil, state, cmdChan), "-ERR")
	assert.Contains(t, handleUnwatch([]string{"x"}, &connState{}, cmdChan), "wrong number of arguments")
}

// --- the names of deleted keys are bounded ----------------------

func TestStaleNamesAreDrainedBySaves(t *testing.T) {
	dbName := "stale-drain"
	setupTempKryptonKv(t, dbName)
	old := staleSaveBackoff
	staleSaveBackoff = 0
	t.Cleanup(func() { staleSaveBackoff = old })

	store := NewDatastore()
	store.maxStaleBytes = 1 << 20
	cmdChan := make(chan CkvCommand)
	go stateProcessor(cmdChan, store, dbName, 1<<30) // the threshold never triggers a save: only the stale limit can
	defer close(cmdChan)
	send := func(op string, args ...string) string {
		resp := make(chan string, 1)
		cmdChan <- CkvCommand{Op: op, Args: args, Resp: resp}
		return <-resp
	}

	pad := strings.Repeat("n", 60000)
	for i := 0; i < 400; i++ { // 400 deleted 60 KB names would be ~24 MB held with no live key
		key := pad + time.Duration(i).String()
		require.Equal(t, okReply, send("SET", key, "v"))
		require.Equal(t, integer(1), send("DEL", key))
	}
	awaitBgsaveSettled(t, cmdChan)
	send("PING")

	assert.Less(t, store.staleBytes, int64(4<<20), "saves must have drained the stale names as they passed the limit")
	assert.Less(t, len(store.stale), 70)

	// The saves the stale limit starts run on goroutines of their own, and with no
	// backoff one is always starting. End them before the test does: one still
	// writing when the next test re-initialises kryptonkv's package state is a data
	// race (found by running this package under -race). FINALSAVE waits for a save
	// in flight, as the shutdown path does.
	require.Equal(t, okReply, send("FINALSAVE"))
}

// --- an automatic save writes what changed, not everything -----

func TestAutosaveWritesOnlyWhatChanged(t *testing.T) {
	dbName := "autosave-incremental"
	setupTempKryptonKv(t, dbName)

	store := NewDatastore()
	for _, kv := range [][]string{{"keep", "1"}, {"edit", "1"}, {"drop", "1"}} {
		setCommand(store, kv)
	}
	saddCommand(store, []string{"set", "a", "b"})

	cmdChan := make(chan CkvCommand)
	go stateProcessor(cmdChan, store, dbName, 1)
	defer close(cmdChan)
	send := func(op string, args ...string) string {
		resp := make(chan string, 1)
		cmdChan <- CkvCommand{Op: op, Args: args, Resp: resp}
		return <-resp
	}
	require.Equal(t, okReply, send("SAVE", "force")) // a full save puts everything on disk

	// Tamper with a key the next save has no reason to touch. If an automatic
	// save still rewrote the whole dataset it would put "1" back.
	require.NoError(t, kryptonkv.BatchInsert(dbName, map[string][]byte{stringPrefix + "keep": []byte("TAMPERED")}))

	require.Equal(t, okReply, send("SET", "edit", "2"))
	require.Equal(t, integer(1), send("DEL", "drop"))
	require.Equal(t, okReply, send("SET", "fresh", "x"))
	require.Equal(t, integer(1), send("SADD", "set", "c"))

	assert.Equal(t, "+Background saving started\r\n", send("AUTOSAVE"))
	awaitBgsaveSettled(t, cmdChan)

	loaded, err := loadFromDisk(dbName, collisionPolicyWarn)
	require.NoError(t, err)
	assert.Equal(t, "TAMPERED", loaded.keys["keep"].str, "an unchanged key is not rewritten by an automatic save")
	assert.Equal(t, "2", loaded.keys["edit"].str)
	assert.NotContains(t, loaded.keys, "drop", "a deletion still reaches the disk")
	assert.Equal(t, "x", loaded.keys["fresh"].str)
	assert.Len(t, loaded.keys["set"].set, 3, "a changed collection is written whole")

	// SAVE and BGSAVE are explicit requests and write everything.
	require.Equal(t, "+Background saving started\r\n", send("BGSAVE"))
	awaitBgsaveSettled(t, cmdChan)
	loaded, err = loadFromDisk(dbName, collisionPolicyWarn)
	require.NoError(t, err)
	assert.Equal(t, "1", loaded.keys["keep"].str, "BGSAVE rewrites every key")
}

func TestFailedAutosaveIsRetried(t *testing.T) {
	store := NewDatastore()
	setCommand(store, []string{"k", "v"})
	cmdChan := make(chan CkvCommand)
	go stateProcessor(cmdChan, store, "no-such-database", 1) // every save fails
	defer close(cmdChan)
	send := func(op string, args ...string) string {
		resp := make(chan string, 1)
		cmdChan <- CkvCommand{Op: op, Args: args, Resp: resp}
		return <-resp
	}
	require.Equal(t, integer(1), send("DEL", "k"))
	require.Equal(t, okReply, send("SET", "j", "v"))

	require.Equal(t, "+Background saving started\r\n", send("AUTOSAVE"))
	awaitBgsaveSettled(t, cmdChan)
	send("PING")

	assert.Contains(t, store.changed, "j", "what a failed save was to write goes back to be written by the next one")
	assert.Contains(t, store.stale, stringPrefix+"k")
}

func TestChangedSetLeavesWithRemovedKeys(t *testing.T) {
	store := NewDatastore()
	setCommand(store, []string{"k", "v"})
	require.Contains(t, store.changed, "k")
	delCommand(store, []string{"k"})
	assert.NotContains(t, store.changed, "k", "a removal is carried by stale; keeping the name here too would double the memory")
	assert.Contains(t, store.stale, stringPrefix+"k")
}

// --- every write registers as a change, or the incremental save would miss it --

// TestEveryWriteCommandRecordsItsChanges runs each write command against a
// fixed dataset and checks that whatever it altered in the saved form of the
// store is in the changed set (or, for something deleted, in stale). A handler
// that edits a value in place without going through touch would otherwise lose
// that edit on the next automatic save.
func TestEveryWriteCommandRecordsItsChanges(t *testing.T) {
	samples := map[string][][]string{
		"SET": {{"s", "new"}, {"t", "new"}, {"fresh", "v"}}, "HSET": {{"h", "c", "3"}}, "SADD": {{"st", "q"}},
		"DEL": {{"s"}, {"h"}, {"t"}}, "HDEL": {{"h", "a"}, {"h", "a", "b"}}, "SREM": {{"st", "a"}, {"st", "a", "b", "c"}},
		"EXPIRE": {{"s", "100"}}, "PEXPIRE": {{"s", "100000"}}, "EXPIREAT": {{"s", "9999999999"}},
		"PEXPIREAT": {{"s", "9999999999999"}}, "PERSIST": {{"t"}}, "SETEX": {{"s", "100", "v"}},
		"PSETEX": {{"s", "100000", "v"}}, "GETEX": {{"t", "PERSIST"}}, "LPUSH": {{"l", "q"}}, "RPUSH": {{"l", "q"}},
		"LPOP": {{"l"}, {"l", "2"}}, "RPOP": {{"l"}, {"l", "4"}}, "LREM": {{"l", "1", "x"}}, "LSET": {{"l", "0", "q"}},
		"LINSERT": {{"l", "BEFORE", "y", "q"}}, "LTRIM": {{"l", "1", "2"}}, "LMOVE": {{"l", "l2", "LEFT", "RIGHT"}},
		"ZADD": {{"z", "5", "q"}, {"z", "9", "a"}}, "ZREM": {{"z", "a"}}, "ZINCRBY": {{"z", "2", "a"}},
		"ZREMRANGEBYSCORE": {{"z", "1", "2"}}, "ZREMRANGEBYRANK": {{"z", "0", "0"}}, "GETSET": {{"s", "x"}},
		"GETDEL": {{"s"}}, "APPEND": {{"s", "x"}}, "SETNX": {{"fresh", "1"}}, "SETRANGE": {{"s", "1", "xx"}},
		"INCR": {{"n"}}, "DECR": {{"n"}}, "INCRBY": {{"n", "5"}}, "DECRBY": {{"n", "5"}}, "INCRBYFLOAT": {{"f", "1.5"}},
		"MSET": {{"a1", "1", "a2", "2"}}, "MSETNX": {{"m1", "1"}}, "HMSET": {{"h", "x", "1"}}, "HSETNX": {{"h", "x", "1"}},
		"HINCRBY": {{"hn", "n", "2"}}, "HINCRBYFLOAT": {{"hf", "f", "1.5"}}, "SPOP": {{"st"}, {"st", "2"}},
		"SMOVE": {{"st", "st2", "a"}}, "SUNIONSTORE": {{"dst", "st", "st2"}}, "SINTERSTORE": {{"dst", "st", "st2"}},
		"SDIFFSTORE": {{"dst", "st", "st2"}}, "UNLINK": {{"s"}}, "RENAME": {{"s", "s2"}}, "RENAMENX": {{"s", "s2"}},
		"FLUSHDB": {{}}, "FLUSHALL": {{}}, "COPY": {{"s", "s2"}}, "SETBIT": {{"s", "1", "1"}},
	}
	for op := range writeOps {
		require.Contains(t, samples, op, "write command %s needs a sample here so a missed touch cannot go unnoticed", op)
	}

	ran, differed := 0, 0
	for op, argSets := range samples {
		for _, args := range argSets {
			store := NewDatastore()
			for _, cmd := range [][]string{
				{"SET", "s", "hello"}, {"SET", "n", "10"}, {"SET", "f", "1.5"}, {"SET", "t", "v", "EX", "1000"},
				{"HMSET", "h", "a", "1", "b", "2"}, {"HSET", "hn", "n", "5"}, {"HSET", "hf", "f", "1.5"},
				{"SADD", "st", "a", "b", "c"}, {"SADD", "st2", "b", "c", "d"},
				{"RPUSH", "l", "x", "y", "z", "x"}, {"RPUSH", "l2", "1"}, {"ZADD", "z", "1", "a", "2", "b", "3", "c"},
			} {
				require.NotContains(t, commandRegistry[cmd[0]](store, cmd[1:]), "-ERR", "setup %v", cmd)
			}
			store.takeChanged()
			store.clearStale()
			before := snapshot(store)

			commandRegistry[op](store, args)
			after := snapshot(store)
			ran++

			// The set of keys with a TTL, which the volatile-* eviction policies pick
			// from, must be exactly the keys that have one.
			for key, v := range store.keys {
				_, listed := store.volatile[key]
				assert.Equal(t, v.expireAt != 0, listed, "%s %v: volatile index wrong for %q", op, args, key)
			}
			for key := range store.volatile {
				assert.Contains(t, store.keys, key, "%s %v: volatile lists %q, which does not exist", op, args, key)
			}

			// The incrementally kept size of every collection must equal a recount.
			for key, v := range store.keys {
				if v.kind != typeString && v.bytesOK {
					assert.Equal(t, v.computePayload(), v.bytes, "%s %v left %q's accounted size out of step with its contents", op, args, key)
				}
			}

			moved := false
			for name, val := range after {
				if old, ok := before[name]; !ok || string(old) != string(val) {
					moved = true
					assert.Contains(t, store.changed, name[2:], "%s %v altered %q without recording the key as changed", op, args, name)
				}
			}
			for name := range before {
				if _, ok := after[name]; !ok {
					moved = true
					assert.Contains(t, store.stale, name, "%s %v removed %q without recording it as stale", op, args, name)
				}
			}
			if moved {
				differed++
			}
		}
	}
	assert.Greater(t, differed, ran*2/3, "most samples must really change something, or this test proves little")
}

// The review measured a 594 ms full stop for BGSAVE on 500k keys plus a
// 1M-member set, all of it on the goroutine every client shares. What an
// automatic save does there now costs what changed, not the size of the store.
func TestAutosaveWorkOnTheWriterDoesNotScaleWithTheDataset(t *testing.T) {
	store := NewDatastore()
	for i := 0; i < 100000; i++ {
		store.keys["key"+time.Duration(i).String()] = &value{kind: typeString, str: "v"}
	}
	big := newEmptyValue(typeSet)
	for i := 0; i < 200000; i++ {
		big.set["m"+time.Duration(i).String()] = struct{}{}
	}
	store.keys["big"] = big
	store.takeChanged()

	setCommand(store, []string{"one", "change"})
	start := time.Now()
	items := collectSave(store, true)
	elapsed := time.Since(start)

	assert.Len(t, items, 1)
	assert.Less(t, elapsed, 5*time.Millisecond, "copying one changed key must not cost a pass over 300k entries")
}

func TestSavedCopyIsDetachedFromTheLiveValue(t *testing.T) {
	store := NewDatastore()
	hmsetCommand(store, []string{"h", "a", "1"})
	saddCommand(store, []string{"s", "x"})
	rpushCommand(store, []string{"l", "1", "2"})
	zaddCommand(store, []string{"z", "1", "a"})
	items := collectSave(store, false)

	// Changes made while a save is being encoded must not show up in it.
	hmsetCommand(store, []string{"h", "a", "changed", "b", "new"})
	saddCommand(store, []string{"s", "y"})
	rpushCommand(store, []string{"l", "3"})
	zaddCommand(store, []string{"z", "9", "b"})

	entries := encodeSaved(items)
	assert.JSONEq(t, `{"a":"1"}`, string(entries[hashPrefix+"h"]))
	assert.JSONEq(t, `["x"]`, string(entries[setPrefix+"s"]))
	assert.JSONEq(t, `["1","2"]`, string(entries[listPrefix+"l"]))
	assert.JSONEq(t, `{"a":1}`, string(entries[zsetPrefix+"z"]))
}

/*
 * scan cursor tests
 */
// A by-name cursor ("c:" and a name) names no place in a scanLog, and honouring
// one on a big collection collected and ranked every name on every call: about
// 9.5 ms at 200,000 keys against 3 microseconds for a log page.

func bigNames(n int) []string {
	names := make([]string, n)
	for i := range names {
		names[i] = fmt.Sprintf("member-%06d", i)
	}
	return names
}

func TestAByNameCursorOnABigCollectionDoesNotCollectEveryName(t *testing.T) {
	all := bigNames(scanLogMin * 2)
	var scanLog *scanLog
	calls := 0
	names := func() []string { calls++; return all }
	live := func(string) bool { return true }

	// The first page from "0" builds the log (that is one collection of the names).
	_, next := scanStep("0", &scanLog, 0, len(all), 10, names, live)
	require.True(t, strings.HasPrefix(next, "s:"))
	before := calls

	for _, cursor := range []string{"c:member-001000", "c:", "c:zzzz"} {
		page, next := scanStep(cursor, &scanLog, 0, len(all), 10, names, live)
		assert.Len(t, page, 10, "cursor %q", cursor)
		assert.True(t, strings.HasPrefix(next, "s:"), "and it carries on as a log cursor: %q", next)
	}
	assert.Equal(t, before, calls, "no name was collected: the cost is the page's, not the collection's")
}

func TestARestartedIterationStillVisitsEveryName(t *testing.T) {
	all := bigNames(scanLogMin + 500)
	var scanLog *scanLog
	names := func() []string { return all }
	live := func(string) bool { return true }

	seen := map[string]bool{}
	cursor := "c:member-000700" // one this collection has outgrown
	for range len(all) {        // far more pages than it takes
		page, next := scanStep(cursor, &scanLog, 0, len(all), 100, names, live)
		for _, n := range page {
			seen[n] = true
		}
		if next == "0" {
			break
		}
		cursor = next
	}
	assert.Len(t, seen, len(all), "SCAN may show a name twice, not miss one")
}

func TestASmallCollectionStillHonoursAByNameCursor(t *testing.T) {
	all := []string{"a", "b", "c", "d", "e"}
	var scanLog *scanLog
	page, next := scanStep("c:b", &scanLog, 0, len(all), 2, func() []string { return all }, func(string) bool { return true })
	assert.Equal(t, []string{"c", "d"}, page, "by name, as before, for a collection under scanLogMin")
	assert.Equal(t, "c:d", next)
	assert.Nil(t, scanLog, "and no log is made for it")
}

func TestHSCANWithAByNameCursorOnABigHashPagesInTheLog(t *testing.T) {
	store := NewDatastore()
	for i := range scanLogMin + 100 {
		runCmd(store, "HSET", "h", fmt.Sprintf("f%05d", i), "v")
	}
	reply := runCmd(store, "HSCAN", "h", "c:f00500", "COUNT", "10")
	assert.Contains(t, reply, "s:", "the reply's cursor is a log cursor")

	seen := map[string]bool{}
	cursor := "c:f00500"
	for range 1000 {
		reply = runCmd(store, "HSCAN", "h", cursor, "COUNT", "50")
		fields, next := parseHScanReply(t, reply)
		for _, f := range fields {
			seen[f] = true
		}
		if next == "0" {
			break
		}
		cursor = next
	}
	assert.Len(t, seen, scanLogMin+100)
}

// parseHScanReply reads *2 $cursor *N field value ... into the fields and the cursor.
func parseHScanReply(t *testing.T, reply string) (fields []string, cursor string) {
	t.Helper()
	parts := strings.Split(reply, "\r\n")
	require.GreaterOrEqual(t, len(parts), 5, reply)
	cursor = parts[2]
	var all []string
	for i := 5; i+1 < len(parts); i += 2 {
		if strings.HasPrefix(parts[i], "$") || strings.HasPrefix(parts[i], "*") {
			continue
		}
		all = append(all, parts[i])
	}
	var out []string
	for _, f := range all {
		if strings.HasPrefix(f, "f") {
			out = append(out, f)
		}
	}
	sort.Strings(out)
	return out, cursor
}

/*
 * scan log tests
 */
// --- a SCAN page costs its COUNT, not the collection ----------------

// parseScanReply splits the reply of a SCAN-family command, an array of the next
// cursor and an array of items, into those.
func parseScanReply(t *testing.T, reply string) (cursor string, items []string) {
	t.Helper()
	require.True(t, strings.HasPrefix(reply, "*2\r\n"), "got %q", reply)
	lines := strings.Split(strings.TrimSuffix(reply, "\r\n"), "\r\n")
	require.GreaterOrEqual(t, len(lines), 4, "got %q", reply)
	cursor = lines[2]
	for _, l := range lines[4:] {
		if !strings.HasPrefix(l, "$") {
			items = append(items, l)
		}
	}
	return cursor, items
}

type scanKind struct {
	name string
	// page runs one call and returns the cursor and the names it returned.
	page func(t *testing.T, store *Datastore, cursor string, count int) (string, []string)
	// members is what is in the collection now.
	members func(store *Datastore) map[string]struct{}
	add     func(store *Datastore, name string)
	remove  func(store *Datastore, name string)
}

func scanKinds() []scanKind {
	every := func(items []string, stride int) []string {
		var names []string
		for i := 0; i < len(items); i += stride {
			names = append(names, items[i])
		}
		return names
	}
	return []scanKind{
		{"SCAN",
			func(t *testing.T, s *Datastore, c string, n int) (string, []string) {
				cur, items := parseScanReply(t, scanCommand(s, []string{c, "COUNT", strconv.Itoa(n)}))
				return cur, items
			},
			func(s *Datastore) map[string]struct{} {
				m := map[string]struct{}{}
				for k := range s.keys {
					m[k] = struct{}{}
				}
				return m
			},
			func(s *Datastore, name string) { setCommand(s, []string{name, "v"}) },
			func(s *Datastore, name string) { delCommand(s, []string{name}) }},
		{"HSCAN",
			func(t *testing.T, s *Datastore, c string, n int) (string, []string) {
				cur, items := parseScanReply(t, hscanCommand(s, []string{"c", c, "COUNT", strconv.Itoa(n)}))
				return cur, every(items, 2)
			},
			func(s *Datastore) map[string]struct{} {
				m := map[string]struct{}{}
				if v := s.keys["c"]; v != nil {
					for k := range v.hash {
						m[k] = struct{}{}
					}
				}
				return m
			},
			func(s *Datastore, name string) { hsetCommand(s, []string{"c", name, "v"}) },
			func(s *Datastore, name string) { hdelCommand(s, []string{"c", name}) }},
		{"SSCAN",
			func(t *testing.T, s *Datastore, c string, n int) (string, []string) {
				return parseScanReply(t, sscanCommand(s, []string{"c", c, "COUNT", strconv.Itoa(n)}))
			},
			func(s *Datastore) map[string]struct{} {
				m := map[string]struct{}{}
				if v := s.keys["c"]; v != nil {
					for k := range v.set {
						m[k] = struct{}{}
					}
				}
				return m
			},
			func(s *Datastore, name string) { saddCommand(s, []string{"c", name}) },
			func(s *Datastore, name string) { sremCommand(s, []string{"c", name}) }},
		{"ZSCAN",
			func(t *testing.T, s *Datastore, c string, n int) (string, []string) {
				cur, items := parseScanReply(t, zscanCommand(s, []string{"c", c, "COUNT", strconv.Itoa(n)}))
				return cur, every(items, 2)
			},
			func(s *Datastore) map[string]struct{} {
				m := map[string]struct{}{}
				if v := s.keys["c"]; v != nil {
					for k := range v.zset {
						m[k] = struct{}{}
					}
				}
				return m
			},
			func(s *Datastore, name string) { zaddCommand(s, []string{"c", "1", name}) },
			func(s *Datastore, name string) { zremCommand(s, []string{"c", name}) }},
	}
}

// SCAN's promise: whatever is in the collection from the start of an iteration to
// its end is returned, and nothing is returned that was not there. Names may
// come twice (one removed and added again), and ones added meanwhile may or may
// not come. Checked here with the collection changing between every two pages, for
// each of the four commands.
func TestScanVisitsEverythingPresentThroughoutWhileTheCollectionChanges(t *testing.T) {
	for _, kind := range scanKinds() {
		t.Run(kind.name, func(t *testing.T) {
			rng := rand.New(rand.NewSource(23))
			store := NewDatastore()
			const initial = 6000 // past scanLogMin, so a log is used
			for i := 0; i < initial; i++ {
				kind.add(store, fmt.Sprintf("n%05d", i))
			}
			next := initial

			atStart := kind.members(store)
			everSeenAbsent := map[string]bool{} // names that were removed at some point during the iteration
			seen := map[string]int{}
			cursor := "0"
			for pages := 0; ; pages++ {
				require.Less(t, pages, 20000, "the iteration does not end")
				var names []string
				cursor, names = kind.page(t, store, cursor, 25)
				present := kind.members(store)
				for _, n := range names {
					_, there := present[n]
					require.True(t, there, "%s returned %q, which is not in the collection", kind.name, n)
					seen[n]++
				}
				if cursor == "0" {
					break
				}
				// the collection changes under it: removals, additions, and a name
				// removed and added again
				for j := 0; j < 12; j++ {
					switch rng.Intn(4) {
					case 0:
						name := fmt.Sprintf("n%05d", rng.Intn(next))
						kind.remove(store, name)
						everSeenAbsent[name] = true
					case 1:
						kind.add(store, fmt.Sprintf("n%05d", next))
						next++
					case 2:
						name := fmt.Sprintf("n%05d", rng.Intn(next))
						kind.remove(store, name)
						kind.add(store, name)
						everSeenAbsent[name] = true
					default:
						kind.add(store, fmt.Sprintf("n%05d", rng.Intn(next)))
					}
				}
			}

			atEnd := kind.members(store)
			for name := range atStart {
				if _, still := atEnd[name]; still && !everSeenAbsent[name] {
					assert.Positive(t, seen[name], "%s: %q was there from start to end and was never returned", kind.name, name)
				}
			}
			assert.Greater(t, len(seen), initial/2)
		})
	}
}

func TestScanLogUsedFromTheSizeItIsWorthItAndNotBefore(t *testing.T) {
	small, large := NewDatastore(), NewDatastore()
	for i := 0; i < scanLogMin-1; i++ {
		saddCommand(small, []string{"c", "m" + strconv.Itoa(i)})
	}
	for i := 0; i < scanLogMin; i++ {
		saddCommand(large, []string{"c", "m" + strconv.Itoa(i)})
	}

	cursor, _ := parseScanReply(t, sscanCommand(small, []string{"c", "0", "COUNT", "10"}))
	assert.True(t, strings.HasPrefix(cursor, "c:"), "a small set keeps the by-name cursor: %q", cursor)
	assert.Nil(t, small.keys["c"].scan, "and gets no log")

	cursor, _ = parseScanReply(t, sscanCommand(large, []string{"c", "0", "COUNT", "10"}))
	assert.True(t, strings.HasPrefix(cursor, "s:"), "a large one gets a log cursor: %q", cursor)
	assert.NotNil(t, large.keys["c"].scan)
}

func TestScanCursorsAreValidated(t *testing.T) {
	for cursor, ok := range map[string]bool{
		"0": true, "c:": true, "c:name": true, "s:0": true, "s:12345": true,
		"s:": false, "s:abc": false, "s:-1": false, "s:1.5": false, "12": false, "": false, "x:1": false,
	} {
		assert.Equal(t, ok, validScanCursor(cursor), "cursor %q", cursor)
	}
	store := NewDatastore()
	assert.Equal(t, errInvalidCursor, scanCommand(store, []string{"s:abc"}))
	assert.Equal(t, errInvalidCursor, sscanCommand(store, []string{"k", "s:"}))
}

// A log that has missed a change is brought up to date in place: the names it
// lacks are added and every sequence number it has stays, so a cursor from before
// goes on meaning the same place. (It used to be rebuilt, which numbered everything
// afresh and sent an iteration back to its start, again and again if the change
// that was missed kept being missed.)
func TestALogThatMissedAChangeIsReconciledWithoutMovingAnyCursor(t *testing.T) {
	var scanLog *scanLog
	all := numbered(5000)
	rng := rand.New(rand.NewSource(1))
	// In a different order every time, as ranging over a map gives them, so that a
	// log numbered afresh would not happen to number them as before.
	names := func() []string {
		shuffled := append([]string(nil), all...)
		rng.Shuffle(len(shuffled), func(i, j int) { shuffled[i], shuffled[j] = shuffled[j], shuffled[i] })
		return shuffled
	}
	live := func(string) bool { return true }

	_, cursor := scanStep("0", &scanLog, 0, 5000, 100, names, live)
	require.True(t, strings.HasPrefix(cursor, "s:"))
	entriesBefore := append([]scanEntry(nil), scanLog.entries...)

	all = append(append([]string(nil), all...), "added-without-the-log-knowing")
	page, next := scanStep(cursor, &scanLog, 0, len(all), 100, names, live)

	assert.Equal(t, entriesBefore, scanLog.entries[:len(entriesBefore)], "every entry it had keeps its sequence number")
	assert.Equal(t, "added-without-the-log-knowing", scanLog.entries[len(scanLog.entries)-1].name, "and the missed name is at the end")
	assert.Equal(t, len(all), scanLog.live)
	// The iteration carries on from where the cursor was: the next 100, not the first.
	assert.Equal(t, entriesBefore[100].name, page[0])
	assert.Equal(t, "s:"+strconv.FormatUint(scanLog.entries[199].seq, 10), next)
}

// The keyspace's log is dropped when a replica loads a snapshot. The one built
// after must number from where the old stopped, so that no cursor from before is
// ahead of its entries and names are not skipped.
func TestANewKeyspaceLogNumbersOnFromTheOneBeforeIt(t *testing.T) {
	store := NewDatastore()
	for i := 0; i < scanLogMin+10; i++ {
		store.keys["k"+strconv.Itoa(i)] = &value{kind: typeString, str: "v"}
	}
	cursor, _ := parseScanReply(t, scanCommand(store, []string{"0", "COUNT", "10"}))
	old := store.scan.next

	store.dropScan() // as a replica's snapshot load does
	require.Nil(t, store.scan)
	cursor2, _ := parseScanReply(t, scanCommand(store, []string{cursor, "COUNT", "10"}))

	assert.Greater(t, store.scan.entries[0].seq, old, "the new log starts after the old one's last number")
	assert.NotEqual(t, "0", cursor2)
	// The old cursor is behind every entry of the new log, so the iteration starts
	// again from the first name rather than skipping any.
	assert.Equal(t, store.scan.entries[0].name, func() string {
		_, items := parseScanReply(t, scanCommand(store, []string{cursor, "COUNT", "1"}))
		return items[0]
	}())
}

func TestScanLogCompactsAndStaysBounded(t *testing.T) {
	store := NewDatastore()
	for i := 0; i < 3000; i++ {
		saddCommand(store, []string{"c", "m" + strconv.Itoa(i)})
	}
	sscanCommand(store, []string{"c", "0"}) // a log exists
	v := store.keys["c"]
	require.NotNil(t, v.scan)

	// A set whose members keep being replaced: the log must not grow with it.
	for i := 3000; i < 400_000; i++ {
		saddCommand(store, []string{"c", "m" + strconv.Itoa(i)})
		sremCommand(store, []string{"c", "m" + strconv.Itoa(i-3000)})
	}

	require.NotNil(t, v.scan, "compacted, not dropped: dropping it would restart an iteration that is under way")
	assert.LessOrEqual(t, len(v.scan.entries), 4*v.scan.live+4096+1, "the log grew with the churn")
	assert.Len(t, v.set, 3000)

	// and a scan still works over what is left, whether or not the log was dropped
	seen := map[string]bool{}
	cursor := "0"
	for pages := 0; pages < 5000; pages++ {
		var items []string
		cursor, items = parseScanReply(t, sscanCommand(store, []string{"c", cursor, "COUNT", "100"}))
		for _, m := range items {
			seen[m] = true
		}
		if cursor == "0" {
			break
		}
	}
	for m := range v.set {
		assert.True(t, seen[m], "%q was never returned", m)
	}
}

func TestScanLogIsCountedInTheKeysSize(t *testing.T) {
	store := NewDatastore()
	for i := 0; i < 5000; i++ {
		hsetCommand(store, []string{"h", "f" + strconv.Itoa(i), "v"})
	}
	v := store.keys["h"]
	before := approxSize("h", v)

	hscanCommand(store, []string{"h", "0", "COUNT", "10"})

	require.NotNil(t, v.scan)
	assert.Equal(t, before+int64(len(v.scan.entries))*scanEntryOverhead, approxSize("h", v))
}

// The review's case: a million keys, COUNT 10, a page cost 290 ms.
func TestScanPagesOverAMillionKeysCostTheirCount(t *testing.T) {
	if raceEnabled {
		t.Skip("asserts how fast it is, which the race detector makes meaningless")
	}
	if testing.Short() {
		t.Skip("builds a keyspace of a million keys")
	}
	const keys = 1_000_000
	store := NewDatastore()
	for i := 0; i < keys; i++ {
		store.keys["key:"+strconv.Itoa(i)] = &value{kind: typeString, str: "v"}
	}

	start := time.Now()
	cursor, _ := parseScanReply(t, scanCommand(store, []string{"0", "COUNT", "10"}))
	first := time.Since(start) // builds the log: one pass over the keys, once

	start = time.Now()
	const pages = 2000
	done := 0
	for ; done < pages && time.Since(start) < time.Second; done++ { // stops early if it is hopelessly slow
		cursor, _ = parseScanReply(t, scanCommand(store, []string{cursor, "COUNT", "10"}))
	}
	rest := time.Since(start)

	t.Logf("First page (builds the log) %s; %d further pages of COUNT 10 over %d keys %s, %s a page", first, done, keys, rest, rest/time.Duration(max(done, 1)))
	require.Equal(t, pages, done, "only %d of %d pages in %s: a page over a million keys took about %s (it was about 290 ms)", done, pages, rest, rest/time.Duration(max(done, 1)))
	assert.Less(t, rest, 300*time.Millisecond, "%d pages of COUNT 10 over a million keys took %s", pages, rest)
	assert.Less(t, first, 2*time.Second, "building the log took %s", first)
}

// --- names that have left a collection ---------------------------

// scanLogBytes is what a log holds, worked out from its entries and from what is in the
// collection now: the bytes of names still there, and of those that are gone.
func scanLogBytes(l *scanLog, present map[string]struct{}) (live, dead int64) {
	for _, e := range l.entries {
		if _, ok := present[e.name]; ok {
			live += int64(len(e.name))
		} else {
			dead += int64(len(e.name))
		}
	}
	return live, dead
}

// An entry of a removed name still holds the name's string, which nothing else does. With a
// writer adding a large member and removing it again the log kept up to 4 entries for every
// name, each as large as the writer liked, and the accounting counted 24 bytes for each:
// 60 cycles of 8 MB members held 480 MB it had never seen. The bytes are now counted, charged
// to the collection, and the log is compacted when they outweigh the names that remain.
func TestNamesRemovedFromACollectionAreChargedAndBoundedInItsScanLog(t *testing.T) {
	for _, k := range scanKinds() {
		t.Run(k.name, func(t *testing.T) {
			store := NewDatastore()
			for i := 0; i < 3000; i++ {
				k.add(store, "m"+strconv.Itoa(i))
			}
			cursor, first := k.page(t, store, "0", 100) // a log exists, and an iteration is under way
			require.NotEqual(t, "0", cursor)
			logOf := func() *scanLog {
				if k.name == "SCAN" {
					return store.scan
				}
				return store.keys["c"].scan
			}
			require.NotNil(t, logOf())

			big := strings.Repeat("x", 60<<10)
			var sawDead, compacted, charged bool
			lastDead := int64(0)
			for i := 0; i < 100; i++ {
				name := big + strconv.Itoa(i)
				k.add(store, name)
				k.remove(store, name)

				l := logOf()
				require.NotNil(t, l, "compacted, not dropped")
				live, dead := scanLogBytes(l, k.members(store))
				require.Equal(t, dead, l.deadBytes, "cycle %d: the log's own count of the names that are gone", i)
				require.Equal(t, live+dead, l.bytes, "cycle %d", i)
				require.LessOrEqual(t, dead, max(live, 64*int64(len(l.entries)))+(1<<20), "cycle %d: the log holds more of what is gone than it may", i)
				sawDead = sawDead || dead > 0
				compacted = compacted || dead < lastDead
				lastDead = dead

				if k.name != "SCAN" && dead > 0 {
					v := store.keys["c"]
					v.scan = nil
					without := approxSize("c", v)
					v.scan = l
					require.Equal(t, without+int64(len(l.entries))*scanEntryOverhead+dead, approxSize("c", v),
						"cycle %d: the names only the log holds are charged to the collection", i)
					charged = true
				}
			}
			assert.True(t, sawDead, "the test never had a removed name in the log")
			assert.True(t, compacted, "the log was never compacted")
			if k.name != "SCAN" {
				assert.True(t, charged)
			}

			// The iteration that was under way, across the compactions, misses nothing that was
			// there throughout.
			seen := map[string]bool{}
			for _, m := range first {
				seen[m] = true
			}
			for pages := 0; cursor != "0" && pages < 10_000; pages++ {
				var items []string
				cursor, items = k.page(t, store, cursor, 100)
				for _, m := range items {
					seen[m] = true
				}
			}
			require.Equal(t, "0", cursor)
			for i := 0; i < 3000; i++ {
				require.True(t, seen["m"+strconv.Itoa(i)], "m%d was never returned", i)
			}
		})
	}
}

// ZREMRANGEBYSCORE (with the order cache and without it) and ZREMRANGEBYRANK remove many
// members at once, and must tell the log how many bytes of names that was.
func TestBulkRemovalsFromASortedSetTellTheScanLogTheirNameBytes(t *testing.T) {
	removers := map[string]func(store *Datastore) string{
		"by score, order cached": func(s *Datastore) string {
			s.keys["c"].zsetSorted()
			return zremrangebyscoreCommand(s, []string{"c", "0", "0"})
		},
		"by score, order not cached": func(s *Datastore) string {
			s.keys["c"].zsetInvalidate()
			return zremrangebyscoreCommand(s, []string{"c", "0", "0"})
		},
		"by rank": func(s *Datastore) string { return zremrangebyrankCommand(s, []string{"c", "0", "9"}) },
	}
	for name, remove := range removers {
		t.Run(name, func(t *testing.T) {
			store := NewDatastore()
			for i := 0; i < 3000; i++ {
				zaddCommand(store, []string{"c", "1", "m" + strconv.Itoa(i)})
			}
			for i := 0; i < 10; i++ { // score 0: the first ten by rank and the only ones in 0..0
				zaddCommand(store, []string{"c", "0", strings.Repeat("y", 4096-2) + fmt.Sprintf("%02d", i)})
			}
			zscanCommand(store, []string{"c", "0"})
			v := store.keys["c"]
			require.NotNil(t, v.scan)
			require.Equal(t, int64(0), v.scan.deadBytes)

			require.Equal(t, ":10\r\n", remove(store))

			present := map[string]struct{}{}
			for m := range v.zset {
				present[m] = struct{}{}
			}
			_, dead := scanLogBytes(v.scan, present)
			assert.Equal(t, int64(10*4096), dead)
			assert.Equal(t, dead, v.scan.deadBytes, "ten names of 4096 bytes, under the slack so not compacted away")
			assert.Equal(t, 3010, len(v.scan.entries))
			assert.Equal(t, 3000, v.scan.live)
		})
	}
}

// The log's bookkeeping when it is told things in the other ways it can be: reconciled
// with a collection it missed removals from, compacted, and told of more than it holds.
func TestScanLogByteCountsFollowReconcileCompactAndRemoval(t *testing.T) {
	l := newScanLog(0, []string{"aa", "bbb", "cccc"})
	assert.Equal(t, int64(9), l.bytes)
	assert.Equal(t, int64(0), l.deadBytes)

	assert.False(t, l.removed("bbb"))
	assert.Equal(t, int64(3), l.deadBytes)
	assert.Equal(t, 2, l.live)

	// "cccc" went without the log being told: reconcile finds it.
	l.reconcile([]string{"aa"})
	assert.Equal(t, 1, l.live)
	assert.Equal(t, int64(9), l.bytes)
	assert.Equal(t, int64(7), l.deadBytes)

	// and a name that came without it being told is added, whole
	l.reconcile([]string{"aa", "dddddd"})
	assert.Equal(t, int64(15), l.bytes)
	assert.Equal(t, int64(7), l.deadBytes)

	l.compact(func(n string) bool { return n == "aa" || n == "dddddd" })
	assert.Equal(t, int64(8), l.bytes)
	assert.Equal(t, int64(0), l.deadBytes)
	assert.Len(t, l.entries, 2)

	// told of more than there is: never more gone than held
	l.removedN(5, 1<<40)
	assert.Equal(t, l.bytes, l.deadBytes)
	assert.Equal(t, 0, l.live)

	// the bound: what is gone against what is there, and the slack. Of 4 MiB held, d of it gone
	// leaves 4 MiB - d there, and the log is too big when d > 4 MiB - d + 1 MiB, d > 2.5 MiB.
	l = newScanLog(0, []string{strings.Repeat("a", 4<<20)})
	assert.False(t, l.removedN(0, 5<<19), "exactly at the bound")
	assert.True(t, l.removedN(0, 1), "one byte over it")
}

// The bound is not only on bytes: a compaction passes over every entry, and one large member added
// and removed in a collection of many small names must not pay for it every time (the first form of
// the fix: 140 ms of the writer for each pair of 11 MiB sent, over a million names).
func TestAScanLogIsNotCompactedForGarbageThatDoesNotPayForThePass(t *testing.T) {
	store := NewDatastore()
	const members = 100_000
	for i := 0; i < members; i++ {
		saddCommand(store, []string{"c", "m" + strconv.Itoa(i)})
	}
	sscanCommand(store, []string{"c", "0"})
	l := store.keys["c"].scan
	require.NotNil(t, l)
	require.Equal(t, members, len(l.entries))
	// what it may keep: 64 bytes an entry (6.4 MB), and 1 MiB, against about 0.6 MB of live names
	big := strings.Repeat("z", 5<<20)

	saddCommand(store, []string{"c", big + "1"})
	sremCommand(store, []string{"c", big + "1"})
	assert.Equal(t, members+1, len(l.entries), "5 MiB of garbage over 100,000 entries is not worth a pass")
	assert.Equal(t, int64(5<<20+1), l.deadBytes)

	saddCommand(store, []string{"c", big + "2"})
	sremCommand(store, []string{"c", big + "2"})
	assert.Equal(t, members, len(l.entries), "10 MiB is over what it may keep")
	assert.Equal(t, int64(0), l.deadBytes)
}

// A log that has missed removals is reconciled by the next scan, which counts what it holds of them;
// if that is more than it may keep it is compacted then, not at the next removal.
func TestAScanLogThatMissedRemovalsIsCompactedWhenReconciledIfItIsOverweight(t *testing.T) {
	store := NewDatastore()
	for i := 0; i < 3000; i++ {
		saddCommand(store, []string{"c", "m" + strconv.Itoa(i)})
	}
	big := strings.Repeat("q", 2<<20)
	saddCommand(store, []string{"c", big})
	sscanCommand(store, []string{"c", "0"})
	v := store.keys["c"]
	require.NotNil(t, v.scan)
	require.Equal(t, 3001, len(v.scan.entries))

	delete(v.set, big) // gone without the log being told

	sscanCommand(store, []string{"c", "0"})

	assert.Equal(t, 3000, len(v.scan.entries), "2 MiB of a name that is gone, over 3,000 small ones")
	assert.Equal(t, int64(0), v.scan.deadBytes)
	assert.Equal(t, 3000, v.scan.live)
}

// --- a log cursor for a collection that has no log and does not need one ---

// Any client can send "s:0". For a small collection that built a log, on a read, and a log is what held
// the names of removed members; the comment on scanLogMin says collections below it keep none.
func TestAMadeUpLogCursorBuildsNoLogForASmallCollection(t *testing.T) {
	for _, k := range scanKinds() {
		t.Run(k.name, func(t *testing.T) {
			store := NewDatastore()
			for i := 0; i < 50; i++ {
				k.add(store, "m"+strconv.Itoa(i))
			}
			logOf := func() *scanLog {
				if k.name == "SCAN" {
					return store.scan
				}
				return store.keys["c"].scan
			}

			cursor, items := k.page(t, store, "s:0", 1000)
			assert.Nil(t, logOf(), "no log was built")
			assert.Equal(t, "0", cursor, "the iteration started over, by name, and a count of 1000 covers 50 names")
			assert.Len(t, items, 50, "from the start, so none is missed")

			cursor, items = k.page(t, store, "s:99999999", 10)
			assert.Nil(t, logOf())
			assert.True(t, strings.HasPrefix(cursor, "c:"), "a small collection pages by name: %q", cursor)
			assert.Len(t, items, 10)
		})
	}
}

// A collection that shrank below the size a log is worthwhile it was being scanned keeps its log, and a
// cursor from it goes on meaning the same place: only a collection with no log starts over.
func TestAScanThatOutlivesTheCollectionsSizeKeepsItsLog(t *testing.T) {
	for _, k := range scanKinds() {
		t.Run(k.name, func(t *testing.T) {
			store := NewDatastore()
			for i := 0; i < scanLogMin+500; i++ {
				k.add(store, "m"+strconv.Itoa(i))
			}
			cursor, first := k.page(t, store, "0", 100)
			require.True(t, strings.HasPrefix(cursor, "s:"))
			seen := map[string]bool{}
			for _, m := range first {
				seen[m] = true
			}
			for i := 100; i < scanLogMin+500; i += 1 { // down to 60 members: far below scanLogMin
				if i%60 == 0 {
					continue
				}
				k.remove(store, "m"+strconv.Itoa(i))
			}
			present := k.members(store)
			require.Less(t, len(present), scanLogMin)

			for pages := 0; cursor != "0" && pages < 10_000; pages++ {
				require.True(t, strings.HasPrefix(cursor, "s:"), "it carries on from the log: %q", cursor)
				var items []string
				cursor, items = k.page(t, store, cursor, 50)
				for _, m := range items {
					seen[m] = true
				}
			}
			require.Equal(t, "0", cursor)
			for m := range present {
				assert.True(t, seen[m], "%q was present throughout and never returned", m)
			}
		})
	}
}

// --- a copy and a snapshot do not carry the scan log ---

// A collection that has been churned holds names only its scan log holds (up to its live bytes and a megabyte).
// A clone has no log and a snapshot carries none, so COPY, the *STORE commands and the snapshot gate were
// charged for memory they never take.
func churnedSetWithALog(t *testing.T) *Datastore {
	t.Helper()
	store := NewDatastore()
	store.maxMemory = 1 << 40   // sizes are tracked
	for i := 0; i < 3000; i++ { // scanLogMin and over, or there is no log
		saddCommand(store, []string{"c", "m" + strconv.Itoa(i)})
	}
	for i := 0; i < 20; i++ {
		saddCommand(store, []string{"c", strings.Repeat("y", 4096-2) + fmt.Sprintf("%02d", i)})
	}
	sscanCommand(store, []string{"c", "0"}) // builds the log
	for i := 0; i < 20; i++ {
		sremCommand(store, []string{"c", strings.Repeat("y", 4096-2) + fmt.Sprintf("%02d", i)})
	}
	store.drainTouched()
	require.NotNil(t, store.keys["c"].scan)
	require.Greater(t, store.keys["c"].scan.deadBytes, int64(20*4000), "the dead names are in the log")
	return store
}

func TestLiveSizeLeavesOutWhatOnlyTheScanLogHolds(t *testing.T) {
	store := churnedSetWithALog(t)
	v := store.keys["c"]

	assert.Equal(t, approxSize("c", v)-scanBytes(v), liveSize("c", v))
	assert.GreaterOrEqual(t, scanBytes(v), v.scan.deadBytes)
	assert.Less(t, liveSize("c", v), approxSize("c", v)-int64(20*4000), "by at least the dead names")
	assert.Equal(t, v.payloadSize()+keyOverhead+1, liveSize("c", v), "a collection's own size, its name and the key's overhead")
	assert.Equal(t, int64(0), scanBytes(&value{kind: typeSet}), "no log, nothing")

	// What a copy really is: built by cloneValue, which carries no log.
	clone := cloneValue(v)
	assert.Nil(t, clone.scan)
	assert.Equal(t, liveSize("c", v), approxSize("c", clone))
}

func TestCopyAndStoreEstimatesDoNotChargeTheSourcesScanLog(t *testing.T) {
	store := churnedSetWithALog(t)
	v := store.keys["c"]
	live := liveSize("c", v)

	for _, c := range []struct {
		op   string
		args []string
	}{{"COPY", []string{"c", "d"}}, {"SUNIONSTORE", []string{"d", "c"}}, {"SDIFFSTORE", []string{"d", "c"}}} {
		got := store.estimateGrowth(c.op, c.args)
		assert.GreaterOrEqual(t, got, live, "%s: at least what the copy holds", c.op)
		assert.Less(t, got, approxSize("c", v), "%s: and under what the source holds with its dead names", c.op)
	}
}

// With --maxmemory the estimate comes from the tracked total and without it from a sum of the keys: they say
// the same, and neither includes the log.
func TestTheSnapshotEstimateLeavesOutTheScanLogWithAndWithoutAMemoryLimit(t *testing.T) {
	store := churnedSetWithALog(t)
	runCmd(store, "SET", "plain", strings.Repeat("v", 1000))
	store.drainTouched()
	store.snapshotGate = newSnapshotGate(1 << 30)
	assertScanBytesTracked(t, store)

	withLimit := store.snapshotEstimate()
	var want int64
	for k, v := range store.keys {
		want += liveSize(k, v)
	}
	assert.Equal(t, want*snapshotMemoryFactor, withLimit)

	store.maxMemory = 0
	store.snapshotEstimateTTL = 0
	assert.Equal(t, withLimit, store.snapshotEstimate(), "the sum of the keys says the same")
	assert.Less(t, withLimit, store.memUsed*snapshotMemoryFactor, "less than the tracked total, which includes the log")
}

// A key that loses its log, or is removed, takes its share of the tracked total with it.
func TestTrackedScanBytesFollowACollectionThatIsDeletedOrRebuilt(t *testing.T) {
	store := churnedSetWithALog(t)
	assertScanBytesTracked(t, store)
	require.Greater(t, store.scanUsed, int64(0))

	delCommand(store, []string{"c"})
	store.drainTouched()
	assert.Zero(t, store.scanUsed)
	assert.Empty(t, store.scanSizes)

	store = churnedSetWithALog(t)
	rebuildSizes(store)
	assertScanBytesTracked(t, store)
}

/*
 * secret file tests
 */
// --- credentials can come from a mounted secret file -------------------

func TestSecretFromEnvReadsTheVariableThenTheFile(t *testing.T) {
	const name = "KRYPTONKV_TEST_SECRET"
	file := filepath.Join(t.TempDir(), "secret")
	require.NoError(t, os.WriteFile(file, []byte("from-file\n"), 0o600))

	t.Setenv(name, "")
	t.Setenv(name+"_FILE", "")
	got, err := secretFromEnv(name)
	require.NoError(t, err)
	assert.Empty(t, got, "neither set means no credential")

	t.Setenv(name+"_FILE", file)
	got, err = secretFromEnv(name)
	require.NoError(t, err)
	assert.Equal(t, "from-file", got, "a trailing newline is not part of the secret")

	t.Setenv(name, "from-env")
	got, err = secretFromEnv(name)
	require.NoError(t, err)
	assert.Equal(t, "from-env", got, "the variable itself wins over the file")
}

func TestSecretFromEnvRefusesAFileThatCannotSupplyTheSecret(t *testing.T) {
	const name = "KRYPTONKV_TEST_SECRET"
	t.Setenv(name, "")

	t.Setenv(name+"_FILE", filepath.Join(t.TempDir(), "missing"))
	_, err := secretFromEnv(name)
	assert.Error(t, err)

	empty := filepath.Join(t.TempDir(), "empty")
	require.NoError(t, os.WriteFile(empty, []byte(" \n\t"), 0o600))
	t.Setenv(name+"_FILE", empty)
	_, err = secretFromEnv(name)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "empty", "an unpopulated secrets mount must stop the start, not drop authentication")
}

// --- the password files are checked like the key files -----------------------

// The CLI and the sentinel warn about a password file that other users can read. The server
// did not, for KRYPTONKV_REQUIREPASS_FILE or KRYPTONKV_MASTERAUTH_FILE, though it did for its
// keyring secret, its ACL file and its key files.
func TestSecretFromEnvWarnsAboutAFileOtherUsersCanRead(t *testing.T) {
	const name = "KRYPTONKV_TEST_SECRET"
	dir := filepath.Join(t.TempDir(), "open")
	require.NoError(t, os.Mkdir(dir, 0o755))
	require.NoError(t, os.Chmod(dir, 0o755))
	cases := map[string]struct {
		mode os.FileMode
		warn bool
	}{
		"readable by everyone, in a directory anyone can enter": {0o644, true},
		"writable by others": {0o666, true},
		"owner only":         {0o600, false},
	}
	for label, tc := range cases {
		t.Run(label, func(t *testing.T) {
			file := filepath.Join(dir, "secret")
			require.NoError(t, os.WriteFile(file, []byte("from-file\n"), 0o600))
			require.NoError(t, os.Chmod(file, tc.mode))
			t.Setenv(name, "")
			t.Setenv(name+"_FILE", file)
			var logs strings.Builder
			log.SetOutput(&logs)
			t.Cleanup(func() { log.SetOutput(os.Stderr) })

			got, err := secretFromEnv(name)

			require.NoError(t, err, "a warning, not a refusal")
			assert.Equal(t, "from-file", got)
			if tc.warn {
				assert.Contains(t, logs.String(), name+"_FILE "+file)
				assert.Contains(t, logs.String(), "users other than its owner")
			} else {
				assert.Empty(t, logs.String())
			}
		})
	}
}

/*
 * setopts limits tests
 */
// --- set operations are bounded by data, not by argument count --

func bigSet(store *Datastore, key string, n int) {
	for i := 0; i < n; i++ {
		saddCommand(store, []string{key, "m" + strconv.Itoa(i)})
	}
}

func repeated(key string, n int) []string {
	args := make([]string, n)
	for i := range args {
		args[i] = key
	}
	return args
}

func TestSetOpsWithRepeatedKeyDoNotScaleWithArgumentCount(t *testing.T) {
	store := NewDatastore()
	bigSet(store, "s", 1000)

	start := time.Now()
	inter := sinterCommand(store, repeated("s", 1_000_000))
	union := sunionCommand(store, repeated("s", 1_000_000))
	card := sintercardCommand(store, append([]string{"1000000"}, repeated("s", 1_000_000)...))
	elapsed := time.Since(start)

	assert.True(t, strings.HasPrefix(inter, "*1000\r\n"))
	assert.True(t, strings.HasPrefix(union, "*1000\r\n"))
	assert.Equal(t, integer(1000), card)
	assert.Less(t, elapsed, 2*time.Second, "1M repeated arguments took the review 1-3 s per 100k copies")
}

func TestSetOpsKeepTheirMeaningWithDuplicates(t *testing.T) {
	store := NewDatastore()
	saddCommand(store, []string{"a", "1", "2", "3"})
	saddCommand(store, []string{"b", "2", "3", "4"})

	members := func(reply string) []string {
		var out []string
		for _, line := range strings.Split(reply, "\r\n") {
			if line != "" && line[0] != '*' && line[0] != '$' {
				out = append(out, line)
			}
		}
		sort.Strings(out)
		return out
	}
	assert.Equal(t, []string{"2", "3"}, members(sinterCommand(store, []string{"a", "b", "a", "b"})))
	assert.Equal(t, []string{"1", "2", "3", "4"}, members(sunionCommand(store, []string{"a", "b", "a"})))
	assert.Equal(t, []string{"1"}, members(sdiffCommand(store, []string{"a", "b", "b", "b"})))
	assert.Empty(t, members(sdiffCommand(store, []string{"a", "a"})), "a set minus itself is empty")
	assert.Equal(t, integer(2), sintercardCommand(store, []string{"3", "a", "b", "a"}))
	assert.Equal(t, integer(1), sintercardCommand(store, []string{"2", "a", "b", "LIMIT", "1"}))

	// An absent key is an empty set, so it empties an intersection.
	assert.Equal(t, emptyArray, sinterCommand(store, []string{"a", "nope", "b"}))
	// And a key of the wrong type is still an error wherever it sits among repeats.
	setCommand(store, []string{"str", "v"})
	assert.Equal(t, errWrongType, sinterCommand(store, []string{"a", "a", "str"}))
}

// SDIFF used to probe every member of the first set against every
// other key, absent or not, so distinct absent names cost |first| each.
func TestSDiffAbsentKeysCostNothing(t *testing.T) {
	store := NewDatastore()
	bigSet(store, "s", 10000)

	absent := make([]string, 200000)
	for i := range absent {
		absent[i] = "absent" + strconv.Itoa(i)
	}

	start := time.Now()
	reply := sdiffCommand(store, append([]string{"s"}, absent...))
	stored := sdiffstoreCommand(store, append([]string{"dst", "s"}, absent...))
	elapsed := time.Since(start)

	assert.True(t, strings.HasPrefix(reply, "*10000\r\n"))
	assert.Equal(t, integer(10000), stored)
	assert.Less(t, elapsed, time.Second, "10k members x 200k absent keys is 2 billion probes")
}

func TestSDiffSubtractsFromACopy(t *testing.T) {
	store := NewDatastore()
	saddCommand(store, []string{"a", "1", "2", "3", "4"})
	saddCommand(store, []string{"small", "2"})
	saddCommand(store, []string{"large", "3", "4", "5", "6", "7", "8"})

	// small is smaller than the running result, large is not.
	assert.Equal(t, integer(1), sdiffstoreCommand(store, []string{"dst", "a", "small", "nope", "large"}))
	assert.Equal(t, arrayReply(bulkString("1")), sdiffCommand(store, []string{"dst"}))

	// The source sets are left untouched.
	assert.Equal(t, integer(4), scardCommand(store, []string{"a"}))
	assert.Equal(t, integer(1), scardCommand(store, []string{"small"}))
	assert.Equal(t, integer(6), scardCommand(store, []string{"large"}))

	// An absent first key gives an empty result however many sets follow.
	assert.Equal(t, emptyArray, sdiffCommand(store, []string{"nope", "a", "large"}))
}

func TestIntersectionStartsFromTheSmallestSet(t *testing.T) {
	store := NewDatastore()
	bigSet(store, "big", 200000)
	saddCommand(store, []string{"tiny", "m5", "zzz"})

	start := time.Now()
	for range 200 {
		assert.Equal(t, integer(1), sintercardCommand(store, []string{"2", "big", "tiny"}))
	}
	assert.Less(t, time.Since(start), time.Second, "walking the 200k-member set each time would take far longer")
}

func TestSInterCardLimitStopsEarly(t *testing.T) {
	store := NewDatastore()
	bigSet(store, "a", 1000)
	bigSet(store, "b", 1000)
	assert.Equal(t, integer(10), sintercardCommand(store, []string{"2", "a", "b", "LIMIT", "10"}))
	assert.Equal(t, integer(1000), sintercardCommand(store, []string{"2", "a", "b", "LIMIT", "0"}), "0 means no limit")
	assert.Equal(t, integer(1000), sintercardCommand(store, []string{"2", "a", "b", "LIMIT", "5000"}))
}

// --- client names are bounded -----------------------------------

func TestClientNameIsBounded(t *testing.T) {
	registry := newClientRegistry()
	state := &connState{id: 1}

	long := strings.Repeat("x", maxClientNameLen+1)
	reply := handleClient([]string{"SETNAME", long}, state, registry)
	assert.True(t, strings.HasPrefix(reply, "-ERR"), reply)
	assert.Empty(t, state.name, "a refused name must not be stored")

	ok := strings.Repeat("x", maxClientNameLen)
	assert.Equal(t, okReply, handleClient([]string{"SETNAME", ok}, state, registry))
	assert.Equal(t, ok, state.name)
}

func TestClientNameCharacterRules(t *testing.T) {
	for _, bad := range []string{"a b", "a\nb", "a\rb", "tab\t", "\x00", "é", "a\x7f"} {
		assert.NotEmpty(t, validateClientName(bad), "%q must be refused", bad)
	}
	for _, good := range []string{"", "worker-1", "app.v2:main", "~!@#$%^&*()"} {
		assert.Empty(t, validateClientName(good), "%q must be accepted", good)
	}
}

func TestHelloSetnameIsCheckedLikeClientSetname(t *testing.T) {
	state := &connState{id: 1}
	reply := handleHello("", nil, []string{"2", "SETNAME", strings.Repeat("x", 64<<10)}, state, nil)
	assert.True(t, strings.HasPrefix(reply, "-ERR"), "HELLO SETNAME used to skip every check")
	assert.Empty(t, state.name)

	reply = handleHello("", nil, []string{"2", "SETNAME", "bad name"}, state, nil)
	assert.True(t, strings.HasPrefix(reply, "-ERR"))

	reply = handleHello("", nil, []string{"2", "SETNAME", "fine"}, state, nil)
	require.True(t, strings.HasPrefix(reply, "*"), reply)
	assert.Equal(t, "fine", state.name)
}

/*
 * shrink maps tests
 */
// --- a map that has emptied out is rebuilt ---------------------------

func TestShrinkIfSparse(t *testing.T) {
	build := func(n int) map[string]int {
		m := make(map[string]int, n)
		for i := 0; i < n; i++ {
			m[strconv.Itoa(i)] = i
		}
		return m
	}

	t.Run("left alone while it holds a quarter of its peak or more", func(t *testing.T) {
		m := build(4000)
		peak := 4000
		for i := 0; i < 3000; i++ { // 1000 left: a quarter
			delete(m, strconv.Itoa(i))
		}
		got := shrinkIfSparse(m, &peak)
		assert.Equal(t, 4000, peak)
		assert.Equal(t, len(m), len(got))
	})

	t.Run("rebuilt below a quarter, with every entry kept", func(t *testing.T) {
		m := build(8000)
		peak := 8000
		for i := 0; i < 7500; i++ {
			delete(m, strconv.Itoa(i))
		}
		got := shrinkIfSparse(m, &peak)
		assert.Equal(t, 500, peak, "the peak starts again from what is there")
		require.Len(t, got, 500)
		for i := 7500; i < 8000; i++ {
			assert.Equal(t, i, got[strconv.Itoa(i)])
		}
	})

	t.Run("small maps are never worth a copy", func(t *testing.T) {
		m := build(500)
		peak := 500
		for i := 0; i < 499; i++ {
			delete(m, strconv.Itoa(i))
		}
		before := fmt.Sprintf("%p", m)
		got := shrinkIfSparse(m, &peak)
		assert.Equal(t, before, fmt.Sprintf("%p", got), "the same map")
	})
}

// The review's case, at a size that shows in the heap: a collection cut to one
// member still held the buckets of all it had.
func TestEmptiedCollectionsGiveTheirMemoryBack(t *testing.T) {
	const members = 400_000
	const slack = 3 << 20

	cases := []struct {
		name  string
		fill  func(store *Datastore)
		empty func(store *Datastore)
		left  func(store *Datastore) int
	}{
		{"set (SREM)",
			func(s *Datastore) {
				args := []string{"k"}
				for i := 0; i < members; i++ {
					args = append(args, strconv.Itoa(i))
				}
				saddCommand(s, args)
			},
			func(s *Datastore) {
				args := []string{"k"}
				for i := 1; i < members; i++ {
					args = append(args, strconv.Itoa(i))
				}
				sremCommand(s, args)
			},
			func(s *Datastore) int { return len(s.keys["k"].set) }},
		{"hash (HDEL)",
			func(s *Datastore) {
				args := []string{"k"}
				for i := 0; i < members; i++ {
					args = append(args, strconv.Itoa(i), "v")
				}
				hsetCommand(s, args)
			},
			func(s *Datastore) {
				args := []string{"k"}
				for i := 1; i < members; i++ {
					args = append(args, strconv.Itoa(i))
				}
				hdelCommand(s, args)
			},
			func(s *Datastore) int { return len(s.keys["k"].hash) }},
		{"sorted set (ZREM)",
			func(s *Datastore) {
				args := []string{"k"}
				for i := 0; i < members; i++ {
					args = append(args, strconv.Itoa(i), strconv.Itoa(i))
				}
				zaddCommand(s, args)
			},
			func(s *Datastore) {
				args := []string{"k"}
				for i := 1; i < members; i++ {
					args = append(args, strconv.Itoa(i))
				}
				zremCommand(s, args)
			},
			func(s *Datastore) int { return len(s.keys["k"].zset) }},
		{"sorted set (ZREMRANGEBYRANK)",
			func(s *Datastore) {
				args := []string{"k"}
				for i := 0; i < members; i++ {
					args = append(args, strconv.Itoa(i), strconv.Itoa(i))
				}
				zaddCommand(s, args)
			},
			func(s *Datastore) { zremrangebyrankCommand(s, []string{"k", "1", "-1"}) },
			func(s *Datastore) int { return len(s.keys["k"].zset) }},
		{"sorted set (ZREMRANGEBYSCORE)",
			func(s *Datastore) {
				args := []string{"k"}
				for i := 0; i < members; i++ {
					args = append(args, strconv.Itoa(i), strconv.Itoa(i))
				}
				zaddCommand(s, args)
			},
			func(s *Datastore) { zremrangebyscoreCommand(s, []string{"k", "1", "+inf"}) },
			func(s *Datastore) int { return len(s.keys["k"].zset) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := NewDatastore()
			before := heapAfterGC()
			tc.fill(store)
			require.Greater(t, heapAfterGC(), before+8<<20, "the collection is on the heap to begin with")

			tc.empty(store)

			require.Equal(t, 1, tc.left(store))
			assert.Less(t, heapAfterGC(), before+slack, "the emptied collection still holds its buckets")
			runtime.KeepAlive(store)
		})
	}
}

func TestEmptiedKeyspaceGivesItsMemoryBack(t *testing.T) {
	const keys = 300_000
	store := NewDatastore()
	before := heapAfterGC()
	for i := 0; i < keys; i++ {
		store.keys["key:"+strconv.Itoa(i)] = &value{kind: typeString, str: "v"}
	}
	rebuildSizes(store)
	store.maxMemory = 1 << 40
	store.shrinkMaps() // a command boundary with all of it there
	require.Greater(t, heapAfterGC(), before+uint64(keys)*30)

	for i := 1; i < keys; i++ { // a mass expiry or delete
		store.remove("key:" + strconv.Itoa(i))
		store.recomputeSize("key:" + strconv.Itoa(i))
	}
	// What a save and the command's own bookkeeping would have taken by now: the
	// names of the deleted keys are not what is being measured.
	store.clearStale()
	store.touched = nil
	store.changed = map[string]struct{}{}
	store.shrinkMaps() // the next command

	require.Len(t, store.keys, 1)
	assert.Less(t, heapAfterGC(), before+3<<20, "the keyspace still holds its buckets")
	assert.Contains(t, store.keys, "key:0")
	assert.Len(t, store.sizes, 1)
	runtime.KeepAlive(store)
}

// Rebuilding must change nothing a client can see or the accounting can tell.
func TestRebuildingMapsChangesNothing(t *testing.T) {
	rng := rand.New(rand.NewSource(3))
	store := NewDatastore()
	setModel := map[string]struct{}{}
	hashModel := map[string]string{}
	zsetModel := map[string]float64{}

	check := func(step int) {
		if len(setModel) == 0 {
			require.NotContains(t, store.keys, "s", "step %d", step)
		} else {
			v := store.keys["s"]
			require.Len(t, v.set, len(setModel), "step %d", step)
			for m := range setModel {
				require.Contains(t, v.set, m, "step %d", step)
			}
			require.Equal(t, v.computePayload(), v.bytes, "step %d", step)
		}
		if len(hashModel) == 0 {
			require.NotContains(t, store.keys, "h", "step %d", step)
		} else {
			v := store.keys["h"]
			require.Equal(t, hashModel, v.hash, "step %d", step)
			require.Equal(t, v.computePayload(), v.bytes, "step %d", step)
		}
		if len(zsetModel) == 0 {
			require.NotContains(t, store.keys, "z", "step %d", step)
		} else {
			v := store.keys["z"]
			require.Equal(t, zsetModel, v.zset, "step %d", step)
			require.Equal(t, v.computePayload(), v.bytes, "step %d", step)
			// the cached order, if kept, still matches
			if v.zsortedOK {
				require.Len(t, v.zsorted, len(v.zset), "step %d", step)
			}
		}
	}

	for round := 0; round < 12; round++ {
		// grow well past the point where shrinking applies, then remove most of it
		for i := 0; i < 6000; i++ {
			m := fmt.Sprintf("m%d-%d", round, i)
			saddCommand(store, []string{"s", m})
			setModel[m] = struct{}{}
			hsetCommand(store, []string{"h", m, "v"})
			hashModel[m] = "v"
			zaddCommand(store, []string{"z", strconv.Itoa(i), m})
			zsetModel[m] = float64(i)
		}
		store.keys["z"].zsetSorted() // a warm order, so that removals have a cache to keep in step
		for m := range setModel {
			if rng.Intn(100) < 95 {
				sremCommand(store, []string{"s", m})
				delete(setModel, m)
				hdelCommand(store, []string{"h", m})
				delete(hashModel, m)
				zremCommand(store, []string{"z", m})
				delete(zsetModel, m)
			}
		}
		check(round)
	}
}

// --- a collection that peaked small and was cut back is charged for what it holds ---

// retainedAgainstCounted builds into a fresh store and returns the heap that was left behind and
// what the store counts for it. The heap is the whole process's, so something else moving it between
// the two readings (an earlier test's garbage freed late, a goroutine it left running, the race
// detector's own allocations) changes the figure, and as an unsigned difference once wrapped around
// to 18 quintillion in a run of the whole package under -race. The difference is signed, and a
// reading that is not positive is thrown away and taken again.
func retainedAgainstCounted(t *testing.T, build func(store *Datastore)) (real, counted int64) {
	t.Helper()
	for attempt := 0; attempt < 5; attempt++ {
		store := NewDatastore()
		store.maxMemory = 1 << 40
		before := int64(heapAfterGC())
		build(store)
		after := int64(heapAfterGC())
		rebuildSizes(store) // keeps store reachable until here, after the second reading
		real, counted = after-before, int64(store.memUsed)
		if real > 0 {
			return real, counted
		}
	}
	t.Skipf("no clean heap reading in 5 attempts (last difference %d): something else was freeing memory throughout", real)
	return real, counted
}

// A hash, set or sorted set that peaked just under the old threshold (1,024) and was
// cut to one member kept a table of about 1,000 slots that nothing counted: 150 to 250
// times the memory the store said it used. The same cut now leaves a table of a few
// slots a member, within a small multiple of the charge.
func TestSmallPeakCollectionsAreNotLeftHoldingTheirTables(t *testing.T) {
	const keys = 3000
	const peak = 1023
	cases := []struct {
		name  string
		fill  func(s *Datastore, key string)
		empty func(s *Datastore, key string)
		left  func(s *Datastore, key string) int
	}{
		{"hash (HDEL)",
			func(s *Datastore, k string) {
				args := []string{k}
				for i := 0; i < peak; i++ {
					args = append(args, "f"+strconv.Itoa(i), "v")
				}
				hsetCommand(s, args)
			},
			func(s *Datastore, k string) {
				args := []string{k}
				for i := 1; i < peak; i++ {
					args = append(args, "f"+strconv.Itoa(i))
				}
				hdelCommand(s, args)
			},
			func(s *Datastore, k string) int { return len(s.keys[k].hash) }},
		{"set (SREM)",
			func(s *Datastore, k string) {
				args := []string{k}
				for i := 0; i < peak; i++ {
					args = append(args, "m"+strconv.Itoa(i))
				}
				saddCommand(s, args)
			},
			func(s *Datastore, k string) {
				args := []string{k}
				for i := 1; i < peak; i++ {
					args = append(args, "m"+strconv.Itoa(i))
				}
				sremCommand(s, args)
			},
			func(s *Datastore, k string) int { return len(s.keys[k].set) }},
		{"sorted set (ZREM)",
			func(s *Datastore, k string) {
				args := []string{k}
				for i := 0; i < peak; i++ {
					args = append(args, strconv.Itoa(i), "m"+strconv.Itoa(i))
				}
				zaddCommand(s, args)
			},
			func(s *Datastore, k string) {
				args := []string{k}
				for i := 1; i < peak; i++ {
					args = append(args, "m"+strconv.Itoa(i))
				}
				zremCommand(s, args)
			},
			func(s *Datastore, k string) int { return len(s.keys[k].zset) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			realCount, counted := retainedAgainstCounted(t, func(store *Datastore) {
				for i := 0; i < keys; i++ {
					k := "k" + strconv.Itoa(i)
					tc.fill(store, k)
					tc.empty(store, k)
					require.Equal(t, 1, tc.left(store, k))
				}
			})
			t.Logf("real heap %d bytes, counted %d: %.1f times", realCount, counted, float64(realCount)/float64(counted))
			// 150 to 250 times before. The keys' own bookkeeping is in the real figure too,
			// so this is a loose bound on the table that is left, not an exact one.
			assert.Less(t, realCount, 8*counted, "the emptied collections hold tables the store does not count")
		})
	}
}

// Every size from just under the new threshold up: what a cut-back collection holds
// stays within a small multiple of what it is charged, whatever it peaked at.
func TestCutBackCollectionsStayWithinASmallMultipleOfTheirCharge(t *testing.T) {
	for _, peak := range []int{2, 8, 15, 16, 17, 40, 200, 1023, 1024, 5000} {
		t.Run(strconv.Itoa(peak), func(t *testing.T) {
			keys := 2000
			if peak >= 1000 {
				keys = 400 // the ratio does not depend on how many, and the big ones are slow under -race
			}
			realCount, counted := retainedAgainstCounted(t, func(store *Datastore) {
				for i := 0; i < keys; i++ {
					k := "k" + strconv.Itoa(i)
					args := []string{k}
					for j := 0; j < peak; j++ {
						args = append(args, "f"+strconv.Itoa(j), "v")
					}
					hsetCommand(store, args)
					del := []string{k}
					for j := 1; j < peak; j++ {
						del = append(del, "f"+strconv.Itoa(j))
					}
					hdelCommand(store, del)
				}
			})
			t.Logf("peak %d: real %d, counted %d: %.1f times", peak, realCount, counted, float64(realCount)/float64(counted))
			assert.Less(t, realCount, 6*counted)
		})
	}
}

/*
 * snapshot cost tests
 */
// --- a snapshot is charged what its members cost to hold ---------

// awkward returns members that exercise every encoding a collection has: plain
// UTF-8, quotes and backslashes (escaped, so they add quote characters), and bytes
// that are not UTF-8 (which send the collection down the base64 format).
func awkward(rng *rand.Rand, binary bool) string {
	n := rng.Intn(12)
	b := make([]byte, n)
	for i := range b {
		switch rng.Intn(5) {
		case 0:
			b[i] = '"'
		case 1:
			b[i] = '\\'
		case 2:
			if binary {
				b[i] = byte(0x80 + rng.Intn(128))
			} else {
				b[i] = 'x'
			}
		default:
			b[i] = byte('a' + rng.Intn(26))
		}
	}
	return string(b)
}

func randomCollections(rng *rand.Rand, binary bool) *Datastore {
	store := NewDatastore()
	for k := 0; k < 12; k++ {
		key := fmt.Sprintf("key%d", k)
		for m := 0; m < 1+rng.Intn(30); m++ {
			switch k % 4 {
			case 0:
				hsetCommand(store, []string{key, awkward(rng, binary), awkward(rng, binary)})
			case 1:
				saddCommand(store, []string{key, awkward(rng, binary)})
			case 2:
				rpushCommand(store, []string{key, awkward(rng, binary)})
			case 3:
				score := strconv.Itoa(rng.Intn(100)) + ".5"
				if binary && rng.Intn(4) == 0 {
					score = "inf" // not representable in the JSON object form, so the pair form is used
				}
				zaddCommand(store, []string{key, score, awkward(rng, binary)})
			}
		}
	}
	return store
}

// The estimate is what decodeSnapshot checks before anything is built, so it must
// never be below what the values will turn out to hold.
func TestSnapshotEntryCostNeverUnderestimates(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	checked := 0
	for round := 0; round < 300; round++ {
		store := randomCollections(rng, round%2 == 1)
		entries := encodeSaved(collectSave(store, false))
		for name, val := range entries {
			if strings.HasPrefix(name, stringPrefix) || strings.HasPrefix(name, expirePrefix) {
				continue
			}
			v := store.keys[name[2:]]
			require.NotNil(t, v, name)
			assert.GreaterOrEqual(t, snapshotEntryCost(name, val), approxSize(name[2:], v),
				"round %d, %s: the estimate is below what the store will hold; encoding %q", round, name, val)
			checked++
		}
	}
	require.Greater(t, checked, 3000)
}

// And it is not so far above that a snapshot that fits is refused: a replica's
// budget is --maxmemory, which is on the scale of approxSize.
func TestSnapshotEntryCostIsCloseForOrdinaryData(t *testing.T) {
	store := NewDatastore()
	for i := 0; i < 2000; i++ {
		member := fmt.Sprintf("member-number-%06d", i) // 20 bytes
		hsetCommand(store, []string{"h", member, "some value of a typical size"})
		saddCommand(store, []string{"s", member})
		rpushCommand(store, []string{"l", member})
		zaddCommand(store, []string{"z", strconv.Itoa(i), member})
	}
	entries := encodeSaved(collectSave(store, false))

	for name, val := range entries {
		v := store.keys[name[2:]]
		cost, held := snapshotEntryCost(name, val), approxSize(name[2:], v)
		assert.GreaterOrEqual(t, cost, held, name)
		assert.LessOrEqual(t, float64(cost), float64(held)*1.1, "%s: the estimate of %d is far from the %d held", name, cost, held)
	}
}

// The case from the review: a few bytes a member on the wire, a lot more once held.
func TestDecodeSnapshotRefusesAHostileCompactCollection(t *testing.T) {
	const members = 50_000
	items := make([]string, members) // distinct, or a set would collapse them
	for i := range items {
		items[i] = "a" + strconv.Itoa(i)
	}
	entries := map[string][]byte{
		listPrefix + "big-list": encodeStrings(items),
		setPrefix + "big-set":   encodeStrings(items),
	}
	payload, err := encodeSnapshot(entries)
	require.NoError(t, err)

	// What it used to be charged: the wire size, about half a megabyte...
	var wire int64
	for k, v := range entries {
		wire += int64(len(k)+len(v)) + keyOverhead
	}
	budget := wire * 2
	require.Less(t, wire, budget)

	// ...so a budget twice that let it through. Now each member is charged too.
	_, err = decodeSnapshot(payload, budget)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "would take more than")

	// With room for what it really costs, the same snapshot loads.
	decoded, err := decodeSnapshot(payload, wire+2*members*(listElemOverhead+setMemberOverhead))
	require.NoError(t, err)
	_, accounted := prepareReplLoad(decoded)
	assert.Greater(t, accounted, budget, "the case really was one the wire size under-charged")
}

func TestDecodeSnapshotAcceptsASnapshotThatFits(t *testing.T) {
	rng := rand.New(rand.NewSource(11))
	store := randomCollections(rng, true)
	payload, err := encodeSnapshot(encodeSaved(collectSave(store, false)))
	require.NoError(t, err)

	var held int64
	for k, v := range store.keys {
		held += approxSize(k, v)
	}
	decoded, err := decodeSnapshot(payload, held*2)
	require.NoError(t, err)
	assert.Equal(t, len(store.keys), len(decoded))
}

/*
 * snapshot gate tests
 */
// --- snapshots held for replicas are bounded in total -----------------------

func TestSnapshotGateAdmitsWhatFitsAndRefusesWhatDoesNot(t *testing.T) {
	g := newSnapshotGate(1000)
	r1, ok := g.admit(600)
	require.True(t, ok)
	_, ok = g.admit(600)
	assert.False(t, ok, "600 beside 600 is over 1000")
	r2, ok := g.admit(400)
	assert.True(t, ok, "400 beside 600 just fits")

	r1()
	r1() // releasing twice gives back nothing more
	assert.EqualValues(t, 400, g.inFlight)
	r3, ok := g.admit(600)
	assert.True(t, ok, "and there is room again")
	r2()
	r3()
	assert.Zero(t, g.inFlight)
	assert.Zero(t, g.count)
}

func TestSnapshotGateAlwaysAdmitsTheOnlyOneSoABigDatasetCanStillReplicate(t *testing.T) {
	g := newSnapshotGate(1000)
	release, ok := g.admit(50_000) // 50x the limit: still the only snapshot in flight
	require.True(t, ok)
	_, ok = g.admit(1)
	assert.False(t, ok, "but nothing is added beside it")
	release()
	_, ok = g.admit(50_000)
	assert.True(t, ok, "the next one goes ahead once it is done")
}

func TestANilSnapshotGateIsNoLimit(t *testing.T) {
	assert.Nil(t, newSnapshotGate(0))
	assert.Nil(t, newSnapshotGate(-1))
	var g *snapshotGate
	release, ok := g.admit(1 << 40)
	require.True(t, ok)
	release()
}

func TestSnapshotGateIsSafeUnderConcurrency(t *testing.T) {
	g := newSnapshotGate(1000)
	var wg sync.WaitGroup
	for range 64 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 200 {
				if release, ok := g.admit(300); ok {
					release()
				}
			}
		}()
	}
	wg.Wait()
	assert.Zero(t, g.inFlight)
	assert.Zero(t, g.count)
}

// What four SYNC connections that never read used to take: a snapshot each.
func TestSYNCsThatDoNotDrainAreRefusedOnceTheSnapshotMemoryIsSpoken(t *testing.T) {
	store := NewDatastore()
	store.syncInterval, store.principalSyncInterval = 0, 0
	cmdChan := processor(t, store)
	value := strings.Repeat("v", 10_000)
	for i := range 100 {
		require.Equal(t, okReply, run(cmdChan, "SET", "k"+strings.Repeat("x", i), value)) // about 1 MB
	}
	// The gate is read by the writer goroutine; set it through the store's own
	// serialisation point by doing it while the processor is idle.
	store.snapshotGate = newSnapshotGate(2 << 20) // room for about one snapshot: 1 MB x the memory factor

	first := replSync(cmdChan, "user:a")
	require.Empty(t, first.err, "the first is admitted")
	require.NotNil(t, first.release)

	second := replSync(cmdChan, "user:b")
	assert.Equal(t, errSyncBusy, second.err, "a second would hold another copy of the dataset while the first is still being drained")
	assert.Nil(t, second.release)
	third := replSync(cmdChan, "user:c")
	assert.Equal(t, errSyncBusy, third.err)

	first.done() // the first snapshot has been written
	again := replSync(cmdChan, "user:b")
	assert.Empty(t, again.err, "and the next replica is served once it has")
	again.done()
}

func TestARefusedSYNCRegistersNothing(t *testing.T) {
	store := NewDatastore()
	store.syncInterval, store.principalSyncInterval = 0, 0
	cmdChan := processor(t, store)
	for i := range 50 {
		require.Equal(t, okReply, run(cmdChan, "SET", "k"+strings.Repeat("x", i), strings.Repeat("v", 10_000)))
	}
	store.snapshotGate = newSnapshotGate(1)

	first := replSync(cmdChan, "user:a")
	require.Empty(t, first.err)
	for range 5 {
		require.Equal(t, errSyncBusy, replSync(cmdChan, "user:b").err)
	}
	// Three refusals later the principal still has all its slots, and the store
	// has one replica attached.
	cmdChan <- CkvCommand{Op: "REPLDETACH", ReplicaID: first.id}
	first.done() // what serveReplica does when the connection ends
	assert.Empty(t, replSync(cmdChan, "user:b").err, "a refusal costs the principal nothing")
}

func TestWithNoSnapshotLimitEveryReplicaIsServedAsBefore(t *testing.T) {
	store := NewDatastore()
	store.syncInterval, store.principalSyncInterval = 0, 0
	cmdChan := processor(t, store)
	require.Equal(t, okReply, run(cmdChan, "SET", "k", "v"))
	for i := range 4 {
		r := replSync(cmdChan, "user:"+string(rune('a'+i)))
		assert.Empty(t, r.err)
		r.done()
	}
}

// --- a SYNC costs the writer little, and cannot hold the gate for hours ---

func TestSnapshotEstimateIsReusedForASecondAndNotSummedAgain(t *testing.T) {
	store := NewDatastore()
	store.snapshotGate = newSnapshotGate(1 << 30)
	require.Equal(t, defaultSnapshotEstimateTTL, store.snapshotEstimateTTL)
	for i := range 100 {
		runCmd(store, "SET", "k"+strconv.Itoa(i), strings.Repeat("v", 1000))
	}
	first := store.snapshotEstimate()
	require.Positive(t, first)

	for i := range 100 {
		runCmd(store, "SET", "more"+strconv.Itoa(i), strings.Repeat("v", 1000))
	}
	assert.Equal(t, first, store.snapshotEstimate(), "a second-old sum is reused: no scan of the keyspace for each SYNC")

	store.snapshotEstimateAt = time.Now().Add(-2 * time.Second)
	assert.Greater(t, store.snapshotEstimate(), first, "and it is made afresh once it is old")

	refreshed := store.snapshotEstimate()
	store.snapshotEstimateTTL = 0
	runCmd(store, "SET", "again", strings.Repeat("v", 1000))
	assert.Greater(t, store.snapshotEstimate(), refreshed, "with no TTL it is exact")
}

func TestASYNCRefusedAsBusyStartsThePrincipalsCooldownButNotEveryonesAndASecondIsTooSoon(t *testing.T) {
	store := NewDatastore()
	store.syncInterval = 0
	store.principalSyncInterval = time.Minute
	cmdChan := processor(t, store)
	for i := range 50 {
		require.Equal(t, okReply, run(cmdChan, "SET", "k"+strings.Repeat("x", i), strings.Repeat("v", 10_000)))
	}
	store.snapshotGate = newSnapshotGate(1)

	first := replSync(cmdChan, "user:a")
	require.Empty(t, first.err)
	t.Cleanup(first.done)

	assert.Equal(t, errSyncBusy, replSync(cmdChan, "user:b").err)
	assert.Equal(t, errSyncTooSoon, replSync(cmdChan, "user:b").err, "the same user cannot make the writer check the gate again straight away")
	assert.Equal(t, errSyncBusy, replSync(cmdChan, "user:c").err, "another user is not held back by user:b's refusal")
}

func TestASnapshotThatIsNotTakenInTimeIsCutOffAndGivesTheGateBack(t *testing.T) {
	prevBase, prevRate := replSyncBase, replSyncMinRate
	replSyncBase, replSyncMinRate = 150*time.Millisecond, 1<<40
	t.Cleanup(func() { replSyncBase, replSyncMinRate = prevBase, prevRate })

	store := NewDatastore()
	store.syncInterval, store.principalSyncInterval = 0, 0
	cmdChan := processor(t, store)
	for i := range 20 {
		require.Equal(t, okReply, run(cmdChan, "SET", "k"+strings.Repeat("x", i), strings.Repeat("v", 1000)))
	}
	store.snapshotGate = newSnapshotGate(1)

	// A peer that sends SYNC and never reads the snapshot (a pipe has no buffer, so
	// the write blocks at once).
	serverConn, clientConn := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		handleConnection(serverConn, cmdChan, "", nil, newClientRegistry(), func() {}, nil)
	}()
	t.Cleanup(func() { _ = clientConn.Close(); <-done })
	_, err := clientConn.Write([]byte("SYNC\r\n"))
	require.NoError(t, err)

	require.Eventually(t, func() bool { return store.snapshotGate.inFlightNow() > 0 }, 2*time.Second, 5*time.Millisecond, "the SYNC holds the gate")
	require.Eventually(t, func() bool { return store.snapshotGate.inFlightNow() == 0 }, 3*time.Second, 10*time.Millisecond,
		"the slow reader is cut off at the snapshot deadline and the gate is free for a real replica")
}

// inFlightNow is what the gate holds, read under its lock.
func (g *snapshotGate) inFlightNow() int64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.inFlight
}

/*
 * string memory tests
 */
// --- An edit must not leave APPEND's buffer behind ---------------

func TestEveryStringWriteDropsAppendsBuffer(t *testing.T) {
	appended := func(t *testing.T) (*Datastore, *value) {
		t.Helper()
		store := NewDatastore()
		setCommand(store, []string{"k", "100"})
		require.Equal(t, integer(4), appendCommand(store, []string{"k", "5"}))
		v := store.keys["k"]
		require.NotNil(t, v.strbuf, "APPEND leaves its buffer")
		return store, v
	}

	for name, edit := range map[string]func(store *Datastore){
		"INCR":        func(s *Datastore) { incrCommand(s, []string{"k"}) },
		"INCRBYFLOAT": func(s *Datastore) { incrbyfloatCommand(s, []string{"k", "0.5"}) },
	} {
		t.Run(name, func(t *testing.T) {
			store, v := appended(t)
			edit(store)
			assert.Nil(t, v.strbuf, "the old buffer, up to twice the string's size, would stay reachable and unaccounted")
		})
	}

	// SETRANGE and SETBIT keep a buffer, the one they edit in place,
	// but never one bigger than the string by more than a little: APPEND's
	// buffer, up to twice the string, is not carried over.
	for name, edit := range map[string]func(store *Datastore){
		"SETRANGE": func(s *Datastore) { setrangeCommand(s, []string{"k", "0", "x"}) },
		"SETBIT":   func(s *Datastore) { setbitCommand(s, []string{"k", "0", "1"}) },
	} {
		t.Run(name, func(t *testing.T) {
			const size = 1 << 20
			store := NewDatastore()
			require.Equal(t, integer(size), appendCommand(store, []string{"k", strings.Repeat("a", size)}))
			v := store.keys["k"]
			require.Greater(t, cap(v.strbuf), size+size/4+ownedSlackKept, "APPEND left a buffer well over the string's size")
			edit(store)
			assert.LessOrEqual(t, cap(v.strbuf)-len(v.str), len(v.str)/4+ownedSlackKept, "the old buffer, up to twice the string's size, would stay reachable")
			assert.Equal(t, int64(cap(v.strbuf)-len(v.strbuf)), v.strSlack(), "and what it keeps is what the store counts")
		})
	}
}

// heapAfterGC is in list_retention_test.go.
func TestEditedAppendedStringsHoldWhatTheStoreSays(t *testing.T) {
	const (
		keys = 6
		size = 8 << 20
	)
	store := NewDatastore()
	before := heapAfterGC()
	for i := 0; i < keys; i++ {
		k := "k" + strconv.Itoa(i)
		appendCommand(store, []string{k, strings.Repeat("a", size)}) // leaves a buffer of about twice that
		appendCommand(store, []string{k, "b"})
		setrangeCommand(store, []string{k, "0", "x"})
	}

	held := heapAfterGC() - before
	assert.Less(t, held, uint64(keys*size*3/2), "the heap holds %d MiB for %d MiB of strings: the buffers APPEND left are still there", held>>20, keys*size>>20)
	runtime.KeepAlive(store)
}

// --- M2: SETRANGE and SETBIT --------------------------------------------------------

func TestSetrangeAndSetbitResults(t *testing.T) {
	store := NewDatastore()

	assert.Equal(t, integer(7), setrangeCommand(store, []string{"k", "3", "abcd"}), "pads with zero bytes up to the offset")
	assert.Equal(t, "\x00\x00\x00abcd", store.keys["k"].str)
	assert.Equal(t, integer(7), setrangeCommand(store, []string{"k", "1", "XY"}), "overwrites inside")
	assert.Equal(t, "\x00XYabcd", store.keys["k"].str)
	assert.Equal(t, integer(9), setrangeCommand(store, []string{"k", "7", "ef"}), "extends")
	assert.Equal(t, "\x00XYabcdef", store.keys["k"].str)

	// An empty value changes nothing and does not pad (it used to, to the offset).
	assert.Equal(t, integer(9), setrangeCommand(store, []string{"k", "60000000", ""}))
	assert.Equal(t, "\x00XYabcdef", store.keys["k"].str)
	assert.Equal(t, integer(0), setrangeCommand(store, []string{"absent", "5", ""}))
	assert.NotContains(t, store.keys, "absent")

	assert.Equal(t, integer(0), setbitCommand(store, []string{"b", "9", "1"}))
	assert.Equal(t, "\x00\x40", store.keys["b"].str)
	assert.Equal(t, integer(1), setbitCommand(store, []string{"b", "9", "0"}), "returns the old bit")
	assert.Equal(t, "\x00\x00", store.keys["b"].str)
	assert.Equal(t, integer(0), setbitCommand(store, []string{"b", "30", "0"}), "setting 0 past the end still extends, as before")
	assert.Equal(t, 4, len(store.keys["b"].str))
}

// A string's bytes are shared freely (a save's copy, COPY, a replica's
// snapshot), so an edit has to leave the old string alone.
func TestSetrangeAndSetbitNeverMutateTheOldString(t *testing.T) {
	store := NewDatastore()
	setCommand(store, []string{"k", "hello world"})
	shared := store.keys["k"].str
	frozen := strings.Clone(shared)

	setrangeCommand(store, []string{"k", "0", "J"})
	setbitCommand(store, []string{"k", "1", "1"})
	setrangeCommand(store, []string{"k", "20", "!"})

	assert.Equal(t, frozen, shared, "the string a save or a COPY holds was changed under it")
	assert.Equal(t, "Jello world", store.keys["k"].str[:11])
}

func TestSetbitThatChangesNothingCopiesNothing(t *testing.T) {
	store := NewDatastore()
	setCommand(store, []string{"k", strings.Repeat("\xff", 1<<20)})
	before := unsafe.StringData(store.keys["k"].str)

	assert.Equal(t, integer(1), setbitCommand(store, []string{"k", "100", "1"}))

	assert.Same(t, before, unsafe.StringData(store.keys["k"].str), "the 1 MiB value was rewritten for a bit that was already set")
}

// --- The growth budget ----------------------------------------------------------

func budgetStore(policy string, maxMemory int64, others int) *Datastore {
	store := NewDatastore()
	for i := 0; i < others; i++ {
		setCommand(store, []string{fmt.Sprintf("other%d", i), "0123456789"})
	}
	store.evictionPolicy = policy
	rebuildSizes(store)
	store.maxMemory = maxMemory
	return store
}

func TestACommandThatCanNeverFitEvictsNothing(t *testing.T) {
	for _, cmd := range [][]string{
		{"SETRANGE", "x", "50000000", "a"},
		{"SETBIT", "x", "400000000", "1"},
	} {
		store := budgetStore("allkeys-random", 10<<20, 1000)
		keys := len(store.keys)

		assert.False(t, store.checkGrowthBudget(cmd[0], cmd[1:]), "%v: far more than the whole budget", cmd)

		assert.Equal(t, keys, len(store.keys), "%v: refused, so nothing else should have been thrown away for it", cmd)
		assert.Zero(t, store.evictedKeys)
	}
}

func TestACommandThatFitsOnceSomethingIsEvictedStillEvicts(t *testing.T) {
	store := budgetStore("allkeys-random", 0, 1000)
	store.maxMemory = store.memUsed + 1000 // nearly full

	require.True(t, store.checkGrowthBudget("SET", []string{"new", strings.Repeat("v", 5000)}))

	assert.Greater(t, store.evictedKeys, int64(0))
}

func TestEditsInsideAnExistingValueAreNotCountedAsGrowth(t *testing.T) {
	store := NewDatastore()
	setCommand(store, []string{"big", strings.Repeat("a", 600<<10)})
	setCommand(store, []string{"other", "v"})
	store.evictionPolicy = "allkeys-random"
	rebuildSizes(store)
	store.maxMemory = store.memUsed + 10<<10 // 10 KiB of headroom on a 600 KiB value

	assert.Equal(t, int64(0), store.estimateGrowth("SETRANGE", []string{"big", "500000", "x"}))
	assert.Equal(t, int64(0), store.estimateGrowth("SETBIT", []string{"big", strconv.Itoa(500000 * 8), "1"}))
	assert.True(t, store.checkGrowthBudget("SETRANGE", []string{"big", "500000", "x"}))
	assert.True(t, store.checkGrowthBudget("SETBIT", []string{"big", strconv.Itoa(500000 * 8), "1"}))
	assert.Zero(t, store.evictedKeys, "an edit that adds nothing must not evict anything")

	// Growing it counts only what it adds, not the whole new length: the new length
	// less the old, and the room the buffer is given to grow in.
	reserve := func(n int64) int64 { return min(max(2*n, 64), max(n, int64(maxBulkLength))) }
	grow := store.estimateGrowth("SETRANGE", []string{"big", strconv.Itoa(700 << 10), "x"})
	assert.Equal(t, reserve(700<<10+1)-(600<<10), grow)

	// A key that does not exist yet is all growth, and costs a key, and its name (a name of 60 KB was not counted).
	assert.Equal(t, reserve(1000)+keyOverhead+int64(len("new")), store.estimateGrowth("SETRANGE", []string{"new", "999", "x"}))
	assert.Equal(t, reserve(1)+keyOverhead+int64(len("new")), store.estimateGrowth("SETBIT", []string{"new", "0", "1"}))
	assert.Equal(t, int64(0), store.estimateGrowth("SETRANGE", []string{"big", "999999999", ""}), "an empty value changes nothing")
}

// The buffer a growing string is given is held by the key, so a command that
// leaves a 32 MiB string in a 64 MiB buffer is counted at the 64 MiB.
func TestAGrowingStringIsEstimatedAtItsBufferNotJustItsLength(t *testing.T) {
	store := NewDatastore()
	store.maxMemory = 40 << 20
	store.noEvict = true
	est := store.estimateGrowth("SETBIT", []string{"k", "268435455", "1"}) // a 32 MiB string
	assert.Greater(t, est, int64(40<<20), "the 64 MiB buffer is over the budget")
	assert.False(t, store.checkGrowthBudget("SETBIT", []string{"k", "268435455", "1"}), "so it is refused, where it used to be let through to 1.6 times the limit")
	assert.True(t, store.checkGrowthBudget("SETBIT", []string{"k", "1000", "1"}), "a small one is not")
}

/*
 * sync not ready tests
 */
// --- a replica does not serve SYNC until it is itself in sync ---

func TestAReplicaThatHasNotSyncedRefusesSync(t *testing.T) {
	env := newTxnEnv(t)
	env.repl.isReplica.Store(true) // REPLICAOF was given; no snapshot has been loaded

	// A refused SYNC ends the connection, so each attempt is on its own.
	assert.Equal(t, errSyncNotReady, env.client("", nil).send("SYNC"), "its data is not a copy of its primary's")

	env.repl.synced.Store(true) // the snapshot is loaded
	reply := env.client("", nil).send("SYNC")
	assert.True(t, strings.HasPrefix(reply, "$"), "now it is, and serves one: %q", reply)
}

func TestAReplicaWhoseStreamOverflowedRefusesSyncUntilItSyncsAgain(t *testing.T) {
	env := newTxnEnv(t)
	env.repl.isReplica.Store(true)
	env.repl.synced.Store(true)
	env.repl.overflowed() // past the memory ceiling: no longer a copy of its primary
	require.False(t, env.repl.synced.Load())
	c := env.client("", nil)

	assert.Equal(t, errSyncNotReady, c.send("SYNC"))
}

func TestAPrimaryServesSyncWhateverTheSyncedFlagSays(t *testing.T) {
	env := newTxnEnv(t) // not a replica: its data is the original
	c := env.client("", nil)

	assert.True(t, strings.HasPrefix(c.send("SYNC"), "$"))
}

// Every refused SYNC wrote an unrated log line, to any client with the right to ask, as fast as it liked.
// connLog is there for that.
func TestRefusedSyncsDoNotFloodTheLog(t *testing.T) {
	logs := &lockedBuilder{}
	log.SetOutput(logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	prev := connLog
	connLog = newLogLimiter(10*time.Second, 5)
	t.Cleanup(func() { connLog = prev })
	env := newTxnEnv(t)
	env.repl.isReplica.Store(true) // not synced: every SYNC is refused

	for range 60 {
		require.Equal(t, errSyncNotReady, env.client("", nil).send("SYNC"))
	}

	assert.LessOrEqual(t, strings.Count(logs.String(), "refusing SYNC"), 6, "five, and a summary of the rest when the window turns over: %q", logs.String())
	assert.Positive(t, strings.Count(logs.String(), "refusing SYNC"))

	// The other refusal, a SYNC from this server's own id, is limited the same way.
	logs = &lockedBuilder{}
	log.SetOutput(logs)
	connLog = newLogLimiter(10*time.Second, 5)
	env.repl.id = "this-server"
	for range 60 {
		require.Equal(t, "-ERR "+errReplicaOfSelf.Error()+"\r\n", env.client("", nil).send("SYNC this-server"))
	}
	assert.LessOrEqual(t, strings.Count(logs.String(), "refusing SYNC"), 6, logs.String())
	assert.Positive(t, strings.Count(logs.String(), "refusing SYNC"))
}

// The loop refusal and the not-synced refusal shared one limiter key, five lines in ten seconds: a burst of one
// used the lines up and hid the other.
func TestABurstOfOneSyncRefusalDoesNotHideAnother(t *testing.T) {
	logs := &lockedBuilder{}
	log.SetOutput(logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	prev := connLog
	connLog = newLogLimiter(10*time.Second, 5)
	t.Cleanup(func() { connLog = prev })
	env := newTxnEnv(t)
	env.repl.id = "this-server"
	env.repl.isReplica.Store(true) // not synced

	for range 30 { // a SYNC from this server's own id: refused as a loop, 30 times
		require.Equal(t, "-ERR "+errReplicaOfSelf.Error()+"\r\n", env.client("", nil).send("SYNC this-server"))
	}
	require.Equal(t, errSyncNotReady, env.client("", nil).send("SYNC"))

	assert.Contains(t, logs.String(), "has not completed a sync with its own primary", "the not-synced refusal is logged, whatever the loop refusals used up: %q", logs.String())
	assert.Contains(t, logs.String(), "REPLICAOF target is this server", "and the loop ones are, within their own limit")
}

/*
 * touch noop tests
 */
// --- a command that changed nothing does not touch its key ---

// A write that finds nothing to change leaves the key out of the incremental
// save's changed set and does not abort a WATCHer, and one that changes
// something does both. The second half is what stops the first from being done by
// removing a touch that was needed.
func TestOnlyAWriteThatChangedSomethingTouchesItsKey(t *testing.T) {
	type step struct {
		setup  [][]string
		cmd    []string
		touchd bool
	}
	cases := map[string]step{
		"hdel absent":            {[][]string{{"HSET", "k", "f", "v", "g", "w"}}, []string{"HDEL", "k", "nope"}, false},
		"hdel present":           {[][]string{{"HSET", "k", "f", "v", "g", "w"}}, []string{"HDEL", "k", "f"}, true},
		"srem absent":            {[][]string{{"SADD", "k", "a", "b"}}, []string{"SREM", "k", "z"}, false},
		"srem present":           {[][]string{{"SADD", "k", "a", "b"}}, []string{"SREM", "k", "a"}, true},
		"lpop count 0":           {[][]string{{"RPUSH", "k", "a", "b"}}, []string{"LPOP", "k", "0"}, false},
		"rpop count 0":           {[][]string{{"RPUSH", "k", "a", "b"}}, []string{"RPOP", "k", "0"}, false},
		"lpop":                   {[][]string{{"RPUSH", "k", "a", "b"}}, []string{"LPOP", "k"}, true},
		"rpop count 2":           {[][]string{{"RPUSH", "k", "a", "b", "c"}}, []string{"RPOP", "k", "2"}, true},
		"lrem no match":          {[][]string{{"RPUSH", "k", "a", "b"}}, []string{"LREM", "k", "0", "z"}, false},
		"lrem no match from end": {[][]string{{"RPUSH", "k", "a", "b"}}, []string{"LREM", "k", "-1", "z"}, false},
		"lrem match":             {[][]string{{"RPUSH", "k", "a", "b"}}, []string{"LREM", "k", "0", "a"}, true},
		"lrem match from end":    {[][]string{{"RPUSH", "k", "a", "b"}}, []string{"LREM", "k", "-1", "b"}, true},
		"lset out of range":      {[][]string{{"RPUSH", "k", "a"}}, []string{"LSET", "k", "5", "x"}, false},
		"lset":                   {[][]string{{"RPUSH", "k", "a"}}, []string{"LSET", "k", "0", "x"}, true},
		"linsert no pivot":       {[][]string{{"RPUSH", "k", "a"}}, []string{"LINSERT", "k", "BEFORE", "z", "x"}, false},
		"linsert":                {[][]string{{"RPUSH", "k", "a"}}, []string{"LINSERT", "k", "BEFORE", "a", "x"}, true},
		"ltrim":                  {[][]string{{"RPUSH", "k", "a", "b", "c"}}, []string{"LTRIM", "k", "0", "1"}, true},
		"lmove":                  {[][]string{{"RPUSH", "k", "a", "b"}}, []string{"LMOVE", "k", "d", "LEFT", "RIGHT"}, true},
		"lmove onto itself":      {[][]string{{"RPUSH", "k", "a", "b"}}, []string{"LMOVE", "k", "k", "LEFT", "RIGHT"}, true},
		"zrem absent":            {[][]string{{"ZADD", "k", "1", "a", "2", "b"}}, []string{"ZREM", "k", "z"}, false},
		"zrem present":           {[][]string{{"ZADD", "k", "1", "a", "2", "b"}}, []string{"ZREM", "k", "a"}, true},
		"zremrangebyscore none":  {[][]string{{"ZADD", "k", "1", "a", "2", "b"}}, []string{"ZREMRANGEBYSCORE", "k", "5", "6"}, false},
		"zremrangebyscore":       {[][]string{{"ZADD", "k", "1", "a", "2", "b"}}, []string{"ZREMRANGEBYSCORE", "k", "1", "1"}, true},
		"zremrangebyrank none":   {[][]string{{"ZADD", "k", "1", "a", "2", "b"}}, []string{"ZREMRANGEBYRANK", "k", "5", "6"}, false},
		"zremrangebyrank":        {[][]string{{"ZADD", "k", "1", "a", "2", "b"}}, []string{"ZREMRANGEBYRANK", "k", "0", "0"}, true},
		"spop count 0":           {[][]string{{"SADD", "k", "a", "b"}}, []string{"SPOP", "k", "0"}, false},
		"spop":                   {[][]string{{"SADD", "k", "a", "b"}}, []string{"SPOP", "k"}, true},
		"smove no such member":   {[][]string{{"SADD", "k", "a", "b"}}, []string{"SMOVE", "k", "d", "z"}, false},
		"smove":                  {[][]string{{"SADD", "k", "a", "b"}}, []string{"SMOVE", "k", "d", "a"}, true},
		"smove onto itself":      {[][]string{{"SADD", "k", "a", "b"}}, []string{"SMOVE", "k", "k", "a"}, false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			store := NewDatastore()
			for _, s := range tc.setup {
				runCmd(store, s[0], s[1:]...)
			}
			store.takeChanged()
			store.versions["k"] = 0

			runCmd(store, tc.cmd[0], tc.cmd[1:]...)

			_, inChanged := store.changed["k"]
			assert.Equal(t, tc.touchd, inChanged, "in the changed set")
			assert.Equal(t, tc.touchd, store.versions["k"] > 0, "a WATCHer's version moved")
		})
	}
}

// --- LMOVE and SMOVE onto the same key keep its TTL ---

func TestLmoveOntoItselfKeepsASingleElementListAndItsTTL(t *testing.T) {
	for _, dirs := range [][2]string{{"LEFT", "RIGHT"}, {"RIGHT", "LEFT"}, {"LEFT", "LEFT"}, {"RIGHT", "RIGHT"}} {
		store := NewDatastore()
		runCmd(store, "RPUSH", "l", "a")
		runCmd(store, "EXPIRE", "l", "100")

		assert.Equal(t, "$1\r\na\r\n", runCmd(store, "LMOVE", "l", "l", dirs[0], dirs[1]), "%v", dirs)

		assert.Equal(t, ":1\r\n", runCmd(store, "LLEN", "l"), "%v", dirs)
		ttl := runCmd(store, "TTL", "l")
		assert.NotEqual(t, ":-1\r\n", ttl, "%v: the TTL survived", dirs)
		assert.NotEqual(t, ":-2\r\n", ttl, "%v", dirs)
	}
}

func TestLmoveOntoItselfStillRotatesALongerList(t *testing.T) {
	store := NewDatastore()
	runCmd(store, "RPUSH", "l", "a", "b", "c")
	runCmd(store, "EXPIRE", "l", "100")

	runCmd(store, "LMOVE", "l", "l", "LEFT", "RIGHT")

	assert.Equal(t, []string{"b", "c", "a"}, store.keys["l"].list)
	assert.NotEqual(t, ":-1\r\n", runCmd(store, "TTL", "l"))
	// And the accounting of the list is what a recount says.
	v := store.keys["l"]
	counted := v.payloadSize()
	v.invalidateSize()
	assert.Equal(t, v.payloadSize(), counted)
}

func TestLmoveToAnotherKeyStillEmptiesAndRemovesTheSource(t *testing.T) {
	store := NewDatastore()
	runCmd(store, "RPUSH", "l", "a")

	runCmd(store, "LMOVE", "l", "d", "LEFT", "RIGHT")

	assert.NotContains(t, store.keys, "l")
	assert.Equal(t, []string{"a"}, store.keys["d"].list)
}

func TestSmoveOntoItselfKeepsASingleMemberSetAndItsTTL(t *testing.T) {
	store := NewDatastore()
	runCmd(store, "SADD", "s", "a")
	runCmd(store, "EXPIRE", "s", "100")

	assert.Equal(t, ":1\r\n", runCmd(store, "SMOVE", "s", "s", "a"))
	assert.Equal(t, ":0\r\n", runCmd(store, "SMOVE", "s", "s", "z"), "not a member: nothing to move")

	assert.Contains(t, store.keys["s"].set, "a")
	ttl := runCmd(store, "TTL", "s")
	assert.NotEqual(t, ":-1\r\n", ttl, "the TTL survived")
	assert.NotEqual(t, ":-2\r\n", ttl)
}

// --- one command does not expire a whole bulk of keys ---

// storeWithLapsedKeys has n keys whose TTL has passed and, if live is set, one that
// has not.
func storeWithLapsedKeys(t *testing.T, n int, live bool) *Datastore {
	t.Helper()
	store := NewDatastore()
	now := time.Now()
	store.now = func() time.Time { return now }
	for i := range n {
		runCmd(store, "SET", "gone"+strconv.Itoa(i), "v")
		runCmd(store, "PEXPIRE", "gone"+strconv.Itoa(i), "10")
	}
	if live {
		runCmd(store, "SET", "alive", "v")
	}
	store.now = func() time.Time { return now.Add(time.Second) }
	return store
}

func TestRandomkeyExpiresAtMostACapOfKeysAndStillNeverReturnsAnExpiredOne(t *testing.T) {
	const lapsed = 5 * lazyExpiryPerCommand
	store := storeWithLapsedKeys(t, lapsed, true)

	for range 5 {
		assert.Equal(t, "$5\r\nalive\r\n", runCmd(store, "RANDOMKEY"))
	}
	assert.LessOrEqual(t, store.expiredKeys, int64(5*lazyExpiryPerCommand))

	// Each command takes no more than the cap off the stock.
	store = storeWithLapsedKeys(t, lapsed, true)
	before := len(store.keys)
	assert.Equal(t, "$5\r\nalive\r\n", runCmd(store, "RANDOMKEY"))
	assert.GreaterOrEqual(t, len(store.keys), before-lazyExpiryPerCommand, "one command removed more than the cap")
}

func TestRandomkeyWithNothingLiveRemovesACapAndReplies(t *testing.T) {
	store := storeWithLapsedKeys(t, 3*lazyExpiryPerCommand, false)

	assert.Equal(t, nilBulk, runCmd(store, "RANDOMKEY"), "no key is live")
	assert.Equal(t, 2*lazyExpiryPerCommand, len(store.keys), "the cap, no more")
	assert.Equal(t, nilBulk, runCmd(store, "RANDOMKEY"))
	assert.Equal(t, lazyExpiryPerCommand, len(store.keys))
}

func TestKeysExpiresAtMostACapOfKeysAndListsOnlyLiveOnes(t *testing.T) {
	store := storeWithLapsedKeys(t, 3*lazyExpiryPerCommand, true)

	assert.Equal(t, "*1\r\n$5\r\nalive\r\n", runCmd(store, "KEYS", "*"), "nothing expired is listed")
	assert.Equal(t, 2*lazyExpiryPerCommand+1, len(store.keys), "the cap, no more")
	for range 2 {
		runCmd(store, "KEYS", "*")
	}
	assert.Equal(t, 1, len(store.keys), "and the next commands finish it")
}

// SCAN was left out of the cap, and its COUNT is the client's to choose.
func TestScanExpiresAtMostACapOfKeysAndReturnsOnlyLiveOnes(t *testing.T) {
	store := storeWithLapsedKeys(t, 3*lazyExpiryPerCommand, true)
	replica := newReplicaBacklog(replicaBacklogLimit)
	store.replicas[1] = replica

	reply := runCmd(store, "SCAN", "0", "COUNT", "1000000", "MATCH", "*")
	assert.Contains(t, reply, "alive")
	assert.NotContains(t, reply, "gone", "nothing expired is returned")
	assert.Equal(t, 2*lazyExpiryPerCommand+1, len(store.keys), "the cap, no more")

	cmds, overflow, _ := replica.take()
	assert.False(t, overflow)
	assert.LessOrEqual(t, len(cmds), lazyExpiryPerCommand, "and no more than the cap of DELs went to the replica")
	require.Contains(t, store.replicas, int64(1), "the replica is still attached")

	for range 2 {
		runCmd(store, "SCAN", "0", "COUNT", "1000000", "MATCH", "nomatch*")
	}
	assert.Equal(t, 1, len(store.keys), "and the next commands finish it")
}

// A write that changes nothing must not touch the key, which would make the
// next incremental save re-encode the whole value and abort every WATCHer of it.
func TestWritesThatChangeNothingDoNotTouchTheKey(t *testing.T) {
	store := NewDatastore()
	runCmd(store, "SADD", "s", "a", "b")
	runCmd(store, "HSET", "h", "f", "v", "g", "w")
	runCmd(store, "ZADD", "z", "1", "a", "2", "b")
	runCmd(store, "SETRANGE", "bits", "0", "\xff\x00")
	runCmd(store, "SETBIT", "bits", "0", "1")
	store.clearChangedForTest()
	for _, k := range []string{"s", "h", "z", "bits"} {
		store.versions[k] = 0 // as if watched
	}

	for _, c := range []struct {
		name string
		op   string
		args []string
		want string
	}{
		{"SADD members already there", "SADD", []string{"s", "a", "b"}, ":0\r\n"},
		{"HSET the values the fields have", "HSET", []string{"h", "f", "v", "g", "w"}, ":0\r\n"},
		{"HMSET the values the fields have", "HMSET", []string{"h", "f", "v"}, okReply},
		{"HSETNX a field that exists", "HSETNX", []string{"h", "f", "other"}, ":0\r\n"},
		{"ZADD NX members that exist", "ZADD", []string{"z", "NX", "9", "a", "9", "b"}, ":0\r\n"},
		{"ZADD the scores they have", "ZADD", []string{"z", "1", "a", "2", "b"}, ":0\r\n"},
		{"SETBIT a bit already set", "SETBIT", []string{"bits", "0", "1"}, ":1\r\n"},
		{"SETBIT a bit already clear", "SETBIT", []string{"bits", "9", "0"}, ":0\r\n"},
	} {
		assert.Equal(t, c.want, runCmd(store, c.op, c.args...), c.name)
		key := c.args[0]
		assert.NotContains(t, store.changed, key, "%s: the key is not marked changed", c.name)
		assert.Zero(t, store.versions[key], "%s: a WATCHer of the key is not aborted", c.name)
	}

	// And a real change still is touched.
	for _, c := range []struct {
		op   string
		args []string
	}{
		{"SADD", []string{"s", "c"}}, {"HSET", []string{"h", "f", "new"}}, {"ZADD", []string{"z", "5", "a"}},
		{"SETBIT", []string{"bits", "9", "1"}}, {"HSETNX", []string{"h", "fresh", "x"}},
	} {
		before := store.versions[c.args[0]]
		runCmd(store, c.op, c.args...)
		assert.Equal(t, before+1, store.versions[c.args[0]], "%s %v touches the key once", c.op, c.args)
		assert.Contains(t, store.changed, c.args[0])
	}
}

// clearChangedForTest forgets which keys have changed since the last save.
func (d *Datastore) clearChangedForTest() { d.changed = map[string]struct{}{} }

// --- what a list's backing array holds in front of it is counted ---

func TestAListsFreeFrontSlotsAreCountedTowardItsSize(t *testing.T) {
	store := NewDatastore()
	runCmd(store, "RPUSH", append([]string{"l"}, rangeOf(100)...)...)
	v := store.keys["l"]
	base := approxSize("l", v)

	runCmd(store, "LPUSH", "l", "x") // moves the list to an array with room in front
	require.True(t, v.listAliased())
	require.Greater(t, v.listOff, 0)

	assert.Equal(t, base+listElemSize("x")+int64(v.listOff)*listSlotBytes, approxSize("l", v),
		"the elements, and a slot for each free place in front")
}

func TestASlotsLeftByHeadDropsAreCountedTowardAListsSize(t *testing.T) {
	store := NewDatastore()
	runCmd(store, "RPUSH", append([]string{"l"}, rangeOf(100)...)...)
	v := store.keys["l"]
	base := approxSize("l", v)

	runCmd(store, "LPOP", "l", "10")

	var gone int64
	for i := range 10 {
		gone += listElemSize(strconv.Itoa(i))
	}
	assert.Equal(t, 10, v.deadHead)
	assert.Equal(t, base-gone+10*listSlotBytes, approxSize("l", v))
}

/*
 * TTL eviction tests
 */
// --- volatile-ttl evicts from a heap, not by scanning every volatile key ---

// naiveSoonest is what volatile-ttl used to do, and what the heap has to agree
// with: the key with the soonest deadline, ties by key.
func naiveSoonest(store *Datastore) (string, bool) {
	best, bestAt, found := "", int64(0), false
	for k, v := range store.keys {
		if v.expireAt == 0 {
			continue
		}
		if !found || v.expireAt < bestAt || (v.expireAt == bestAt && k < best) {
			best, bestAt, found = k, v.expireAt, true
		}
	}
	return best, found
}

func ttlStore() *Datastore {
	store := NewDatastore()
	store.evictionPolicy = "volatile-ttl"
	return store
}

func TestSoonestExpiringFollowsDeadlinesThroughEveryKindOfChange(t *testing.T) {
	store := ttlStore()
	far := time.Now().Add(time.Hour).UnixMilli()
	for i, k := range []string{"c", "a", "b", "d"} {
		setCommand(store, []string{k, "v"})
		store.setExpireAt(k, far+int64(i)*1000) // c soonest, then a, b, d
	}
	setCommand(store, []string{"permanent", "v"}) // no TTL: never a candidate

	got, ok := store.soonestExpiring()
	require.True(t, ok)
	assert.Equal(t, "c", got, "built from what is already there")

	store.setExpireAt("c", far+10_000) // pushed later: its old entry is stale
	got, _ = store.soonestExpiring()
	assert.Equal(t, "a", got)

	store.setExpireAt("d", far-5000) // pulled earlier: a new entry ahead of the rest
	got, _ = store.soonestExpiring()
	assert.Equal(t, "d", got)

	store.setExpireAt("d", 0) // PERSIST
	got, _ = store.soonestExpiring()
	assert.Equal(t, "a", got)

	delCommand(store, []string{"a"})
	got, _ = store.soonestExpiring()
	assert.Equal(t, "b", got)

	setCommand(store, []string{"b", "again"}) // overwritten: the TTL is gone with the old value
	got, _ = store.soonestExpiring()
	assert.Equal(t, "c", got)

	for _, k := range []string{"c", "d"} {
		delCommand(store, []string{k})
	}
	_, ok = store.soonestExpiring()
	assert.False(t, ok, "only a key without a TTL is left")
}

func TestSoonestExpiringBreaksTiesByKey(t *testing.T) {
	store := ttlStore()
	at := time.Now().Add(time.Hour).UnixMilli()
	for _, k := range []string{"m", "b", "z", "a"} {
		setCommand(store, []string{k, "v"})
		store.setExpireAt(k, at)
	}
	var order []string
	for {
		k, ok := store.soonestExpiring()
		if !ok {
			break
		}
		order = append(order, k)
		store.remove(k)
	}
	assert.Equal(t, []string{"a", "b", "m", "z"}, order)
}

// Whatever happens to the keys, the heap and a scan agree on what is next.
func TestSoonestExpiringAgreesWithAScan(t *testing.T) {
	rng := rand.New(rand.NewSource(5))
	store := ttlStore()
	base := time.Now().Add(time.Hour).UnixMilli()
	key := func() string { return "k" + strconv.Itoa(rng.Intn(60)) }

	for step := 0; step < 20000; step++ {
		k := key()
		switch rng.Intn(7) {
		case 0:
			setCommand(store, []string{k, "v"})
		case 1, 2:
			setCommand(store, []string{k, "v"})
			store.setExpireAt(k, base+int64(rng.Intn(40))*1000) // many ties
		case 3:
			store.setExpireAt(k, base+int64(rng.Intn(40))*1000) // a change of deadline, or nothing if absent
		case 4:
			store.setExpireAt(k, 0)
		case 5:
			delCommand(store, []string{k})
		case 6:
			store.setExpireAt(k, base+int64(rng.Intn(40))*1000)
			store.setExpireAt(k, base+int64(rng.Intn(40))*1000)
		}
		// now and then, as an eviction would: take the soonest and remove it
		if step%7 == 0 {
			got, gotOK := store.soonestExpiring()
			want, wantOK := naiveSoonest(store)
			require.Equal(t, wantOK, gotOK, "step %d", step)
			require.Equal(t, want, got, "step %d", step)
			if gotOK && rng.Intn(3) == 0 {
				store.remove(got)
			}
		}
		if step == 8000 { // the policy is changed away and back: nothing may be left out of date
			store.evictionPolicy = "allkeys-random"
		}
		if step == 12000 {
			store.evictionPolicy = "volatile-ttl"
		}
	}
}

func TestTTLHeapDoesNotGrowWithoutBoundWhenTTLsAreChangedOverAndOver(t *testing.T) {
	store := ttlStore()
	setCommand(store, []string{"hot", "v"})
	store.setExpireAt("hot", time.Now().Add(time.Hour).UnixMilli())
	_, _ = store.soonestExpiring() // the heap exists

	base := time.Now().Add(2 * time.Hour).UnixMilli()
	for i := 0; i < 200_000; i++ { // a heartbeat that extends a session's TTL
		store.setExpireAt("hot", base+int64(i))
	}

	require.NotNil(t, store.ttlHeap)
	assert.LessOrEqual(t, store.ttlHeap.Len(), 2*len(store.volatile)+1024+1, "stale entries are not allowed to pile up")
	got, ok := store.soonestExpiring()
	require.True(t, ok)
	assert.Equal(t, "hot", got)
}

func TestTTLHeapIsDroppedUnderOtherPoliciesAndRebuiltOnReturn(t *testing.T) {
	store := ttlStore()
	at := time.Now().Add(time.Hour).UnixMilli()
	setCommand(store, []string{"a", "v"})
	store.setExpireAt("a", at+2000)
	_, _ = store.soonestExpiring()
	require.NotNil(t, store.ttlHeap)

	store.evictionPolicy = "allkeys-random"
	setCommand(store, []string{"b", "v"})
	store.setExpireAt("b", at) // a TTL set while nothing reads the heap
	assert.Nil(t, store.ttlHeap, "not kept up to date for a policy that does not use it")

	store.evictionPolicy = "volatile-ttl"
	got, ok := store.soonestExpiring()
	require.True(t, ok)
	assert.Equal(t, "b", got, "and rebuilt, with what was set meanwhile, when it is wanted again")
}

// The review's case: at capacity every write evicts, and each eviction scanned
// every volatile key (and a second one sorted them all).
func TestVolatileTTLEvictionDoesNotScanEveryVolatileKey(t *testing.T) {
	if raceEnabled {
		t.Skip("asserts how fast it is, which the race detector makes meaningless")
	}
	if testing.Short() {
		t.Skip("builds a keyspace of 400,000 keys")
	}
	const volatileKeys = 400_000
	store := ttlStore()
	at := time.Now().Add(time.Hour).UnixMilli()
	for i := 0; i < volatileKeys; i++ {
		store.keys[fmt.Sprintf("k%07d", i)] = &value{kind: typeString, str: "v", expireAt: at + int64(i)}
	}
	store.rebuildVolatile()
	rebuildSizes(store)
	store.maxMemory = store.memUsed // exactly full

	start := time.Now()
	const sets = 200
	for i := 0; i < sets; i++ {
		key := fmt.Sprintf("new%d", i)
		require.True(t, store.checkGrowthBudget("SET", []string{key, "v"}), "SET %d refused", i)
		setCommand(store, []string{key, "v"})
		store.recomputeSize(key)
	}
	elapsed := time.Since(start)

	t.Logf("M13: %d evicting SETs over %d volatile keys %s", sets, volatileKeys, elapsed)
	assert.Less(t, elapsed, 500*time.Millisecond, "%d evicting SETs over %d volatile keys took %s; each used to scan or sort them all", sets, volatileKeys, elapsed)

	// About one eviction a SET (a new key is a little smaller than the one it
	// replaces, so now and then the slack covers the next without one), and the
	// ones evicted were the soonest to expire, in order.
	evicted := int(store.evictedKeys)
	assert.LessOrEqual(t, evicted, sets)
	assert.Greater(t, evicted, sets*9/10)
	has := func(k string) bool { _, ok := store.keys[k]; return ok } // not assert.Contains: it prints the whole map
	for i := 0; i < evicted; i++ {
		assert.False(t, has(fmt.Sprintf("k%07d", i)), "k%07d expires soonest of what was left and should have gone", i)
	}
	assert.True(t, has(fmt.Sprintf("k%07d", evicted)), "the next one to expire is still there")
}

func TestSetGrowthIsWhatTheKeyWillBeAccountedAtLessWhatItIs(t *testing.T) {
	store := NewDatastore()
	setCommand(store, []string{"k", "0123456789"})
	rebuildSizes(store)

	// A new key: its overhead, its name and its value, nothing more.
	assert.Equal(t, int64(keyOverhead+len("fresh")+len("value")), store.estimateGrowth("SET", []string{"fresh", "value", "EX", "100", "NX"}))
	// An overwrite of the same size adds nothing, one of a different size the difference.
	assert.Equal(t, int64(0), store.estimateGrowth("SET", []string{"k", "abcdefghij"}))
	assert.Equal(t, int64(0), store.estimateGrowth("SET", []string{"k", "short"}))
	assert.Equal(t, int64(5), store.estimateGrowth("SET", []string{"k", "0123456789abcde"}))

	// So at capacity, rewriting a key with a value its own size evicts nothing.
	store.evictionPolicy = "allkeys-random"
	setCommand(store, []string{"other", "x"})
	rebuildSizes(store)
	store.maxMemory = store.memUsed
	require.True(t, store.checkGrowthBudget("SET", []string{"k", "abcdefghij"}))
	assert.Zero(t, store.evictedKeys)
}

/*
 * TTL overflow tests
 */
func TestDeadlineMs(t *testing.T) {
	const now = int64(1_700_000_000_000)
	cases := []struct {
		name     string
		n, unit  int64
		absolute bool
		want     int64
		wantOK   bool
	}{
		{"relative seconds", 10, 1000, false, now + 10_000, true},
		{"relative millis", 250, 1, false, now + 250, true},
		{"absolute seconds", 1_800_000_000, 1000, true, 1_800_000_000_000, true},
		{"absolute millis", 1_800_000_000_000, 1, true, 1_800_000_000_000, true},
		{"a negative relative TTL is a past deadline, not an error", -5, 1000, false, now - 5000, true},
		{"seconds that overflow when scaled to ms", math.MaxInt64, 1000, false, 0, false},
		{"largest n that still scales, but now+n overflows", math.MaxInt64 / 1000, 1000, false, 0, false},
		{"millis where now+n overflows", math.MaxInt64, 1, false, 0, false},
		{"millis, largest that fits after adding now", math.MaxInt64 - now, 1, false, math.MaxInt64, true},
		{"one more than that overflows", math.MaxInt64 - now + 1, 1, false, 0, false},
		{"absolute seconds overflow", math.MaxInt64, 1000, true, 0, false},
		{"absolute negative seconds overflow", math.MinInt64, 1000, true, 0, false},
		{"absolute millis never overflow", math.MaxInt64, 1, true, math.MaxInt64, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, ok := deadlineMs(now, c.n, c.unit, c.absolute)
			assert.Equal(t, c.wantOK, ok)
			if c.wantOK {
				assert.Equal(t, c.want, got)
			}
		})
	}
}

func TestTTLArgumentsThatOverflowAreRejectedNotWrapped(t *testing.T) {
	huge := strconv.FormatInt(math.MaxInt64, 10)
	nearMax := strconv.FormatInt(math.MaxInt64/1000, 10) // n*1000 fits, now+n*1000 does not
	minInt := strconv.FormatInt(math.MinInt64, 10)

	t.Run("SET", func(t *testing.T) {
		for _, opt := range []string{"EX", "PX", "EXAT"} {
			store := clockAt(time.Now())
			assert.Equal(t, invalidExpireErr("set"), setCommand(store, []string{"k", "v", opt, huge}), opt)
			assert.Equal(t, nilBulk, getCommand(store, []string{"k"}), "a rejected SET must not store the key")
		}
		store := clockAt(time.Now())
		assert.Equal(t, invalidExpireErr("set"), setCommand(store, []string{"k", "v", "EX", nearMax}))
	})

	t.Run("EXPIRE family leaves the key alone", func(t *testing.T) {
		// Per command, the arguments whose arithmetic overflows int64: scaling
		// to milliseconds (EXPIRE/EXPIREAT), or adding the current time
		// (EXPIRE/PEXPIRE). PEXPIREAT multiplies by 1 and cannot overflow, and
		// a representable-but-huge or hugely negative PEXPIRE is a legitimate
		// far or past deadline, so neither is listed.
		for _, c := range []struct {
			name string
			call func(*Datastore, []string) string
			bad  []string
		}{
			{"expire", expireCommand, []string{huge, nearMax, minInt}},
			{"pexpire", pexpireCommand, []string{huge}},
			{"expireat", expireatCommand, []string{huge, minInt}},
		} {
			for _, n := range c.bad {
				store := clockAt(time.Now())
				setCommand(store, []string{"k", "v"})
				assert.Equal(t, invalidExpireErr(c.name), c.call(store, []string{"k", n}), "%s %s", c.name, n)
				// The old code wrapped to a negative deadline here and deleted the key.
				assert.Equal(t, bulkString("v"), getCommand(store, []string{"k"}), "%s %s must not delete the key", c.name, n)
				assert.Equal(t, integer(-1), ttlCommand(store, []string{"k"}), "%s %s must not change the TTL", c.name, n)
			}
		}
	})

	t.Run("SETEX and PSETEX", func(t *testing.T) {
		store := clockAt(time.Now())
		assert.Equal(t, invalidExpireErr("setex"), setexCommand(store, []string{"k", huge, "v"}))
		assert.Equal(t, invalidExpireErr("psetex"), psetexCommand(store, []string{"k", huge, "v"}))
		assert.Equal(t, nilBulk, getCommand(store, []string{"k"}))
	})

	t.Run("GETEX", func(t *testing.T) {
		store := clockAt(time.Now())
		setCommand(store, []string{"k", "v"})
		for _, opt := range []string{"EX", "PX", "EXAT"} {
			assert.Equal(t, invalidExpireErr("getex"), getexCommand(store, []string{"k", opt, huge}), opt)
		}
		assert.Equal(t, bulkString("v"), getCommand(store, []string{"k"}), "the key survives, with no TTL added")
		assert.Equal(t, integer(-1), ttlCommand(store, []string{"k"}))
	})
}

func TestAbsoluteTTLOfZeroOrLessIsRejectedForSetAndGetex(t *testing.T) {
	store := clockAt(time.Now())
	// A zero deadline used to read as "no TTL", so this stored the key forever.
	for _, opt := range []string{"EXAT", "PXAT", "EX", "PX"} {
		assert.Equal(t, invalidExpireErr("set"), setCommand(store, []string{"k", "v", opt, "0"}), opt)
		assert.Equal(t, invalidExpireErr("set"), setCommand(store, []string{"k", "v", opt, "-1"}), opt)
	}
	assert.Equal(t, nilBulk, getCommand(store, []string{"k"}))

	setCommand(store, []string{"g", "v"})
	assert.Equal(t, invalidExpireErr("getex"), getexCommand(store, []string{"g", "EXAT", "0"}))
	assert.Equal(t, invalidExpireErr("getex"), getexCommand(store, []string{"g", "PXAT", "0"}))
}

func TestOrdinaryTTLsStillWork(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	store := clockAt(now)

	assert.Equal(t, okReply, setCommand(store, []string{"a", "v", "EX", "100"}))
	assert.Equal(t, integer(100), ttlCommand(store, []string{"a"}))
	assert.Equal(t, okReply, setCommand(store, []string{"b", "v", "PX", "5000"}))
	assert.Equal(t, integer(5), ttlCommand(store, []string{"b"}))
	assert.Equal(t, okReply, setCommand(store, []string{"c", "v", "EXAT", strconv.FormatInt(now.Add(30*time.Second).Unix(), 10)}))
	assert.Equal(t, integer(30), ttlCommand(store, []string{"c"}))
	assert.Equal(t, okReply, setexCommand(store, []string{"d", "60", "v"}))
	assert.Equal(t, integer(60), ttlCommand(store, []string{"d"}))

	// A real, representable deadline decades out is fine.
	far := strconv.FormatInt(now.Add(50*365*24*time.Hour).Unix(), 10)
	assert.Equal(t, integer(1), expireatCommand(store, []string{"a", far}))
	assert.Equal(t, bulkString("v"), getCommand(store, []string{"a"}))

	// And a past absolute deadline on EXPIREAT still means "delete".
	require.Equal(t, integer(1), expireatCommand(store, []string{"b", "1"}))
	assert.Equal(t, nilBulk, getCommand(store, []string{"b"}))
}

/*
 * unsafe use tests
 */
// unsafeAllowlist is every use of package unsafe the project makes, by file, and
// how many times. Each one is a place that holds bytes a string points at
// without copying them, and the project's rule is that those
// bytes never change: a string's bytes are shared freely (a save's copy, COPY, a
// replica's snapshot), so a write to them corrupts data being read on another
// goroutine, with no error to show for it.
//
// There is one exception: value.ownedBuf writes to
// the bytes of a value's string, but only when the value has marked them its own
// (value.strOwned), which every place that lets the string outlive a command
// clears first. TestInPlaceEditsNeverReachACopyOfTheString holds that to account.
//
// This test cannot make a use safe. It makes a new one impossible to add by
// accident: it fails until the list is changed here, in the same change, where a
// reviewer will see it.
var unsafeAllowlist = map[string]int{
	// strAliased (reads only), appendStr (writes only past the end of the string,
	// never over its bytes) and ownedBuf (twice: the one that writes in place, owned
	// bytes only, and the one that makes a fresh buffer). There was a fifth,
	// buildString, which nothing called.
	"cmd/kryptonkv-server/datastore.go": 4,
	// kryptonkv/cipher.go: sameBacking compares the addresses of two byte slices'
	// first elements, to tell whether the key material a
	// derivation started from is the key it returned, before zeroing it. Two
	// uintptr conversions; nothing is written through them and no string is made.
	"kryptonkv/cipher.go": 2,
}

func TestUnsafeIsConfinedToTheAllowlist(t *testing.T) {
	root, err := filepath.Abs("../..")
	require.NoError(t, err)

	found := map[string]int{}
	fset := token.NewFileSet()
	require.NoError(t, filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", ".idea", "gen", "vendor": // gen is generated protobuf code; vendor is third-party, not this project's use of unsafe
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		require.NoError(t, err, path)

		// A use is a selector on the package name, whatever the import is called.
		name := ""
		for _, imp := range file.Imports {
			if imp.Path.Value == `"unsafe"` {
				name = "unsafe"
				if imp.Name != nil {
					name = imp.Name.Name
				}
			}
		}
		if name == "" {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		uses := 0
		ast.Inspect(file, func(n ast.Node) bool {
			if sel, ok := n.(*ast.SelectorExpr); ok {
				if id, ok := sel.X.(*ast.Ident); ok && id.Name == name {
					uses++
				}
			}
			return true
		})
		// Imported and never used (as _ "unsafe", or for go:linkname) is a use too.
		found[filepath.ToSlash(rel)] = max(uses, 1)
		return nil
	}))

	for file, uses := range found {
		want, allowed := unsafeAllowlist[file]
		assert.True(t, allowed, "%s uses package unsafe (%d times) and is not on the allowlist in unsafe_use_test.go: unsafe code that holds bytes a string points at must never write to them, so a new use is added there deliberately, with the reason", file, uses)
		if allowed {
			assert.Equal(t, want, uses, "%s: the number of uses of package unsafe changed; check that every one still never writes to bytes a string points at, then update the count in unsafe_use_test.go", file)
		}
	}
	for file := range unsafeAllowlist {
		assert.Contains(t, found, file, "%s is on the allowlist but no longer uses package unsafe: remove it from unsafe_use_test.go", file)
	}
}

// stringRetentionSites is every place in the server's non-test code where a value's
// string (value.str, or the savedValue.str that copyForSave makes of it) is put
// somewhere that can outlive the command: into a composite literal, appended to a
// slice, stored through an index or field, or copied to a local variable. A string
// is edited in place (SETBIT, SETRANGE, APPEND) while the value owns its bytes
// (value.strOwned), so each of these either disowns the string (disownStr, or
// setStr, which a replacement goes through), copies it, or does not keep it past
// the command. That was a convention, held to account only by
// the tests of the paths someone had remembered to cover, so a new command that
// kept v.str would pass every test and corrupt what it kept after the next edit.
//
// This test cannot make a site safe. It makes a new one fail until it is listed
// here, in the same change, where a reviewer will see it, with the reason it is
// safe, and TestInPlaceEditsNeverReachACopyOfTheString (inplace_string_test.go)
// should be taught the new way of handing the string out. Passing a string to a
// function is not looked for: a callee that keeps its argument is the callee's to
// get right, and sealString, the one such call that stores bytes, copies.
//
// Keys are "file function kind"; the value is how many times.
var stringRetentionSites = map[string]int{
	// The string is the copy a save or a replica's snapshot holds on to; the call
	// before it, v.disownStr(), is what keeps an edit from reaching it.
	"persistence.go copyForSave literal": 1,
	// COPY: the clone's string is re-made by ownedBuf in the next statement, so the
	// two values never share bytes.
	"datastore.go cloneValue literal": 1,
	// The three SET commands the rewrites send to replicas in place of SETEX, PSETEX
	// and INCRBYFLOAT (two forms of the last). Both rewrites call v.disownStr()
	// first; for SETEX the value is a fresh one that never owned its bytes, and for
	// INCRBYFLOAT setStr already cleared the claim, so the call is belt and braces.
	"datastore.go replicationRewrite literal": 3,
	// Local to the command, gone when it returns.
	"datastore.go bitcountCommand alias": 1,
	"datastore.go setrangeCommand alias": 1,
}

func TestStringRetentionSitesAreTheKnownOnes(t *testing.T) {
	isStr := func(e ast.Expr) bool {
		sel, ok := e.(*ast.SelectorExpr)
		return ok && sel.Sel.Name == "str"
	}

	fset := token.NewFileSet()
	files, err := filepath.Glob("*.go")
	require.NoError(t, err)
	require.NotEmpty(t, files)

	found := map[string]int{}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, parser.SkipObjectResolution)
		require.NoError(t, err, name)
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok {
				continue
			}
			ast.Inspect(fn, func(n ast.Node) bool {
				add := func(kind string) { found[name+" "+fn.Name.Name+" "+kind]++ }
				switch x := n.(type) {
				case *ast.CompositeLit:
					for _, el := range x.Elts {
						if kv, ok := el.(*ast.KeyValueExpr); ok {
							el = kv.Value
						}
						if isStr(el) {
							add("literal")
						}
					}
				case *ast.CallExpr:
					if id, ok := x.Fun.(*ast.Ident); ok && id.Name == "append" && len(x.Args) > 1 {
						for _, a := range x.Args[1:] {
							if isStr(a) {
								add("append")
							}
						}
					}
				case *ast.AssignStmt:
					for i, rhs := range x.Rhs {
						if !isStr(rhs) || i >= len(x.Lhs) {
							continue
						}
						if _, local := x.Lhs[i].(*ast.Ident); local {
							add("alias")
						} else {
							add("assign")
						}
					}
				}
				return true
			})
		}
	}

	for site, n := range found {
		want, listed := stringRetentionSites[site]
		assert.True(t, listed, "%s keeps a value's string (%d times) and is not listed in stringRetentionSites in unsafe_use_test.go: a string that something else holds must not be edited in place, so the site has to disown it (value.disownStr), copy it or not keep it, and be listed there with the reason", site, n)
		if listed {
			assert.Equal(t, want, n, "%s: the number of places that keep a value's string changed; check each still disowns, copies or drops it, then update the count in unsafe_use_test.go", site)
		}
	}
	for site := range stringRetentionSites {
		assert.Contains(t, found, site, "%s is listed in stringRetentionSites but no longer keeps a value's string: remove it from unsafe_use_test.go", site)
	}
}

/*
 * write rate tests
 */
// --- a reader cannot hold a reply by being slow ----------------

// drip reads from conn size bytes every interval until it is closed, and hashes
// what it got.
func drip(conn net.Conn, size int, interval time.Duration) (sum <-chan [32]byte, total <-chan int) {
	s, n := make(chan [32]byte, 1), make(chan int, 1)
	go func() {
		h := sha256.New()
		buf := make([]byte, size)
		count := 0
		for {
			time.Sleep(interval)
			m, err := conn.Read(buf)
			h.Write(buf[:m])
			count += m
			if err != nil {
				var out [32]byte
				copy(out[:], h.Sum(nil))
				s <- out
				n <- count
				return
			}
		}
	}()
	return s, n
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.Is(err, os.ErrDeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout())
}

// A client that takes a few KiB just inside every stall period is never "stalled",
// and a reply copied into bufio's 4 KiB buffer got a fresh deadline for each of
// those writes: 128 MiB at 4 KiB every 29 s is 11 days. The burst as a whole has to
// average the minimum rate.
func TestATricklingReaderIsDroppedByTheMinimumRate(t *testing.T) {
	server, client := net.Pipe() // no buffering: a write is a read
	defer func(client net.Conn) {
		assert.NoError(t, client.Close())
	}(client)
	drip(client, 8<<10, 30*time.Millisecond) // about 270 KB/s: inside every stall, far below the minimum

	w := bufio.NewWriter(&stallWriter{conn: server, stall: 100 * time.Millisecond, minRate: 1 << 20})
	reply := strings.Repeat("x", 1<<20) // what the reader would need ~4 s to take

	result := make(chan error, 1)
	start := time.Now()
	go func() {
		if _, err := w.WriteString(reply); err != nil {
			result <- err
			return
		}
		result <- w.Flush()
	}()

	select {
	case err := <-result:
		require.Error(t, err, "the whole reply was taken by a reader far below the minimum rate")
		assert.True(t, isTimeout(err), "got %v", err)
		assert.Less(t, time.Since(start), 2*time.Second, "dropped once it was a stall period behind the minimum rate, not after taking the lot")
	case <-time.After(10 * time.Second):
		t.Fatal("a trickling reader held the reply")
	}
}

// The same writer, through bufio as the snapshot is sent: a write of the whole
// slice, which bufio hands straight through. It used to get one deadline for all
// of it, so a snapshot that took longer than the stall period to send was cut off
// however steadily the replica was reading.
func TestALargeWriteToASteadyReaderIsNotCutOff(t *testing.T) {
	server, client := net.Pipe()
	defer func(client net.Conn) {
		assert.NoError(t, client.Close())
	}(client)
	sum, total := drip(client, 64<<10, 10*time.Millisecond) // about 6 MB/s, far above the minimum

	snapshot := []byte(strings.Repeat("0123456789abcdef", 1<<18)) // 4 MiB: ~0.65 s to send, over the 100 ms stall
	w := bufio.NewWriter(&stallWriter{conn: server, stall: 100 * time.Millisecond, minRate: 1 << 20})

	n, err := w.Write(snapshot)
	require.NoError(t, err, "a steady reader was dropped partway through")
	require.NoError(t, w.Flush())
	assert.Equal(t, len(snapshot), n)
	require.NoError(t, server.Close())

	assert.Equal(t, len(snapshot), <-total)
	assert.Equal(t, sha256.Sum256(snapshot), <-sum, "what arrived is not what was sent")
}

func TestAPeerThatStopsReadingIsStillDroppedAtOnce(t *testing.T) {
	server, client := net.Pipe()
	defer func(client net.Conn) {
		assert.NoError(t, client.Close())
	}(client)
	w := &stallWriter{conn: server, stall: 100 * time.Millisecond, minRate: 1 << 20}

	start := time.Now()
	_, err := w.Write([]byte("nobody reads this"))

	require.Error(t, err)
	assert.True(t, isTimeout(err), "got %v", err)
	assert.Less(t, time.Since(start), time.Second)
}

func TestAWriterThatHasFallenTooFarBehindFailsAtOnce(t *testing.T) {
	server, client := net.Pipe()
	defer func(client net.Conn) {
		assert.NoError(t, client.Close())
	}(client)
	drip(client, 1, time.Millisecond) // one byte a millisecond: ~1 KB/s, against a minimum of 1 MB/s
	w := &stallWriter{conn: server, stall: 50 * time.Millisecond, minRate: 1 << 20}

	_, err := w.Write(make([]byte, 256<<10)) // not taken within the stall period
	require.Error(t, err)

	// The debt is a whole stall period now: the next write is refused without
	// waiting for another.
	start := time.Now()
	_, err = w.Write([]byte("more"))
	require.Error(t, err)
	assert.True(t, isTimeout(err), "got %v", err)
	assert.Less(t, time.Since(start), 20*time.Millisecond)
}

// Only the time a peer spends blocking a write counts against it. A client that
// pipelines commands and reads every reply at once must not be dropped because the
// server was slow to run them: a SAVE between two replies is time the server
// spent, not the client.
func TestTimeSpentBetweenRepliesIsNotHeldAgainstAFastClient(t *testing.T) {
	server, client := net.Pipe()
	defer func(client net.Conn) {
		assert.NoError(t, client.Close())
	}(client)
	sum, total := drip(client, 4<<10, 0) // reads as fast as it is given anything
	w := &stallWriter{conn: server, stall: 50 * time.Millisecond, minRate: 1 << 20}

	sent := 0
	for i := 0; i < 30; i++ { // 1.2 s of server-side delay in all, well past the 50 ms stall period
		time.Sleep(40 * time.Millisecond)
		n, err := w.Write([]byte("+OK\r\n"))
		require.NoError(t, err, "reply %d: a fast client was dropped for the server's own delays", i)
		sent += n
	}
	require.NoError(t, server.Close())
	assert.Equal(t, sent, <-total)
	<-sum
}

// A long fast transfer must not leave credit for a slow one to run on after it.
// The slow phase is slow enough to be under the minimum rate, but not so slow that
// a single chunk misses its own deadline: only the rate rule can drop it.
func TestAFastTransferBuysNoCreditForASlowOne(t *testing.T) {
	server, client := net.Pipe()
	defer func(client net.Conn) {
		assert.NoError(t, client.Close())
	}(client)
	slow := make(chan struct{})
	go func() { // fast until told to slow down
		buf := make([]byte, writeChunk)
		for {
			select {
			case <-slow:
				time.Sleep(80 * time.Millisecond) // a 64 KiB chunk every 80 ms: ~800 KB/s, under the 1 MiB/s minimum, inside the 100 ms stall
			default:
			}
			if _, err := client.Read(buf); err != nil {
				return
			}
		}
	}()
	w := &stallWriter{conn: server, stall: 100 * time.Millisecond, minRate: 1 << 20}

	_, err := w.Write(make([]byte, 8<<20)) // 8 MiB taken at once: 8 s of credit at the minimum rate, if it could be kept
	require.NoError(t, err)
	close(slow)

	start := time.Now()
	_, err = w.Write(make([]byte, 4<<20)) // 5 s to take at that rate
	require.Error(t, err, "the slow phase ran on credit from the fast one")
	assert.True(t, isTimeout(err), "got %v", err)
	assert.Less(t, time.Since(start), 2*time.Second, "dropped after about a stall period of lag, not after the whole transfer")
}

// And through the connection handler, which is what the review exercised: a reply a reader takes too slowly ends the connection.
func TestConnectionIsDroppedWhenItsReaderTricklesBelowTheMinimumRate(t *testing.T) {
	prevStall, prevRate := clientStallTimeout, clientMinWriteRate
	clientStallTimeout, clientMinWriteRate = 100*time.Millisecond, 1<<20
	t.Cleanup(func() { clientStallTimeout, clientMinWriteRate = prevStall, prevRate })

	serverConn, clientConn := net.Pipe()
	defer func(clientConn net.Conn) {
		assert.NoError(t, clientConn.Close())
	}(clientConn)
	cmdChan := make(chan CkvCommand)
	go func() {
		for cmd := range cmdChan {
			cmd.Resp <- bulkString(strings.Repeat("x", 2<<20)) // a reply built from a few request bytes
		}
	}()
	t.Cleanup(func() { close(cmdChan) })
	done := make(chan struct{})
	go func() {
		defer close(done)
		handleConnection(serverConn, cmdChan, "", nil, newClientRegistry(), func() {}, nil)
	}()

	_, err := clientConn.Write([]byte("PING\r\n"))
	require.NoError(t, err)
	drip(clientConn, 8<<10, 30*time.Millisecond)

	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("a reader taking 270 KB/s held a 2 MiB reply for as long as it liked")
	}
}

/*
 * ZSET bulk tests
 */
// A ZADD or ZREM of more than zsetBulkEdit members used to drop the sorted order
// the reads rely on, and the next one sorted the whole set again.

func zaddArgs(key string, n, offset int) []string {
	args := []string{key}
	for i := range n {
		args = append(args, strconv.Itoa((i*7)%50), fmt.Sprintf("m%05d", offset+i))
	}
	return args
}

func TestABulkZADDKeepsTheCachedOrder(t *testing.T) {
	store := NewDatastore()
	runCmd(store, "ZADD", zaddArgs("z", 1000, 0)...)
	runCmd(store, "ZRANGE", "z", "0", "0") // builds the cache
	require.True(t, store.keys["z"].zsortedOK)

	runCmd(store, "ZADD", zaddArgs("z", 200, 5000)...) // 200 new members, far over zsetBulkEdit
	v := store.keys["z"]
	assert.True(t, v.zsortedOK, "the cache survived the batch")
	assert.Equal(t, sortedZMembers(v.zset), v.zsorted, "and is the order a fresh sort gives")

	// Moving members that are already there, and some new ones, in the same batch.
	args := []string{"z"}
	for i := range 100 {
		args = append(args, strconv.Itoa(1000+i), fmt.Sprintf("m%05d", i)) // existing ones, to the top
	}
	args = append(args, "-5", "brand-new")
	runCmd(store, "ZADD", args...)
	assert.True(t, v.zsortedOK)
	assert.Equal(t, sortedZMembers(v.zset), v.zsorted)
	assert.Equal(t, arrayReply(bulkString("brand-new")), runCmd(store, "ZRANGE", "z", "0", "0"), "and the lowest score is first")
}

func TestABulkZREMKeepsTheCachedOrder(t *testing.T) {
	store := NewDatastore()
	runCmd(store, "ZADD", zaddArgs("z", 1000, 0)...)
	runCmd(store, "ZRANGE", "z", "0", "0")
	args := []string{"z"}
	for i := 0; i < 1000; i += 3 {
		args = append(args, fmt.Sprintf("m%05d", i))
	}
	args = append(args, "never-there")
	assert.Equal(t, integer(334), runCmd(store, "ZREM", args...))
	v := store.keys["z"]
	assert.True(t, v.zsortedOK, "the cache survived")
	assert.Equal(t, sortedZMembers(v.zset), v.zsorted)
	assert.Len(t, v.zsorted, 666)
}

// A batch of more than zsetBulkEdit members that changes nothing, or only a
// few, used to allocate a whole new order.
func TestABulkBatchThatChangesLittleLeavesTheCacheAlone(t *testing.T) {
	store := NewDatastore()
	runCmd(store, "ZADD", zaddArgs("z", 5000, 0)...)
	runCmd(store, "ZRANGE", "z", "0", "0")
	v := store.keys["z"]
	require.True(t, v.zsortedOK)
	first := &v.zsorted[0]
	sizeBefore := approxSize("z", v)

	// 30 absent members: nothing changes, and the cache is the very same array.
	absent := []string{"z"}
	for i := range 30 {
		absent = append(absent, fmt.Sprintf("absent%d", i))
	}
	assert.Equal(t, integer(0), runCmd(store, "ZREM", absent...))
	assert.True(t, v.zsortedOK)
	assert.Same(t, first, &v.zsorted[0], "no new order was made for a batch that removed nothing")
	assert.Equal(t, sizeBefore, approxSize("z", v), "and the key's size did not move")

	// 30 members already at the scores asked: nothing changes either.
	same := []string{"z"}
	for i := range 30 {
		same = append(same, strconv.Itoa((i*7)%50), fmt.Sprintf("m%05d", i))
	}
	assert.Equal(t, integer(0), runCmd(store, "ZADD", same...))
	assert.Same(t, first, &v.zsorted[0])

	// 30 named, 3 of them new and 2 moved: edited in place, and still the right order.
	mixed := []string{"z"}
	for i := range 25 {
		mixed = append(mixed, strconv.Itoa((i*7)%50), fmt.Sprintf("m%05d", i))
	}
	mixed = append(mixed, "-1", "m00100", "-2", "m00101") // moved
	mixed = append(mixed, "-3", "newa", "-4", "newb", "-5", "newc")
	runCmd(store, "ZADD", mixed...)
	assert.True(t, v.zsortedOK)
	assert.Equal(t, sortedZMembers(v.zset), v.zsorted)
	assert.Len(t, v.zsorted, 5003)
}

func TestZREMRANGEBYRANKWithAnEmptyRangeDoesNotBuildTheOrderCache(t *testing.T) {
	store := NewDatastore()
	runCmd(store, "ZADD", zaddArgs("z", 10000, 0)...)
	v := store.keys["z"]
	require.False(t, v.zsortedOK)
	before := approxSize("z", v)

	assert.Equal(t, integer(0), runCmd(store, "ZREMRANGEBYRANK", "z", "5", "2"))
	assert.False(t, v.zsortedOK, "start past stop is known to be empty from the size alone")
	assert.Equal(t, before, approxSize("z", v))
	assert.Equal(t, integer(3), runCmd(store, "ZREMRANGEBYRANK", "z", "0", "2"))
	assert.True(t, v.zsortedOK)
	assert.Equal(t, sortedZMembers(v.zset), v.zsorted)
}

func TestABatchThatNamesAMemberTwiceIsAppliedAsItsLastWord(t *testing.T) {
	store := NewDatastore()
	runCmd(store, "ZADD", zaddArgs("z", 100, 0)...)
	runCmd(store, "ZRANGE", "z", "0", "0")
	args := []string{"z"}
	for i := range 30 {
		args = append(args, strconv.Itoa(i), "dup", strconv.Itoa(-i), "m00001") // the same two names over and over
	}
	runCmd(store, "ZADD", args...)
	v := store.keys["z"]
	assert.True(t, v.zsortedOK)
	assert.Equal(t, sortedZMembers(v.zset), v.zsorted)
	assert.Equal(t, bulkString("29"), runCmd(store, "ZSCORE", "z", "dup"))
	assert.Equal(t, bulkString("-29"), runCmd(store, "ZSCORE", "z", "m00001"))
}

func TestBulkEditsLeaveAnOutOfStepCacheToBeRebuiltNotTrusted(t *testing.T) {
	store := NewDatastore()
	runCmd(store, "ZADD", zaddArgs("z", 100, 0)...)
	runCmd(store, "ZRANGE", "z", "0", "0")
	v := store.keys["z"]
	v.zsorted = v.zsorted[:len(v.zsorted)-1] // as if a missed change had left it short

	runCmd(store, "ZADD", zaddArgs("z", 40, 9000)...)
	assert.False(t, v.zsortedOK, "it does not merge into a cache that disagrees with the set")
	runCmd(store, "ZRANGE", "z", "0", "0")
	assert.Equal(t, sortedZMembers(v.zset), v.zsorted, "the next read rebuilds it")
}

// Every command against a model that is only a sorted copy, with the cache checked
// against a fresh sort after each, and every read compared.
func TestSortedSetBulkEditsMatchAModel(t *testing.T) {
	for seed := range 40 {
		rng := rand.New(rand.NewSource(int64(seed)))
		store := NewDatastore()
		model := map[string]float64{}
		for step := range 200 {
			var op string
			switch rng.Intn(5) {
			case 0, 1, 2: // ZADD of 1..60 members drawn from a pool of 120, scores from a small range (many ties)
				n := 1 + rng.Intn(60)
				args := []string{"z"}
				for range n {
					member, score := fmt.Sprintf("m%03d", rng.Intn(120)), rng.Intn(15)
					args = append(args, strconv.Itoa(score), member)
					model[member] = float64(score)
				}
				op = "ZADD"
				runCmd(store, "ZADD", args...)
			case 3: // ZREM of 1..60 members
				n := 1 + rng.Intn(60)
				args := []string{"z"}
				for range n {
					member := fmt.Sprintf("m%03d", rng.Intn(120))
					args = append(args, member)
					delete(model, member)
				}
				op = "ZREM"
				runCmd(store, "ZREM", args...)
			case 4: // a read, which builds the cache
				op = "ZRANGE"
				runCmd(store, "ZRANGE", "z", "0", "-1")
			}
			v, ok := store.keys["z"]
			if len(model) == 0 {
				require.False(t, ok, "seed %d step %d after %s: an empty set is no key", seed, step, op)
				continue
			}
			require.True(t, ok)
			require.Equal(t, model, v.zset, "seed %d step %d after %s", seed, step, op)
			if v.zsortedOK {
				require.Equal(t, sortedZMembers(model), v.zsorted, "seed %d step %d after %s: the cached order", seed, step, op)
			}
			if step%10 == 0 {
				got := runCmd(store, "ZRANGE", "z", "0", "-1", "WITHSCORES")
				var want strings.Builder
				order := sortedZMembers(model)
				_, _ = fmt.Fprintf(&want, "*%d\r\n", 2*len(order))
				for _, m := range order {
					want.WriteString(bulkString(m.member) + bulkString(formatScore(m.score)))
				}
				require.Equal(t, want.String(), got, "seed %d step %d: ZRANGE", seed, step)
			}
		}
	}
}

/*
 * ZSET cache model tests
 */
// --- the sorted-set order cache answers by binary search -------------

type naiveZSet map[string]float64

func (z naiveZSet) sorted() []zmember {
	out := make([]zmember, 0, len(z))
	for m, s := range z {
		out = append(out, zmember{m, s})
	}
	sort.Slice(out, func(i, j int) bool { return zmemberLess(out[i], out[j]) })
	return out
}

func (z naiveZSet) rank(member string) int {
	target := z[member]
	n := 0
	for m, s := range z {
		if s < target || (s == target && m < member) {
			n++
		}
	}
	return n
}

// bound renders a random score bound the way a client writes it, and says what
// it means.
func randomBound(rng *rand.Rand) (text string, score float64, excl bool) {
	switch rng.Intn(6) {
	case 0:
		return "-inf", math.Inf(-1), false
	case 1:
		return "+inf", math.Inf(1), false
	}
	score = float64(rng.Intn(24) - 2)
	text = strconv.FormatFloat(score, 'f', -1, 64)
	if rng.Intn(2) == 0 {
		return "(" + text, score, true
	}
	return text, score, false
}

func (z naiveZSet) countIn(minS float64, minX bool, maxS float64, maxX bool) int {
	n := 0
	for _, s := range z {
		if inScoreRange(s, minS, minX, maxS, maxX) {
			n++
		}
	}
	return n
}

func TestZSetCacheStaysRightAndAnswersMatchAModel(t *testing.T) {
	rng := rand.New(rand.NewSource(17))
	store := NewDatastore()
	model := naiveZSet{}
	member := func() string { return "m" + strconv.Itoa(rng.Intn(80)) }
	score := func() string {
		switch rng.Intn(12) {
		case 0:
			return "inf"
		case 1:
			return "-inf"
		case 2:
			return "-0"
		}
		return strconv.Itoa(rng.Intn(20)) // few distinct scores: a lot of ties, so the tie-break is used
	}

	for step := 0; step < 40000; step++ {
		switch op := rng.Intn(10); {
		case op <= 2: // ZADD: a new member or a changed score
			m, sc := member(), score()
			zaddCommand(store, []string{"z", sc, m})
			f, _ := strconv.ParseFloat(sc, 64)
			model[m] = f
		case op == 3: // ZINCRBY
			m, inc := member(), strconv.Itoa(rng.Intn(7)-3)
			if cur, ok := model[m]; !ok || !math.IsInf(cur, 0) {
				zincrbyCommand(store, []string{"z", inc, m})
				f, _ := strconv.ParseFloat(inc, 64)
				model[m] += f
			}
		case op == 4: // ZREM
			m := member()
			zremCommand(store, []string{"z", m})
			delete(model, m)
		case op == 5: // ZREMRANGEBYSCORE
			lo, loS, loX := randomBound(rng)
			hi, hiS, hiX := randomBound(rng)
			want := 0
			for m, s := range model {
				if inScoreRange(s, loS, loX, hiS, hiX) {
					delete(model, m)
					want++
				}
			}
			require.Equal(t, integer(want), zremrangebyscoreCommand(store, []string{"z", lo, hi}), "step %d: ZREMRANGEBYSCORE %s %s", step, lo, hi)
		case op == 6: // ZREMRANGEBYRANK, a short window
			if len(model) > 2 {
				a := rng.Intn(len(model))
				b := min(len(model)-1, a+rng.Intn(3))
				sorted := model.sorted()
				for _, m := range sorted[a : b+1] {
					delete(model, m.member)
				}
				zremrangebyrankCommand(store, []string{"z", strconv.Itoa(a), strconv.Itoa(b)})
			}
		case op == 7: // ZRANK
			if len(model) > 0 {
				m := model.sorted()[rng.Intn(len(model))].member
				require.Equal(t, integer(model.rank(m)), zrankCommand(store, []string{"z", m}), "step %d: ZRANK %s", step, m)
			}
		case op == 8: // ZCOUNT
			lo, loS, loX := randomBound(rng)
			hi, hiS, hiX := randomBound(rng)
			require.Equal(t, integer(model.countIn(loS, loX, hiS, hiX)), zcountCommand(store, []string{"z", lo, hi}), "step %d: ZCOUNT %s %s", step, lo, hi)
		default: // ZRANGE: builds the order if it is not there
			zrangeCommand(store, []string{"z", "0", "0"})
		}

		if len(model) == 0 {
			require.NotContains(t, store.keys, "z", "step %d", step)
			continue
		}
		v := store.keys["z"]
		require.NotNil(t, v, "step %d", step)
		require.Equal(t, map[string]float64(model), v.zset, "step %d", step)
		if v.zsortedOK {
			require.Equal(t, model.sorted(), v.zsorted, "step %d: the cached order is wrong", step)
		}
		require.Equal(t, v.computePayload(), v.payloadSize(), "step %d", step)
	}
}

// What the cache costs to keep in step must not depend on how far a score moves,
// and it must not be thrown away by a range removal.
func TestZSetUpdateMovesOnlyWhatLiesBetweenTheOldAndNewPositions(t *testing.T) {
	v := &value{kind: typeZSet, zset: map[string]float64{}}
	for i := 0; i < 1000; i++ {
		v.zsetSet("m"+fmt.Sprintf("%04d", i), float64(i))
	}
	v.zsetSorted()

	v.zsetSet("m0500", 500.5) // a small change: the entry stays between the same neighbours
	v.zsetSet("m0010", 990.5) // a jump up
	v.zsetSet("m0990", 9.5)   // a jump down
	v.zsetSet("m0000", 0)     // unchanged

	require.True(t, v.zsortedOK, "updates keep the order")
	assert.Equal(t, sortedZMembers(v.zset), v.zsorted)
	assert.Equal(t, "m0010", v.zsorted[len(v.zsorted)-10].member, "m0010 now sits just below 991: nine members score more")
}

func TestZremrangebyscoreKeepsTheOrder(t *testing.T) {
	store := NewDatastore()
	args := []string{"z"}
	for i := 0; i < 100; i++ {
		args = append(args, strconv.Itoa(i), "m"+strconv.Itoa(i))
	}
	zaddCommand(store, args)
	zrangeCommand(store, []string{"z", "0", "0"}) // the order is built
	require.True(t, store.keys["z"].zsortedOK)

	assert.Equal(t, integer(10), zremrangebyscoreCommand(store, []string{"z", "20", "(30"}))

	v := store.keys["z"]
	assert.True(t, v.zsortedOK, "it used to be dropped, and rebuilt by a sort on the next read")
	assert.Equal(t, sortedZMembers(v.zset), v.zsorted)
	assert.Len(t, v.zset, 90)
}

// The review's cases, on a million members.
func TestZSetOperationsOnAMillionMembersAreNotLinearInTheSet(t *testing.T) {
	if raceEnabled {
		t.Skip("asserts how fast it is, which the race detector makes meaningless")
	}
	if testing.Short() {
		t.Skip("builds a sorted set of a million members")
	}
	const size = 1_000_000
	store := NewDatastore()
	args := make([]string, 0, 2*size+1)
	args = append(args, "z")
	for i := 0; i < size; i++ {
		args = append(args, strconv.Itoa(i), "m"+strconv.Itoa(i))
	}
	zaddCommand(store, args)
	args = nil
	zrangeCommand(store, []string{"z", "0", "0"}) // warm
	require.True(t, store.keys["z"].zsortedOK)

	timed := func(n int, f func(i int)) time.Duration {
		start := time.Now()
		for i := 0; i < n; i++ {
			f(i)
		}
		return time.Since(start)
	}

	// ZRANK and ZCOUNT counted every member each call: 15 ms and 10 ms.
	rank := timed(1000, func(i int) { zrankCommand(store, []string{"z", "m" + strconv.Itoa(i*997%size)}) })
	t.Logf("M15: 1000 ZRANK %s", rank)
	assert.Less(t, rank, 200*time.Millisecond, "1000 ZRANK took %s", rank)
	count := timed(1000, func(i int) { zcountCommand(store, []string{"z", strconv.Itoa(i), "(" + strconv.Itoa(i+5000)}) })
	t.Logf("M15: 1000 ZCOUNT %s", count)
	assert.Less(t, count, 200*time.Millisecond, "1000 ZCOUNT took %s", count)

	// A score that changes a little: a leaderboard. It moved the tail twice.
	incr := timed(5000, func(i int) { zincrbyCommand(store, []string{"z", "1", "m" + strconv.Itoa(i*7919%size)}) })
	t.Logf("M15: 5000 ZINCRBY of 1 %s", incr)
	assert.Less(t, incr, 300*time.Millisecond, "5000 ZINCRBY of 1 took %s", incr)

	// What is still linear: a score that jumps anywhere, and a new member, each move
	// part of the tail of a sorted slice. Not asserted (it depends on the machine),
	// but measured so that the documentation says what it is.
	jump := timed(1000, func(i int) {
		zaddCommand(store, []string{"z", strconv.Itoa((i * 7919) % size), "m" + strconv.Itoa(i*104729%size)})
	})
	t.Logf("M15: 1000 ZADD of an existing member to a random score %s", jump)
	fresh := timed(1000, func(i int) {
		zaddCommand(store, []string{"z", strconv.Itoa((i * 7919) % size), "fresh" + strconv.Itoa(i)})
	})
	t.Logf("M15: 1000 ZADD of a new member at a random score %s", fresh)

	// Sliding-window pruning: add, remove a window by score, read the top.
	rounds := timed(20, func(i int) {
		zaddCommand(store, []string{"z", strconv.Itoa(size + i), "new" + strconv.Itoa(i)})
		zremrangebyscoreCommand(store, []string{"z", strconv.Itoa(i * 10), strconv.Itoa(i*10 + 5)})
		zrangeCommand(store, []string{"z", "0", "9"})
	})
	t.Logf("M15: 20 rounds of ZADD, ZREMRANGEBYSCORE, ZRANGE %s", rounds)
	assert.Less(t, rounds, time.Second, "20 rounds of ZADD, ZREMRANGEBYSCORE and ZRANGE took %s", rounds)
	assert.True(t, store.keys["z"].zsortedOK, "the order was kept through all of it")
}

/*
 * ZSET cache tests
 */
// --- ZRANGE and friends cost their window, not a sort -----------

// cachedOrderMatchesFreshSort checks the invariant the cache lives by.
func cachedOrderMatchesFreshSort(t *testing.T, store *Datastore, key string) {
	t.Helper()
	v, found := store.keys[key]
	if !found || !v.zsortedOK {
		return
	}
	require.Equal(t, sortedZMembers(v.zset), v.zsorted, "the cached order drifted from the data")
}

func TestZSetCacheStaysInStepUnderRandomOperations(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	store := NewDatastore()
	members := func() string { return "m" + strconv.Itoa(rng.Intn(40)) }
	score := func() string { return strconv.Itoa(rng.Intn(10)) }

	for step := 0; step < 4000; step++ {
		switch rng.Intn(9) {
		case 0, 1:
			zaddCommand(store, []string{"z", score(), members()})
		case 2:
			args := []string{"z"} // a bulk ZADD drops the cache instead
			for range 20 {
				args = append(args, score(), members())
			}
			zaddCommand(store, args)
		case 3:
			zincrbyCommand(store, []string{"z", strconv.Itoa(rng.Intn(5) - 2), members()})
		case 4:
			zremCommand(store, []string{"z", members()})
		case 5:
			zremrangebyrankCommand(store, []string{"z", strconv.Itoa(rng.Intn(6)), strconv.Itoa(rng.Intn(8) - 3)})
		case 6:
			zremrangebyscoreCommand(store, []string{"z", score(), "(" + strconv.Itoa(rng.Intn(10)+1)})
		default:
			// reads build (or reuse) the cache, so the next writes exercise it
			zrangeCommand(store, []string{"z", "0", "-1"})
		}
		cachedOrderMatchesFreshSort(t, store, "z")
	}
}

func TestZRangeResultsAreTheSameWithAndWithoutTheCache(t *testing.T) {
	rng := rand.New(rand.NewSource(3))
	store := NewDatastore()
	for i := 0; i < 300; i++ {
		zaddCommand(store, []string{"z", strconv.Itoa(rng.Intn(50)), "m" + strconv.Itoa(i)})
	}
	fresh := func(args ...string) string { // a copy with no cache
		v := store.keys["z"]
		other := NewDatastore()
		other.keys["z"] = &value{kind: typeZSet, zset: v.zset}
		return zrangebyscoreCommand(other, args)
	}
	for range 400 {
		lo := strconv.Itoa(rng.Intn(60) - 5)
		hi := strconv.Itoa(rng.Intn(60) - 5)
		if rng.Intn(2) == 0 {
			lo = "(" + lo
		}
		if rng.Intn(2) == 0 {
			hi = "(" + hi
		}
		args := []string{"z", lo, hi, "WITHSCORES"}
		if rng.Intn(2) == 0 {
			args = append(args, "LIMIT", strconv.Itoa(rng.Intn(20)), strconv.Itoa(rng.Intn(30)-2))
		}
		assert.Equal(t, fresh(args...), zrangebyscoreCommand(store, args), "args %v", args)
	}
	assert.Equal(t, zrangebyscoreCommand(store, []string{"z", "-inf", "+inf"}), zrangebyscoreCommand(store, []string{"z", "-inf", "inf"}))
}

func TestZRangeWindowDoesNotSortTheWholeSetEachCall(t *testing.T) {
	store := NewDatastore()
	v := &value{kind: typeZSet, zset: make(map[string]float64, 200000)}
	for i := 0; i < 200000; i++ {
		v.zset[fmt.Sprintf("member-%d", i)] = float64(i)
	}
	store.keys["z"] = v

	start := time.Now()
	for range 2000 {
		zrangeCommand(store, []string{"z", "0", "0"})
		zrangebyscoreCommand(store, []string{"z", "5", "7"})
	}
	// Re-sorting 200k members per call took ~60 ms each (300 ms at 1M).
	assert.Less(t, time.Since(start), 3*time.Second)

	// And a write between reads does not bring the sort back.
	start = time.Now()
	for i := 0; i < 500; i++ {
		zaddCommand(store, []string{"z", strconv.Itoa(i), "extra" + strconv.Itoa(i)})
		zrangeCommand(store, []string{"z", "0", "0"})
	}
	assert.Less(t, time.Since(start), 3*time.Second)
}

func TestWritesThroughLookupForWriteCountAsTouches(t *testing.T) {
	store := NewDatastore()
	store.versions["h"] = 0
	hsetCommand(store, []string{"h", "a", "1", "b", "2"})
	before := store.versions["h"]
	hdelCommand(store, []string{"h", "a"})
	assert.Greater(t, store.versions["h"], before, "HDEL of one field must abort a WATCHing transaction")

	store.versions["z"] = 0
	zaddCommand(store, []string{"z", "1", "a", "2", "b"})
	before = store.versions["z"]
	zremCommand(store, []string{"z", "a"})
	assert.Greater(t, store.versions["z"], before)
}
