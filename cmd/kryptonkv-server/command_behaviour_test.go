package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"math"
	"math/rand"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// --- command behaviour tests --------------------------------------------

func runCmd(store *Datastore, op string, args ...string) string {
	return commandRegistry[op](store, args)
}

func rangeOf(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = strconv.Itoa(i)
	}
	return out
}

// --- KEYS does not list what has expired ---

func TestKeysDoesNotListAKeyPastItsTTL(t *testing.T) {
	store := NewDatastore()
	runCmd(store, "SET", "live", "1")
	runCmd(store, "SET", "gone", "1")
	store.keys["gone"].expireAt = time.Now().Add(-time.Second).UnixMilli() // expired, and no sweep has run

	assert.Equal(t, arrayReply(bulkString("live")), runCmd(store, "KEYS", "*"))
	assert.NotContains(t, store.keys, "gone", "it is expired as any read expires it")
	assert.Equal(t, nilBulk, runCmd(store, "GET", "gone"))
}

// --- the reply limit applies to every command that returns a collection ---

func bigData(store *Datastore) {
	long := strings.Repeat("x", 50)
	for i := range 100 {
		member := long + strconv.Itoa(i)
		runCmd(store, "RPUSH", "l", member)
		runCmd(store, "SADD", "s", member)
		runCmd(store, "SADD", "s2", member)
		runCmd(store, "ZADD", "z", strconv.Itoa(i), member)
		runCmd(store, "HSET", "h", member, member)
		runCmd(store, "SET", "k"+member, "v")
	}
}

func TestEveryCommandThatReturnsACollectionStopsAtTheReplyLimit(t *testing.T) {
	for _, c := range []struct {
		name string
		op   string
		args []string
	}{
		{"LRANGE", "LRANGE", []string{"l", "0", "-1"}},
		{"ZRANGE", "ZRANGE", []string{"z", "0", "-1"}},
		{"ZRANGE WITHSCORES", "ZRANGE", []string{"z", "0", "-1", "WITHSCORES"}},
		{"ZRANGEBYSCORE", "ZRANGEBYSCORE", []string{"z", "-inf", "+inf"}},
		{"HGETALL", "HGETALL", []string{"h"}},
		{"HKEYS", "HKEYS", []string{"h"}},
		{"HVALS", "HVALS", []string{"h"}},
		{"SMEMBERS", "SMEMBERS", []string{"s"}},
		{"SUNION", "SUNION", []string{"s", "s2"}},
		{"SINTER", "SINTER", []string{"s", "s2"}},
		{"SDIFF", "SDIFF", []string{"s", "nothing"}},
		{"SCAN", "SCAN", []string{"0", "COUNT", "100000"}},
		{"HSCAN", "HSCAN", []string{"h", "0", "COUNT", "100000"}},
		{"SSCAN", "SSCAN", []string{"s", "0", "COUNT", "100000"}},
		{"ZSCAN", "ZSCAN", []string{"z", "0", "COUNT", "100000"}},
		{"KEYS", "KEYS", []string{"*"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			store := NewDatastore()
			bigData(store)

			store.maxReplyBytes = 1000
			assert.Equal(t, errReplyTooLarge, runCmd(store, c.op, c.args...), "the reply is about 5 KB")

			store.maxReplyBytes = 1 << 20
			reply := runCmd(store, c.op, c.args...)
			assert.NotEqual(t, errReplyTooLarge, reply)
			assert.True(t, strings.HasPrefix(reply, "*"), "got %.40q", reply)
			assert.Greater(t, len(reply), 5000)
		})
	}
}

func TestACommandPastTheReplyLimitIsRefusedBeforeItBuildsTheReply(t *testing.T) {
	store := NewDatastore()
	store.maxReplyBytes = 1 << 20
	const elems = 200_000
	for i := 0; i < elems; i++ {
		store.keys["a"+strconv.Itoa(i)] = &value{kind: typeString, str: "v"}
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	reply := runCmd(store, "KEYS", "*")
	runtime.ReadMemStats(&after)

	assert.Equal(t, errReplyTooLarge, reply)
	// A 1 MiB budget: the work stops about there, not after 200,000 keys (about 4 MiB
	// of reply, three times over as it used to be built).
	assert.Less(t, after.TotalAlloc-before.TotalAlloc, uint64(8<<20))
}

func TestArrayWriterKnownAndUnknownCounts(t *testing.T) {
	store := NewDatastore()

	known := store.newArrayWriter(2)
	require.True(t, known.bulk("a"))
	require.True(t, known.bulk(""))
	assert.Equal(t, arrayReply(bulkString("a"), bulkString("")), known.reply())

	unknown := store.newArrayWriter(-1)
	require.True(t, unknown.bulk("x"))
	require.True(t, unknown.bulk("yz"))
	assert.Equal(t, arrayReply(bulkString("x"), bulkString("yz")), unknown.reply())
	assert.Equal(t, emptyArray, store.newArrayWriter(-1).reply())
	assert.Equal(t, emptyArray, store.newArrayWriter(0).reply())

	store.maxReplyBytes = 40
	small := store.newArrayWriter(-1)
	assert.True(t, small.bulk("0123456789"))
	assert.False(t, small.bulk(strings.Repeat("y", 40)), "an element that does not fit is not copied")
}

// --- SETRANGE with an empty value (already fixed in M2; pinned here) ---

func TestSetrangeWithAnEmptyValueChangesNothing(t *testing.T) {
	store := NewDatastore()
	runCmd(store, "SET", "k", "abc")
	assert.Equal(t, integer(3), runCmd(store, "SETRANGE", "k", "100", ""))
	assert.Equal(t, bulkString("abc"), runCmd(store, "GET", "k"), "no padding")
	assert.Equal(t, integer(0), runCmd(store, "SETRANGE", "missing", "100", ""))
	assert.Equal(t, integer(0), runCmd(store, "EXISTS", "missing"))
}

// --- INCR on an empty string ---

func TestIncrOnAnEmptyStringIsAnErrorAsInRedis(t *testing.T) {
	store := NewDatastore()
	runCmd(store, "SET", "e", "")

	assert.Equal(t, errNotInteger, runCmd(store, "INCR", "e"))
	assert.Equal(t, errNotInteger, runCmd(store, "DECR", "e"))
	assert.Equal(t, errNotInteger, runCmd(store, "INCRBY", "e", "5"))
	assert.Equal(t, errNotFloat, runCmd(store, "INCRBYFLOAT", "e", "1.5"))
	assert.Equal(t, bulkString(""), runCmd(store, "GET", "e"), "and the string is as it was")
}

func TestIncrStillStartsAMissingKeyAtZero(t *testing.T) {
	store := NewDatastore()
	assert.Equal(t, integer(1), runCmd(store, "INCR", "n"))
	assert.Equal(t, integer(-4), runCmd(store, "DECRBY", "m", "4"))
	assert.Equal(t, bulkString("1.5"), runCmd(store, "INCRBYFLOAT", "f", "1.5"))

	runCmd(store, "SET", "x", "41")
	assert.Equal(t, integer(42), runCmd(store, "INCR", "x"))
	// an expired empty string is a missing key
	runCmd(store, "SET", "old", "")
	store.keys["old"].expireAt = time.Now().Add(-time.Second).UnixMilli()
	assert.Equal(t, integer(1), runCmd(store, "INCR", "old"))
}

// Review round 8, L9. INCR asked whether the key was there, then fetched it, and each read
// the clock: a key whose TTL ran out between the two was taken for a number that was there,
// then created empty, and the increment failed on the empty string for as long as the key
// lived, with no TTL left to end it.
func TestIncrOfAKeyThatExpiresBetweenTwoClockReadsLeavesNothingCorrupted(t *testing.T) {
	deadline := time.Now().Add(time.Hour)
	cases := map[string]struct {
		run  func(*Datastore) string
		want string
	}{
		"INCR":        {func(s *Datastore) string { return incrByGeneric(s, "n", 1) }, integer(2)},
		"INCRBYFLOAT": {func(s *Datastore) string { return incrbyfloatCommand(s, []string{"n", "1"}) }, bulkString("2")},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			store := NewDatastore()
			setCommand(store, []string{"n", "1"})
			store.keys["n"].expireAt = deadline.UnixMilli()
			reads := 0
			store.now = func() time.Time { // before the deadline once, after it from then on
				reads++
				if reads == 1 {
					return deadline.Add(-time.Millisecond)
				}
				return deadline.Add(time.Millisecond)
			}

			assert.Equal(t, tc.want, tc.run(store), "the key was there when it was looked at, so it is incremented")
			assert.Equal(t, "2", store.keys["n"].str)
		})
	}
}

func TestIncrCountsOneKeyspaceHitNotTwo(t *testing.T) {
	store := NewDatastore()
	runCmd(store, "SET", "n", "1")
	before := store.keyspaceHits
	runCmd(store, "INCR", "n")
	assert.Equal(t, before+1, store.keyspaceHits)
}

// --- EXEC on a server that became a replica ---

func execOnProcessor(t *testing.T, store *Datastore, batch []queuedCommand) string {
	t.Helper()
	cmdChan := make(chan CkvCommand)
	go stateProcessor(cmdChan, store, "unused-db", 1<<30)
	t.Cleanup(func() { close(cmdChan) })
	resp := make(chan string, 1)
	cmdChan <- CkvCommand{Op: "EXECBATCH", Batch: batch, Resp: resp}
	return <-resp
}

func TestExecRefusesAWriteOnceTheServerIsAReplica(t *testing.T) {
	store := NewDatastore()
	store.isReplica = func() bool { return true } // MULTI was queued on a primary

	reply := execOnProcessor(t, store, []queuedCommand{
		{Op: "GET", Args: []string{"a"}},
		{Op: "SET", Args: []string{"a", "1"}},
	})

	assert.Equal(t, errExecBecameReplica, reply)
	assert.NotContains(t, store.keys, "a", "none of the transaction ran")
}

func TestExecStillRunsReadsOnAReplica(t *testing.T) {
	store := NewDatastore()
	store.isReplica = func() bool { return true }
	runCmd(store, "SET", "a", "1")

	reply := execOnProcessor(t, store, []queuedCommand{{Op: "GET", Args: []string{"a"}}})

	assert.Equal(t, arrayReply(bulkString("1")), reply)
}

func TestExecOnAPrimaryIsUnchanged(t *testing.T) {
	store := NewDatastore()
	store.isReplica = func() bool { return false }

	reply := execOnProcessor(t, store, []queuedCommand{{Op: "SET", Args: []string{"a", "1"}}})

	assert.Equal(t, arrayReply(okReply), reply)
	assert.Contains(t, store.keys, "a")
}

func TestAReplicaDoesNotEvictToMakeRoomForAWrite(t *testing.T) {
	newFull := func() *Datastore {
		store := NewDatastore()
		store.maxMemory = 1 << 20 // room while it is filled
		store.evictionPolicy = "allkeys-random"
		for i := 0; i < 10; i++ {
			runCmd(store, "SET", "k"+strconv.Itoa(i), strings.Repeat("v", 300))
			store.drainTouched()
		}
		require.Len(t, store.keys, 10)
		store.maxMemory = store.memUsed + 500 // full: the 1,000 bytes to come will not fit
		return store
	}
	args := []string{"new", strings.Repeat("x", 1000)}

	primary := newFull()
	assert.True(t, primary.checkGrowthBudget("SET", args), "a primary makes room")
	assert.Less(t, len(primary.keys), 10)

	replica := newFull()
	replica.noEvict = true
	assert.False(t, replica.checkGrowthBudget("SET", args), "a replica's own evictions would not be the primary's")
	assert.Len(t, replica.keys, 10)
}

// --- the diverging details ---

func TestLremWithTheMostNegativeCountRemovesEveryMatchFromTheTail(t *testing.T) {
	store := NewDatastore()
	runCmd(store, "RPUSH", "l", "a", "b", "a", "c", "a")

	assert.Equal(t, integer(3), runCmd(store, "LREM", "l", strconv.Itoa(math.MinInt64), "a"))
	assert.Equal(t, arrayReply(bulkString("b"), bulkString("c")), runCmd(store, "LRANGE", "l", "0", "-1"))
}

func TestZrangebyscoreWithANegativeOffsetIsEmptyAsInRedis(t *testing.T) {
	store := NewDatastore()
	runCmd(store, "ZADD", "z", "1", "a", "2", "b", "3", "c")

	assert.Equal(t, emptyArray, runCmd(store, "ZRANGEBYSCORE", "z", "-inf", "+inf", "LIMIT", "-1", "10"))
	assert.Equal(t, arrayReply(bulkString("a"), bulkString("b")), runCmd(store, "ZRANGEBYSCORE", "z", "-inf", "+inf", "LIMIT", "0", "2"))
	assert.Equal(t, arrayReply(bulkString("b")), runCmd(store, "ZRANGEBYSCORE", "z", "-inf", "+inf", "LIMIT", "1", "1"))
}

func TestInfiniteScoresAreSpeltAsRedisSpellsThem(t *testing.T) {
	store := NewDatastore()
	runCmd(store, "ZADD", "z", "+inf", "p", "-inf", "n", "1.5", "f")

	assert.Equal(t, bulkString("inf"), runCmd(store, "ZSCORE", "z", "p"))
	assert.Equal(t, bulkString("-inf"), runCmd(store, "ZSCORE", "z", "n"))
	assert.Equal(t, arrayReply(bulkString("n"), bulkString("-inf"), bulkString("f"), bulkString("1.5"), bulkString("p"), bulkString("inf")),
		runCmd(store, "ZRANGE", "z", "0", "-1", "WITHSCORES"))
	// and what it prints, it reads back
	back, err := strconv.ParseFloat(formatScore(math.Inf(1)), 64)
	require.NoError(t, err)
	assert.True(t, math.IsInf(back, 1))
}

// --- random picks are uniform, and do not copy the collection ---

func visitStrings(items []string) visitFunc {
	return func(yield func(string) bool) {
		for _, s := range items {
			if !yield(s) {
				return
			}
		}
	}
}

func visitMap(m map[string]struct{}) visitFunc {
	return func(yield func(string) bool) {
		for s := range m {
			if !yield(s) {
				return
			}
		}
	}
}

func TestPickDistinctGivesEverySubsetAChance(t *testing.T) {
	set := map[string]struct{}{}
	for _, s := range rangeOf(6) {
		set[s] = struct{}{}
	}
	pairs := map[string]int{}
	for i := 0; i < 20000; i++ {
		picks := pickDistinct(6, 2, visitMap(set))
		require.Len(t, picks, 2)
		require.NotEqual(t, picks[0], picks[1], "distinct")
		a, b := picks[0], picks[1]
		if a > b {
			a, b = b, a
		}
		pairs[a+","+b]++
	}
	// Taking the first two of Go's map order can only produce neighbours in a ring of
	// six: 6 pairs of the 15. Uniformly each of the 15 comes up about 1,333 times.
	assert.Len(t, pairs, 15)
	for pair, n := range pairs {
		assert.InDelta(t, 20000.0/15, float64(n), 250, pair)
	}
}

func TestPickDistinctEdges(t *testing.T) {
	items := rangeOf(5)
	assert.ElementsMatch(t, items, pickDistinct(5, 5, visitStrings(items)))
	assert.ElementsMatch(t, items, pickDistinct(5, 99, visitStrings(items)), "a count past the size is all of it")
	assert.Empty(t, pickDistinct(5, 0, visitStrings(items)))
	assert.Empty(t, pickDistinct(0, 3, visitStrings(nil)))
}

func TestPickWithRepeatsIsUniformAndExactlyN(t *testing.T) {
	items := rangeOf(4)
	counts := map[string]int{}
	const trials, n = 5000, 3 // 3 < 4: the path that does not copy
	for i := 0; i < trials; i++ {
		picks := pickWithRepeats(4, n, visitStrings(items))
		require.Len(t, picks, n)
		for _, p := range picks {
			counts[p]++
		}
	}
	for _, item := range items {
		assert.InDelta(t, trials*n/4.0, float64(counts[item]), 400, item)
	}

	// and when the answer is longer than the collection, repeats are certain
	picks := pickWithRepeats(2, 50, visitStrings(rangeOf(2)))
	assert.Len(t, picks, 50)
	assert.ElementsMatch(t, []string{"0", "1"}, uniqueOf(picks))
	assert.Empty(t, pickWithRepeats(0, 5, visitStrings(nil)))
}

func uniqueOf(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func TestPickingAFewDoesNotCopyTheCollection(t *testing.T) {
	const size = 100_000
	set := make(map[string]struct{}, size)
	for i := 0; i < size; i++ {
		set["member-"+strconv.Itoa(i)] = struct{}{}
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	picks := pickDistinct(size, 1, visitMap(set))
	repeats := pickWithRepeats(size, 3, visitMap(set))
	runtime.ReadMemStats(&after)

	assert.Len(t, picks, 1)
	assert.Len(t, repeats, 3)
	// Copying the names is 1.6 MB.
	assert.Less(t, after.TotalAlloc-before.TotalAlloc, uint64(64<<10))
}

// R7-L7: n distinct positions drawn up front, and every subset as likely as any other.
func TestPickDistinctIsUniformOverSubsetsAndStopsAtItsLastPosition(t *testing.T) {
	items := rangeOf(20)
	counts := map[string]int{}
	pairs := map[[2]string]int{}
	const trials = 60000
	for range trials {
		picks := pickDistinct(len(items), 2, visitStrings(items))
		require.Len(t, picks, 2)
		require.NotEqual(t, picks[0], picks[1], "distinct")
		counts[picks[0]]++
		counts[picks[1]]++
		a, b := picks[0], picks[1]
		if a > b {
			a, b = b, a
		}
		pairs[[2]string{a, b}]++
	}
	// Each element is in 2/20 of the subsets: 6,000 times, and each of the 190 pairs
	// 316 times; the tolerances are many standard deviations wide.
	for _, it := range items {
		assert.InDelta(t, 6000, counts[it], 600, "element %s", it)
	}
	assert.Len(t, pairs, 190, "every pair comes up")
	for pair, n := range pairs {
		assert.InDelta(t, 316, n, 160, "pair %v", pair)
	}

	// The walk stops at the last position drawn, not at the end.
	visited := 0
	big := rangeOf(100000)
	pickDistinct(len(big), 3, func(yield func(string) bool) {
		for _, s := range big {
			visited++
			if !yield(s) {
				return
			}
		}
	})
	assert.LessOrEqual(t, visited, len(big))
}

// R7-L8: one pick is among the first few of the visit, not always the first.
func TestPickOneChoosesAmongTheFirstFew(t *testing.T) {
	items := rangeOf(100)
	seen := map[string]int{}
	for range 4000 {
		got, ok := pickOne(visitStrings(items))
		require.True(t, ok)
		seen[got]++
	}
	assert.Len(t, seen, pickWindow, "the first %d, each of them")
	for i := range pickWindow {
		assert.InDelta(t, 4000/pickWindow, seen[strconv.Itoa(i)], 150)
	}
	visited := 0
	pickOne(func(yield func(string) bool) {
		for _, s := range items {
			visited++
			if !yield(s) {
				return
			}
		}
	})
	assert.Equal(t, pickWindow, visited, "and it does not walk the collection")

	_, ok := pickOne(visitStrings(nil))
	assert.False(t, ok)
	got, ok := pickOne(visitStrings([]string{"only"}))
	assert.True(t, ok)
	assert.Equal(t, "only", got)
}

func TestHrandfieldAndSrandmemberPicks(t *testing.T) {
	store := NewDatastore()
	for _, s := range rangeOf(10) {
		runCmd(store, "HSET", "h", "f"+s, "v"+s)
		runCmd(store, "SADD", "s", "m"+s)
	}
	fields := func(reply string) []string {
		var out []string
		for _, line := range strings.Split(reply, "\r\n")[1:] {
			if line != "" && !strings.HasPrefix(line, "$") {
				out = append(out, line)
			}
		}
		return out
	}

	for _, op := range []string{"HRANDFIELD", "SRANDMEMBER"} {
		key := map[string]string{"HRANDFIELD": "h", "SRANDMEMBER": "s"}[op]
		picks := fields(runCmd(store, op, key, "4"))
		assert.Len(t, picks, 4, op)
		assert.Len(t, uniqueOf(picks), 4, op+": distinct")
		assert.Len(t, fields(runCmd(store, op, key, "-25")), 25, op+": exactly the count, repeats allowed")
		assert.Len(t, fields(runCmd(store, op, key, "50")), 10, op+": the whole collection")
		assert.Equal(t, emptyArray, runCmd(store, op, key, "0"))
	}
	withValues := fields(runCmd(store, "HRANDFIELD", "h", "3", "WITHVALUES"))
	require.Len(t, withValues, 6)
	for i := 0; i < 6; i += 2 {
		assert.Equal(t, "v"+strings.TrimPrefix(withValues[i], "f"), withValues[i+1], "a value goes with its field")
	}
}

// --- sorted-set cache accounting uses capacity ---

func TestSortedSetOrderCacheIsChargedForItsCapacity(t *testing.T) {
	store := NewDatastore()
	runCmd(store, "ZADD", "z", "0", "m0")
	runCmd(store, "ZRANGE", "z", "0", "-1") // builds the order
	for i := 1; i <= 100; i++ {
		runCmd(store, "ZADD", "z", strconv.Itoa(i), "m"+strconv.Itoa(i)) // each one appends to it
	}
	v := store.keys["z"]
	require.True(t, v.zsortedOK)
	require.Greater(t, cap(v.zsorted), len(v.zsorted), "append left spare room")

	got := approxSize("z", v)
	want := keyOverhead + int64(len("z")) + v.payloadSize() + int64(cap(v.zsorted))*zsetOrderOverhead
	assert.Equal(t, want, got)
}

// --- lazy expiry and eviction count towards --save-min-changes ---

func TestALazyExpiryCountsAsAChangeForTheSaveThreshold(t *testing.T) {
	store := NewDatastore()
	store.keys["k"] = &value{kind: typeString, str: "v", expireAt: time.Now().Add(-time.Second).UnixMilli()} // expired, not yet found
	cmdChan := make(chan CkvCommand)
	go stateProcessor(cmdChan, store, "no-such-persist-db", 1) // one change makes a periodic save due
	defer close(cmdChan)
	send := func(op string, args ...string) string {
		resp := make(chan string, 1)
		cmdChan <- CkvCommand{Op: op, Args: args, Resp: resp}
		return <-resp
	}

	assert.Equal(t, okReply, send("AUTOSAVE"), "nothing has changed yet: skipped")

	// A GET finds it expired and removes it: no command in writeOps ran, and a key is gone.
	assert.Equal(t, nilBulk, send("GET", "k"))
	assert.Equal(t, "+Background saving started\r\n", send("AUTOSAVE"), "the expiry made a save due")
}

func TestExpiryAndEvictionAreCountedAsImplicitChanges(t *testing.T) {
	store := NewDatastore()
	runCmd(store, "SET", "k", "v")
	store.keys["k"].expireAt = time.Now().Add(-time.Second).UnixMilli()
	require.Zero(t, store.implicitChanges)

	runCmd(store, "GET", "k")
	assert.Equal(t, 1, store.implicitChanges, "a lazy expiry")

	store.evictionPolicy = "allkeys-random"
	store.maxMemory = 1 << 20
	runCmd(store, "SET", "a", "1")
	store.drainTouched()
	store.evictUntil(0)
	assert.Equal(t, 2, store.implicitChanges, "an eviction")
}

// --- EXPIRECYCLE ---

func addVolatile(store *Datastore, n int, expired bool) {
	at := time.Now().Add(time.Hour).UnixMilli()
	if expired {
		at = time.Now().Add(-time.Hour).UnixMilli()
	}
	for i := 0; i < n; i++ {
		key := "v" + strconv.Itoa(len(store.keys))
		store.replace(key, &value{kind: typeString, str: "x", expireAt: at})
	}
}

func TestExpireCycleRemovesWhatIsExpiredAmongFewKeys(t *testing.T) {
	store := NewDatastore()
	addVolatile(store, 10, true)
	addVolatile(store, 10, false)

	assert.Equal(t, 10, store.expireCycle())
	assert.Len(t, store.keys, 10)
	assert.Equal(t, 0, store.expireCycle())
}

func TestExpireCycleOnlyLooksAtKeysThatHaveATTL(t *testing.T) {
	store := NewDatastore()
	addVolatile(store, 5, true)
	// An expired key the volatile index does not know of is not found: the cycle
	// goes by the index and does not walk the keyspace.
	store.keys["unindexed"] = &value{kind: typeString, str: "x", expireAt: time.Now().Add(-time.Hour).UnixMilli()}

	assert.Equal(t, 5, store.expireCycle())
	assert.Contains(t, store.keys, "unindexed")
}

func TestExpireCycleDoesAboutAFixedAmountOfWorkAndTheNextCycleContinues(t *testing.T) {
	store := NewDatastore()
	const total = 3*expireCycleMax + 500
	addVolatile(store, total, true)

	first := store.expireCycle()
	assert.Equal(t, expireCycleMax, first, "a mass expiry is not removed in one go")

	removed := first
	for cycles := 0; removed < total && cycles < 10; cycles++ {
		removed += store.expireCycle()
	}
	assert.Equal(t, total, removed)
	assert.Empty(t, store.keys)
}

func TestExpireCycleForgetsIndexEntriesForKeysThatAreGone(t *testing.T) {
	store := NewDatastore()
	store.volatile = map[string]struct{}{"ghost": {}}

	assert.Equal(t, 0, store.expireCycle())
	assert.Empty(t, store.volatile)
}

// --- main wires the store before the goroutines that read it start ---

// main assigned store's fields (isReplica, the replication callbacks, the client
// counters) after `go stateProcessor` had started, so the goroutine read them while
// they were being written. Nothing may be assigned to the store once it is running.
func TestMainAssignsNothingToTheStoreAfterTheProcessorStarts(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "main.go", nil, 0)
	require.NoError(t, err)

	var mainFn *ast.FuncDecl
	for _, d := range file.Decls {
		if fn, ok := d.(*ast.FuncDecl); ok && fn.Name.Name == "main" {
			mainFn = fn
		}
	}
	require.NotNil(t, mainFn)

	var started token.Pos
	ast.Inspect(mainFn.Body, func(n ast.Node) bool {
		if g, ok := n.(*ast.GoStmt); ok {
			if id, ok := g.Call.Fun.(*ast.Ident); ok && id.Name == "stateProcessor" && (!started.IsValid() || g.Pos() < started) {
				started = g.Pos() // the first of them
			}
		}
		return true
	})
	require.True(t, started.IsValid(), "main no longer starts stateProcessor in the way this test looks for")

	rootOf := func(e ast.Expr) string {
		for {
			switch x := e.(type) {
			case *ast.SelectorExpr:
				e = x.X
			case *ast.IndexExpr:
				e = x.X
			case *ast.Ident:
				return x.Name
			default:
				return ""
			}
		}
	}
	ast.Inspect(mainFn.Body, func(n ast.Node) bool {
		if as, ok := n.(*ast.AssignStmt); ok && as.Pos() > started {
			for _, lhs := range as.Lhs {
				assert.NotEqual(t, "store", rootOf(lhs), "%s assigns to the store after stateProcessor has started", fset.Position(as.Pos()))
			}
		}
		return true
	})
}

// SETRANGE looked the key up and then made it mutable, each reading the clock: a TTL that ran
// out between the two made a new, empty value padded to the length of the one that was gone,
// where a replica, told to delete the key first, pads to the offset alone and the two
// differed (review round 9, R9-L12).
func TestSetrangeOfAKeyThatExpiresBetweenTwoClockReadsPadsLikeAReplicaWould(t *testing.T) {
	deadline := time.Now().Add(time.Hour)
	store := NewDatastore()
	setCommand(store, []string{"k", "hello"})
	store.keys["k"].expireAt = deadline.UnixMilli()
	reads := 0
	store.now = func() time.Time { // before the deadline once, after it from then on
		reads++
		if reads == 1 {
			return deadline.Add(-time.Millisecond)
		}
		return deadline.Add(time.Millisecond)
	}

	assert.Equal(t, integer(2), setrangeCommand(store, []string{"k", "1", "X"}))

	replica := NewDatastore() // the key is gone there, as the DEL the primary sent made it
	assert.Equal(t, integer(2), setrangeCommand(replica, []string{"k", "1", "X"}))
	assert.Equal(t, replica.keys["k"].str, store.keys["k"].str, "the same bytes on both")
	assert.Equal(t, "\x00X", store.keys["k"].str)
}

// --- a count that is most of the collection (review round 11, R11-M4) ---

// Floyd's algorithm built a map of n entries and sorted n positions: for a count near the size of the
// set, 345 ms and 210 MB on a million members. A count above a sixteenth of the size is taken by selection
// sampling in one pass: it must stay uniform over subsets, since that is why Floyd's was there.
func TestAPickOfMostOfACollectionIsUniformOverSubsets(t *testing.T) {
	items := rangeOf(6)
	require.Greater(t, 4, 6/selectionSamplingShare, "four of six takes the new path")
	subsets := map[string]int{}
	counts := map[string]int{}
	const trials = 60000
	for range trials {
		picks := pickDistinct(len(items), 4, visitStrings(items))
		require.Len(t, picks, 4)
		seen := map[string]bool{}
		for _, p := range picks {
			require.False(t, seen[p], "distinct")
			seen[p] = true
			counts[p]++
		}
		missing := ""
		for _, it := range items {
			if !seen[it] {
				missing += it
			}
		}
		subsets[missing]++ // the two left out name the subset
	}
	// 15 subsets of 4 of 6, each 4,000 times; each element is in 4/6 of them.
	assert.Len(t, subsets, 15)
	for omitted, n := range subsets {
		assert.InDelta(t, trials/15.0, float64(n), 400, "the subset that omits %s", omitted)
	}
	for _, it := range items {
		assert.InDelta(t, trials*4/6.0, float64(counts[it]), 700, "element %s", it)
	}

	// The edges: all of it, one short of all of it, and a count above the size.
	assert.Len(t, pickDistinct(len(items), len(items), visitStrings(items)), 6)
	assert.Len(t, pickDistinct(len(items), 5, visitStrings(items)), 5)
	assert.Len(t, pickDistinct(len(items), 50, visitStrings(items)), 6)
	big := rangeOf(1000)
	for _, n := range []int{63, 64, 65, 500, 999} { // either side of the switch to the other algorithm
		picks := pickDistinct(len(big), n, visitStrings(big))
		assert.Len(t, picks, n)
		seen := map[string]bool{}
		for _, p := range picks {
			assert.False(t, seen[p])
			seen[p] = true
		}
	}
}

func TestAPickOfMostOfACollectionHoldsOnlyTheAnswer(t *testing.T) {
	big := rangeOf(300_000)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	picks := pickDistinct(len(big), len(big)-1, visitStrings(big))
	runtime.ReadMemStats(&after)

	require.Len(t, picks, len(big)-1)
	// The answer is 16 bytes a pick. Floyd's added a map of 300,000 entries and 300,000 sorted positions,
	// about three times that again.
	assert.Less(t, after.TotalAlloc-before.TotalAlloc, uint64(len(big))*16*2, "no map and no sort")
}

// A positive count that cannot fit the reply is refused before any sampling, as a negative one was: with
// a 1 MiB limit, SRANDMEMBER s 999999 spent 184 ms and 75 MB first.
func TestAPositiveCountThatCannotFitTheReplyIsRefusedBeforeSampling(t *testing.T) {
	store := NewDatastore()
	store.maxReplyBytes = 64 << 10
	const members = 200_000
	set := &value{kind: typeSet, set: make(map[string]struct{}, members)}
	hash := &value{kind: typeHash, hash: make(map[string]string, members)}
	for i := 0; i < members; i++ {
		m := "m" + strconv.Itoa(i)
		set.set[m] = struct{}{}
		hash.hash[m] = "v"
	}
	store.keys["s"], store.keys["h"] = set, hash

	for _, cmd := range [][]string{
		{"SRANDMEMBER", "s", strconv.Itoa(members - 1)},
		{"SRANDMEMBER", "s", strconv.Itoa(members * 2)},
		{"HRANDFIELD", "h", strconv.Itoa(members / 2)},
		{"HRANDFIELD", "h", strconv.Itoa(members / 2), "WITHVALUES"},
		{"SRANDMEMBER", "s", strconv.Itoa(-maxRandomPicks / 2)},
	} {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		reply := runCmd(store, cmd[0], cmd[1:]...)
		runtime.ReadMemStats(&after)
		assert.Equal(t, errReplyTooLarge, reply, cmd)
		assert.Less(t, after.TotalAlloc-before.TotalAlloc, uint64(1<<20), "refused before sampling: %v", cmd)
	}

	// What fits is answered as before.
	reply := runCmd(store, "SRANDMEMBER", "s", "100")
	assert.True(t, strings.HasPrefix(reply, "*100\r\n"), "%.30q", reply)
	reply = runCmd(store, "HRANDFIELD", "h", "50", "WITHVALUES")
	assert.True(t, strings.HasPrefix(reply, "*100\r\n"), "a field and a value each: %.30q", reply)
	assert.Equal(t, int64(0), randomPicksCost(0, 10))
	assert.Equal(t, int64(10*bulkOverhead), randomPicksCost(100, 10), "no more than the collection")
	assert.Equal(t, int64(100*bulkOverhead), randomPicksCost(-100, 10), "repeats may be more")
}

// SPOP with a count took the first few of Go's map order, a run from a random bucket, so the same members
// were popped together (SRANDMEMBER and HRANDFIELD were fixed in rounds 5 and 7; review round 11, R11-L17).
func TestSpopWithACountGivesEverySubsetAChance(t *testing.T) {
	pairs := map[string]int{}
	for i := 0; i < 30000; i++ {
		store := NewDatastore()
		for _, m := range rangeOf(6) {
			runCmd(store, "SADD", "s", m)
		}
		reply := runCmd(store, "SPOP", "s", "2")
		var left []string
		for _, m := range rangeOf(6) {
			if _, ok := store.keys["s"].set[m]; !ok {
				left = append(left, m)
			}
		}
		require.Len(t, left, 2, reply)
		pairs[left[0]+","+left[1]]++
	}
	// Neighbours in a ring of six are 6 of the 15 pairs; uniformly each comes up about 2,000 times.
	assert.Len(t, pairs, 15)
	for pair, n := range pairs {
		assert.InDelta(t, 30000.0/15, float64(n), 350, pair)
	}

	store := NewDatastore()
	runCmd(store, "SADD", "s", "a", "b", "c")
	reply := runCmd(store, "SPOP", "s", "10")
	assert.True(t, strings.HasPrefix(reply, "*3\r\n"), "a count above the size takes them all: %q", reply)
	assert.NotContains(t, store.keys, "s")
}

// SPOP with a count was the one random pick not checked against the reply limit before sampling: it was
// checked only once the whole reply was built (review round 12, R12-L9). A refusal costs the writer nothing
// now, and removes nothing.
func TestSpopWithACountThatCannotFitTheReplyIsRefusedBeforeSampling(t *testing.T) {
	store := NewDatastore()
	store.maxReplyBytes = 64 << 10
	const members = 200_000
	set := &value{kind: typeSet, set: make(map[string]struct{}, members)}
	for i := 0; i < members; i++ {
		set.set["m"+strconv.Itoa(i)] = struct{}{}
	}
	store.keys["s"] = set

	for _, count := range []int{members - 1, members, members * 2, members / 2} {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		reply := runCmd(store, "SPOP", "s", strconv.Itoa(count))
		runtime.ReadMemStats(&after)
		assert.Equal(t, errReplyTooLarge, reply, "SPOP s %d", count)
		assert.Less(t, after.TotalAlloc-before.TotalAlloc, uint64(1<<20), "refused before sampling: SPOP s %d", count)
		assert.Len(t, store.keys["s"].set, members, "and nothing was removed")
	}

	// What fits is answered, and removed, as before; a count of one is not a count.
	reply := runCmd(store, "SPOP", "s", "100")
	assert.True(t, strings.HasPrefix(reply, "*100\r\n"), "%.30q", reply)
	assert.Len(t, store.keys["s"].set, members-100)
	assert.True(t, strings.HasPrefix(runCmd(store, "SPOP", "s"), "$"))
	assert.True(t, strings.HasPrefix(runCmd(store, "SPOP", "s", "1"), "*1\r\n"))
	assert.Equal(t, emptyArray, runCmd(store, "SPOP", "nothing", "5"), "and a missing key is as it was")
}

// COUNT is a hint, as in Redis: a huge one is taken as maxScanCount, so one call cannot walk a whole
// keyspace that a MATCH nothing satisfies makes it walk (review round 12, R12-L10). The walk carries on from the
// cursor, and misses nothing.
func TestScanCountIsCappedAndTheIterationStillVisitsEverything(t *testing.T) {
	opts, errReply := parseScanOptions([]string{"COUNT", strconv.Itoa(math.MaxInt)}, true, true)
	require.Empty(t, errReply)
	assert.Equal(t, maxScanCount, opts.count)
	opts, _ = parseScanOptions([]string{"COUNT", "7"}, true, true)
	assert.Equal(t, 7, opts.count, "a small one is kept")
	opts, _ = parseScanOptions([]string{"COUNT", strconv.Itoa(maxScanCount)}, true, true)
	assert.Equal(t, maxScanCount, opts.count, "and one at the cap")
	_, errReply = parseScanOptions([]string{"COUNT", "0"}, true, true)
	assert.Equal(t, errNotInteger, errReply, "validation is as it was")

	store := NewDatastore()
	const keys = maxScanCount + 5000
	for i := 0; i < keys; i++ {
		store.keys["k"+strconv.Itoa(i)] = &value{kind: typeString, str: "v"}
	}
	seen := map[string]bool{}
	cursor, calls := "0", 0
	for {
		var items []string
		cursor, items = parseScanReply(t, scanCommand(store, []string{cursor, "COUNT", strconv.Itoa(math.MaxInt)}))
		for _, k := range items {
			seen[k] = true
		}
		calls++
		if cursor == "0" || calls > 10 {
			break
		}
	}
	assert.Equal(t, "0", cursor)
	assert.Equal(t, 2, calls, "%d keys over a cap of %d: two calls, where one used to do it all", keys, maxScanCount)
	assert.Len(t, seen, keys, "and every key was returned")

	// A MATCH that nothing satisfies, with the biggest COUNT: one call examines at most the cap, and gives a cursor.
	cursor, items := parseScanReply(t, scanCommand(store, []string{"0", "COUNT", strconv.Itoa(math.MaxInt), "MATCH", "nomatch*"}))
	assert.Empty(t, items)
	assert.NotEqual(t, "0", cursor, "it stopped at the cap, with the rest still to do")
}

// ZRANGEBYSCORE's LIMIT offset is a step into the score window now, not a walk over the members it skips (review
// round 12, R12-N7). Checked against the walk written out plainly, for every combination of bounds (inclusive,
// exclusive, infinite), offsets (none, inside, at and past the end of the range, the largest int, negative) and counts,
// on sets with repeated scores.
func TestZrangebyscoreLimitMatchesAPlainWalkOfTheRange(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	type pair struct {
		member string
		score  float64
	}
	for round := 0; round < 60; round++ {
		store := NewDatastore()
		var all []pair
		n := rng.Intn(40)
		for i := 0; i < n; i++ {
			p := pair{"m" + strconv.Itoa(i), float64(rng.Intn(10))} // few scores: many equal
			all = append(all, p)
			runCmd(store, "ZADD", "z", strconv.FormatFloat(p.score, 'f', -1, 64), p.member)
		}
		sort.Slice(all, func(i, j int) bool {
			if all[i].score != all[j].score {
				return all[i].score < all[j].score
			}
			return all[i].member < all[j].member
		})
		bounds := []string{"-inf", "+inf", "0", "3", "(3", "5", "(5", "9", "(9", "(0", "11", "-1"}
		for _, lo := range bounds {
			for _, hi := range bounds {
				var inRange []pair
				for _, p := range all {
					if scoreInBounds(p.score, lo, hi) {
						inRange = append(inRange, p)
					}
				}
				for _, offset := range []int{0, 1, 3, len(inRange) - 1, len(inRange), len(inRange) + 1, math.MaxInt, -1} {
					for _, count := range []int{-1, 0, 1, 4, 1000} {
						var want []string
						switch {
						case offset < 0, offset > len(inRange):
						default:
							for _, p := range inRange[offset:] {
								if count >= 0 && len(want) >= count {
									break
								}
								want = append(want, p.member)
							}
						}
						reply := runCmd(store, "ZRANGEBYSCORE", "z", lo, hi, "LIMIT", strconv.Itoa(offset), strconv.Itoa(count))
						var got []string
						for _, line := range strings.Split(strings.TrimSuffix(reply, "\r\n"), "\r\n")[1:] {
							if !strings.HasPrefix(line, "$") {
								got = append(got, line)
							}
						}
						if len(want) == 0 && len(got) == 0 {
							continue
						}
						require.Equal(t, want, got, "set of %d, ZRANGEBYSCORE z %s %s LIMIT %d %d", n, lo, hi, offset, count)
					}
				}
			}
		}
	}
}

// scoreInBounds reports whether score is within a ZRANGEBYSCORE min and max as the client wrote them.
func scoreInBounds(score float64, lo, hi string) bool {
	parse := func(b string) (v float64, excl bool) {
		if strings.HasPrefix(b, "(") {
			excl, b = true, b[1:]
		}
		switch b {
		case "-inf":
			return math.Inf(-1), excl
		case "+inf":
			return math.Inf(1), excl
		}
		v, _ = strconv.ParseFloat(b, 64)
		return v, excl
	}
	l, lx := parse(lo)
	h, hx := parse(hi)
	if (lx && score <= l) || (!lx && score < l) {
		return false
	}
	return !((hx && score >= h) || (!hx && score > h))
}

// --- no key the database cannot store is ever created (review round 13, R13-M3) ---

// A key longer than maxKeyLen is accepted in memory and then fails every save, and the batch it is in.
// So the store takes a name into its keyspace in three places only (createEmpty, replace, and the
// loader), the first two check the length, every command that calls replace calls checkKeys first (so a
// multi-key write is all or nothing), and the loader leaves out a name that is too long. This test is that
// list: a new place that assigns to the keyspace, or a command that calls replace without checkKeys,
// fails here until it is looked at.
func TestEveryPathThatAddsAKeyChecksItsLength(t *testing.T) {
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, ".", func(fi os.FileInfo) bool { return !strings.HasSuffix(fi.Name(), "_test.go") }, 0)
	require.NoError(t, err)
	pkg := pkgs["main"]
	require.NotNil(t, pkg)

	callName := func(c *ast.CallExpr) string {
		switch f := c.Fun.(type) {
		case *ast.Ident:
			return f.Name
		case *ast.SelectorExpr:
			return f.Sel.Name
		}
		return ""
	}
	// Where the keyspace map is assigned an element: x.keys[k] = v.
	allowedAssign := map[string]bool{"createEmpty": true, "replace": true, "reconcileUnreadableCtx": true}
	replaceCallers := 0
	for file, f := range pkg.Files {
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			var checked token.Pos // the first checkKeys call in this function
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				if c, ok := n.(*ast.CallExpr); ok && callName(c) == "checkKeys" && (!checked.IsValid() || c.Pos() < checked) {
					checked = c.Pos()
				}
				return true
			})
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.CallExpr:
					if sel, ok := x.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "replace" && fn.Name.Name != "replace" {
						replaceCallers++
						assert.True(t, checked.IsValid() && checked < x.Pos(),
							"%s: %s calls replace without calling checkKeys on the key before it", fset.Position(x.Pos()), fn.Name.Name)
					}
				case *ast.AssignStmt:
					for _, lhs := range x.Lhs {
						if ix, ok := lhs.(*ast.IndexExpr); ok {
							if sel, ok := ix.X.(*ast.SelectorExpr); ok && sel.Sel.Name == "keys" {
								assert.True(t, allowedAssign[fn.Name.Name],
									"%s (%s): %s assigns to the keyspace, and is not one of the places that check the key's length; add the check and list it here", fset.Position(x.Pos()), file, fn.Name.Name)
							}
						}
					}
				}
				return true
			})
		}
	}
	assert.GreaterOrEqual(t, replaceCallers, 10, "this test no longer finds the callers of replace it was written for")
}

// And the check inside the two places that take a key, for a command that is written without one.
func TestCreateEmptyAndReplaceRefuseAKeyTooLong(t *testing.T) {
	huge := strings.Repeat("k", maxKeyLen+1)
	store := NewDatastore()

	_, errReply := store.createEmpty(huge, typeList)
	assert.Equal(t, errKeyTooLong, errReply)
	assert.NotContains(t, store.keys, huge)

	assert.Panics(t, func() { store.replace(huge, &value{kind: typeString, str: "x"}) },
		"a command that forgot checkKeys does not store the key (runCommand turns the panic into an error reply)")
	assert.NotContains(t, store.keys, huge)

	assert.NotPanics(t, func() { store.replace(strings.Repeat("k", maxKeyLen), &value{kind: typeString, str: "x"}) })
}

// Every command that can name a key to create, with a key too long: refused, nothing stored, nothing
// changed. (The list is the ones that call replace or createEmpty; the test above keeps it from going stale.)
func TestEveryCommandThatNamesANewKeyRefusesOneTooLong(t *testing.T) {
	huge := strings.Repeat("k", maxKeyLen+1)
	ran := 0
	for _, c := range [][]string{
		{"SET", huge, "v"}, {"SETNX", huge, "v"}, {"GETSET", huge, "v"}, {"SETEX", huge, "100", "v"},
		{"PSETEX", huge, "100000", "v"}, {"MSET", huge, "v"}, {"MSETNX", huge, "v"}, {"APPEND", huge, "v"},
		{"SETRANGE", huge, "0", "v"}, {"INCR", huge}, {"INCRBY", huge, "2"}, {"DECR", huge},
		{"LPUSH", huge, "a"}, {"RPUSH", huge, "a"}, {"SADD", huge, "a"}, {"HSET", huge, "f", "v"}, {"ZADD", huge, "1", "m"},
		{"SETBIT", huge, "7", "1"}, {"GEOADD", huge, "13.4", "52.5", "m"},
	} {
		store := NewDatastore()
		handler, ok := commandRegistry[c[0]]
		if !ok {
			continue // a command this build does not have
		}
		ran++
		reply, _ := runCommand(store, handler, c[0], c[1:])
		assert.NotContains(t, store.keys, huge, "%s stored a key of %d bytes", c[0], len(huge))
		assert.True(t, strings.HasPrefix(reply, "-"), "%s: %q", c[0], reply)
	}

	assert.GreaterOrEqual(t, ran, 15, "most of these commands exist; the list has gone stale")

	// With a source key to move or copy: the destination is the one that is too long.
	ran = 0
	for _, c := range [][]string{{"RENAME", "src", huge}, {"RENAMENX", "src", huge}, {"COPY", "src", huge}, {"SMOVE", "src", huge, "m"}, {"LMOVE", "src", huge, "LEFT", "LEFT"}, {"RPOPLPUSH", "src", huge}} {
		store := NewDatastore()
		store.keys["src"] = &value{kind: typeString, str: "v"}
		store.keys["srcset"] = &value{kind: typeSet, set: map[string]struct{}{"m": {}}}
		store.keys["srclist"] = &value{kind: typeList, list: []string{"m"}}
		if handler, ok := commandRegistry[c[0]]; ok {
			ran++
			src := "src"
			switch c[0] {
			case "SMOVE":
				src = "srcset"
			case "LMOVE", "RPOPLPUSH":
				src = "srclist"
			}
			args := append([]string{}, c[1:]...)
			args[0] = src
			reply, _ := runCommand(store, handler, c[0], args)
			assert.NotContains(t, store.keys, huge, "%s stored a key of %d bytes", c[0], len(huge))
			assert.True(t, strings.HasPrefix(reply, "-"), "%s: %q", c[0], reply)
			assert.Contains(t, store.keys, src, "%s left the source alone", c[0])
		}
	}
	assert.GreaterOrEqual(t, ran, 4, "most of these commands exist; the list has gone stale")
}

// --- a write that was already on its way when the server became a replica (review round 15, R15-11) ---

// handleConnection checks IsReplicating before it sends a command; only EXEC checked again where commands are
// applied. A plain write that had passed the gate when another full-role client's REPLICAOF took effect ran on
// what was now a replica, and a later resync overwrote it. The processor sends the command back refused.
func TestAPlainWriteThatReachesTheProcessorOnAReplicaIsRefusedAndTheStreamStillApplies(t *testing.T) {
	var replica atomic.Bool
	store := NewDatastore()
	store.isReplica = replica.Load
	cmdChan := make(chan CkvCommand)
	go stateProcessor(cmdChan, store, "unused-db", 1<<30)
	t.Cleanup(func() { close(cmdChan) })
	send := func(replicated bool, op string, args ...string) string {
		t.Helper()
		resp := make(chan string, 1)
		cmdChan <- CkvCommand{Op: op, Args: args, Resp: resp, Replicated: replicated}
		return <-resp
	}

	assert.Equal(t, okReply, send(false, "SET", "before", "1"), "a primary applies it")

	replica.Store(true) // another client's REPLICAOF took effect; this write had passed the gate before
	assert.Equal(t, errReadOnly, send(false, "SET", "late", "1"))
	assert.Equal(t, errReadOnly, send(false, "DEL", "before"))
	assert.Equal(t, errReadOnly, send(false, "CONFIG", "SET", "maxmemory", "1mb"))
	assert.Equal(t, nilBulk, send(false, "GET", "late"), "and it changed nothing")
	assert.Equal(t, bulkString("1"), send(false, "GET", "before"), "nor did the delete")

	// What a replica is for, and what it may read, go on.
	assert.Equal(t, okReply, send(true, "SET", "from-primary", "2"), "the stream's own writes are applied")
	assert.Equal(t, bulkString("2"), send(false, "GET", "from-primary"))
	assert.True(t, strings.HasPrefix(send(false, "CONFIG", "GET", "maxmemory"), "*2\r\n"), "CONFIG GET is not a write")

	replica.Store(false) // REPLICAOF NO ONE
	assert.Equal(t, okReply, send(false, "SET", "after", "3"), "a primary again")
}
