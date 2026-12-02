package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math"
	"math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// startCacheStoreWithRealBackend combines tls_test.go's real-listener
// pattern with a real Datastore/stateProcessor — rather than the fake
// always-OK consumer startServeCacheStore (tls_test.go) uses — since SYNC's
// connection hand-off is fundamentally socket-level and can't be
// represented over net.Pipe's single-command-in-flight model the way
// txnEnv's simulated connections (main_test.go) are.
func startCacheStoreWithRealBackend(t *testing.T) (addr string, cmdChan chan CkvCommand, store *Datastore) {
	t.Helper()
	store = NewDatastore()
	cmdChan = make(chan CkvCommand)
	go stateProcessor(cmdChan, store, "unused-db-for-replication-e2e", 1<<30)
	// Deliberately never closed by t.Cleanup: a SYNC'd connection's
	// serveReplica goroutine sends REPLDETACH on cmdChan asynchronously as
	// it tears down after the peer disconnects, with no way to know from
	// here whether that has already happened — closing cmdChan out from
	// under it would race that send. Same tradeoff tls_test.go's
	// startServeCacheStore already accepts (it never closes its cmdChan
	// either): the stateProcessor goroutine leaks until the test binary
	// exits, harmless for a test process.

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	registry := newClientRegistry()
	go serveCacheStore("plain-text", lis, cmdChan, "", nil, registry, time.Second, func() {}, nil)
	t.Cleanup(func() { _ = lis.Close() })

	return lis.Addr().String(), cmdChan, store
}

func TestSyncEndToEndSnapshotAndStream(t *testing.T) {
	addr, cmdChan, _ := startCacheStoreWithRealBackend(t)

	setResp := make(chan string, 1)
	cmdChan <- CkvCommand{Op: "SET", Args: []string{"k1", "v1"}, Resp: setResp}
	require.Equal(t, okReply, <-setResp)

	conn, err := net.Dial("tcp", addr)
	require.NoError(t, err)
	defer func(conn net.Conn) {
		assert.NoError(t, conn.Close())
	}(conn)
	require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))

	_, err = conn.Write([]byte("SYNC\r\n"))
	require.NoError(t, err)

	reader := bufio.NewReader(conn)
	snapshotReply := readReply(t, reader)
	require.True(t, strings.HasPrefix(snapshotReply, "$"), "expected a bulk-string snapshot reply, got %q", snapshotReply)

	lines := strings.SplitN(snapshotReply, "\r\n", 2)
	require.Len(t, lines, 2)
	payload := strings.TrimSuffix(lines[1], "\r\n")
	entries, err := decodeSnapshot([]byte(payload), 1<<20)
	require.NoError(t, err)
	assert.Equal(t, map[string][]byte{"s:k1": []byte("v1")}, entries)

	// The primary opens the stream with a heartbeat (see replPingOp).
	assert.Equal(t, encodeCommand(replPingOp), readReply(t, reader))

	// A write issued after SYNC must stream down as the same array-encoded
	// shape a real client command arrives in — no new decoder needed on the
	// replica's read side.
	setResp2 := make(chan string, 1)
	cmdChan <- CkvCommand{Op: "SET", Args: []string{"k2", "v2"}, Resp: setResp2}
	require.Equal(t, okReply, <-setResp2)

	streamed := readReply(t, reader)
	assert.Equal(t, arrayReply(bulkString("SET"), bulkString("k2"), bulkString("v2")), streamed)
}

// TestSyncDetachesOnPeerDisconnect confirms closing the replica's connection
// deregisters it from store.replicas — verified indirectly by checking a
// propagate call afterward doesn't block/panic and a fresh SYNC still works.
func TestSyncDetachesOnPeerDisconnect(t *testing.T) {
	addr, cmdChan, _ := startCacheStoreWithRealBackend(t)

	conn, err := net.Dial("tcp", addr)
	require.NoError(t, err)
	require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
	_, err = conn.Write([]byte("SYNC\r\n"))
	require.NoError(t, err)
	_ = readReply(t, bufio.NewReader(conn)) // drain the snapshot reply
	require.NoError(t, conn.Close())

	// Give serveReplica's close-detection goroutine a bounded window to
	// notice and send REPLDETACH, then confirm a write after that point
	// completes normally (would hang if REPLDETACH somehow wedged
	// stateProcessor).
	require.Eventually(t, func() bool {
		resp := make(chan string, 1)
		cmdChan <- CkvCommand{Op: "SET", Args: []string{"probe", "v"}, Resp: resp}
		select {
		case r := <-resp:
			return r == okReply
		case <-time.After(200 * time.Millisecond):
			return false
		}
	}, 2*time.Second, 50*time.Millisecond)
}

// --- propagate ---

func TestPropagateFansOutToEveryReplica(t *testing.T) {
	store := NewDatastore()
	b1, b2 := newReplicaBacklog(1<<20), newReplicaBacklog(1<<20)
	store.replicas[1] = b1
	store.replicas[2] = b2

	store.propagate("SET", []string{"k", "v"})

	want := []replicatedCmd{{Op: "SET", Args: []string{"k", "v"}}}
	assert.Equal(t, want, drain(b1))
	assert.Equal(t, want, drain(b2))
}

// TestPropagateDisconnectsOnlyTheSlowReplica: a replica whose backlog is over its
// limit gets disconnected (backlog closed, removed from store.replicas) without
// blocking stateProcessor and without affecting any other attached replica.
func TestPropagateDisconnectsOnlyTheSlowReplica(t *testing.T) {
	store := NewDatastore()
	fast := newReplicaBacklog(1 << 20)
	slow := newReplicaBacklog(150) // one small write is 93 bytes of it, two are not
	store.replicas[1] = fast
	store.replicas[2] = slow

	store.propagate("SET", []string{"a", "1"})
	require.Len(t, store.replicas, 2)

	store.propagate("SET", []string{"b", "2"}) // slow is now over its limit: disconnect it

	_, stillAttached := store.replicas[2]
	assert.False(t, stillAttached, "a replica whose backlog overflowed must be removed from store.replicas")
	cmds, overflow, done := slow.take()
	assert.True(t, overflow, "the connection is told it fell too far behind")
	assert.True(t, done, "and that the store will stream it nothing more")
	assert.Empty(t, cmds, "what it had queued is let go")

	// fast never missed anything and was never touched by slow's overflow.
	assert.Equal(t, []replicatedCmd{
		{Op: "SET", Args: []string{"a", "1"}},
		{Op: "SET", Args: []string{"b", "2"}},
	}, drain(fast))
	_, stillFast := store.replicas[1]
	assert.True(t, stillFast)
}

// One turn of the writer that streams far more than 1,024 commands (an EXEC
// of many writes, an expire cycle over a mass TTL lapse) used to fill the
// replica's channel before anything could drain it, and every replica was dropped.
func TestAWriterTurnOfManyCommandsDoesNotDropTheReplicas(t *testing.T) {
	store := NewDatastore()
	b := newReplicaBacklog(replicaBacklogLimit)
	store.replicas[1] = b

	const n = 50000
	for i := range n {
		store.propagate("DEL", []string{"key" + strconv.Itoa(i)})
	}

	require.Contains(t, store.replicas, int64(1), "still attached after %d commands in one turn", n)
	cmds, overflow, done := b.take()
	assert.False(t, overflow)
	assert.False(t, done)
	require.Len(t, cmds, n)
	assert.Equal(t, "key0", cmds[0].Args[0])
	assert.Equal(t, "key"+strconv.Itoa(n-1), cmds[n-1].Args[0], "in order")
}

// drain is everything queued for a replica so far.
func drain(b *replicaBacklog) []replicatedCmd {
	cmds, _, _ := b.take()
	return cmds
}

var streams sync.Map // *replicaBacklog -> <-chan replicatedCmd

// streamOf is what the store streams to repl, as a channel, for tests that read it
// a command at a time. It is the same channel on every call for one replica, and is
// closed once the store has detached it.
func streamOf(repl replicaSyncResult) <-chan replicatedCmd {
	if ch, ok := streams.Load(repl.backlog); ok {
		return ch.(<-chan replicatedCmd)
	}
	out := make(chan replicatedCmd, 1<<16)
	if prev, loaded := streams.LoadOrStore(repl.backlog, (<-chan replicatedCmd)(out)); loaded {
		return prev.(<-chan replicatedCmd)
	}
	go func() {
		defer close(out)
		for {
			cmds, _, done := repl.backlog.take()
			for _, c := range cmds {
				out <- c
			}
			if done && len(cmds) == 0 {
				return
			}
			if len(cmds) == 0 {
				<-repl.backlog.wake
			}
		}
	}()
	return out
}

// --- replicationRewrite ---

func TestReplicationRewritePassesThroughOrdinaryWriteOps(t *testing.T) {
	store := NewDatastore()
	got := replicationRewrite(store, "SET", []string{"k", "v"}, okReply)
	assert.Equal(t, []replicatedCmd{{Op: "SET", Args: []string{"k", "v"}}}, got)
}

func TestReplicationRewriteSetWithRelativeTTLBecomesAbsolute(t *testing.T) {
	for _, opts := range [][]string{{"EX", "100"}, {"px", "100000"}, {"NX", "EX", "100"}} {
		store := NewDatastore()
		args := append([]string{"k", "v"}, opts...)
		response := setCommand(store, args)
		require.Equal(t, okReply, response)
		deadline := strconv.FormatInt(store.keys["k"].expireAt, 10)

		got := replicationRewrite(store, "SET", args, response)
		require.Len(t, got, 1)
		assert.Equal(t, "SET", got[0].Op)
		assert.Contains(t, got[0].Args, "PXAT", "%v", opts)
		assert.Contains(t, got[0].Args, deadline, "the replica gets the primary's deadline, not a duration to count from its own clock")
		assert.NotContains(t, got[0].Args, "EX")
		assert.NotContains(t, got[0].Args, "100")
	}

	t.Run("absolute and failed forms pass through", func(t *testing.T) {
		store := NewDatastore()
		args := []string{"k", "v", "PXAT", "4102444800000"}
		assert.Equal(t, []replicatedCmd{{Op: "SET", Args: args}}, replicationRewrite(store, "SET", args, setCommand(store, args)))

		nx := []string{"k", "w", "NX", "EX", "5"}
		assert.Nil(t, replicationRewrite(store, "SET", nx, setCommand(store, nx)), "a SET that did nothing is not sent: a replica must not be left to decide it again")
	})
}

func TestReplicationRewriteExpireFamily(t *testing.T) {
	t.Run("EXPIRE sets a TTL: rewritten as PEXPIREAT", func(t *testing.T) {
		store := NewDatastore()
		setCommand(store, []string{"k", "v"})
		response := expireCommand(store, []string{"k", "100"})
		require.Equal(t, integer(1), response)

		got := replicationRewrite(store, "EXPIRE", []string{"k", "100"}, response)
		require.Len(t, got, 1)
		assert.Equal(t, "PEXPIREAT", got[0].Op)
		assert.Equal(t, []string{"k", strconv.FormatInt(store.keys["k"].expireAt, 10)}, got[0].Args)
	})

	t.Run("EXPIREAT already in the past: rewritten as DEL", func(t *testing.T) {
		store := NewDatastore()
		setCommand(store, []string{"k", "v"})
		response := expireatCommand(store, []string{"k", "1"}) // 1 second since epoch: long past
		require.Equal(t, integer(1), response)
		_, stillThere := store.keys["k"]
		require.False(t, stillThere)

		got := replicationRewrite(store, "EXPIREAT", []string{"k", "1"}, response)
		assert.Equal(t, []replicatedCmd{{Op: "DEL", Args: []string{"k"}}}, got)
	})

	t.Run("no-op (missing key) propagates nothing", func(t *testing.T) {
		store := NewDatastore()
		response := expireCommand(store, []string{"missing", "100"})
		require.Equal(t, integer(0), response)

		got := replicationRewrite(store, "EXPIRE", []string{"missing", "100"}, response)
		assert.Nil(t, got)
	})
}

func TestReplicationRewriteSetexPsetex(t *testing.T) {
	store := NewDatastore()
	response := setexCommand(store, []string{"k", "100", "v"})
	require.Equal(t, okReply, response)

	got := replicationRewrite(store, "SETEX", []string{"k", "100", "v"}, response)
	// One command with the deadline in it, not a SET and then a PEXPIREAT with a promotion
	// or a dropped link able to fall between them.
	assert.Equal(t, []replicatedCmd{{Op: "SET", Args: []string{"k", "v", "PXAT", strconv.FormatInt(store.keys["k"].expireAt, 10)}}}, got)
}

func TestReplicationRewriteGetex(t *testing.T) {
	t.Run("bare GETEX never propagates", func(t *testing.T) {
		store := NewDatastore()
		setCommand(store, []string{"k", "v"})
		response := getexCommand(store, []string{"k"})

		got := replicationRewrite(store, "GETEX", []string{"k"}, response)
		assert.Nil(t, got)
	})

	t.Run("GETEX EX rewritten as PEXPIREAT", func(t *testing.T) {
		store := NewDatastore()
		setCommand(store, []string{"k", "v"})
		response := getexCommand(store, []string{"k", "EX", "100"})

		got := replicationRewrite(store, "GETEX", []string{"k", "EX", "100"}, response)
		require.Len(t, got, 1)
		assert.Equal(t, "PEXPIREAT", got[0].Op)
		assert.Equal(t, []string{"k", strconv.FormatInt(store.keys["k"].expireAt, 10)}, got[0].Args)
	})

	t.Run("GETEX PERSIST rewritten as PERSIST", func(t *testing.T) {
		store := NewDatastore()
		setCommand(store, []string{"k", "v", "EX", "100"})
		response := getexCommand(store, []string{"k", "PERSIST"})

		got := replicationRewrite(store, "GETEX", []string{"k", "PERSIST"}, response)
		assert.Equal(t, []replicatedCmd{{Op: "PERSIST", Args: []string{"k"}}}, got)
	})

	t.Run("GETEX EXAT already past rewritten as DEL", func(t *testing.T) {
		store := NewDatastore()
		setCommand(store, []string{"k", "v"})
		response := getexCommand(store, []string{"k", "EXAT", "1"})

		got := replicationRewrite(store, "GETEX", []string{"k", "EXAT", "1"}, response)
		assert.Equal(t, []replicatedCmd{{Op: "DEL", Args: []string{"k"}}}, got)
	})
}

func TestReplicationRewriteIncrByFloat(t *testing.T) {
	store := NewDatastore()
	setCommand(store, []string{"k", "10.5"})
	response := incrbyfloatCommand(store, []string{"k", "0.1"})

	got := replicationRewrite(store, "INCRBYFLOAT", []string{"k", "0.1"}, response)
	assert.Equal(t, []replicatedCmd{{Op: "SET", Args: []string{"k", store.keys["k"].str}}}, got)
}

// INCRBYFLOAT keeps the key's TTL on the primary, but went to
// replicas as a plain SET, which clears one. The replica's copy then never
// expired, and a promoted replica kept keys the primary would have dropped.
func TestReplicationRewriteIncrByFloatCarriesTheTTL(t *testing.T) {
	// applyOnReplica runs what the primary would send, on a store that stands for
	// the replica.
	applyOnReplica := func(t *testing.T, replica *Datastore, cmds []replicatedCmd) {
		t.Helper()
		for _, c := range cmds {
			require.Equal(t, "SET", c.Op)
			require.Equal(t, okReply, setCommand(replica, c.Args))
		}
	}

	t.Run("a key with a TTL keeps it on the replica", func(t *testing.T) {
		primary, replica := NewDatastore(), NewDatastore()
		require.Equal(t, okReply, setCommand(primary, []string{"k", "10.5", "EX", "100"}))
		require.Equal(t, okReply, setCommand(replica, []string{"k", "10.5", "PXAT", strconv.FormatInt(primary.keys["k"].expireAt, 10)}))
		deadline := primary.keys["k"].expireAt

		response := incrbyfloatCommand(primary, []string{"k", "0.1"})
		require.False(t, isErrorReply(response))
		require.Equal(t, deadline, primary.keys["k"].expireAt, "the primary keeps the TTL")

		got := replicationRewrite(primary, "INCRBYFLOAT", []string{"k", "0.1"}, response)
		require.Len(t, got, 1)
		assert.Equal(t, []string{"k", primary.keys["k"].str, "PXAT", strconv.FormatInt(deadline, 10)}, got[0].Args,
			"the primary's deadline, not a duration the replica would count from its own clock")

		applyOnReplica(t, replica, got)
		assert.Equal(t, primary.keys["k"].str, replica.keys["k"].str)
		assert.Equal(t, deadline, replica.keys["k"].expireAt, "the replica's copy expires when the primary's does")
	})

	t.Run("a replica whose copy lost the TTL gets it back", func(t *testing.T) {
		primary, replica := NewDatastore(), NewDatastore()
		require.Equal(t, okReply, setCommand(primary, []string{"k", "1", "EX", "100"}))
		require.Equal(t, okReply, setCommand(replica, []string{"k", "1"})) // diverged: no TTL

		response := incrbyfloatCommand(primary, []string{"k", "1"})
		applyOnReplica(t, replica, replicationRewrite(primary, "INCRBYFLOAT", []string{"k", "1"}, response))

		assert.Equal(t, primary.keys["k"].expireAt, replica.keys["k"].expireAt)
	})

	t.Run("a key with no TTL still goes as a plain SET", func(t *testing.T) {
		primary, replica := NewDatastore(), NewDatastore()
		require.Equal(t, okReply, setCommand(primary, []string{"k", "1"}))
		require.Equal(t, okReply, setCommand(replica, []string{"k", "1"}))

		response := incrbyfloatCommand(primary, []string{"k", "1"})
		got := replicationRewrite(primary, "INCRBYFLOAT", []string{"k", "1"}, response)
		assert.Equal(t, []replicatedCmd{{Op: "SET", Args: []string{"k", primary.keys["k"].str}}}, got)

		applyOnReplica(t, replica, got)
		assert.Zero(t, replica.keys["k"].expireAt)
	})
}

func TestReplicationRewriteHIncrByFloat(t *testing.T) {
	store := NewDatastore()
	hsetCommand(store, []string{"k", "f", "10.5"})
	response := hincrbyfloatCommand(store, []string{"k", "f", "0.1"})

	got := replicationRewrite(store, "HINCRBYFLOAT", []string{"k", "f", "0.1"}, response)
	assert.Equal(t, []replicatedCmd{{Op: "HSET", Args: []string{"k", "f", store.keys["k"].hash["f"]}}}, got)
}

func TestReplicationRewriteSpop(t *testing.T) {
	t.Run("partial pop rewritten as SREM with the actually-popped member", func(t *testing.T) {
		store := NewDatastore()
		saddCommand(store, []string{"k", "a", "b", "c"})
		response := spopCommand(store, []string{"k", "1"})

		got := replicationRewrite(store, "SPOP", []string{"k", "1"}, response)
		require.Len(t, got, 1)
		require.Equal(t, "SREM", got[0].Op)
		require.Len(t, got[0].Args, 2)
		assert.Equal(t, "k", got[0].Args[0])
		popped := got[0].Args[1]
		assert.Contains(t, []string{"a", "b", "c"}, popped)
		_, stillInSet := store.keys["k"].set[popped]
		assert.False(t, stillInSet)
	})

	t.Run("popping the last member empties and removes the set", func(t *testing.T) {
		store := NewDatastore()
		saddCommand(store, []string{"k", "only"})
		response := spopCommand(store, []string{"k"})
		require.Equal(t, bulkString("only"), response)
		_, stillThere := store.keys["k"]
		require.False(t, stillThere)

		got := replicationRewrite(store, "SPOP", []string{"k"}, response)
		assert.Equal(t, []replicatedCmd{{Op: "SREM", Args: []string{"k", "only"}}}, got)
	})

	t.Run("SPOP against a missing key propagates nothing", func(t *testing.T) {
		store := NewDatastore()
		response := spopCommand(store, []string{"missing"})
		require.Equal(t, nilBulk, response)

		got := replicationRewrite(store, "SPOP", []string{"missing"}, response)
		assert.Nil(t, got)
	})
}

// --- REPLSYNC / REPLDETACH / REPLLOAD, against a bare stateProcessor ---

func TestReplSyncSnapshotsAndStreamsSubsequentWrites(t *testing.T) {
	store := NewDatastore()
	cmdChan := make(chan CkvCommand)
	go stateProcessor(cmdChan, store, "unused-db-for-replication-test", 1<<30)
	t.Cleanup(func() { close(cmdChan) })

	setResp := make(chan string, 1)
	cmdChan <- CkvCommand{Op: "SET", Args: []string{"k1", "v1"}, Resp: setResp}
	require.Equal(t, okReply, <-setResp)

	replicaResp := make(chan replicaSyncResult, 1)
	cmdChan <- CkvCommand{Op: "REPLSYNC", ReplicaResp: replicaResp}
	repl := <-replicaResp

	assert.Equal(t, map[string][]byte{"s:k1": []byte("v1")}, repl.encoded())

	setResp2 := make(chan string, 1)
	cmdChan <- CkvCommand{Op: "SET", Args: []string{"k2", "v2"}, Resp: setResp2}
	require.Equal(t, okReply, <-setResp2)

	select {
	case rc := <-streamOf(repl):
		assert.Equal(t, replicatedCmd{Op: "SET", Args: []string{"k2", "v2"}}, rc)
	case <-time.After(2 * time.Second):
		t.Fatal("write issued after REPLSYNC never appeared on the replica's stream")
	}
}

func TestReplDetachClosesTheReplicaStream(t *testing.T) {
	store := NewDatastore()
	store.syncInterval = 0 // this test SYNCs twice back to back
	cmdChan := make(chan CkvCommand)
	go stateProcessor(cmdChan, store, "unused-db-for-replication-test", 1<<30)
	t.Cleanup(func() { close(cmdChan) })

	replicaResp := make(chan replicaSyncResult, 1)
	cmdChan <- CkvCommand{Op: "REPLSYNC", ReplicaResp: replicaResp}
	repl := <-replicaResp

	cmdChan <- CkvCommand{Op: "REPLDETACH", ReplicaID: repl.id}

	// The stream must close — give stateProcessor a bounded amount of time to
	// process the REPLDETACH before declaring it stuck.
	select {
	case _, ok := <-streamOf(repl):
		assert.False(t, ok)
	case <-time.After(2 * time.Second):
		t.Fatal("REPLDETACH never closed the replica's stream")
	}

	// Confirm the id was actually deregistered, not just the channel closed:
	// a second REPLSYNC must be able to reuse a fresh id/channel with no
	// interference from the detached one.
	replicaResp2 := make(chan replicaSyncResult, 1)
	cmdChan <- CkvCommand{Op: "REPLSYNC", ReplicaResp: replicaResp2}
	repl2 := <-replicaResp2
	assert.NotEqual(t, repl.id, repl2.id)
}

func TestReplLoadReplacesKeysResetsVersionsAndRebuildsSizes(t *testing.T) {
	store := NewDatastore()
	store.maxMemory = 1_000_000 // enable sizes/memUsed tracking
	cmdChan := make(chan CkvCommand)
	go stateProcessor(cmdChan, store, "unused-db-for-replication-test", 1<<30)
	t.Cleanup(func() { close(cmdChan) })

	// Seed some pre-REPLLOAD state, including a WATCHed key, both of which
	// REPLLOAD must wipe out entirely.
	oldResp := make(chan string, 1)
	cmdChan <- CkvCommand{Op: "SET", Args: []string{"old", "gone-after-load"}, Resp: oldResp}
	require.Equal(t, okReply, <-oldResp)
	versionsResp := make(chan map[string]int64, 1)
	cmdChan <- CkvCommand{Op: "WATCHVERSIONS", Args: []string{"old"}, VersionsResp: versionsResp}
	<-versionsResp

	entries := map[string][]byte{
		"s:newkey": []byte("newval"),
		"h:hkey":   []byte(`{"f":"v"}`),
	}
	loadResp := make(chan string, 1)
	cmdChan <- CkvCommand{Op: "REPLLOAD", Entries: entries, Resp: loadResp}
	require.Equal(t, okReply, <-loadResp)

	getOld := make(chan string, 1)
	cmdChan <- CkvCommand{Op: "GET", Args: []string{"old"}, Resp: getOld}
	assert.Equal(t, nilBulk, <-getOld)

	getNew := make(chan string, 1)
	cmdChan <- CkvCommand{Op: "GET", Args: []string{"newkey"}, Resp: getNew}
	assert.Equal(t, bulkString("newval"), <-getNew)

	// A connection still WATCHing "old" must not get through its EXEC: the
	// dataset it watched was replaced, so the key's version moved on. A second
	// watcher joining now baselines against the new version.
	versionsResp2 := make(chan map[string]int64, 1)
	cmdChan <- CkvCommand{Op: "WATCHVERSIONS", Args: []string{"old"}, VersionsResp: versionsResp2}
	assert.Equal(t, map[string]int64{"old": 1}, <-versionsResp2)

	execResp := make(chan string, 1)
	cmdChan <- CkvCommand{Op: "EXECBATCH", Watched: map[string]int64{"old": 0}, Resp: execResp}
	assert.Equal(t, nilArray, <-execResp, "the first watcher's baseline (0) no longer matches")

	// sizes/memUsed must have been rebuilt from the freshly loaded keyspace —
	// observed via INFO's used_memory, the only safe cross-goroutine read.
	infoResp := make(chan string, 1)
	cmdChan <- CkvCommand{Op: "INFO", Resp: infoResp}
	info := <-infoResp
	assert.Contains(t, info, "used_memory:")
	assert.NotContains(t, info, "used_memory:0\r\n")
}

// --- the three remove()-bypass sites propagate exactly one DEL per key ---

func TestExpireCyclePropagatesExactlyOneDelPerExpiredKey(t *testing.T) {
	now := time.Now()
	store := clockAt(now)
	cmdChan := make(chan CkvCommand)
	go stateProcessor(cmdChan, store, "unused-db-for-replication-test", 1<<30)
	t.Cleanup(func() { close(cmdChan) })

	setA := make(chan string, 1)
	cmdChan <- CkvCommand{Op: "SET", Args: []string{"a", "1", "PX", "1"}, Resp: setA}
	require.Equal(t, okReply, <-setA)
	setB := make(chan string, 1)
	cmdChan <- CkvCommand{Op: "SET", Args: []string{"b", "2"}, Resp: setB} // no TTL: must survive
	require.Equal(t, okReply, <-setB)

	replicaResp := make(chan replicaSyncResult, 1)
	cmdChan <- CkvCommand{Op: "REPLSYNC", ReplicaResp: replicaResp}
	repl := <-replicaResp

	store.now = func() time.Time { return now.Add(time.Hour) } // happens-before the next send below
	cmdChan <- CkvCommand{Op: "EXPIRECYCLE"}

	select {
	case rc := <-streamOf(repl):
		assert.Equal(t, replicatedCmd{Op: "DEL", Args: []string{"a"}}, rc)
	case <-time.After(2 * time.Second):
		t.Fatal("EXPIRECYCLE never propagated a DEL for the expired key")
	}

	select {
	case rc := <-streamOf(repl):
		t.Fatalf("unexpected extra propagated command: %+v", rc)
	case <-time.After(100 * time.Millisecond):
	}
}

func TestLazyExpiryViaGetPropagatesExactlyOneDel(t *testing.T) {
	now := time.Now()
	store := clockAt(now)
	cmdChan := make(chan CkvCommand)
	go stateProcessor(cmdChan, store, "unused-db-for-replication-test", 1<<30)
	t.Cleanup(func() { close(cmdChan) })

	setResp := make(chan string, 1)
	cmdChan <- CkvCommand{Op: "SET", Args: []string{"k", "v", "PX", "1"}, Resp: setResp}
	require.Equal(t, okReply, <-setResp)

	replicaResp := make(chan replicaSyncResult, 1)
	cmdChan <- CkvCommand{Op: "REPLSYNC", ReplicaResp: replicaResp}
	repl := <-replicaResp

	store.now = func() time.Time { return now.Add(time.Hour) } // happens-before the GET below
	getResp := make(chan string, 1)
	cmdChan <- CkvCommand{Op: "GET", Args: []string{"k"}, Resp: getResp}
	assert.Equal(t, nilBulk, <-getResp)

	select {
	case rc := <-streamOf(repl):
		assert.Equal(t, replicatedCmd{Op: "DEL", Args: []string{"k"}}, rc)
	case <-time.After(2 * time.Second):
		t.Fatal("lazy expiry via GET never propagated a DEL")
	}

	select {
	case rc := <-streamOf(repl):
		t.Fatalf("unexpected extra propagated command: %+v", rc)
	case <-time.After(100 * time.Millisecond):
	}
}

func TestEvictionPropagatesExactlyOneDelPerEvictedKey(t *testing.T) {
	store := NewDatastore()
	store.maxMemory = 1000
	store.evictionPolicy = "allkeys-random"
	cmdChan := make(chan CkvCommand)
	go stateProcessor(cmdChan, store, "unused-db-for-replication-test", 1<<30)
	t.Cleanup(func() { close(cmdChan) })

	// "old" and "new1" are each accounted at about 600 bytes (300 of overhead
	// plus the 300-byte value), and checkGrowthBudget looks ahead at what the SET
	// it is about to let through will add: what the key is accounted at, less
	// what it is now. "old" fits in 1000 on its own. "new1" would not fit beside
	// it, so the check evicts "old" first, and "new2" (about 450) in turn would
	// not fit beside "new1" and evicts that. At each step only one key exists to
	// be evicted, so which one is not left to chance. (A SET of a few bytes would
	// fit beside "new1" and evict nothing, which is why "new2" is not tiny.)
	val := strings.Repeat("x", 300)
	send := func(key, v string) {
		resp := make(chan string, 1)
		cmdChan <- CkvCommand{Op: "SET", Args: []string{key, v}, Resp: resp}
		require.Equal(t, okReply, <-resp)
	}
	send("old", val)

	replicaResp := make(chan replicaSyncResult, 1)
	cmdChan <- CkvCommand{Op: "REPLSYNC", ReplicaResp: replicaResp}
	repl := <-replicaResp

	small := strings.Repeat("z", 150)
	send("new1", val)
	send("new2", small)

	// The eviction runs in the pre-check, before the SET that needed the room,
	// so each DEL arrives ahead of that SET.
	expect := func(want replicatedCmd) {
		t.Helper()
		select {
		case rc := <-streamOf(repl):
			assert.Equal(t, want, rc)
		case <-time.After(2 * time.Second):
			t.Fatalf("never propagated %+v", want)
		}
	}
	expect(replicatedCmd{Op: "DEL", Args: []string{"old"}})
	expect(replicatedCmd{Op: "SET", Args: []string{"new1", val}})
	expect(replicatedCmd{Op: "DEL", Args: []string{"new1"}})
	expect(replicatedCmd{Op: "SET", Args: []string{"new2", small}})
	select {
	case rc := <-streamOf(repl):
		t.Fatalf("unexpected extra propagated command: %+v", rc)
	case <-time.After(100 * time.Millisecond):
	}
}

// --- the read-only gate, and the REPLICAOF-vs-gate ordering fix ---

func TestHandleConnectionReadOnlyGateRejectsWritesButAllowsReads(t *testing.T) {
	env := newTxnEnv(t)
	c := env.client("", nil)
	env.repl.isReplica.Store(true)

	assert.Equal(t, errReadOnly, c.send("SET k v"))
	assert.Equal(t, nilBulk, c.send("GET k"))
}

// TestHandleConnectionReadOnlyGateAbortsMultiExec mirrors the existing ACL
// analogue (TestHandleConnectionACLReadonlyMultiExecAborts): a write queued
// under MULTI while replicating must EXECABORT at EXEC time, not slip
// through because the gate steps aside for state.inMulti.
func TestHandleConnectionReadOnlyGateAbortsMultiExec(t *testing.T) {
	env := newTxnEnv(t)
	c := env.client("", nil)
	env.repl.isReplica.Store(true)

	assert.Equal(t, okReply, c.send("MULTI"))
	assert.Equal(t, errReadOnly, c.send("SET x 1"))
	assert.Equal(t, "-EXECABORT Transaction discarded because of previous errors.\r\n", c.send("EXEC"))
}

// TestHandleConnectionReplicaofNoOneWorksWhileReplicating is the regression
// test for the switch-ordering trap worked out during planning: REPLICAOF
// NO ONE's entire purpose is escaping isReplicating()==true, so it must
// never be caught by the read-only gate that itself checks
// isReplicating() — if REPLICAOF's case were placed after that gate in
// handleConnection's switch, this would hang/reject instead of succeeding.
func TestHandleConnectionReplicaofNoOneWorksWhileReplicating(t *testing.T) {
	env := newTxnEnv(t)
	c := env.client("", nil)
	env.repl.isReplica.Store(true)

	assert.Equal(t, okReply, c.send("REPLICAOF NO ONE"))
	assert.False(t, env.repl.IsReplicating())
	assert.Equal(t, okReply, c.send("SET k v")) // writable again immediately
}

func TestHandleConnectionACLReadonlyDeniedReplicaof(t *testing.T) {
	h := startHandleConnection(t, "", testACLConfig(t))
	assert.Equal(t, okReply, h.send("AUTH monitor monitor-secret"))
	assert.Equal(t, errNoPerm("REPLICAOF"), h.send("REPLICAOF localhost 6380"))
}

// TestHandleConnectionACLReadonlyAllowedSync confirms that with
// --sync-readonly-users a readonly ACL user can act as (or set up) a replica,
// the same class of access as KEYS/SCAN; it is off by default (see
// TestHandleConnectionReadonlyUsersMaySyncOnlyWhenAllowed). Needs a real
// backend (not the fake always-OK consumer other ACL tests use): SYNC's
// REPLSYNC round trip replies on cmd.ReplicaResp, which a fake consumer that
// only ever sends on cmd.Resp would leave the caller blocked on forever.
func TestHandleConnectionACLReadonlyAllowedSync(t *testing.T) {
	env := newTxnEnv(t)
	env.registry.allowReadonlySync = true
	c := env.client("", testACLConfig(t))
	require.Equal(t, okReply, c.send("AUTH monitor monitor-secret"))

	reply := c.send("SYNC")
	assert.True(t, strings.HasPrefix(reply, "$"), "SYNC should hand off to serveReplica and return a bulk-string snapshot, got %q", reply)
}

// aclWithReplica is testACLConfig plus an account for another server's --masterauth.
func aclWithReplica(t *testing.T) *aclConfig {
	t.Helper()
	acl := testACLConfig(t)
	acl.users["repl"] = aclUser{Username: "repl", Password: "repl-secret", Role: roleReplica}
	return acl
}

// The replica role may authenticate and SYNC and nothing else.
func TestHandleConnectionReplicaRoleMaySyncAndNothingElse(t *testing.T) {
	env := newTxnEnv(t)
	acl := aclWithReplica(t)

	other := env.client("", acl)
	require.Equal(t, okReply, other.send("AUTH repl repl-secret"))
	for _, cmd := range []string{"GET k", "KEYS *", "SET k v", "PING", "MULTI", "ACL LIST", "ACL WHOAMI", "CLIENT LIST", "INFO", "SHUTDOWN", "REPLICAOF localhost 6380", "CONFIG GET maxmemory"} {
		op := strings.Fields(cmd)[0]
		assert.Equal(t, errNoPerm(op), other.send(cmd), cmd)
	}

	c := env.client("", acl)
	require.Equal(t, okReply, c.send("AUTH repl repl-secret"))
	reply := c.send("SYNC")
	assert.True(t, strings.HasPrefix(reply, "$"), "the replica account gets its snapshot, got %q", reply)
}

func TestHandleConnectionReplicaRoleViaHelloIsTheSame(t *testing.T) {
	env := newTxnEnv(t)
	c := env.client("", aclWithReplica(t))
	require.True(t, strings.HasPrefix(c.send("HELLO 2 AUTH repl repl-secret"), "*"))
	assert.Equal(t, errNoPerm("GET"), c.send("GET k"))
	assert.True(t, strings.HasPrefix(c.send("SYNC"), "$"))
}

// By default SYNC is left to the full and replica roles; --sync-readonly-users
// lets readonly users in as well.
func TestHandleConnectionReadonlyUsersMaySyncOnlyWhenAllowed(t *testing.T) {
	env := newTxnEnv(t)
	env.store.syncInterval, env.store.principalSyncInterval = 0, 0
	require.False(t, env.registry.allowReadonlySync, "off unless asked for")
	acl := aclWithReplica(t)

	ro := env.client("", acl)
	require.Equal(t, okReply, ro.send("AUTH monitor monitor-secret"))
	assert.Equal(t, errNoPerm("SYNC"), ro.send("SYNC"), "a readonly user may not SYNC")
	assert.Equal(t, nilBulk, ro.send("GET nothing-here"), "and can still read")

	full := env.client("", acl)
	require.Equal(t, okReply, full.send("AUTH app app-secret"))
	assert.True(t, strings.HasPrefix(full.send("SYNC"), "$"), "the full role still may")

	repl := env.client("", acl)
	require.Equal(t, okReply, repl.send("AUTH repl repl-secret"))
	assert.True(t, strings.HasPrefix(repl.send("SYNC"), "$"), "and so does the replica role")

	env.registry.allowReadonlySync = true
	allowed := env.client("", acl)
	require.Equal(t, okReply, allowed.send("AUTH monitor monitor-secret"))
	assert.True(t, strings.HasPrefix(allowed.send("SYNC"), "$"), "a readonly user may once it is turned on")
}

// A real replica, logging in to a real primary as a replica-role user, syncs and
// keeps streaming: the client sends AUTH and SYNC and nothing the role refuses.
func TestReplicaOfWithAReplicaRoleAccountSyncsAndStreams(t *testing.T) {
	store := NewDatastore()
	cmdChan := make(chan CkvCommand)
	go stateProcessor(cmdChan, store, "unused-db-for-replica-role-e2e", 1<<30)
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	registry := newClientRegistry()
	go serveCacheStore("plain-text", lis, cmdChan, "", aclWithReplica(t), registry, time.Second, func() {}, nil)
	t.Cleanup(func() { _ = lis.Close() })

	set := func(k, v string) {
		resp := make(chan string, 1)
		cmdChan <- CkvCommand{Op: "SET", Args: []string{k, v}, Resp: resp}
		require.Equal(t, okReply, <-resp)
	}
	set("k1", "v1")

	host, port, err := net.SplitHostPort(lis.Addr().String())
	require.NoError(t, err)
	replicaCmdChan := make(chan CkvCommand)
	go stateProcessor(replicaCmdChan, NewDatastore(), "unused-db-for-replica-role-replica", 1<<30)
	repl := &replicationController{masterUser: "repl", masterPass: "repl-secret"}
	repl.StartReplicaOf(host, port, replicaCmdChan)
	t.Cleanup(repl.StopReplication)

	get := func(k string) string {
		resp := make(chan string, 1)
		replicaCmdChan <- CkvCommand{Op: "GET", Args: []string{k}, Resp: resp}
		return <-resp
	}
	require.Eventually(t, func() bool { return get("k1") == bulkString("v1") }, 3*time.Second, 50*time.Millisecond, "the snapshot arrived")
	set("k2", "v2")
	require.Eventually(t, func() bool { return get("k2") == bulkString("v2") }, 3*time.Second, 50*time.Millisecond, "and so does the stream")
	_, _, linkUp := repl.MasterInfo()
	assert.True(t, linkUp)
}

// --- REPLICAOF end-to-end: a real replica process syncing from a real primary ---

func TestReplicaOfEndToEndAppliesPrimaryWrites(t *testing.T) {
	primaryAddr, primaryCmdChan, _ := startCacheStoreWithRealBackend(t)

	setResp := make(chan string, 1)
	primaryCmdChan <- CkvCommand{Op: "SET", Args: []string{"k1", "v1"}, Resp: setResp}
	require.Equal(t, okReply, <-setResp)

	host, port, err := net.SplitHostPort(primaryAddr)
	require.NoError(t, err)

	replicaCmdChan := make(chan CkvCommand)
	go stateProcessor(replicaCmdChan, NewDatastore(), "unused-db-for-replica-e2e", 1<<30)
	repl := &replicationController{}
	repl.StartReplicaOf(host, port, replicaCmdChan)
	t.Cleanup(repl.StopReplication)

	// The initial full resync must have picked up k1.
	require.Eventually(t, func() bool {
		resp := make(chan string, 1)
		replicaCmdChan <- CkvCommand{Op: "GET", Args: []string{"k1"}, Resp: resp}
		return <-resp == bulkString("v1")
	}, 3*time.Second, 50*time.Millisecond)

	// A write issued on the primary after sync must stream down too.
	setResp2 := make(chan string, 1)
	primaryCmdChan <- CkvCommand{Op: "SET", Args: []string{"k2", "v2"}, Resp: setResp2}
	require.Equal(t, okReply, <-setResp2)

	require.Eventually(t, func() bool {
		resp := make(chan string, 1)
		replicaCmdChan <- CkvCommand{Op: "GET", Args: []string{"k2"}, Resp: resp}
		return <-resp == bulkString("v2")
	}, 3*time.Second, 50*time.Millisecond)

	host2, port2, linkUp := repl.MasterInfo()
	assert.Equal(t, host, host2)
	assert.Equal(t, port, port2)
	assert.True(t, linkUp)
}

func TestReplicaOfMasterAuthSuccessAndFailure(t *testing.T) {
	store := NewDatastore()
	cmdChan := make(chan CkvCommand)
	go stateProcessor(cmdChan, store, "unused-db-for-replica-e2e-auth", 1<<30)
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	registry := newClientRegistry()
	go serveCacheStore("plain-text", lis, cmdChan, "primary-secret", nil, registry, time.Second, func() {}, nil)
	t.Cleanup(func() { _ = lis.Close() })

	host, port, err := net.SplitHostPort(lis.Addr().String())
	require.NoError(t, err)

	t.Run("correct masterauth syncs and links up", func(t *testing.T) {
		replicaCmdChan := make(chan CkvCommand)
		go stateProcessor(replicaCmdChan, NewDatastore(), "unused-db-for-replica-e2e-auth-ok", 1<<30)
		repl := &replicationController{masterPass: "primary-secret"}
		repl.StartReplicaOf(host, port, replicaCmdChan)
		t.Cleanup(repl.StopReplication)

		require.Eventually(t, func() bool {
			_, _, linkUp := repl.MasterInfo()
			return linkUp
		}, 3*time.Second, 50*time.Millisecond)
	})

	t.Run("wrong masterauth never links up", func(t *testing.T) {
		replicaCmdChan := make(chan CkvCommand)
		go stateProcessor(replicaCmdChan, NewDatastore(), "unused-db-for-replica-e2e-auth-bad", 1<<30)
		repl := &replicationController{masterPass: "wrong-password"}
		repl.StartReplicaOf(host, port, replicaCmdChan)
		t.Cleanup(repl.StopReplication)

		time.Sleep(500 * time.Millisecond) // one AUTH round trip fails near-instantly; this is ample margin
		_, _, linkUp := repl.MasterInfo()
		assert.False(t, linkUp, "a rejected AUTH must never silently succeed partially")
	})
}

// lockedBuilder is a log destination that can be read while the replication
// goroutine is still writing to it.
type lockedBuilder struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *lockedBuilder) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuilder) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// The primary's AUTH error is its own text, up to a line of 64 KiB, retried
// every 2 s; it is logged quoted and cut.
func TestAHostilePrimarysAuthErrorIsLoggedQuotedAndCut(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = lis.Close() })
	go func() {
		conn, err := lis.Accept()
		if err != nil {
			return
		}
		defer func(conn net.Conn) {
			assert.NoError(t, conn.Close())
		}(conn)
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = bufio.NewReader(conn).ReadString('\n') // the AUTH array's first line; the rest is not needed
		_, _ = conn.Write([]byte("-ERR \x1b[2Jevil\u009b" + strings.Repeat("A", 5000) + "\r\n"))
	}()

	logs := &lockedBuilder{}
	log.SetOutput(logs)
	defer log.SetOutput(os.Stderr)
	host, port, err := net.SplitHostPort(lis.Addr().String())
	require.NoError(t, err)
	replicaCmdChan := make(chan CkvCommand)
	repl := &replicationController{masterPass: "x"}
	repl.StartReplicaOf(host, port, replicaCmdChan)
	require.Eventually(t, func() bool { return strings.Contains(logs.String(), "rejected") }, 3*time.Second, 20*time.Millisecond)
	repl.StopReplication()
	log.SetOutput(os.Stderr)

	out := logs.String()
	assert.NotContains(t, out, "\x1b[2J", "the escape sequence is not written raw")
	assert.NotContains(t, out, "\u009b")
	assert.Less(t, len(out), 2000, "and the 5,000 bytes of the primary's message are cut")
}

// maxmemory x 2 wrapped negative for a huge maxmemory, and a replica then
// refused its primary's stream straight away.
func TestReplicaCeilingDoesNotOverflowForAHugeMaxmemory(t *testing.T) {
	store := NewDatastore()
	require.Equal(t, okReply, configCommand(store, []string{"SET", "maxmemory", "8589934591gb"}))
	require.Positive(t, store.maxMemory)
	assert.False(t, store.replicaOverCeiling(CkvCommand{Op: "SET", Args: []string{"k", "v"}, Replicated: true}), "a write that fits is not refused")
	assert.False(t, store.replSkipping)
}

// --- a transaction reaches a replica as one unit ---

func TestReplBatchRoundTripsAndRefusesWhatIsMalformed(t *testing.T) {
	cmds := []replicatedCmd{
		{Op: "SET", Args: []string{"a", "1"}},
		{Op: "DEL", Args: []string{"b", "c"}},
		{Op: "SET", Args: []string{"", "with\r\nbytes"}},
	}
	flat, ok := encodeReplBatch(cmds)
	require.True(t, ok)
	got, err := decodeReplBatch(flat)
	require.NoError(t, err)
	require.Len(t, got, 3)
	for i, c := range cmds {
		assert.Equal(t, c.Op, got[i].Op)
		assert.Equal(t, c.Args, got[i].Args)
	}

	for name, args := range map[string][]string{
		"empty":           {},
		"not a write":     {"CONFIG", "0"},
		"a count past it": {"SET", "5", "a"},
		"a negative one":  {"SET", "-1"},
		"not a number":    {"SET", "x", "a"},
		"no count":        {"SET"},
	} {
		_, err := decodeReplBatch(args)
		assert.Error(t, err, name)
	}

	huge := make([]replicatedCmd, 1)
	huge[0] = replicatedCmd{Op: "SET", Args: make([]string, replExecMaxArgs)}
	_, ok = encodeReplBatch(huge)
	assert.False(t, ok, "a transaction too big for one command of the stream is not wrapped")
}

func TestATransactionIsStreamedAsOneREPLEXECAndASingleWriteAsItself(t *testing.T) {
	store := NewDatastore()
	store.syncInterval, store.principalSyncInterval = 0, 0
	cmdChan := processor(t, store)
	r := replSync(cmdChan, "")
	streamed := func(n int) []replicatedCmd {
		var out []replicatedCmd
		timeout := time.After(2 * time.Second)
		for len(out) < n {
			select {
			case c := <-streamOf(r):
				out = append(out, c)
			case <-timeout:
				t.Fatalf("only %d of %d commands streamed", len(out), n)
			}
		}
		return out
	}

	resp := make(chan string, 1)
	cmdChan <- CkvCommand{Op: "EXECBATCH", Resp: resp, Batch: []queuedCommand{
		{Op: "SET", Args: []string{"k1", "v1"}},
		{Op: "GET", Args: []string{"k1"}}, // a read: not part of the stream
		{Op: "SET", Args: []string{"k2", "v2"}},
		{Op: "DEL", Args: []string{"k1"}},
	}}
	<-resp
	got := streamed(1)
	require.Equal(t, replExecOp, got[0].Op, "one command for the whole transaction")
	batch, err := decodeReplBatch(got[0].Args)
	require.NoError(t, err)
	require.Len(t, batch, 3, "its three writes, in order")
	assert.Equal(t, []string{"SET", "SET", "DEL"}, []string{batch[0].Op, batch[1].Op, batch[2].Op})

	cmdChan <- CkvCommand{Op: "EXECBATCH", Resp: resp, Batch: []queuedCommand{{Op: "SET", Args: []string{"solo", "1"}}}}
	<-resp
	got = streamed(1)
	assert.Equal(t, "SET", got[0].Op, "a transaction of one write is that write")
	assert.Equal(t, []string{"solo", "1"}, got[0].Args)
}

// A real replica applies a transaction of several writes, and is the same as its primary.
func TestAReplicaAppliesATransactionFromItsPrimary(t *testing.T) {
	addr, primaryChan, _ := startCacheStoreWithRealBackend(t)
	host, port, err := net.SplitHostPort(addr)
	require.NoError(t, err)

	replicaChan := make(chan CkvCommand)
	go stateProcessor(replicaChan, NewDatastore(), "unused-db-for-repl-exec", 1<<30)
	repl := &replicationController{}
	repl.StartReplicaOf(host, port, replicaChan)
	t.Cleanup(repl.StopReplication)
	require.Eventually(t, func() bool { _, _, up := repl.MasterInfo(); return up }, 3*time.Second, 20*time.Millisecond)

	resp := make(chan string, 1)
	primaryChan <- CkvCommand{Op: "EXECBATCH", Resp: resp, Batch: []queuedCommand{
		{Op: "SET", Args: []string{"t1", "a"}},
		{Op: "SADD", Args: []string{"t2", "x", "y"}},
		{Op: "HSET", Args: []string{"t3", "f", "v"}},
		{Op: "SET", Args: []string{"t4", "gone"}},
		{Op: "DEL", Args: []string{"t4"}},
	}}
	<-resp

	get := func(op string, args ...string) string {
		r := make(chan string, 1)
		replicaChan <- CkvCommand{Op: op, Args: args, Resp: r}
		return <-r
	}
	require.Eventually(t, func() bool { return get("GET", "t1") == bulkString("a") }, 3*time.Second, 20*time.Millisecond)
	assert.Equal(t, integer(2), get("SCARD", "t2"))
	assert.Equal(t, bulkString("v"), get("HGET", "t3", "f"))
	assert.Equal(t, nilBulk, get("GET", "t4"), "the DEL that followed the SET was applied too")
}

// --- INFO's "# Replication" section ---

func TestInfoReplicationMasterWithNoReplicas(t *testing.T) {
	store := NewDatastore()
	reply := infoCommand(store, nil)
	assert.Contains(t, reply, "role:master")
	assert.Contains(t, reply, "connected_slaves:0")
	assert.NotContains(t, reply, "master_host:")
}

func TestInfoReplicationMasterCountsConnectedSlaves(t *testing.T) {
	store := NewDatastore()
	store.replicas[1] = newReplicaBacklog(1 << 20)
	store.replicas[2] = newReplicaBacklog(1 << 20)

	reply := infoCommand(store, nil)
	assert.Contains(t, reply, "role:master")
	assert.Contains(t, reply, "connected_slaves:2")
}

func TestInfoReplicationSlaveReportsMasterAndLinkStatus(t *testing.T) {
	store := NewDatastore()
	store.replicationInfo = func() (role, masterHost, masterPort, masterLinkStatus string) {
		return "slave", "10.0.0.1", "6379", "up"
	}

	reply := infoCommand(store, nil)
	assert.Contains(t, reply, "role:slave")
	assert.Contains(t, reply, "master_host:10.0.0.1")
	assert.Contains(t, reply, "master_port:6379")
	assert.Contains(t, reply, "master_link_status:up")
	assert.NotContains(t, reply, "connected_slaves:")
}

// TestInfoReplicationEndToEndReflectsRealController wires INFO's
// replicationInfo function field to a real *replicationController — the
// same shape main.go's own wiring uses — rather than a hand-rolled fake, to
// confirm the two integrate correctly end to end. Every INFO read below
// goes through cmdChan rather than calling infoCommand directly: both
// stores have a live stateProcessor goroutine, so a direct call from this
// test goroutine would race it.
func TestInfoReplicationEndToEndReflectsRealController(t *testing.T) {
	primaryAddr, primaryCmdChan, primaryStore := startCacheStoreWithRealBackend(t)
	// Set before any subsequent send on primaryCmdChan: happens-before the
	// first command that goroutine processes after this, same trick
	// TestTouchedDoesNotLeak (datastore_test.go) uses for store.now.
	primaryStore.replicationInfo = func() (string, string, string, string) { return "master", "", "", "" }

	replicaResp := make(chan replicaSyncResult, 1)
	primaryCmdChan <- CkvCommand{Op: "REPLSYNC", ReplicaResp: replicaResp}
	<-replicaResp

	primaryInfoResp := make(chan string, 1)
	primaryCmdChan <- CkvCommand{Op: "INFO", Resp: primaryInfoResp}
	primaryInfo := <-primaryInfoResp
	assert.Contains(t, primaryInfo, "role:master")
	assert.Contains(t, primaryInfo, "connected_slaves:1")

	host, port, err := net.SplitHostPort(primaryAddr)
	require.NoError(t, err)

	replicaStore := NewDatastore()
	repl := &replicationController{}
	replicaStore.replicationInfo = func() (role, masterHost, masterPort, masterLinkStatus string) {
		if !repl.IsReplicating() {
			return "master", "", "", ""
		}
		h, p, up := repl.MasterInfo()
		status := "down"
		if up {
			status = "up"
		}
		return "slave", h, p, status
	}
	replicaCmdChan := make(chan CkvCommand)
	go stateProcessor(replicaCmdChan, replicaStore, "unused-db-for-replica-info-e2e", 1<<30)
	repl.StartReplicaOf(host, port, replicaCmdChan)
	t.Cleanup(repl.StopReplication)

	readReplicaInfo := func() string {
		resp := make(chan string, 1)
		replicaCmdChan <- CkvCommand{Op: "INFO", Resp: resp}
		return <-resp
	}
	require.Eventually(t, func() bool {
		return strings.Contains(readReplicaInfo(), "master_link_status:up")
	}, 3*time.Second, 50*time.Millisecond)
	replicaInfo := readReplicaInfo()
	assert.Contains(t, replicaInfo, "role:slave")
	assert.Contains(t, replicaInfo, fmt.Sprintf("master_host:%s", host))
	assert.Contains(t, replicaInfo, fmt.Sprintf("master_port:%s", port))
}

// --- Phase 5: remaining end-to-end scenarios from the design doc ---

// TestReplicaOfNoOneStopsApplyingFurtherPrimaryTraffic confirms the other
// half of REPLICAOF NO ONE's contract the doc calls out explicitly: not just
// "immediately writable" (already covered by
// TestHandleConnectionReplicaofNoOneWorksWhileReplicating), but also "stops
// applying anything further even if the old primary is still sending."
func TestReplicaOfNoOneStopsApplyingFurtherPrimaryTraffic(t *testing.T) {
	primaryAddr, primaryCmdChan, _ := startCacheStoreWithRealBackend(t)
	host, port, err := net.SplitHostPort(primaryAddr)
	require.NoError(t, err)

	replicaCmdChan := make(chan CkvCommand)
	go stateProcessor(replicaCmdChan, NewDatastore(), "unused-db-for-replicaof-stop", 1<<30)
	repl := &replicationController{}
	repl.StartReplicaOf(host, port, replicaCmdChan)

	require.Eventually(t, func() bool {
		_, _, up := repl.MasterInfo()
		return up
	}, 3*time.Second, 50*time.Millisecond)

	repl.StopReplication()
	assert.False(t, repl.IsReplicating())

	// The old primary keeps sending — it has no idea it's been abandoned —
	// but none of it must reach the former replica's keyspace anymore.
	setResp := make(chan string, 1)
	primaryCmdChan <- CkvCommand{Op: "SET", Args: []string{"after-stop", "v"}, Resp: setResp}
	require.Equal(t, okReply, <-setResp)

	time.Sleep(300 * time.Millisecond) // margin for a stream that (correctly) never arrives
	resp := make(chan string, 1)
	replicaCmdChan <- CkvCommand{Op: "GET", Args: []string{"after-stop"}, Resp: resp}
	assert.Equal(t, nilBulk, <-resp)

	// And it's a normal writable primary again in every other respect.
	setResp2 := make(chan string, 1)
	replicaCmdChan <- CkvCommand{Op: "SET", Args: []string{"own-write", "v"}, Resp: setResp2}
	assert.Equal(t, okReply, <-setResp2)
}

// capturingListener wraps a real net.Listener, handing each accepted
// net.Conn to the test as it arrives — the only way to get a handle to
// sever a specific established connection from the primary's side, since
// serveCacheStore's own Accept loop doesn't expose one.
type capturingListener struct {
	net.Listener
	accepted chan net.Conn
}

func (l *capturingListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err == nil {
		l.accepted <- conn
	}
	return conn, err
}

// TestReplicaOfReconnectsWithFullResyncAfterConnectionDrop is the doc's
// "kill and reconnect" scenario: severing the replica's connection to the
// primary must make it reconnect (fixed backoff) and perform a fresh full
// resync that picks up whatever was written on the primary during the
// outage — there's no partial resync in this design, so every reconnect is
// a full one by construction.
func TestReplicaOfReconnectsWithFullResyncAfterConnectionDrop(t *testing.T) {
	store := NewDatastore()
	store.principalSyncInterval = 0 // this reconnects within a second of its first sync
	cmdChan := make(chan CkvCommand)
	go stateProcessor(cmdChan, store, "unused-db-for-replica-reconnect", 1<<30)

	rawLis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	lis := &capturingListener{Listener: rawLis, accepted: make(chan net.Conn, 4)}
	registry := newClientRegistry()
	go serveCacheStore("plain-text", lis, cmdChan, "", nil, registry, time.Second, func() {}, nil)
	t.Cleanup(func() { _ = lis.Close() })

	setResp := make(chan string, 1)
	cmdChan <- CkvCommand{Op: "SET", Args: []string{"k1", "v1"}, Resp: setResp}
	require.Equal(t, okReply, <-setResp)

	host, port, err := net.SplitHostPort(lis.Addr().String())
	require.NoError(t, err)

	replicaCmdChan := make(chan CkvCommand)
	go stateProcessor(replicaCmdChan, NewDatastore(), "unused-db-for-replica-reconnect-r", 1<<30)
	repl := &replicationController{}
	repl.StartReplicaOf(host, port, replicaCmdChan)
	t.Cleanup(repl.StopReplication)

	var primaryConn net.Conn
	select {
	case primaryConn = <-lis.accepted:
	case <-time.After(3 * time.Second):
		t.Fatal("replica never connected for its initial sync")
	}
	require.Eventually(t, func() bool {
		resp := make(chan string, 1)
		replicaCmdChan <- CkvCommand{Op: "GET", Args: []string{"k1"}, Resp: resp}
		return <-resp == bulkString("v1")
	}, 3*time.Second, 50*time.Millisecond)

	// Write something new *during* the outage, then sever the connection —
	// the replica must never have seen this via the stream it's about to lose.
	setResp2 := make(chan string, 1)
	cmdChan <- CkvCommand{Op: "SET", Args: []string{"during-outage", "v2"}, Resp: setResp2}
	require.Equal(t, okReply, <-setResp2)
	require.NoError(t, primaryConn.Close())

	select {
	case <-lis.accepted:
	case <-time.After(5 * time.Second):
		t.Fatal("replica never reconnected after its connection was dropped")
	}
	require.Eventually(t, func() bool {
		resp := make(chan string, 1)
		replicaCmdChan <- CkvCommand{Op: "GET", Args: []string{"during-outage"}, Resp: resp}
		return <-resp == bulkString("v2")
	}, 5*time.Second, 50*time.Millisecond)
}

// TestReplicaOfSpopMembershipMatchesExactly confirms SPOP's replication
// rewrite (unit-tested in isolation by TestReplicationRewriteSpop) also
// holds up end to end: the replica's set ends up with the exact same
// membership as the primary's, not just the same size — checked via
// SISMEMBER per original member rather than SMEMBERS, since SMEMBERS's
// array order depends on Go's randomized map iteration and would make a
// direct string comparison flaky despite identical membership.
func TestReplicaOfSpopMembershipMatchesExactly(t *testing.T) {
	primaryAddr, primaryCmdChan, _ := startCacheStoreWithRealBackend(t)

	saddResp := make(chan string, 1)
	primaryCmdChan <- CkvCommand{Op: "SADD", Args: []string{"myset", "a", "b", "c", "d", "e"}, Resp: saddResp}
	require.Equal(t, integer(5), <-saddResp)

	host, port, err := net.SplitHostPort(primaryAddr)
	require.NoError(t, err)
	replicaCmdChan := make(chan CkvCommand)
	go stateProcessor(replicaCmdChan, NewDatastore(), "unused-db-for-spop-e2e", 1<<30)
	repl := &replicationController{}
	repl.StartReplicaOf(host, port, replicaCmdChan)
	t.Cleanup(repl.StopReplication)

	require.Eventually(t, func() bool {
		resp := make(chan string, 1)
		replicaCmdChan <- CkvCommand{Op: "SCARD", Args: []string{"myset"}, Resp: resp}
		return <-resp == integer(5)
	}, 3*time.Second, 50*time.Millisecond)

	spopResp := make(chan string, 1)
	primaryCmdChan <- CkvCommand{Op: "SPOP", Args: []string{"myset", "2"}, Resp: spopResp}
	<-spopResp // which two members were popped is random; irrelevant here

	membershipMatches := func() bool {
		for _, m := range []string{"a", "b", "c", "d", "e"} {
			pResp := make(chan string, 1)
			primaryCmdChan <- CkvCommand{Op: "SISMEMBER", Args: []string{"myset", m}, Resp: pResp}
			rResp := make(chan string, 1)
			replicaCmdChan <- CkvCommand{Op: "SISMEMBER", Args: []string{"myset", m}, Resp: rResp}
			if <-pResp != <-rResp {
				return false
			}
		}
		return true
	}
	require.Eventually(t, membershipMatches, 3*time.Second, 50*time.Millisecond)
}

func TestReplSyncIsRateLimitedAndCapped(t *testing.T) {
	syncVar := func(cmdChan chan CkvCommand) replicaSyncResult {
		resp := make(chan replicaSyncResult, 1)
		cmdChan <- CkvCommand{Op: "REPLSYNC", ReplicaResp: resp}
		return <-resp
	}

	t.Run("a second SYNC inside the cooldown is refused, then allowed after it", func(t *testing.T) {
		store := NewDatastore()
		store.syncInterval = 150 * time.Millisecond
		cmdChan := make(chan CkvCommand)
		go stateProcessor(cmdChan, store, "unused-db-for-replication-test", 1<<30)
		t.Cleanup(func() { close(cmdChan) })

		first := syncVar(cmdChan)
		require.Empty(t, first.err)
		assert.Equal(t, errSyncTooSoon, syncVar(cmdChan).err)

		require.Eventually(t, func() bool { return syncVar(cmdChan).err == "" }, 2*time.Second, 20*time.Millisecond)
	})

	t.Run("no more than maxReplicas stay attached", func(t *testing.T) {
		store := NewDatastore()
		store.syncInterval = 0
		cmdChan := make(chan CkvCommand)
		go stateProcessor(cmdChan, store, "unused-db-for-replication-test", 1<<30)
		t.Cleanup(func() { close(cmdChan) })

		for i := 0; i < maxReplicas; i++ {
			require.Empty(t, syncVar(cmdChan).err)
		}
		assert.Equal(t, errTooManyReplicas, syncVar(cmdChan).err)
	})
}

// --- INFO tells a sentinel whether a replica is fit to promote ----

func TestReplicaSyncInfoTracksInitialSyncAndLinkDrop(t *testing.T) {
	rc := &replicationController{}
	done, down := rc.SyncInfo()
	assert.False(t, done, "not replicating")
	assert.EqualValues(t, -1, down)

	rc.isReplica.Store(true)
	done, down = rc.SyncInfo()
	assert.False(t, done, "replicating but never synced")
	assert.EqualValues(t, -1, down)

	rc.synced.Store(true)
	rc.linkUp.Store(true)
	done, down = rc.SyncInfo()
	assert.True(t, done)
	assert.EqualValues(t, -1, down, "link up")

	rc.linkUp.Store(false)
	rc.linkDownSince.Store(time.Now().Add(-90 * time.Second).UnixNano())
	done, down = rc.SyncInfo()
	assert.True(t, done, "a dropped link does not undo a completed sync")
	assert.GreaterOrEqual(t, down, int64(90))

	rc.StopReplication()
	done, _ = rc.SyncInfo()
	assert.False(t, done, "no longer a replica")
}

func TestInfoReportsReplicaSyncFields(t *testing.T) {
	store := NewDatastore()
	store.replicationInfo = func() (string, string, string, string) { return "slave", "10.0.0.1", "6379", "down" }

	assert.Contains(t, infoCommand(store, nil), "master_initial_sync_done:0", "unwired means not synced")

	store.replicaSyncInfo = func() (bool, int64) { return true, 7 }
	reply := infoCommand(store, nil)
	assert.Contains(t, reply, "master_initial_sync_done:1")
	assert.Contains(t, reply, "master_link_down_since_seconds:7")
}

// streamNonWriteCommands has a fake primary send n commands named nameLen bytes of "A"
// down the stream after the snapshot, which a replica drops as something a primary never
// sends, and returns what the process logged by the time the replica had read them all.
func streamNonWriteCommands(t *testing.T, n, nameLen int) string {
	t.Helper()
	logs := &lockedBuilder{}
	log.SetOutput(logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	prev := connLog
	connLog = newLogLimiter(10*time.Second, 5) // a fresh budget, whatever earlier tests spent
	t.Cleanup(func() { connLog = prev })

	name := strings.Repeat("A", nameLen)
	_, done := replicaWithStore(t, "nonwrite-log", func(conn net.Conn, rr *respReader) {
		_, _ = rr.ReadCommand() // SYNC
		_, _ = conn.Write([]byte(bulkString("{}")))
		for range n {
			if _, err := conn.Write([]byte(encodeCommand(name))); err != nil {
				return
			}
		}
	})
	// The primary hangs up after the last command, and the replica reads in order, so
	// the link ending means every command was seen.
	waitReturned(t, done, 15*time.Second, "the replica never finished reading the stream")
	return logs.String()
}

// The name of a command a primary streams is as long as the primary likes (up to the
// bulk string limit), and was written to the log whole. The AUTH
// error a primary sends is cut for the same reason; see the test above.
func TestAHostilePrimarysNonWriteCommandNameIsLoggedCut(t *testing.T) {
	out := streamNonWriteCommands(t, 1, 256<<10)

	require.Contains(t, out, "ignoring non-write command", "the dropped command is still reported")
	assert.Less(t, len(out), 2000, "but not all 256 KiB of its name")
}

// And every such command cost a line, as fast as the primary could send them, with the
// lines that matter going with them. connLog is there for that.
func TestAHostilePrimarysNonWriteCommandsDoNotFloodTheLog(t *testing.T) {
	const sent = 50
	out := streamNonWriteCommands(t, sent, 16)

	lines := strings.Count(out, "ignoring non-write command")
	assert.Positive(t, lines, "the first ones are reported")
	assert.Less(t, lines, sent/2, "but they are not one line each")
}

// --- a replica does not expire keys by its own clock -------------

// replicaClockNode is a Datastore in a running command loop with a clock the test moves
// and a role it flips.
type replicaClockNode struct {
	cmdChan chan CkvCommand
	store   *Datastore
	offset  atomic.Int64 // ms added to the real clock
	replica atomic.Bool
}

func startReplicaClockNode(t *testing.T) *replicaClockNode {
	t.Helper()
	n := &replicaClockNode{store: NewDatastore(), cmdChan: make(chan CkvCommand)}
	n.store.now = func() time.Time { return time.Now().Add(time.Duration(n.offset.Load()) * time.Millisecond) }
	n.store.isReplica = n.replica.Load
	n.replica.Store(true)
	go stateProcessor(n.cmdChan, n.store, "unused-db-replica-clock", 1<<30)
	t.Cleanup(func() { close(n.cmdChan) })
	return n
}

// apply runs a command the way the replication client does.
func (n *replicaClockNode) apply(op string, args ...string) string {
	resp := make(chan string, 1)
	n.cmdChan <- CkvCommand{Op: op, Args: args, Replicated: true, Resp: resp}
	return <-resp
}

func (n *replicaClockNode) client(op string, args ...string) string {
	return run(n.cmdChan, op, args...)
}

// The primary's clock was behind the deadline when it changed the key, and the replica's,
// after the same lag, was not: it used to delete the key as expired, make a new one of the
// next write, and find nothing for PERSIST to clear, keeping a hash of one field where the
// primary had a permanent hash of four.
func TestAReplicaAppliesWritesToAKeyItsOwnClockSaysExpired(t *testing.T) {
	n := startReplicaClockNode(t)
	deadline := time.Now().Add(time.Hour).UnixMilli()
	n.apply("HSET", "h", "a", "1", "b", "2", "c", "3")
	n.apply("PEXPIREAT", "h", strconv.FormatInt(deadline, 10))

	n.offset.Store(2 * 3600 * 1000) // the replica's clock is past the deadline by the time the rest arrives
	assert.Equal(t, integer(1), n.apply("HSET", "h", "d", "4"))
	assert.Equal(t, integer(1), n.apply("PERSIST", "h"))

	n.offset.Store(0)
	assert.Equal(t, integer(4), n.client("HLEN", "h"), "the replica made a new hash of the field the primary added")
	assert.Equal(t, integer(-1), n.client("TTL", "h"), "and PERSIST had a key to clear")
}

func TestAReplicaKeepsAKeyItReadsAsExpiredForThePrimarysDelete(t *testing.T) {
	n := startReplicaClockNode(t)
	n.apply("SET", "k", "v", "PXAT", strconv.FormatInt(time.Now().Add(time.Hour).UnixMilli(), 10))
	n.offset.Store(2 * 3600 * 1000)

	assert.Equal(t, nilBulk, n.client("GET", "k"), "a client's read finds it expired, as on the primary")
	assert.Equal(t, integer(-2), n.client("TTL", "k"))
	assert.Equal(t, integer(1), n.client("DBSIZE"), "but the key was not deleted")
	assert.Equal(t, emptyArray, n.client("KEYS", "*"))
	n.cmdChan <- CkvCommand{Op: "EXPIRECYCLE"}
	assert.Equal(t, integer(1), n.client("DBSIZE"), "and the expire cycle of a replica leaves it for the primary")
	assert.Equal(t, int64(0), n.store.expiredKeys)

	assert.Equal(t, integer(1), n.apply("DEL", "k"), "the primary's DEL removes it")
	assert.Equal(t, integer(0), n.client("DBSIZE"))
}

// Once promoted it is the node whose clock counts, and the keys it was keeping go.
func TestAPromotedReplicaExpiresTheKeysItWasKeeping(t *testing.T) {
	n := startReplicaClockNode(t)
	n.apply("SET", "k", "v", "PXAT", strconv.FormatInt(time.Now().Add(time.Hour).UnixMilli(), 10))
	n.offset.Store(2 * 3600 * 1000)
	n.replica.Store(false)

	n.cmdChan <- CkvCommand{Op: "EXPIRECYCLE"}
	assert.Equal(t, integer(0), n.client("DBSIZE"))
}

// A deadline that is already past on the replica's clock is stored, not treated as a delete:
// the primary may have cleared it a moment later.
func TestAReplicaStoresADeadlineItsOwnClockHasPassed(t *testing.T) {
	n := startReplicaClockNode(t)
	past := strconv.FormatInt(time.Now().Add(-time.Minute).UnixMilli(), 10)
	n.apply("SET", "k", "v", "PXAT", past)
	n.apply("SET", "j", "v")
	n.apply("PEXPIREAT", "j", past)
	n.apply("PERSIST", "k")
	n.apply("PERSIST", "j")

	n.replica.Store(false)
	assert.Equal(t, bulkString("v"), n.client("GET", "k"))
	assert.Equal(t, bulkString("v"), n.client("GET", "j"))
}

// The primary says what it did: a SET whose deadline was past removed the key, so the
// replicas are told to; one that wrote nothing is not sent at all.
func TestReplicationRewriteOfASetThatRemovedOrWroteNothing(t *testing.T) {
	store := NewDatastore()
	args := []string{"k", "v", "PXAT", "1"} // long past
	response := setCommand(store, args)
	require.Equal(t, okReply, response)
	assert.Equal(t, []replicatedCmd{{Op: "DEL", Args: []string{"k"}}}, replicationRewrite(store, "SET", args, response))

	setCommand(store, []string{"k", "v"})
	nx := []string{"k", "w", "NX", "EX", "10"}
	assert.Nil(t, replicationRewrite(store, "SET", nx, setCommand(store, nx)))
	assert.Nil(t, replicationRewrite(store, "SET", []string{"k", "w", "XX", "EXX"}, errSyntax))
}

// --- PEXPIREAT with a deadline that has passed ---

// The primary removes the key and replies 1; sent verbatim, a replica that does not expire keys
// by its own clock stored the deadline and kept a key the primary no longer had, for ever.
func TestAPastPEXPIREATRemovesTheKeyOnTheReplicaToo(t *testing.T) {
	primary := NewDatastore()
	setCommand(primary, []string{"k", "v"})
	setCommand(primary, []string{"future", "v"})
	replica := NewDatastore()
	setCommand(replica, []string{"k", "v"})
	setCommand(replica, []string{"future", "v"})
	replica.replicated, replica.asReplica = true, true

	apply := func(args ...string) {
		resp := pexpireatCommand(primary, args)
		for _, c := range replicationRewrite(primary, "PEXPIREAT", args, resp) {
			runCommand(replica, commandRegistry[c.Op], c.Op, c.Args)
		}
	}
	apply("k", "1") // long past
	apply("future", strconv.FormatInt(time.Now().Add(time.Hour).UnixMilli(), 10))

	assert.Len(t, primary.keys, 1)
	assert.Len(t, replica.keys, 1, "the replica holds the same keys: it had a ghost of k")
	assert.NotContains(t, replica.keys, "k")
	assert.Equal(t, primary.keys["future"].expireAt, replica.keys["future"].expireAt, "a deadline that is still ahead goes out as it is")

	assert.Equal(t, []replicatedCmd{{Op: "DEL", Args: []string{"gone"}}}, replicationRewrite(primary, "PEXPIREAT", []string{"gone", "1"}, integer(1)))
	assert.Nil(t, replicationRewrite(primary, "PEXPIREAT", []string{"missing", "1"}, integer(0)), "nothing happened, nothing is sent")
}

// --- the reply to a command that ran is not lost with the connection ---

// A client pipelines a complete command and the start of the next. The reply is held while more
// input is buffered, and when the connection then ended mid-command it was dropped unsent: the write
// had happened, and the client never learned it.
func TestTheReplyToACommandThatRanIsSentWhenTheNextOneIsCutShort(t *testing.T) {
	addr, _, store := startCacheStoreWithRealBackend(t)
	conn, err := net.Dial("tcp", addr)
	require.NoError(t, err)
	defer func(conn net.Conn) {
		assert.NoError(t, conn.Close())
	}(conn)
	require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))

	// SET, complete; then the first part of a GET, and the peer's half-close.
	_, err = conn.Write([]byte("*3\r\n$3\r\nSET\r\n$1\r\nk\r\n$1\r\nv\r\n*2\r\n$3\r\nGET\r\n"))
	require.NoError(t, err)
	require.NoError(t, conn.(*net.TCPConn).CloseWrite())

	got, err := io.ReadAll(conn)
	require.NoError(t, err)
	assert.Equal(t, okReply, string(got), "the +OK of the SET that ran: it was nothing, and the client could not tell whether to retry")
	_ = store
}

// A command that failed or changed nothing was sent to the replicas as it came and counted as a change
// to save: a 1 MB HSET against a string key cost every replica a megabyte.
func TestRefusedAndUnchangedWritesAreNotPropagatedOrCountedAsChanges(t *testing.T) {
	store := NewDatastore()
	runCmd(store, "SET", "str", "v")
	runCmd(store, "RPUSH", "list", "a")
	runCmd(store, "SADD", "set", "a")
	runCmd(store, "HSET", "hash", "f", "v")
	runCmd(store, "SET", "text", "abc")
	store.replicas = map[int64]*replicaBacklog{1: newReplicaBacklog(1 << 20)}
	store.holding = true // collects what would be sent, as for a transaction

	refused := []struct {
		name string
		op   string
		args []string
	}{
		{"HSET on a string", "HSET", []string{"str", "f", strings.Repeat("x", 1<<20)}},
		{"LPUSH on a string", "LPUSH", []string{"str", "x"}},
		{"INCR of a non-number", "INCR", []string{"text"}},
		{"MSETNX with a key present", "MSETNX", []string{"str", "1", "new", "2"}},
		{"DEL of nothing", "DEL", []string{"nope"}},
		{"SREM of nothing", "SREM", []string{"set", "zzz"}},
		{"HDEL of nothing", "HDEL", []string{"hash", "zzz"}},
		{"SETNX on a key present", "SETNX", []string{"str", "x"}},
	}
	for _, c := range refused {
		t.Run(c.name, func(t *testing.T) {
			response, wrote := runCommand(store, commandRegistry[c.op], c.op, c.args)
			assert.Empty(t, store.held, "sent on: %q", response)
			if isErrorReply(response) {
				assert.False(t, wrote, "an error is not a change to save")
			}
		})
	}

	// What does change is still sent, and counted.
	for _, c := range []struct {
		op   string
		args []string
	}{
		{"DEL", []string{"str"}},
		{"SREM", []string{"set", "a"}},
		{"HDEL", []string{"hash", "f"}},
		{"MSETNX", []string{"n1", "1", "n2", "2"}},
		{"SET", []string{"k", "v"}},
	} {
		store.held = nil
		_, wrote := runCommand(store, commandRegistry[c.op], c.op, c.args)
		assert.True(t, wrote, c.op)
		assert.Len(t, store.held, 1, c.op)
	}
}

// A replica reading at the floor rate holds the batch it has taken while the writer queues a new one:
// the batch being written counts against the limit as well, so the two together cannot be twice of it.
func TestTheBatchBeingWrittenCountsAgainstTheBacklogLimit(t *testing.T) {
	cmd := replicatedCmd{Op: "SET", Args: []string{"k", strings.Repeat("v", 1000)}}
	size := len(cmd.Op) + 16 + replicatedCmdOverhead + len(cmd.Args[0]) + 16 + len(cmd.Args[1]) + 16
	limit := size*5 + 10 // room for five, in flight and queued together

	b := newReplicaBacklog(limit)
	for range 3 {
		require.True(t, b.push(cmd))
	}
	taken, _, _ := b.take() // handed to the connection, which is slow to write it
	require.Len(t, taken, 3)
	assert.True(t, b.push(cmd))
	assert.True(t, b.push(cmd), "five with the three in flight: the limit")
	assert.False(t, b.push(cmd), "a sixth is over it; it was allowed, the backlog alone being three")
	_, overflow, _ := b.take()
	assert.True(t, overflow)

	// The connection asking for the next batch is what says the last one is written.
	b = newReplicaBacklog(limit)
	for range 3 {
		require.True(t, b.push(cmd))
	}
	b.take()
	require.True(t, b.push(cmd))
	b.take() // the three are written; the one is in flight now
	for range 4 {
		assert.True(t, b.push(cmd), "room again: four and the one in flight")
	}
	assert.False(t, b.push(cmd))
}

func TestAQueuedCommandIsChargedForItsOwnHeaders(t *testing.T) {
	b := newReplicaBacklog(1 << 20)
	require.True(t, b.push(replicatedCmd{Op: "DEL", Args: []string{"k"}}))
	assert.Equal(t, len("DEL")+16+replicatedCmdOverhead+len("k")+16, b.bytes)
}

/*
 * replication fixes tests
 */

/*
 * replication hardening tests
 */
// --- REPLLOAD must not leave the replica's old keys on disk ---------------------

func TestReplLoadRemovesKeysTheNewSnapshotLacksFromDisk(t *testing.T) {
	dbName := "replload-stale"
	setupTempKryptonKv(t, dbName)

	store := NewDatastore()
	for _, kv := range [][]string{{"keep", "old"}, {"gone", "x"}, {"retyped", "str"}} {
		setCommand(store, kv)
	}
	saddCommand(store, []string{"gone-set", "m"})
	require.Equal(t, okReply, setCommand(store, []string{"expiring", "v", "EX", "1000"}))

	cmdChan := make(chan CkvCommand)
	go stateProcessor(cmdChan, store, dbName, 1) // the server's default threshold: REPLLOAD itself must make the store dirty
	defer close(cmdChan)
	send := func(op string, args ...string) string {
		resp := make(chan string, 1)
		cmdChan <- CkvCommand{Op: op, Args: args, Resp: resp}
		return <-resp
	}

	require.Equal(t, okReply, send("SAVE", "force"))
	loaded, err := loadFromDisk(dbName, collisionPolicyWarn)
	require.NoError(t, err)
	require.Len(t, loaded.keys, 5, "everything was on disk before the resync")

	// The primary's snapshot has one of the old keys (changed), one of another
	// type, and one new — nothing else.
	snap := map[string][]byte{
		stringPrefix + "keep":  []byte("new"),
		hashPrefix + "retyped": mustJSON(t, map[string]string{"f": "v"}),
		stringPrefix + "fresh": []byte("f"),
	}
	resp := make(chan string, 1)
	cmdChan <- CkvCommand{Op: "REPLLOAD", Entries: snap, Resp: resp}
	require.Equal(t, okReply, <-resp)

	require.Equal(t, okReply, send("SAVE")) // not forced: REPLLOAD alone must have dirtied the store

	loaded, err = loadFromDisk(dbName, collisionPolicyWarn)
	require.NoError(t, err)
	got := map[string]valueType{}
	for k, v := range loaded.keys {
		got[k] = v.kind
	}
	assert.Equal(t, map[string]valueType{"keep": typeString, "retyped": typeHash, "fresh": typeString}, got,
		"keys the primary no longer has must be gone from the replica's disk, not resurrected by a restart")
	assert.Equal(t, "new", loaded.keys["keep"].str)
	assert.Zero(t, loaded.keys["keep"].expireAt)
}

// --- concurrent REPLICAOF -----------------------------------------------------

// countingPrimary accepts any number of connections and tracks how many are
// open at once. It never answers, so a replica stays connected to it.
type countingPrimary struct {
	host, port string
	open       atomic.Int32
	total      atomic.Int32
}

func startCountingPrimary(t *testing.T) *countingPrimary {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = lis.Close() })
	p := &countingPrimary{}
	p.host, p.port, _ = net.SplitHostPort(lis.Addr().String())
	go func() {
		for {
			conn, err := lis.Accept()
			if err != nil {
				return
			}
			p.open.Add(1)
			p.total.Add(1)
			go func() {
				defer p.open.Add(-1)
				defer func(conn net.Conn) {
					assert.NoError(t, conn.Close())
				}(conn)
				buf := make([]byte, 512)
				for {
					if _, err := conn.Read(buf); err != nil {
						return
					}
				}
			}()
		}
	}()
	return p
}

func TestConcurrentReplicaOfLeavesExactlyOneClient(t *testing.T) {
	p := startCountingPrimary(t)
	rc := &replicationController{}
	cmdChan := make(chan CkvCommand, 16)

	var wg sync.WaitGroup
	for range 40 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rc.StartReplicaOf(p.host, p.port, cmdChan)
		}()
	}
	wg.Wait()

	require.Eventually(t, func() bool { return p.open.Load() == 1 }, 3*time.Second, 10*time.Millisecond,
		"after 40 concurrent REPLICAOF calls exactly one connection to the primary may remain, got %d", p.open.Load())
	time.Sleep(150 * time.Millisecond)
	assert.EqualValues(t, 1, p.open.Load(), "and no orphaned client may be left running beside it")

	rc.StopReplication()
	require.Eventually(t, func() bool { return p.open.Load() == 0 }, 3*time.Second, 10*time.Millisecond,
		"REPLICAOF NO ONE must stop every client, leaving none to keep applying a primary's writes")
	assert.False(t, rc.IsReplicating())
}

func TestStopReplicationWaitsForTheClientToExit(t *testing.T) {
	rc := &replicationController{}
	done := make(chan struct{})
	cancelled := make(chan struct{})
	rc.cancel = func() { close(cancelled) }
	rc.done = done
	rc.isReplica.Store(true)

	returned := make(chan struct{})
	go func() { rc.StopReplication(); close(returned) }()

	<-cancelled
	select {
	case <-returned:
		t.Fatal("StopReplication returned while the replication client was still running")
	case <-time.After(150 * time.Millisecond):
	}
	close(done)
	select {
	case <-returned:
	case <-time.After(2 * time.Second):
		t.Fatal("StopReplication never returned once the client exited")
	}
	assert.False(t, rc.IsReplicating())
}

// --- TLS on the replication link ------------------------------------------------

// tlsFakePrimary is fakePrimary behind a TLS listener using certPEM/keyPEM.
func tlsFakePrimary(t *testing.T, certPEM, keyPEM []byte, script func(conn net.Conn, rr *respReader)) (host, port string) {
	t.Helper()
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	require.NoError(t, err)
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	lis := tls.NewListener(raw, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	t.Cleanup(func() { _ = lis.Close() })
	go func() {
		conn, err := lis.Accept()
		if err != nil {
			return
		}
		defer func(conn net.Conn) {
			assert.NoError(t, conn.Close())
		}(conn)
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		script(conn, newRespReader(conn))
	}()
	host, port, err = net.SplitHostPort(raw.Addr().String())
	require.NoError(t, err)
	return host, port
}

func TestReplicaConnectsToATLSPrimaryAndVerifiesItsCertificate(t *testing.T) {
	ca := newTestCA(t)
	certPEM, keyPEM := ca.issueLeaf(t, 5, x509.ExtKeyUsageServerAuth)
	caFile := writeTempFile(t, t.TempDir(), "ca.pem", ca.certPEM)

	primary := func(sawSync chan<- struct{}) func(conn net.Conn, rr *respReader) {
		return func(conn net.Conn, rr *respReader) {
			if cmd, err := rr.ReadCommand(); err == nil && len(cmd) == 1 && cmd[0] == "SYNC" {
				close(sawSync)
				_, _ = conn.Write([]byte(bulkString(`{"s:k":"dg=="}`)))
				time.Sleep(time.Second)
			}
		}
	}

	t.Run("a trusted certificate: the snapshot is loaded", func(t *testing.T) {
		sawSync := make(chan struct{})
		host, port := tlsFakePrimary(t, certPEM, keyPEM, primary(sawSync))
		conf, err := replicaTLSOptions{caFile: caFile}.build()
		require.NoError(t, err)

		cmdChan := make(chan CkvCommand)
		runReplicateOnce(t, host, port, &replicationController{tlsConf: conf}, cmdChan)

		select {
		case cmd := <-cmdChan:
			assert.Equal(t, "REPLLOAD", cmd.Op)
			cmd.Resp <- okReply
		case <-time.After(5 * time.Second):
			t.Fatal("no snapshot arrived over the TLS link")
		}
		<-sawSync
	})

	t.Run("an untrusted certificate: refused before SYNC or any password is sent", func(t *testing.T) {
		sawSync := make(chan struct{})
		host, port := tlsFakePrimary(t, certPEM, keyPEM, primary(sawSync))
		conf, err := replicaTLSOptions{enabled: true}.build() // system roots: the test CA is not among them
		require.NoError(t, err)

		done := runReplicateOnce(t, host, port, &replicationController{tlsConf: conf, masterPass: "secret"}, make(chan CkvCommand))
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("replicateOnce did not give up on an unverifiable certificate")
		}
		select {
		case <-sawSync:
			t.Fatal("SYNC reached a primary whose certificate was not verified")
		default:
		}
	})

	t.Run("a certificate for another name is refused", func(t *testing.T) {
		sawSync := make(chan struct{})
		host, port := tlsFakePrimary(t, certPEM, keyPEM, primary(sawSync))
		conf, err := replicaTLSOptions{caFile: caFile, serverName: "primary.example.com"}.build()
		require.NoError(t, err)

		done := runReplicateOnce(t, host, port, &replicationController{tlsConf: conf}, make(chan CkvCommand))
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("replicateOnce did not give up on a name mismatch")
		}
		select {
		case <-sawSync:
			t.Fatal("SYNC reached a primary whose certificate is for another name")
		default:
		}
	})

	t.Run("a plain-text replica gets nothing from a TLS primary", func(t *testing.T) {
		sawSync := make(chan struct{})
		host, port := tlsFakePrimary(t, certPEM, keyPEM, primary(sawSync))
		done := runReplicateOnce(t, host, port, &replicationController{}, make(chan CkvCommand))
		select {
		case <-done:
		case <-time.After(12 * time.Second):
			t.Fatal("replicateOnce hung against a TLS primary")
		}
		select {
		case <-sawSync:
			t.Fatal("a plain-text SYNC was accepted by a TLS listener")
		default:
		}
	})
}

func TestReplicaTLSOptionsBuild(t *testing.T) {
	dir := t.TempDir()
	ca := newTestCA(t)
	clientCert, clientKey := ca.issueLeaf(t, 9, x509.ExtKeyUsageClientAuth)
	certFile := writeTempFile(t, dir, "c.pem", clientCert)
	keyFile := writeTempFile(t, dir, "k.pem", clientKey)
	caFile := writeTempFile(t, dir, "ca.pem", ca.certPEM)

	conf, err := replicaTLSOptions{}.build()
	require.NoError(t, err)
	assert.Nil(t, conf, "no --replica-tls* flag means a plain-text link")

	for name, o := range map[string]replicaTLSOptions{
		"enabled":          {enabled: true},
		"ca implies":       {caFile: caFile},
		"name implies":     {serverName: "x"},
		"cert+key implies": {certFile: certFile, keyFile: keyFile},
	} {
		conf, err := o.build()
		require.NoError(t, err, name)
		require.NotNil(t, conf, name)
		assert.GreaterOrEqual(t, conf.MinVersion, uint16(tls.VersionTLS12), name)
	}

	conf, err = replicaTLSOptions{caFile: caFile, certFile: certFile, keyFile: keyFile, serverName: "p.example"}.build()
	require.NoError(t, err)
	assert.NotNil(t, conf.RootCAs)
	assert.Len(t, conf.Certificates, 1, "a client certificate is presented for a primary that asks for one")
	assert.Equal(t, "p.example", conf.ServerName)

	_, err = replicaTLSOptions{certFile: certFile}.build()
	assert.ErrorContains(t, err, "must be set together")
	_, err = replicaTLSOptions{keyFile: keyFile}.build()
	assert.ErrorContains(t, err, "must be set together")
	_, err = replicaTLSOptions{caFile: filepath.Join(dir, "absent.pem")}.build()
	assert.Error(t, err)
	bad := writeTempFile(t, dir, "bad.pem", []byte("not pem"))
	_, err = replicaTLSOptions{caFile: bad}.build()
	assert.ErrorContains(t, err, "no parseable PEM")
}

// --- what a primary may say about where writes come from ---------------

// A primary's REPLCHAIN and REPLORIGIN were kept whole, for the life of the replication target, outside
// every memory limit, and passed on to each replica below: 20,000 ids of 1 KiB were 20 MB, and a 32 MiB
// origin reached the writer.
func TestAHostilePrimarysReplicationChainAndOriginAreBounded(t *testing.T) {
	cases := map[string]func(conn net.Conn){
		"a chain of ten thousand ids": func(conn net.Conn) {
			ids := make([]string, 10_000)
			for i := range ids {
				ids[i] = fmt.Sprintf("%016x", i)
			}
			_, _ = conn.Write([]byte(encodeCommand(append([]string{replChainOp}, ids...)...)))
		},
		"a chain with one id of a megabyte": func(conn net.Conn) {
			_, _ = conn.Write([]byte(encodeCommand(replChainOp, "0123456789abcdef", strings.Repeat("x", 1<<20))))
		},
		"an origin of a megabyte": func(conn net.Conn) {
			_, _ = conn.Write([]byte(encodeCommand(replOriginOp, strings.Repeat("x", 1<<20))))
		},
		"an origin that is several arguments": func(conn net.Conn) {
			_, _ = conn.Write([]byte(encodeCommand(replOriginOp, "a", "b")))
		},
	}
	for name, hostile := range cases {
		t.Run(name, func(t *testing.T) {
			rc, done := replicaWithStore(t, "bounded-"+strings.ReplaceAll(name, " ", "-"), func(conn net.Conn, rr *respReader) {
				_, _ = rr.ReadCommand() // SYNC
				_, _ = conn.Write([]byte(bulkString("{}")))
				hostile(conn)
				time.Sleep(5 * time.Second) // a primary that would go on, if the link were not dropped
			})

			waitReturned(t, done, 4*time.Second, "the replica kept the link to a primary that sent that")
			rc.mu.Lock()
			held := len(rc.upstreamChain)
			rc.mu.Unlock()
			assert.Zero(t, held, "and nothing of it was kept")
		})
	}

	t.Run("an ordinary chain and origin are kept", func(t *testing.T) {
		rc, done := replicaWithStore(t, "bounded-ordinary", func(conn net.Conn, rr *respReader) {
			_, _ = rr.ReadCommand()
			_, _ = conn.Write([]byte(bulkString("{}")))
			_, _ = conn.Write([]byte(encodeCommand(replChainOp, newReplID(), newReplID(), newReplID())))
			_, _ = conn.Write([]byte(encodeCommand(replOriginOp, newReplID())))
			time.Sleep(300 * time.Millisecond)
		})
		require.Eventually(t, func() bool {
			rc.mu.Lock()
			defer rc.mu.Unlock()
			return len(rc.upstreamChain) == 3
		}, 3*time.Second, 10*time.Millisecond, "a real chain is accepted")
		_ = done
	})
}

func TestTheReplicationIDBoundsAreWhatTheyAreMeantToBe(t *testing.T) {
	assert.True(t, validReplIDs(nil))
	assert.True(t, validReplIDs([]string{newReplID(), newReplID()}))
	assert.True(t, validReplIDs(make([]string, maxReplChainLen)), "the most there may be")
	assert.False(t, validReplIDs(make([]string, maxReplChainLen+1)))
	assert.True(t, validReplIDs([]string{strings.Repeat("x", maxReplIDLen)}))
	assert.False(t, validReplIDs([]string{strings.Repeat("x", maxReplIDLen+1)}))
	assert.Len(t, newReplID(), 16, "an id is far below the limit")

	rc := &replicationController{}
	rc.setUpstreamChain([]string{"a", "b"})
	rc.setUpstreamChain(make([]string, maxReplChainLen+1)) // refused: the earlier chain stays
	assert.Equal(t, []string{"a", "b"}, rc.upstreamChain)
}

// The writer takes an origin only of a sane size, whatever sent it.
func TestTheWriterIgnoresAnOversizedReplicationOrigin(t *testing.T) {
	store := NewDatastore()
	cmdChan := processor(t, store)
	cmdChan <- CkvCommand{Op: replOriginOp, Args: []string{"fine"}, Replicated: true}
	run(cmdChan, "PING")
	require.Equal(t, "fine", store.replOrigin)

	cmdChan <- CkvCommand{Op: replOriginOp, Args: []string{strings.Repeat("x", 1<<20)}, Replicated: true}
	run(cmdChan, "PING")
	assert.Equal(t, "fine", store.replOrigin, "an origin of a megabyte is not taken")
}

// --- a snapshot nobody wants any more is not decoded, built or loaded -----

func bigSnapshotEntries(n int) map[string][]byte {
	entries := make(map[string][]byte, n)
	for i := 0; i < n; i++ {
		entries[stringPrefix+"k"+strconv.Itoa(i)] = []byte("v")
	}
	return entries
}

// Decoding and building ran at about 10 MiB of snapshot a second without once looking at the context, so
// REPLICAOF NO ONE waited for the whole of it, tens of seconds at the default size limit.
func TestDecodingAndBuildingASnapshotStopWhenTheContextEnds(t *testing.T) {
	entries := bigSnapshotEntries(200_000)
	payload, err := encodeSnapshot(entries)
	require.NoError(t, err)
	ended, cancel := context.WithCancel(context.Background())
	cancel()

	start := time.Now()
	_, err = decodeSnapshotCtx(ended, payload, 1<<40)
	assert.ErrorIs(t, err, context.Canceled)
	assert.Less(t, time.Since(start), 100*time.Millisecond, "after a few thousand entries, not all 200,000")

	start = time.Now()
	keys, accounted, err := prepareReplLoadCtx(ended, entries)
	assert.ErrorIs(t, err, context.Canceled)
	assert.Nil(t, keys)
	assert.Zero(t, accounted)
	assert.Less(t, time.Since(start), 100*time.Millisecond)

	// With the context live they are what they were.
	decoded, err := decodeSnapshotCtx(context.Background(), payload, 1<<40)
	require.NoError(t, err)
	assert.Len(t, decoded, 200_000)
	keys, _, err = prepareReplLoadCtx(context.Background(), decoded)
	require.NoError(t, err)
	assert.Len(t, keys, 200_000)
}

// The whole of it: a replica told to stop in the middle of a big snapshot returns at once and loads
// nothing, where it finished the decode and then replaced the data of the node being promoted.
func TestAReplicaToldToStopInTheMiddleOfASnapshotLoadsNothing(t *testing.T) {
	entries := bigSnapshotEntries(600_000)
	payload, err := encodeSnapshot(entries)
	require.NoError(t, err)

	// How long decoding and building take on this machine, so that the replica is told to stop well
	// inside them and not after: a fixed delay failed on a machine four times faster, where the load
	// was done first, and passed for nothing on a slow one, where the stop came during the read.
	start := time.Now()
	decoded, err := decodeSnapshotCtx(context.Background(), payload, 1<<40)
	require.NoError(t, err)
	_, _, err = prepareReplLoadCtx(context.Background(), decoded)
	require.NoError(t, err)
	work := time.Since(start)
	decoded = nil
	stopAfter := min(max(work/4, 10*time.Millisecond), 150*time.Millisecond)

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	var cancelledAt atomic.Int64
	host, port := fakePrimary(t, func(conn net.Conn, rr *respReader) {
		_, _ = rr.ReadCommand() // SYNC
		_, _ = conn.Write([]byte(bulkString(string(payload))))
		time.Sleep(stopAfter) // the replica has the bytes and is decoding them
		cancelledAt.Store(time.Now().UnixNano())
		cancel()
		time.Sleep(10 * time.Second)
	})
	store := NewDatastore()
	store.syncInterval = 0
	cmdChan := processor(t, store)
	rc := &replicationController{}
	returned := make(chan time.Time, 1)
	go func() {
		replicateOnce(ctx, net.JoinHostPort(host, port), cmdChan, rc)
		returned <- time.Now()
	}()

	select {
	case at := <-returned:
		stopped := time.Duration(at.UnixNano() - cancelledAt.Load())
		assert.Less(t, stopped, max(300*time.Millisecond, work/2), "it returned when it was told, not when the snapshot was done")
	case <-time.After(20 * time.Second):
		t.Fatal("the replica went on with the snapshot after it was told to stop")
	}
	run(cmdChan, "PING")
	assert.Empty(t, store.keys, "and nothing was loaded (the work took %s here, and it was told to stop after %s)", work, stopAfter)
	assert.False(t, rc.synced.Load())
}

// The refusals of a bad chain or origin wait as long as the refusal of a loop does.
func TestABadReplicationChainOrOriginIsRefusedWithTheLongBackoff(t *testing.T) {
	for name, send := range map[string]string{
		"a chain too long":   encodeCommand(append([]string{replChainOp}, make([]string, maxReplChainLen+1)...)...),
		"an origin too long": encodeCommand(replOriginOp, strings.Repeat("x", maxReplIDLen+1)),
	} {
		t.Run(name, func(t *testing.T) {
			host, port := fakePrimary(t, func(conn net.Conn, rr *respReader) {
				_, _ = rr.ReadCommand()
				_, _ = conn.Write([]byte(bulkString("{}")))
				_, _ = conn.Write([]byte(send))
				time.Sleep(5 * time.Second)
			})
			store := NewDatastore()
			store.syncInterval = 0
			cmdChan := processor(t, store)
			got := replicateOnce(context.Background(), net.JoinHostPort(host, port), cmdChan, &replicationController{})
			assert.Equal(t, replicaRefusedBackoff, got, "it was the 2 s retry: a full snapshot cycle on both ends every couple of seconds")
		})
	}
}

// The reply a too-deep node gives a SYNC is a refusal like a loop's: the replica waits as long (found in the regression
// read of review round 12's N2 and N3: it matched none of the refusals it knew, and was retried every 2 s, with a log
// line each time).
func TestAReplicaRefusedForTheDepthOfItsChainWaitsTheLongBackoff(t *testing.T) {
	host, port := fakePrimary(t, func(conn net.Conn, rr *respReader) {
		_, _ = rr.ReadCommand() // the SYNC
		_, _ = conn.Write([]byte("-ERR " + errReplChainTooDeep.Error() + "\r\n"))
		time.Sleep(5 * time.Second)
	})
	store := NewDatastore()
	store.syncInterval = 0
	cmdChan := processor(t, store)
	got := replicateOnce(context.Background(), net.JoinHostPort(host, port), cmdChan, &replicationController{})
	assert.Equal(t, replicaRefusedBackoff, got, "it was the 2 s retry, every time, for ever")
}

// A node 64 hops down sent its replica a chain of 65 ids (its own and the 64 above it), which the replica refuses
// as too long: after the whole snapshot had been sent, and again at every retry. The SYNC is
// refused at the node now, before anything is sent, with the reason.
func TestASyncAtANodeTooDeepForItsReplicaToAcceptIsRefusedBeforeASnapshotIsSent(t *testing.T) {
	ids := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = newReplID()
		}
		return out
	}
	deep := newTxnEnv(t)
	deep.repl.id = "this-server"
	deep.repl.setUpstreamChain(ids(maxReplChainLen)) // 64 above it: its own id makes 65
	require.Len(t, deep.repl.downstreamChain(), maxReplChainLen+1)
	assert.Equal(t, "-ERR "+errReplChainTooDeep.Error()+"\r\n", deep.client("", nil).send("SYNC some-replica"),
		"refused with the reason, no snapshot")
	assert.ErrorIs(t, deep.repl.checkChainDepth(), errReplChainTooDeep)

	// One less is the most a replica accepts: the chain it is told is 64 ids, and the SYNC goes ahead.
	ok := newTxnEnv(t)
	ok.repl.id = "this-server"
	ok.repl.setUpstreamChain(ids(maxReplChainLen - 1))
	require.Len(t, ok.repl.downstreamChain(), maxReplChainLen)
	assert.NoError(t, ok.repl.checkChainDepth())
	reply := ok.client("", nil).send("SYNC some-replica")
	assert.NotContains(t, reply, "too deep", "the SYNC is not refused for its depth")
	assert.True(t, validReplIDs(ok.repl.downstreamChain()), "and what the replica is told is a chain it accepts")

	// The top of a chain, with nothing above it, and a node with no id (tests), are never too deep.
	assert.NoError(t, (&replicationController{id: "top"}).checkChainDepth())
	assert.NoError(t, (&replicationController{}).checkChainDepth())
}

// --- a key the primary accepts and this build cannot store is said so ---

func TestASnapshotKeyTooLongToStoreIsLeftOutAndWarnedAboutAtTheLoad(t *testing.T) {
	var logged strings.Builder
	log.SetOutput(&logged)
	defer log.SetOutput(os.Stderr)
	huge := strings.Repeat("k", 70_000)

	keys, _ := prepareReplLoad(map[string][]byte{"s:good": []byte("1"), "s:" + huge: []byte("x"), "h:" + huge: []byte(`{"f":"v"}`)})

	assert.Contains(t, keys, "good")
	assert.NotContains(t, keys, huge, "left out: the replica could never save it, and a client of it cannot delete it")
	assert.Contains(t, logged.String(), "WARNING: replication: 2 entr(ies) of the snapshot have a key longer than the 64998 bytes")
	assert.Contains(t, logged.String(), "were left out, so this replica differs from its primary for them")
	assert.NotContains(t, logged.String(), huge, "the key is cut, not printed whole")

	logged.Reset()
	prepareReplLoad(map[string][]byte{"s:good": []byte("1")})
	assert.NotContains(t, logged.String(), "longer than")
}

func TestReconcileLeavesOutANameTooLongForEveryPrefixAndKeepsTheLongestAllowed(t *testing.T) {
	exact := strings.Repeat("k", maxKeyLen)
	over := exact + "k"
	entries := map[string][]byte{
		"s:" + exact: []byte("ok"), "e:" + exact: []byte("4000000000000"),
		"s:" + over: []byte("x"), "h:" + over: []byte(`{"f":"v"}`), "z:" + over: []byte(`["m"]`), "l:" + over: []byte(`["m"]`),
		"o:" + over: []byte(`{"m":1}`), "e:" + over: []byte("4000000000000"),
		"q:h:" + exact[:100]: []byte("set aside earlier"),
	}

	res := reconcileDetailed(entries)

	assert.Equal(t, []string{"e:" + over, "h:" + over, "l:" + over, "o:" + over, "s:" + over, "z:" + over}, res.tooLong)
	assert.Equal(t, "ok", res.store.keys[exact].str, "a name of exactly the longest length loads")
	assert.Equal(t, int64(4000000000000), res.store.keys[exact].expireAt)
	assert.NotContains(t, res.store.keys, over)
	assert.Equal(t, 1, res.quarantined, "a quarantined entry is not looked at by its length")
	assert.Empty(t, res.skipped, "left out for the length, which is reported on its own")
}

// A write from the primary's stream is forwarded without anyone waiting for its reply, so a key this build
// refuses was dropped without a word, and the replica then differed from its primary for it.
func TestAReplicatedWriteRefusedForItsKeyIsLoggedNotDroppedSilently(t *testing.T) {
	var logged strings.Builder
	log.SetOutput(&logged)
	defer log.SetOutput(os.Stderr)
	store := NewDatastore()
	cmdChan := make(chan CkvCommand)
	go stateProcessor(cmdChan, store, "", 1<<30)
	defer close(cmdChan)
	huge := strings.Repeat("k", maxKeyLen+1)

	cmdChan <- CkvCommand{Op: "SET", Args: []string{huge, "v"}, Replicated: true} // nil Resp, as the stream's are
	cmdChan <- CkvCommand{Op: "SET", Args: []string{"ok", "v"}, Replicated: true}
	resp := make(chan string, 1)
	cmdChan <- CkvCommand{Op: "GET", Args: []string{"ok"}, Resp: resp}
	assert.Equal(t, "$1\r\nv\r\n", <-resp, "the next write is applied")

	assert.NotContains(t, store.keys, huge)
	assert.Contains(t, logged.String(), "WARNING: replication: a write from the primary was refused because its key is longer than the 64998 bytes")
	assert.Equal(t, int64(1), store.longKeysRefused)

	// A client's own write is refused with the reply it always was, and is not counted as the primary's.
	cmdChan <- CkvCommand{Op: "SET", Args: []string{huge, "v"}, Resp: resp}
	assert.Equal(t, errKeyTooLong, <-resp)
	cmdChan <- CkvCommand{Op: "PING", Resp: resp}
	<-resp
	assert.Equal(t, int64(1), store.longKeysRefused)
}

// The case of the finding end to end: a fake primary's snapshot with a good key and a 70,000-byte one,
// loaded into a running replica, which then saves on its schedule. Every save used to fail.
func TestAReplicaLoadedWithATooLongKeyKeepsSavingEverythingElse(t *testing.T) {
	dbName := "replica-long-key"
	setupTempKryptonKv(t, dbName)
	huge := strings.Repeat("k", 70_000)

	store := NewDatastore()
	cmdChan := make(chan CkvCommand)
	go stateProcessor(cmdChan, store, dbName, 1)
	defer close(cmdChan)
	resp := make(chan string, 1)
	keys, accounted := prepareReplLoad(map[string][]byte{"s:good": []byte("1"), "s:" + huge: []byte("x")})
	cmdChan <- CkvCommand{Op: "REPLLOAD", Keys: keys, KeysBytes: accounted, Resp: resp}
	require.Equal(t, okReply, <-resp)

	cmdChan <- CkvCommand{Op: "BGSAVE", Resp: resp}
	<-resp
	awaitBgsaveSettled(t, cmdChan)
	cmdChan <- CkvCommand{Op: "PING", Resp: resp}
	<-resp

	loaded, err := loadFromDisk(dbName, collisionPolicyWarn)
	require.NoError(t, err)
	assert.Equal(t, "1", loaded.keys["good"].str, "good was persisted")
	assert.NotContains(t, loaded.keys, huge)
	assert.NotZero(t, store.lastSaveUnix, "and the save was a complete one: there was nothing to leave out")

	// The REPLLOAD that carries the entries itself (as the tests drive it) does the same.
	store2 := NewDatastore()
	cmdChan2 := make(chan CkvCommand)
	go stateProcessor(cmdChan2, store2, dbName, 1)
	defer close(cmdChan2)
	cmdChan2 <- CkvCommand{Op: "REPLLOAD", Entries: map[string][]byte{"s:good": []byte("1"), "s:" + huge: []byte("x")}, Resp: resp}
	require.Equal(t, okReply, <-resp)
	cmdChan2 <- CkvCommand{Op: "GET", Args: []string{huge}, Resp: resp}
	assert.Equal(t, "$-1\r\n", <-resp, "the replica does not serve a key it was not able to take")
}

/*
 * replication liveness tests
 */
func shortLiveness(t *testing.T, idle time.Duration) {
	t.Helper()
	prev := replIdleTimeout
	replIdleTimeout = idle
	t.Cleanup(func() { replIdleTimeout = prev })
}

// replicaWithStore runs replicateOnce against a fake primary and a real store, so
// the snapshot it is sent is actually loaded and the link comes up. On cleanup the
// replica is stopped and waited for before the timing variables are restored.
func replicaWithStore(t *testing.T, name string, script func(conn net.Conn, rr *respReader)) (rc *replicationController, done <-chan struct{}) {
	t.Helper()
	host, port := fakePrimary(t, script)
	store := NewDatastore()
	store.syncInterval = 0
	cmdChan := make(chan CkvCommand)
	go stateProcessor(cmdChan, store, name, 1<<30)
	t.Cleanup(func() { close(cmdChan) })

	rc = &replicationController{}
	ctx, cancel := context.WithCancel(context.Background())
	d := make(chan struct{})
	go func() {
		defer close(d)
		replicateOnce(ctx, net.JoinHostPort(host, port), cmdChan, rc)
	}()
	t.Cleanup(func() {
		cancel()
		<-d
	})
	return rc, d
}

func waitReturned(t *testing.T, done <-chan struct{}, within time.Duration, msg string) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(within):
		t.Fatal(msg)
	}
}

// The failure the link had no defence against: a primary that is gone without a
// reset delivers nothing, and the replica waited for the next write for ever,
// reporting the link up and serving a frozen dataset.
func TestReplicaDropsAPrimaryThatSendsHeartbeatsAndThenGoesSilent(t *testing.T) {
	shortLiveness(t, 200*time.Millisecond)
	rc, done := replicaWithStore(t, "liveness-silent", func(conn net.Conn, rr *respReader) {
		_, _ = rr.ReadCommand() // SYNC
		_, _ = conn.Write([]byte(bulkString("{}")))
		_, _ = conn.Write([]byte(encodeCommand(replPingOp)))
		time.Sleep(5 * time.Second) // alive as far as TCP can tell, and mute
	})

	require.Eventually(t, rc.linkUp.Load, 2*time.Second, 10*time.Millisecond, "the link comes up with the snapshot")
	waitReturned(t, done, 2*time.Second, "a primary that fell silent after heartbeating was never given up on")
	assert.False(t, rc.linkUp.Load(), "and the link no longer claims to be up")
}

func TestHeartbeatsKeepTheLinkOpenThroughQuietPeriods(t *testing.T) {
	shortLiveness(t, 250*time.Millisecond)
	rc, done := replicaWithStore(t, "liveness-beating", func(conn net.Conn, rr *respReader) {
		_, _ = rr.ReadCommand()
		_, _ = conn.Write([]byte(bulkString("{}")))
		for range 12 { // 600 ms, over twice the idle timeout, with no writes
			_, _ = conn.Write([]byte(encodeCommand(replPingOp)))
			time.Sleep(50 * time.Millisecond)
		}
		time.Sleep(5 * time.Second)
	})

	require.Eventually(t, rc.linkUp.Load, 2*time.Second, 10*time.Millisecond)
	select {
	case <-done:
		t.Fatal("a link that is being kept alive was dropped")
	case <-time.After(500 * time.Millisecond):
	}
	assert.True(t, rc.linkUp.Load())
}

// A primary that predates heartbeats never sends one; for it, silence is what an
// idle link looks like and must not cost a resync every few seconds.
func TestAPrimaryThatNeverHeartbeatsIsNotTimedOut(t *testing.T) {
	shortLiveness(t, 100*time.Millisecond)
	rc, done := replicaWithStore(t, "liveness-legacy", func(conn net.Conn, rr *respReader) {
		_, _ = rr.ReadCommand()
		_, _ = conn.Write([]byte(bulkString("{}")))
		time.Sleep(5 * time.Second)
	})

	require.Eventually(t, rc.linkUp.Load, 2*time.Second, 10*time.Millisecond)
	select {
	case <-done:
		t.Fatal("an old primary's quiet link was dropped")
	case <-time.After(600 * time.Millisecond):
	}
}

// A command that starts to arrive and never finishes was not noticed at all
// after the snapshot: the stream reader had no deadline to apply.
func TestReplicaDropsAStreamedCommandThatNeverFinishes(t *testing.T) {
	shortStall(t, 150*time.Millisecond)
	rc, done := replicaWithStore(t, "liveness-midcommand", func(conn net.Conn, rr *respReader) {
		_, _ = rr.ReadCommand()
		_, _ = conn.Write([]byte(bulkString("{}")))
		_, _ = conn.Write([]byte("*3\r\n$3\r\nSET\r\n$1\r\nk\r\n$100\r\nabc")) // 3 of 100 bytes
		time.Sleep(5 * time.Second)
	})

	waitReturned(t, done, 2*time.Second, "a half-delivered command held the link for ever")
	assert.False(t, rc.linkUp.Load())
}

// The stall timeout is satisfied by any byte, so a primary sending one every few
// seconds kept a replica in resync for as long as it liked.
func TestReplicaGivesUpOnASnapshotThatTricklesIn(t *testing.T) {
	prevBase, prevRate := replSyncBase, replSyncMinRate
	replSyncBase, replSyncMinRate = 400*time.Millisecond, 1<<40
	t.Cleanup(func() { replSyncBase, replSyncMinRate = prevBase, prevRate })
	shortStall(t, 5*time.Second) // far longer than the gap between bytes below

	host, port := fakePrimary(t, func(conn net.Conn, rr *respReader) {
		_, _ = rr.ReadCommand()
		_, _ = conn.Write([]byte("$1000\r\n"))
		for range 200 {
			if _, err := conn.Write([]byte("x")); err != nil {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
	})
	rc := &replicationController{}
	done := runReplicateOnce(t, host, port, rc, make(chan CkvCommand))
	waitReturned(t, done, 3*time.Second, "a trickling snapshot held the replica in resync")
	assert.False(t, rc.synced.Load())
}

func TestSyncDeadlineScalesWithTheSnapshotLimit(t *testing.T) {
	prevBase, prevRate := replSyncBase, replSyncMinRate
	replSyncBase, replSyncMinRate = 60*time.Second, 1<<20
	t.Cleanup(func() { replSyncBase, replSyncMinRate = prevBase, prevRate })

	assert.Equal(t, 60*time.Second, syncDeadline(0))
	assert.Equal(t, 60*time.Second+100*time.Second, syncDeadline(100<<20), "100 MiB at 1 MiB/s")
	assert.Greater(t, syncDeadline(1<<30), syncDeadline(1<<20))
}

// --replica-max-snapshot took anything up to MaxInt64, and at 1<<60 the deadline came out negative and the load
// budget zero: every sync refused or timed out at once.
func TestAHugeReplicaMaxSnapshotDoesNotWrapTheDeadlineOrTheLoadBudget(t *testing.T) {
	for _, limit := range []int64{1 << 50, 1 << 60, math.MaxInt64 / 16, math.MaxInt64} {
		assert.Greater(t, syncDeadline(limit), replSyncBase, "limit %d: a deadline that has not passed already", limit)
		assert.GreaterOrEqual(t, syncDeadline(limit), syncDeadline(maxReplicaSnapshotLimit), "limit %d", limit)

		rc := &replicationController{maxSnapshot: limit}
		assert.Equal(t, maxReplicaSnapshotLimit, rc.snapshotLimit(), "limit %d", limit)
		assert.Equal(t, maxReplicaSnapshotLimit*snapshotHeapFactor, rc.loadBudget(), "limit %d", limit)
	}
	assert.Equal(t, replSyncBase, syncDeadline(-5), "and a negative one is not a deadline in the past")

	prevRate := replSyncMinRate
	replSyncMinRate = 1
	t.Cleanup(func() { replSyncMinRate = prevRate })
	assert.Greater(t, syncDeadline(maxReplicaSnapshotLimit), replSyncBase, "a slow rate does not wrap it either")

	rc := &replicationController{maxSnapshot: 512 << 20}
	assert.Equal(t, int64(512<<20), rc.snapshotLimit(), "a limit within the bound is untouched")
	assert.Equal(t, int64(512<<20)*snapshotHeapFactor, rc.loadBudget())
}

// The primary's half: heartbeats go out with the snapshot and then at the
// interval, down a link that has no writes to carry.
func TestPrimarySendsHeartbeatsDownAnIdleReplicaLink(t *testing.T) {
	prev := replHeartbeatEvery
	replHeartbeatEvery = 60 * time.Millisecond
	t.Cleanup(func() { replHeartbeatEvery = prev })

	store := NewDatastore()
	store.syncInterval = 0
	cmdChan := make(chan CkvCommand)
	go stateProcessor(cmdChan, store, "liveness-primary-side", 1<<30)
	t.Cleanup(func() { close(cmdChan) })

	serverConn, clientConn := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		handleConnection(serverConn, cmdChan, "", nil, newClientRegistry(), func() {}, nil)
	}()
	t.Cleanup(func() {
		_ = clientConn.Close()
		<-done
	})
	require.NoError(t, clientConn.SetDeadline(time.Now().Add(5*time.Second)))
	_, err := clientConn.Write([]byte("SYNC\r\n"))
	require.NoError(t, err)

	br := bufio.NewReader(clientConn)
	readReply(t, br) // the snapshot
	rr := &respReader{r: br}
	start := time.Now()
	for i := range 3 {
		args, err := rr.ReadCommand()
		require.NoError(t, err)
		assert.Equal(t, []string{replPingOp}, args, "heartbeat %d", i)
	}
	assert.GreaterOrEqual(t, time.Since(start), 100*time.Millisecond, "after the first, they come at the interval and not in a burst")
}

// A primary that sends a snapshot and drops the link, again and again, was retried every 2 s: a full
// decode and a stop-the-world load each time, and this node's own replicas synced afresh.
func TestALinkThatDropsSoonAfterItsSnapshotIsRetriedMoreAndMoreSlowly(t *testing.T) {
	now := time.Now()
	up := now.Add(-time.Second).UnixNano() // came up a second ago
	flaps := 0

	var waits []time.Duration
	for range 7 {
		waits = append(waits, replicaRetryWait(up, now, &flaps))
	}
	assert.Equal(t, []time.Duration{2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second,
		replicaRefusedBackoff, replicaRefusedBackoff, replicaRefusedBackoff}, waits)

	assert.Equal(t, replicaRetryBackoff, replicaRetryWait(now.Add(-time.Minute).UnixNano(), now, &flaps), "a link that lasted starts the count again")
	assert.Zero(t, flaps)
	assert.Equal(t, 2*time.Second, replicaRetryWait(up, now, &flaps))

	assert.Equal(t, replicaRetryBackoff, replicaRetryWait(0, now, &flaps), "one that never came up is not a flap")
	assert.Equal(t, 1, flaps, "and does not count as one")
}

func TestTheReplicaClientRecordsWhenALinkCameUp(t *testing.T) {
	shortLiveness(t, time.Second)
	rc, done := replicaWithStore(t, "link-up-at", func(conn net.Conn, rr *respReader) {
		_, _ = rr.ReadCommand()
		_, _ = conn.Write([]byte(bulkString("{}")))
	})
	waitReturned(t, done, 3*time.Second, "a primary that closed the link was not given up on")
	assert.NotZero(t, rc.linkUpAt.Load(), "the snapshot was loaded, so the link did come up")
}

func TestTheReplicaClientWaitsLongerAfterEachLinkThatDroppedAtOnce(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = lis.Close() })
	go func() { // a primary that sends a snapshot and hangs up, for every connection
		for {
			conn, err := lis.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func(conn net.Conn) {
					assert.NoError(t, conn.Close())
				}(conn)
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				_, _ = newRespReader(conn).ReadCommand()
				_, _ = conn.Write([]byte(bulkString("{}")))
			}()
		}
	}()
	store := NewDatastore()
	store.syncInterval = 0
	cmdChan := make(chan CkvCommand)
	go stateProcessor(cmdChan, store, "flap-waits", 1<<30)
	t.Cleanup(func() { close(cmdChan) })

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var waits []time.Duration
	prev := replicaSleep
	replicaSleep = func(_ context.Context, d time.Duration) bool {
		waits = append(waits, d)
		if len(waits) == 3 {
			cancel()
			return false
		}
		return true
	}
	t.Cleanup(func() { replicaSleep = prev })

	host, port, _ := net.SplitHostPort(lis.Addr().String())
	runReplicationClient(ctx, host, port, cmdChan, &replicationController{})

	assert.Equal(t, []time.Duration{2 * time.Second, 4 * time.Second, 8 * time.Second}, waits)
}

/*
 * REPLICAOF self tests
 */
func TestTargetsSelf(t *testing.T) {
	for _, tc := range []struct {
		name                          string
		host, port, localHost, localP string
		want                          bool
	}{
		{"same literal address", "10.0.0.5", "6379", "10.0.0.5", "6379", true},
		{"loopback to a loopback listener", "127.0.0.1", "6379", "127.0.0.1", "6379", true},
		{"localhost name", "localhost", "6379", "127.0.0.1", "6379", true},
		{"ipv6 loopback", "::1", "6379", "127.0.0.1", "6379", true},
		{"loopback while reached on a LAN address", "127.0.0.1", "6379", "10.0.0.5", "6379", true},
		{"unspecified address", "0.0.0.0", "6379", "10.0.0.5", "6379", true},
		{"a different port is another server", "127.0.0.1", "6380", "127.0.0.1", "6379", false},
		{"a different host on the same port", "10.0.0.6", "6379", "10.0.0.5", "6379", false},
		{"an unresolvable name is left to fail at connect time", "no-such-host.invalid", "6379", "10.0.0.5", "6379", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, targetsSelf(tc.host, tc.port, tc.localHost, tc.localP))
		})
	}

	t.Run("a wildcard listener matches the machine's own addresses", func(t *testing.T) {
		addrs, err := net.InterfaceAddrs()
		require.NoError(t, err)
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && !n.IP.IsLoopback() && n.IP.To4() != nil {
				assert.True(t, targetsSelf(n.IP.String(), "6379", "0.0.0.0", "6379"))
				assert.True(t, targetsSelf(n.IP.String(), "6379", "", "6379"))
				return
			}
		}
		t.Skip("no non-loopback IPv4 address on this machine")
	})
}

func TestRejectReplicaOfSelf(t *testing.T) {
	local := &net.TCPAddr{IP: net.ParseIP("10.0.0.5"), Port: 6379}

	assert.ErrorIs(t, rejectReplicaOfSelf([]string{"10.0.0.5", "6379"}, local), errReplicaOfSelf)
	assert.ErrorIs(t, rejectReplicaOfSelf([]string{"127.0.0.1", "6379"}, local), errReplicaOfSelf)
	assert.NoError(t, rejectReplicaOfSelf([]string{"10.0.0.6", "6379"}, local))
	assert.NoError(t, rejectReplicaOfSelf([]string{"NO", "ONE"}, local), "REPLICAOF NO ONE is how a replica stops replicating")
	assert.NoError(t, rejectReplicaOfSelf([]string{"no", "one"}, local))
	assert.NoError(t, rejectReplicaOfSelf([]string{"10.0.0.5"}, local), "malformed arguments are handleReplicaOf's to report")
	assert.NoError(t, rejectReplicaOfSelf([]string{"10.0.0.5", "6379"}, nil))
}

// TestReplicaOfItselfIsRefusedOverTheWire is the end-to-end form, over a real
// TCP connection (a pipe has no host:port): the server must answer an error and
// stay a primary, not start replicating from itself.
func TestReplicaOfItselfIsRefusedOverTheWire(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = lis.Close() })

	repl := &replicationController{}
	forwarded := make(chan CkvCommand, 4)
	go func() {
		conn, err := lis.Accept()
		if err != nil {
			return
		}
		handleConnection(conn, forwarded, "", nil, newClientRegistry(), func() {}, repl)
	}()

	client, err := net.Dial("tcp", lis.Addr().String())
	require.NoError(t, err)
	defer func(client net.Conn) {
		assert.NoError(t, client.Close())
	}(client)
	require.NoError(t, client.SetDeadline(time.Now().Add(5*time.Second)))
	reader := bufio.NewReader(client)

	_, port, err := net.SplitHostPort(lis.Addr().String())
	require.NoError(t, err)
	_, err = client.Write([]byte("REPLICAOF localhost " + port + "\r\n"))
	require.NoError(t, err)
	reply, err := reader.ReadString('\n')
	require.NoError(t, err)

	assert.Contains(t, reply, "REPLICAOF target is this server itself")
	assert.False(t, repl.IsReplicating())
	assert.Empty(t, forwarded)
}

/*
 * replication fixes tests
 */
// processor starts a stateProcessor for store and returns its channel.
func processor(t *testing.T, store *Datastore) chan CkvCommand {
	t.Helper()
	cmdChan := make(chan CkvCommand)
	// Never closed: connections served from it send their REPLDETACH when they
	// end, possibly after the test has, and a send on a closed channel panics.
	go stateProcessor(cmdChan, store, "unused-db-for-replication-fixes", 1<<30)
	return cmdChan
}

func replSync(cmdChan chan CkvCommand, principal string) replicaSyncResult {
	resp := make(chan replicaSyncResult, 1)
	cmdChan <- CkvCommand{Op: "REPLSYNC", ReplicaResp: resp, Principal: principal}
	return <-resp
}

func run(cmdChan chan CkvCommand, op string, args ...string) string {
	resp := make(chan string, 1)
	cmdChan <- CkvCommand{Op: op, Args: args, Resp: resp}
	return <-resp
}

// --- one user cannot starve the replicas ---------------------------

func TestOnePrincipalCannotHoldAllTheReplicaSlots(t *testing.T) {
	store := NewDatastore()
	store.syncInterval, store.principalSyncInterval = 0, 0
	cmdChan := processor(t, store)

	for i := 0; i < maxReplicasPerPrincipal; i++ {
		require.Empty(t, replSync(cmdChan, "user:eve").err, "sync %d", i)
	}
	assert.Equal(t, errTooManyReplicas, replSync(cmdChan, "user:eve").err, "a fifth for the same principal is refused")
	assert.Empty(t, replSync(cmdChan, "user:replicator").err, "while another principal's slot is still free")
}

func TestRefusedSyncsDoNotKeepTheGlobalCooldownRunning(t *testing.T) {
	store := NewDatastore()
	store.syncInterval = 80 * time.Millisecond
	store.principalSyncInterval = time.Minute
	cmdChan := processor(t, store)

	require.Empty(t, replSync(cmdChan, "user:eve").err)
	start := time.Now()
	// The attacker keeps asking. Before, every accepted SYNC re-armed the
	// shared cooldown and the real replica (retrying every 2 s) never got a turn.
	for time.Since(start) < 150*time.Millisecond {
		assert.Equal(t, errSyncTooSoon, replSync(cmdChan, "user:eve").err)
		time.Sleep(10 * time.Millisecond)
	}
	assert.Empty(t, replSync(cmdChan, "user:replicator").err, "the real replica gets in once the one cooldown has run")
}

func TestPrincipalCooldownIsForgottenWhenItNoLongerLimitsAnyone(t *testing.T) {
	store := NewDatastore()
	store.syncInterval = 0
	store.principalSyncInterval = 20 * time.Millisecond
	cmdChan := processor(t, store)
	require.Empty(t, replSync(cmdChan, "ip:1.1.1.1").err)
	time.Sleep(40 * time.Millisecond)
	require.Empty(t, replSync(cmdChan, "ip:2.2.2.2").err)
	run(cmdChan, "PING")
	assert.NotContains(t, store.principalNextSync, "ip:1.1.1.1", "the map must not grow with every address that ever asked")
}

func TestReplPrincipalIsTheUserOrThePeerAddress(t *testing.T) {
	client, server := net.Pipe()
	defer func(client net.Conn) {
		assert.NoError(t, client.Close())
	}(client)
	defer func(server net.Conn) {
		assert.NoError(t, server.Close())
	}(server)
	assert.True(t, strings.HasPrefix(replPrincipal(&connState{}, nil, server), "peer:"), "a pipe has no host:port")

	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func(l net.Listener) {
		assert.NoError(t, l.Close())
	}(l)
	go func() {
		c, _ := net.Dial("tcp", l.Addr().String())
		time.Sleep(time.Second)
		assert.NoError(t, c.Close())
	}()
	conn, err := l.Accept()
	require.NoError(t, err)
	defer func(conn net.Conn) {
		assert.NoError(t, conn.Close())
	}(conn)
	assert.Equal(t, "ip:127.0.0.1", replPrincipal(&connState{}, nil, conn))
	assert.Equal(t, "user:monitor", replPrincipal(&connState{username: "monitor"}, &aclConfig{}, conn))
}

// --- a big snapshot no longer costs the replica its place --------

func TestBacklogKeepsEverythingStreamedWhileTheSnapshotIsBeingSent(t *testing.T) {
	b := newReplicaBacklog(replicaBacklogLimit)

	const n = 20000 // far more than the old channel held
	for i := 0; i < n; i++ {
		require.True(t, b.push(replicatedCmd{Op: "SET", Args: []string{strconv.Itoa(i), "v"}}), "the store would have dropped this replica at %d", i)
	}
	b.close()
	cmds, overflow, done := b.take()
	assert.False(t, overflow)
	assert.True(t, done)
	require.Len(t, cmds, n)
	assert.Equal(t, "0", cmds[0].Args[0])
	assert.Equal(t, strconv.Itoa(n-1), cmds[n-1].Args[0], "in order")
}

func TestBacklogOverflowStopsRetainingAndReports(t *testing.T) {
	b := newReplicaBacklog(1000)
	pushed := 0
	for i := 0; i < 100; i++ {
		if b.push(replicatedCmd{Op: "SET", Args: []string{"k", strings.Repeat("v", 100)}}) {
			pushed++
		}
	}
	assert.Less(t, pushed, 100, "past the limit the store is told to disconnect the replica")
	assert.False(t, b.push(replicatedCmd{Op: "SET", Args: []string{"k", "v"}}), "and stays told")
	b.mu.Lock()
	defer b.mu.Unlock()
	assert.True(t, b.overflow)
	assert.Empty(t, b.cmds, "past the limit nothing more is kept")
}

// The scenario in the review: a dataset too big to be sent before more than
// 1024 writes have happened. The replica connected, was not read from for a
// while, and must still receive every write.
func TestReplicaSurvivesWritesWhileItsSnapshotIsStillBeingSent(t *testing.T) {
	store := NewDatastore()
	store.syncInterval, store.principalSyncInterval = 0, 0
	cmdChan := processor(t, store)
	big := strings.Repeat("x", 500)
	for i := 0; i < 30000; i++ { // ~15 MB: more than the socket buffers hold
		store.keys["key"+strconv.Itoa(i)] = &value{kind: typeString, str: big}
	}

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = lis.Close() })
	go serveCacheStore("plain-text", lis, cmdChan, "", nil, newClientRegistry(), time.Second, func() {}, nil)

	conn, err := net.Dial("tcp", lis.Addr().String())
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	_, err = conn.Write([]byte(encodeCommand("SYNC")))
	require.NoError(t, err)
	time.Sleep(200 * time.Millisecond) // the replica is not reading yet; its snapshot is stuck in the socket

	const writes = 5000 // the store's channel for a replica holds 1024
	for i := 0; i < writes; i++ {
		require.Equal(t, okReply, run(cmdChan, "SET", "during"+strconv.Itoa(i), "v"))
	}

	reader := bufio.NewReader(conn)
	payload, err := readSnapshotPayload(reader, 1<<30)
	require.NoError(t, err)
	assert.Greater(t, len(payload), 10<<20)
	stream := newRespReader(reader)
	for i := 0; i < writes; i++ {
		args, err := stream.ReadCommand()
		require.NoError(t, err, "the link was dropped after %d writes", i)
		if len(args) == 1 && args[0] == replPingOp {
			i-- // a heartbeat, not one of the writes
			continue
		}
		require.Equal(t, []string{"SET", "during" + strconv.Itoa(i), "v"}, args)
	}
}

// --- a hostile primary cannot turn a few bytes into gigabytes ----

func TestDecodeSnapshotStopsAtTheHeapBudget(t *testing.T) {
	var b strings.Builder
	b.WriteString("{")
	for i := 0; i < 200000; i++ { // 14 bytes an entry on the wire, ~300 in memory
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(`"s:` + strconv.Itoa(i) + `":""`)
	}
	b.WriteString("}")

	_, err := decodeSnapshot([]byte(b.String()), 10<<20)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "in memory")

	entries, err := decodeSnapshot([]byte(b.String()), 1<<30)
	require.NoError(t, err)
	assert.Len(t, entries, 200000)
}

func TestDecodeSnapshotRejectsMalformedInput(t *testing.T) {
	for _, bad := range []string{``, `"x"`, `{"s:a":"aGk="`, `{"s:a":"aGk="} extra`, `{"s:a":5}`, `{5:"x"}`,
		`[["czph"]]`, `[["czph","aGk=","eA=="]]`, `["czph"]`, `[["czph","aGk="]`, `[[5,"aGk="]]`} {
		_, err := decodeSnapshot([]byte(bad), 1<<20)
		assert.Error(t, err, "%q", bad)
	}
	entries, err := decodeSnapshot([]byte(`{"s:a":"aGk=","h:b":null}`), 1<<20)
	require.NoError(t, err)
	assert.Equal(t, []byte("hi"), entries["s:a"], "the object form of a primary from before the pairs is still read")
	assert.Contains(t, entries, "h:b")
}

// --- a snapshot carries binary keys intact ---------------------

func TestSyncSnapshotKeepsKeysThatAreNotUTF8(t *testing.T) {
	addr, cmdChan, _ := startCacheStoreWithRealBackend(t)
	// As JSON object keys both became "bin�\x01": the replica got one key of two.
	require.Equal(t, okReply, run(cmdChan, "SET", "bin\xff\x01", "one"))
	require.Equal(t, okReply, run(cmdChan, "SET", "bin\xfe\x01", "two"))

	conn, err := net.Dial("tcp", addr)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
	_, err = conn.Write([]byte(encodeCommand("SYNC")))
	require.NoError(t, err)
	payload, err := readSnapshotPayload(bufio.NewReader(conn), 1<<20)
	require.NoError(t, err)

	entries, err := decodeSnapshot(payload, 1<<20)
	require.NoError(t, err)
	// Assigned one by one rather than written as a map literal: both keys differ only in an
	// invalid UTF-8 byte, and some tools read them as the same key and flag a duplicate.
	want := map[string][]byte{}
	want[stringPrefix+"bin\xff\x01"] = []byte("one")
	want[stringPrefix+"bin\xfe\x01"] = []byte("two")
	assert.Equal(t, want, entries)
}

func TestReplLoadIsRefusedWhenTheSnapshotDoesNotFitMaxmemory(t *testing.T) {
	store := NewDatastore()
	setCommand(store, []string{"mine", "v"})
	store.maxMemory = 10 << 10
	cmdChan := processor(t, store)

	entries := map[string][]byte{}
	for i := 0; i < 1000; i++ {
		entries[stringPrefix+"k"+strconv.Itoa(i)] = []byte("value")
	}
	reply := make(chan string, 1)
	cmdChan <- CkvCommand{Op: "REPLLOAD", Entries: entries, Resp: reply}
	assert.Contains(t, <-reply, "more than --maxmemory")
	assert.Equal(t, bulkString("v"), run(cmdChan, "GET", "mine"), "the replica keeps what it had")
	assert.Equal(t, nilBulk, run(cmdChan, "GET", "k1"))
}

func TestReplLoadSurvivesAPanicAndLeavesTheStoreAlone(t *testing.T) {
	store := NewDatastore()
	setCommand(store, []string{"mine", "v"})
	store.markStale(stringPrefix + "old")
	cmdChan := processor(t, store)

	reply := make(chan string, 1)
	cmdChan <- CkvCommand{Op: "REPLLOAD", Keys: map[string]*value{"bad": nil}, Resp: reply}
	assert.Equal(t, errInternal, <-reply)

	assert.Equal(t, bulkString("v"), run(cmdChan, "GET", "mine"), "the command loop is still running, and the data untouched")
	assert.NotContains(t, store.stale, stringPrefix+"mine", "nothing may be marked for deletion from disk by a load that did not happen")
}

func TestReplicaClientRefusesASnapshotOverItsBudgetWithoutLoadingIt(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = lis.Close() })
	var body strings.Builder
	body.WriteString("{")
	for i := 0; i < 5000; i++ {
		if i > 0 {
			body.WriteString(",")
		}
		body.WriteString(`"s:` + strconv.Itoa(i) + `":""`)
	}
	body.WriteString("}")
	go func() {
		conn, err := lis.Accept()
		if err != nil {
			return
		}
		defer func(conn net.Conn) {
			assert.NoError(t, conn.Close())
		}(conn)
		_, _ = bufio.NewReader(conn).ReadString('\n')
		time.Sleep(50 * time.Millisecond)
		_, _ = conn.Write([]byte(bulkString(body.String())))
		time.Sleep(200 * time.Millisecond)
	}()

	loads := make(chan CkvCommand, 1)
	cmdChan := make(chan CkvCommand)
	go func() {
		for c := range cmdChan {
			if c.Op == "REPLLOAD" {
				loads <- c
			}
		}
	}()
	t.Cleanup(func() { close(cmdChan) })

	rc := &replicationController{maxMemory: 256 << 10} // 5000 keys need ~1.5 MB
	retry := replicateOnce(t.Context(), lis.Addr().String(), cmdChan, rc)
	assert.Equal(t, replicaRefusedBackoff, retry, "and it waits long before asking the primary for the same snapshot again")
	select {
	case <-loads:
		t.Fatal("an oversize snapshot must not reach the writer")
	default:
	}
	assert.False(t, rc.linkUp.Load())
}

// --- a replica applies what its primary sends ------------------------

func TestReplicatedWritesAreAppliedOverTheReplicasBudget(t *testing.T) {
	store := NewDatastore()
	store.maxMemory = 16 << 10 // the 10 writes below are over it, and under the hard ceiling (2x)
	store.evictionPolicy = "allkeys-random"
	cmdChan := processor(t, store)

	big := strings.Repeat("v", 2000)
	for i := 0; i < 10; i++ {
		resp := make(chan string, 1)
		cmdChan <- CkvCommand{Op: "SET", Args: []string{"k" + strconv.Itoa(i), big}, Replicated: true, Resp: resp}
		assert.Equal(t, okReply, <-resp, "a write from the primary must never be refused with OOM")
	}
	assert.Equal(t, 10, len(store.keys), "and the replica must not evict on its own account: the primary evicts, and says so with DELs")
	assert.Greater(t, store.memUsed, store.maxMemory)

	run(cmdChan, "CONFIG", "SET", "maxmemory-policy", "noeviction")
	assert.Equal(t, errOOM, run(cmdChan, "SET", "client", big), "a client's own write is still held to the budget")
}

func TestAReplicaDoesNotEvictEvenForNonReplicatedCommands(t *testing.T) {
	store := NewDatastore()
	store.maxMemory = 16 << 10 // the 10 writes below are over it, and under the hard ceiling (2x)
	store.evictionPolicy = "allkeys-random"
	store.isReplica = func() bool { return true }
	cmdChan := processor(t, store)
	for i := 0; i < 10; i++ {
		resp := make(chan string, 1)
		cmdChan <- CkvCommand{Op: "SET", Args: []string{"k" + strconv.Itoa(i), strings.Repeat("v", 2000)}, Replicated: true, Resp: resp}
		<-resp
	}
	run(cmdChan, "PING")
	run(cmdChan, "EXISTS", "k1") // a read after the fact must not trigger eviction either
	assert.Equal(t, 10, len(store.keys))
}

// --- loops cannot be formed or sustained -----------------------------

func TestSyncFromSelfOrAnUpstreamNodeIsRefused(t *testing.T) {
	rc := &replicationController{id: "node-b"}
	rc.setUpstreamChain([]string{"node-a", "node-root"})

	assert.ErrorIs(t, rc.checkSyncSender("node-b"), errReplicaOfSelf, "a node cannot replicate from itself, whatever address it dials")
	assert.ErrorIs(t, rc.checkSyncSender("node-a"), errReplicationLoopErr, "nor from something it replicates from")
	assert.ErrorIs(t, rc.checkSyncSender("node-root"), errReplicationLoopErr, "however far up")
	assert.NoError(t, rc.checkSyncSender("node-c"))
	assert.NoError(t, rc.checkSyncSender(""), "a replica that sends no id is not checked")
	assert.NoError(t, (*replicationController)(nil).checkSyncSender("x"))
}

type node struct {
	store   *Datastore
	cmdChan chan CkvCommand
	rc      *replicationController
	addr    string
}

func startNode(t *testing.T, id string) *node {
	t.Helper()
	store := NewDatastore()
	store.syncInterval, store.principalSyncInterval = 0, 0
	rc := &replicationController{id: id}
	store.selfOrigin, store.isReplica = id, rc.IsReplicating
	cmdChan := processor(t, store)
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = lis.Close() })
	go serveCacheStore("plain-text", lis, cmdChan, "", nil, newClientRegistry(), time.Second, func() {}, rc)
	t.Cleanup(rc.StopReplication)
	return &node{store: store, cmdChan: cmdChan, rc: rc, addr: lis.Addr().String()}
}

func (n *node) replicate(t *testing.T, from *node) {
	t.Helper()
	host, port, _ := net.SplitHostPort(from.addr)
	n.rc.StartReplicaOf(host, port, n.cmdChan)
}

func TestReplicaLearnsItsChainFromItsPrimary(t *testing.T) {
	a, b, c := startNode(t, "node-a"), startNode(t, "node-b"), startNode(t, "node-c")
	b.replicate(t, a)
	require.Eventually(t, func() bool { return b.rc.synced.Load() && len(b.rc.downstreamChain()) == 2 }, 3*time.Second, 20*time.Millisecond)
	assert.Equal(t, []string{"node-b", "node-a"}, b.rc.downstreamChain())

	c.replicate(t, b)
	require.Eventually(t, func() bool { return len(c.rc.downstreamChain()) == 3 }, 3*time.Second, 20*time.Millisecond)
	assert.Equal(t, []string{"node-c", "node-b", "node-a"}, c.rc.downstreamChain())
}

func TestReplicationLoopIsNotFormed(t *testing.T) {
	a, b := startNode(t, "node-a"), startNode(t, "node-b")
	b.replicate(t, a)
	require.Eventually(t, func() bool { return b.rc.synced.Load() && len(b.rc.downstreamChain()) == 2 }, 3*time.Second, 20*time.Millisecond)

	// Now A is told to replicate from B, its own replica.
	host, port, _ := net.SplitHostPort(b.addr)
	retry := replicateOnce(t.Context(), net.JoinHostPort(host, port), a.cmdChan, a.rc)
	assert.Equal(t, replicaRefusedBackoff, retry, "B must refuse to be synced from by the node it replicates from")
	assert.False(t, a.rc.linkUp.Load())
	assert.False(t, a.rc.synced.Load())
}

func TestNodeCannotReplicateFromItselfByAnyAddress(t *testing.T) {
	a := startNode(t, "node-a")
	// Reached as "localhost" rather than the 127.0.0.1 it listens on, and over a
	// different spelling no listener list could match.
	_, port, _ := net.SplitHostPort(a.addr)
	retry := replicateOnce(t.Context(), net.JoinHostPort("localhost", port), a.cmdChan, a.rc)
	assert.Equal(t, replicaRefusedBackoff, retry)
	assert.False(t, a.rc.synced.Load())
}

func TestReplicatedWritesCarryTheirOriginAndComeBackAsNoOps(t *testing.T) {
	a, b := startNode(t, "node-a"), startNode(t, "node-b")
	// Wire a cycle by hand, below the checks that stop REPLICAOF forming one,
	// to see that the write itself does not circulate for ever.
	ra, rb := replSync(a.cmdChan, ""), replSync(b.cmdChan, "")
	var wg sync.WaitGroup
	bridge := func(from <-chan replicatedCmd, to chan CkvCommand) {
		defer wg.Done()
		for rc := range from {
			to <- CkvCommand{Op: rc.Op, Args: rc.Args, Replicated: true}
		}
	}
	wg.Add(2)
	go bridge(streamOf(ra), b.cmdChan)
	go bridge(streamOf(rb), a.cmdChan)

	assert.Equal(t, integer(1), run(a.cmdChan, "INCR", "counter"))
	time.Sleep(300 * time.Millisecond)
	assert.Equal(t, bulkString("1"), run(a.cmdChan, "GET", "counter"), "INCR ran away round the loop")
	assert.Equal(t, bulkString("1"), run(b.cmdChan, "GET", "counter"))
	run(a.cmdChan, "PING")
	assert.GreaterOrEqual(t, a.store.loopsDropped, int64(1), "A must have recognised its own write coming back")

	a.cmdChan <- CkvCommand{Op: "REPLDETACH", ReplicaID: ra.id}
	b.cmdChan <- CkvCommand{Op: "REPLDETACH", ReplicaID: rb.id}
	wg.Wait()
}

func TestOriginIsAnnouncedOnlyWhenItChanges(t *testing.T) {
	a := startNode(t, "node-a")
	r := replSync(a.cmdChan, "")
	run(a.cmdChan, "SET", "k1", "1")
	run(a.cmdChan, "SET", "k2", "2")
	got := func() replicatedCmd {
		select {
		case c := <-streamOf(r):
			return c
		case <-time.After(time.Second):
			t.Fatal("nothing streamed")
			return replicatedCmd{}
		}
	}
	assert.Equal(t, replicatedCmd{Op: replOriginOp, Args: []string{"node-a"}}, got())
	assert.Equal(t, "SET", got().Op)
	assert.Equal(t, "SET", got().Op, "no second tag for the same origin")

	// A server with no replication id sends no tags at all.
	plain := processor(t, func() *Datastore { s := NewDatastore(); s.syncInterval = 0; return s }())
	rp := replSync(plain, "")
	run(plain, "SET", "k", "v")
	assert.Equal(t, "SET", (<-streamOf(rp)).Op)
}

func TestLoadingASnapshotDetachesDownstreamReplicas(t *testing.T) {
	a := startNode(t, "node-a")
	r := replSync(a.cmdChan, "")

	reply := make(chan string, 1)
	a.cmdChan <- CkvCommand{Op: "REPLLOAD", Entries: map[string][]byte{stringPrefix + "k": []byte("v")}, Resp: reply}
	require.Equal(t, okReply, <-reply)

	select {
	case _, open := <-streamOf(r):
		assert.False(t, open, "its replicas hold a copy of data that is gone; they must sync again")
	case <-time.After(time.Second):
		t.Fatal("the downstream replica was not detached")
	}
	assert.Empty(t, a.store.replicas)
}

func TestRejectReplicaOfSelfKnowsEveryListener(t *testing.T) {
	plainAndTLS := []string{"127.0.0.1:6379", "127.0.0.1:6380"}
	local := &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 6379}

	assert.ErrorIs(t, rejectReplicaOfSelf([]string{"127.0.0.1", "6380"}, local, plainAndTLS...), errReplicaOfSelf,
		"REPLICAOF to the TLS port, issued on the plain one, is still itself")
	assert.NoError(t, rejectReplicaOfSelf([]string{"127.0.0.1", "6381"}, local, plainAndTLS...))

	lan := []string{"10.0.0.5:6379"}
	assert.NoError(t, rejectReplicaOfSelf([]string{"127.0.0.1", "6379"}, &net.TCPAddr{IP: net.ParseIP("10.0.0.5"), Port: 6379}, lan...),
		"a server that listens only on a LAN address does not answer on loopback")
	assert.ErrorIs(t, rejectReplicaOfSelf([]string{"10.0.0.5", "6379"}, nil, lan...), errReplicaOfSelf)
	assert.ErrorIs(t, rejectReplicaOfSelf([]string{"127.0.0.1", "6379"}, nil, ":6379"), errReplicaOfSelf, "a wildcard listener answers on loopback")
	assert.ErrorIs(t, rejectReplicaOfSelf([]string{"127.0.0.1", "6379"}, nil, "0.0.0.0:6379"), errReplicaOfSelf)
}

// A snapshot the primary announces as bigger than --replica-max-snapshot used to
// be retried at the ordinary 2 s interval, the primary encoding its whole dataset
// each time.
func TestReplicaClientBacksOffAfterAnOversizedSnapshot(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = lis.Close() })
	go func() {
		conn, err := lis.Accept()
		if err != nil {
			return
		}
		defer func(conn net.Conn) {
			assert.NoError(t, conn.Close())
		}(conn)
		_, _ = bufio.NewReader(conn).ReadString('\n')
		_, _ = conn.Write([]byte("$1000000\r\n"))
		time.Sleep(200 * time.Millisecond)
	}()

	cmdChan := make(chan CkvCommand)
	t.Cleanup(func() { close(cmdChan) })
	rc := &replicationController{maxSnapshot: 1 << 10}
	retry := replicateOnce(t.Context(), lis.Addr().String(), cmdChan, rc)
	assert.Equal(t, replicaRefusedBackoff, retry)
}

// --- replicated writes have a hard ceiling -------------------------------

func TestReplicatedWritesStopAtAHardMultipleOfMaxmemory(t *testing.T) {
	store := NewDatastore()
	store.maxMemory = 20_000
	store.evictionPolicy = "noeviction"
	overflowed := make(chan struct{}, 4)
	store.onReplicaOverflow = func() { overflowed <- struct{}{} }
	cmdChan := processor(t, store)

	replicated := func(op string, args ...string) {
		cmdChan <- CkvCommand{Op: op, Args: args, Replicated: true}
	}
	big := strings.Repeat("x", 1000)
	applied := 0
	for i := 0; i < 200 && len(overflowed) == 0; i++ {
		replicated("SET", "k"+strconv.Itoa(i), big)
		if run(cmdChan, "EXISTS", "k"+strconv.Itoa(i)) == integer(1) {
			applied++
		}
	}
	require.Len(t, overflowed, 1, "the ceiling was reached and reported once")
	assert.Greater(t, applied, 20, "writes past --maxmemory itself are still applied: the replica must follow its primary")
	assert.Less(t, applied, 60, "but not without end")

	// From then on the stream is refused whole, including writes that would shrink
	// or not grow anything, so what is held stays one consistent point in the stream.
	replicated("SET", "late", "v")
	replicated("DEL", "k0")
	assert.Equal(t, integer(0), run(cmdChan, "EXISTS", "late"))
	assert.Equal(t, integer(1), run(cmdChan, "EXISTS", "k0"))
	assert.Len(t, overflowed, 1, "reported once, not per write")

	// A full sync is what lets it follow a stream again.
	reply := make(chan string, 1)
	cmdChan <- CkvCommand{Op: "REPLLOAD", Keys: map[string]*value{}, Resp: reply}
	require.Equal(t, okReply, <-reply)
	replicated("SET", "after", "v")
	assert.Equal(t, integer(1), run(cmdChan, "EXISTS", "after"))
}

func TestReplicaOverflowMarksItNotSyncedAndClosesTheLink(t *testing.T) {
	rc := &replicationController{}
	rc.synced.Store(true)
	client, server := net.Pipe()
	defer func(server net.Conn) {
		assert.NoError(t, server.Close())
	}(server)
	rc.setLinkConn(client)

	rc.overflowed()
	assert.False(t, rc.synced.Load(), "a sentinel must not promote a replica that stopped following its primary")
	_, err := client.Write([]byte("x"))
	assert.Error(t, err, "the link is closed, so the client reconnects and syncs afresh")
	var nilRC *replicationController
	nilRC.overflowed()
}

// --- a replica ends up where its primary is, whatever was written ---

// Random writes, in the forms that are rewritten for the replicas (TTL commands with deadlines past
// and ahead, SET options, SETEX, GETEX, RENAME) and those that are not, against a primary and a
// replica over a real replication link; then every key is compared. It found nothing in round 9's
// work that the unit tests had not, and the readers' version of it found the PEXPIREAT hole they did
// not. Deadlines are an hour ahead or long gone, so that no key expires between the two looks.
func TestAReplicaEndsUpWhereItsPrimaryIsAfterRandomWrites(t *testing.T) {
	for seed := int64(1); seed <= 12; seed++ {
		t.Run("seed"+strconv.FormatInt(seed, 10), func(t *testing.T) {
			rng := rand.New(rand.NewPCG(uint64(seed), 99))
			a, b := startNode(t, "fuzz-a-"+strconv.FormatInt(seed, 10)), startNode(t, "fuzz-b-"+strconv.FormatInt(seed, 10))
			b.replicate(t, a)
			require.Eventually(t, func() bool { return b.rc.synced.Load() }, 5*time.Second, 20*time.Millisecond)

			keys := []string{"k0", "k1", "k2", "k3", "h0", "h1", "l0", "s0", "z0", "n0"}
			key := func() string { return keys[rng.IntN(len(keys))] }
			past := strconv.FormatInt(time.Now().Add(-time.Hour).UnixMilli(), 10)
			future := func() string { return strconv.FormatInt(time.Now().Add(time.Hour).UnixMilli(), 10) }
			pick := func(s ...string) string { return s[rng.IntN(len(s))] }
			ops := []func() []string{
				func() []string { return []string{"SET", key(), "v" + strconv.Itoa(rng.IntN(5))} },
				func() []string { return []string{"SET", key(), "v", pick("NX", "XX")} },
				func() []string { return []string{"SET", key(), "v", "EX", "3600"} },
				func() []string { return []string{"SET", key(), "v", "PXAT", past} },
				func() []string { return []string{"SET", key(), "v", "PXAT", future()} },
				func() []string { return []string{"SET", key(), "v", "NX", "PXAT", past} },
				func() []string { return []string{"SET", key(), "v", "KEEPTTL"} },
				func() []string { return []string{"SETEX", key(), "3600", "v"} },
				func() []string { return []string{"PSETEX", key(), "3600000", "v"} },
				func() []string { return []string{"EXPIRE", key(), pick("3600", "-1", "0")} },
				func() []string { return []string{"PEXPIRE", key(), pick("3600000", "-5")} },
				func() []string { return []string{"EXPIREAT", key(), pick("1", "9999999999")} },
				func() []string { return []string{"PEXPIREAT", key(), pick(past, future(), "1")} },
				func() []string { return []string{"PERSIST", key()} },
				func() []string { return []string{"GETEX", key(), "PERSIST"} },
				func() []string { return []string{"GETEX", key(), "PXAT", pick(past, future())} },
				func() []string { return []string{"DEL", key()} },
				func() []string { return []string{"RENAME", key(), key()} },
				func() []string { return []string{"INCR", key()} },
				func() []string { return []string{"APPEND", key(), "x"} },
				func() []string { return []string{"HSET", key(), "f" + strconv.Itoa(rng.IntN(3)), "v"} },
				func() []string { return []string{"HDEL", key(), "f0"} },
				func() []string { return []string{"LPUSH", key(), "a"} },
				func() []string { return []string{"RPOP", key()} },
				func() []string { return []string{"SADD", key(), "m" + strconv.Itoa(rng.IntN(3))} },
				func() []string { return []string{"ZADD", key(), "1", "m" + strconv.Itoa(rng.IntN(3))} },
			}
			for range 600 {
				args := ops[rng.IntN(len(ops))]()
				run(a.cmdChan, args[0], args[1:]...)
			}

			// What each node says about every key, by commands that ask for one thing at a time.
			summary := func(n *node) map[string]string {
				out := map[string]string{}
				for _, k := range keys {
					typ := run(n.cmdChan, "TYPE", k)
					size := ""
					switch typ {
					case "+string\r\n":
						size = run(n.cmdChan, "GET", k)
					case "+hash\r\n":
						size = run(n.cmdChan, "HLEN", k)
					case "+list\r\n":
						size = run(n.cmdChan, "LLEN", k)
					case "+set\r\n":
						size = run(n.cmdChan, "SCARD", k)
					case "+zset\r\n":
						size = run(n.cmdChan, "ZCARD", k)
					}
					ttl := run(n.cmdChan, "PTTL", k)
					class := "ttl"
					switch ttl {
					case ":-1\r\n":
						class = "none"
					case ":-2\r\n":
						class = "gone"
					}
					out[k] = typ + size + class
				}
				return out
			}
			var primary, replica map[string]string
			require.Eventually(t, func() bool {
				primary, replica = summary(a), summary(b)
				return reflect.DeepEqual(primary, replica)
			}, 5*time.Second, 50*time.Millisecond, "the replica differs from its primary:\nprimary %v\nreplica %v", primary, replica)
			assert.Equal(t, run(a.cmdChan, "DBSIZE"), run(b.cmdChan, "DBSIZE"), "no key the primary does not have, hidden or not (a ghost)")
		})
	}
}

// --- the snapshot's encoding costs what snapshotMemoryFactor says ---

// encodeSnapshot makes the bytes json.Marshal of the pairs made, in one buffer of the exact size: for 100
// strings of 1 MiB the json.Marshal version peaked at 589 MiB, 1.96 times what the gate was told.
func TestEncodeSnapshotMakesWhatJSONMarshalOfThePairsMade(t *testing.T) {
	rng := rand.New(rand.NewPCG(7, 8))
	fill := func(b []byte) {
		for i := range b {
			b[i] = byte(rng.Uint32())
		}
	}
	entries := map[string][]byte{
		"s:empty":       {},
		"s:nil":         nil, // json.Marshal says null for it
		"s:bin\xff\x01": {0, 1, 2, 0xff, 0xfe},
		"h:\x00key":     []byte(`{"f":"v"}`),
	}
	for i := 0; i < 200; i++ {
		v := make([]byte, rng.IntN(5000))
		fill(v)
		k := make([]byte, 1+rng.IntN(40))
		fill(k)
		entries["s:"+string(k)] = v
	}

	got, err := encodeSnapshot(entries)
	require.NoError(t, err)
	assert.Equal(t, len(got), cap(got), "the buffer was the exact size: nothing grew, nothing is left over")

	pairs := make([][2][]byte, 0, len(entries))
	for k, v := range entries {
		pairs = append(pairs, [2][]byte{[]byte(k), v})
	}
	want, err := json.Marshal(pairs)
	require.NoError(t, err)
	assert.Equal(t, len(want), len(got), "the same number of bytes")

	asMap := func(b []byte) map[string]string {
		var ps [][2][]byte
		require.NoError(t, json.Unmarshal(b, &ps))
		m := make(map[string]string, len(ps))
		for _, p := range ps {
			m[string(p[0])] = string(p[1])
		}
		return m
	}
	assert.Equal(t, asMap(want), asMap(got), "and the same pairs, in whichever order the map gave them")

	// And a replica reads it.
	decoded, err := decodeSnapshot(got, 1<<30)
	require.NoError(t, err)
	assert.Len(t, decoded, len(entries))
	assert.Equal(t, entries["s:bin\xff\x01"], decoded["s:bin\xff\x01"])

	one, err := encodeSnapshot(map[string][]byte{"s:a": []byte("hi")})
	require.NoError(t, err)
	assert.Equal(t, `[["czph","aGk="]]`, string(one), "byte for byte, where there is no order to differ in")
	none, err := encodeSnapshot(map[string][]byte{})
	require.NoError(t, err)
	assert.Equal(t, `[]`, string(none))
}

func TestEncodeSnapshotAllocatesAboutOneBufferNotSeveralCopiesOfTheData(t *testing.T) {
	const n, size = 40, 1 << 20
	entries := make(map[string][]byte, n)
	for i := 0; i < n; i++ {
		entries["s:"+strconv.Itoa(i)] = []byte(strings.Repeat(string(rune('a'+i%26)), size))
	}
	data := uint64(n * size)
	measure := func(f func()) uint64 {
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		f()
		runtime.ReadMemStats(&after)
		return after.TotalAlloc - before.TotalAlloc
	}

	mine := measure(func() { _, _ = encodeSnapshot(entries) })
	marshal := measure(func() {
		pairs := make([][2][]byte, 0, len(entries))
		for k, v := range entries {
			pairs = append(pairs, [2][]byte{[]byte(k), v})
		}
		_, _ = json.Marshal(pairs)
	})

	t.Logf("40 values of 1 MiB: encodeSnapshot allocated %.2f times the data, json.Marshal %.2f times", float64(mine)/float64(data), float64(marshal)/float64(data))
	assert.Less(t, mine, data*3/2, "one buffer of 4/3 of the data: %d bytes for %d of data", mine, data)
	assert.Less(t, mine*2, marshal, "against several times that for json.Marshal (%d)", marshal)
}

// --- the per-principal replica limit counts an IPv6 peer by its /64 ---

// remoteConn is a net.Conn that says it is from addr.
type remoteConn struct {
	net.Conn
	addr net.Addr
}

func (c remoteConn) RemoteAddr() net.Addr { return c.addr }

func TestReplPrincipalGroupsAnIPv6PeerByItsBlockAndMappedAddressesAsIPv4(t *testing.T) {
	client, server := net.Pipe()
	defer func(client net.Conn) {
		assert.NoError(t, client.Close())
	}(client)
	defer func(server net.Conn) {
		assert.NoError(t, server.Close())
	}(server)
	from := func(ip string) string {
		return replPrincipal(&connState{}, nil, remoteConn{server, &net.TCPAddr{IP: net.ParseIP(ip), Port: 40000}})
	}

	a := from("2001:db8:1:2::1")
	assert.Equal(t, a, from("2001:db8:1:2:ffff:ffff:ffff:ffff"), "every address of one /64 is one principal: a client that owns it had a limit for each")
	assert.NotEqual(t, a, from("2001:db8:1:3::1"), "another /64 is another")
	assert.Equal(t, from("192.0.2.7"), from("::ffff:192.0.2.7"), "a mapped address is its IPv4 one")
	assert.Equal(t, "ip:192.0.2.7", from("192.0.2.7"))
	assert.NotEqual(t, from("192.0.2.7"), from("192.0.2.8"))
	assert.Equal(t, "user:ops", replPrincipal(&connState{username: "ops"}, &aclConfig{}, remoteConn{server, &net.TCPAddr{IP: net.ParseIP("2001:db8::1"), Port: 1}}), "a named user is still its name")
}

// Moved from production code: nothing outside the tests calls it.
// decodeSnapshot parses SYNC's JSON snapshot one entry at a time, counting what
// each will cost once it is a value in the store, and gives up as soon as that
// passes budget. Decoding it whole first would allocate however much a hostile
// primary chose to make of a few bytes per key: {"s:1":"","s:2":"",...} is 14
// bytes an entry on the wire and ~230 once decoded.
//
// The snapshot is encodeSnapshot's array of [key, value] pairs, or, from a
// primary that predates it, an object of key to value (whose keys may have lost
// bytes that were not UTF-8: nothing this side can do about that).
func decodeSnapshot(payload []byte, budget int64) (map[string][]byte, error) {
	return decodeSnapshotCtx(context.Background(), payload, budget)
}
