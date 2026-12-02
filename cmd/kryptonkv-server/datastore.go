package main

import (
	"container/heap"
	"context"
	"errors"
	"fmt"
	"log"
	"maps"
	"math"
	"math/bits"
	"runtime/debug"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/fluxodesign/krypton-v/internal/grpcserver"
)

type valueType uint8

const (
	typeString valueType = iota
	typeHash
	typeSet
	typeList
	typeZSet
)

// String is the reply for the TYPE command and the wording used in collision
// logs.
func (t valueType) String() string {
	switch t {
	case typeString:
		return "string"
	case typeHash:
		return "hash"
	case typeSet:
		return "set"
	case typeList:
		return "list"
	case typeZSet:
		return "zset"
	default:
		return "unknown"
	}
}

// prefix is the persisted-key prefix for this type (see persistence.go)
func (t valueType) prefix() string {
	switch t {
	case typeString:
		return stringPrefix
	case typeHash:
		return hashPrefix
	case typeSet:
		return setPrefix
	case typeList:
		return listPrefix
	case typeZSet:
		return zsetPrefix
	default:
		return ""
	}
}

// value is one entry in the keyspace: a type tag plus exactly one populated
// payload, chosen by that tag. The other payloads are always nil/zero.
type value struct {
	kind valueType
	str  string
	hash map[string]string
	set  map[string]struct{}
	list []string
	zset map[string]float64

	// scan is the log of names SCAN-family commands page through, built when one
	// first needs it for a collection of scanLogMin or more and kept in step by the
	// methods that add and remove names (see scanStep). It is never dropped, only
	// compacted, so a cursor into it stays good for as long as the key does.
	scan *scanLog

	// mapPeak is the most entries hash, set or zset has held, as the delete methods
	// have seen it, so that they can tell when the map has emptied out enough to
	// be worth rebuilding (see shrinkIfSparse). Only a hint: a stale value costs
	// one early or late rebuild.
	mapPeak int

	// listBuf is the array list was last given room in front of by pushFront, and
	// listOff where in it list starts, so that LPUSH can usually fill a free slot
	// instead of copying the list (see pushFront). Both mean something only while
	// list still starts at listBuf[listOff]: listAliased says, and setList lets go
	// of the array once it does not.
	listBuf []string
	listOff int

	// deadHead counts the slots in front of list's first element that head drops
	// have left behind in its backing array (see dropListHead). It is only a hint
	// for when to copy the list out of that array: nothing reads the dead slots,
	// and a command that gives list a new array without resetting it only makes
	// the next head drop copy once, early.
	deadHead int

	// zsorted is zset's members in score order (ties by name), kept so ZRANGE
	// and friends cost their window rather than a sort of the whole set per
	// call. It is built on first use and then kept in step by zsetSet/zsetRemove,
	// or dropped (zsortedOK false) by anything that changes many members at
	// once; never copied to another value. All writes to zset go through those.
	zsorted   []zmember
	zsortedOK bool

	// bytes is the accounted payload size of a hash, set, list or zset (see
	// approxSize), kept up to date by every write so that a write to a big
	// collection costs O(1) to account for rather than a pass over all of it.
	// It is meaningful only while bytesOK; a value built any other way than
	// mutable (loaded from disk, cloned, the result of SUNIONSTORE...) starts
	// with it false and the first size query computes it. All writes to the
	// collection fields go through the methods below, or adjust/invalidate it.
	bytes   int64
	bytesOK bool

	// strbuf is spare capacity behind str for APPEND: str is a view of its first
	// len(str) bytes while the two still alias (see appendStr).
	strbuf []byte
	// strOwned is set while this value is the only holder of the bytes strbuf and
	// str share (ownedBuf made them for SETBIT/SETRANGE, or APPEND did), which is
	// what lets those two edit them in place. It is cleared by setStr, and by
	// everything that lets the string outlive the command: a save's copy
	// (copyForSave), COPY (cloneValue) and the replication rewrites that put it in
	// a propagated command (disownStr). The default is false, which is always safe:
	// the next edit then copies.
	strOwned bool

	// expireAt is a unix-epoch millisecond deadline; 0 means no TTL. Living
	// on value itself (rather than a second map keyed alongside d.keys)
	// means it's discarded "for free" whenever the value is: replace's
	// full-object swap and remove's delete(d.keys, key) already make the old
	// TTL unreachable, so only its persisted "e:" name needs explicit
	// staling (see remove/replace below).
	expireAt int64
}

// newEmptyValue builds a zero-value payload of kind, with the payload map
// initialised so handlers can write into it directly. list stays nil:
// append works fine on a nil slice, and a list only ever becomes non-empty
// via a push that immediately follows creation.
func newEmptyValue(kind valueType) *value {
	v := &value{kind: kind}
	switch kind {
	case typeHash:
		v.hash = make(map[string]string)
	case typeSet:
		v.set = make(map[string]struct{})
	case typeZSet:
		v.zset = make(map[string]float64)
	default:
		// ignore
	}
	v.bytesOK = kind != typeString // empty, so its size is known (zero) and kept from here
	return v
}

type CkvCommand struct {
	Op   string
	Args []string
	Resp chan string

	// Batch and Watched are populated only for Op == "EXECBATCH": the
	// commands EXEC queued, and the WATCH baselines to check before running
	// any of them. Sending the whole batch as one CkvCommand is what makes
	// EXEC atomic — stateProcessor runs it all within one iteration of its
	// receive loop, so no other connection's command can land in between.
	Batch   []queuedCommand
	Watched map[string]int64
	// ExecLens, for EXECBATCH, is set before the reply is sent to the length of each command's
	// reply in it, in order, when the batch ran: with the array's header they say where one
	// ends and the next begins, so that the connection can replace the reads' replies if the whole
	// does not fit its budget (see degradedExecReply) without a second copy of it.
	ExecLens *[]int

	// VersionsResp is populated only for Op == "WATCHVERSIONS": a typed
	// channel rather than round-tripping through RESP encoding for data
	// that never reaches the wire.
	VersionsResp chan map[string]int64

	// ReplicaResp is populated only for Op == "REPLSYNC": the new replica's
	// assigned id, a full snapshot taken in the same iteration it's
	// registered in (so no write can land in the gap between the two), and
	// the channel it should read propagated writes from afterward.
	ReplicaResp chan replicaSyncResult

	// ReplicaID is populated only for Op == "REPLDETACH": which replica's
	// propagation channel to close and deregister.
	ReplicaID int64

	// Entries is populated only for Op == "REPLLOAD": a full-resync
	// snapshot (the exact map[string][]byte shape snapshot()/reconcile()
	// already use for disk persistence) to load into the running store.
	Entries map[string][]byte

	// Keys and KeysBytes, for REPLLOAD, are the same snapshot already turned
	// into values (and their accounted size) by the replication client's own
	// goroutine, so the writer only has to swap them in. Entries is used when
	// Keys is nil.
	Keys      map[string]*value
	KeysBytes int64

	// Replicated marks a write the replication client forwarded from a primary's
	// stream. It is applied as it is, whatever this replica's own memory budget
	// says: dropping or evicting on the replica's own account would leave it
	// silently different from the primary.
	Replicated bool

	// Principal is, for REPLSYNC, who is asking: the ACL user, or the peer's
	// address without one. Syncs are limited per principal (see REPLSYNC).
	Principal string
}

// queuedCommand is one command buffered by MULTI, to be run as part of an
// EXECBATCH.
type queuedCommand struct {
	Op   string
	Args []string
}

// writeOps marks the commands that dirty the store, for the save-min-changes
// threshold below (mirrors Redis's "save <sec> <changes>" directives).
var writeOps = map[string]bool{
	"SET":              true,
	"HSET":             true,
	"SADD":             true,
	"DEL":              true,
	"HDEL":             true,
	"SREM":             true,
	"EXPIRE":           true,
	"PEXPIRE":          true,
	"EXPIREAT":         true,
	"PEXPIREAT":        true,
	"PERSIST":          true,
	"SETEX":            true,
	"PSETEX":           true,
	"GETEX":            true,
	"LPUSH":            true,
	"RPUSH":            true,
	"LPOP":             true,
	"RPOP":             true,
	"LREM":             true,
	"LSET":             true,
	"LINSERT":          true,
	"LTRIM":            true,
	"LMOVE":            true,
	"ZADD":             true,
	"ZREM":             true,
	"ZINCRBY":          true,
	"ZREMRANGEBYSCORE": true,
	"ZREMRANGEBYRANK":  true,
	"GETSET":           true,
	"GETDEL":           true,
	"APPEND":           true,
	"SETNX":            true,
	"SETRANGE":         true,
	"INCR":             true,
	"DECR":             true,
	"INCRBY":           true,
	"DECRBY":           true,
	"INCRBYFLOAT":      true,
	"MSET":             true,
	"MSETNX":           true,
	"HMSET":            true,
	"HSETNX":           true,
	"HINCRBY":          true,
	"HINCRBYFLOAT":     true,
	"SPOP":             true,
	"SMOVE":            true,
	"SUNIONSTORE":      true,
	"SINTERSTORE":      true,
	"SDIFFSTORE":       true,
	"UNLINK":           true,
	"RENAME":           true,
	"RENAMENX":         true,
	"FLUSHDB":          true,
	"FLUSHALL":         true,
	"COPY":             true,
	"SETBIT":           true,
}

// growthOps names the commands that can genuinely increase memUsed — the
// subset of writeOps checked against maxMemory before running. Everything
// else in writeOps only ever moves data (SMOVE/LMOVE relocate without growing total
// usage, which is not quite true of RENAME: the name of a key is part of its size) or
// shrinks/is negligible (DEL and
// friends, the EXPIRE family, PERSIST) and stays unconditionally allowed —
// blocking those under an over-budget noeviction policy would remove the
// one class of command that could actually recover from it.
var growthOps = map[string]bool{
	"SET":          true,
	"SETNX":        true,
	"SETEX":        true,
	"PSETEX":       true,
	"GETSET":       true,
	"APPEND":       true,
	"SETRANGE":     true,
	"SETBIT":       true,
	"MSET":         true,
	"MSETNX":       true,
	"INCR":         true,
	"DECR":         true,
	"INCRBY":       true,
	"DECRBY":       true,
	"INCRBYFLOAT":  true,
	"HSET":         true,
	"HSETNX":       true,
	"HMSET":        true,
	"HINCRBY":      true,
	"HINCRBYFLOAT": true,
	"SADD":         true,
	"LPUSH":        true,
	"RPUSH":        true,
	"LINSERT":      true,
	"LSET":         true,
	"ZADD":         true,
	"ZINCRBY":      true,
	"COPY":         true,
	"SUNIONSTORE":  true,
	"SINTERSTORE":  true,
	"SDIFFSTORE":   true,
	"LMOVE":        true,
	"SMOVE":        true,
	"RENAME":       true,
	"RENAMENX":     true,
}

// replicatedCmd is one write forwarded to an attached replica, in the exact
// op+args shape a real client command arrives in — a replica's own
// respReader.ReadCommand() loop (resp.go) needs no new decoder to apply it.
type replicatedCmd struct {
	Op   string
	Args []string
}

// replicaSyncResult is REPLSYNC's reply: the assigned id (for a later
// REPLDETACH), a full snapshot taken in the same stateProcessor iteration
// the replica's backlog is registered in, and that backlog itself.
type replicaSyncResult struct {
	id int64
	// items is a copy of the whole keyspace, taken on the writer in the same
	// iteration the replica's channel is registered in. It is cheap (strings are
	// shared); encoding it, which is what costs, happens on the replica's own
	// connection goroutine — see encoded.
	items map[string]savedValue
	// backlog collects the writes made from the moment the replica was registered,
	// for the connection to send once the snapshot is out.
	backlog *replicaBacklog
	err     string // non-empty: refused, a RESP error reply; nothing was registered
	// release gives back what the snapshot holds of the snapshot gate. The
	// connection calls it as soon as the snapshot is written or abandoned; nil for
	// a refusal.
	release func()
}

// done releases the snapshot's share of the gate; safe on a refusal and to call
// more than once.
func (r replicaSyncResult) done() {
	if r.release != nil {
		r.release()
	}
}

// encoded is items in the form SYNC sends: the prefixed entries a snapshot
// holds. Safe to call from any goroutine.
func (r replicaSyncResult) encoded() map[string][]byte { return encodeSaved(r.items) }

const (
	// maxReplicas caps simultaneously attached replicas.
	maxReplicas = 16
	// minSyncInterval is the shortest gap between two full snapshots. Kept
	// under replicaRetryBackoff so a legitimate replica that was refused
	// once succeeds on its next retry.
	minSyncInterval = time.Second

	// maxReplicasPerPrincipal and principalSyncInterval limit what one user (or,
	// without ACLs, one peer address) can take of the shared SYNC capacity above.
	// SYNC is open to readonly users, and the global limits alone let one of them
	// starve every real replica: a SYNC a second keeps the cooldown running, or
	// 16 held connections fill the slots. These are checked first, so a refused
	// principal costs nobody else anything; the interval is longer than a
	// replica's retry (replicaRetryBackoff) because it is the same principal's
	// own retries it throttles.
	maxReplicasPerPrincipal      = 4
	defaultPrincipalSyncInterval = 5 * time.Second

	errTooManyReplicas   = "-ERR too many replicas attached\r\n"
	errSyncBusy          = "-ERR too much snapshot data in flight for other replicas, retry later\r\n"
	errSyncTooSoon       = "-ERR SYNC too soon after the previous one, retry later\r\n"
	errShuttingDownReply = "-ERR server is shutting down\r\n"
	errReplicationLoop   = "-ERR replication loop detected: this node is upstream of the requester\r\n"
)

// propagate fans out one already-applied write to every attached replica.
// Non-blocking, and never dropping a write silently (that replica would desync
// forever, invisibly): each replica has a backlog the write is appended to, which
// the replica's connection drains. The backlog is bounded by bytes
// (replicaBacklogLimit), not by a count of writes: a replica whose backlog
// overflows is disconnected on the spot, forcing a fresh full resync next time it
// reconnects, and that happens only when it is genuinely far behind. It used to
// be a 1,024-slot channel, which one writer turn alone could fill (an EXEC of 1,100
// writes, an expire cycle's 20,000 DELs, a SCAN that expired its whole keyspace)
// before the goroutine draining it ever ran, dropping every replica and costing
// the writer a full snapshot each. Only ever called from
// stateProcessor, so mutating d.replicas here needs no lock, same invariant as
// every other Datastore mutation.
func (d *Datastore) propagate(op string, args []string) {
	if d.holding {
		d.held = append(d.held, replicatedCmd{Op: op, Args: args})
		return
	}
	for id, b := range d.replicas {
		// Tell the replica where writes come from whenever that changes, so a
		// node can recognise its own writes coming back round a loop and drop
		// them. Nothing is sent while origin is empty (a server with no
		// replication identity), which is every plain, unreplicated setup.
		if d.origin != d.replicaOrigin[id] {
			if !b.push(replicatedCmd{Op: replOriginOp, Args: []string{d.origin}}) {
				d.dropReplica(id)
				continue
			}
			d.replicaOrigin[id] = d.origin
		}
		if !b.push(replicatedCmd{Op: op, Args: args}) {
			d.dropReplica(id)
		}
	}
}

// beginHold starts collecting what propagate is given instead of sending it, for the
// writes of one transaction (EXECBATCH, or a REPLEXEC from a primary): endHold then
// sends them to the replicas as one unit. A transaction was sent a write at a time,
// so a replica could be read halfway through it, and a promotion could land in the
// middle of one. Nothing is held when no replica is attached.
func (d *Datastore) beginHold() {
	d.holding = len(d.replicas) > 0
}

// endHold sends what beginHold collected: a single write as it is, several as one
// REPLEXEC that the replica applies in one turn of its writer. A transaction too big
// for one command of the stream (replExecMaxArgs) goes a write at a time, as it did.
func (d *Datastore) endHold() {
	held := d.held
	d.held, d.holding = nil, false
	switch {
	case len(held) == 0:
	case len(held) == 1:
		d.propagate(held[0].Op, held[0].Args)
	default:
		if args, ok := encodeReplBatch(held); ok {
			d.propagate(replExecOp, args)
			return
		}
		for _, rc := range held {
			d.propagate(rc.Op, rc.Args)
		}
	}
}

// replExecOp is a transaction on the stream: its writes, flattened by
// encodeReplBatch, which a replica applies together. Like REPLORIGIN it is the
// stream's own command, which only a primary sends.
const replExecOp = "REPLEXEC"

// replExecMaxArgs bounds the arguments of one REPLEXEC, inside what a replica reads
// of a command (maxMultiBulkLength).
const replExecMaxArgs = maxMultiBulkLength / 2

// encodeReplBatch flattens writes as op, argument count, arguments for each, in
// order, reporting false if that would be more than replExecMaxArgs arguments.
func encodeReplBatch(cmds []replicatedCmd) ([]string, bool) {
	n := 0
	for _, c := range cmds {
		n += 2 + len(c.Args)
	}
	if n > replExecMaxArgs {
		return nil, false
	}
	out := make([]string, 0, n)
	for _, c := range cmds {
		out = append(out, c.Op, strconv.Itoa(len(c.Args)))
		out = append(out, c.Args...)
	}
	return out, true
}

// decodeReplBatch is encodeReplBatch's inverse. Every write must be one a primary
// may stream (writeOps) and every count must fit what follows: it is bytes from a
// primary that may be hostile.
func decodeReplBatch(args []string) ([]queuedCommand, error) {
	var out []queuedCommand
	for i := 0; i < len(args); {
		op := asciiUpper(args[i])
		if !writeOps[op] {
			return nil, fmt.Errorf("%q is not a write", truncate(args[i]))
		}
		if i+1 >= len(args) {
			return nil, errors.New("truncated")
		}
		n, err := strconv.Atoi(args[i+1])
		if err != nil || n < 0 || n > len(args)-i-2 {
			return nil, fmt.Errorf("bad argument count %q", truncate(args[i+1]))
		}
		out = append(out, queuedCommand{Op: op, Args: args[i+2 : i+2+n]})
		i += 2 + n
	}
	if len(out) == 0 {
		return nil, errors.New("empty")
	}
	return out, nil
}

// replOriginOp and replChainOp are the stream's own commands, which only a
// primary sends a replica and which are never applied as writes: REPLORIGIN
// names the node the writes that follow came from, REPLCHAIN lists the nodes
// upstream of the sender (see replicationController).
const (
	replOriginOp = "REPLORIGIN"
	replChainOp  = "REPLCHAIN"
)

// dropReplica detaches one replica: its backlog is closed (serveReplica then
// ends the connection) and everything kept for it is forgotten. Only called
// from stateProcessor.
func (d *Datastore) dropReplica(id int64) {
	if b, ok := d.replicas[id]; ok {
		b.close()
		delete(d.replicas, id)
	}
	delete(d.replicaOrigin, id)
	delete(d.replicaPrincipal, id)
}

// detachReplicas drops every attached replica, so each reconnects and syncs
// afresh. Used when this node's whole dataset has just been replaced: what the
// replicas hold was derived from data that no longer exists here.
func (d *Datastore) detachReplicas() {
	for id := range d.replicas {
		d.dropReplica(id)
	}
}

// principalReplicas counts the replicas attached on principal's account.
func (d *Datastore) principalReplicas(principal string) int {
	n := 0
	for _, p := range d.replicaPrincipal {
		if p == principal {
			n++
		}
	}
	return n
}

// isErrorReply reports whether response is a RESP error line, the signal
// replicationRewrite uses to recognize a write that failed (wrong arity,
// WRONGTYPE, ...) and therefore mutated nothing worth propagating.
func isErrorReply(response string) bool {
	return len(response) > 0 && response[0] == '-'
}

// replicationRewrite returns the command(s) that should actually be sent to
// replicas for one already-executed write op, reading store's post-
// execution state where needed — verbatim for most of writeOps, but
// rewritten for the handful of commands whose result depends on this
// primary's own clock/randomness/float-arithmetic, which would diverge if a
// replica re-ran the identical command later at a different wall-clock time.
// response is the handler's own reply, used to recognize a failed/no-op
// call that mutated nothing (an error reply, or an explicit "0" for the
// EXPIRE family) so nothing bogus gets propagated for it. SPOP's result
// (which members it actually took) is read back from store.lastPopped, which
// spopCommand records. Returns nil when there's nothing for a replica to
// apply.
func replicationRewrite(store *Datastore, op string, args []string, response string) []replicatedCmd {
	switch op {
	case "EXPIRE", "PEXPIRE", "EXPIREAT", "PEXPIREAT":
		// PEXPIREAT too: with a deadline already past the primary removes the key and
		// replies 1, and sent as it came the replica, which no longer expires keys by its
		// own clock, stored the deadline and kept a key the primary no longer had, forever.
		if response != integer(1) {
			return nil // key missing, or an NX/XX/GT/LT condition failed: no mutation
		}
		if v, found := store.keys[args[0]]; found {
			return []replicatedCmd{{Op: "PEXPIREAT", Args: []string{args[0], strconv.FormatInt(v.expireAt, 10)}}}
		}
		// The target deadline had already passed: expireGeneric removed the
		// key outright instead of setting a TTL on it.
		return []replicatedCmd{{Op: "DEL", Args: []string{args[0]}}}

	case "SET":
		// SET ... EX/PX carries a relative TTL, and a replica re-running it counts
		// from its own clock when it applies it: replication lag would lengthen
		// the key's life. Send the deadline the primary
		// actually set instead, as PXAT. Anything else (no TTL option, a failed
		// NX/XX, EXAT/PXAT, KEEPTTL) goes through as typed.
		if response != okReply {
			return nil // a failed NX or XX, or an error: nothing was written
		}
		if len(args) < 4 {
			return []replicatedCmd{{Op: op, Args: args}}
		}
		v, found := store.keys[args[0]]
		if !found {
			// The deadline had already passed: SET removed the key instead of storing
			// it. A replica that applied the SET with that deadline would, by the rule
			// that it does not expire keys, keep it.
			return []replicatedCmd{{Op: "DEL", Args: []string{args[0]}}}
		}
		if v.expireAt == 0 {
			return []replicatedCmd{{Op: op, Args: args}}
		}
		out := append([]string(nil), args...)
		for i := 2; i+1 < len(out); i++ {
			if opt := asciiUpper(out[i]); opt == "EX" || opt == "PX" {
				out[i], out[i+1] = "PXAT", strconv.FormatInt(v.expireAt, 10)
				break
			}
		}
		return []replicatedCmd{{Op: op, Args: out}}

	case "SETEX", "PSETEX":
		if response != okReply {
			return nil // wrong arity, non-positive TTL: no mutation
		}
		v := store.keys[args[0]]
		v.disownStr() // the propagated command holds the string until a replica has it
		// One command, so that a promotion or a dropped link cannot fall between the
		// value and its TTL and leave a key that never expires.
		return []replicatedCmd{{Op: "SET", Args: []string{args[0], v.str, "PXAT", strconv.FormatInt(v.expireAt, 10)}}}

	case "GETEX":
		if len(args) < 2 || isErrorReply(response) {
			return nil // the bare "GETEX key" form is a pure read; an error mutated nothing
		}
		v, found := store.keys[args[0]]
		if !found {
			// Already gone, or an EX/PX/EXAT/PXAT target already in the
			// past just removed it — a DEL is correct (and harmless) either way.
			return []replicatedCmd{{Op: "DEL", Args: []string{args[0]}}}
		}
		if v.expireAt == 0 {
			return []replicatedCmd{{Op: "PERSIST", Args: []string{args[0]}}}
		}
		return []replicatedCmd{{Op: "PEXPIREAT", Args: []string{args[0], strconv.FormatInt(v.expireAt, 10)}}}

	case "INCRBYFLOAT":
		if isErrorReply(response) {
			return nil
		}
		// INCRBYFLOAT keeps the key's TTL, and a plain SET clears one, so the
		// result goes out with the deadline the primary holds (as PXAT, like SET's
		// relative forms above) — otherwise a replica's copy never expires, and a
		// promoted replica keeps keys the primary would have dropped.
		// Sending the deadline rather than KEEPTTL also puts it right on a
		// replica whose copy had lost it.
		v := store.keys[args[0]]
		v.disownStr() // as for SETEX above
		if v.expireAt != 0 {
			return []replicatedCmd{{Op: "SET", Args: []string{args[0], v.str, "PXAT", strconv.FormatInt(v.expireAt, 10)}}}
		}
		return []replicatedCmd{{Op: "SET", Args: []string{args[0], v.str}}}

	case "HINCRBYFLOAT":
		if isErrorReply(response) {
			return nil
		}
		return []replicatedCmd{{Op: "HSET", Args: []string{args[0], args[1], store.keys[args[0]].hash[args[1]]}}}

	case "SPOP":
		if isErrorReply(response) || response == nilBulk || response == emptyArray {
			// Nothing was found to pop — either the key never existed, or
			// (if it was actually expired) get()'s own lazy-expiry
			// propagation hook already sent a DEL for it; propagating
			// anything here would double up or fabricate an SREM for
			// members that were never actually popped.
			return nil
		}
		removed := store.lastPopped
		store.lastPopped = nil
		if len(removed) == 0 {
			return nil
		}
		return []replicatedCmd{{Op: "SREM", Args: append([]string{args[0]}, removed...)}}

	default:
		// A refused command mutated nothing, and a delete or an insert-if-absent that
		// answered :0 changed nothing: sent on, a 1 MB HSET against a string key (WRONGTYPE)
		// cost every replica a megabyte for nothing.
		if isErrorReply(response) || (response == integer(0) && zeroIsUnchanged[op]) {
			return nil
		}
		return []replicatedCmd{{Op: op, Args: args}}
	}
}

// zeroIsUnchanged lists the write commands whose :0 reply means the store was not changed. (Left
// out: a command that can answer :0 and still have changed something, like SMOVE or SETBIT, which
// replies with the old bit.)
var zeroIsUnchanged = map[string]bool{
	"DEL": true, "UNLINK": true, "SREM": true, "HDEL": true, "ZREM": true,
	"MSETNX": true, "SETNX": true, "HSETNX": true, "LREM": true,
}

const errReplicaOverCeiling = "-ERR replica is past its memory ceiling and is no longer applying its primary's writes\r\n"

// replicaHardFactor is how far past --maxmemory replicated writes may take a
// replica before it gives up on the stream. The snapshot is held to
// --maxmemory itself, so only the writes streamed after it can grow past it.
const replicaHardFactor = 2

// replicaOverCeiling reports whether the replicated command cmd must not be
// applied: the replica is already refusing the stream (replSkipping, until a
// full sync replaces it), or cmd is a write that would take memory past
// replicaHardFactor x --maxmemory. Applying every
// replicated write without limit let a primary with more data than this replica
// can hold grow it until the process was killed. Refusing one write and
// carrying on would leave a replica that differs from its primary while looking
// healthy, so the whole stream is refused and onReplicaOverflow drops the link:
// the replica syncs afresh, which --maxmemory then accepts or refuses whole.
func (d *Datastore) replicaOverCeiling(cmd CkvCommand) bool {
	if d.maxMemory <= 0 {
		return false
	}
	if d.replSkipping {
		return true
	}
	if !growthOps[cmd.Op] {
		return false
	}
	ceiling := int64(math.MaxInt64)
	if d.maxMemory <= math.MaxInt64/replicaHardFactor { // CONFIG SET maxmemory 8589934591gb wrapped it negative
		ceiling = d.maxMemory * replicaHardFactor
	}
	if d.memUsed+d.estimateGrowth(cmd.Op, cmd.Args) <= ceiling {
		return false
	}
	d.replSkipping = true
	log.Printf("cache store: replica would pass %d bytes (%d x --maxmemory %d) applying its primary's writes; no longer applying the stream, dropping the link and marking this replica not synced until a full sync fits", ceiling, replicaHardFactor, d.maxMemory)
	if d.onReplicaOverflow != nil {
		d.onReplicaOverflow()
	}
	return true
}

// rebuildSizes recomputes memUsed and sizes from scratch by touching every
// key currently in store.keys. Needed after REPLLOAD replaces the whole
// keyspace out from under the incremental sizes/memUsed bookkeeping — and,
// as a side benefit, also usable to close a latent gap where a server
// started with --maxmemory set and a non-empty persisted dataset otherwise
// boots with memUsed==0 until the first write touches something (nothing in
// the load-from-disk startup path routes through touch()/recomputeSize
// today).
func rebuildSizes(store *Datastore) {
	store.memUsed = 0
	store.scanUsed, store.scanSizes = 0, nil
	store.sizes = make(map[string]int64, len(store.keys))
	for key := range store.keys {
		store.recomputeSize(key)
	}
}

// saveResult is what a background BGSAVE/AUTOSAVE goroutine reports back to
// stateProcessor once persistSnapshot returns. It never carries *Datastore —
// the background goroutine that produces it never touches store at all.
type saveResult struct {
	err        error
	dirtyDelta int      // dirty count at the moment the save was launched
	orphaned   []string // restored into store.stale on failure, for a retry next save
	changed    []string // restored into store.changed on failure, for a retry next save
}

// staleSaveBackoff is a var so tests can shrink it.
var staleSaveBackoff = staleSaveBackoffDefault

const (
	// defaultMaxStaleBytes is the size of the stale set that starts a save to
	// drain it, when none is configured: deleting a key keeps its (up to 64 KB)
	// name until a save removes it from disk, outside any memory accounting.
	defaultMaxStaleBytes = 32 << 20
	// staleSaveBackoffDefault spaces out the saves the stale set asks for, so a save
	// that keeps failing is not retried on every command.
	staleSaveBackoffDefault = 5 * time.Second
)

// runCommand executes one registered command on stateProcessor: handler,
// stats, and replica propagation for writes. wrote reports whether the
// command counts toward the save-min-changes threshold. A panic anywhere in
// there (a handler bug reached by odd client input) is turned into an error
// reply instead of unwinding stateProcessor, which would take down the whole
// server — every connection's commands run on that one goroutine.
func runCommand(store *Datastore, handler CommandHandler, op string, args []string) (response string, wrote bool) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("cache store: command %s panicked: %v\n%s", op, r, debug.Stack())
			// The handler may have mutated before panicking; count it as a
			// write so the next save still picks the change up.
			response, wrote = errInternal, writeOps[op]
		}
	}()

	start := time.Now()
	response = cleanErrorLine(handler(store, args))
	store.recordCmd(op, time.Since(start))
	if writeOps[op] {
		// An error reply is a write that did not happen: it is not a change to save either.
		wrote = !isErrorReply(response)
		for _, rc := range replicationRewrite(store, op, args, response) {
			store.propagate(rc.Op, rc.Args)
		}
	}
	return response, wrote
}

// stateProcessor is the single goroutine allowed to touch store; commands
// (including the internal "SAVE"/"BGSAVE"/"AUTOSAVE" pseudo-commands) all
// funnel through cmdChannel so no locking is ever needed around the maps.
// saveDone is the second event source select waits on: a background save's
// completion, reported without a lock since it's still only ever read here.
func stateProcessor(cmdChannel <-chan CkvCommand, store *Datastore, persistDbName string, saveMinChanges int) {
	dirty := 0
	saveInProgress := false
	saveDone := make(chan saveResult, 1) // buffered: never blocks the save goroutine, even after stateProcessor returns
	var nextStaleSave time.Time

	// A save that failed is tried again on a growing delay (saveRetryInitial, doubled up to saveRetryMax),
	// not left to the next periodic tick: with --stop-writes-on-save-error the server refuses writes until
	// a save succeeds, and the tick is a minute away, and is skipped altogether below --save-min-changes.
	// Only while periodic saving is on: with it off the operator saves by hand.
	var saveRetry <-chan time.Time
	retryDelay := saveRetryInitial
	noteSave := func(err error) {
		store.recordSave(err)
		if store.saveStatus() == saveStatusErr && store.autoSave {
			saveRetry = time.After(retryDelay)
			if retryDelay *= 2; retryDelay > saveRetryMax {
				retryDelay = saveRetryMax
			}
			return
		}
		saveRetry, retryDelay = nil, saveRetryInitial
	}

	// finishBgSave books a background save's outcome. Shared by the select
	// case below and by a synchronous SAVE that has to wait one out.
	finishBgSave := func(res saveResult) {
		saveInProgress = false
		store.bgsaveInProgress.Store(false)
		noteSave(res.err)
		var tooLarge *oversizedValuesError
		if errors.As(res.err, &tooLarge) {
			// Everything but the oversized values was written (persistSnapshot has
			// logged which), so there is nothing to restore: restoring them would
			// have every later save copy and encode the same values again, for the
			// same result. They are tried again when they next change. lastSaveUnix
			// is left alone: this was not a complete save.
			dirty -= res.dirtyDelta
			log.Printf("cache store: background save to %q incomplete: %v", persistDbName, res.err)
			return
		}
		if res.err == nil {
			// Not a flat reset: writes that landed during the async
			// window still count toward the next save-min-changes
			// threshold.
			dirty -= res.dirtyDelta
			store.lastSaveUnix = store.now().Unix()
		} else {
			for _, k := range res.orphaned {
				store.markStale(k) // never actually got deleted; retry on the next save
			}
			store.restoreChanged(res.changed)
			log.Printf("cache store: background save to %q failed: %v", persistDbName, res.err)
		}
	}

	// startBgSave begins a background save. On this goroutine it only copies
	// what is to be written (every key if full, else just those changed since the
	// previous save) and takes over the stale names; encoding and the disk
	// write run on another goroutine, so a save no longer stops every client for
	// as long as it takes to encode the whole dataset.
	startBgSave := func(full bool) {
		items := collectSave(store, !full)
		orphaned := staleKeys(store)
		store.clearStale()
		changed := store.takeChanged()
		saveInProgress = true
		store.bgsaveInProgress.Store(true)
		dirtyAtStart := dirty
		backgroundSaves.Add(1)
		go func() {
			defer backgroundSaves.Done()
			var err error
			wrote := full || len(items) > 0 || len(orphaned) > 0 // else nothing differs from disk
			if wrote {
				err = persistSnapshot(persistDbName, encodeSavedForDisk(items), orphaned)
			}
			saveDone <- saveResult{err: err, dirtyDelta: dirtyAtStart, orphaned: orphaned, changed: changed}

			// After the result is out, so that a SAVE or the shutdown save that is
			// waiting on this one is not held up behind a rewrite of value-log
			// files; and only for a save that wrote something, since only writing
			// leaves garbage behind.
			var tooLarge *oversizedValuesError
			if wrote && (err == nil || errors.As(err, &tooLarge)) {
				reclaimAfterSave(persistDbName)
			}
		}()
	}

	// maybeStaleSave starts a save once the names of deleted keys waiting to be
	// dropped from disk have grown past the limit.
	maybeStaleSave := func() {
		limit := store.maxStaleBytes
		if limit <= 0 {
			limit = defaultMaxStaleBytes
		}
		if store.staleBytes <= limit || saveInProgress || time.Now().Before(nextStaleSave) {
			return
		}
		nextStaleSave = time.Now().Add(staleSaveBackoff)
		startBgSave(false)
	}

	for {
		select {
		case <-store.watchReleaseWake:
			// A connection ended or UNWATCHed while nothing else was happening.
			store.applyWatchReleases()

		case cmd, ok := <-cmdChannel:
			if !ok {
				return
			}
			// Before the command, so that its WATCH or EXEC sees the bookkeeping
			// as the connections left it.
			store.applyWatchReleases()
			store.shrinkMaps()

			// Who this command's writes originate from, and whether this node may
			// evict on its own account while applying it.
			store.origin = store.selfOrigin
			if cmd.Replicated {
				store.origin = store.replOrigin
			}
			store.replicated = cmd.Replicated
			store.asReplica = cmd.Replicated || (store.isReplica != nil && store.isReplica())
			store.noEvict = store.asReplica
			dirty += store.implicitChanges // what the last command expired or evicted on its own
			store.implicitChanges = 0

			// After the final save at shutdown nothing may be acknowledged: it
			// would not be on disk. Whoever is waiting is told so.
			if store.stopped {
				switch {
				case cmd.ReplicaResp != nil:
					cmd.ReplicaResp <- replicaSyncResult{err: errShuttingDownReply}
				case cmd.VersionsResp != nil:
					cmd.VersionsResp <- map[string]int64{}
				case cmd.Resp != nil:
					cmd.Resp <- errShuttingDownReply
				}
				continue
			}

			// FINALSAVE is the shutdown path's own save: everything, synchronously
			// (after any background save has landed), and then the command loop
			// stops answering. Both halves matter. Closing the listeners and
			// saving still left a window in which a connection already open could
			// have a write acknowledged after the save had read the store, to be
			// lost when the process exited; and a periodic save could start and be
			// killed part-way. This closes both, since it runs on the one
			// goroutine every command does.
			if cmd.Op == "FINALSAVE" {
				if saveInProgress {
					finishBgSave(<-saveDone)
				}
				err := saveToDisk(persistDbName, store)
				if err == nil {
					dirty = 0
					store.lastSaveUnix = store.now().Unix()
				}
				store.recordSave(err)
				store.stopped = true
				if cmd.Resp != nil {
					if err != nil {
						cmd.Resp <- fmt.Sprintf("-ERR save failed: %v\r\n", err)
					} else {
						cmd.Resp <- okReply
					}
				}
				continue
			}

			if cmd.Op == "SAVE" || cmd.Op == "BGSAVE" || cmd.Op == "AUTOSAVE" {
				// BGSAVE always forces a save (a client asking for one
				// shouldn't get skipped by the dirty threshold); AUTOSAVE —
				// the periodic tick's own pseudo-op, never reachable as a
				// real client command — stays threshold-gated like the
				// synchronous SAVE it replaces. Both reply with Redis's own
				// wording instead of a plain OK.
				// Only the periodic tick is held to --save-min-changes. SAVE and
				// BGSAVE are a client asking for a save, and answering +OK to a SAVE
				// that wrote nothing (because fewer than the threshold had changed)
				// told it its data was safe when it was not. (SAVE force is kept as
				// an accepted spelling.)
				forced := cmd.Op != "AUTOSAVE"
				async := cmd.Op == "BGSAVE" || cmd.Op == "AUTOSAVE"

				if !forced && dirty < saveMinChanges {
					if cmd.Resp != nil {
						cmd.Resp <- okReply
					}
					continue
				}

				if !async {
					// SAVE: unchanged, blocks stateProcessor until durably
					// written — main.go's shutdown path relies on exactly
					// this to avoid racing kryptonkv.Shutdown against an
					// in-flight write.
					//
					// A background save still writing an older snapshot
					// must land first: otherwise it could finish after
					// this one and overwrite newer data with stale data.
					if saveInProgress {
						finishBgSave(<-saveDone)
					}
					err := saveToDisk(persistDbName, store)
					if err == nil {
						dirty = 0
						store.lastSaveUnix = store.now().Unix()
					}
					noteSave(err)
					if cmd.Resp != nil {
						if err != nil {
							cmd.Resp <- fmt.Sprintf("-ERR save failed: %v\r\n", err)
						} else {
							cmd.Resp <- okReply
						}
					}
					continue
				}

				// BGSAVE/AUTOSAVE: copy what is to be written now (in memory,
				// proportional to that), reply immediately, and let the encoding
				// and the disk write run in the background so they never block
				// another client's command. BGSAVE, an explicit request, writes
				// everything; the periodic AUTOSAVE writes what changed.
				if saveInProgress {
					if cmd.Resp != nil {
						cmd.Resp <- errBgsaveInProgress
					}
					continue
				}
				startBgSave(cmd.Op == "BGSAVE")
				if cmd.Resp != nil {
					cmd.Resp <- "+Background saving started\r\n"
				}
				continue
			}

			if cmd.Op == "EXPIRECYCLE" {
				// Passive expiration (via get()) guarantees nothing observable
				// is ever stale, but a TTL'd key nobody touches again would
				// otherwise sit in memory — and get re-persisted — forever.
				// Sampled, as Redis's active-expire cycle is: it looked at every key each
				// tick (20 ms a million, on the goroutine every client waits for) and
				// removed and propagated a mass expiry in one go. Only keys with a TTL are
				// looked at, a bounded number a tick, so what a tick leaves is for the next
				// one or for a read to find.
				removed := store.expireCycle()
				dirty += removed
				store.expiredKeys += int64(removed)
				store.drainTouched()
				continue
			}

			// EXECBATCH runs every queued command from one EXEC within this
			// single iteration of the receive loop — the mechanism that makes
			// EXEC atomic: Go never preempts a goroutine mid-statement-block to
			// let another goroutine's channel send jump the queue, so nothing
			// else pulled from cmdChannel can land between two commands of a
			// transaction. Datastore is still only ever touched here, on
			// stateProcessor; EXECBATCH is just a bigger unit of work for it.
			if cmd.Op == "EXECBATCH" {
				aborted := false
				// A watched key that has passed its TTL is expired now, which bumps its version,
				// before the versions are compared: nothing may have removed it yet.
				for key := range cmd.Watched {
					store.expireIfDue(key)
				}
				store.drainTouchedFor("WATCH") // sizes, but no eviction on account of a watch
				for key, baseline := range cmd.Watched {
					if store.versions[key] != baseline {
						aborted = true
						break
					}
				}
				// EXEC ends the connection's WATCH whether or not it goes ahead.
				for key := range cmd.Watched {
					store.unwatch(key)
				}
				if aborted {
					cmd.Resp <- nilArray
					continue
				}
				// handleQueue refuses a write on a replica when the command is queued,
				// but the server can become one before EXEC, and the queue would then
				// be applied here, a replica diverging from its primary (and evicting
				// for itself, sending DELs). Checked again, and the whole transaction
				// is refused so that none of it is half done.
				if store.isReplica != nil && store.isReplica() {
					refused := false
					for _, qc := range cmd.Batch {
						if replicaRefuses(qc.Op, qc.Args) {
							refused = true
							break
						}
					}
					if refused {
						cmd.Resp <- errExecBecameReplica
						continue
					}
				}
				// The same for a transaction that holds a write while the last save has failed: all of it or none.
				if store.writesStopped() && batchHasWrite(cmd.Batch) {
					store.writesRefused++
					cmd.Resp <- errMisconf
					continue
				}
				// Writes cannot be cut short once the transaction has begun, so the work
				// they are expected to do is bounded before the first one runs.
				if store.execMaxWork > 0 {
					if work := store.execWork(cmd.Batch); work > store.execMaxWork {
						log.Printf("cache store: refused an EXEC of %d commands: its writes were estimated at %d bytes of work, over --exec-max-work (%d)", len(cmd.Batch), work, store.execMaxWork)
						cmd.Resp <- errExecTooExpensive
						continue
					}
				}
				elems := make([]string, len(cmd.Batch))
				// One budget for the whole transaction: every queued command
				// still runs (a transaction is all or nothing), but once the
				// replies so far reach the limit the rest are answered with an
				// error instead of being kept, so 1M queued GETs of a big value
				// cannot build a reply of 1M copies.
				execBudget := store.newReplyBudget()
				// A time budget for the reads as well. Once it is spent the reads
				// still to run are answered with an error, and the writes still run:
				// a read changes nothing, so cutting it short costs the transaction
				// nothing, while skipping a write would make it half done.
				execStart, timeBudgetSpent := time.Now(), false
				store.beginHold() // the writes reach the replicas as one unit
				for i, qc := range cmd.Batch {
					handler, exists := commandRegistry[qc.Op]
					if !exists {
						elems[i] = fmt.Sprintf("-ERR unknown command '%s'\r\n", safeEcho(qc.Op))
						continue
					}
					if !writeOps[qc.Op] {
						if !timeBudgetSpent && store.execMaxTime > 0 && time.Since(execStart) > store.execMaxTime {
							timeBudgetSpent = true
							log.Printf("cache store: an EXEC of %d commands used up --exec-max-time (%s) after %d of them; its remaining reads were not run", len(cmd.Batch), store.execMaxTime, i)
						}
						if timeBudgetSpent {
							elems[i] = errExecTimeBudget
							continue
						}
					}
					// Checked per queued command, not once for the whole batch:
					// a transaction can't be used to bypass the OOM gate one
					// command at a time, and a growth command mid-batch sees
					// the accumulated effect of the batch's own earlier writes.
					if !store.checkGrowthBudget(qc.Op, qc.Args) {
						elems[i] = errOOM
						continue
					}
					var wrote bool
					elems[i], wrote = runCommand(store, handler, qc.Op, qc.Args)
					if wrote {
						dirty++
					}
					store.drainTouchedFor(qc.Op)
					if !execBudget.take(len(elems[i])) {
						elems[i] = errExecReplyCut
					}
				}
				store.endHold()
				if cmd.ExecLens != nil {
					lens := make([]int, len(elems))
					for i, e := range elems {
						lens[i] = len(e)
					}
					*cmd.ExecLens = lens
				}
				cmd.Resp <- arrayReply(elems...)
				maybeStaleSave()
				continue
			}

			// REPLSYNC (sent by a primary's serveReplica once per new replica
			// connection) assigns a fresh id, registers a buffered
			// propagation channel, and replies with both that id and a
			// snapshot — taken in this same iteration, so no write can land
			// in the gap between "the snapshot was taken" and "this replica
			// starts receiving new writes": there is no gap, by construction.
			//
			// A snapshot costs the writer goroutine time proportional to the
			// whole dataset, and SYNC is open to readonly users, so it is
			// bounded: at most maxReplicas attached at once, and no new one
			// until syncCooldown after the last (scaled by how long that
			// snapshot took, so a big dataset can't be re-snapshotted back
			// to back). A rejected replica's own retry loop tries again.
			if cmd.Op == "REPLSYNC" {
				now := time.Now()
				p := cmd.Principal // empty only in tests, and then unlimited
				switch {
				case p != "" && store.principalReplicas(p) >= maxReplicasPerPrincipal:
					cmd.ReplicaResp <- replicaSyncResult{err: errTooManyReplicas}
				case p != "" && now.Before(store.principalNextSync[p]):
					cmd.ReplicaResp <- replicaSyncResult{err: errSyncTooSoon}
				case len(store.replicas) >= maxReplicas:
					cmd.ReplicaResp <- replicaSyncResult{err: errTooManyReplicas}
				case now.Before(store.nextSyncAllowed):
					cmd.ReplicaResp <- replicaSyncResult{err: errSyncTooSoon}
				default:
					// Before anything is copied or registered: what the snapshots
					// already being sent hold, with this one, must fit.
					release, ok := store.snapshotGate.admit(store.snapshotEstimate())
					if !ok {
						// A refusal starts the principal's cooldown as a SYNC does:
						// it cost the writer the gate check, and one user could otherwise
						// repeat it as fast as it could connect. Only the principal's, not
						// the global one: that would let any user's refusals lock every real
						// replica out.
						if p != "" && store.principalSyncInterval > 0 {
							store.principalNextSync[p] = now.Add(store.principalSyncInterval)
						}
						cmd.ReplicaResp <- replicaSyncResult{err: errSyncBusy}
						break
					}
					id := store.nextReplicaID
					store.nextReplicaID++
					backlog := newReplicaBacklog(replicaBacklogLimit)
					store.replicas[id] = backlog
					items := collectSave(store, false)
					if p != "" {
						store.replicaPrincipal[id] = p
						if store.principalSyncInterval > 0 {
							for q, t := range store.principalNextSync { // forget the ones that no longer limit anyone
								if now.After(t) {
									delete(store.principalNextSync, q)
								}
							}
							store.principalNextSync[p] = now.Add(store.principalSyncInterval)
						}
					}
					if store.syncInterval > 0 { // 0 disables the cooldown (tests only)
						store.nextSyncAllowed = time.Now().Add(max(store.syncInterval, 2*time.Since(now)))
					}
					cmd.ReplicaResp <- replicaSyncResult{id: id, items: items, backlog: backlog, release: release}
				}
				continue
			}

			// REPLDETACH (sent when a replica connection drops) removes and
			// closes that id's channel. propagate itself disconnects a too-
			// slow replica directly, without this pseudo-op — it already
			// runs on stateProcessor, so it needs no round trip to mutate
			// store.replicas. This path exists for the other goroutine
			// (serveReplica's own connection-close detection) that has no
			// other safe way to reach store.replicas.
			if cmd.Op == "REPLDETACH" {
				store.dropReplica(cmd.ReplicaID)
				continue
			}

			// REPLORIGIN, from the replication client, records where the
			// replicated writes that follow originated.
			if cmd.Op == replOriginOp {
				if len(cmd.Args) == 1 && len(cmd.Args[0]) <= maxReplIDLen {
					store.replOrigin = cmd.Args[0]
				}
				continue
			}

			// REPLLOAD (sent by a replica's own replication client once per
			// full resync) decodes the primary's snapshot and loads it into
			// the running store in place — reconcile is reused verbatim from
			// the disk-load path, but note it returns a brand-new
			// *Datastore, so only its keys map is adopted; store itself
			// (and stateProcessor's own goroutine/cmdChannel identity) never
			// changes. versions resets: any in-flight WATCH baseline is
			// meaningless against a just-replaced dataset. sizes/memUsed are
			// rebuilt from the fresh keyspace when a memory budget is
			// configured, mirroring what a normal write's touch/drainTouched
			// pair would have done incrementally.
			//
			// Every key the replica held before is also marked stale (and
			// unmarked again if the snapshot has it): save only upserts, so
			// without this a key the primary no longer has stays in the
			// replica's database on disk and comes back from the dead on its
			// next restart — or after a promotion.
			if cmd.Op == "REPLLOAD" {
				reply, delta := store.replLoad(cmd)
				dirty += delta
				if cmd.Resp != nil {
					cmd.Resp <- reply
				}
				continue
			}

			// WATCHVERSIONS reads back the current version of each requested
			// key, starting tracking (baseline 0) for any not already watched.
			// WATCH itself is connection-local state (main.go); only the read
			// of store.versions has to happen here, same invariant as anything
			// else touching Datastore.
			if cmd.Op == "WATCHVERSIONS" {
				result := make(map[string]int64, len(cmd.Args))
				for _, key := range cmd.Args {
					// A key that is already past its TTL is expired before the baseline is taken, so
					// that its expiry is not counted as a change made after the WATCH: the client saw
					// it as absent, and an EXEC that follows is not aborted for it, as in Redis (and
					// the check at EXEC would otherwise abort it, R16-10).
					store.expireIfDue(key)
					result[key] = store.watch(key)
				}
				store.drainTouchedFor("WATCH") // sizes, but no eviction on account of a watch
				cmd.VersionsResp <- result
				continue
			}

			// WATCHRELEASE ends a connection's interest in keys it WATCHed
			// (UNWATCH, DISCARD, RESET, disconnect), so the version it was
			// tracking can be dropped once nobody watches the key.
			if cmd.Op == "WATCHRELEASE" {
				for _, key := range cmd.Args {
					store.unwatch(key)
				}
				continue
			}

			// A transaction from a primary's stream: applied together, in this one turn,
			// so nothing reads this replica halfway through it, and passed on to its own
			// replicas the same way.
			if cmd.Op == replExecOp && cmd.Replicated {
				if store.selfOrigin != "" && store.replOrigin == store.selfOrigin {
					continue // come round a loop to its own origin, as a single write is dropped below
				}
				store.beginHold()
				for _, qc := range cmd.Batch {
					handler, exists := commandRegistry[qc.Op]
					if !exists {
						continue
					}
					if store.replicaOverCeiling(CkvCommand{Op: qc.Op, Args: qc.Args, Replicated: true}) {
						break // refusing the stream from here: see replicaOverCeiling
					}
					reply, wrote := runCommand(store, handler, qc.Op, qc.Args)
					store.noteRefusedKey(reply)
					if wrote {
						dirty++
					}
					store.drainTouched()
				}
				store.endHold()
				maybeStaleSave()
				continue
			}

			handler, exists := commandRegistry[cmd.Op]
			if !exists {
				if cmd.Resp != nil {
					cmd.Resp <- fmt.Sprintf("-ERR unknown command '%s'\r\n", safeEcho(cmd.Op))
				}
				continue
			}

			// handleConnection refuses a write on a replica before it sends it here, but a write that was
			// already on its way when another client's REPLICAOF took effect arrives on what is now a replica,
			// is applied, and is overwritten by the next resync. So it is checked
			// again, here, on the one goroutine that applies commands, with the same predicate; EXEC does the
			// same for its batch (above). The stream's own writes (Replicated) are what a replica is for.
			if !cmd.Replicated && store.isReplica != nil && store.isReplica() && replicaRefuses(cmd.Op, cmd.Args) {
				if cmd.Resp != nil {
					cmd.Resp <- errReadOnly
				}
				continue
			}

			// A write that has come round a replication loop back to its own
			// origin has already been applied here; applying it again would send
			// it round for ever.
			if cmd.Replicated && store.selfOrigin != "" && store.replOrigin == store.selfOrigin {
				if store.loopsDropped++; store.loopsDropped == 1 || store.loopsDropped%10000 == 0 {
					log.Printf("cache store: replication loop: dropping a write that originated on this node and has come back to it (%d so far); check the REPLICAOF topology", store.loopsDropped)
				}
				continue
			}

			if cmd.Replicated && store.replicaOverCeiling(cmd) {
				if cmd.Resp != nil {
					cmd.Resp <- errReplicaOverCeiling
				}
				continue
			}

			// A replicated write is never refused for lack of memory: this
			// replica must end up the same as its primary, and a write dropped
			// here would make it silently different while it still looked
			// healthy to a sentinel. The primary has its own budget — but past
			// replicaHardFactor times --maxmemory (replicaOverCeiling, above) the
			// replica stops applying the stream and is marked not synced, which
			// is how it stays visibly different instead.
			// A write the server could not keep is not acknowledged while the last save has failed.
			// A write from the primary's stream is applied: this replica must end up the same as its primary,
			// and the failed save is visible in INFO.
			if !cmd.Replicated && writeOps[cmd.Op] && store.writesStopped() {
				store.writesRefused++
				if cmd.Resp != nil {
					cmd.Resp <- errMisconf
				}
				continue
			}

			if !cmd.Replicated && !store.checkGrowthBudget(cmd.Op, cmd.Args) {
				if cmd.Resp != nil {
					cmd.Resp <- errOOM
				}
				continue
			}

			// Execute the commmand and send the response back. cmd.Resp is
			// nil for a command the replication client forwarded
			// fire-and-forget from a primary's stream (main.go's
			// replicateOnce) — nothing is waiting on a reply for those, and
			// sending on a nil channel would block this goroutine forever.
			response, wrote := runCommand(store, handler, cmd.Op, cmd.Args)
			if cmd.Replicated {
				store.noteRefusedKey(response)
			}
			if wrote {
				dirty++
			}
			store.drainTouchedFor(cmd.Op)
			if cmd.Replicated && store.maxMemory > 0 && store.memUsed > store.maxMemory && time.Since(store.lastOverWarn) > time.Minute {
				store.lastOverWarn = time.Now()
				log.Printf("cache store: replica is over --maxmemory (%d > %d) because the primary's data does not fit; replicated writes are still applied so it does not diverge", store.memUsed, store.maxMemory)
			}
			if cmd.Resp != nil {
				cmd.Resp <- response
			}
			maybeStaleSave()

		case res := <-saveDone:
			finishBgSave(res)

		case <-saveRetry:
			saveRetry = nil
			// A save already running will book its own outcome, and schedule another try if it fails.
			// A full one, as a BGSAVE: an incremental save with nothing changed writes nothing and would
			// report success without having touched the disk, which is the thing that failed. The delay
			// grows to a minute, so the copy of every key it makes is not a load.
			// Not after the final save: the shutdown is closing the pool, and a save would reopen the database.
			if !store.stopped && !saveInProgress && store.saveStatus() == saveStatusErr {
				log.Printf("cache store: trying the failed save to %q again", persistDbName)
				startBgSave(true)
			}
		}
	}
}

// How soon a failed save is tried again, and the longest the wait between tries grows to. Variables so
// that a test does not wait for them.
var (
	saveRetryInitial = 5 * time.Second
	saveRetryMax     = time.Minute
)

// prepareReplLoad turns a primary's snapshot into values and their accounted
// size. It touches no shared state, so the replication client does it on its
// own goroutine and the writer only swaps the result in.
func prepareReplLoad(entries map[string][]byte) (keys map[string]*value, accounted int64) {
	keys, accounted, _ = prepareReplLoadCtx(context.Background(), entries)
	return keys, accounted
}

// prepareReplLoadCtx is prepareReplLoad that stops, returning ctx's error, when ctx ends.
func prepareReplLoadCtx(ctx context.Context, entries map[string][]byte) (keys map[string]*value, accounted int64, err error) {
	res := reconcileDetailedCtx(ctx, entries)
	if res.cancelled {
		return nil, 0, ctx.Err()
	}
	loaded, skipped := res.store, res.skipped
	if len(skipped) > 0 {
		// Left out without a word, a replica reported itself synced while missing keys.
		// The names are the primary's, so quoted and cut.
		sort.Strings(skipped)
		shown := make([]string, 0, 3)
		for _, name := range skipped[:min(len(skipped), 3)] {
			shown = append(shown, fmt.Sprintf("%q", truncate(name)))
		}
		log.Printf("cache store: replication: %d entries of the snapshot could not be loaded and were left out (first: %s)", len(skipped), strings.Join(shown, ", "))
	}
	for k, v := range loaded.keys {
		accounted += approxSize(k, v)
	}
	if len(res.tooLong) > 0 {
		// Left out, as an entry that does not parse is: a replica that held them could never save,
		// and a client of it cannot delete one. So this replica differs from its primary for them, and
		// says so, once per snapshot.
		shown := make([]string, 0, 3)
		for _, k := range res.tooLong[:min(len(res.tooLong), 3)] {
			shown = append(shown, fmt.Sprintf("%q", truncate(k)))
		}
		log.Printf("WARNING: replication: %d entr(ies) of the snapshot have a key longer than the %d bytes this build accepts from a client and can save to disk, and were left out, so this replica differs from its primary for them (first: %s). The primary accepts longer keys than this build does", len(res.tooLong), maxKeyLen, strings.Join(shown, ", "))
	}
	return loaded.keys, accounted, nil
}

// replLoad replaces the whole keyspace with a primary's snapshot (REPLLOAD) and
// reports its reply and how many changes to count toward the next save.
//
// Every key the replica held before is also marked stale (and unmarked again if
// the snapshot has it): save only upserts, so without this a key the primary no
// longer has stays in the replica's database on disk and comes back from the
// dead on its next restart — or after a promotion. A snapshot too big for
// --maxmemory is refused, leaving the replica as it was, rather than loaded
// into a store that is over budget from the first moment; and anything that
// goes wrong here is turned into an error reply, since this runs on the one
// goroutine every client shares.
func (store *Datastore) replLoad(cmd CkvCommand) (reply string, dirtyDelta int) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("cache store: loading a replication snapshot panicked: %v\n%s", r, debug.Stack())
			reply, dirtyDelta = errInternal, 0
		}
	}()

	keys, accounted := cmd.Keys, cmd.KeysBytes
	if keys == nil {
		keys, accounted = prepareReplLoad(cmd.Entries)
	}
	// Look at every value before changing anything, so that a snapshot that
	// cannot be loaded (a nil value panics here) fails with the store untouched.
	for _, v := range keys {
		_, _ = v.kind, v.expireAt
	}
	if store.maxMemory > 0 && accounted > store.maxMemory {
		return fmt.Sprintf("-ERR snapshot needs about %d bytes, more than --maxmemory (%d)\r\n", accounted, store.maxMemory), 0
	}

	for key, v := range store.keys {
		store.markStale(v.kind.prefix() + key)
		if v.expireAt != 0 {
			store.markStale(expirePrefix + key)
		}
	}
	for key, v := range keys {
		store.claimName(key)
		store.unmarkStale(v.kind.prefix() + key)
		if v.expireAt != 0 {
			store.unmarkStale(expirePrefix + key)
		}
	}
	dirtyDelta = len(store.stale) + len(keys) + 1
	store.dropScan()
	store.keys = keys
	store.rebuildVolatile()
	// Everything just loaded is new to the disk copy.
	store.changed = make(map[string]struct{}, len(store.keys))
	for key := range store.keys {
		store.changed[key] = struct{}{}
	}
	// Every WATCH baseline is meaningless against a just-replaced dataset: bump
	// each watched key's version so its EXEC aborts. The entries stay, since the
	// connections watching them still hold references (see watchRefs).
	for key := range store.watchRefs {
		store.versions[key]++
	}
	if store.maxMemory > 0 {
		rebuildSizes(store)
	}
	// Replicas of this node were fed from the dataset that was just thrown
	// away: have them sync again from this one. And whatever origin the old
	// stream was reporting no longer applies.
	store.detachReplicas()
	store.replOrigin = ""
	store.replSkipping = false // a full sync is what refusing the stream waited for
	return okReply, dirtyDelta
}

// execWork estimates, in bytes of memory touched, the work the writes of a queued
// transaction will do beyond what their arguments cost, from the sizes of the keys
// they name as the store stands when EXEC starts. Only the commands whose cost grows
// with a value are counted (the arguments of the others are bounded by what a
// transaction may queue): COPY and the *STORE set operations read the whole of
// their sources, LREM and LINSERT walk the whole list, and SETBIT, SETRANGE and
// APPEND copy a string that is shared, once, after which they edit it in place. A
// set, hash or sorted-set element counts as 64 bytes and a list's as 32. It is an
// estimate to refuse an abusive transaction by, not a measure.
func (d *Datastore) execWork(batch []queuedCommand) int64 {
	var work int64
	size := func(key string) int64 {
		v, ok := d.keys[key]
		if !ok {
			return 0
		}
		switch v.kind {
		case typeString:
			return int64(len(v.str))
		case typeList:
			return int64(len(v.list)) * 32
		default:
			return int64(len(v.hash)+len(v.set)+len(v.zset)) * 64
		}
	}
	var copied map[string]struct{} // strings a write has already made private
	for _, qc := range batch {
		if len(qc.Args) == 0 {
			continue
		}
		switch qc.Op {
		case "COPY":
			work += size(qc.Args[0])
		case "SUNIONSTORE", "SINTERSTORE", "SDIFFSTORE":
			for _, k := range qc.Args[1:] {
				work += size(k)
			}
		case "LREM", "LINSERT":
			work += size(qc.Args[0])
		case "LTRIM", "ZREMRANGEBYSCORE", "ZREMRANGEBYRANK":
			// LTRIM copies the part it keeps; the sorted-set ranges scan the members and, with
			// no order cached, leave it invalid for the next one: 2.3 ms and 1.4 ms a command
			// at 500,000 and 200,000 elements, so 10,000 queued in one EXEC held the writer for
			// 14 to 23 s with none of it counted.
			work += size(qc.Args[0])
		case "ZADD", "ZREM":
			// Up to 16 members go through the incremental path; more take the bulk merge,
			// which builds a new order of the whole set.
			if len(qc.Args)-1 > 16 {
				work += size(qc.Args[0])
			}
		case "SETBIT", "SETRANGE", "APPEND":
			key := qc.Args[0]
			if _, done := copied[key]; done {
				continue
			}
			if v, ok := d.keys[key]; ok && v.kind == typeString && !v.strOwned {
				work += int64(len(v.str))
			}
			if copied == nil {
				copied = make(map[string]struct{})
			}
			copied[key] = struct{}{}
		}
	}
	return work
}

// defaultExecMaxTime is how long the reads in one EXEC may run in all
// (--exec-max-time). A transaction runs in one turn of the one goroutine every
// client's commands wait for, so 2,000 queued KEYS over 200k keys, which a
// readonly user may queue, kept a PING from another connection waiting 10.6 s, and
// the 10,000 a transaction may hold would be 55 s. An
// ordinary transaction takes microseconds.
const defaultExecMaxTime = time.Second

// defaultExecMaxWork is the most estimated work the writes in one EXEC may do in
// all (--exec-max-work; see execWork). --exec-max-time can only cut short the reads
// of a transaction, because skipping a write would leave it half done, so the
// writes are bounded before any of them runs. 512 MiB is about half a second of
// copying, which no ordinary transaction comes near.
const defaultExecMaxWork = 512 << 20

// Datastore is the unified keyspace: each key holds exactly one value of
// exactly one type, matching Redis semantics.
type Datastore struct {
	keys map[string]*value
	// keysPeak, sizesPeak and volatilePeak are the most entries keys, sizes and
	// volatile have held, as shrinkMaps has seen them at the start of a command.
	keysPeak, sizesPeak, volatilePeak int

	// execMaxTime is how long the reads in one EXEC may run in all; see
	// defaultExecMaxTime. Zero is no limit.
	execMaxTime time.Duration
	// execMaxWork is the most estimated work (see execWork) the writes in one EXEC
	// may do in all; zero is no limit.
	execMaxWork int64

	// scan and scanFloor are the keyspace's scanLog (see scanStep). Not counted in
	// maxmemory: it is at most about 4 entries of 24 bytes for every key, and the names
	// of deleted keys it still holds are kept to the bound of scanLog.overweight.
	// It is held by the keyspace, not by any key, so it cannot be charged to one that eviction
	// would then free; counting it would need a share of --maxmemory that eviction
	// leaves alone.
	scan      *scanLog
	scanFloor uint64

	// ttlHeap orders the volatile keys by deadline for volatile-ttl eviction; nil
	// until that policy first needs it (see soonestExpiring).
	ttlHeap *ttlQueue

	// stale holds persisted keys (already prefixed) whose in-memory value is
	// gone because the key changed type. saveToDisk removes them, since
	// BatchInsert only upserts. Not part of snapshot.
	stale map[string]struct{}
	// staleBytes is the total length of the names in stale. Deleting a key
	// leaves its full name here until a save drops it from disk, and the names
	// can be 64 KB each, so churn (SET then DEL under fresh names) grows memory
	// without any key being live; see maxStaleBytes.
	staleBytes int64

	// changed holds the keys touched since the last save took its snapshot, so
	// an automatic save writes those and not the whole dataset (see
	// collectSave). A key that is removed leaves it again — the removal is
	// recorded in stale instead. Nothing but touch, remove and the save code
	// may edit it. Every change to a key must go through touch (mutable,
	// lookupForWrite, replace, remove, setExpireAt); one that does not would
	// not be saved until the next full save (SAVE, or shutdown).
	changed map[string]struct{}
	// watchRefs counts, per key in versions, the connections watching it.
	watchRefs map[string]int
	// volatile is the set of keys that have a TTL, so the volatile-* eviction
	// policies pick from it instead of scanning every key (O(n) per key evicted,
	// and O(n^2) for volatile-ttl over a pass). Kept by replace, remove and
	// setExpireAt — the only places a TTL changes — and rebuilt wholesale when
	// the keyspace is loaded or replaced (rebuildVolatile).
	volatile map[string]struct{}
	// maxStaleBytes is the size of stale at which a save is started to drain
	// it; zero means defaultMaxStaleBytes.
	maxStaleBytes int64

	// config backs CONFIG GET/SET. Server settings, not keyspace data — never
	// touched by snapshot/reconcile. Lives here rather than behind its own
	// lock because it's only ever mutated from stateProcessor, same as keys
	// and stale.
	config map[string]string

	// now is the clock every expiry computation reads instead of calling
	// time.Now() directly, so tests can set a fixed time instead of sleeping.
	now func() time.Time

	// lastSaveUnix is the unix timestamp of the last successful save
	// (SAVE/BGSAVE/periodic tick alike), read back by LASTSAVE. Zero until
	// the first successful save.
	lastSaveUnix int64

	// bgsaveInProgress mirrors stateProcessor's own saveInProgress local, for
	// INFO to read from any goroutine — set only from stateProcessor, read
	// only from infoCommand, so a plain atomic.Bool is safe without a
	// channel round-trip (same pattern as kryptonkv's rotatingKey).
	bgsaveInProgress atomic.Bool

	// startedAt stamps roughly when the store came up, for INFO's uptime.
	startedAt time.Time

	// versions backs WATCH's optimistic locking: key -> touch count. Only
	// ever contains keys that have been WATCHed at least once (touch is a
	// no-op for anything not already present), not every key ever mutated
	// — bounded by "distinct keys ever WATCHed over the server's lifetime,"
	// not by the current keyspace size. Not part of snapshot: pure
	// in-memory transaction-coordination bookkeeping, not data.
	versions map[string]int64

	// memUsed is the approximate total payload size (see approxSize) of
	// every key, kept in sync incrementally by recomputeSize rather than
	// recomputed by scanning the whole store on every write. sizes holds
	// each key's last-computed size, so recomputeSize can diff rather than
	// needing to know the previous value itself. touched is the queue of
	// keys mutated by the command currently being processed, drained by
	// stateProcessor once the handler returns — deferred because mutable's
	// callers mutate the payload *after* mutable returns, so the size
	// impact of an in-place mutation (HSET, SADD, LPUSH, ...) isn't known
	// at the touch() call site itself. All three are only maintained while
	// maxMemory > 0, so a server that never sets --maxmemory pays nothing
	// for this. None are part of snapshot: bookkeeping, not data.
	memUsed int64
	sizes   map[string]int64
	touched []string
	// scanSizes is, for each key with a scan log, how much of its size is the log (scanBytes), and scanUsed
	// their sum: so that what a snapshot costs, which carries no log, can be had from memUsed without
	// walking the keyspace (snapshotEstimate; R13-N4). Maintained with sizes, by recomputeSize.
	scanSizes map[string]int64
	scanUsed  int64

	// maxMemory is the enforced budget in bytes; 0 = unlimited, matching
	// CONFIG's own "maxmemory" convention. evictionPolicy selects how
	// evictUntilUnderBudget picks what to remove when over budget:
	// "noeviction" (default), "allkeys-random", "volatile-random", or
	// "volatile-ttl".
	maxMemory      int64
	evictionPolicy string

	// A replicated write is never refused against maxMemory (the replica must
	// end up like its primary), but with --maxmemory set it is held to
	// replicaHardFactor times it (see replicaOverCeiling). Past that the stream
	// is refused until the next full sync (replSkipping), and onReplicaOverflow,
	// when set, is told so it can drop the link and mark the replica not synced.
	replSkipping      bool
	onReplicaOverflow func()

	// maxReplyBytes bounds the reply one command, or one EXEC, may build; zero
	// means defaultMaxReplyBytes. See replyBudget.
	maxReplyBytes int64

	// keyspaceHits/keyspaceMisses count every get() call by outcome — the
	// one chokepoint every read command, lookup, and TTL command passes
	// through — for INFO's "# Stats" section. expiredKeys/evictedKeys count
	// keys removed by passive expiry (in get() itself) or EXPIRECYCLE, and
	// by evictUntilUnderBudget, respectively. All four are plain int64:
	// only ever touched from stateProcessor, same invariant as dirty/stale.
	keyspaceHits   int64
	keyspaceMisses int64
	expiredKeys    int64
	evictedKeys    int64

	// totalCommandsProcessed and cmdStats back INFO's "# Stats"/
	// "# Commandstats" sections, recorded at stateProcessor's two real
	// command-dispatch points (the default branch and EXECBATCH's inner
	// loop) via recordCmd. Pseudo-ops (SAVE/BGSAVE/AUTOSAVE/EXPIRECYCLE/
	// EXECBATCH itself/WATCHVERSIONS) never reach recordCmd — only real
	// registered commands do, matching real Redis's own commandstats.
	totalCommandsProcessed int64
	cmdStats               map[string]*cmdStat

	// connectedClients/totalConnectionsReceived read clientRegistry's live
	// count and monotonic total from any goroutine, for INFO's "# Clients"
	// section — same "inject a cross-cutting read via a function field"
	// pattern as now. Left nil by NewDatastore (every existing bare-store
	// test keeps working; infoCommand treats nil as 0) and wired once in
	// main.go once both the store and the registry exist.
	connectedClients         func() int
	totalConnectionsReceived func() int64

	// takeWatchReleases returns the keys connections have stopped watching since
	// it was last called, and watchReleaseWake is signalled when there are some
	// (see watchReleases). Both are nil when no registry is attached, as in tests
	// that drive the store directly.
	takeWatchReleases func() []string
	watchReleaseWake  <-chan struct{}

	// replicationInfo backs INFO's "# Replication" section: role ("master"
	// or "slave") plus, when a slave, its upstream primary's host/port and
	// link status ("up"/"down"). That state lives on the replication
	// controller (main.go), a different goroutine entirely — same
	// "cross-cutting read via a nil-safe function field" pattern as
	// connectedClients/totalConnectionsReceived just above, for the same
	// reason. Left nil by NewDatastore (every bare-store test keeps
	// working; infoCommand treats nil as a plain, non-replicating master),
	// wired once in main.go once the replicationController exists.
	replicationInfo func() (role, masterHost, masterPort, masterLinkStatus string)

	// replicaSyncInfo adds what a sentinel needs to judge a replica as a
	// failover candidate: whether it ever completed a full sync with its
	// primary, and how long its link has been down. nil reports "not synced".
	replicaSyncInfo func() (initialSyncDone bool, linkDownSeconds int64)

	// replicas holds every attached replica's propagation channel, keyed by
	// an id assigned at REPLSYNC time; nextReplicaID is the next id to hand
	// out. Only ever touched from stateProcessor — same invariant as
	// everything else on Datastore — so no lock, despite being read from
	// infoCommand too (infoCommand itself only ever runs as a normal
	// command handler inside stateProcessor).
	replicas map[int64]*replicaBacklog
	// holding and held collect a transaction's writes for the replicas; see beginHold.
	holding       bool
	held          []replicatedCmd
	nextReplicaID int64
	// replicaOrigin is the origin each replica was last told its writes come
	// from; replicaPrincipal who each is attached on behalf of.
	replicaOrigin    map[int64]string
	replicaPrincipal map[int64]string
	// principalNextSync is the earliest a principal's next SYNC is accepted;
	// principalSyncInterval is the gap (zero disables, for tests).
	principalNextSync     map[string]time.Time
	principalSyncInterval time.Duration

	// selfOrigin names this node as the source of writes its own clients make;
	// replOrigin is the origin the replication stream says the writes it is
	// delivering came from; origin is the one in force for the command being
	// run. A replicated write whose origin is this node came round a loop.
	selfOrigin string
	replOrigin string
	origin     string

	// noEvict is set while a replicated write is applied, and whenever this node
	// is a replica: a replica evicting on its own account would differ from the
	// primary, which evicts for itself and sends the DELs.
	noEvict bool
	// quarantinedEntries is how many persisted entries are under the "q:" prefix:
	// ones that could not be read at a load and were set aside rather than lost
	// (see loadFromDisk). Set once, at startup.
	quarantinedEntries int
	// unreadableEntries is how many persisted values the database could not give back at the load
	// (a value-log entry that is cut off or fails its checksum): they are not loaded, and are left
	// on disk where they are, with their TTLs. Set once, at startup.
	unreadableEntries int
	// implicitChanges counts the keys removed on nobody's command (a lazy expiry
	// on a read, an eviction), which stateProcessor adds to its dirty count: only
	// commands in writeOps were counted, so a cache that mostly expires and evicts
	// went on holding its old data on disk past --save-min-changes.
	implicitChanges int
	// stopped is set by FINALSAVE: the final save has been made and the command
	// loop answers nothing else.
	stopped   bool
	isReplica func() bool
	// replicated is set while the command being run is one the primary sent, and
	// asReplica while this node is a replica or running such a command. Both are set
	// by the command loop, for the command only. On a replica the primary's clock
	// decides when a key has expired, not this node's: it learns of it by the DEL
	// the primary sends.
	replicated, asReplica bool
	// keptTTL is the names whose persisted TTL (an e: entry) was left on disk at load because
	// the value it belongs to could not be read, was set aside, or is newer than this build.
	// There is no value for it to be dropped with, so the first value made under such a name
	// must drop it: it would otherwise be attached to the new key by the next load. See claimName.
	keptTTL map[string]struct{}
	// unreadableValues is, by name, the persisted keys ("s:big") of values the database could not
	// give back at load. Left where they are they are reported at every start, so the first
	// value made under the name marks them for removal, as it does a kept TTL (see claimName); one of
	// the same type is then written over it.
	unreadableValues map[string][]string
	lastOverWarn     time.Time
	loopsDropped     int64
	// longKeysRefused counts the replicated writes refused for a key longer than maxKeyLen.
	longKeysRefused int64
	// The outcome of the last save, for INFO and for --stop-writes-on-save-error:
	// a failed save was logged and nothing else, and the server went on answering +OK to writes it could
	// not keep. Set on the stateProcessor goroutine only. "" is as good as saveStatusOK: nothing saved yet.
	lastSaveStatus string
	lastSaveError  string
	// stopWritesOnSaveError is whether a failed save refuses client writes (errMisconf) until one succeeds;
	// autoSave is whether periodic saving is on, which a failed save is then retried by. Set by main before
	// the processor starts: with --save-interval 0 nothing is promised to be saved but by SAVE, so a failed
	// one does not stop the server.
	stopWritesOnSaveError, autoSave bool
	writesRefused                   int64

	// nextSyncAllowed is the earliest moment REPLSYNC will take another full
	// snapshot; see syncCooldown. lastPopped is the members the most recent
	// SPOP removed, for replicationRewrite. Both stateProcessor-only.
	nextSyncAllowed time.Time
	syncInterval    time.Duration // floor for the SYNC cooldown; minSyncInterval unless a test overrides it
	// snapshotEstimateSum is the last sum snapshotEstimate made of the keyspace, at
	// snapshotEstimateAt, and snapshotEstimateTTL how long it is reused (0: never).
	snapshotEstimateSum int64
	snapshotEstimateAt  time.Time
	snapshotEstimateTTL time.Duration
	snapshotGate        *snapshotGate // bounds the snapshots held for replicas at once; nil: no limit
	lastPopped          []string
}

// cmdStat is a running mean, same minimal shape real Redis's own
// commandstats reports (calls + usec_per_call) — not the fuller windowed
// percentile view kryptonkv's own storage-layer metrics keep.
type cmdStat struct {
	calls   int64
	totalNs int64
}

// recordCmd records one completed call to a real registered command (never
// a pseudo-op) for INFO's "# Stats"/"# Commandstats" sections.
func (d *Datastore) recordCmd(op string, dur time.Duration) {
	d.totalCommandsProcessed++
	stat, exists := d.cmdStats[op]
	if !exists {
		stat = &cmdStat{}
		d.cmdStats[op] = stat
	}
	stat.calls++
	stat.totalNs += dur.Nanoseconds()
}

func NewDatastore() *Datastore {
	return &Datastore{
		keys:  make(map[string]*value),
		stale: make(map[string]struct{}),
		config: map[string]string{
			"maxmemory":        "0",
			"maxmemory-policy": "noeviction",
			"appendonly":       "no",
			"save":             "",
		},
		now:                   time.Now,
		startedAt:             time.Now(),
		versions:              make(map[string]int64),
		sizes:                 make(map[string]int64),
		evictionPolicy:        "noeviction",
		cmdStats:              make(map[string]*cmdStat),
		replicas:              make(map[int64]*replicaBacklog),
		syncInterval:          minSyncInterval,
		snapshotEstimateTTL:   defaultSnapshotEstimateTTL,
		replicaOrigin:         make(map[int64]string),
		replicaPrincipal:      make(map[int64]string),
		principalNextSync:     make(map[string]time.Time),
		principalSyncInterval: defaultPrincipalSyncInterval,
		execMaxTime:           defaultExecMaxTime,
		execMaxWork:           defaultExecMaxWork,
	}
}

// markStale records that name, a persisted key (already prefixed), no longer
// has an in-memory value, so the next save must delete it from disk.
func (d *Datastore) markStale(name string) {
	if _, ok := d.stale[name]; !ok {
		d.stale[name] = struct{}{}
		d.staleBytes += int64(len(name))
	}
}

// unmarkStale undoes markStale: name has a value again.
func (d *Datastore) unmarkStale(name string) {
	if _, ok := d.stale[name]; ok {
		delete(d.stale, name)
		d.staleBytes -= int64(len(name))
	}
}

// clearStale forgets every stale name, once a save has taken them over.
func (d *Datastore) clearStale() {
	// clear keeps every bucket the map has grown, so after a mass delete the set
	// stayed sized for all of it for good: a fresh map when it was a big one.
	if len(d.stale) >= mapShrinkMin {
		d.stale = make(map[string]struct{})
	} else {
		clear(d.stale)
	}
	d.staleBytes = 0
}

// shrinkMaps rebuilds the keyspace maps once they have emptied out (see
// shrinkIfSparse): after a mass expiry or delete, RANDOMKEY, SCAN, eviction and
// every walk of the keyspace still pay for buckets nothing is in. It runs between
// commands, never inside one, because some commands remove keys while ranging
// over d.keys. It costs a comparison when nothing has shrunk.
func (d *Datastore) shrinkMaps() {
	d.keysPeak = max(d.keysPeak, len(d.keys))
	d.sizesPeak = max(d.sizesPeak, len(d.sizes))
	d.volatilePeak = max(d.volatilePeak, len(d.volatile))
	d.keys = shrinkIfSparse(d.keys, &d.keysPeak)
	d.sizes = shrinkIfSparse(d.sizes, &d.sizesPeak)
	d.volatile = shrinkIfSparse(d.volatile, &d.volatilePeak)
}

// scanAdded, scanRemoved and dropScan keep the keyspace's scan log in step.
func (d *Datastore) scanAdded(key string) {
	if d.scan != nil && d.scan.add(key) {
		d.scan.compact(func(k string) bool { _, ok := d.keys[k]; return ok })
	}
}

func (d *Datastore) scanRemoved(key string) {
	if d.scan != nil && d.scan.removed(key) {
		d.scan.compact(func(k string) bool { _, ok := d.keys[k]; return ok })
	}
}

func (d *Datastore) dropScan() {
	if d.scan != nil {
		d.scanFloor = max(d.scanFloor, d.scan.next)
		d.scan = nil
	}
}

// applyWatchReleases lets go of the keys connections have stopped watching.
func (d *Datastore) applyWatchReleases() {
	if d.takeWatchReleases == nil {
		return
	}
	for _, key := range d.takeWatchReleases() {
		d.unwatch(key)
	}
}

// watch starts (or joins) tracking key for one more WATCHing connection and
// returns its current version, the baseline that connection's EXEC is checked
// against. versions entries exist only while a connection watches the key.
func (d *Datastore) watch(key string) int64 {
	if d.watchRefs == nil {
		d.watchRefs = make(map[string]int)
	}
	d.watchRefs[key]++
	if _, ok := d.versions[key]; !ok {
		d.versions[key] = 0
	}
	return d.versions[key]
}

// unwatch is watch's inverse: one connection no longer watches key, and when
// none do its version is dropped. Without that, every key ever WATCHed would be
// remembered — by name, up to 64 KB each — for the life of the process.
func (d *Datastore) unwatch(key string) {
	if n := d.watchRefs[key]; n > 1 {
		d.watchRefs[key] = n - 1
		return
	}
	delete(d.watchRefs, key)
	delete(d.versions, key)
}

// noteVolatile records whether key (holding v) has a TTL.
func (d *Datastore) noteVolatile(key string, v *value) {
	if v.expireAt == 0 {
		delete(d.volatile, key)
		return
	}
	if d.volatile == nil {
		d.volatile = make(map[string]struct{})
	}
	d.volatile[key] = struct{}{}
	d.pushTTL(key, v.expireAt)
}

// rebuildVolatile recomputes volatile from keys, after the keyspace was loaded
// or swapped for another.
func (d *Datastore) rebuildVolatile() {
	d.volatile = make(map[string]struct{})
	for k, v := range d.keys {
		if v.expireAt != 0 {
			d.volatile[k] = struct{}{}
		}
	}
	d.ttlHeap = nil // built again from the new index when it is next wanted
}

// ttlEntry is one deadline in ttlQueue: key was due at expireAt when the entry
// was pushed.
type ttlEntry struct {
	expireAt int64
	key      string
}

// ttlQueue is a min-heap of deadlines, soonest first and ties by key, which is
// the order volatile-ttl evicts in.
type ttlQueue []ttlEntry

func (q ttlQueue) Len() int { return len(q) }
func (q ttlQueue) Less(i, j int) bool {
	if q[i].expireAt != q[j].expireAt {
		return q[i].expireAt < q[j].expireAt
	}
	return q[i].key < q[j].key
}
func (q ttlQueue) Swap(i, j int) { q[i], q[j] = q[j], q[i] }
func (q *ttlQueue) Push(x any)   { *q = append(*q, x.(ttlEntry)) }
func (q *ttlQueue) Pop() any {
	old := *q
	n := len(old)
	x := old[n-1]
	old[n-1] = ttlEntry{}
	*q = old[:n-1]
	return x
}

// pushTTL records a key's new deadline in the heap, if there is one. An entry is
// never removed when the deadline it stands for goes (the key is deleted, or its
// TTL changed or cleared): soonestExpiring finds it out of date when it reaches
// the top and drops it. Entries only pile up faster than they leave when TTLs are
// changed over and over, so the heap is rebuilt from the index once it holds more
// than twice what it should. Under any other policy nothing reads it, so it is
// dropped rather than kept up to date.
func (d *Datastore) pushTTL(key string, expireAt int64) {
	if d.ttlHeap == nil {
		return
	}
	if d.evictionPolicy != "volatile-ttl" {
		d.ttlHeap = nil
		return
	}
	heap.Push(d.ttlHeap, ttlEntry{expireAt, key})
	if d.ttlHeap.Len() > 2*len(d.volatile)+1024 {
		d.buildTTLHeap()
	}
}

// buildTTLHeap makes the heap from the volatile index, so that it holds an entry
// for every key that has a TTL, at its current deadline.
func (d *Datastore) buildTTLHeap() {
	q := make(ttlQueue, 0, len(d.volatile))
	for k := range d.volatile {
		if v, ok := d.keys[k]; ok && v.expireAt != 0 {
			q = append(q, ttlEntry{v.expireAt, k})
		}
	}
	heap.Init(&q)
	d.ttlHeap = &q
}

// soonestExpiring returns the key with a TTL that expires first. It was a scan
// of every volatile key for each eviction, and then a sort of them all when more
// than one was needed: at capacity every write evicts, and with 1M of them a tiny
// SET took 800 ms. Now it is the top of a heap, and what stale entries it passes
// on the way are dropped for good.
func (d *Datastore) soonestExpiring() (string, bool) {
	if d.ttlHeap == nil {
		d.buildTTLHeap()
	}
	for d.ttlHeap.Len() > 0 {
		top := (*d.ttlHeap)[0]
		if v, ok := d.keys[top.key]; ok && v.expireAt == top.expireAt {
			return top.key, true
		}
		heap.Pop(d.ttlHeap)
	}
	return "", false
}

// takeChanged hands the changed set to a save that is about to write it and
// starts a fresh one.
func (d *Datastore) takeChanged() []string {
	keys := make([]string, 0, len(d.changed))
	for k := range d.changed {
		keys = append(keys, k)
	}
	d.changed = make(map[string]struct{})
	return keys
}

// restoreChanged puts keys back after a save that failed, so the next one
// writes them. A key that has been removed since needs nothing: that is in stale.
func (d *Datastore) restoreChanged(keys []string) {
	if d.changed == nil {
		d.changed = make(map[string]struct{}, len(keys))
	}
	for _, k := range keys {
		if _, ok := d.keys[k]; ok {
			d.changed[k] = struct{}{}
		}
	}
}

// touch records that key changed, for any connection currently WATCHing it,
// and — when a memory budget is configured — queues it for recomputeSize to
// account for once the command currently mutating it has finished. Only
// bumps an existing versions entry — see the versions field doc for why that
// bound matters. Every command handler mutates Datastore through one of
// mutable/replace/remove/setExpireAt, so calling touch from those four is a
// complete accounting of every way a key can change; no individual command
// needs to call this itself.
func (d *Datastore) touch(key string) {
	if d.changed == nil {
		d.changed = make(map[string]struct{})
	}
	d.changed[key] = struct{}{}
	if _, watched := d.versions[key]; watched {
		d.versions[key]++
	}
	if d.maxMemory > 0 {
		d.touched = append(d.touched, key)
	}
}

// What approxSize charges beyond the bytes of the data itself, measured on a
// running server (Go's maps and string headers cost far more than the payload
// of a small entry: a set of 1M 13-byte members takes ~72 bytes each). Without
// them a store full of small keys counted as a few percent of the memory it
// held, and --maxmemory protected nothing. Deliberately round and on the high
// side: --maxmemory is a budget to stay inside, not an exact measurement.
const (
	keyOverhead        = 300 // the *value, its map entries, and bookkeeping per key
	hashEntryOverhead  = 90
	setMemberOverhead  = 58
	zsetMemberOverhead = 58 // includes the 8-byte score
	listElemOverhead   = 24
	zsetOrderOverhead  = 24 // per member, while the cached order exists
)

func hashEntrySize(field, val string) int64 {
	return int64(len(field)+len(val)) + hashEntryOverhead
}
func setMemberSize(m string) int64  { return int64(len(m)) + setMemberOverhead }
func zsetMemberSize(m string) int64 { return int64(len(m)) + zsetMemberOverhead }
func listElemSize(e string) int64   { return int64(len(e)) + listElemOverhead }

// listAliased reports whether list still starts where pushFront and the head
// drops last left it in listBuf, so that the slots in front of it are free for
// pushFront to use. Any command that gave list a new array broke that.
func (v *value) listAliased() bool {
	return len(v.list) > 0 && v.listBuf != nil && v.listOff < len(v.listBuf) && &v.listBuf[v.listOff] == &v.list[0]
}

// setList replaces list, and lets go of listBuf if the new list is no longer in
// it: otherwise an array the list has moved out of, up to half as large again as
// the list, would stay held for as long as the key does.
func (v *value) setList(l []string) {
	v.list = l
	if v.listBuf != nil && !v.listAliased() {
		v.listBuf = nil
	}
}

// pushFront prepends vals so that the last of them comes first (LPUSH k a b c
// leaves [c b a ...]). It used to build a new slice of the whole list on every
// call: with 1M elements that was 5 ms and 16 MB a push, against 0.07 ms for RPUSH.
// Now the list is kept with free slots in front of it, and
// a push that fits in them copies only what it pushes. When it does not fit the
// list moves to a new array with room for half as many again, so a run of pushes
// copies the list once in every few hundred, not every time. The slots free in
// front also come from LPOP, which leaves them behind, so a queue that is
// pushed and popped at its head never copies at all.
func (v *value) pushFront(vals []string) {
	n := len(vals)
	if n == 0 {
		return
	}
	oldLen := len(v.list)
	if !v.listAliased() || v.listOff < n {
		extra := max(oldLen/2, 16)
		fresh := make([]string, extra+n+oldLen)
		copy(fresh[extra+n:], v.list)
		v.listBuf, v.listOff = fresh, extra+n
		v.list = fresh[v.listOff:]
	}
	off := v.listOff - n
	for i, val := range vals {
		v.listBuf[off+n-1-i] = val
	}
	v.list = v.listBuf[off : off+n+oldLen]
	v.listOff = off
}

// dropListHead removes the first n elements of v.list (n <= len(v.list)).
//
// Reslicing alone (list[n:]) leaves the dropped strings reachable through the
// backing array, so their bytes stay on the heap, outside the accounting, until
// an append happens to reallocate it: 100k popped 10 KB elements were 978 MB
// still held against 10 KB accounted. The dropped slots are
// cleared so the strings can be collected.
//
// The slots themselves (16 bytes each, in front of the list where cap cannot
// show them) are counted in deadHead, and once they outnumber the elements left,
// those are copied out and the old array can go too. The array is then never
// more than about twice what the list holds, however it got there: one big
// drop, or a long run of single pops. A copy of L elements takes at least L
// dropped since the last one, so it costs no more than the drops did.
func (v *value) dropListHead(n int) {
	aliased := v.listAliased()
	clear(v.list[:n])
	v.deadHead += n
	rest := v.list[n:]
	if v.deadHead >= len(rest) {
		rest = append([]string(nil), rest...)
		v.deadHead = 0
		v.listBuf = nil // the old array goes, and with it the room in front
		v.list = rest
		return
	}
	v.list = rest
	if aliased {
		v.listOff += n // the slots just cleared are free room in front of the list
	}
}

// listDropTail returns list without its last n elements, as dropListHead does for
// the first. The array a tail drop leaves behind is visible in cap, so the copy
// is made once what is left is a quarter of it: the same bound, and no
// thrashing for a list that goes back and forth around the line.
func listDropTail(list []string, n int) []string {
	keep := len(list) - n
	clear(list[keep:])
	rest := list[:keep]
	if keep <= cap(rest)/4 {
		return append([]string(nil), rest...)
	}
	return rest
}

// computePayload adds up a collection's accounted size from scratch.
func (v *value) computePayload() int64 {
	var size int64
	switch v.kind {
	case typeHash:
		for f, val := range v.hash {
			size += hashEntrySize(f, val)
		}
	case typeSet:
		for m := range v.set {
			size += setMemberSize(m)
		}
	case typeList:
		for _, e := range v.list {
			size += listElemSize(e)
		}
	case typeZSet:
		for m := range v.zset {
			size += zsetMemberSize(m)
		}
	default:
		// ignore
	}
	return size
}

// payloadSize is the accounted size of v's data: O(1) once known.
func (v *value) payloadSize() int64 {
	if v.kind == typeString {
		return int64(len(v.str)) + v.strSlack()
	}
	if !v.bytesOK {
		v.bytes, v.bytesOK = v.computePayload(), true
	}
	return v.bytes
}

// adjust applies a known change in payload size.
func (v *value) adjust(delta int64) {
	if v.bytesOK {
		v.bytes += delta
	}
}

// invalidateSize makes the next size query recompute from scratch, for a
// change too tangled to account for piece by piece.
func (v *value) invalidateSize() { v.bytesOK = false }

// hashPut, hashDelete, setAdd and setDelete are the only ways a handler may
// change a hash or set, so the accounted size stays exact.
func (v *value) hashPut(field, val string) {
	old, exists := v.hash[field]
	v.hash[field] = val
	if exists {
		v.adjust(int64(len(val) - len(old)))
	} else {
		v.adjust(hashEntrySize(field, val))
		v.scanAdded(field)
	}
}

func (v *value) hashDelete(field string) bool {
	old, ok := v.hash[field]
	if !ok {
		return false
	}
	v.mapPeak = max(v.mapPeak, len(v.hash))
	delete(v.hash, field)
	v.adjust(-hashEntrySize(field, old))
	v.scanRemoved(field)
	v.hash = shrinkCollIfSparse(v.hash, &v.mapPeak)
	return true
}

func (v *value) setAdd(member string) bool {
	if _, ok := v.set[member]; ok {
		return false
	}
	v.set[member] = struct{}{}
	v.adjust(setMemberSize(member))
	v.scanAdded(member)
	return true
}

func (v *value) setDelete(member string) bool {
	if _, ok := v.set[member]; !ok {
		return false
	}
	v.mapPeak = max(v.mapPeak, len(v.set))
	delete(v.set, member)
	v.adjust(-setMemberSize(member))
	v.scanRemoved(member)
	v.set = shrinkCollIfSparse(v.set, &v.mapPeak)
	return true
}

// scanAdded, scanRemoved and scanRemovedN keep the scan log, if there is one, in
// step with the names of a hash, set or sorted set.
func (v *value) scanAdded(name string) {
	if v.scan != nil && v.scan.add(name) {
		v.scan.compact(v.hasName)
	}
}

func (v *value) scanRemoved(name string) { v.scanRemovedN(1, int64(len(name))) }

// scanRemovedN is for n names, nameBytes long in all, that are already out of the
// collection.
func (v *value) scanRemovedN(n int, nameBytes int64) {
	if v.scan != nil && v.scan.removedN(n, nameBytes) {
		v.scan.compact(v.hasName)
	}
}

// hasName reports whether name is in this hash, set or sorted set.
func (v *value) hasName(name string) bool {
	switch v.kind {
	case typeHash:
		_, ok := v.hash[name]
		return ok
	case typeSet:
		_, ok := v.set[name]
		return ok
	case typeZSet:
		_, ok := v.zset[name]
		return ok
	default:
		// ignore
	}
	return false
}

// mapShrinkMin is the size below which a map that has emptied out is left alone:
// there is too little memory in it to be worth a copy.
const mapShrinkMin = 1024

// collShrinkMin is mapShrinkMin for the maps and the order cache of one hash, set or
// sorted set. A collection's table was counted by nothing but its live entries, so one
// that peaked just under mapShrinkMin and was cut to a member kept about 1,000 slots
// (80 KB for a hash) the accounting never saw, 150 to 250 times what it charged, which
// let --maxmemory be passed many times over without a refusal or an eviction.
// The keyspace maps are one set a database, so they keep the high
// threshold. At this one a table that is left is at most a few slots a member: a
// small, bounded multiple of what the entry is charged (a charge is about 400 bytes).
const collShrinkMin = 16

// shrinkIfSparse returns m, or a compacted copy of it once it holds under a
// quarter of the entries it once did (peak, kept up to date by the caller from
// before it deleted). A Go map never gives back the buckets of the entries
// deleted from it, so a set of 2M members cut to one went on costing what 2M do:
// 22 ms for SRANDMEMBER and 31 ms for SMEMBERS, which walk every bucket, and the
// memory too. A copy of what is left follows at least three
// times that many deletions, so it costs no more than they did.
func shrinkIfSparse[K comparable, V any](m map[K]V, peak *int) map[K]V {
	return shrinkIfSparseFrom(m, peak, mapShrinkMin)
}

// shrinkCollIfSparse is shrinkIfSparse for the map of one hash, set or sorted set.
func shrinkCollIfSparse[K comparable, V any](m map[K]V, peak *int) map[K]V {
	return shrinkIfSparseFrom(m, peak, collShrinkMin)
}

// shrinkIfSparseFrom is shrinkIfSparse for a map whose peak has to be at least
// minPeak to be worth a copy.
func shrinkIfSparseFrom[K comparable, V any](m map[K]V, peak *int, minPeak int) map[K]V {
	if *peak < minPeak || len(m) >= *peak/4 {
		return m
	}
	fresh := make(map[K]V, len(m))
	maps.Copy(fresh, m)
	*peak = len(fresh)
	return fresh
}

// clipIfSparse is shrinkIfSparse for a slice (the cached order of one sorted set, so it
// goes by collShrinkMin): a slice cut down keeps its backing
// array, so the cached order of a sorted set cut from a million members to one
// went on holding a million slots.
func clipIfSparse[T any](s []T) []T {
	if cap(s) < collShrinkMin || len(s) >= cap(s)/4 {
		return s
	}
	return append([]T(nil), s...)
}

// setStr replaces the string a value holds. Every write to str other than
// appendStr goes through it: it drops strbuf, the buffer APPEND left behind. A
// replacement that left it set kept the old buffer, up to twice the string's
// size, reachable and unaccounted (strSlack only counts a buffer str still
// aliases), so an APPENDed value edited in place held about three times what the
// store said.
func (v *value) setStr(s string) {
	v.str = s
	v.strbuf = nil
	v.strOwned = false
}

// disownStr is called wherever v.str is handed to something that keeps it after
// the command: from then on the bytes are shared, and an edit must copy them
// first (see strOwned).
func (v *value) disownStr() { v.strOwned = false }

// strAliased reports whether str is a view of strbuf, which is when strbuf is
// the string's own buffer and its spare capacity is the value's.
func (v *value) strAliased() bool {
	return v.strbuf != nil && len(v.strbuf) == len(v.str) && len(v.str) > 0 && unsafe.StringData(v.str) == &v.strbuf[0]
}

// ownedSlackKept is the spare capacity, beyond a quarter of the string, that an
// edit inside it leaves in place rather than trimming; see ownedBuf.
const ownedSlackKept = 4096

// ownedBuf returns the string as a buffer of n bytes (n at least len(v.str),
// and at least 1) that the caller may write to before returning: str is a view of
// it, so the writes are the value's new content. When the value already owns its
// bytes (strOwned) and the buffer has room, that is the buffer itself, and an
// edit costs the edit; otherwise it is one copy at the final size, which the value
// then owns. A 64 MiB value copied on every SETBIT cost about 17 ms each, and a
// queued EXEC of them held the writer for minutes.
//
// This is the one place that writes to bytes a string points at. It is safe
// because nothing else holds them while strOwned: see that field for what clears
// it.
func (v *value) ownedBuf(n int) []byte {
	cur := len(v.str)
	// An edit inside the string keeps a buffer only if it is not much bigger than
	// the string: APPEND leaves up to twice, and an edited string holding that
	// would be unaccounted memory. It is trimmed by one exact
	// copy, which the value then owns. An edit that grows the string takes
	// whatever room the buffer has, which is what makes a run of them cheap.
	if v.strOwned && v.strAliased() && cap(v.strbuf) >= n && (n > cur || cap(v.strbuf)-n <= n/4+ownedSlackKept) {
		buf := v.strbuf[:n]
		clear(buf[cur:]) // the padding is zeros whatever the spare capacity held
		v.strbuf = buf
		v.str = unsafe.String(&buf[0], n)
		return buf
	}
	room := n // room for growth only when the string is growing (as appendStr does)
	if n > cur {
		room = min(max(2*n, 64), max(n, maxBulkLength))
	}
	buf := make([]byte, n, room)
	copy(buf, v.str)
	v.strbuf, v.strOwned = buf, true
	v.str = unsafe.String(&buf[0], n)
	return buf
}

// strSlack is the unused capacity APPEND left behind v.str, which is memory
// the value holds.
func (v *value) strSlack() int64 {
	if v.strAliased() {
		return int64(cap(v.strbuf) - len(v.strbuf))
	}
	return 0
}

// appendStr appends s to the string in amortised O(len(s)): the bytes go into
// spare capacity behind str and str becomes a longer view of the same array, so
// a run of small appends no longer copies the whole value each time. This is
// safe because bytes of a string already handed out (by a save's copy, a COPY,
// a reply) are never overwritten — only the space past them is written, and
// anything else that changes the string replaces str, which breaks the alias
// and sends the next append to a fresh buffer.
func (v *value) appendStr(s string) {
	n := len(v.str) + len(s)
	if n == 0 {
		return
	}
	if v.strAliased() && cap(v.strbuf) >= n {
		v.strbuf = append(v.strbuf, s...)
	} else {
		grown := make([]byte, n, min(max(2*n, 64), max(n, maxBulkLength)))
		copy(grown, v.str)
		copy(grown[len(v.str):], s)
		v.strbuf = grown
		v.strOwned = true // a fresh buffer, held by nothing else
	}
	v.str = unsafe.String(&v.strbuf[0], len(v.strbuf))
}

// snapshotEstimate is what a snapshot of the whole keyspace costs to make and hold
// (see snapshotMemoryFactor), from the tracked size when --maxmemory keeps one and
// by adding the keys up otherwise. Runs on the writer.
//
// Adding the keys up costs the writer a turn proportional to the keyspace (92 ms at
// a million keys), and every SYNC that reaches the gate asked for it, a refused one
// too: twenty refusals from distinct users took 2.2 s of the writer's time. So the
// sum is kept for snapshotEstimateTTL and reused. A second-old
// size is as good as the exact one for deciding whether a snapshot fits.
func (store *Datastore) snapshotEstimate() int64 {
	if store.snapshotGate == nil {
		return 0 // nothing to compare it with
	}
	if store.maxMemory > 0 {
		return (store.memUsed - store.scanUsed) * snapshotMemoryFactor // a snapshot carries no scan log
	}
	now := time.Now()
	if store.snapshotEstimateTTL > 0 && !store.snapshotEstimateAt.IsZero() && now.Sub(store.snapshotEstimateAt) < store.snapshotEstimateTTL {
		return store.snapshotEstimateSum
	}
	used := int64(0)
	for key, v := range store.keys {
		used += liveSize(key, v)
	}
	store.snapshotEstimateSum, store.snapshotEstimateAt = used*snapshotMemoryFactor, now
	return store.snapshotEstimateSum
}

// defaultSnapshotEstimateTTL is how long a sum of the keyspace's sizes is reused by
// snapshotEstimate.
const defaultSnapshotEstimateTTL = time.Second

// approxSize estimates key+v's in-memory footprint: the key, the per-key
// overhead, and the value's payload with per-entry overhead (see the constants
// above). Still an estimate, not RSS.
func approxSize(key string, v *value) int64 {
	size := keyOverhead + int64(len(key)) + v.payloadSize()
	if v.kind == typeZSet && v.zsortedOK {
		// Capacity, not length: append leaves up to twice what is in use, and that
		// is memory the key holds.
		size += int64(cap(v.zsorted)) * zsetOrderOverhead
	}
	// And the scan log: its entries, and the names that have left the collection but not the log, which
	// only the log holds.
	size += scanBytes(v)
	size += int64(v.listFreeFront()) * listSlotBytes
	return size
}

// scanBytes is what v's scan log holds that the collection's own size does not show (see approxSize): the
// entries, and the names that have left the collection and are in the log alone.
func scanBytes(v *value) int64 {
	if v.scan == nil {
		return 0
	}
	return int64(len(v.scan.entries))*scanEntryOverhead + v.scan.deadBytes
}

// liveSize is approxSize without the scan log: what a copy of the value, or a snapshot of it, carries. A
// clone has no log (it is built when the clone is first scanned), and a snapshot holds the names and
// payloads only, so the log's entries, and above all the dead names a churned collection leaves in it
// (up to the live bytes of the collection, and a megabyte), are not part of what either costs. They were
// charged to COPY, to the *STORE commands and to the snapshot gate, which over-estimated by that much and
// sometimes refused or evicted for room that was not needed.
func liveSize(key string, v *value) int64 { return approxSize(key, v) - scanBytes(v) }

// listSlotBytes is the size of one slot of a list's backing array: a string header.
const listSlotBytes = 16

// listFreeFront is how many slots in front of a list's first element its backing
// array holds: the room pushFront keeps for LPUSH while the list is still in that
// array, and otherwise the slots head drops have left behind. That is up to a slot
// for each element, memory the key holds that its elements' own size does not show.
// deadHead is a hint that a command giving the list a new
// array can leave stale, so it is bounded by the length, which is what it can have
// reached when the list was last copied out.
func (v *value) listFreeFront() int {
	if v.kind != typeList {
		return 0
	}
	if v.listAliased() {
		return v.listOff
	}
	return min(v.deadHead, len(v.list))
}

// recomputeSize diffs key's current approximate size against its
// last-known one (from sizes) and applies the delta to memUsed. Called once
// per touched key after the command that touched it has fully finished
// mutating it — see touched's field doc for why that deferral is necessary
// — and immediately (not deferred) by evictUntilUnderBudget, whose loop
// condition needs memUsed accurate as each key is actually evicted.
func (d *Datastore) recomputeSize(key string) {
	old := d.sizes[key]
	oldScan := d.scanSizes[key]
	v, found := d.keys[key]
	if !found {
		d.memUsed -= old
		delete(d.sizes, key)
		d.scanUsed -= oldScan
		delete(d.scanSizes, key)
		return
	}
	newSize := approxSize(key, v)
	d.memUsed += newSize - old
	d.sizes[key] = newSize
	// What of newSize is the scan log, summed (scanUsed) so that a snapshot's estimate can leave it out
	// without walking the keyspace; kept only for the keys that have a log.
	if newScan := scanBytes(v); newScan > 0 {
		if d.scanSizes == nil {
			d.scanSizes = make(map[string]int64)
		}
		d.scanSizes[key] = newScan
		d.scanUsed += newScan - oldScan
	} else if oldScan > 0 {
		delete(d.scanSizes, key)
		d.scanUsed -= oldScan
	}
}

// drainTouched recomputes memUsed for every key touched by the command(s)
// just processed, then clears the queue. A no-op when no budget is
// configured — touched is never populated in that case, per touch().
func (d *Datastore) drainTouched() {
	if d.maxMemory == 0 {
		return
	}
	for _, key := range d.touched {
		d.recomputeSize(key)
	}
	d.touched = d.touched[:0]
	d.enforceBudget()
}

// drainTouchedFor is drainTouched for the command op has just run. A read can make
// a key bigger, by building an order cache (ZRANGE, ZRANK) or a scan log (HSCAN), and
// the new size is counted, but the budget is enforced only after a command that can
// write: a readonly user near --maxmemory could otherwise evict other keys by reading,
// each one a DEL to every replica. The next write's own check evicts if there is
// need.
func (d *Datastore) drainTouchedFor(op string) {
	if writeOps[op] {
		d.drainTouched()
		return
	}
	if d.maxMemory == 0 {
		return
	}
	for _, key := range d.touched {
		d.recomputeSize(key)
	}
	d.touched = d.touched[:0]
}

// estimateGrowth is an upper-ish bound on how much memUsed a growth op can add,
// from its arguments alone — the check has to be made before the handler runs,
// and a handler that adds a million members (or COPY of a huge key) must not be
// let through just because memUsed was under the line a moment earlier.
func (d *Datastore) estimateGrowth(op string, args []string) int64 {
	// What a copy of key costs: without its scan log, which a copy does not have (liveSize; R13-N4).
	keySize := func(k string) int64 {
		if n, ok := d.sizes[k]; ok {
			return n - d.scanSizes[k]
		}
		if v, ok := d.keys[k]; ok {
			return liveSize(k, v)
		}
		return 0
	}
	// destNameLen is the length of a *STORE command's destination, its first argument: the
	// name is part of what the key costs. Arguments are not yet
	// validated here, so there may be none.
	destNameLen := func(args []string) int64 {
		if len(args) == 0 {
			return 0
		}
		return int64(len(args[0]))
	}
	switch op {
	case "LMOVE", "SMOVE":
		// An element moves, so the two keys together grow by nothing: except that a
		// destination that does not exist is a new key. They were left out of the
		// growth ops on the premise that they only relocate data, and moving each
		// element of a list to a key of its own took memUsed to twelve times the
		// budget.
		if len(args) >= 2 && args[0] != args[1] {
			if _, ok := d.keys[args[1]]; !ok {
				return keyOverhead + int64(len(args[1]))
			}
		}
		return 0
	case "RENAME", "RENAMENX":
		// The value moves, and its name is part of what the key costs: a rename to a
		// name of up to 64 KB grew a key by that much with no check, and a hundred and
		// eighteen of them took memUsed from a 200 KB budget to 6 MB.
		// What the name adds, less what an existing destination gives back.
		if len(args) == 2 && args[0] != args[1] {
			if _, ok := d.keys[args[0]]; !ok {
				return 0 // no such key: the command says so, and adds nothing
			}
			grown := int64(len(args[1])) - int64(len(args[0]))
			if dest, ok := d.keys[args[1]]; ok {
				grown -= approxSize(args[1], dest)
			}
			return max(0, grown)
		}
		return 0
	case "COPY":
		// The value, and the destination's name, which is part of what its key costs: a copy
		// to a name of 60 KB was estimated at 300 bytes.
		if len(args) > 1 {
			return keySize(args[0]) + int64(len(args[1]))
		}
		if len(args) > 0 {
			return keySize(args[0])
		}
	case "SUNIONSTORE": // the destination may hold every source
		var n int64
		for _, k := range args[min(1, len(args)):] {
			n += keySize(k)
		}
		return n + keyOverhead + destNameLen(args)
	case "SINTERSTORE": // no larger than the smallest source
		var smallest int64 = -1
		for _, k := range args[min(1, len(args)):] {
			if n := keySize(k); smallest < 0 || n < smallest {
				smallest = n
			}
		}
		return max(smallest, 0) + keyOverhead + destNameLen(args)
	case "SDIFFSTORE": // no larger than the first source
		if len(args) > 1 {
			return keySize(args[1]) + keyOverhead + destNameLen(args)
		}
	case "SET":
		// What the key will be accounted at, less what it is now: the generic
		// estimate below charges every argument 90 bytes more, and so evicted keys at
		// capacity for room a SET never needed. An overwrite of
		// the same size adds nothing.
		if len(args) >= 2 {
			return max(0, keyOverhead+int64(len(args[0])+len(args[1]))-keySize(args[0]))
		}
	case "APPEND":
		// appendStr keeps spare capacity behind the string, up to as much again as it
		// holds, and that is what the pre-check used to leave out: a one-byte append to a
		// 1.5 MiB string passed as a few bytes and then took 1.5 MiB more.
		if len(args) == 2 {
			var current int64
			if v, ok := d.keys[args[0]]; ok {
				if v.kind != typeString {
					return 0 // WRONGTYPE: nothing is appended
				}
				current = int64(len(v.str))
				// It fits in the capacity it already has, which is already counted
				if v.strAliased() && int64(cap(v.strbuf)) >= current+int64(len(args[1])) {
					return 0
				}
			}
			if args[1] == "" && current > 0 {
				return 0
			}
			return d.stringGrowth(args[0], current+int64(len(args[1])))
		}
	case "MSET", "MSETNX":
		// Each pair is a key that may be new: keyOverhead and both of its strings, less what the key
		// is now. The generic estimate below charges one overhead for the whole command, and 3,000
		// one-byte pairs came out at 554,190 against 913,890 added.
		var n int64
		for i := 0; i+1 < len(args); i += 2 {
			n += max(0, keyOverhead+int64(len(args[i])+len(args[i+1]))-keySize(args[i]))
		}
		return n
	case "SETRANGE":
		if len(args) == 3 {
			if off, err := strconv.Atoi(args[1]); err == nil && off >= 0 {
				if args[2] == "" {
					return 0 // changes nothing
				}
				return d.stringGrowth(args[0], int64(off)+int64(len(args[2])))
			}
		}
	case "SETBIT":
		if len(args) == 3 {
			if off, err := strconv.Atoi(args[1]); err == nil && off >= 0 {
				return d.stringGrowth(args[0], int64(off)/8+1)
			}
		}
	}
	// Everything else adds about what it is sent, plus what each new entry
	// costs the store to hold.
	n := int64(keyOverhead)
	for _, a := range args {
		n += int64(len(a)) + hashEntryOverhead
	}
	return n
}

// stringGrowth is what a command that leaves the string at key newLen bytes long
// adds to memUsed: the difference from what the key holds now, and a new key's
// overhead if it holds nothing. It used to be newLen outright, so an edit inside
// a large value was counted as if it grew it by the whole value, and evicted
// other keys, or was refused, for nothing.
//
// A string that grows is given a buffer with room to grow in, up to twice its length
// (see ownedBuf), and that room is memory the key holds, so it is counted here too:
// SETBIT k 268435455 1 left a 32 MiB string in a 64 MiB buffer with --maxmemory 40mb
// at 1.6 times the limit.
func (d *Datastore) stringGrowth(key string, newLen int64) int64 {
	reserve := min(max(2*newLen, 64), max(newLen, int64(maxBulkLength)))
	if v, ok := d.keys[key]; ok && v.kind == typeString {
		if newLen <= int64(len(v.str)) {
			return 0
		}
		// Less the spare capacity already held, which the old buffer is accounted at and which
		// the new one replaces.
		return max(0, reserve-int64(len(v.str))-v.strSlack())
	}
	return reserve + keyOverhead + int64(len(key)) // a new key: its name is part of the cost too
}

// checkGrowthBudget reports whether op, about to run with args, may proceed:
// true if op isn't a growth op, no budget is configured, or usage plus what op
// can add fits — possibly after evicting (per the configured policy) to make
// room. False means the caller must reject op without ever running its handler.
func (d *Datastore) checkGrowthBudget(op string, args []string) bool {
	if d.maxMemory == 0 || !growthOps[op] {
		return true
	}
	need := d.estimateGrowth(op, args)
	if d.memUsed+need <= d.maxMemory {
		return true
	}
	if need == 0 && (op == "RENAME" || op == "RENAMENX") {
		return true // a rename that adds nothing is no reason to refuse, over budget or not
	}
	if need > d.maxMemory {
		// Not even an empty store would hold it, so no eviction can make room.
		// It used to evict everything it could first and refuse afterwards: one
		// 30-byte SETRANGE emptied the cache, each key lost also sent to the
		// replicas as a DEL.
		return false
	}
	if d.noEvict {
		return false // eviction here would differ from the primary, which sends its own DELs
	}
	return d.evictUntil(d.maxMemory - need)
}

// enforceBudget evicts, when the policy allows, until memUsed is back within
// maxMemory. The check before a command is an estimate; this catches what it
// let through, so a command cannot leave the store far past its budget.
func (d *Datastore) enforceBudget() {
	if d.noEvict {
		return
	}
	if d.maxMemory > 0 && d.memUsed > d.maxMemory && d.evictionPolicy != "noeviction" {
		d.evictUntil(d.maxMemory)
		d.touched = d.touched[:0] // evictions were accounted as they happened
	}
}

// queueSize schedules key's size to be recomputed without it having been
// changed — for a read that built something the key now holds (ZRANGE's order).
func (d *Datastore) queueSize(key string) {
	if d.maxMemory > 0 {
		d.touched = append(d.touched, key)
	}
}

// pickEvictionCandidate returns one key to evict per the configured
// policy, or ok=false if the policy is noeviction (or unrecognized) or
// nothing qualifies. allkeys-random/volatile-random reuse the same "Go's
// randomized map iteration order is the randomness source" trick already
// relied on for RANDOMKEY/HRANDFIELD/SRANDMEMBER — no new randomness
// machinery. volatile-ttl takes the top of a heap of deadlines.
func (d *Datastore) pickEvictionCandidate() (key string, ok bool) {
	switch d.evictionPolicy {
	case "allkeys-random":
		for k := range d.keys {
			return k, true
		}
	case "volatile-random":
		for k := range d.volatile {
			if v, exists := d.keys[k]; exists && v.expireAt != 0 {
				return k, true
			}
			delete(d.volatile, k) // out of step with keys; forget it
		}
	case "volatile-ttl":
		return d.soonestExpiring()
	}
	return "", false // noeviction, or an unrecognized policy
}

// evictUntil is evictUntilUnderBudget to an arbitrary ceiling, which checkGrowth
// lowers by what the pending command will add.
func (d *Datastore) evictUntil(limit int64) bool {
	for d.memUsed > limit {
		key, ok := d.pickEvictionCandidate()
		if !ok {
			return false
		}
		d.remove(key)
		d.propagate("DEL", []string{key})
		d.evictedKeys++
		d.implicitChanges++
		d.recomputeSize(key) // immediate, not deferred: this loop's condition needs memUsed accurate right now
	}
	return true
}

// get returns the value at key, lazily expiring it first if its TTL has
// passed — Redis's own passive-expiration model: an expired key behaves as
// absent from the moment it's checked, not from whenever a sweep reaches it.
// The one chokepoint lookup/mutable/typeCommand/delCommand and every TTL
// command goes through, so passive expiration is enforced in exactly one
// place rather than re-checked at every call site.
func (d *Datastore) get(key string) (v *value, found bool) {
	v, found = d.keys[key]
	if found && v.expireAt != 0 && d.now().UnixMilli() >= v.expireAt {
		// A replica does not expire a key itself. Applying what the primary sent, the
		// key is there until the primary says otherwise: it may have changed or removed
		// the deadline before its own clock got there, and a replica that deleted the
		// key first applied the rest of the stream to a key that is not there (an HSET
		// made a one-field hash, a PERSIST found nothing). For a client's read the key
		// is absent, as it is on the primary, but left in place for the primary's DEL.
		if d.replicated {
			d.keyspaceHits++
			return v, true
		}
		if d.asReplica {
			d.keyspaceMisses++
			return nil, false
		}
		d.remove(key)
		d.propagate("DEL", []string{key})
		d.expiredKeys++
		d.implicitChanges++
		d.keyspaceMisses++
		return nil, false
	}
	if found {
		d.keyspaceHits++
	} else {
		d.keyspaceMisses++
	}
	return v, found
}

// expireIfDue removes key, and sends the DEL for it, if it has passed its TTL, as a read
// of it would, but without counting a hit or a miss: WATCH and EXEC call it for the keys
// they are about, which is not a client's read. Expiry is what bumps a watched key's
// version, and only something that removes the key does it, so a watched key that had
// passed its TTL with nothing yet to remove it let an EXEC through that Redis aborts.
// A replica does not expire a key on its own account (see
// get), and so does nothing. The caller drains the keys this touched (drainTouched).
func (d *Datastore) expireIfDue(key string) {
	v, found := d.keys[key]
	if !found || v.expireAt == 0 || d.replicated || d.asReplica {
		return
	}
	if d.now().UnixMilli() < v.expireAt {
		return
	}
	d.remove(key)
	d.propagate("DEL", []string{key})
	d.expiredKeys++
	d.implicitChanges++
}

// lookup returns the value at key when it holds kind. found is false when the
// key is absent (or was just lazily expired). errReply is a non-empty RESP
// error when the key exists with a different kind, in which case the caller
// returns it verbatim.
func (d *Datastore) lookup(key string, kind valueType) (v *value, found bool, errReply string) {
	v, found = d.get(key)
	if !found {
		return nil, false, ""
	}
	if v.kind != kind {
		return nil, false, errWrongType
	}
	return v, true, ""
}

// lookupForWrite is lookup for a handler that may modify the value it gets in
// place (HDEL, SREM, LPOP, ZREM, ...), without the create-if-absent that
// mutable does. It does not touch the key, and the handler must, with store.touch
// (or remove, which does), once it has changed something and not before: WATCH,
// size accounting and the incremental save's changed set all learn of a change from
// touch, so a handler that edits a value in place and does not touch it leaves all
// three unaware of it, and one that touches without changing anything makes the
// next incremental save re-encode the whole collection and aborts every WATCHer
// of the key for nothing (HDEL of a field that is not there, an LREM that matches
// nothing, LPOP with a count of 0; review round 6, D-L2).
func (d *Datastore) lookupForWrite(key string, kind valueType) (v *value, found bool, errReply string) {
	return d.lookup(key, kind)
}

// expireCycleRound is how many TTL'd keys one round of an expire cycle looks at,
// and expireCycleMax the most one cycle looks at in all.
const (
	expireCycleRound = 1000
	expireCycleMax   = 20000
)

// expireCycle removes some of the keys past their TTL, each with a DEL for the
// replicas, and returns how many. It samples the keys that have one (the order of
// Go's map iteration, which starts somewhere different each time, is the
// randomness), goes on for another round while a quarter or more of the last was
// expired, and stops at expireCycleMax keys looked at. A volatile set smaller than
// a round is looked at whole.
func (d *Datastore) expireCycle() (removed int) {
	if d.asReplica {
		return 0 // the primary's cycle expires keys, and sends a DEL for each
	}
	now := d.now().UnixMilli()
	for examined := 0; examined < expireCycleMax; {
		round, expired := 0, 0
		for key := range d.volatile {
			if round == expireCycleRound {
				break
			}
			round++
			v, ok := d.keys[key]
			if !ok || v.expireAt == 0 { // out of step with keys; forget it
				delete(d.volatile, key)
				continue
			}
			if now >= v.expireAt {
				d.remove(key)
				d.propagate("DEL", []string{key})
				expired++
			}
		}
		examined += round
		removed += expired
		if round < expireCycleRound || expired*4 < round {
			break
		}
	}
	return removed
}

// mutableUntouched is mutable for a command that changes an existing value only
// sometimes (SADD of members already there, HSET of the value a field has, SETBIT of
// a bit already so, ZADD NX of members that exist): an existing key is not touched,
// and the handler touches it, with store.touch, once it has changed something (see
// lookupForWrite). A key that has to be created is not touched here either, and the
// handler's touch, which a command that creates a key always has cause for, covers
// it. touch made the next incremental save re-encode the whole value, 64 MiB for a
// SETBIT that set nothing, and aborted every WATCHer of the key.
func (d *Datastore) mutableUntouched(key string, kind valueType) (v *value, errReply string) {
	if existing, found := d.get(key); found {
		if existing.kind != kind {
			return nil, errWrongType
		}
		return existing, ""
	}
	return d.createEmpty(key, kind)
}

// createEmpty adds an empty value of kind at key, which must not exist, without
// touching it.
func (d *Datastore) createEmpty(key string, kind valueType) (v *value, errReply string) {
	if len(key) > maxKeyLen {
		return nil, errKeyTooLong
	}
	d.claimName(key)
	v = newEmptyValue(kind)
	d.keys[key] = v
	d.scanAdded(key)
	d.unmarkStale(kind.prefix() + key)
	return v, ""
}

// mutable returns the value at key, creating an empty one of kind if absent
// (or just lazily expired). errReply is non-empty (WRONGTYPE) when the key
// exists with a different kind, in which case nothing is created.
func (d *Datastore) mutable(key string, kind valueType) (v *value, errReply string) {
	v, _, errReply = d.mutableExisted(key, kind)
	return v, errReply
}

// mutableExisted is mutable that also says whether the key was there. The answer comes
// from the same look-up that creates the value, so that it cannot differ from what
// that found: INCR asked has() first and mutable() after, each reading the clock, and a
// key whose TTL ran out between the two was reported as there and then made empty, which
// is a stored "" that the increment refused as not a number, forever.
func (d *Datastore) mutableExisted(key string, kind valueType) (v *value, existed bool, errReply string) {
	existing, found := d.get(key)
	if found {
		if existing.kind != kind {
			return nil, false, errWrongType
		}
		d.touch(key)
		return existing, true, ""
	}
	v, errReply = d.createEmpty(key, kind)
	if errReply != "" {
		return nil, false, errReply
	}
	d.touch(key)
	return v, false, ""
}

// The values of rdb_last_bgsave_status, Redis's field and its wording: "err" is a save that failed, and
// "incomplete" one that wrote everything but values too large for a database or keys too long for one (the
// rest is on disk, and that does not stop writes: nothing about it gets better by refusing them).
const (
	saveStatusOK         = "ok"
	saveStatusIncomplete = "incomplete"
	saveStatusErr        = "err"
)

// recordSave books the outcome of a save of any kind: a background or periodic one, a SAVE, the final one.
func (d *Datastore) recordSave(err error) {
	var tooLarge *oversizedValuesError
	switch {
	case err == nil:
		d.lastSaveStatus, d.lastSaveError = saveStatusOK, ""
		return
	case errors.As(err, &tooLarge):
		d.lastSaveStatus = saveStatusIncomplete
	default:
		d.lastSaveStatus = saveStatusErr
	}
	// One short line: INFO is line-based, and a path in an error can be long. And without the paths: INFO is
	// open to every role, and an I/O or permission error carries the store's directory. The whole error is in
	// the log, and in the reply to a SAVE.
	msg := strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f {
			return ' '
		}
		return r
	}, grpcserver.SafeText(err))
	if len(msg) > 300 {
		msg = msg[:300] + "..."
	}
	d.lastSaveError = msg
}

// batchHasWrite is whether any command queued for an EXEC changes the data.
func batchHasWrite(batch []queuedCommand) bool {
	for _, qc := range batch {
		if writeOps[qc.Op] {
			return true
		}
	}
	return false
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// saveStatus is the status of the last save, "ok" before any.
func (d *Datastore) saveStatus() string {
	if d.lastSaveStatus == "" {
		return saveStatusOK
	}
	return d.lastSaveStatus
}

// writesStopped is whether client writes are refused for want of a save that worked.
func (d *Datastore) writesStopped() bool {
	return d.stopWritesOnSaveError && d.saveStatus() == saveStatusErr
}

// noteRefusedKey says so when a write from the primary's stream was refused for its key being too
// long to persist. The reply goes nowhere (the stream is forwarded fire-and-forget), so the write
// was dropped without a word and this replica differs from its primary for that key. A primary
// that accepts longer keys than this build does is the cause.
func (d *Datastore) noteRefusedKey(reply string) {
	if reply != errKeyTooLong {
		return
	}
	if d.longKeysRefused++; d.longKeysRefused == 1 || d.longKeysRefused%10000 == 0 {
		log.Printf("WARNING: replication: a write from the primary was refused because its key is longer than the %d bytes this build can store (%d so far); the write was not applied, so this replica differs from its primary for that key. The primary accepts longer keys than this build does", maxKeyLen, d.longKeysRefused)
	}
}

// maxKeyLen is the longest key the store accepts. Persistence prefixes every
// key with a 2-byte type tag and Badger rejects any stored key over 65000
// bytes, so a longer one would be accepted in memory and then fail every
// later save — and with it every other key in the same batch.
const maxKeyLen = 65000 - 2

// checkKeys returns errKeyTooLong if any of keys can't be persisted, else "".
// Commands that write through replace call it before changing anything, so a
// multi-key write is all-or-nothing; mutable does the same check itself.
func checkKeys(keys ...string) string {
	for _, k := range keys {
		if len(k) > maxKeyLen {
			return errKeyTooLong
		}
	}
	return ""
}

// replace stores v at key whatever was there before, recording the previous
// kind's persisted key as stale when the kind changed, and the previous
// expiry's persisted key as stale when the new value carries no TTL forward
// (plain SET always clears a prior TTL unless the caller copies it in via
// KEEPTTL). This is SET's type-agnostic overwrite.
func (d *Datastore) replace(key string, v *value) {
	if len(key) > maxKeyLen {
		// Every caller checks first (checkKeys), so that a multi-key write is all or nothing; one that
		// forgot would store a key no save can write. runCommand turns this into an internal error.
		panic(fmt.Sprintf("replace: a key of %d bytes, longer than the %d a database can store: the command did not call checkKeys", len(key), maxKeyLen))
	}
	d.claimName(key)
	_, existed := d.keys[key]
	if old, found := d.keys[key]; found {
		if old.kind != v.kind {
			d.markStale(old.kind.prefix() + key)
		}
		if old.expireAt != 0 && v.expireAt == 0 {
			d.markStale(expirePrefix + key)
		}
	}
	d.keys[key] = v
	if !existed {
		d.scanAdded(key)
	}
	d.noteVolatile(key, v)
	d.unmarkStale(v.kind.prefix() + key)
	if v.expireAt != 0 {
		d.unmarkStale(expirePrefix + key)
	}
	d.touch(key)
}

// claimName is called when a value is made under key. A TTL that was kept on disk for an
// unreadable value of that name (see keptTTL) belongs to that value and not to this one, so
// it is marked for removal; setting a TTL on the new value un-marks it again.
func (d *Datastore) claimName(key string) {
	if _, kept := d.keptTTL[key]; kept {
		delete(d.keptTTL, key)
		d.markStale(expirePrefix + key)
	}
	if persisted, ok := d.unreadableValues[key]; ok {
		delete(d.unreadableValues, key)
		for _, pk := range persisted {
			d.markStale(pk) // the caller un-marks the one it writes
		}
	}
}

// remove deletes key from the keyspace whatever type it holds, recording its
// persisted name (and, if it carried a TTL, its persisted expiry name too) as
// stale so the next save drops both from disk. Reports whether the key was
// there to begin with. Marking a key that was never persisted is harmless:
// the removal is a no-op delete on a name that isn't on disk.
func (d *Datastore) remove(key string) bool {
	v, found := d.keys[key]
	if !found {
		return false
	}
	delete(d.keys, key)
	d.scanRemoved(key)
	delete(d.volatile, key)
	d.markStale(v.kind.prefix() + key)
	if v.expireAt != 0 {
		d.markStale(expirePrefix + key)
	}
	d.touch(key)
	delete(d.changed, key) // gone: the save learns of it from stale, not from changed
	return true
}

// setExpireAt sets (ms > 0) or clears (ms == 0) key's TTL in place. Reports
// false if key doesn't exist (after lazy expiration) — EXPIRE/PERSIST/etc. on
// a missing key do nothing, matching Redis.
func (d *Datastore) setExpireAt(key string, ms int64) bool {
	v, found := d.get(key)
	if !found {
		return false
	}
	old := v.expireAt
	v.expireAt = ms
	d.noteVolatile(key, v)
	switch {
	case ms == 0 && old != 0:
		d.markStale(expirePrefix + key)
	case ms != 0:
		d.unmarkStale(expirePrefix + key)
	}
	d.touch(key)
	return true
}

// ttlMillis returns the milliseconds remaining until key expires: -2 if it
// doesn't exist, -1 if it has no TTL, else the (non-negative) remainder.
func (d *Datastore) ttlMillis(key string) int64 {
	v, found := d.get(key)
	if !found {
		return -2
	}
	if v.expireAt == 0 {
		return -1
	}
	remaining := v.expireAt - d.now().UnixMilli()
	if remaining < 0 {
		remaining = 0 // get() would have lazily expired it otherwise
	}
	return remaining
}

type CommandHandler func(store *Datastore, args []string) string

// command registry
var commandRegistry = map[string]CommandHandler{
	"PING":             pingCommand,
	"GET":              getCommand,
	"SET":              setCommand,
	"HSET":             hsetCommand,
	"HGET":             hgetCommand,
	"SADD":             saddCommand,
	"TYPE":             typeCommand,
	"DEL":              delCommand,
	"HDEL":             hdelCommand,
	"SREM":             sremCommand,
	"SELECT":           selectCommand,
	"CONFIG":           configCommand,
	"EXPIRE":           expireCommand,
	"PEXPIRE":          pexpireCommand,
	"EXPIREAT":         expireatCommand,
	"PEXPIREAT":        pexpireatCommand,
	"TTL":              ttlCommand,
	"PTTL":             pttlCommand,
	"PERSIST":          persistCommand,
	"EXPIRETIME":       expiretimeCommand,
	"SETEX":            setexCommand,
	"PSETEX":           psetexCommand,
	"GETEX":            getexCommand,
	"LPUSH":            lpushCommand,
	"RPUSH":            rpushCommand,
	"LPOP":             lpopCommand,
	"RPOP":             rpopCommand,
	"LRANGE":           lrangeCommand,
	"LLEN":             llenCommand,
	"LREM":             lremCommand,
	"LSET":             lsetCommand,
	"LINSERT":          linsertCommand,
	"LTRIM":            ltrimCommand,
	"LMOVE":            lmoveCommand,
	"ZADD":             zaddCommand,
	"ZSCORE":           zscoreCommand,
	"ZRANGE":           zrangeCommand,
	"ZRANGEBYSCORE":    zrangebyscoreCommand,
	"ZRANK":            zrankCommand,
	"ZREM":             zremCommand,
	"ZINCRBY":          zincrbyCommand,
	"ZCARD":            zcardCommand,
	"ZCOUNT":           zcountCommand,
	"ZREMRANGEBYSCORE": zremrangebyscoreCommand,
	"ZREMRANGEBYRANK":  zremrangebyrankCommand,
	"GETSET":           getsetCommand,
	"GETDEL":           getdelCommand,
	"APPEND":           appendCommand,
	"STRLEN":           strlenCommand,
	"SETNX":            setnxCommand,
	"SETRANGE":         setrangeCommand,
	"GETRANGE":         getrangeCommand,
	"INCR":             incrCommand,
	"DECR":             decrCommand,
	"INCRBY":           incrbyCommand,
	"DECRBY":           decrbyCommand,
	"INCRBYFLOAT":      incrbyfloatCommand,
	"MSET":             msetCommand,
	"MSETNX":           msetnxCommand,
	"MGET":             mgetCommand,
	"HEXISTS":          hexistsCommand,
	"HLEN":             hlenCommand,
	"HKEYS":            hkeysCommand,
	"HVALS":            hvalsCommand,
	"HGETALL":          hgetallCommand,
	"HMSET":            hmsetCommand,
	"HMGET":            hmgetCommand,
	"HSETNX":           hsetnxCommand,
	"HINCRBY":          hincrbyCommand,
	"HINCRBYFLOAT":     hincrbyfloatCommand,
	"HSTRLEN":          hstrlenCommand,
	"HRANDFIELD":       hrandfieldCommand,
	"SMEMBERS":         smembersCommand,
	"SISMEMBER":        sismemberCommand,
	"SMISMEMBER":       smismemberCommand,
	"SCARD":            scardCommand,
	"SPOP":             spopCommand,
	"SRANDMEMBER":      srandmemberCommand,
	"SMOVE":            smoveCommand,
	"SUNION":           sunionCommand,
	"SINTER":           sinterCommand,
	"SDIFF":            sdiffCommand,
	"SUNIONSTORE":      sunionstoreCommand,
	"SINTERSTORE":      sinterstoreCommand,
	"SDIFFSTORE":       sdiffstoreCommand,
	"SINTERCARD":       sintercardCommand,
	"UNLINK":           unlinkCommand,
	"EXISTS":           existsCommand,
	"KEYS":             keysCommand,
	"RENAME":           renameCommand,
	"RENAMENX":         renamenxCommand,
	"RANDOMKEY":        randomkeyCommand,
	"DBSIZE":           dbsizeCommand,
	"FLUSHDB":          flushdbCommand,
	"FLUSHALL":         flushallCommand,
	"COPY":             copyCommand,
	"ECHO":             echoCommand,
	"TIME":             timeCommand,
	"LASTSAVE":         lastsaveCommand,
	"INFO":             infoCommand,
	"SCAN":             scanCommand,
	"HSCAN":            hscanCommand,
	"SSCAN":            sscanCommand,
	"ZSCAN":            zscanCommand,
	"SETBIT":           setbitCommand,
	"GETBIT":           getbitCommand,
	"BITCOUNT":         bitcountCommand,
}

// COMMAND is registered here rather than in the commandRegistry literal
// above: commandCommand calls allCommandNames, which reads commandRegistry,
// and storing that reference directly in the literal makes the compiler see
// a variable-initialization cycle (commandRegistry -> commandCommand ->
// allCommandNames -> commandRegistry) even though nothing is actually called
// during initialization. init() runs after all package-level vars are set,
// so assigning here sidesteps that dependency graph entirely.
func init() {
	commandRegistry["COMMAND"] = commandCommand
}

func pingCommand(store *Datastore, args []string) string {
	if len(args) > 0 {
		return store.boundedBulk(args[0])
	}
	return pongReply
}

// setCommand implements SET key value [NX | XX] [EX sec | PX ms | EXAT ts |
// PXAT ts | KEEPTTL]. Redis's GET option is deliberately not implemented —
// it's orthogonal to expiry and not part of the bug this rewrite fixes (SET
// silently ignoring every option past the first two args). The plain 2-arg
// call is unaffected: no options means no TTL, matching prior behavior.
func setCommand(store *Datastore, args []string) string {
	if len(args) < 2 {
		return wrongArgs("set")
	}
	key, val := args[0], args[1]

	var (
		nx, xx, keepttl bool
		haveExpire      bool
		targetMs        int64
	)
	for i := 2; i < len(args); i++ {
		switch asciiUpper(args[i]) {
		case "NX":
			if xx {
				return errSyntax
			}
			nx = true
		case "XX":
			if nx {
				return errSyntax
			}
			xx = true
		case "KEEPTTL":
			if haveExpire {
				return errSyntax
			}
			keepttl = true
		case "EX", "PX", "EXAT", "PXAT":
			if keepttl || haveExpire {
				return errSyntax
			}
			if i+1 >= len(args) {
				return errSyntax
			}
			n, err := strconv.ParseInt(args[i+1], 10, 64)
			if err != nil {
				return errNotInteger
			}
			// All four forms take a strictly positive argument (as in Redis):
			// a zero deadline would otherwise read as "no TTL" and quietly
			// store the key forever.
			if n <= 0 {
				return invalidExpireErr("set")
			}
			var ok bool
			if targetMs, ok = ttlDeadline(store.now().UnixMilli(), n, args[i]); !ok {
				return invalidExpireErr("set")
			}
			haveExpire = true
			i++
		default:
			return errSyntax
		}
	}

	if errReply := checkKeys(key); errReply != "" {
		return errReply
	}

	existing, found := store.get(key)
	if nx && found {
		return nilBulk
	}
	if xx && !found {
		return nilBulk
	}

	newVal := &value{kind: typeString, str: val}
	switch {
	case keepttl && found:
		newVal.expireAt = existing.expireAt
	case haveExpire:
		newVal.expireAt = targetMs
	}

	// A target already in the past means the key must not exist afterward —
	// same as EXPIRE with a due/past deadline.
	if newVal.expireAt != 0 && newVal.expireAt <= store.now().UnixMilli() && !store.replicated {
		store.remove(key) // in case it existed under a different kind/value
		return okReply
	}
	store.replace(key, newVal)
	return okReply
}

func getCommand(store *Datastore, args []string) string {
	if len(args) < 1 {
		return wrongArgs("get")
	}
	v, found, errReply := store.lookup(args[0], typeString)
	if errReply != "" {
		return errReply
	}
	if !found {
		return nilBulk
	}
	return store.boundedBulk(v.str)
}

// hsetCommand implements HSET key field value [field value ...], replying with
// the number of fields that were created: updating an existing field counts 0,
// as in Redis. The argument count is checked before the key is touched, so a
// dangling field neither stores the pairs before it nor leaves an empty hash
// behind.
func hsetCommand(store *Datastore, args []string) string {
	if len(args) < 3 || len(args)%2 == 0 {
		return wrongArgs("hset")
	}

	v, errReply := store.mutableUntouched(args[0], typeHash)
	if errReply != "" {
		return errReply
	}

	added, changed := 0, false
	for i := 1; i < len(args); i += 2 {
		// Checked per pair, not against the hash as it was on entry, so a field
		// repeated within one command counts once.
		old, exists := v.hash[args[i]]
		if !exists {
			added++
		}
		if !exists || old != args[i+1] {
			changed = true
		}
		v.hashPut(args[i], args[i+1])
	}
	if changed {
		store.touch(args[0])
	}
	return integer(added)
}

func hgetCommand(store *Datastore, args []string) string {
	if len(args) < 2 {
		return wrongArgs("hget")
	}
	key, field := args[0], args[1]

	v, found, errReply := store.lookup(key, typeHash)
	if errReply != "" {
		return errReply
	}
	if !found {
		return nilBulk
	}
	val, exists := v.hash[field]
	if !exists {
		return nilBulk
	}
	return store.boundedBulk(val)
}

// hdelCommand implements HDEL key field [field ...], replying with the number
// of fields that were actually present. As in Redis, a hash left with no
// fields stops existing: the key is removed from the keyspace so TYPE reports
// none and the persisted h: entry is dropped on the next save.
func hdelCommand(store *Datastore, args []string) string {
	if len(args) < 2 {
		return wrongArgs("hdel")
	}
	key, fields := args[0], args[1:]

	v, found, errReply := store.lookupForWrite(key, typeHash)
	if errReply != "" {
		return errReply
	}
	if !found {
		return integer(0)
	}

	removed := 0
	for _, field := range fields {
		if v.hashDelete(field) {
			removed++
		}
	}
	if removed > 0 {
		store.touch(key)
	}
	if len(v.hash) == 0 {
		store.remove(key)
	}
	return integer(removed)
}

func typeCommand(store *Datastore, args []string) string {
	if len(args) < 1 {
		return wrongArgs("type")
	}
	v, found := store.get(args[0])
	if !found {
		return noneReply
	}
	return "+" + v.kind.String() + "\r\n"
}

// delCommand implements DEL key [key ...], replying with the number of keys
// that existed. Like Redis's DEL it is type-agnostic — no WRONGTYPE, whatever
// the key holds goes. Routed through get() first so a key that's logically
// expired but not yet swept reports as already-gone (0), not deleted (1).
func delCommand(store *Datastore, args []string) string {
	if len(args) < 1 {
		return wrongArgs("del")
	}
	removed := 0
	for _, key := range args {
		if _, found := store.get(key); found {
			store.remove(key)
			removed++
		}
	}
	return integer(removed)
}

func saddCommand(store *Datastore, args []string) string {
	if len(args) < 2 {
		return wrongArgs("sadd")
	}
	key, members := args[0], args[1:]

	v, errReply := store.mutableUntouched(key, typeSet)
	if errReply != "" {
		return errReply
	}

	added := 0
	for _, member := range members {
		if v.setAdd(member) {
			added++
		}
	}
	if added > 0 {
		store.touch(key)
	}
	return integer(added) // Integer reply of members added
}

// sremCommand implements SREM key member [member ...], replying with the
// number of members that were actually present. As in Redis, an empty set
// stops existing: the key is removed from the keyspace so TYPE reports none
// and the persisted z: entry is dropped on the next save.
func sremCommand(store *Datastore, args []string) string {
	if len(args) < 2 {
		return wrongArgs("srem")
	}
	key, members := args[0], args[1:]

	v, found, errReply := store.lookupForWrite(key, typeSet)
	if errReply != "" {
		return errReply
	}
	if !found {
		return integer(0)
	}

	removed := 0
	for _, member := range members {
		if v.setDelete(member) {
			removed++
		}
	}
	if removed > 0 {
		store.touch(key)
	}
	if len(v.set) == 0 {
		store.remove(key)
	}
	return integer(removed)
}

// selectCommand implements SELECT index. There is only one logical DB — the
// keyspace unification pass collapsed Strings/Hashes/Sets into one namespace
// — so anything but 0 is out of range, matching Redis's own wording for an
// unconfigured index.
func selectCommand(store *Datastore, args []string) string {
	if len(args) != 1 {
		return wrongArgs("select")
	}
	if args[0] != "0" {
		return "-ERR DB index is out of range\r\n"
	}
	return okReply
}

// configCommand implements CONFIG GET/SET over store.config's small known-key
// set. Anything else (bare CONFIG, an unknown subcommand) names the problem
// rather than guessing.
func configCommand(store *Datastore, args []string) string {
	if len(args) < 1 {
		return wrongArgs("config")
	}
	switch asciiUpper(args[0]) {
	case "GET":
		return configGet(store, args[1:])
	case "SET":
		return configSet(store, args[1:])
	default:
		return fmt.Sprintf("-ERR Unknown CONFIG subcommand or wrong number of arguments for '%s'\r\n", safeEcho(args[0]))
	}
}

// configGet matches each known config key against every pattern (glob
// semantics, see glob.go), returning a
// deduped, key-sorted array of alternating key/value bulk strings.
//
// The patterns are compiled one at a time and each is dropped once it has been tried, and the loop stops
// as soon as every key has matched. A compiled pattern costs about 2.4 KB for 9 bytes on the wire, and the
// command may carry a million of them: all compiled up front, a 7 MB command held 2.3 GB.
// The length limit is still checked for every pattern before any match, so an overlong one is refused
// wherever it is.
func configGet(store *Datastore, patterns []string) string {
	if len(patterns) < 1 {
		return wrongArgs("config|get")
	}
	for _, pattern := range patterns {
		if len(pattern) > maxPatternLen {
			return errPatternTooLong
		}
	}
	keys := make([]string, 0, len(store.config))
	for key := range store.config {
		keys = append(keys, key)
	}
	sort.Strings(keys)

	matched := make([]bool, len(keys))
	remaining := len(keys)
	for _, pattern := range patterns {
		if remaining == 0 {
			break
		}
		m := compileGlob(pattern)
		for i, key := range keys {
			if !matched[i] && m.matches(key) {
				matched[i] = true
				remaining--
			}
		}
	}

	var elems []string
	for i, key := range keys {
		if matched[i] {
			elems = append(elems, bulkString(key), bulkString(store.config[key]))
		}
	}
	return arrayReply(elems...)
}

// configSet sets exactly one known key to a new value. Redis 7's multi-pair
// form isn't supported — one pair is all any of the "worth doing first"
// clients actually send.
// validEvictionPolicies are the maxmemory-policy values this server
// actually enforces — see pickEvictionCandidate. Real Redis's LRU/LFU
// policy names are deliberately not accepted here rather than silently
// treated as noeviction (see the plan's Known gaps on why LRU/LFU aren't
// implemented): CONFIG SET should fail loud on a policy this server can't
// honor, not pretend to.
var validEvictionPolicies = map[string]bool{
	"noeviction":      true,
	"allkeys-random":  true,
	"volatile-random": true,
	"volatile-ttl":    true,
}

// configSet updates a known CONFIG key. appendonly and save are refused (above). maxmemory and maxmemory-policy are
// the two with a real side effect — every other key is just the string
// CONFIG GET reads back, but these two also drive checkGrowthBudget's
// enforcement, so they're parsed and validated rather than stored verbatim.
func configSet(store *Datastore, args []string) string {
	if len(args) != 2 {
		return wrongArgs("config|set")
	}
	key := asciiLower(args[0])
	if _, known := store.config[key]; !known {
		return fmt.Sprintf("-ERR Unknown CONFIG parameter '%s'\r\n", safeEcho(args[0]))
	}
	switch key {
	case "maxmemory":
		n, err := parseByteSize(args[1])
		if err != nil {
			return errNotInteger
		}
		store.maxMemory = n
		// Sizes are tracked only while a budget is set, so turning one on (or
		// changing it) has to account for what is already stored; without this
		// the budget starts at zero used however full the store is.
		if n > 0 {
			rebuildSizes(store)
			store.enforceBudget()
		} else {
			store.memUsed, store.sizes, store.touched = 0, make(map[string]int64), nil
			store.scanUsed, store.scanSizes = 0, nil
		}
	case "maxmemory-policy":
		if !validEvictionPolicies[args[1]] {
			return errUnknownPolicy
		}
		store.evictionPolicy = args[1]
	case "appendonly", "save":
		// Persistence follows the --persist-* and --save-* startup flags, and nothing here
		// changes it. These used to answer +OK and be read back by CONFIG GET, so an
		// operator who ran CONFIG SET save "" to stop saving, or appendonly yes for a
		// write-ahead log, was told it was done and was not. Setting
		// one to what it already says changes nothing and is accepted.
		if args[1] != store.config[key] {
			return fmt.Sprintf("-ERR CONFIG SET %s is not supported: persistence is set by the server's startup flags\r\n", key)
		}
	}
	store.config[key] = args[1]
	return okReply
}

// parseByteSize parses a plain byte count or a Redis-style suffixed size —
// b/k/kb/m/mb/g/gb, case-insensitive, all treated as binary (1024-based):
// this doesn't distinguish redis.conf's base-10 "k" from base-2 "kb" the
// way real Redis does (see Known gaps). A size that doesn't fit in an int64
// once multiplied is an error, not a wrapped value: "9999999999gb" used to
// come out negative and make every later write fail with OOM.
func parseByteSize(s string) (int64, error) {
	s = strings.TrimSpace(s)
	units := []struct {
		suffix     string
		multiplier int64
	}{
		{"gb", 1024 * 1024 * 1024},
		{"g", 1024 * 1024 * 1024},
		{"mb", 1024 * 1024},
		{"m", 1024 * 1024},
		{"kb", 1024},
		{"k", 1024},
		{"b", 1},
	}
	lower := asciiLower(s)
	for _, u := range units {
		if strings.HasSuffix(lower, u.suffix) {
			numPart := strings.TrimSpace(s[:len(s)-len(u.suffix)])
			n, err := strconv.ParseInt(numPart, 10, 64)
			if err != nil || n < 0 || n > math.MaxInt64/u.multiplier {
				return 0, fmt.Errorf("invalid size %q", s)
			}
			return n * u.multiplier, nil
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("invalid size %q", s)
	}
	return n, nil
}

// allCommandNames lists every command the server accepts: commandRegistry's
// data-plane commands plus the connection-plane ones intercepted in
// handleConnection before ever reaching commandRegistry. Sorted because
// map iteration order is randomised and COMMAND's output should be stable.
func allCommandNames() []string {
	names := make([]string, 0, len(commandRegistry)+12)
	for name := range commandRegistry {
		names = append(names, name)
	}
	names = append(names, "AUTH", "HELLO", "QUIT", "CLIENT", "SHUTDOWN", "BGSAVE", "RESET",
		"MULTI", "EXEC", "DISCARD", "WATCH", "ACL")
	sort.Strings(names)
	return names
}

// commandCommand implements COMMAND / COMMAND COUNT / COMMAND DOCS. Arity and
// flags are placeholders — nothing in this codebase tracks real per-command
// metadata — and COMMAND DOCS is always empty; both are still valid RESP, so
// a client that merely probes on connect (e.g. redis-cli's COMMAND DOCS)
// stops hard-erroring, which is the actual bar this command needs to clear.
func commandCommand(store *Datastore, args []string) string {
	if len(args) == 0 {
		names := allCommandNames()
		entries := make([]string, len(names))
		for i, name := range names {
			entries[i] = arrayReply(bulkString(name), integer(-1), emptyArray, integer(0), integer(0), integer(0))
		}
		return arrayReply(entries...)
	}
	switch asciiUpper(args[0]) {
	case "COUNT":
		return integer(len(allCommandNames()))
	case "DOCS":
		return emptyArray
	default:
		return fmt.Sprintf("-ERR Unknown subcommand or wrong number of arguments for '%s'\r\n", safeEcho(args[0]))
	}
}

// expireCondition reports whether newMs satisfies cond ("", "NX", "XX",
// "GT", "LT") against the key's current TTL, currentMs (0 = no TTL). A key
// with no TTL is "infinite" for GT/LT purposes, matching Redis: GT never
// fires against a no-TTL key, LT always does.
func expireCondition(cond string, currentMs, newMs int64) bool {
	switch cond {
	case "NX":
		return currentMs == 0
	case "XX":
		return currentMs != 0
	case "GT":
		return currentMs != 0 && newMs > currentMs
	case "LT":
		return currentMs == 0 || newMs < currentMs
	default:
		return true
	}
}

// deadlineMs turns a TTL argument n, counted in units of unitMs milliseconds,
// into an absolute expiry in Unix milliseconds: n units from nowMs, or n units
// since the epoch when absolute. ok is false if the arithmetic would overflow
// int64. A wrapped result is not harmless: it comes out negative, which reads
// as a deadline long past and silently deletes the key (or, for an absolute
// form, as "no TTL"), so overflow is reported as an invalid expire time, the
// way Redis does.
func deadlineMs(nowMs, n, unitMs int64, absolute bool) (int64, bool) {
	if n > math.MaxInt64/unitMs || n < math.MinInt64/unitMs {
		return 0, false
	}
	d := n * unitMs
	if absolute {
		return d, true
	}
	if (d > 0 && nowMs > math.MaxInt64-d) || (d < 0 && nowMs < math.MinInt64-d) {
		return 0, false
	}
	return nowMs + d, true
}

// ttlDeadline is deadlineMs for the SET/GETEX option names EX, PX, EXAT and
// PXAT.
func ttlDeadline(nowMs, n int64, option string) (int64, bool) {
	switch asciiUpper(option) {
	case "EX":
		return deadlineMs(nowMs, n, 1000, false)
	case "PX":
		return deadlineMs(nowMs, n, 1, false)
	case "EXAT":
		return deadlineMs(nowMs, n, 1000, true)
	case "PXAT":
		return deadlineMs(nowMs, n, 1, true)
	}
	return 0, false
}

// expireGeneric implements EXPIRE/PEXPIRE/EXPIREAT/PEXPIREAT: unit converts
// args[1] to milliseconds, absolute selects whether args[1] is a duration
// (added to now) or an already-absolute deadline. An optional trailing
// NX/XX/GT/LT (Redis 7's conditional forms) gates whether the new deadline
// is actually applied. A deadline already due deletes the key immediately —
// matching Redis's own EXPIRE-with-a-past-time-is-DEL behavior.
func expireGeneric(store *Datastore, args []string, name string, unit time.Duration, absolute bool) string {
	if len(args) < 2 || len(args) > 3 {
		return wrongArgs(name)
	}
	n, err := strconv.ParseInt(args[1], 10, 64)
	if err != nil {
		return errNotInteger
	}
	cond := ""
	if len(args) == 3 {
		cond = asciiUpper(args[2])
		if cond != "NX" && cond != "XX" && cond != "GT" && cond != "LT" {
			return fmt.Sprintf("-ERR Unsupported option %s\r\n", safeEcho(args[2]))
		}
	}

	targetMs, ok := deadlineMs(store.now().UnixMilli(), n, int64(unit/time.Millisecond), absolute)
	if !ok {
		return invalidExpireErr(name)
	}

	v, found := store.get(args[0])
	if !found {
		return integer(0)
	}
	if !expireCondition(cond, v.expireAt, targetMs) {
		return integer(0)
	}
	if targetMs <= store.now().UnixMilli() && !store.replicated {
		store.remove(args[0])
		return integer(1)
	}
	store.setExpireAt(args[0], targetMs)
	return integer(1)
}

func expireCommand(store *Datastore, args []string) string {
	return expireGeneric(store, args, "expire", time.Second, false)
}

func pexpireCommand(store *Datastore, args []string) string {
	return expireGeneric(store, args, "pexpire", time.Millisecond, false)
}

func expireatCommand(store *Datastore, args []string) string {
	return expireGeneric(store, args, "expireat", time.Second, true)
}

func pexpireatCommand(store *Datastore, args []string) string {
	return expireGeneric(store, args, "pexpireat", time.Millisecond, true)
}

// ttlCommand replies with seconds remaining, rounded to the nearest second
// ((ms+500)/1000, matching Redis's own rounding rather than truncating).
func ttlCommand(store *Datastore, args []string) string {
	if len(args) != 1 {
		return wrongArgs("ttl")
	}
	ms := store.ttlMillis(args[0])
	if ms < 0 {
		return integer64(ms)
	}
	return integer64((ms + 500) / 1000) // int64: int is 32 bits on a 386 or arm build
}

func pttlCommand(store *Datastore, args []string) string {
	if len(args) != 1 {
		return wrongArgs("pttl")
	}
	return integer64(store.ttlMillis(args[0]))
}

// persistCommand implements PERSIST key, clearing any TTL. Replies 1 if a
// TTL was actually removed, 0 otherwise (absent key or no TTL to begin with).
func persistCommand(store *Datastore, args []string) string {
	if len(args) != 1 {
		return wrongArgs("persist")
	}
	v, found := store.get(args[0])
	if !found || v.expireAt == 0 {
		return integer(0)
	}
	store.setExpireAt(args[0], 0)
	return integer(1)
}

// expiretimeCommand replies with the absolute unix-seconds deadline, or
// -1/-2 with the same meaning as TTL/PTTL.
func expiretimeCommand(store *Datastore, args []string) string {
	if len(args) != 1 {
		return wrongArgs("expiretime")
	}
	v, found := store.get(args[0])
	if !found {
		return integer(-2)
	}
	if v.expireAt == 0 {
		return integer(-1)
	}
	return integer64(v.expireAt / 1000)
}

// setexGeneric implements SETEX/PSETEX: SET plus a mandatory positive TTL in
// one op. Rejects n <= 0 with Redis's own wording rather than silently
// accepting a nonsensical or immediately-expiring duration.
func setexGeneric(store *Datastore, args []string, name string, unit time.Duration) string {
	if len(args) != 3 {
		return wrongArgs(name)
	}
	n, err := strconv.ParseInt(args[1], 10, 64)
	if err != nil {
		return errNotInteger
	}
	if n <= 0 {
		return invalidExpireErr(name)
	}
	targetMs, ok := deadlineMs(store.now().UnixMilli(), n, int64(unit/time.Millisecond), false)
	if !ok {
		return invalidExpireErr(name)
	}
	if errReply := checkKeys(args[0]); errReply != "" {
		return errReply
	}
	store.replace(args[0], &value{kind: typeString, str: args[2], expireAt: targetMs})
	return okReply
}

func setexCommand(store *Datastore, args []string) string {
	return setexGeneric(store, args, "setex", time.Second)
}

func psetexCommand(store *Datastore, args []string) string {
	return setexGeneric(store, args, "psetex", time.Millisecond)
}

// getexCommand implements GETEX key [EX sec | PX ms | EXAT ts | PXAT ts |
// PERSIST]. With no options it behaves exactly like GET — TTL untouched —
// which is easy to get backwards, since every other GETEX form exists
// specifically to mutate TTL.
func getexCommand(store *Datastore, args []string) string {
	if len(args) < 1 {
		return wrongArgs("getex")
	}
	key := args[0]
	v, found, errReply := store.lookup(key, typeString)
	if errReply != "" {
		return errReply
	}
	if !found {
		return nilBulk
	}
	// Before the TTL is touched: a reply that is refused must not have changed anything.
	reply := store.boundedBulk(v.str)
	if reply == errReplyTooLarge {
		return reply
	}

	if len(args) > 1 {
		switch asciiUpper(args[1]) {
		case "PERSIST":
			if len(args) != 2 {
				return wrongArgs("getex")
			}
			store.setExpireAt(key, 0)
		case "EX", "PX", "EXAT", "PXAT":
			if len(args) != 3 {
				return wrongArgs("getex")
			}
			n, err := strconv.ParseInt(args[2], 10, 64)
			if err != nil {
				return errNotInteger
			}
			if n <= 0 {
				return invalidExpireErr("getex")
			}
			targetMs, ok := ttlDeadline(store.now().UnixMilli(), n, args[1])
			if !ok {
				return invalidExpireErr("getex")
			}
			if targetMs <= store.now().UnixMilli() {
				store.remove(key)
				return reply // the read already happened, matching Redis
			}
			store.setExpireAt(key, targetMs)
		default:
			return errSyntax
		}
	}
	return reply
}

// normalizeRange applies Redis's LRANGE/ZRANGE/LTRIM index rules: negative
// indices count from the end, bounds clamp into range. Returns start > stop
// when there's nothing to return (an empty collection, or a range that
// clamps to nothing) — callers check that and reply however their command's
// "nothing here" case works (empty array, OK-and-remove-the-key, etc.).
func normalizeRange(start, stop, length int) (int, int) {
	if length == 0 {
		return 0, -1
	}
	if start < 0 {
		start += length
		if start < 0 {
			start = 0
		}
	}
	if stop < 0 {
		stop += length
	}
	if stop >= length {
		stop = length - 1
	}
	if start > stop {
		return 0, -1
	}
	return start, stop
}

// zmember is one sortedZMembers entry.
type zmember struct {
	member string
	score  float64
}

// zmemberLess is Redis's sorted-set order: score ascending, ties broken by
// member name ascending.
func zmemberLess(a, b zmember) bool {
	if a.score != b.score {
		return a.score < b.score
	}
	return a.member < b.member
}

// sortedZMembers returns zset's members in that order, freshly sorted. Used
// where there is no value to cache the order on; ZRANGE and the other
// commands that read by position or score range use value.zsetSorted instead.
func sortedZMembers(zset map[string]float64) []zmember {
	members := make([]zmember, 0, len(zset))
	for m, s := range zset {
		members = append(members, zmember{member: m, score: s})
	}
	sort.Slice(members, func(i, j int) bool { return zmemberLess(members[i], members[j]) })
	return members
}

// zsetSorted returns the members in order, building the cache if it is not
// there. The slice is the cache itself: callers read it and must not keep it
// across a write.
func (v *value) zsetSorted() []zmember {
	if !v.zsortedOK {
		v.zsorted = sortedZMembers(v.zset)
		v.zsortedOK = true
	}
	return v.zsorted
}

// zsetInvalidate drops the cached order, for a change to many members at once.
func (v *value) zsetInvalidate() {
	v.zsorted, v.zsortedOK = nil, false
}

// zsetIndex is where m belongs in the cached order: the first position not
// ordered before it.
func (v *value) zsetIndex(m zmember) int {
	return sort.Search(len(v.zsorted), func(i int) bool { return !zmemberLess(v.zsorted[i], m) })
}

// zsetScoreWindow is the half-open range [lo, hi) of the cached order whose scores
// are within the bounds, found by two binary searches. The cache must be there
// (zsortedOK). ZCOUNT, ZREMRANGEBYSCORE and ZRANGEBYSCORE walked or scanned the
// whole set for what two searches give.
func (v *value) zsetScoreWindow(minScore float64, minExcl bool, maxScore float64, maxExcl bool) (lo, hi int) {
	members := v.zsorted
	lo = sort.Search(len(members), func(i int) bool {
		if minExcl {
			return members[i].score > minScore
		}
		return members[i].score >= minScore
	})
	hi = sort.Search(len(members), func(i int) bool {
		if maxExcl {
			return members[i].score >= maxScore
		}
		return members[i].score > maxScore
	})
	return lo, max(lo, hi)
}

// zsetSet sets member's score, keeping the cached order if there is one: a
// binary search and a move of the tail instead of a re-sort on the next read.
func (v *value) zsetSet(member string, score float64) {
	old, existed := v.zset[member]
	v.zset[member] = score
	if !existed {
		v.adjust(zsetMemberSize(member))
		v.scanAdded(member)
	}
	if !v.zsortedOK {
		return
	}
	if existed {
		i := v.zsetIndex(zmember{member, old})
		if i >= len(v.zsorted) || v.zsorted[i].member != member {
			v.zsetInvalidate() // out of step; rebuild on the next read rather than trust it
			return
		}
		// Move the one entry from where it was to where it belongs, shifting only
		// what lies between the two: a score that changes a little (an increment, a
		// leaderboard) costs a few slots, where taking the entry out and putting it
		// back moved the whole tail twice, 2 ms a write on a million members.
		j := v.zsetIndex(zmember{member, score}) // computed with the old entry still in place
		entry := zmember{member, score}
		if j <= i {
			copy(v.zsorted[j+1:i+1], v.zsorted[j:i])
			v.zsorted[j] = entry
		} else {
			copy(v.zsorted[i:j-1], v.zsorted[i+1:j])
			v.zsorted[j-1] = entry
		}
		return
	}
	i := v.zsetIndex(zmember{member, score})
	v.zsorted = append(v.zsorted, zmember{})
	copy(v.zsorted[i+1:], v.zsorted[i:])
	v.zsorted[i] = zmember{member, score}
}

// zsetRemove deletes member, keeping the cached order if there is one. It
// reports whether the member was there.
func (v *value) zsetRemove(member string) bool {
	old, existed := v.zset[member]
	if !existed {
		return false
	}
	v.mapPeak = max(v.mapPeak, len(v.zset))
	delete(v.zset, member)
	v.zset = shrinkCollIfSparse(v.zset, &v.mapPeak)
	v.adjust(-zsetMemberSize(member))
	v.scanRemoved(member)
	if v.zsortedOK {
		i := v.zsetIndex(zmember{member, old})
		if i >= len(v.zsorted) || v.zsorted[i].member != member {
			v.zsetInvalidate()
		} else {
			v.zsorted = clipIfSparse(append(v.zsorted[:i], v.zsorted[i+1:]...))
		}
	}
	return true
}

// zsetBulkEdit is how many members a command may change one by one before it
// changes the cached order in one pass instead (see zsetBulk): each in-place
// change moves the tail of the cache, so a large batch would cost more than that.
const zsetBulkEdit = 16

// zsetBulk runs edit, which changes the members listed (and no others) through
// zsetSet and zsetRemove, and keeps the cached order if there is one. A batch of
// more than zsetBulkEdit members used to drop the cache, and the next ZRANK,
// ZRANGE or ZCOUNT sorted the whole set again: 52 ms for a ZADD and a ZCOUNT at
// 200,000 members. Now the batch's own entries are sorted and merged into the
// cache in one pass over it.
func (v *value) zsetBulk(members []string, edit func()) {
	if !v.zsortedOK || len(members) <= zsetBulkEdit {
		edit() // nothing cached, or few enough to move one by one
		return
	}
	prev := v.zsorted
	was := make(map[string]float64, len(members)) // the scores the members had, of those that were there
	for _, m := range members {
		if s, ok := v.zset[m]; ok {
			was[m] = s
		}
	}
	v.zsorted, v.zsortedOK = nil, false // while edit changes the map alone

	edit()

	var drop, add []zmember // the entries of prev that are stale, and what replaces them
	done := make(map[string]struct{}, len(members))
	for _, m := range members {
		if _, dup := done[m]; dup {
			continue
		}
		done[m] = struct{}{}
		before, existed := was[m]
		now, exists := v.zset[m]
		if existed && exists && before == now {
			continue
		}
		if existed {
			drop = append(drop, zmember{m, before})
		}
		if exists {
			add = append(add, zmember{m, now})
		}
	}
	// A batch that changed nothing, or only a few entries (more members than that
	// were named, but most were absent or already as asked), leaves the cache as it
	// was or edits it in place. The merge below allocates a whole new order, 24 MB
	// and 25 ms at a million members, for what 17 ZREMs of absent members or a ZADD
	// that changes nothing do; and replacing the cache with a copy of exact capacity
	// moved the key's accounted size for no change.
	if changes := len(drop) + len(add); changes <= zsetBulkEdit {
		v.zsorted, v.zsortedOK = prev, true
		for _, d := range drop {
			i := v.zsetIndex(d)
			if i >= len(v.zsorted) || v.zsorted[i] != d {
				v.zsetInvalidate()
				return
			}
			v.zsorted = append(v.zsorted[:i], v.zsorted[i+1:]...)
		}
		for _, a := range add {
			i := v.zsetIndex(a)
			v.zsorted = append(v.zsorted, zmember{})
			copy(v.zsorted[i+1:], v.zsorted[i:])
			v.zsorted[i] = a
		}
		if len(v.zsorted) != len(v.zset) {
			v.zsetInvalidate() // the cache was not what the set said it was
		}
		return
	}
	sort.Slice(drop, func(i, j int) bool { return zmemberLess(drop[i], drop[j]) })
	sort.Slice(add, func(i, j int) bool { return zmemberLess(add[i], add[j]) })

	merged := make([]zmember, 0, max(0, len(prev)-len(drop))+len(add))
	i, di, ai := 0, 0, 0
	for i < len(prev) || ai < len(add) {
		if i < len(prev) && di < len(drop) && prev[i] == drop[di] {
			i++
			di++
			continue
		}
		if i < len(prev) && (ai >= len(add) || !zmemberLess(add[ai], prev[i])) {
			merged = append(merged, prev[i])
			i++
		} else {
			merged = append(merged, add[ai])
			ai++
		}
	}
	if di != len(drop) || len(merged) != len(v.zset) {
		return // the cache was not what the set said it was: leave it dropped, to be rebuilt on the next read
	}
	v.zsorted, v.zsortedOK = merged, true
}

// parseScoreRange parses a ZRANGEBYSCORE/ZCOUNT-style bound: "-inf", "+inf"
// (or "inf"), "(score" (exclusive), or "score" (inclusive) — Redis's actual
// bound syntax for both commands.
func parseScoreRange(s string) (score float64, exclusive bool, err error) {
	switch s {
	case "-inf":
		return math.Inf(-1), false, nil
	case "+inf", "inf":
		return math.Inf(1), false, nil
	}
	// NaN is refused as a bound: every comparison with it is false, so a NaN upper
	// bound excludes nothing, and ZREMRANGEBYSCORE z -inf nan removed every member.
	if strings.HasPrefix(s, "(") {
		v, err := strconv.ParseFloat(s[1:], 64)
		if err == nil && math.IsNaN(v) {
			err = strconv.ErrSyntax
		}
		return v, true, err
	}
	v, err := strconv.ParseFloat(s, 64)
	if err == nil && math.IsNaN(v) {
		err = strconv.ErrSyntax
	}
	return v, false, err
}

// inScoreRange reports whether score falls within [min,max], honoring
// exclusivity at either end — shared by ZRANGEBYSCORE and ZCOUNT.
func inScoreRange(score, min float64, minExcl bool, max float64, maxExcl bool) bool {
	if minExcl {
		if score <= min {
			return false
		}
	} else if score < min {
		return false
	}
	if maxExcl {
		if score >= max {
			return false
		}
	} else if score > max {
		return false
	}
	return true
}

// lpushCommand implements LPUSH key value [value ...]. Each value is pushed
// one at a time, matching Redis's documented one-at-a-time semantics:
// LPUSH k a b c leaves the list as [c, b, a].
func lpushCommand(store *Datastore, args []string) string {
	if len(args) < 2 {
		return wrongArgs("lpush")
	}
	v, errReply := store.mutable(args[0], typeList)
	if errReply != "" {
		return errReply
	}
	// LPUSH k a b c leaves [c, b, a, ...old], and has to cost what it pushes, not
	// the length of the list: see pushFront.
	vals := args[1:]
	v.pushFront(vals)
	for _, val := range vals {
		v.adjust(listElemSize(val))
	}
	return integer(len(v.list))
}

// rpushCommand implements RPUSH key value [value ...]: RPUSH k a b c leaves
// the list as [a, b, c].
func rpushCommand(store *Datastore, args []string) string {
	if len(args) < 2 {
		return wrongArgs("rpush")
	}
	v, errReply := store.mutable(args[0], typeList)
	if errReply != "" {
		return errReply
	}
	v.setList(append(v.list, args[1:]...))
	for _, val := range args[1:] {
		v.adjust(listElemSize(val))
	}
	return integer(len(v.list))
}

// listPopGeneric implements LPOP/RPOP key [count]. fromHead selects which
// end elements are removed from. With no count, pops one element and
// replies a bulk string (or nilBulk if the key's absent). With a count, pops
// up to count (clamped to the list's length) and replies an array — or
// nilArray if the key's absent, distinct from the empty array a count of 0
// (or more than available) on an existing key would give.
func listPopGeneric(store *Datastore, args []string, name string, fromHead bool) string {
	if len(args) < 1 || len(args) > 2 {
		return wrongArgs(name)
	}
	key := args[0]
	hasCount := len(args) == 2
	count := 1
	if hasCount {
		n, err := strconv.Atoi(args[1])
		if err != nil {
			return errNotInteger
		}
		if n < 0 {
			return errMustBePositive
		}
		count = n
	}

	v, found, errReply := store.lookupForWrite(key, typeList)
	if errReply != "" {
		return errReply
	}
	if !found {
		if hasCount {
			return nilArray
		}
		return nilBulk
	}

	if count > len(v.list) {
		count = len(v.list)
	}

	var popped []string
	if fromHead {
		popped = append([]string(nil), v.list[:count]...)
	} else {
		popped = append([]string(nil), v.list[len(v.list)-count:]...)
		for i, j := 0, len(popped)-1; i < j; i, j = i+1, j-1 {
			popped[i], popped[j] = popped[j], popped[i]
		}
	}
	// The reply is built, and held to --max-reply-bytes, before anything is
	// removed: what a pop removes is gone, so a reply that turns out too large cannot
	// be refused afterwards. LPOP of 100 elements of 100 bytes returned 10,996 bytes
	// with the limit at 1,000.
	reply, errReply := store.poppedReply(popped, hasCount)
	if errReply != "" {
		return errReply
	}

	if count > 0 {
		store.touch(key)
	}
	if fromHead {
		v.dropListHead(count)
	} else {
		v.setList(listDropTail(v.list, count))
	}
	for _, p := range popped {
		v.adjust(-listElemSize(p))
	}
	if len(v.list) == 0 {
		store.remove(key)
	}
	return reply
}

// poppedReply is the reply to a pop of the given elements, a bulk string for a pop
// with no count and an array for one with a count, or errReplyTooLarge if it would
// go over the limit; nothing has been removed yet.
func (store *Datastore) poppedReply(popped []string, hasCount bool) (reply, errReply string) {
	if !hasCount {
		if !store.newReplyBudget().take(len(popped[0]) + bulkOverhead) {
			return "", errReplyTooLarge
		}
		return bulkString(popped[0]), ""
	}
	w := store.newArrayWriter(len(popped))
	for _, p := range popped {
		if !w.bulk(p) {
			return "", errReplyTooLarge
		}
	}
	return w.reply(), ""
}

func lpopCommand(store *Datastore, args []string) string {
	return listPopGeneric(store, args, "lpop", true)
}

func rpopCommand(store *Datastore, args []string) string {
	return listPopGeneric(store, args, "rpop", false)
}

func lrangeCommand(store *Datastore, args []string) string {
	if len(args) != 3 {
		return wrongArgs("lrange")
	}
	start, err := strconv.Atoi(args[1])
	if err != nil {
		return errNotInteger
	}
	stop, err := strconv.Atoi(args[2])
	if err != nil {
		return errNotInteger
	}

	v, found, errReply := store.lookup(args[0], typeList)
	if errReply != "" {
		return errReply
	}
	if !found {
		return emptyArray
	}

	start, stop = normalizeRange(start, stop, len(v.list))
	if start > stop {
		return emptyArray
	}

	w := store.newArrayWriter(stop - start + 1)
	for _, item := range v.list[start : stop+1] {
		if !w.bulk(item) {
			return errReplyTooLarge
		}
	}
	return w.reply()
}

func llenCommand(store *Datastore, args []string) string {
	if len(args) != 1 {
		return wrongArgs("llen")
	}
	v, found, errReply := store.lookup(args[0], typeList)
	if errReply != "" {
		return errReply
	}
	if !found {
		return integer(0)
	}
	return integer(len(v.list))
}

// lremCommand implements LREM key count value. count > 0 removes the first
// count occurrences head-to-tail; count < 0 removes the first |count|
// occurrences tail-to-head; count == 0 removes every occurrence.
func lremCommand(store *Datastore, args []string) string {
	if len(args) != 3 {
		return wrongArgs("lrem")
	}
	key, target := args[0], args[2]
	count, err := strconv.Atoi(args[1])
	if err != nil {
		return errNotInteger
	}

	v, found, errReply := store.lookupForWrite(key, typeList)
	if errReply != "" {
		return errReply
	}
	if !found {
		return integer(0)
	}

	removed := 0
	switch {
	case count >= 0:
		limit := count // 0 means unlimited, matched by never hitting the cap below
		// Nothing is allocated until the first match: a list copied in full for an
		// element that is not in it was a million slots of garbage per LREM.
		first := slices.Index(v.list, target)
		if first < 0 {
			break
		}
		result := make([]string, 0, len(v.list))
		result = append(result, v.list[:first]...)
		for _, item := range v.list[first:] {
			if item == target && (limit == 0 || removed < limit) {
				removed++
				continue
			}
			result = append(result, item)
		}
		if removed > 0 {
			v.setList(result)
		}
	default:
		// Removing from the tail: find the leftmost of the last -count
		// matches first, then drop matches at or after it in one forward
		// pass (deleting in place shifted the tail once per removal).
		limit := -count
		if count == math.MinInt { // -count overflows to itself; this asks for the most there can be
			limit = math.MaxInt
		}
		cut := len(v.list)
		for i := len(v.list) - 1; i >= 0 && removed < limit; i-- {
			if v.list[i] == target {
				cut = i
				removed++
			}
		}
		if removed > 0 {
			result := make([]string, 0, len(v.list)-removed)
			result = append(result, v.list[:cut]...)
			for _, item := range v.list[cut:] {
				if item != target {
					result = append(result, item)
				}
			}
			v.setList(result)
		}
	}

	if removed > 0 {
		store.touch(key)
	}
	v.adjust(-int64(removed) * listElemSize(target))
	if len(v.list) == 0 {
		store.remove(key)
	}
	return integer(removed)
}

func lsetCommand(store *Datastore, args []string) string {
	if len(args) != 3 {
		return wrongArgs("lset")
	}
	index, err := strconv.Atoi(args[1])
	if err != nil {
		return errNotInteger
	}

	v, found, errReply := store.lookupForWrite(args[0], typeList)
	if errReply != "" {
		return errReply
	}
	if !found {
		return "-ERR no such key\r\n"
	}

	if index < 0 {
		index += len(v.list)
	}
	if index < 0 || index >= len(v.list) {
		return "-ERR index out of range\r\n"
	}
	store.touch(args[0])
	v.adjust(int64(len(args[2]) - len(v.list[index])))
	v.list[index] = args[2]
	return okReply
}

// linsertCommand implements LINSERT key BEFORE|AFTER pivot value, replying
// the new length, -1 if pivot isn't found, or 0 if key is absent.
func linsertCommand(store *Datastore, args []string) string {
	if len(args) != 4 {
		return wrongArgs("linsert")
	}
	key, where, pivot, val := args[0], asciiUpper(args[1]), args[2], args[3]
	if where != "BEFORE" && where != "AFTER" {
		return errSyntax
	}

	v, found, errReply := store.lookupForWrite(key, typeList)
	if errReply != "" {
		return errReply
	}
	if !found {
		return integer(0)
	}

	idx := -1
	for i, item := range v.list {
		if item == pivot {
			idx = i
			break
		}
	}
	if idx == -1 {
		return integer(-1)
	}

	insertAt := idx
	if where == "AFTER" {
		insertAt++
	}
	// In place when there is room (slices.Insert moves only the tail), where this
	// built a copy of the tail first and then a copy of the whole list again.
	store.touch(key)
	v.setList(slices.Insert(v.list, insertAt, val))
	v.adjust(listElemSize(val))
	return integer(len(v.list))
}

// ltrimCommand implements LTRIM key start stop: always replies +OK, even for
// an absent key, matching Redis.
func ltrimCommand(store *Datastore, args []string) string {
	if len(args) != 3 {
		return wrongArgs("ltrim")
	}
	start, err := strconv.Atoi(args[1])
	if err != nil {
		return errNotInteger
	}
	stop, err := strconv.Atoi(args[2])
	if err != nil {
		return errNotInteger
	}

	v, found, errReply := store.lookupForWrite(args[0], typeList)
	if errReply != "" {
		return errReply
	}
	if !found {
		return okReply
	}

	start, stop = normalizeRange(start, stop, len(v.list))
	if start > stop {
		store.remove(args[0])
		return okReply
	}
	store.touch(args[0])
	v.setList(append([]string(nil), v.list[start:stop+1]...))
	v.invalidateSize() // most of the list is gone; recounting it is no dearer than the trim
	if len(v.list) == 0 {
		store.remove(args[0])
	}
	return okReply
}

// lmoveCommand implements LMOVE source destination LEFT|RIGHT LEFT|RIGHT.
// destination's kind is checked before source is popped, so a WRONGTYPE on
// destination never loses the popped element — safe because stateProcessor
// is the only goroutine ever touching store, so nothing can observe the
// half-done state in between. source == destination (rotate-in-place) works on
// the one *value, which is never removed in between: a single-element list
// used to be emptied and deleted, and came back from the push with no TTL.
func lmoveCommand(store *Datastore, args []string) string {
	if len(args) != 4 {
		return wrongArgs("lmove")
	}
	src, dst := args[0], args[1]
	fromWhere, toWhere := asciiUpper(args[2]), asciiUpper(args[3])
	if (fromWhere != "LEFT" && fromWhere != "RIGHT") || (toWhere != "LEFT" && toWhere != "RIGHT") {
		return errSyntax
	}

	srcVal, found, errReply := store.lookupForWrite(src, typeList)
	if errReply != "" {
		return errReply
	}
	if !found {
		return nilBulk
	}
	if _, _, errReply := store.lookup(dst, typeList); errReply != "" {
		return errReply
	}
	// Before anything is taken from the source: mutable refuses a destination
	// name too long to persist, and by then the element had already been popped
	// and was lost.
	if errReply := checkKeys(dst); errReply != "" {
		return errReply
	}

	// And the element that comes back, before it is taken from the source.
	end := srcVal.list[len(srcVal.list)-1]
	if fromWhere == "LEFT" {
		end = srcVal.list[0]
	}
	if store.boundedBulk(end) == errReplyTooLarge {
		return errReplyTooLarge
	}

	store.touch(src)
	var moved string
	if fromWhere == "LEFT" {
		moved = srcVal.list[0]
		srcVal.dropListHead(1)
	} else {
		moved = srcVal.list[len(srcVal.list)-1]
		srcVal.setList(listDropTail(srcVal.list, 1))
	}
	srcVal.adjust(-listElemSize(moved))

	dstVal := srcVal // the same list: pushed to below, so it is not left empty
	if src != dst {
		if len(srcVal.list) == 0 {
			store.remove(src)
		}
		var errReply string
		dstVal, errReply = store.mutable(dst, typeList)
		if errReply != "" {
			return errReply
		}
	}
	if toWhere == "LEFT" {
		dstVal.pushFront([]string{moved})
	} else {
		dstVal.setList(append(dstVal.list, moved))
	}
	dstVal.adjust(listElemSize(moved))
	return bulkString(moved)
}

// formatScore renders score the way Redis does: shortest exact round-trip,
// so a whole-number score like 1.0 renders "1", not "1.0".
func formatScore(score float64) string {
	switch {
	case math.IsInf(score, 1):
		return "inf" // Redis's spelling; FormatFloat gives "+Inf"
	case math.IsInf(score, -1):
		return "-inf"
	}
	return strconv.FormatFloat(score, 'f', -1, 64)
}

// cloneValue deep-copies v's populated payload (and its TTL, matching Redis:
// COPY carries the TTL to the new name) so mutating the copy can never reach
// back into the original — unlike RENAME's move, COPY must leave the source
// completely independent.
//
// A string is copied here, not shared. Sharing it was O(1) but had to disown the
// source, so the next SETBIT or SETRANGE on it copied the whole thing again: a COPY
// and a SETBIT cost one 64 MiB copy between them, which a queued EXEC repeated
// 10,000 times as one uninterrupted turn. Now the cost is
// the COPY's own, where it belongs, and the source and the copy each own their
// bytes, so edits to either stay in place.
func cloneValue(v *value) *value {
	clone := &value{kind: v.kind, str: v.str, expireAt: v.expireAt}
	if len(clone.str) > 0 {
		clone.ownedBuf(len(clone.str)) // one copy at the final size, which the clone then owns
	}
	if v.hash != nil {
		clone.hash = make(map[string]string, len(v.hash))
		for f, val := range v.hash {
			clone.hash[f] = val
		}
	}
	if v.set != nil {
		clone.set = make(map[string]struct{}, len(v.set))
		for m := range v.set {
			clone.set[m] = struct{}{}
		}
	}
	if v.list != nil {
		clone.list = append([]string(nil), v.list...)
	}
	if v.zset != nil {
		clone.zset = make(map[string]float64, len(v.zset))
		for m, s := range v.zset {
			clone.zset[m] = s
		}
	}
	return clone
}

// incrByGeneric implements INCR/DECR/INCRBY/DECRBY: parses the string at key
// as an int64 (0 if absent, errNotInteger if unparseable), adds delta with
// an explicit overflow check, and replies the new value via integer64.
func incrByGeneric(store *Datastore, key string, delta int64) string {
	// Whether the key was there comes from the same look-up that creates it empty:
	// afterwards a stored empty string and a new key look alike, and the string
	// was taken for a 0 where Redis refuses it ("" is not an integer; review round 5).
	v, existed, errReply := store.mutableExisted(key, typeString)
	if errReply != "" {
		return errReply
	}
	var current int64
	if existed {
		n, err := strconv.ParseInt(v.str, 10, 64)
		if err != nil {
			return errNotInteger
		}
		current = n
	}
	if (delta > 0 && current > math.MaxInt64-delta) || (delta < 0 && current < math.MinInt64-delta) {
		return errOverflow
	}
	current += delta
	v.setStr(strconv.FormatInt(current, 10))
	return integer64(current)
}

// getsetCommand implements GETSET key value: returns the old value (nil if
// absent) and always overwrites, clearing any TTL like plain SET does.
func getsetCommand(store *Datastore, args []string) string {
	if len(args) != 2 {
		return wrongArgs("getset")
	}
	v, found, errReply := store.lookup(args[0], typeString)
	if errReply != "" {
		return errReply
	}
	if errReply := checkKeys(args[0]); errReply != "" {
		return errReply
	}
	old := nilBulk
	if found {
		if old = store.boundedBulk(v.str); old == errReplyTooLarge {
			return old // nothing is overwritten
		}
	}
	store.replace(args[0], &value{kind: typeString, str: args[1]})
	return old
}

// getdelCommand implements GETDEL key: GET plus a DEL in one op.
func getdelCommand(store *Datastore, args []string) string {
	if len(args) != 1 {
		return wrongArgs("getdel")
	}
	v, found, errReply := store.lookup(args[0], typeString)
	if errReply != "" {
		return errReply
	}
	if !found {
		return nilBulk
	}
	result := store.boundedBulk(v.str)
	if result == errReplyTooLarge {
		return result // and the key stays
	}
	store.remove(args[0])
	return result
}

func appendCommand(store *Datastore, args []string) string {
	if len(args) != 2 {
		return wrongArgs("append")
	}
	// Checked before the key is created or touched: SETRANGE and SETBIT bound a
	// string at maxBulkLength, and an unbounded APPEND got around it three 60 MB
	// appends at a time.
	existing, found, errReply := store.lookup(args[0], typeString)
	if errReply != "" {
		return errReply
	}
	current := 0
	if found {
		current = len(existing.str)
	}
	if current > maxBulkLength || len(args[1]) > maxBulkLength-current {
		return errStringTooLarge
	}
	v, errReply := store.mutable(args[0], typeString)
	if errReply != "" {
		return errReply
	}
	v.appendStr(args[1])
	return integer(len(v.str))
}

func strlenCommand(store *Datastore, args []string) string {
	if len(args) != 1 {
		return wrongArgs("strlen")
	}
	v, found, errReply := store.lookup(args[0], typeString)
	if errReply != "" {
		return errReply
	}
	if !found {
		return integer(0)
	}
	return integer(len(v.str))
}

// setnxCommand implements SETNX key value: succeeds only if key doesn't
// exist at all, regardless of what type currently occupies it (matches
// Redis: NX here is keyspace-wide, not string-specific).
func setnxCommand(store *Datastore, args []string) string {
	if len(args) != 2 {
		return wrongArgs("setnx")
	}
	if _, found := store.get(args[0]); found {
		return integer(0)
	}
	if errReply := checkKeys(args[0]); errReply != "" {
		return errReply
	}
	store.replace(args[0], &value{kind: typeString, str: args[1]})
	return integer(1)
}

// setrangeCommand implements SETRANGE key offset value: zero-pads with \x00
// up to offset if the string is shorter, matching Redis. An empty value
// against a missing key is a no-op returning 0 rather than creating an
// empty string (Redis's own documented edge case).
func setrangeCommand(store *Datastore, args []string) string {
	if len(args) != 3 {
		return wrongArgs("setrange")
	}
	offset, err := strconv.Atoi(args[1])
	if err != nil {
		return errNotInteger
	}
	if offset < 0 {
		return "-ERR offset is out of range\r\n"
	}
	val := args[2]

	existing, found, errReply := store.lookup(args[0], typeString)
	if errReply != "" {
		return errReply
	}
	if !found && val == "" {
		return integer(0)
	}

	// Checked as two comparisons, not one summed comparison: offset alone
	// could be large enough that offset+len(val) itself overflows int.
	// Short-circuit evaluation means the addition is only ever computed
	// once offset is already known to be within bounds.
	if offset > maxBulkLength || offset+len(val) > maxBulkLength {
		return errStringTooLarge
	}

	var current string
	if found {
		current = existing.str
	}
	// An empty value changes nothing, and must not pad: with an offset it was a
	// 40-byte command that allocated up to 64 MiB (Redis answers with the
	// existing length).
	if val == "" {
		return integer(len(current))
	}

	v, errReply := store.mutable(args[0], typeString)
	if errReply != "" {
		return errReply
	}
	// Written in place when the value owns its bytes (see value.ownedBuf), and
	// otherwise by one copy at the final size, which the value then owns: it was
	// three copies and then one on every call (round 6, D-M1).
	// Bytes that something else may hold, a save's copy, COPY, a replica's snapshot,
	// are never written to.
	//
	// The length it pads to is the value's as mutable found it, not what lookup saw: a TTL
	// that ran out between the two made a new, empty value, padded to the length of one
	// that was gone, while a replica, which gets the DEL first, pads to the offset alone.
	copy(v.ownedBuf(max(len(v.str), offset+len(val)))[offset:], val)
	return integer(len(v.str))
}

// getrangeCommand implements GETRANGE key start end, reusing the same
// inclusive/negative-index rules normalizeRange already applies to
// lists/sorted sets. A missing key is an empty string, not nil (Redis).
func getrangeCommand(store *Datastore, args []string) string {
	if len(args) != 3 {
		return wrongArgs("getrange")
	}
	start, err := strconv.Atoi(args[1])
	if err != nil {
		return errNotInteger
	}
	end, err := strconv.Atoi(args[2])
	if err != nil {
		return errNotInteger
	}

	v, found, errReply := store.lookup(args[0], typeString)
	if errReply != "" {
		return errReply
	}
	if !found {
		return bulkString("")
	}

	start, end = normalizeRange(start, end, len(v.str))
	if start > end {
		return bulkString("")
	}
	return store.boundedBulk(v.str[start : end+1])
}

func incrCommand(store *Datastore, args []string) string {
	if len(args) != 1 {
		return wrongArgs("incr")
	}
	return incrByGeneric(store, args[0], 1)
}

func decrCommand(store *Datastore, args []string) string {
	if len(args) != 1 {
		return wrongArgs("decr")
	}
	return incrByGeneric(store, args[0], -1)
}

func incrbyCommand(store *Datastore, args []string) string {
	if len(args) != 2 {
		return wrongArgs("incrby")
	}
	delta, err := strconv.ParseInt(args[1], 10, 64)
	if err != nil {
		return errNotInteger
	}
	return incrByGeneric(store, args[0], delta)
}

func decrbyCommand(store *Datastore, args []string) string {
	if len(args) != 2 {
		return wrongArgs("decrby")
	}
	delta, err := strconv.ParseInt(args[1], 10, 64)
	if err != nil {
		return errNotInteger
	}
	if delta == math.MinInt64 {
		return errOverflow // negating MinInt64 would itself overflow
	}
	return incrByGeneric(store, args[0], -delta)
}

func incrbyfloatCommand(store *Datastore, args []string) string {
	if len(args) != 2 {
		return wrongArgs("incrbyfloat")
	}
	delta, err := strconv.ParseFloat(args[1], 64)
	if err != nil || math.IsNaN(delta) {
		return errNotFloat
	}
	// Before the key is touched, so a refusal leaves nothing behind. An infinite
	// increment can only give an infinite result, which would poison the counter
	// for good: the next add of its opposite is NaN.
	if math.IsInf(delta, 0) {
		return errNaNOrInfinity
	}
	v, existed, errReply := store.mutableExisted(args[0], typeString) // as in incrByGeneric: an empty string is not a number
	if errReply != "" {
		return errReply
	}
	var current float64
	if existed {
		n, err := strconv.ParseFloat(v.str, 64)
		if err != nil {
			return errNotFloat
		}
		current = n
	}
	current += delta
	if math.IsNaN(current) || math.IsInf(current, 0) { // 1e308 twice, or a value that was already infinite
		return errNaNOrInfinity
	}
	v.setStr(formatScore(current))
	return bulkString(v.str)
}

// msetCommand implements MSET key value [key value ...]: unconditional and
// trivially atomic — one command execution on the single stateProcessor
// goroutine.
func msetCommand(store *Datastore, args []string) string {
	if len(args) == 0 || len(args)%2 != 0 {
		return wrongArgs("mset")
	}
	for i := 0; i < len(args); i += 2 {
		if errReply := checkKeys(args[i]); errReply != "" {
			return errReply
		}
	}
	for i := 0; i < len(args); i += 2 {
		store.replace(args[i], &value{kind: typeString, str: args[i+1]})
	}
	return okReply
}

// msetnxCommand implements MSETNX: true all-or-nothing — every key is
// checked via store.get before any of them are written, so one existing key
// blocks the entire write rather than leaving a partial one.
func msetnxCommand(store *Datastore, args []string) string {
	if len(args) == 0 || len(args)%2 != 0 {
		return wrongArgs("msetnx")
	}
	for i := 0; i < len(args); i += 2 {
		if errReply := checkKeys(args[i]); errReply != "" {
			return errReply
		}
	}
	for i := 0; i < len(args); i += 2 {
		if _, found := store.get(args[i]); found {
			return integer(0)
		}
	}
	for i := 0; i < len(args); i += 2 {
		store.replace(args[i], &value{kind: typeString, str: args[i+1]})
	}
	return integer(1)
}

// mgetCommand implements MGET key [key ...]. The one WRONGTYPE exception in
// this codebase: Redis defines MGET as treating a non-string key as absent
// (nil for that position) rather than erroring the whole command.
func mgetCommand(store *Datastore, args []string) string {
	if len(args) == 0 {
		return wrongArgs("mget")
	}
	budget := store.newReplyBudget()
	elems := make([]string, len(args))
	for i, key := range args {
		v, found := store.get(key)
		if found && v.kind == typeString {
			var ok bool
			if elems[i], ok = budget.bulk(v.str); !ok {
				return errReplyTooLarge
			}
		} else {
			elems[i] = nilBulk
		}
	}
	return arrayReply(elems...)
}

// zaddCommand implements ZADD key [NX|XX] [CH] score member [score member
// ...]. NX/XX/CH only — not GT/LT (each would need a per-member condition
// against that member's own current score, not one shared comparison) or
// INCR (changes the reply from a count to a score-or-nil). XX on a key that
// doesn't exist yet must not create it: checked via a non-creating get
// before ever calling mutable, otherwise every member would be skipped into
// an empty zset that lingers as a phantom key.
func zaddCommand(store *Datastore, args []string) string {
	if len(args) < 3 {
		return wrongArgs("zadd")
	}
	key := args[0]

	var nx, xx, ch bool
	i := 1
loop:
	for i < len(args) {
		switch asciiUpper(args[i]) {
		case "NX":
			if xx {
				return errSyntax
			}
			nx = true
			i++
		case "XX":
			if nx {
				return errSyntax
			}
			xx = true
			i++
		case "CH":
			ch = true
			i++
		default:
			break loop
		}
	}

	pairs := args[i:]
	if len(pairs) == 0 || len(pairs)%2 != 0 {
		return wrongArgs("zadd")
	}

	// Parse every score before touching the store: a NaN would be accepted
	// in memory but is rejected by loadFromDisk, which drops the whole sorted
	// set — good members included — on the next restart. Redis rejects it too.
	scores := make([]float64, len(pairs)/2)
	for j := range scores {
		score, err := strconv.ParseFloat(pairs[2*j], 64)
		if err != nil || math.IsNaN(score) {
			return errNotFloat
		}
		scores[j] = score
	}

	existing, found := store.get(key)
	if found && existing.kind != typeZSet {
		return errWrongType
	}
	if xx && !found {
		return integer(0)
	}

	v, errReply := store.mutableUntouched(key, typeZSet)
	if errReply != "" {
		return errReply
	}

	names := make([]string, 0, len(pairs)/2)
	for j := 1; j < len(pairs); j += 2 {
		names = append(names, pairs[j])
	}
	added, changed := 0, 0
	v.zsetBulk(names, func() {
		for j := 0; j < len(pairs); j += 2 {
			score := scores[j/2]
			member := pairs[j+1]
			old, exists := v.zset[member]
			if nx && exists {
				continue
			}
			if xx && !exists {
				continue
			}
			if !exists {
				added++
				changed++
				v.zsetSet(member, score)
			} else if old != score {
				changed++
				v.zsetSet(member, score)
			}
		}
	})
	if changed > 0 {
		store.touch(key)
	}
	if ch {
		return integer(changed)
	}
	return integer(added)
}

func zscoreCommand(store *Datastore, args []string) string {
	if len(args) != 2 {
		return wrongArgs("zscore")
	}
	v, found, errReply := store.lookup(args[0], typeZSet)
	if errReply != "" {
		return errReply
	}
	if !found {
		return nilBulk
	}
	score, ok := v.zset[args[1]]
	if !ok {
		return nilBulk
	}
	return bulkString(formatScore(score))
}

func zcardCommand(store *Datastore, args []string) string {
	if len(args) != 1 {
		return wrongArgs("zcard")
	}
	v, found, errReply := store.lookup(args[0], typeZSet)
	if errReply != "" {
		return errReply
	}
	if !found {
		return integer(0)
	}
	return integer(len(v.zset))
}

func zrankCommand(store *Datastore, args []string) string {
	if len(args) != 2 {
		return wrongArgs("zrank")
	}
	v, found, errReply := store.lookup(args[0], typeZSet)
	if errReply != "" {
		return errReply
	}
	if !found {
		return nilBulk
	}
	target, ok := v.zset[args[1]]
	if !ok {
		return nilBulk
	}
	// Rank is the number of members ordered before this one (score, then name),
	// which is its position in the cached order: a binary search, where this
	// counted every member of the set on each call (15 ms at a million). The
	// order is built on first use, as ZRANGE builds it.
	members := v.zsetSorted()
	store.queueSize(args[0])
	if i := v.zsetIndex(zmember{args[1], target}); i < len(members) && members[i].member == args[1] {
		return integer(i)
	}
	// The cache and the set disagree, which they should not: count, and let the
	// next read rebuild the order.
	v.zsetInvalidate()
	rank := 0
	for m, score := range v.zset {
		if score < target || (score == target && m < args[1]) {
			rank++
		}
	}
	return integer(rank)
}

// zincrbyCommand implements ZINCRBY key increment member, always via
// mutable: the target member is always present afterward, so there's no
// ZADD-XX-style phantom-empty-key risk. Go's zero-value float64 on a fresh
// map entry gives an absent member's "starts at 0" for free.
func zincrbyCommand(store *Datastore, args []string) string {
	if len(args) != 3 {
		return wrongArgs("zincrby")
	}
	incr, err := strconv.ParseFloat(args[1], 64)
	if err != nil || math.IsNaN(incr) {
		return errNotFloat
	}
	v, errReply := store.mutable(args[0], typeZSet)
	if errReply != "" {
		return errReply
	}
	newScore := v.zset[args[2]] + incr
	if math.IsNaN(newScore) { // +Inf + -Inf
		return errNaNScore
	}
	v.zsetSet(args[2], newScore)
	return bulkString(formatScore(newScore))
}

// zremCommand mirrors sremCommand's shape exactly: remove listed members,
// empty result removes the key.
func zremCommand(store *Datastore, args []string) string {
	if len(args) < 2 {
		return wrongArgs("zrem")
	}
	key, members := args[0], args[1:]

	v, found, errReply := store.lookupForWrite(key, typeZSet)
	if errReply != "" {
		return errReply
	}
	if !found {
		return integer(0)
	}

	removed := 0
	v.zsetBulk(members, func() {
		for _, member := range members {
			if v.zsetRemove(member) {
				removed++
			}
		}
	})
	if removed > 0 {
		store.touch(key)
	}
	if len(v.zset) == 0 {
		store.remove(key)
	}
	return integer(removed)
}

// zrangeCommand implements ZRANGE key start stop [WITHSCORES] — the classic
// index-based form only, not Redis 6.2's unified BYSCORE/BYLEX/REV/LIMIT
// syntax (a distinct, larger surface the plan's separate ZRANGE/
// ZRANGEBYSCORE listing doesn't imply).
func zrangeCommand(store *Datastore, args []string) string {
	if len(args) != 3 && len(args) != 4 {
		return wrongArgs("zrange")
	}
	withScores := false
	if len(args) == 4 {
		if asciiUpper(args[3]) != "WITHSCORES" {
			return errSyntax
		}
		withScores = true
	}
	start, err := strconv.Atoi(args[1])
	if err != nil {
		return errNotInteger
	}
	stop, err := strconv.Atoi(args[2])
	if err != nil {
		return errNotInteger
	}

	v, found, errReply := store.lookup(args[0], typeZSet)
	if errReply != "" {
		return errReply
	}
	if !found {
		return emptyArray
	}

	members := v.zsetSorted()
	store.queueSize(args[0]) // the order cache just built is memory the key now holds
	start, stop = normalizeRange(start, stop, len(members))
	if start > stop {
		return emptyArray
	}

	per := 1
	if withScores {
		per = 2
	}
	w := store.newArrayWriter((stop - start + 1) * per)
	for _, m := range members[start : stop+1] {
		if !w.bulk(m.member) || (withScores && !w.bulk(formatScore(m.score))) {
			return errReplyTooLarge
		}
	}
	return w.reply()
}

// zrangebyscoreCommand implements ZRANGEBYSCORE key min max [WITHSCORES]
// [LIMIT offset count].
func zrangebyscoreCommand(store *Datastore, args []string) string {
	if len(args) < 3 {
		return wrongArgs("zrangebyscore")
	}
	minScore, minExcl, err := parseScoreRange(args[1])
	if err != nil {
		return errMinMaxNotFloat
	}
	maxScore, maxExcl, err := parseScoreRange(args[2])
	if err != nil {
		return errMinMaxNotFloat
	}

	withScores := false
	offset, count := 0, -1
	i := 3
	for i < len(args) {
		switch asciiUpper(args[i]) {
		case "WITHSCORES":
			withScores = true
			i++
		case "LIMIT":
			if i+2 >= len(args) {
				return errSyntax
			}
			offset, err = strconv.Atoi(args[i+1])
			if err != nil {
				return errNotInteger
			}
			count, err = strconv.Atoi(args[i+2])
			if err != nil {
				return errNotInteger
			}
			i += 3
		default:
			return errSyntax
		}
	}

	v, found, errReply := store.lookup(args[0], typeZSet)
	if errReply != "" {
		return errReply
	}
	if !found {
		return emptyArray
	}

	// The members are in score order, so the range is a window found by two binary searches, and
	// LIMIT's offset a step into it, not a walk over the members it skips (about a millisecond for
	// a million; review round 12, R12-N7).
	members := v.zsetSorted()
	store.queueSize(args[0])
	lo, hi := v.zsetScoreWindow(minScore, minExcl, maxScore, maxExcl)
	if offset < 0 {
		// Redis skips "offset" elements with a loop that never ends a negative count
		// except by running out of set, so what it answers is empty; it was taken
		// here for 0.
		return emptyArray
	}
	if offset > hi-lo { // ran out of range while skipping (and no lo+offset to overflow)
		return emptyArray
	}
	w := store.newArrayWriter(-1) // how many are in range is known only at the end
	for idx, taken := lo+offset, 0; idx < hi && (count < 0 || taken < count); idx, taken = idx+1, taken+1 {
		m := members[idx]
		if !w.bulk(m.member) || (withScores && !w.bulk(formatScore(m.score))) {
			return errReplyTooLarge
		}
	}
	return w.reply()
}

func zcountCommand(store *Datastore, args []string) string {
	if len(args) != 3 {
		return wrongArgs("zcount")
	}
	minScore, minExcl, err := parseScoreRange(args[1])
	if err != nil {
		return errMinMaxNotFloat
	}
	maxScore, maxExcl, err := parseScoreRange(args[2])
	if err != nil {
		return errMinMaxNotFloat
	}

	v, found, errReply := store.lookup(args[0], typeZSet)
	if errReply != "" {
		return errReply
	}
	if !found {
		return integer(0)
	}

	v.zsetSorted() // built on first use, then two binary searches a call
	store.queueSize(args[0])
	lo, hi := v.zsetScoreWindow(minScore, minExcl, maxScore, maxExcl)
	return integer(hi - lo)
}

// zremrangebyscoreCommand implements ZREMRANGEBYSCORE key min max: removes
// every member whose score falls in [min,max] (honoring the same "(score"
// exclusive-bound syntax as ZRANGEBYSCORE/ZCOUNT) and replies with the count
// removed, mirroring zremCommand's empty-key cleanup.
func zremrangebyscoreCommand(store *Datastore, args []string) string {
	if len(args) != 3 {
		return wrongArgs("zremrangebyscore")
	}
	minScore, minExcl, err := parseScoreRange(args[1])
	if err != nil {
		return errMinMaxNotFloat
	}
	maxScore, maxExcl, err := parseScoreRange(args[2])
	if err != nil {
		return errMinMaxNotFloat
	}

	v, found, errReply := store.lookupForWrite(args[0], typeZSet)
	if errReply != "" {
		return errReply
	}
	if !found {
		return integer(0)
	}

	removed := 0
	var removedBytes int64
	v.mapPeak = max(v.mapPeak, len(v.zset))
	if v.zsortedOK {
		// The order is there: the range is a window of it, found by binary search
		// and cut out of it, which keeps the order valid. It used to be thrown away,
		// so every ZREMRANGEBYSCORE (sliding-window pruning) cost a scan of the set
		// and the next ZRANGE a re-sort: 480 ms a round on a million members.
		lo, hi := v.zsetScoreWindow(minScore, minExcl, maxScore, maxExcl)
		for _, m := range v.zsorted[lo:hi] {
			delete(v.zset, m.member)
			v.adjust(-zsetMemberSize(m.member))
			removedBytes += int64(len(m.member))
		}
		removed = hi - lo
		v.zsorted = clipIfSparse(append(v.zsorted[:lo], v.zsorted[hi:]...))
	} else {
		for member, score := range v.zset {
			if inScoreRange(score, minScore, minExcl, maxScore, maxExcl) {
				delete(v.zset, member)
				v.adjust(-zsetMemberSize(member))
				removedBytes += int64(len(member))
				removed++
			}
		}
	}
	v.zset = shrinkCollIfSparse(v.zset, &v.mapPeak) // not inside the loop: it ranges over the map
	v.scanRemovedN(removed, removedBytes)
	if removed > 0 {
		store.touch(args[0])
	}
	if len(v.zset) == 0 {
		store.remove(args[0])
	}
	return integer(removed)
}

// zremrangebyrankCommand implements ZREMRANGEBYRANK key start stop: removes
// every member whose rank (ascending by score, ties broken by member name —
// sortedZMembers' ordering) falls in the normalized [start,stop] index range,
// reusing normalizeRange's LRANGE/ZRANGE-style bound rules.
func zremrangebyrankCommand(store *Datastore, args []string) string {
	if len(args) != 3 {
		return wrongArgs("zremrangebyrank")
	}
	start, err := strconv.Atoi(args[1])
	if err != nil {
		return errNotInteger
	}
	stop, err := strconv.Atoi(args[2])
	if err != nil {
		return errNotInteger
	}

	v, found, errReply := store.lookupForWrite(args[0], typeZSet)
	if errReply != "" {
		return errReply
	}
	if !found {
		return integer(0)
	}

	// The range is known from the size alone: an empty one must not build the whole
	// order cache, which nothing then accounts for.
	start, stop = normalizeRange(start, stop, len(v.zset))
	if start > stop {
		return integer(0)
	}
	members := v.zsetSorted()

	store.touch(args[0])
	v.mapPeak = max(v.mapPeak, len(v.zset))
	var removedBytes int64
	for _, m := range members[start : stop+1] {
		delete(v.zset, m.member)
		v.adjust(-zsetMemberSize(m.member))
		removedBytes += int64(len(m.member))
	}
	v.zset = shrinkCollIfSparse(v.zset, &v.mapPeak)
	// Cut the same window out of the cached order, which stays valid.
	v.zsorted = clipIfSparse(append(v.zsorted[:start], v.zsorted[stop+1:]...))
	v.scanRemovedN(stop-start+1, removedBytes)
	if len(v.zset) == 0 {
		store.remove(args[0])
	}
	return integer(stop - start + 1)
}

func hexistsCommand(store *Datastore, args []string) string {
	if len(args) != 2 {
		return wrongArgs("hexists")
	}
	v, found, errReply := store.lookup(args[0], typeHash)
	if errReply != "" {
		return errReply
	}
	if !found {
		return integer(0)
	}
	if _, ok := v.hash[args[1]]; ok {
		return integer(1)
	}
	return integer(0)
}

func hlenCommand(store *Datastore, args []string) string {
	if len(args) != 1 {
		return wrongArgs("hlen")
	}
	v, found, errReply := store.lookup(args[0], typeHash)
	if errReply != "" {
		return errReply
	}
	if !found {
		return integer(0)
	}
	return integer(len(v.hash))
}

func hkeysCommand(store *Datastore, args []string) string {
	if len(args) != 1 {
		return wrongArgs("hkeys")
	}
	v, found, errReply := store.lookup(args[0], typeHash)
	if errReply != "" {
		return errReply
	}
	if !found {
		return emptyArray
	}
	w := store.newArrayWriter(len(v.hash))
	for field := range v.hash {
		if !w.bulk(field) {
			return errReplyTooLarge
		}
	}
	return w.reply()
}

func hvalsCommand(store *Datastore, args []string) string {
	if len(args) != 1 {
		return wrongArgs("hvals")
	}
	v, found, errReply := store.lookup(args[0], typeHash)
	if errReply != "" {
		return errReply
	}
	if !found {
		return emptyArray
	}
	w := store.newArrayWriter(len(v.hash))
	for _, val := range v.hash {
		if !w.bulk(val) {
			return errReplyTooLarge
		}
	}
	return w.reply()
}

// hgetallCommand implements HGETALL key: a flat array of alternating
// field/value bulk strings — the same shape CONFIG GET already produces.
func hgetallCommand(store *Datastore, args []string) string {
	if len(args) != 1 {
		return wrongArgs("hgetall")
	}
	v, found, errReply := store.lookup(args[0], typeHash)
	if errReply != "" {
		return errReply
	}
	if !found {
		return emptyArray
	}
	w := store.newArrayWriter(len(v.hash) * 2)
	for field, val := range v.hash {
		if !w.bulk(field) || !w.bulk(val) {
			return errReplyTooLarge
		}
	}
	return w.reply()
}

// hmsetCommand implements HMSET key field value [field value ...]: the same
// mutation loop as hsetCommand, replying +OK instead of a count (Redis's
// deprecated-but-still-wired alias for multi-field HSET).
func hmsetCommand(store *Datastore, args []string) string {
	if len(args) < 3 || len(args)%2 == 0 {
		return wrongArgs("hmset")
	}
	v, errReply := store.mutableUntouched(args[0], typeHash)
	if errReply != "" {
		return errReply
	}
	changed := false
	for i := 1; i < len(args); i += 2 {
		if old, exists := v.hash[args[i]]; !exists || old != args[i+1] {
			changed = true
		}
		v.hashPut(args[i], args[i+1])
	}
	if changed {
		store.touch(args[0])
	}
	return okReply
}

// hmgetCommand implements HMGET key field [field ...]. Unlike MGET, a
// WRONGTYPE key errors the whole command — the two commands are not
// symmetric here (verified against real Redis behavior).
func hmgetCommand(store *Datastore, args []string) string {
	if len(args) < 2 {
		return wrongArgs("hmget")
	}
	v, found, errReply := store.lookup(args[0], typeHash)
	if errReply != "" {
		return errReply
	}
	budget := store.newReplyBudget()
	elems := make([]string, len(args)-1)
	for i, field := range args[1:] {
		if !found {
			elems[i] = nilBulk
			continue
		}
		if val, ok := v.hash[field]; ok {
			var fits bool
			if elems[i], fits = budget.bulk(val); !fits {
				return errReplyTooLarge
			}
		} else {
			elems[i] = nilBulk
		}
	}
	return arrayReply(elems...)
}

func hsetnxCommand(store *Datastore, args []string) string {
	if len(args) != 3 {
		return wrongArgs("hsetnx")
	}
	v, errReply := store.mutableUntouched(args[0], typeHash)
	if errReply != "" {
		return errReply
	}
	if _, exists := v.hash[args[1]]; exists {
		return integer(0)
	}
	v.hashPut(args[1], args[2])
	store.touch(args[0])
	return integer(1)
}

// hincrbyCommand implements HINCRBY key field increment: same overflow-
// checked pattern as INCRBY, reading/writing v.hash[field] instead of v.str.
func hincrbyCommand(store *Datastore, args []string) string {
	if len(args) != 3 {
		return wrongArgs("hincrby")
	}
	delta, err := strconv.ParseInt(args[2], 10, 64)
	if err != nil {
		return errNotInteger
	}
	v, errReply := store.mutable(args[0], typeHash)
	if errReply != "" {
		return errReply
	}
	var current int64
	if existing, ok := v.hash[args[1]]; ok {
		n, err := strconv.ParseInt(existing, 10, 64)
		if err != nil {
			return errNotInteger
		}
		current = n
	}
	if (delta > 0 && current > math.MaxInt64-delta) || (delta < 0 && current < math.MinInt64-delta) {
		return errOverflow
	}
	current += delta
	v.hashPut(args[1], strconv.FormatInt(current, 10))
	return integer64(current)
}

func hincrbyfloatCommand(store *Datastore, args []string) string {
	if len(args) != 3 {
		return wrongArgs("hincrbyfloat")
	}
	delta, err := strconv.ParseFloat(args[2], 64)
	if err != nil || math.IsNaN(delta) {
		return errNotFloat
	}
	if math.IsInf(delta, 0) { // before the key is touched; see incrbyfloatCommand
		return errNaNOrInfinity
	}
	v, errReply := store.mutable(args[0], typeHash)
	if errReply != "" {
		return errReply
	}
	var current float64
	if existing, ok := v.hash[args[1]]; ok {
		n, err := strconv.ParseFloat(existing, 64)
		if err != nil {
			return errNotFloat
		}
		current = n
	}
	current += delta
	if math.IsNaN(current) || math.IsInf(current, 0) {
		return errNaNOrInfinity
	}
	result := formatScore(current)
	v.hashPut(args[1], result)
	return bulkString(result)
}

func hstrlenCommand(store *Datastore, args []string) string {
	if len(args) != 2 {
		return wrongArgs("hstrlen")
	}
	v, found, errReply := store.lookup(args[0], typeHash)
	if errReply != "" {
		return errReply
	}
	if !found {
		return integer(0)
	}
	return integer(len(v.hash[args[1]]))
}

// maxRandomPicks caps how many repeated picks a negative HRANDFIELD/
// SRANDMEMBER count may ask for. The result is allocated up front, so an
// unbounded count (or math.MinInt64, whose negation stays negative) would
// either exhaust memory or panic in make. It also bounds the work: the picks are
// ranked by position before the collection is walked, so a count of a million made
// the one command sort a million slots and build a 13 MB reply, 409 ms of the
// writer's time on a million-member set. 65,536 repeats are
// more than any use of them needs, and cost about a sixteenth of that.
const maxRandomPicks = 1 << 16

// randomPicksCost is the least a reply of count picks from a collection of size can take:
// bulkOverhead for each pick it would hold, which is count of them when it is negative
// (repeats are allowed), and the lesser of count and the size when it is positive. Both
// are refused before anything is sampled when even that does not fit: a positive count
// near the size of a set was checked only while the reply was built, after sampling, so
// with a 1 MiB reply limit SRANDMEMBER s 999999 spent 184 ms and 75 MB first.
func randomPicksCost(count, size int) int64 {
	if count < 0 {
		return int64(-count) * bulkOverhead
	}
	return int64(min(count, size)) * bulkOverhead
}

// perPick is how many replies' worth of elements a pick is: a field and its value with
// WITHVALUES.
func perPick(withValues bool) int64 {
	if withValues {
		return 2
	}
	return 1
}

// hrandfieldCommand implements HRANDFIELD key [count [WITHVALUES]].
func hrandfieldCommand(store *Datastore, args []string) string {
	if len(args) < 1 || len(args) > 3 {
		return wrongArgs("hrandfield")
	}
	v, found, errReply := store.lookup(args[0], typeHash)
	if errReply != "" {
		return errReply
	}

	if len(args) == 1 {
		if !found {
			return nilBulk
		}
		if field, ok := pickOne(func(yield func(string) bool) {
			for f := range v.hash {
				if !yield(f) {
					return
				}
			}
		}); ok {
			return bulkString(field)
		}
		return nilBulk // unreachable: a hash key is never empty
	}

	count, err := strconv.Atoi(args[1])
	if err != nil || count < -maxRandomPicks {
		return errNotInteger
	}
	withValues := false
	if len(args) == 3 {
		if asciiUpper(args[2]) != "WITHVALUES" {
			return errSyntax
		}
		withValues = true
	}
	if !found {
		return emptyArray
	}
	if !store.newReplyBudget().fits(randomPicksCost(count, len(v.hash)) * perPick(withValues)) {
		return errReplyTooLarge // however short the picks are, there is no room: refuse before sampling
	}

	visit := func(yield func(string) bool) {
		for field := range v.hash {
			if !yield(field) {
				return
			}
		}
	}
	var picks []string
	if count >= 0 {
		picks = pickDistinct(len(v.hash), count, visit)
	} else {
		picks = pickWithRepeats(len(v.hash), -count, visit)
	}

	budget := store.newReplyBudget()
	elems := make([]string, 0, len(picks)*2)
	for _, f := range picks {
		field, ok := budget.bulk(f)
		if !ok {
			return errReplyTooLarge
		}
		elems = append(elems, field)
		if withValues {
			val, ok := budget.bulk(v.hash[f])
			if !ok {
				return errReplyTooLarge
			}
			elems = append(elems, val)
		}
	}
	return arrayReply(elems...)
}

func smembersCommand(store *Datastore, args []string) string {
	if len(args) != 1 {
		return wrongArgs("smembers")
	}
	v, found, errReply := store.lookup(args[0], typeSet)
	if errReply != "" {
		return errReply
	}
	if !found {
		return emptyArray
	}
	w := store.newArrayWriter(len(v.set))
	for m := range v.set {
		if !w.bulk(m) {
			return errReplyTooLarge
		}
	}
	return w.reply()
}

func sismemberCommand(store *Datastore, args []string) string {
	if len(args) != 2 {
		return wrongArgs("sismember")
	}
	v, found, errReply := store.lookup(args[0], typeSet)
	if errReply != "" {
		return errReply
	}
	if !found {
		return integer(0)
	}
	if _, ok := v.set[args[1]]; ok {
		return integer(1)
	}
	return integer(0)
}

func smismemberCommand(store *Datastore, args []string) string {
	if len(args) < 2 {
		return wrongArgs("smismember")
	}
	v, found, errReply := store.lookup(args[0], typeSet)
	if errReply != "" {
		return errReply
	}
	elems := make([]string, len(args)-1)
	for i, m := range args[1:] {
		if found {
			if _, ok := v.set[m]; ok {
				elems[i] = integer(1)
				continue
			}
		}
		elems[i] = integer(0)
	}
	return arrayReply(elems...)
}

func scardCommand(store *Datastore, args []string) string {
	if len(args) != 1 {
		return wrongArgs("scard")
	}
	v, found, errReply := store.lookup(args[0], typeSet)
	if errReply != "" {
		return errReply
	}
	if !found {
		return integer(0)
	}
	return integer(len(v.set))
}

// spopCommand implements SPOP key [count]. Contrast with LPOP: SPOP with a
// count on a missing key replies emptyArray, not nilArray — a different
// documented convention, not shared with listPopGeneric.
func spopCommand(store *Datastore, args []string) string {
	if len(args) < 1 || len(args) > 2 {
		return wrongArgs("spop")
	}
	hasCount := len(args) == 2
	count := 1
	if hasCount {
		n, err := strconv.Atoi(args[1])
		if err != nil {
			return errNotInteger
		}
		if n < 0 {
			return errMustBePositive
		}
		count = n
	}

	v, found, errReply := store.lookupForWrite(args[0], typeSet)
	if errReply != "" {
		return errReply
	}
	if !found {
		if hasCount {
			return emptyArray
		}
		return nilBulk
	}

	// Take members straight off the map and stop at count: copying the whole
	// set first made every SPOP O(set size) even for a single member.
	if count > len(v.set) {
		count = len(v.set)
	}
	// A count whose reply cannot fit is refused before anything is sampled, as SRANDMEMBER does:
	// it was checked only once the reply was built, so SPOP s 999999 spent 21 ms and 33 MB to
	// refuse.
	if hasCount && !store.newReplyBudget().fits(randomPicksCost(count, len(v.set))) {
		return errReplyTooLarge
	}
	popped := make([]string, 0, count)
	if count == 1 {
		// One member: chosen among a few (pickOne), not the first of the map, which
		// favours whatever follows a run of empty slots.
		if m, ok := pickOne(func(yield func(string) bool) {
			for m := range v.set {
				if !yield(m) {
					return
				}
			}
		}); ok {
			popped = append(popped, m)
		}
	} else {
		// count distinct members, each subset as likely as any other: the first count of Go's
		// map order is a run from a random bucket, so members that sit together were always
		// popped together (SRANDMEMBER and HRANDFIELD were fixed in rounds 5 and 7; review
		// round 11, R11-L17).
		popped = pickDistinct(len(v.set), count, func(yield func(string) bool) {
			for m := range v.set {
				if !yield(m) {
					return
				}
			}
		})
	}
	// Checked against --max-reply-bytes before any member is removed.
	reply, errReply := store.poppedReply(popped, hasCount)
	if errReply != "" {
		return errReply
	}
	if len(popped) > 0 {
		store.touch(args[0])
	}
	for _, m := range popped {
		v.setDelete(m)
	}
	store.lastPopped = popped // replicationRewrite turns this into an SREM
	if len(v.set) == 0 {
		store.remove(args[0])
	}
	return reply
}

// srandmemberCommand implements SRANDMEMBER key [count]: same positive/
// negative-count semantics as HRANDFIELD, no WITHVALUES (sets have none),
// and read-only (unlike SPOP, nothing is removed).
func srandmemberCommand(store *Datastore, args []string) string {
	if len(args) < 1 || len(args) > 2 {
		return wrongArgs("srandmember")
	}
	v, found, errReply := store.lookup(args[0], typeSet)
	if errReply != "" {
		return errReply
	}

	if len(args) == 1 {
		if !found {
			return nilBulk
		}
		if m, ok := pickOne(func(yield func(string) bool) {
			for m := range v.set {
				if !yield(m) {
					return
				}
			}
		}); ok {
			return bulkString(m)
		}
		return nilBulk // unreachable: a set key is never empty
	}

	count, err := strconv.Atoi(args[1])
	if err != nil || count < -maxRandomPicks {
		return errNotInteger
	}
	if !found {
		return emptyArray
	}
	if !store.newReplyBudget().fits(randomPicksCost(count, len(v.set))) {
		return errReplyTooLarge // as in HRANDFIELD: refuse before sampling
	}

	visit := func(yield func(string) bool) {
		for m := range v.set {
			if !yield(m) {
				return
			}
		}
	}
	var picks []string
	if count >= 0 {
		picks = pickDistinct(len(v.set), count, visit)
	} else {
		picks = pickWithRepeats(len(v.set), -count, visit)
	}
	budget := store.newReplyBudget()
	elems := make([]string, len(picks))
	for i, m := range picks {
		var ok bool
		if elems[i], ok = budget.bulk(m); !ok {
			return errReplyTooLarge
		}
	}
	return arrayReply(elems...)
}

// smoveCommand implements SMOVE source destination member: the same
// "check destination's kind before mutating source" pattern LMOVE already
// established, so a WRONGTYPE on destination never loses member from source.
func smoveCommand(store *Datastore, args []string) string {
	if len(args) != 3 {
		return wrongArgs("smove")
	}
	src, dst, member := args[0], args[1], args[2]

	srcVal, found, errReply := store.lookupForWrite(src, typeSet)
	if errReply != "" {
		return errReply
	}
	if !found {
		return integer(0)
	}
	if _, ok := srcVal.set[member]; !ok {
		return integer(0)
	}
	if _, _, errReply := store.lookup(dst, typeSet); errReply != "" {
		return errReply
	}
	if errReply := checkKeys(dst); errReply != "" { // as in LMOVE: before the member leaves the source
		return errReply
	}
	if src == dst {
		// Nothing moves, as in Redis. Deleting the member and adding it back used to
		// remove a single-member set, and with it its TTL.
		return integer(1)
	}

	store.touch(src)
	srcVal.setDelete(member)
	if len(srcVal.set) == 0 {
		store.remove(src)
	}

	dstVal, errReply := store.mutable(dst, typeSet)
	if errReply != "" {
		return errReply
	}
	dstVal.setAdd(member)
	return integer(1)
}

// collectSets fetches each key's member set, treating an absent key as an
// empty set (Redis's own semantics for the whole SUNION/SINTER/SDIFF
// family) and erroring WRONGTYPE if any existing key isn't a set.
func collectSets(store *Datastore, keys []string) (sets []map[string]struct{}, errReply string) {
	sets = make([]map[string]struct{}, len(keys))
	for i, k := range keys {
		v, found, errReply := store.lookup(k, typeSet)
		if errReply != "" {
			return nil, errReply
		}
		if found {
			sets[i] = v.set
		}
	}
	return sets, ""
}

// uniqueKeys returns keys without repeats, in first-seen order. A key named
// twice adds nothing to a union or an intersection, and without this a client
// could make SUNION/SINTER walk the same big set a million times: the cost is
// set size times argument count, and the arguments cost the client one short
// word each.
func uniqueKeys(keys []string) []string {
	if len(keys) < 2 {
		return keys
	}
	seen := make(map[string]struct{}, len(keys))
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		out = append(out, k)
	}
	return out
}

// diffKeys is uniqueKeys for SDIFF: the first key is the set subtracted from
// and stays put, and each key to subtract is kept once. (The first key named
// again among the others still empties the result, so it is kept there.)
func diffKeys(keys []string) []string {
	if len(keys) < 2 {
		return keys
	}
	return append([]string{keys[0]}, uniqueKeys(keys[1:])...)
}

func unionSets(sets []map[string]struct{}) map[string]struct{} {
	result := make(map[string]struct{})
	for _, s := range sets {
		for m := range s {
			result[m] = struct{}{}
		}
	}
	return result
}

// intersectSets returns the members present in every set. It walks the
// smallest set and probes the others, and stops at once if any is empty, so
// the cost is bounded by the smallest set rather than the first one named.
func intersectSets(sets []map[string]struct{}) map[string]struct{} {
	result := make(map[string]struct{})
	forEachIntersected(sets, func(m string) bool {
		result[m] = struct{}{}
		return true
	})
	return result
}

// intersectCount counts the members present in every set, stopping once it
// reaches limit (when limit > 0).
func intersectCount(sets []map[string]struct{}, limit int) int {
	count := 0
	forEachIntersected(sets, func(string) bool {
		count++
		return limit <= 0 || count < limit
	})
	return count
}

// forEachIntersected calls fn for each member of the intersection until fn
// returns false.
func forEachIntersected(sets []map[string]struct{}, fn func(member string) bool) {
	if len(sets) == 0 {
		return
	}
	smallest := 0
	for i, s := range sets {
		if len(s) == 0 {
			return
		}
		if len(s) < len(sets[smallest]) {
			smallest = i
		}
	}
	for m := range sets[smallest] {
		inAll := true
		for i, s := range sets {
			if i == smallest {
				continue
			}
			if _, ok := s[m]; !ok {
				inAll = false
				break
			}
		}
		if inAll && !fn(m) {
			return
		}
	}
}

// diffSets returns the members of the first set that are in none of the
// others. It starts from a copy of the first set and subtracts each other set
// by walking whichever is smaller, the result so far or that set. An absent
// key is an empty set and costs nothing, so the cost no longer scales with
// |first set| times the number of other keys: a client could otherwise name a
// million distinct absent keys and make the writer probe each against every
// member.
func diffSets(sets []map[string]struct{}) map[string]struct{} {
	if len(sets) == 0 {
		return make(map[string]struct{})
	}
	result := make(map[string]struct{}, len(sets[0]))
	for m := range sets[0] {
		result[m] = struct{}{}
	}
	for _, s := range sets[1:] {
		if len(result) == 0 {
			break
		}
		if len(s) == 0 {
			continue
		}
		if len(s) < len(result) {
			for m := range s {
				delete(result, m)
			}
			continue
		}
		for m := range result {
			if _, ok := s[m]; ok {
				delete(result, m)
			}
		}
	}
	return result
}

func setResultReply(store *Datastore, members map[string]struct{}) string {
	w := store.newArrayWriter(len(members))
	for m := range members {
		if !w.bulk(m) {
			return errReplyTooLarge
		}
	}
	return w.reply()
}

func sunionCommand(store *Datastore, args []string) string {
	if len(args) < 1 {
		return wrongArgs("sunion")
	}
	sets, errReply := collectSets(store, uniqueKeys(args))
	if errReply != "" {
		return errReply
	}
	return setResultReply(store, unionSets(sets))
}

func sinterCommand(store *Datastore, args []string) string {
	if len(args) < 1 {
		return wrongArgs("sinter")
	}
	sets, errReply := collectSets(store, uniqueKeys(args))
	if errReply != "" {
		return errReply
	}
	return setResultReply(store, intersectSets(sets))
}

func sdiffCommand(store *Datastore, args []string) string {
	if len(args) < 1 {
		return wrongArgs("sdiff")
	}
	sets, errReply := collectSets(store, diffKeys(args))
	if errReply != "" {
		return errReply
	}
	return setResultReply(store, diffSets(sets))
}

// storeSetResult implements the *STORE variants: writes result to
// destination (removing it if the result is empty), replying the
// cardinality — matches Redis.
func storeSetResult(store *Datastore, destination string, result map[string]struct{}) string {
	if len(result) == 0 {
		store.remove(destination)
		return integer(0)
	}
	if errReply := checkKeys(destination); errReply != "" {
		return errReply
	}
	store.replace(destination, &value{kind: typeSet, set: result})
	return integer(len(result))
}

func sunionstoreCommand(store *Datastore, args []string) string {
	if len(args) < 2 {
		return wrongArgs("sunionstore")
	}
	sets, errReply := collectSets(store, uniqueKeys(args[1:]))
	if errReply != "" {
		return errReply
	}
	return storeSetResult(store, args[0], unionSets(sets))
}

func sinterstoreCommand(store *Datastore, args []string) string {
	if len(args) < 2 {
		return wrongArgs("sinterstore")
	}
	sets, errReply := collectSets(store, uniqueKeys(args[1:]))
	if errReply != "" {
		return errReply
	}
	return storeSetResult(store, args[0], intersectSets(sets))
}

func sdiffstoreCommand(store *Datastore, args []string) string {
	if len(args) < 2 {
		return wrongArgs("sdiffstore")
	}
	sets, errReply := collectSets(store, diffKeys(args[1:]))
	if errReply != "" {
		return errReply
	}
	return storeSetResult(store, args[0], diffSets(sets))
}

// sintercardCommand implements SINTERCARD numkeys key [key...] [LIMIT
// limit]: the intersection's cardinality without storing it. LIMIT stops the
// count as soon as it is reached, as Redis does.
func sintercardCommand(store *Datastore, args []string) string {
	if len(args) < 2 {
		return wrongArgs("sintercard")
	}
	numkeys, err := strconv.Atoi(args[0])
	if err != nil || numkeys < 1 {
		return errNotInteger
	}
	// Compared against len(args)-1 rather than as len(args) < 1+numkeys: a
	// numkeys near MaxInt would overflow that sum negative and slip past.
	if numkeys > len(args)-1 {
		return wrongArgs("sintercard")
	}
	keys := args[1 : 1+numkeys]
	rest := args[1+numkeys:]

	limit := -1
	if len(rest) > 0 {
		if len(rest) != 2 || asciiUpper(rest[0]) != "LIMIT" {
			return errSyntax
		}
		n, err := strconv.Atoi(rest[1])
		if err != nil || n < 0 {
			return errNotInteger
		}
		if n > 0 {
			limit = n
		}
	}

	sets, errReply := collectSets(store, uniqueKeys(keys))
	if errReply != "" {
		return errReply
	}
	return integer(intersectCount(sets, limit))
}

// existsCommand implements EXISTS key [key ...], counting duplicates:
// EXISTS k k on an existing k replies 2 (matches Redis).
func existsCommand(store *Datastore, args []string) string {
	if len(args) < 1 {
		return wrongArgs("exists")
	}
	count := 0
	for _, key := range args {
		if _, found := store.get(key); found {
			count++
		}
	}
	return integer(count)
}

// unlinkCommand is identical to delCommand: Redis's UNLINK/DEL distinction
// (asynchronous memory reclaim) doesn't exist in a model with no separate
// reclaim path. A separate registry entry rather than an alias, since a
// future divergence shouldn't require un-aliasing.
func unlinkCommand(store *Datastore, args []string) string {
	if len(args) < 1 {
		return wrongArgs("unlink")
	}
	removed := 0
	for _, key := range args {
		if _, found := store.get(key); found {
			store.remove(key)
			removed++
		}
	}
	return integer(removed)
}

// keysCommand implements KEYS pattern: a full scan, not SCAN — enumerating
// everything in one shot is exactly what a Go map already supports; the
// deferred problem was specifically a stable cursor across multiple calls,
// which KEYS doesn't need.
func keysCommand(store *Datastore, args []string) string {
	if len(args) != 1 {
		return wrongArgs("keys")
	}
	if len(args[0]) > maxPatternLen {
		return errPatternTooLong
	}
	glob := compileGlob(args[0])
	w := store.newArrayWriter(-1)
	nowMs := store.now().UnixMilli()
	expired := 0
	for key, v := range store.keys {
		if v.expireAt != 0 && nowMs >= v.expireAt {
			// Past its TTL and not yet swept: expire it as any other read would,
			// rather than list a key that GET says is not there, but
			// only lazyExpiryPerCommand of them in one command; the rest are skipped
			// and left to the next command or the expire cycle.
			if expired < lazyExpiryPerCommand {
				expired++
				store.get(key)
			}
			continue
		}
		if glob.matches(key) && !w.bulk(key) {
			return errReplyTooLarge
		}
	}
	return w.reply()
}

// renameCommand implements RENAME key newkey: moves the same *value object
// (so its TTL travels for free — expireAt lives on the value, not looked up
// separately), replying an error if key doesn't exist. key == newkey is a
// no-op success; without that guard, replace-then-remove would delete the
// only copy.
func renameCommand(store *Datastore, args []string) string {
	if len(args) != 2 {
		return wrongArgs("rename")
	}
	if args[0] == args[1] {
		if _, found := store.get(args[0]); !found {
			return errNoSuchKey
		}
		return okReply
	}
	v, found := store.get(args[0])
	if !found {
		return errNoSuchKey
	}
	if errReply := checkKeys(args[1]); errReply != "" {
		return errReply
	}
	store.replace(args[1], v)
	store.remove(args[0])
	return okReply
}

// renamenxCommand implements RENAMENX key newkey: like RENAME, but refuses
// if newkey already exists.
func renamenxCommand(store *Datastore, args []string) string {
	if len(args) != 2 {
		return wrongArgs("renamenx")
	}
	v, found := store.get(args[0])
	if !found {
		return errNoSuchKey
	}
	if args[0] == args[1] {
		return integer(0)
	}
	if _, found := store.get(args[1]); found {
		return integer(0)
	}
	if errReply := checkKeys(args[1]); errReply != "" {
		return errReply
	}
	store.replace(args[1], v)
	store.remove(args[0])
	return integer(1)
}

// lazyExpiryPerCommand is the most expired keys one RANDOMKEY, KEYS or SCAN removes. After
// a bulk TTL lapses, the first of them to run used to remove every expired key in
// one command (a DEL to every replica for each, and the removal of each from every
// index), which is all of the stall that the expire cycle's own cap exists to
// prevent. Past the cap an expired key is stepped over, not removed, so it is
// still never returned or listed; the expire cycle and the commands that follow
// take the rest, lazyExpiryPerCommand at a time.
const lazyExpiryPerCommand = expireCycleRound

// randomkeyCommand iterates store.keys (map order is already Go's own
// randomization), lazily expiring (up to lazyExpiryPerCommand of them) and
// skipping anything found due so a not-yet-swept expired key is never returned.
func randomkeyCommand(store *Datastore, args []string) string {
	if len(args) != 0 {
		return wrongArgs("randomkey")
	}
	nowMs := store.now().UnixMilli()
	expired := 0
	for key, v := range store.keys {
		if v.expireAt != 0 && nowMs >= v.expireAt {
			if expired == lazyExpiryPerCommand {
				continue // over the cap: stepped over, not removed
			}
			expired++
		}
		if _, found := store.get(key); found {
			return bulkString(key)
		}
	}
	return nilBulk
}

// dbsizeCommand replies len(store.keys) directly — intentionally not
// expiry-aware, matching real Redis's own DBSIZE (a raw count; lazy/active
// expiration catches up independently).
func dbsizeCommand(store *Datastore, args []string) string {
	if len(args) != 0 {
		return wrongArgs("dbsize")
	}
	return integer(len(store.keys))
}

// flushCommand implements FLUSHDB/FLUSHALL: identical, since there's one
// logical DB. Removes every key (rather than replacing the map wholesale)
// so every previously-live prefixed name — and any expiry entry — gets
// correctly staled for the next save. An optional trailing ASYNC/SYNC is
// accepted and ignored (always effectively synchronous here).
func flushCommand(store *Datastore, name string, args []string) string {
	if len(args) > 1 {
		return wrongArgs(name)
	}
	if len(args) == 1 {
		mode := asciiUpper(args[0])
		if mode != "ASYNC" && mode != "SYNC" {
			return errSyntax
		}
	}
	for key := range store.keys {
		store.remove(key)
	}
	return okReply
}

func flushdbCommand(store *Datastore, args []string) string {
	return flushCommand(store, "flushdb", args)
}

func flushallCommand(store *Datastore, args []string) string {
	return flushCommand(store, "flushall", args)
}

// copyCommand implements COPY source destination [REPLACE]: a genuine deep
// copy via cloneValue (unlike RENAME's move), so mutating one copy never
// reaches the other. Fails (0) if destination exists and REPLACE isn't given.
func copyCommand(store *Datastore, args []string) string {
	if len(args) < 2 || len(args) > 3 {
		return wrongArgs("copy")
	}
	replace := false
	if len(args) == 3 {
		if asciiUpper(args[2]) != "REPLACE" {
			return errSyntax
		}
		replace = true
	}
	if args[0] == args[1] {
		return integer(0)
	}

	v, found := store.get(args[0])
	if !found {
		return integer(0)
	}
	if _, destFound := store.get(args[1]); destFound && !replace {
		return integer(0)
	}
	if errReply := checkKeys(args[1]); errReply != "" {
		return errReply
	}
	store.replace(args[1], cloneValue(v))
	return integer(1)
}

func echoCommand(store *Datastore, args []string) string {
	if len(args) != 1 {
		return wrongArgs("echo")
	}
	return store.boundedBulk(args[0])
}

// timeCommand implements TIME: unix seconds and the microsecond remainder,
// read from store.now() rather than time.Now() directly (consistent with
// every other time-aware command).
func timeCommand(store *Datastore, args []string) string {
	if len(args) != 0 {
		return wrongArgs("time")
	}
	now := store.now()
	return arrayReply(
		bulkString(strconv.FormatInt(now.Unix(), 10)),
		bulkString(strconv.FormatInt(int64(now.Nanosecond()/1000), 10)),
	)
}

// lastsaveCommand reads store.lastSaveUnix back, set by stateProcessor after
// every successful SAVE/BGSAVE/periodic-tick save.
func lastsaveCommand(store *Datastore, args []string) string {
	if len(args) != 0 {
		return wrongArgs("lastsave")
	}
	return integer64(store.lastSaveUnix)
}

// infoCommand implements INFO [section]: a single bulk string in Redis's own
// key:value\r\n line format. section is accepted but ignored — always the
// same reduced field set, not Redis's ~15 real sections (same "reduced but
// wire-valid" call already made for CLIENT LIST and COMMAND DOCS).
func infoCommand(store *Datastore, args []string) string {
	if len(args) > 1 {
		return wrongArgs("info")
	}
	uptime := int64(store.now().Sub(store.startedAt).Seconds())
	bgsaveInProgress := 0
	if store.bgsaveInProgress.Load() {
		bgsaveInProgress = 1
	}
	connectedClients := 0
	if store.connectedClients != nil {
		connectedClients = store.connectedClients()
	}
	var totalConnectionsReceived int64
	if store.totalConnectionsReceived != nil {
		totalConnectionsReceived = store.totalConnectionsReceived()
	}
	role, masterHost, masterPort, masterLinkStatus := "master", "", "", ""
	if store.replicationInfo != nil {
		role, masterHost, masterPort, masterLinkStatus = store.replicationInfo()
	}

	lines := []string{
		"# Server",
		"kryptonkv_version:0.1.0",
		fmt.Sprintf("uptime_in_seconds:%d", uptime),
		"# Memory",
		fmt.Sprintf("used_memory:%d", store.memUsed),
		fmt.Sprintf("maxmemory:%d", store.maxMemory),
		fmt.Sprintf("maxmemory_policy:%s", store.evictionPolicy),
		"# Keyspace",
		fmt.Sprintf("db0:keys=%d", len(store.keys)),
		"# Persistence",
		fmt.Sprintf("rdb_last_save_time:%d", store.lastSaveUnix),
		fmt.Sprintf("rdb_bgsave_in_progress:%d", bgsaveInProgress),
		fmt.Sprintf("rdb_quarantined_entries:%d", store.quarantinedEntries),
		fmt.Sprintf("rdb_unreadable_entries:%d", store.unreadableEntries),
		fmt.Sprintf("rdb_last_bgsave_status:%s", store.saveStatus()),
		fmt.Sprintf("rdb_last_save_error:%s", store.lastSaveError),
		fmt.Sprintf("rdb_writes_stopped:%d", boolInt(store.writesStopped())),
		fmt.Sprintf("rdb_writes_refused:%d", store.writesRefused),
	}
	lines = append(lines, "# Replication", fmt.Sprintf("role:%s", role))
	if role == "master" {
		// store.replicas is only ever touched from stateProcessor —
		// infoCommand itself always runs as a normal handler inside that
		// same goroutine, so this read needs no lock.
		lines = append(lines, fmt.Sprintf("connected_slaves:%d", len(store.replicas)))
	} else {
		lines = append(lines,
			fmt.Sprintf("master_host:%s", masterHost),
			fmt.Sprintf("master_port:%s", masterPort),
			fmt.Sprintf("master_link_status:%s", masterLinkStatus),
		)
		synced, downFor := false, int64(-1)
		if store.replicaSyncInfo != nil {
			synced, downFor = store.replicaSyncInfo()
		}
		syncedFlag := 0
		if synced {
			syncedFlag = 1
		}
		lines = append(lines,
			fmt.Sprintf("master_initial_sync_done:%d", syncedFlag),
			fmt.Sprintf("master_link_down_since_seconds:%d", downFor),
		)
	}
	lines = append(lines, "# Stats",
		fmt.Sprintf("total_connections_received:%d", totalConnectionsReceived),
		fmt.Sprintf("total_commands_processed:%d", store.totalCommandsProcessed),
		fmt.Sprintf("keyspace_hits:%d", store.keyspaceHits),
		fmt.Sprintf("keyspace_misses:%d", store.keyspaceMisses),
		fmt.Sprintf("expired_keys:%d", store.expiredKeys),
		fmt.Sprintf("evicted_keys:%d", store.evictedKeys),
		"# Commandstats",
	)
	lines = append(lines, commandStatsLines(store.cmdStats)...)
	lines = append(lines,
		"# Clients",
		fmt.Sprintf("connected_clients:%d", connectedClients),
	)
	return bulkString(strings.Join(lines, "\r\n") + "\r\n")
}

// commandStatsLines renders one cmdstat_<op> line per real command actually
// invoked so far (never a pseudo-op — see recordCmd), sorted by name for
// deterministic INFO output. usec_per_call is a lifetime mean, matching what
// real Redis's own INFO commandstats reports.
func commandStatsLines(stats map[string]*cmdStat) []string {
	ops := make([]string, 0, len(stats))
	for op := range stats {
		ops = append(ops, op)
	}
	sort.Strings(ops)

	lines := make([]string, len(ops))
	for i, op := range ops {
		stat := stats[op]
		usecPerCall := float64(stat.totalNs) / 1000 / float64(stat.calls)
		lines[i] = fmt.Sprintf("cmdstat_%s:calls=%d,usec_per_call=%.2f", asciiLower(op), stat.calls, usecPerCall)
	}
	return lines
}

// decodeCursor turns a SCAN-family cursor argument into a resume point. "0"
// — Redis's own sentinel for both "start" and "iteration complete" — means
// no lower bound. Anything else must carry the "c:" marker, so a resumed
// cursor can never collide with the "0" sentinel even if a key is literally
// named "0"; ok is false for anything else (malformed cursor).
func decodeCursor(s string) (afterName string, ok bool) {
	if s == "0" {
		return "", true
	}
	if after, found := strings.CutPrefix(s, "c:"); found {
		return after, true
	}
	return "", false
}

// scanPageFrom is scanPage with fromStart for the cursor "0", which has no lower
// bound: every name is past it, the empty string too. Without it the start cursor
// decoded to "" and the test "past afterName" left out a name that is "" (a key,
// field, member or SET element can be), so SCAN never returned it, against its
// promise that what is present throughout is returned.
func scanPageFrom(names []string, afterName string, fromStart bool, count int) (examined []string, nextCursor string) {
	// Keep only names past the cursor, then pick the count smallest of those
	// with a bounded max-heap: O(n log count) instead of sorting all n names
	// on every page.
	rest := names[:0]
	for _, n := range names {
		if fromStart || n > afterName {
			rest = append(rest, n)
		}
	}
	// count is client-supplied and can be up to MaxInt, so compare against the
	// remaining length instead of computing start+count, which would overflow.
	if count >= len(rest) {
		sort.Strings(rest)
		return rest, "0"
	}
	h := make(maxStringHeap, 0, count)
	for _, n := range rest {
		switch {
		case len(h) < count:
			heap.Push(&h, n)
		case n < h[0]:
			h[0] = n
			heap.Fix(&h, 0)
		}
	}
	page := []string(h)
	sort.Strings(page)
	return page, "c:" + page[len(page)-1]
}

// scanLogMin is the size from which a SCAN-family iteration uses a scanLog, and
// below which it keeps the cursor-by-name scanPage: re-collecting a few thousand
// names per call costs nothing, and keeps a log of names off every small hash.
const scanLogMin = 2048

// scanEntryOverhead is what an entry of a scanLog costs: its sequence number and
// the header of its name (the name itself is the collection's own string).
const scanEntryOverhead = 24

// scanDeadSlack is how many bytes of names that have left a collection its scan log may
// keep, beyond the bytes of the names still in it, before it is compacted.
// An entry of a removed name still holds the name's string, which nothing else
// does, so a writer that adds a large member and removes it again, over and over, would
// otherwise pile up megabytes the accounting never saw until the entries outnumbered the
// names four to one.
const scanDeadSlack = 1 << 20

// scanDeadPerEntry is how many bytes of removed names a log may keep for each of its entries
// before compacting is worth its cost, which is a pass over every entry. Without it one large
// member added and removed again, in a collection of a million small names, had every pair
// compact a million entries: 140 ms of the writer for 22 MiB sent. With it, a compaction is
// paid for by at least 64 bytes of names a client sent for each entry it passes over.
const scanDeadPerEntry = 64

type scanEntry struct {
	seq  uint64
	name string
}

// scanLog is a collection's names in the order they were added, each with a
// sequence number that never changes and never repeats. It is what makes a page of
// SCAN, HSCAN, SSCAN or ZSCAN cost its COUNT: the cursor is "after sequence N", a
// binary search away. Without it every page collected every name of the
// collection and picked the smallest few past the cursor, so walking a million
// keys at COUNT 10 was 100,000 passes over a million names, hours of the writer's
// time, and one page stopped everyone else for 290 ms.
//
// Nothing is kept per iteration, so a cursor survives whatever else happens, and
// a name present from the start of an iteration to its end is visited once, since
// it has one entry with one sequence number. Names added during one are visited if
// they come after the cursor; a name removed and added again can be visited twice,
// which SCAN allows.
type scanLog struct {
	entries []scanEntry // in ascending seq
	next    uint64      // the last seq given out
	live    int         // names in the collection it accounts for: added less removed
	// bytes is the length of every name in entries, and deadBytes how much of that is
	// names that have left the collection: strings that only the log still holds. They
	// are charged to the collection (approxSize) and bounded (scanDeadSlack).
	bytes     int64
	deadBytes int64
}

// newScanLog logs names, in whatever order they are given, numbering them from
// after floor so that a cursor from an earlier log is never ahead of this one's.
func newScanLog(floor uint64, names []string) *scanLog {
	l := &scanLog{next: floor, live: len(names), entries: make([]scanEntry, 0, len(names))}
	for _, n := range names {
		l.next++
		l.entries = append(l.entries, scanEntry{l.next, n})
		l.bytes += int64(len(n))
	}
	return l
}

// add logs a name newly in the collection. It reports whether the log has grown
// so far past what the collection holds (removals leave their entries behind until
// they are compacted) that the owner should compact it now. Dropping it instead
// would hand the next page a log numbered afresh, which restarts any iteration
// that is under way; compacting keeps every sequence number.
func (l *scanLog) add(name string) (bloated bool) {
	l.next++
	l.entries = append(l.entries, scanEntry{l.next, name})
	l.bytes += int64(len(name))
	l.live++
	return len(l.entries) > 4*l.live+4096
}

// removed notes that name has left the collection; removedN does it for n names whose
// lengths add up to nameBytes. Either reports whether the names that have left now weigh
// more than the log may keep (see overweight), so that the owner should compact
// the log now: it is the only place that can say which names are still there, and doing
// it here, where the bytes are made, keeps what the log holds in proportion to the
// collection however large the names are. The check is on bytes and not on the number
// of entries, which add watches, because one name may be 64 MiB.
func (l *scanLog) removed(name string) (bloated bool) { return l.removedN(1, int64(len(name))) }

func (l *scanLog) removedN(n int, nameBytes int64) (bloated bool) {
	l.live = max(0, l.live-n)
	l.deadBytes = min(l.bytes, l.deadBytes+nameBytes)
	return l.overweight()
}

// overweight reports whether the names that have left the collection weigh more than the
// log may keep: more than those that remain, or than scanDeadPerEntry for each entry,
// whichever is more, and scanDeadSlack besides.
func (l *scanLog) overweight() bool {
	return l.deadBytes > max(l.bytes-l.deadBytes, scanDeadPerEntry*int64(len(l.entries)))+scanDeadSlack
}

// reconcile brings the log back in step with a collection that it has missed a
// change to, which it should never have: the names the log does not have are
// appended (and so are visited by an iteration that has yet to reach them), and
// the ones it has that are gone stay as entries that are skipped and compacted. It
// is never a rebuild: that would number every entry afresh, and a cursor from
// before would then skip names or send the iteration back to the start, again and
// again, if the change that was missed kept being missed.
func (l *scanLog) reconcile(names []string) {
	logged := make(map[string]struct{}, len(l.entries))
	for _, e := range l.entries {
		logged[e.name] = struct{}{}
	}
	present := make(map[string]struct{}, len(names))
	for _, n := range names {
		present[n] = struct{}{}
		if _, ok := logged[n]; !ok {
			l.next++
			l.entries = append(l.entries, scanEntry{l.next, n})
			l.bytes += int64(len(n))
		}
	}
	l.live = len(names)
	// What it has missed may include removals, whose bytes it was never told: count them again.
	l.deadBytes = 0
	for _, e := range l.entries {
		if _, ok := present[e.name]; !ok {
			l.deadBytes += int64(len(e.name))
		}
	}
}

// page returns the names of up to count entries after seq after, and the seq to
// resume from; done is true when it has reached the end.
func (l *scanLog) page(after uint64, count int) (names []string, last uint64, done bool) {
	i := sort.Search(len(l.entries), func(i int) bool { return l.entries[i].seq > after })
	end := len(l.entries)
	if count < end-i { // count can be anything a client sends, so no i+count
		end = i + count
	}
	names = make([]string, 0, end-i)
	for _, e := range l.entries[i:end] {
		names = append(names, e.name)
	}
	if end >= len(l.entries) {
		return names, 0, true
	}
	return names, l.entries[end-1].seq, false
}

// compact drops the entries of names that are gone, and all but the latest entry
// of a name that was removed and added again. Sequence numbers stay as they were,
// so cursors stay good.
func (l *scanLog) compact(live func(string) bool) {
	seen := make(map[string]struct{}, l.live)
	kept := make([]scanEntry, 0, l.live)
	for i := len(l.entries) - 1; i >= 0; i-- {
		e := l.entries[i]
		if _, dup := seen[e.name]; dup || !live(e.name) {
			continue
		}
		seen[e.name] = struct{}{}
		kept = append(kept, e)
	}
	slices.Reverse(kept)
	l.entries = kept
	l.bytes, l.deadBytes = 0, 0
	for _, e := range kept {
		l.bytes += int64(len(e.name))
	}
}

// validScanCursor reports whether cursor is one a SCAN-family command accepts:
// "0", a by-name cursor ("c:" and a name) or a log cursor ("s:" and a number).
func validScanCursor(cursor string) bool {
	if _, ok := decodeCursor(cursor); ok {
		return true
	}
	if rest, found := strings.CutPrefix(cursor, "s:"); found {
		_, err := strconv.ParseUint(rest, 10, 64)
		return err == nil
	}
	return false
}

// scanStep is the part of SCAN, HSCAN, SSCAN and ZSCAN that they share: given the
// cursor, it says which names the call examines and what cursor to reply with.
// logp is where the collection keeps its scanLog, and floor the highest sequence
// number any log it has had gave out (zero for a collection, whose log is never
// dropped; the keyspace's is, when a replica loads a snapshot), which a new log
// numbers from so that no cursor from an older one is ahead of it; size is how
// many names it holds now;
// names lists them (used only to build a log, or by the by-name cursor) and live
// says whether one is still there. The cursor must have passed validScanCursor.
func scanStep(cursor string, logp **scanLog, floor uint64, size, count int, names func() []string, live func(string) bool) (examined []string, next string) {
	var afterSeq uint64
	if rest, found := strings.CutPrefix(cursor, "s:"); found {
		if *logp == nil && size < scanLogMin {
			// A log cursor for a small collection that has no log: a client made it up, as any
			// can, or the collection shrank, and with no log there is no place in it to go on
			// from. Honouring it built a log, and with it the memory for removed names, for a
			// collection that does not need one, on a read. The
			// iteration starts over by name, which SCAN allows: a name may come twice, none
			// is missed.
			return scanPageFrom(names(), "", true, count)
		}
		afterSeq, _ = strconv.ParseUint(rest, 10, 64)
	} else if size < scanLogMin {
		after, _ := decodeCursor(cursor) // a small collection: by name, from the start or from a by-name cursor
		return scanPageFrom(names(), after, cursor == "0", count)
	}
	// Here: a log cursor, or a collection of scanLogMin or more with the cursor "0"
	// or a by-name one. A by-name cursor ("c:" and a name) is only ever given for a
	// small collection; honouring one for a big collection would collect and rank
	// every name on every call, which is what the log exists to avoid, and a client
	// could ask for it at will. It is one the collection has
	// outgrown, so the iteration starts over from the log's first entry: SCAN allows
	// a name to come up twice, not to be missed, and everything present throughout
	// is in the log.

	l := *logp
	if l == nil {
		l = newScanLog(floor, names())
		*logp = l
	} else if l.live != size { // it has missed a change: bring it up to date, keeping its numbering
		l.reconcile(names())
	}
	if len(l.entries) > 2*l.live+1024 || l.overweight() { // overweight: reconcile can leave it so
		l.compact(live)
	}
	page, last, done := l.page(afterSeq, count)
	if done {
		return page, "0"
	}
	return page, "s:" + strconv.FormatUint(last, 10)
}

// maxStringHeap is a max-heap of strings, scanPage's top-k selector.
type maxStringHeap []string

func (h maxStringHeap) Len() int           { return len(h) }
func (h maxStringHeap) Less(i, j int) bool { return h[i] > h[j] }
func (h maxStringHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *maxStringHeap) Push(x any)        { *h = append(*h, x.(string)) }
func (h *maxStringHeap) Pop() any {
	old := *h
	n := len(old)
	x := old[n-1]
	*h = old[:n-1]
	return x
}

// maxScanCount is the most names one SCAN-family call examines whatever COUNT says, which
// is only a hint, as in Redis: a larger one is taken as this. With a MATCH or TYPE that
// nothing satisfies, SCAN 0 COUNT 9223372036854775807 walked the whole keyspace in one call,
// 36 to 88 ms over 300,000 keys and about a second over three million, with every other
// client waiting, for a readonly user. A page that finds nothing
// still gives the cursor to go on from.
const maxScanCount = 100_000

// scanOptions is the parsed MATCH/COUNT/TYPE/NOVALUES tail shared by
// SCAN/HSCAN/SSCAN/ZSCAN.
type scanOptions struct {
	match      string // default "*"
	count      int    // default 10, Redis's own default
	typeFilter string // SCAN only
	noValues   bool   // HSCAN only
}

// parseScanOptions parses that shared tail. allowType/allowNoValues gate the
// two command-specific options (TYPE is SCAN-only, NOVALUES is HSCAN-only)
// so one used on the wrong command is still a syntax error, not silently
// accepted. Options may appear in any order, matching real Redis.
func parseScanOptions(args []string, allowType, allowNoValues bool) (scanOptions, string) {
	opts := scanOptions{match: "*", count: 10}
	i := 0
	for i < len(args) {
		switch asciiUpper(args[i]) {
		case "MATCH":
			if i+1 >= len(args) {
				return opts, errSyntax
			}
			if len(args[i+1]) > maxPatternLen {
				return opts, errPatternTooLong
			}
			opts.match = args[i+1]
			i += 2
		case "COUNT":
			if i+1 >= len(args) {
				return opts, errSyntax
			}
			n, err := strconv.Atoi(args[i+1])
			if err != nil || n < 1 {
				return opts, errNotInteger
			}
			opts.count = min(n, maxScanCount)
			i += 2
		case "TYPE":
			if !allowType || i+1 >= len(args) {
				return opts, errSyntax
			}
			opts.typeFilter = args[i+1]
			i += 2
		case "NOVALUES":
			if !allowNoValues {
				return opts, errSyntax
			}
			opts.noValues = true
			i++
		default:
			return opts, errSyntax
		}
	}
	return opts, ""
}

// scanCommand implements SCAN cursor [MATCH pattern] [COUNT count]
// [TYPE type] over the whole keyspace. Not KEYS with a cursor bolted on:
// KEYS returns everything in one shot, whereas this pages via scanPage so a
// large keyspace never has to be enumerated all at once by a single call.
func scanCommand(store *Datastore, args []string) string {
	if len(args) < 1 {
		return wrongArgs("scan")
	}
	if !validScanCursor(args[0]) {
		return errInvalidCursor
	}
	opts, errReply := parseScanOptions(args[1:], true, false)
	if errReply != "" {
		return errReply
	}

	glob := compileGlob(opts.match)
	examined, nextCursor := scanStep(args[0], &store.scan, store.scanFloor, len(store.keys), opts.count,
		func() []string {
			names := make([]string, 0, len(store.keys))
			for key := range store.keys {
				names = append(names, key)
			}
			return names
		},
		func(key string) bool { _, ok := store.keys[key]; return ok })

	w := store.newArrayWriter(-1)
	nowMs := store.now().UnixMilli()
	expired := 0
	for _, key := range examined {
		// Like KEYS and RANDOMKEY, expire only lazyExpiryPerCommand keys that are
		// past their TTL and not yet swept; the rest are stepped over, still never
		// returned, and left to the expire cycle. COUNT is client-chosen and SCAN is
		// open to readonly users, so one command used to remove, and propagate a DEL
		// for, the whole keyspace after a mass TTL lapse.
		if cur, ok := store.keys[key]; ok && cur.expireAt != 0 && nowMs >= cur.expireAt {
			if expired == lazyExpiryPerCommand {
				continue
			}
			expired++
		}
		v, found := store.get(key) // lazy-expiry-aware; skips a name that expired since materialized
		if !found {
			continue
		}
		if opts.typeFilter != "" && v.kind.String() != opts.typeFilter {
			continue
		}
		if !glob.matches(key) {
			continue
		}
		if !w.bulk(key) {
			return errReplyTooLarge
		}
	}
	return arrayReply(bulkString(nextCursor), w.reply())
}

// hscanCommand implements HSCAN key cursor [MATCH pattern] [COUNT count]
// [NOVALUES], paginating the hash's field names.
func hscanCommand(store *Datastore, args []string) string {
	if len(args) < 2 {
		return wrongArgs("hscan")
	}
	if !validScanCursor(args[1]) {
		return errInvalidCursor
	}
	opts, errReply := parseScanOptions(args[2:], false, true)
	if errReply != "" {
		return errReply
	}

	v, found, errReply := store.lookup(args[0], typeHash)
	if errReply != "" {
		return errReply
	}
	if !found {
		return arrayReply(bulkString("0"), emptyArray)
	}

	examined, nextCursor := scanStep(args[1], &v.scan, 0, len(v.hash), opts.count,
		func() []string {
			fields := make([]string, 0, len(v.hash))
			for f := range v.hash {
				fields = append(fields, f)
			}
			return fields
		},
		func(f string) bool { _, ok := v.hash[f]; return ok })
	store.queueSize(args[0]) // the log, if this built one, is part of what the key holds
	glob := compileGlob(opts.match)

	w := store.newArrayWriter(-1)
	for _, f := range examined {
		val, present := v.hash[f]
		if !present || !glob.matches(f) { // a name in the log may have been removed since
			continue
		}
		if !w.bulk(f) || (!opts.noValues && !w.bulk(val)) {
			return errReplyTooLarge
		}
	}
	return arrayReply(bulkString(nextCursor), w.reply())
}

// sscanCommand implements SSCAN key cursor [MATCH pattern] [COUNT count],
// paginating the set's members.
func sscanCommand(store *Datastore, args []string) string {
	if len(args) < 2 {
		return wrongArgs("sscan")
	}
	if !validScanCursor(args[1]) {
		return errInvalidCursor
	}
	opts, errReply := parseScanOptions(args[2:], false, false)
	if errReply != "" {
		return errReply
	}

	v, found, errReply := store.lookup(args[0], typeSet)
	if errReply != "" {
		return errReply
	}
	if !found {
		return arrayReply(bulkString("0"), emptyArray)
	}

	examined, nextCursor := scanStep(args[1], &v.scan, 0, len(v.set), opts.count,
		func() []string {
			members := make([]string, 0, len(v.set))
			for m := range v.set {
				members = append(members, m)
			}
			return members
		},
		func(m string) bool { _, ok := v.set[m]; return ok })
	store.queueSize(args[0])
	glob := compileGlob(opts.match)

	w := store.newArrayWriter(-1)
	for _, m := range examined {
		if _, present := v.set[m]; !present || !glob.matches(m) { // a name in the log may have been removed since
			continue
		}
		if !w.bulk(m) {
			return errReplyTooLarge
		}
	}
	return arrayReply(bulkString(nextCursor), w.reply())
}

// zscanCommand implements ZSCAN key cursor [MATCH pattern] [COUNT count],
// paginating the sorted set's members by name — not score. Real ZSCAN
// doesn't guarantee score order either (that's ZRANGE's job); member-name
// order is simply the stable total order this design already needs, reused
// rather than inventing a second one.
func zscanCommand(store *Datastore, args []string) string {
	if len(args) < 2 {
		return wrongArgs("zscan")
	}
	if !validScanCursor(args[1]) {
		return errInvalidCursor
	}
	opts, errReply := parseScanOptions(args[2:], false, false)
	if errReply != "" {
		return errReply
	}

	v, found, errReply := store.lookup(args[0], typeZSet)
	if errReply != "" {
		return errReply
	}
	if !found {
		return arrayReply(bulkString("0"), emptyArray)
	}

	examined, nextCursor := scanStep(args[1], &v.scan, 0, len(v.zset), opts.count,
		func() []string {
			members := make([]string, 0, len(v.zset))
			for m := range v.zset {
				members = append(members, m)
			}
			return members
		},
		func(m string) bool { _, ok := v.zset[m]; return ok })
	store.queueSize(args[0])
	glob := compileGlob(opts.match)

	w := store.newArrayWriter(-1)
	for _, m := range examined {
		score, present := v.zset[m]
		if !present || !glob.matches(m) { // a name in the log may have been removed since
			continue
		}
		if !w.bulk(m) || !w.bulk(formatScore(score)) {
			return errReplyTooLarge
		}
	}
	return arrayReply(bulkString(nextCursor), w.reply())
}

// bitByteAndMask converts a Redis bit offset (0 = the most significant bit
// of byte 0) into a byte index and an in-byte bitmask.
func bitByteAndMask(offset int) (byteIndex int, mask byte) {
	return offset / 8, 1 << uint(7-offset%8)
}

// setbitCommand implements SETBIT key offset value (value must be 0 or 1),
// growing the string with zero bytes if offset is beyond its current
// length — the same zero-padding SETRANGE already does, capped by the same
// maxBulkLength. Returns the bit's previous value.
func setbitCommand(store *Datastore, args []string) string {
	if len(args) != 3 {
		return wrongArgs("setbit")
	}
	offset, err := strconv.Atoi(args[1])
	if err != nil || offset < 0 {
		return errBitOffset
	}
	bit, err := strconv.Atoi(args[2])
	if err != nil || (bit != 0 && bit != 1) {
		return errBitValue
	}

	byteIndex, mask := bitByteAndMask(offset)
	if byteIndex >= maxBulkLength {
		return errStringTooLarge
	}

	v, errReply := store.mutableUntouched(args[0], typeString)
	if errReply != "" {
		return errReply
	}
	old := 0
	if byteIndex < len(v.str) && v.str[byteIndex]&mask != 0 {
		old = 1
	}
	if old == bit && byteIndex < len(v.str) {
		return integer(old) // already so: nothing to copy, whatever the size
	}

	// In place when the value owns its bytes, else one copy at the final size that
	// it then owns: see SETRANGE and value.ownedBuf.
	buf := v.ownedBuf(max(len(v.str), byteIndex+1))
	if bit == 1 {
		buf[byteIndex] |= mask
	} else {
		buf[byteIndex] &^= mask
	}
	store.touch(args[0])
	return integer(old)
}

// getbitCommand implements GETBIT key offset. A key shorter than the
// requested offset (or altogether missing) reads as bit 0 — Redis treats a
// string as having infinite trailing zero bits.
func getbitCommand(store *Datastore, args []string) string {
	if len(args) != 2 {
		return wrongArgs("getbit")
	}
	offset, err := strconv.Atoi(args[1])
	if err != nil || offset < 0 {
		return errBitOffset
	}

	v, found, errReply := store.lookup(args[0], typeString)
	if errReply != "" {
		return errReply
	}
	if !found {
		return integer(0)
	}
	byteIndex, mask := bitByteAndMask(offset)
	if byteIndex >= len(v.str) {
		return integer(0)
	}
	if v.str[byteIndex]&mask != 0 {
		return integer(1)
	}
	return integer(0)
}

// bitcountCommand implements BITCOUNT key [start end] — the classic byte
// range form (present since BITCOUNT's original release), reusing the same
// normalizeRange rules GETRANGE already applies to byte ranges. The newer
// Redis 7 [BYTE|BIT] unit keyword isn't implemented (see Known gaps): a
// distinctly newer addition to the command, not part of its original form.
func bitcountCommand(store *Datastore, args []string) string {
	if len(args) != 1 && len(args) != 3 {
		return wrongArgs("bitcount")
	}

	v, found, errReply := store.lookup(args[0], typeString)
	if errReply != "" {
		return errReply
	}
	if !found {
		return integer(0)
	}

	data := v.str
	if len(args) == 3 {
		start, err := strconv.Atoi(args[1])
		if err != nil {
			return errNotInteger
		}
		end, err := strconv.Atoi(args[2])
		if err != nil {
			return errNotInteger
		}
		start, end = normalizeRange(start, end, len(data))
		if start > end {
			return integer(0)
		}
		data = data[start : end+1]
	}

	return integer(popcount(data))
}

// popcount counts the set bits of s eight bytes at a time: one byte at a time took
// 95 ms on the writer for a 64 MiB string, with a readonly user able to ask for it
// in a 12-byte command.
func popcount(s string) int {
	n := 0
	i := 0
	for ; i+8 <= len(s); i += 8 {
		n += bits.OnesCount64(uint64(s[i]) | uint64(s[i+1])<<8 | uint64(s[i+2])<<16 | uint64(s[i+3])<<24 |
			uint64(s[i+4])<<32 | uint64(s[i+5])<<40 | uint64(s[i+6])<<48 | uint64(s[i+7])<<56)
	}
	for ; i < len(s); i++ {
		n += bits.OnesCount8(s[i])
	}
	return n
}
