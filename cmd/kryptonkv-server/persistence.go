package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/fluxodesign/krypton-v/kryptonkv"
)

const (
	stringPrefix = "s:"
	hashPrefix   = "h:"
	setPrefix    = "z:"
	expirePrefix = "e:"
	listPrefix   = "l:"
	zsetPrefix   = "o:"
	// quarantinePrefix holds a payload that could not be read, moved here at load
	// (see loadFromDisk) with its own key after the prefix: "q:h:name".
	quarantinePrefix = "q:"

	// z: stays on sets despite the naming clash with sorted sets, to keep
	// existing persisted data readable. o: ("ordered") is sorted sets'
	// prefix instead.
)

// Values for the --on-key-collision flag (main.go), governing what
// loadFromDisk does when reconcile finds a logical key persisted under more
// than one type prefix.
const (
	collisionPolicyWarn = "warn"
	collisionPolicyFail = "fail"
)

// Values for the --on-load-failure flag (main.go), governing what the server does
// when the persisted cache store cannot be loaded at startup.
const (
	loadFailureFail  = "fail"
	loadFailureEmpty = "empty"
)

// typeFromPrefix is reconcile's precedence encoding read backwards, for
// turning a losing prefixed key back into a human-readable type name in logs.
func typeFromPrefix(prefix string) valueType {
	switch prefix {
	case hashPrefix:
		return typeHash
	case setPrefix:
		return typeSet
	case listPrefix:
		return typeList
	case zsetPrefix:
		return typeZSet
	default:
		return typeString
	}
}

// snapshot flattens store's unified keyspace into a single key->value set
// suitable for kryptonkv.BatchInsert, prefixing each key by its logical type so
// they can share one namespace without colliding. A key carrying a TTL gets
// one extra "e:"-prefixed entry alongside its value entry.
func snapshot(store *Datastore) map[string][]byte {
	return encodeSavedForDisk(collectSave(store, false))
}

// savedValue is a copy of one value, detached from the live store so it can be
// encoded on another goroutine while the store goes on changing. Strings are
// immutable in Go and are shared; only the containers are copied, which is far
// cheaper than encoding them — encoding is what used to hold up every client.
type savedValue struct {
	kind     valueType
	str      string
	hash     map[string]string
	set      []string
	list     []string
	zset     map[string]float64
	expireAt int64
}

// copyForSave copies v for saving; see savedValue.
func copyForSave(v *value) savedValue {
	v.disownStr() // the saved copy shares the string's bytes until it is written
	sv := savedValue{kind: v.kind, str: v.str, expireAt: v.expireAt}
	switch v.kind {
	case typeHash:
		sv.hash = make(map[string]string, len(v.hash))
		for f, val := range v.hash {
			sv.hash[f] = val
		}
	case typeSet:
		sv.set = make([]string, 0, len(v.set))
		for m := range v.set {
			sv.set = append(sv.set, m)
		}
	case typeList:
		sv.list = append([]string(nil), v.list...)
	case typeZSet:
		sv.zset = make(map[string]float64, len(v.zset))
		for m, score := range v.zset {
			sv.zset[m] = score
		}
	default:
		// ignore
	}
	return sv
}

// collectSave copies what a save has to write: every key, or with onlyChanged
// just the keys touched since the previous save took its snapshot (the rest are
// already on disk as they are). It is the part of a save that runs on the
// writer goroutine, and costs the size of what it copies.
func collectSave(store *Datastore, onlyChanged bool) map[string]savedValue {
	if !onlyChanged {
		items := make(map[string]savedValue, len(store.keys))
		for key, v := range store.keys {
			items[key] = copyForSave(v)
		}
		return items
	}
	items := make(map[string]savedValue, len(store.changed))
	for key := range store.changed {
		if v, ok := store.keys[key]; ok {
			items[key] = copyForSave(v)
		}
	}
	return items
}

// encodeSaved turns copies into the prefixed entries of a replication snapshot:
// the payloads as bare JSON, which a replica of any build can read. It touches
// nothing shared, so it can run on any goroutine.
func encodeSaved(items map[string]savedValue) map[string][]byte {
	return encodeSavedAs(items, false)
}

// encodeSavedForDisk is encodeSaved for what is written to the database: the
// payloads carry their version and checksum (payload.go).
func encodeSavedForDisk(items map[string]savedValue) map[string][]byte {
	return encodeSavedAs(items, true)
}

func encodeSavedAs(items map[string]savedValue, tagged bool) map[string][]byte {
	seal := func(b []byte) []byte {
		if !tagged {
			return b
		}
		return sealPayload(b)
	}
	entries := make(map[string][]byte, len(items))
	for key, v := range items {
		switch v.kind {
		case typeString:
			entries[stringPrefix+key] = sealString(v.str, tagged)
		case typeHash:
			entries[hashPrefix+key] = seal(encodeHash(v.hash))
		case typeSet:
			sort.Strings(v.set) // map order is random; sorted, a save of the same set is the same bytes
			entries[setPrefix+key] = seal(encodeStrings(v.set))
		case typeList:
			entries[listPrefix+key] = seal(encodeStrings(v.list))
		case typeZSet:
			entries[zsetPrefix+key] = seal(encodeZSet(v.zset))
		}
		if v.expireAt != 0 {
			entries[expirePrefix+key] = seal([]byte(strconv.FormatInt(v.expireAt, 10)))
		}
	}
	return entries
}

// Collections are persisted as JSON, which can only carry valid UTF-8: a
// string with any other byte is silently rewritten to U+FFFD by encoding/json,
// and a NaN/Inf score makes Marshal fail outright. Cache values are
// binary-safe, so the original format is used only when it is lossless, and a
// second, base64-based format — recognisable by its top-level shape, which the
// first never produces for that type — when it is not:
//
//	hash : {"f":"v"}            or  [["b64 field","b64 value"],...]
//	set  : ["m"]                or  {"b64":["b64 member"]}
//	list : ["i"]                or  {"b64":["b64 item"]}
//	zset : {"m":1.5}            or  [["b64 member","score"],...]
//
// Data that is plain UTF-8 and finite is written exactly as before, so older
// snapshots load unchanged and fresh ones stay readable by older builds.

// b64 wraps raw bytes as standard base64 for the binary-safe formats.
func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func unb64(s string) (string, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	return string(b), err
}

func allValidUTF8(ss ...string) bool {
	for _, s := range ss {
		if !utf8.ValidString(s) {
			return false
		}
	}
	return true
}

// mustMarshal marshals a value built only from strings, floats we have
// checked are finite, and slices/maps of them — nothing that can fail.
func mustMarshal(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(fmt.Sprintf("persistence: marshaling %T: %v", v, err))
	}
	return b
}

func encodeHash(h map[string]string) []byte {
	for f, v := range h {
		if !allValidUTF8(f, v) {
			pairs := make([][2]string, 0, len(h))
			for f, v := range h {
				pairs = append(pairs, [2]string{b64(f), b64(v)})
			}
			return mustMarshal(pairs)
		}
	}
	return mustMarshal(h)
}

func encodeStrings(items []string) []byte {
	if allValidUTF8(items...) {
		if items == nil {
			items = []string{}
		}
		return mustMarshal(items)
	}
	enc := make([]string, len(items))
	for i, it := range items {
		enc[i] = b64(it)
	}
	return mustMarshal(map[string][]string{"b64": enc})
}

func encodeZSet(z map[string]float64) []byte {
	lossless := true
	for m, score := range z {
		if !utf8.ValidString(m) || math.IsInf(score, 0) || math.IsNaN(score) {
			lossless = false
			break
		}
	}
	if lossless {
		return mustMarshal(z)
	}
	pairs := make([][2]string, 0, len(z))
	for m, score := range z {
		pairs = append(pairs, [2]string{b64(m), strconv.FormatFloat(score, 'g', -1, 64)})
	}
	return mustMarshal(pairs)
}

var errNullPayload = errors.New("persisted value is null")

// errNullElement is a collection with a null in it somewhere.
var errNullElement = errors.New("persisted collection has a null element")

func isJSONNull(b []byte) bool { return bytes.Equal(bytes.TrimSpace(b), []byte("null")) }

// errBadElement is a collection whose elements are not of the shapes the encoders write.
var errBadElement = errors.New("persisted collection has an element of a shape that is never written")

// checkCollectionShape fails when b is not made of what the encoders above write, and
// does so before encoding/json allocates anything for it. They write strings, and maps and
// arrays of strings (and, for a sorted set's map, finite numbers as the values), never a
// null, a boolean, a number anywhere else, or an array that is not a [member, score] pair.
// encoding/json reads such an element into a string as its zero value, and goes on, so a
// list of `null,null,...` or `0,0,...` decodes to as many empty strings, 16 bytes of slice
// for 2 to 5 on the wire, and `[[],[],...]` to as many [2]string, 32 for 3. The size a
// snapshot is charged for (snapshotEntryCost) counts the quotes a member needs, which none
// of these has: a primary could send 60 MiB of them, cost a replica more than 2 GiB, and
// have the snapshot refused only afterwards, when the memory was already spent,
// which covered the nulls. With this passed every member is a string, which is what the charge assumes.
//
// It is one pass over the bytes, no allocation. It does not check that b is valid JSON,
// which Unmarshal does before it decodes anything; anything it lets through that is not
// is refused there, as before. shape says which collection b is, as the forms differ.
func checkCollectionShape(b []byte, shape collectionShape) error {
	const (
		arr = iota + 1
		obj
	)
	var (
		stack      [3]byte // what is open, outermost first
		counts     [3]int  // elements seen in each open array
		depth      int
		afterColon bool
	)
	for i := 0; i < len(b); i++ {
		c := b[i]
		switch c {
		case ' ', '\t', '\r', '\n', ',':
		case ':':
			afterColon = true
		case '"':
			for i++; i < len(b) && b[i] != '"'; i++ {
				if b[i] == '\\' {
					i++
				}
			}
			if depth > 0 && stack[depth-1] == arr {
				// A hash or a sorted set has pairs in its array form, not strings; a list has
				// nothing else.
				if depth == 1 && stack[0] == arr && shape != listShape {
					return errBadElement
				}
				counts[depth-1]++
			}
			afterColon = false
		case '[', '{':
			if depth == len(stack) {
				return errBadElement
			}
			// The only nesting there is: a pair, an array in the top-level array of a hash or
			// a sorted set, and the list's base64 wrapper, an array in the top-level object.
			if depth > 0 {
				pair := depth == 1 && stack[0] == arr && shape != listShape
				wrapped := depth == 1 && stack[0] == obj && shape == listShape
				if c != '[' || !(pair || wrapped) {
					return errBadElement
				}
				if stack[depth-1] == arr {
					counts[depth-1]++
				}
			}
			kind := byte(arr)
			if c == '{' {
				kind = obj
			}
			stack[depth], counts[depth] = kind, 0
			depth++
			afterColon = false
		case ']', '}':
			if depth == 0 {
				return errBadElement
			}
			depth--
			if stack[depth] == arr && depth == 1 && stack[0] == arr && counts[depth] != 2 {
				return errBadElement // an element of the top-level array that is not a pair
			}
			afterColon = false
		default:
			j := i
			for j < len(b) && !strings.ContainsRune(" \t\r\n,:]}", rune(b[j])) {
				j++
			}
			word := b[i:j]
			i = j - 1
			if string(word) == "null" {
				return errNullElement
			}
			if !(shape == zsetShape && afterColon && depth == 1 && stack[0] == obj && looksNumeric(word)) {
				return errBadElement
			}
			afterColon = false
		}
	}
	return nil
}

// collectionShape is which of the persisted collections a payload is.
type collectionShape int

const (
	listShape collectionShape = iota // a list or a set: ["a",...] or {"b64":["YQ==",...]}
	hashShape                        // {"f":"v",...} or [["Zg==","dg=="],...]
	zsetShape                        // {"m":1.5,...} or [["bQ==","1.5"],...]
)

// looksNumeric reports whether w is made only of the characters of a JSON number.
func looksNumeric(w []byte) bool {
	for _, c := range w {
		if (c < '0' || c > '9') && c != '-' && c != '+' && c != '.' && c != 'e' && c != 'E' {
			return false
		}
	}
	return len(w) > 0
}

func decodeHash(b []byte) (map[string]string, error) {
	if isJSONNull(b) {
		return nil, errNullPayload
	}
	if err := checkCollectionShape(b, hashShape); err != nil {
		return nil, err
	}
	if bytes.HasPrefix(bytes.TrimSpace(b), []byte("[")) {
		var pairs [][2]string
		if err := json.Unmarshal(b, &pairs); err != nil {
			return nil, err
		}
		h := make(map[string]string, len(pairs))
		for _, p := range pairs {
			f, err := unb64(p[0])
			if err != nil {
				return nil, err
			}
			v, err := unb64(p[1])
			if err != nil {
				return nil, err
			}
			h[f] = v
		}
		return h, nil
	}
	h := make(map[string]string)
	if err := json.Unmarshal(b, &h); err != nil {
		return nil, err
	}
	return h, nil
}

func decodeStrings(b []byte) ([]string, error) {
	if isJSONNull(b) {
		return nil, errNullPayload
	}
	if err := checkCollectionShape(b, listShape); err != nil {
		return nil, err
	}
	if bytes.HasPrefix(bytes.TrimSpace(b), []byte("{")) {
		var wrapped struct {
			B64 []string `json:"b64"`
		}
		if err := json.Unmarshal(b, &wrapped); err != nil {
			return nil, err
		}
		out := make([]string, len(wrapped.B64))
		for i, e := range wrapped.B64 {
			d, err := unb64(e)
			if err != nil {
				return nil, err
			}
			out[i] = d
		}
		return out, nil
	}
	out := []string{}
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func decodeZSet(b []byte) (map[string]float64, error) {
	if isJSONNull(b) {
		return nil, errNullPayload
	}
	if err := checkCollectionShape(b, zsetShape); err != nil {
		return nil, err
	}
	if bytes.HasPrefix(bytes.TrimSpace(b), []byte("[")) {
		var pairs [][2]string
		if err := json.Unmarshal(b, &pairs); err != nil {
			return nil, err
		}
		z := make(map[string]float64, len(pairs))
		for _, p := range pairs {
			m, err := unb64(p[0])
			if err != nil {
				return nil, err
			}
			score, err := strconv.ParseFloat(p[1], 64)
			if err != nil {
				return nil, err
			}
			if math.IsNaN(score) {
				return nil, errors.New("persisted score is NaN")
			}
			z[m] = score
		}
		return z, nil
	}
	z := make(map[string]float64)
	if err := json.Unmarshal(b, &z); err != nil {
		return nil, err
	}
	return z, nil
}

// staleKeys returns store's currently-orphaned persisted key names as a
// plain slice, so a caller can hand them to persistSnapshot without that
// function ever needing to see *Datastore itself.
func staleKeys(store *Datastore) []string {
	orphaned := make([]string, 0, len(store.stale))
	for k := range store.stale {
		orphaned = append(orphaned, k)
	}
	return orphaned
}

// persistSnapshot does the actual disk I/O for entries/orphaned: no access
// to *Datastore, so unlike saveToDisk this is safe to call from any
// goroutine, including one running well after the store that produced these
// values has moved on. When a key was deleted or changed type since the last
// save, its now-unoccupied prefixed name must be removed — BatchInsert only
// upserts, so an orphaned prefixed key would otherwise linger on disk forever
// and come back as a resurrected value (or a collision) on the next restart.
//
// The two are applied together (kryptonkv's ApplyBatch), as one transaction when
// they fit in one — an incremental save nearly always does — and otherwise staged
// and committed by one small transaction (see Storage.applyStaged), so that a crash
// part-way leaves the database as it was or as the save made it, and loadFromDisk,
// which recovers first, never reads a mix: neither a value that moved (RENAME, a
// type change) with no name, nor the keys of one MULTI from different saves.
// It used to delete first, and a crash between the
// two phases lost the value for good; then to insert first, which fixed that
// and left the mix. Then the database is fsynced: user databases are not synced on every
// write, and a save that returns OK has to mean the data is on disk, for a power
// cut and for a block-level snapshot taken straight after.
//
// A value too large for the database to hold (kryptonkv.MaxValueBytes; a list, set,
// hash or sorted set of tens of millions of members encodes past it) is set aside
// first. Left in, it made the whole batch fail, so that nothing else was saved
// either, ever again, and the shutdown save was lost with the rest.
// Everything else is written and synced, and the call then returns
// an *oversizedValuesError: those values are not on disk, and a save must not
// report that they are. entries is modified: the set-aside values are removed.
func persistSnapshot(dbName string, entries map[string][]byte, orphaned []string) error {
	storage, err := kryptonkv.GetStorageObject(dbName)
	if err != nil {
		return err
	}
	defer storage.Close()

	tooLarge, tooLong := takeOversized(entries)
	orphaned = withoutLongKeys(orphaned) // never stored, and a key the database refuses fails the batch it is in

	if err := storage.ApplyBatch(entries, orphaned); err != nil {
		return err
	}
	if err := storage.Sync(); err != nil {
		return err
	}
	if len(tooLarge) > 0 || len(tooLong) > 0 {
		return reportOversized(dbName, tooLarge, tooLong)
	}
	return nil
}

// maxPersistValueBytes is the largest value persistSnapshot hands to the
// database. A var so tests can shrink it.
var maxPersistValueBytes = kryptonkv.MaxValueBytes

// maxReclaimFilesPerSave bounds how many value-log files one background save
// rewrites afterwards. A file can be up to a gigabyte, and saves come at least
// --save-interval apart, so this is enough to keep pace with what they write.
const maxReclaimFilesPerSave = 2

// backgroundSaves counts the goroutines startBgSave has running: each writes a
// save and then, after reporting it, reclaims value-log space. The second part is
// after the result is out, so nothing that waits on the result (a SAVE, the final
// save, a test) waits on it, and it reopens the database through the pool: at
// shutdown that could race the pool's close, and in the tests it ran into the
// removal of the directory, which then failed with "directory not empty".
// waitForBackgroundSaves joins them.
var backgroundSaves sync.WaitGroup

// waitForBackgroundSaves waits up to timeout for every background save, and the
// reclaim after it, to finish, reporting whether they did.
func waitForBackgroundSaves(timeout time.Duration) bool {
	done := make(chan struct{})
	go func() {
		backgroundSaves.Wait()
		close(done)
	}()
	select {
	case <-done:
		return true
	case <-time.After(timeout):
		return false
	}
}

// reclaimAfterSave is what a background save does once it has reported its
// result. A var so tests can watch it.
var reclaimAfterSave = reclaimValueLog

// reclaimValueLog gives the disk back the space of values the saves have since
// overwritten (kryptonkv's Storage.ReclaimValueLog says what that does and does
// not reach). Failing to is not a failed save: it is logged and nothing else.
func reclaimValueLog(dbName string) {
	storage, err := kryptonkv.GetStorageObject(dbName)
	if err != nil {
		return // GetStorageObject has said why, unless the system is shutting down
	}
	defer storage.Close()
	n, err := storage.ReclaimValueLog(maxReclaimFilesPerSave)
	if err != nil {
		log.Printf("cache store: reclaiming disk space in %q failed: %v", dbName, err)
		return
	}
	if n > 0 {
		log.Printf("cache store: reclaimed disk space in %q by rewriting %d value-log file(s)", dbName, n)
	}
}

// oversizedValuesError reports a save that wrote everything except values larger
// than a database can store, and entries whose key is longer than it can store. The
// names are in the log, not in the error: it is sent to whoever ran SAVE.
type oversizedValuesError struct {
	count    int
	limit    int
	keys     int // entries whose key is longer than keyLimit
	keyLimit int
}

func (e *oversizedValuesError) Error() string {
	var parts []string
	if e.count > 0 {
		parts = append(parts, fmt.Sprintf("%d value(s) larger than %d bytes", e.count, e.limit))
	}
	if e.keys > 0 {
		parts = append(parts, fmt.Sprintf("%d entr(ies) with a key longer than %d bytes", e.keys, e.keyLimit))
	}
	return strings.Join(parts, " and ") + " were not saved; the rest was"
}

// takeOversized removes from entries every value a database cannot store, and every
// entry whose key it cannot, and returns their (prefixed) names in order, the first
// kind and then the second. No key this long gets into the store (maxKeyLen is checked
// on every command and on a replication snapshot's load: a primary that accepts longer
// ones than this build does once sent one, and left in, it failed the whole batch, and
// nothing was saved again), so this is for one that got in some
// way that does not exist yet: the save goes on round it.
func takeOversized(entries map[string][]byte) (tooLarge, tooLong []string) {
	limit := maxPersistValueBytes()
	keyLimit := kryptonkv.MaxKeyBytes()
	for name, val := range entries {
		switch {
		case len(name) > keyLimit:
			tooLong = append(tooLong, name)
		case len(val) > limit:
			tooLarge = append(tooLarge, name)
		}
	}
	sort.Strings(tooLarge)
	sort.Strings(tooLong)
	for _, name := range tooLarge {
		delete(entries, name)
	}
	for _, name := range tooLong {
		delete(entries, name)
	}
	return tooLarge, tooLong
}

// withoutLongKeys is names without those a database cannot store a key of. Deleting one
// is no use (it was never stored) and the database refuses the key, and with it the batch.
func withoutLongKeys(names []string) []string {
	keyLimit := kryptonkv.MaxKeyBytes()
	for i, n := range names {
		if len(n) > keyLimit { // the common case is that none is: no copy then
			kept := append([]string(nil), names[:i]...)
			for _, n := range names[i+1:] {
				if len(n) <= keyLimit {
					kept = append(kept, n)
				}
			}
			return kept
		}
	}
	return names
}

// maxLoggedOversized bounds the names one save logs.
const maxLoggedOversized = 10

// reportOversized logs what a save had to leave out, and builds the error that says so.
// It says what the operator can do about it too: nothing on disk was touched for these
// names, so what was saved of them earlier is still there and will come back, stale,
// after a restart.
func reportOversized(dbName string, tooLarge, tooLong []string) error {
	quote := func(names []string) string {
		shown := names
		if len(shown) > maxLoggedOversized {
			shown = shown[:maxLoggedOversized]
		}
		quoted := make([]string, len(shown))
		for i, n := range shown {
			quoted[i] = strconv.Quote(truncate(n))
		}
		more := ""
		if len(names) > len(shown) {
			more = fmt.Sprintf(" and %d more", len(names)-len(shown))
		}
		return strings.Join(quoted, ", ") + more
	}
	if len(tooLarge) > 0 {
		log.Printf("cache store: NOT SAVED to %q: %d value(s) are larger than the %d bytes a database can store: %s. Everything else was saved. What was saved of them before, if anything, is left as it was and will be restored (stale) on restart. Split them into smaller keys; they are tried again when they next change",
			dbName, len(tooLarge), maxPersistValueBytes(), quote(tooLarge))
	}
	if len(tooLong) > 0 {
		log.Printf("cache store: NOT SAVED to %q: %d entr(ies) have a key (with its 2-byte type prefix) longer than the %d bytes a database can store: %s. Everything else was saved. They are held in memory only, and are gone after a restart. No command or snapshot load admits a key this long, so this is a bug: report it",
			dbName, len(tooLong), kryptonkv.MaxKeyBytes(), quote(tooLong))
	}
	return &oversizedValuesError{count: len(tooLarge), limit: maxPersistValueBytes(), keys: len(tooLong), keyLimit: kryptonkv.MaxKeyBytes()}
}

// saveToDisk is persistSnapshot's synchronous wrapper for the SAVE path: it
// computes entries/orphaned from store, clears store.stale up front (mirrors
// what stateProcessor's BGSAVE/AUTOSAVE branch does for the async path), and
// restores it on any failure so an orphaned key that never actually got
// removed is retried on the next save rather than silently dropped —
// RemoveEntries isn't atomic, and deletes are idempotent, so re-sending the
// whole set is always harmless.
//
// The exception is an *oversizedValuesError: everything else was written, so
// there is nothing to restore, and putting the oversized keys back would only
// have the next incremental save copy and encode them again, to the same end.
// They are tried again when they next change, and by every full save (this one
// included) until then, which is why the error is still returned.
func saveToDisk(dbName string, store *Datastore) error {
	entries := snapshot(store)
	orphaned := staleKeys(store)
	store.clearStale()
	changed := store.takeChanged() // everything is being written, so nothing is left to do incrementally
	if err := persistSnapshot(dbName, entries, orphaned); err != nil {
		var tooLarge *oversizedValuesError
		if errors.As(err, &tooLarge) {
			return err
		}
		for _, k := range orphaned {
			store.markStale(k)
		}
		store.restoreChanged(changed)
		return err
	}
	return nil
}

// runPeriodicSave sends an internal "AUTOSAVE" pseudo-command every interval
// — like a client BGSAVE, it never blocks stateProcessor on disk I/O, but it
// stays threshold-gated by --save-min-changes like the SAVE it replaces.
// stateProcessor decides whether enough has changed to actually write to
// disk, so idle ticks are cheap no-ops; the send itself is fire-and-forget
// (nil Resp).
func runPeriodicSave(interval time.Duration, cmdChannel chan<- CkvCommand) {
	if interval <= 0 {
		return // time.NewTicker would panic; main treats 0 as "off"
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for range ticker.C {
		cmdChannel <- CkvCommand{Op: "AUTOSAVE"}
	}
}

// runActiveExpire sends an internal "EXPIRECYCLE" pseudo-command every
// interval, mirroring runPeriodicSave. Passive (access-time) expiration alone
// would leave a TTL'd key nobody ever touches again sitting in memory (and
// re-persisted on every save) forever.
func runActiveExpire(interval time.Duration, cmdChannel chan<- CkvCommand) {
	if interval <= 0 {
		return
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for range ticker.C {
		cmdChannel <- CkvCommand{Op: "EXPIRECYCLE"}
	}
}

// loadPersistedStore is loadFromDisk with the --on-load-failure policy applied to
// an error. The database exists by now (main creates it first), so an error is a
// real failure, not an empty first run: a database whose key is not in the
// keyring, or a read that failed part-way.
//
// By default the error is returned and the server does not start. It used to log
// it and start with an empty cache, which for a failure that lasts means clients
// are told +OK for writes that are not kept, and for one that does not means a
// later restart brings back the old data mixed with whatever was written since,
// since saves go into the same database. "empty" is for an operator who has decided
// an empty cache is better than none.
func loadPersistedStore(dbName, onCollision, onLoadFailure string) (*Datastore, error) {
	store, err := loadFromDisk(dbName, onCollision)
	if err == nil {
		return store, nil
	}
	if onLoadFailure != loadFailureEmpty {
		return nil, fmt.Errorf("loading the persisted cache store %q: %w", dbName, err)
	}
	log.Printf("WARNING: failed to load the persisted cache store %q (%v); starting EMPTY because of --on-load-failure=empty. Saves go to the same database, so whatever it still holds will be mixed with what is written from here on, and come back together after a restart", dbName, err)
	return NewDatastore(), nil
}

// warnIfLoadedOverBudget says so, and reports it, when what was loaded from disk is more than
// --maxmemory allows. The load does not apply the limit: the data was written by this server
// under it (and the gRPC API cannot write into the database, R16-3), so it is over only when the
// limit was lowered since, or the data directory came from somewhere else. It is loaded whole,
// since refusing to start over a lowered limit would be a worse surprise than serving it: with
// noeviction, writes that grow it are refused until it is under the limit again; with an
// eviction policy the next write that grows it evicts down to the limit.
func warnIfLoadedOverBudget(store *Datastore) bool {
	if store.maxMemory <= 0 || store.memUsed <= store.maxMemory {
		return false
	}
	log.Printf("WARNING: the persisted cache store holds about %d bytes, over --maxmemory %d: it was loaded whole. With --maxmemory-policy noeviction, writes that grow it are refused until it is under the limit; with an eviction policy the next write that grows it evicts down to the limit. Raise --maxmemory, or delete keys, to bring it under.",
		store.memUsed, store.maxMemory)
	return true
}

// collisionFatalf ends the process when --on-key-collision=fail meets a collision. A
// variable so a test can stand in for the exit.
var collisionFatalf = log.Fatalf

// loadFromDisk reconstructs a *Datastore from whatever was last persisted to
// the named kryptonkv database, reversing the prefixing done by snapshot and
// resolving any cross-type collisions left over from before unification per
// onCollision (collisionPolicyWarn or collisionPolicyFail).
//
// warn logs one line per collision, purges the losing prefixed keys from
// disk while the load handle is still open (so the same warning doesn't fire
// again on the next restart), and boots with the winners. fail logs the same
// lines and calls log.Fatalf without touching disk (not even to set damaged
// payloads aside), leaving the database byte-identical for inspection.
func loadFromDisk(dbName string, onCollision string) (*Datastore, error) {
	storage, err := kryptonkv.GetStorageObject(dbName)
	if err != nil {
		return nil, err
	}
	defer storage.Close()

	// A save too big for one transaction is staged and then rolled forward, and a process that
	// stopped part-way through leaves it for this: finished if it had been committed, dropped if
	// not, so that what is read below is one save and never a mix of two.
	if err := storage.RecoverStaged(); err != nil {
		return nil, fmt.Errorf("finishing a save that was cut short: %w", err)
	}

	all, unreadableKeys, err := storage.AllReadable()
	if err != nil {
		return nil, err
	}

	res := reconcileUnreadableCtx(context.Background(), all, unreadableKeys)
	store, losers, skipped, orphanedExpiry := res.store, res.losers, res.skipped, res.orphanedExpiry
	for _, key := range skipped {
		log.Printf("cache store: skipping unparseable or unknown-prefix persisted key %q", key)
	}
	if len(res.tooLong) > 0 {
		log.Printf("WARNING: %d persisted entr(ies) have a key longer than the %d bytes this build accepts and are not loaded (first: %s)", len(res.tooLong), maxKeyLen, quoteNames(res.tooLong))
	}
	if len(unreadableKeys) > 0 {
		// Not set aside like a damaged payload: there are no bytes to move, the database gave none. They
		// stay on disk where they are, which is also why this is said at every start until they are gone.
		log.Printf("WARNING: %d persisted value(s) could not be read from the database (a value-log entry that is cut off or fails its checksum) and are not loaded, so those keys are missing from the cache; they and their TTLs are left on disk. Counted in INFO as rdb_unreadable_entries. First: %s",
			len(unreadableKeys), quoteNames(unreadableKeys))
	}
	if len(res.ttlHeld) > 0 {
		log.Printf("WARNING: %d persisted value(s) are not loaded because the TTL stored with them is damaged or was written by a newer version of kryptonkv than this build; loaded they would never expire. A value whose TTL was damaged is moved aside under the %q prefix with its TTL entry (put both back by hand if the TTL is known); one whose TTL is from a newer version is left untouched on disk. First: %s",
			len(res.ttlHeld), quarantinePrefix, quoteNames(res.ttlHeld))
	}
	if len(res.tooNew) > 0 {
		log.Printf("WARNING: %d persisted value(s) were written by a newer version of kryptonkv than this build and are not loaded, so those keys are missing from the cache; they are left untouched on disk. Run the newer build to bring them back. First: %s",
			len(res.tooNew), quoteNames(res.tooNew))
	}

	if len(losers) > 0 {
		for _, line := range describeCollisions(store, all, losers) {
			log.Println(line)
		}
		if onCollision == collisionPolicyFail {
			collisionFatalf("cache store: refusing to start with --on-key-collision=fail; resolve the collisions above and restart")
		}
	}
	// Quarantine and purge come only after the policy check above, so a refusal has
	// written nothing: the database is byte-identical for inspection, as the flag
	// documents. They used to run first.
	store.quarantinedEntries = res.quarantined + quarantineDamaged(storage, all, res.damaged)
	store.unreadableEntries = len(unreadableKeys)
	for _, key := range unreadableKeys {
		if len(key) > len(stringPrefix) {
			switch key[:len(stringPrefix)] {
			case stringPrefix, hashPrefix, setPrefix, listPrefix, zsetPrefix:
				if store.unreadableValues == nil {
					store.unreadableValues = make(map[string][]string)
				}
				name := key[len(stringPrefix):]
				store.unreadableValues[name] = append(store.unreadableValues[name], key)
			}
		}
	}
	for _, loser := range losers {
		if err := storage.RemoveEntry(loser); err != nil {
			log.Printf("cache store: failed to purge colliding key %q: %v", loser, err)
		}
	}

	// Orphaned expiry entries destroy nothing but an already-meaningless
	// timestamp for a key that's already gone — always safe to purge, unlike
	// a type-precedence loser, so this isn't gated behind --on-key-collision.
	// The same goes for an empty collection, which reconcile drops (and lists
	// here) because no key may hold one.
	if len(orphanedExpiry) > 0 {
		if err := storage.RemoveEntries(orphanedExpiry); err != nil {
			log.Printf("cache store: failed to purge orphaned expiry entries: %v", err)
		}
	}

	return store, nil
}

// quarantineDamaged moves each payload that could not be read to the "q:"
// namespace, under its own key after the prefix, and returns how many it moved.
// Skipped and left in place it was logged at every start forever, held its space,
// and could not be told from anything else about the database; deleted it would be
// gone for good, on the word of a parser. Moved, nothing is lost and the entry stops
// being tried: its bytes are there to be looked at or put back by hand. A name too
// long to carry the extra prefix is left where it is.
func quarantineDamaged(storage *kryptonkv.Storage, all map[string][]byte, damaged []string) int {
	moved := 0
	var movedNames []string
	for _, key := range damaged {
		err := storage.ApplyBatch(map[string][]byte{quarantinePrefix + key: all[key]}, []string{key})
		if err != nil {
			log.Printf("cache store: could not quarantine the damaged persisted entry %q: %v; it is left where it is", key, err)
			continue
		}
		moved++
		movedNames = append(movedNames, key)
	}
	if moved > 0 {
		log.Printf("WARNING: %d persisted entr(ies) could not be read (damaged) and were moved aside under the %q prefix, so those keys are missing from the cache; their bytes are kept. First: %s",
			moved, quarantinePrefix, quoteNames(movedNames))
	}
	return moved
}

// quoteNames lists up to maxLoggedOversized names, quoted and cut to a readable length.
func quoteNames(names []string) string {
	shown := names
	if len(shown) > maxLoggedOversized {
		shown = shown[:maxLoggedOversized]
	}
	quoted := make([]string, len(shown))
	for i, n := range shown {
		quoted[i] = strconv.Quote(truncate(n))
	}
	more := ""
	if len(names) > len(shown) {
		more = fmt.Sprintf(" and %d more", len(names)-len(shown))
	}
	return strings.Join(quoted, ", ") + more
}

// describeCollisions renders one log line per colliding logical key, naming
// the winning kind and every dropped kind with its persisted payload size.
// Pure (no I/O, no logging) so the collision policy's messaging is testable
// without a database.
func describeCollisions(store *Datastore, all map[string][]byte, losers []string) []string {
	byName := make(map[string][]string)
	for _, loser := range losers {
		name := loser[2:] // every prefix (s:/h:/z:) is exactly 2 bytes
		byName[name] = append(byName[name], loser)
	}

	names := make([]string, 0, len(byName))
	for name := range byName {
		names = append(names, name)
	}
	sort.Strings(names)

	lines := make([]string, 0, len(names))
	for _, name := range names {
		dropped := make([]string, 0, len(byName[name]))
		for _, loser := range byName[name] {
			kind := typeFromPrefix(loser[:2])
			dropped = append(dropped, fmt.Sprintf("%s (%d bytes)", kind, len(all[loser])))
		}
		lines = append(lines, fmt.Sprintf("cache store: key collision on %q: keeping %s, dropping %s",
			name, store.keys[name].kind, strings.Join(dropped, ", ")))
	}
	return lines
}

// reconcileResult is what reconcileDetailed makes of the persisted entries.
type reconcileResult struct {
	store          *Datastore
	losers         []string
	skipped        []string // every entry that was not loaded for want of being understood, damaged or not
	orphanedExpiry []string
	// damaged is the entries among skipped that are of a kind this build knows and
	// cannot be read: moved to quarantine by loadFromDisk. tooNew are payloads of a
	// newer format, which are left exactly as they are. quarantined counts what is
	// under "q:" already.
	damaged     []string
	tooNew      []string
	quarantined int
	// ttlHeld is the values that were read fine and are not loaded because the "e:" entry
	// of the same name is damaged or newer than this build: loaded, they would be keys
	// with no TTL, an expired session served forever. They are
	// also in damaged (moved to "q:" beside their TTL) or in tooNew (left as they are),
	// by what is wrong with the TTL.
	ttlHeld []string
	// cancelled is set when the context given to reconcileDetailedCtx ended before every
	// entry was looked at: the other fields are then partial and must not be used.
	cancelled bool
	// tooLong is the entries left out because the name after the type prefix is longer than maxKeyLen:
	// a key no client may create and no save could write.
	tooLong []string
}

// reconcileDetailed is reconcile with the reason an entry was left out kept.
func reconcileDetailed(entries map[string][]byte) reconcileResult {
	return reconcileDetailedCtx(context.Background(), entries)
}

// reconcileCancelCheckEvery is how many entries reconcileDetailedCtx goes through between looks
// at its context: decoding runs at about 10 MiB of snapshot a second, so a check every few
// thousand entries is a few milliseconds' notice and no measurable cost.
const reconcileCancelCheckEvery = 1 << 12

// reconcileDetailedCtx is reconcileDetailed that gives up, returning a result with cancelled
// set, when ctx ends: a replica loading a snapshot it no longer wants (REPLICAOF NO ONE) used
// to be waited for through the whole of it.
func reconcileDetailedCtx(ctx context.Context, entries map[string][]byte) (res reconcileResult) {
	return reconcileUnreadableCtx(ctx, entries, nil)
}

// reconcileUnreadableCtx is reconcileDetailedCtx for a load from disk, which also knows the keys of
// values the database could not read (Storage.AllReadable). They are not entries, but their names are
// unreadable ones: the "e:" entry of such a name is the TTL of a value that is still on disk, not an
// orphan to purge (an orphan is purged, and the TTL of a large hash lost with its value log was).
func reconcileUnreadableCtx(ctx context.Context, entries map[string][]byte, unreadableKeys []string) (res reconcileResult) {
	store := NewDatastore()
	var losers, skipped, orphanedExpiry []string
	defer func() {
		res.store, res.losers, res.skipped, res.orphanedExpiry = store, losers, skipped, orphanedExpiry
		sort.Strings(res.damaged)
		sort.Strings(res.tooNew)
		sort.Strings(res.tooLong)
		sort.Strings(res.ttlHeld)
	}()

	// decode opens key's payload and hands its body to f, and files the entry
	// under skipped (and damaged or tooNew) if either fails.
	// unreadable is the names of the values that were not loaded for that: their e:
	// entry is not an orphan, it is the TTL of a value that is still there.
	unreadable := make(map[string]struct{})
	for _, key := range unreadableKeys {
		if len(key) > len(stringPrefix) {
			switch key[:len(stringPrefix)] {
			case stringPrefix, hashPrefix, setPrefix, listPrefix, zsetPrefix:
				unreadable[key[len(stringPrefix):]] = struct{}{} // every value prefix is two bytes
			}
		}
	}
	decode := func(key string, val []byte, f func(body []byte) error) bool {
		open := openPayload
		if strings.HasPrefix(key, stringPrefix) {
			open = openString // a string is any bytes: see openString
		}
		body, err := open(val)
		if err == nil {
			err = f(body)
		}
		if err == nil {
			return true
		}
		skipped = append(skipped, key)
		unreadable[key[len(hashPrefix):]] = struct{}{} // every value prefix is two bytes
		if errors.Is(err, errPayloadTooNew) {
			res.tooNew = append(res.tooNew, key)
		} else {
			res.damaged = append(res.damaged, key)
		}
		return false
	}

	type candidate struct {
		kind valueType
		v    *value
	}
	candidatesByName := make(map[string][]candidate)
	expireByName := make(map[string]int64)
	// badTTL is the names whose "e:" entry cannot be used: true when it is from a newer
	// build, false when it is damaged.
	badTTL := make(map[string]bool)
	// An empty hash, set, list or sorted set is not a value a running store ever
	// holds: removing the last member removes the key. One that turns up in a
	// snapshot (written by something else, or damaged) would be loaded as a key
	// every command assumes is never empty — LPOP and SPOP index into it and
	// panic — so it is dropped here and reported with the other entries that
	// are safe to purge.
	var empties []string

	seen := 0
	for key, val := range entries {
		if seen++; seen%reconcileCancelCheckEvery == 0 && ctx.Err() != nil {
			res.cancelled = true
			return
		}
		// A key the store would not take from a client (maxKeyLen) does not come in this way either: from a
		// primary that accepts longer ones, it was held, could never be saved, and with it every save failed.
		// A name on disk cannot be this long (the database refuses it), so this is for a snapshot.
		if len(key) > len(stringPrefix)+maxKeyLen && !strings.HasPrefix(key, quarantinePrefix) {
			res.tooLong = append(res.tooLong, key)
			continue
		}
		switch {
		case strings.HasPrefix(key, stringPrefix):
			name := key[len(stringPrefix):]
			var str string
			if !decode(key, val, func(b []byte) error { str = string(b); return nil }) {
				continue
			}
			candidatesByName[name] = append(candidatesByName[name], candidate{
				kind: typeString,
				v:    &value{kind: typeString, str: str},
			})
		case strings.HasPrefix(key, hashPrefix):
			name := key[len(hashPrefix):]
			var fields map[string]string
			if !decode(key, val, func(b []byte) (err error) { fields, err = decodeHash(b); return }) {
				continue
			}
			if len(fields) == 0 {
				empties = append(empties, key)
				continue
			}
			candidatesByName[name] = append(candidatesByName[name], candidate{
				kind: typeHash,
				v:    &value{kind: typeHash, hash: fields},
			})
		case strings.HasPrefix(key, setPrefix):
			name := key[len(setPrefix):]
			var names []string
			if !decode(key, val, func(b []byte) (err error) { names, err = decodeStrings(b); return }) {
				continue
			}
			if len(names) == 0 {
				empties = append(empties, key)
				continue
			}
			members := make(map[string]struct{}, len(names))
			for _, member := range names {
				members[member] = struct{}{}
			}
			candidatesByName[name] = append(candidatesByName[name], candidate{
				kind: typeSet,
				v:    &value{kind: typeSet, set: members},
			})
		case strings.HasPrefix(key, listPrefix):
			name := key[len(listPrefix):]
			var items []string
			if !decode(key, val, func(b []byte) (err error) { items, err = decodeStrings(b); return }) {
				continue
			}
			if len(items) == 0 {
				empties = append(empties, key)
				continue
			}
			candidatesByName[name] = append(candidatesByName[name], candidate{
				kind: typeList,
				v:    &value{kind: typeList, list: items},
			})
		case strings.HasPrefix(key, zsetPrefix):
			name := key[len(zsetPrefix):]
			var members map[string]float64
			if !decode(key, val, func(b []byte) (err error) { members, err = decodeZSet(b); return }) {
				continue
			}
			if len(members) == 0 {
				empties = append(empties, key)
				continue
			}
			candidatesByName[name] = append(candidatesByName[name], candidate{
				kind: typeZSet,
				v:    &value{kind: typeZSet, zset: members},
			})
		case strings.HasPrefix(key, expirePrefix):
			name := key[len(expirePrefix):]
			// Not decode: that marks the value of this name unreadable, and here it is the
			// TTL that is, not the value.
			body, err := openPayload(val)
			var ms int64
			if err == nil {
				ms, err = strconv.ParseInt(string(body), 10, 64)
			}
			if err != nil {
				skipped = append(skipped, key)
				if errors.Is(err, errPayloadTooNew) {
					res.tooNew = append(res.tooNew, key)
				} else {
					res.damaged = append(res.damaged, key)
				}
				badTTL[name] = errors.Is(err, errPayloadTooNew)
				continue
			}
			expireByName[name] = ms
		case strings.HasPrefix(key, quarantinePrefix):
			res.quarantined++
			// q:<prefix><name>: set aside by an earlier start, for someone to put back, and
			// its TTL goes back with it.
			// A set-aside TTL ("q:e:foo", one that did not parse) is not a value: counting it as
			// one kept the TTL of the next "foo" for ever instead of purging it, an entry
			// left on disk per name.
			if len(key) > len(quarantinePrefix)+2 && !strings.HasPrefix(key[len(quarantinePrefix):], expirePrefix) {
				unreadable[key[len(quarantinePrefix)+2:]] = struct{}{}
			}
		default:
			skipped = append(skipped, key)
		}
	}

	// A value whose TTL cannot be read is not loaded: with no TTL it would be a permanent
	// key, and a session or token that should have expired would be served for good. It is
	// handled as a value that cannot be read: set aside under "q:" with its TTL when the
	// TTL is damaged (put both back by hand once the TTL is known), left untouched when
	// it is from a newer build (which reads it). The name's own TTL entry is in
	// damaged or tooNew already.
	// Whether or not a value is held, the TTL entry stays where it is (or, damaged, may fail
	// to be moved), so the first value made under the name has to drop it, or the next
	// load would attach it to that value and hold that back (see Datastore.keptTTL).
	for name, tooNew := range badTTL {
		if store.keptTTL == nil {
			store.keptTTL = make(map[string]struct{})
		}
		store.keptTTL[name] = struct{}{}
		for _, c := range candidatesByName[name] {
			key := c.kind.prefix() + name
			skipped = append(skipped, key)
			res.ttlHeld = append(res.ttlHeld, key)
			if store.unreadableValues == nil {
				store.unreadableValues = make(map[string][]string)
			}
			store.unreadableValues[name] = append(store.unreadableValues[name], key)
			if tooNew {
				res.tooNew = append(res.tooNew, key)
			} else {
				res.damaged = append(res.damaged, key)
			}
		}
		delete(candidatesByName, name)
	}

	for name, candidates := range candidatesByName {
		best := candidates[0]
		for _, c := range candidates[1:] {
			// Lower valueType value is higher precedence: string(0) > hash(1) > set(2).
			if c.kind < best.kind {
				best = c
			}
		}
		store.keys[name] = best.v
		for _, c := range candidates {
			if c.kind != best.kind {
				losers = append(losers, c.kind.prefix()+name)
			}
		}
	}

	for name, ms := range expireByName {
		if v, ok := store.keys[name]; ok {
			v.expireAt = ms
		} else if _, ok := unreadable[name]; !ok {
			orphanedExpiry = append(orphanedExpiry, expirePrefix+name)
		} else {
			if store.keptTTL == nil {
				store.keptTTL = make(map[string]struct{})
			}
			store.keptTTL[name] = struct{}{} // see Datastore.keptTTL
		}
		// else: the value is damaged, or written by a newer build, and left where it
		// is (or set aside to be put back); purging its TTL, on the word of a build that
		// cannot read the value, made the key permanent once it could be read.
	}

	orphanedExpiry = append(orphanedExpiry, empties...)
	store.rebuildVolatile()
	sort.Strings(losers)
	sort.Strings(skipped)
	sort.Strings(orphanedExpiry)
	return res
}
