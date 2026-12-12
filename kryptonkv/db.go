package kryptonkv

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/dgraph-io/badger/v4"
)

var (
	StorePath = "./store/"
	KeyPath   = "./.private"
)

const (
	keyLength    = 32
	fileKey      = 8
	fileIdLength = 16
	service      = "fxstorage"
)

// Startup is Start for callers that have nothing to unwind: it terminates the
// process (log.Fatal) if initialization fails, which skips every deferred
// function in the caller, Shutdown included.
//
// Deprecated: use Start, which returns the error and leaves the decision (and
// the shutdown) to the caller.
func Startup() {
	if err := Start(); err != nil {
		log.Fatal(err)
	}
}

// Start initializes the storage system. On first run (StorePath does not yet
// exist) it creates the store directory and initializes the keyring and meta
// databases; otherwise it opens the existing ones. It then validates the
// configuration and records a startup event. Start must be called before any
// other operation.
//
// An error means the storage system did not come up. Nothing is terminated:
// the caller decides what to do, and may call Shutdown to release whatever
// was opened before the failure.
func Start() error {
	ctx := context.Background()
	atomic.StoreInt32(&shutdownFlag, shutdownFlagDefault)

	// Initialize metrics collector first for startup monitoring
	collectorMu.Lock()
	metricsCollector = NewSimpleMetricsCollector()
	collectorMu.Unlock()
	startupStart := time.Now()

	log.Println("Starting krypton-v storage system...")
	_, err := os.Stat(StorePath)
	if err != nil && os.IsNotExist(err) {
		err = os.MkdirAll(StorePath, 0700)
		if err != nil {
			return fmt.Errorf("error creating store dir: %w", err)
		}

		globalStateMu.Lock()
		defer globalStateMu.Unlock()

		err = initKeyDb()
		if err != nil {
			return fmt.Errorf("error initializing keydb: %w", err)
		}
		err = initMetaDb()
		if err != nil {
			return fmt.Errorf("error initializing meta db: %w", err)
		}
	} else {
		globalStateMu.Lock()
		defer globalStateMu.Unlock()

		// A private key anyone else on the machine can read is not a secret.
		if err := checkKeyFilePermissions(KeyPath); err != nil {
			return err
		}

		// load up the key db
		err = openKeyDb()
		if err != nil {
			return fmt.Errorf("error opening keydb: %w", err)
		}
		// load up the saved metafile
		err = openMetaDb()
		if err != nil {
			return fmt.Errorf("error opening meta db: %w", err)
		}
	}

	// Perform comprehensive validation after initialization
	config := DefaultConfig()
	log.Println("Validating configuration and environment...")

	err = ValidateConfiguration(ctx, config, true) // strict=true for startup
	if err != nil {
		log.Printf("Validation warnings: %v\n", err)
	}

	// Bound the audit log from the start of every run, not only once enough
	// events have been written in this one.
	if n, err := pruneMetaEvents(maxMetaEvents); err != nil {
		log.Printf("Warning: pruning the audit log failed: %v", err)
	} else if n > 0 {
		log.Printf("Pruned %d old audit events (keeping %d)", n, maxMetaEvents)
	}

	// The count of databases starts from the catalog: it only counted the ones this
	// process created, and there is no way to delete one that would take it back down
	// (review round 8, L3).
	if names, err := ListDatabases(); err == nil {
		activeMetrics().dbCount.Store(int64(len(names)))
	}

	sweepOrphanDatabases()

	startupDuration := time.Since(startupStart)
	activeMetrics().RecordLatency(ctx, "startup_init", startupDuration)

	log.Printf("Startup complete in %v\n", startupDuration)
	// The system is up; failing to record that in the audit log does not undo it.
	if err = writeMetaEvent(EventTypeConfigChange, fmt.Sprintf("System started in %v", startupDuration)); err != nil {
		log.Printf("Warning: recording the startup event failed: %v", err)
	}
	return nil
}

// sweepOrphanDatabases deals with the directories a CreateDatabase that was killed part-way leaves in the
// store: it makes the directory first, then the keyring entry, then the catalog entry, and undoes them when
// it fails, but a kill undoes nothing. A retry succeeds (the name is free, the directory has a random
// suffix), so nothing was lost, but the directory, and its key, stayed for ever (review round 13, R13-N3).
//
// A directory of the store that holds a database and that no catalog entry names is an orphan. One that
// provably holds nothing, a database nothing was ever written to (no table, a value log that is only its
// header, a write-ahead log that is zero where entries begin), is removed, with the keyring entry it was
// made under if the catalog has none for that name. One that holds anything is left exactly as it is and
// reported: the catalog entry may have been lost, and the data in it is not this sweep's to decide about.
// Run once, at start-up, before anything is created.
func sweepOrphanDatabases() {
	if fxConfig == nil || fxConfig.StorePath == "" {
		return
	}
	root, err := filepath.Abs(fxConfig.StorePath)
	if err != nil {
		return
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return
	}
	names, err := ListDatabases()
	if err != nil {
		return // the catalog cannot be read: what it names is not known, so nothing is called an orphan
	}
	referenced := map[string]bool{}
	for _, name := range names {
		dbo, err := getMetaDbObject(strings.TrimPrefix(name, prefixMetaDb))
		if err != nil {
			return // as above
		}
		referenced[dbo.DbFile] = true
		referenced[filepath.Base(dbo.location())] = true
	}
	for _, e := range entries {
		dirName := e.Name()
		if !e.IsDir() || dirName == lockDb || metaDirRE.MatchString(dirName) || referenced[dirName] {
			continue
		}
		dir := filepath.Join(root, dirName)
		if _, err := os.Stat(filepath.Join(dir, "MANIFEST")); err != nil {
			continue // not a database of ours
		}
		if !emptyBadgerDir(dir) {
			log.Printf("WARNING: %s holds a database that no catalog entry names, and it is not empty: left as it is. If a catalog entry was lost, restoring it brings the database back", dir)
			continue
		}
		if err := os.RemoveAll(dir); err != nil {
			log.Printf("could not remove the empty orphan database directory %s: %v", dir, err)
			continue
		}
		log.Printf("Removed %s: an empty database that no catalog entry names (a CreateDatabase that did not finish)", dir)
		// Its name is the database's, then "-" and the random suffix.
		if cut := len(dirName) - fileIdLength - 1; cut > 0 && dirName[cut] == '-' {
			dbName := dirName[:cut]
			if !referencedName(names, dbName) {
				if err := deleteFromKeyring(prefixMetaDb + dbName); err != nil {
					log.Printf("could not remove the keyring entry of the orphan database %s: %v", dbName, err)
				}
			}
		}
	}
}

// referencedName reports whether the catalog lists dbName.
func referencedName(catalog []string, dbName string) bool {
	for _, n := range catalog {
		if strings.TrimPrefix(n, prefixMetaDb) == dbName {
			return true
		}
	}
	return false
}

// emptyBadgerDir reports whether dir holds a Badger database that nothing was ever written to, and only that.
// It is conservative: anything it does not recognise, a table, a value log longer than its header, a
// subdirectory, a file of a name it does not know, or a write-ahead log with bytes where entries begin, is
// "not empty".
func emptyBadgerDir(dir string) bool {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() {
			return false
		}
		info, err := e.Info()
		if err != nil {
			return false
		}
		switch ext := filepath.Ext(name); {
		case name == "MANIFEST" || name == "KEYREGISTRY" || name == "DISCARD" || name == "LOCK":
		case ext == ".vlog":
			if info.Size() > 1024 {
				return false
			}
		case ext == ".mem":
			f, err := os.Open(filepath.Join(dir, name))
			if err != nil {
				return false
			}
			head := make([]byte, 64<<10)
			n, _ := io.ReadFull(f, head)
			_ = f.Close()
			for _, b := range head[:n] {
				if b != 0 {
					return false
				}
			}
		default: // a table (.sst), or anything else
			return false
		}
	}
	return true
}

// loadMetaIdent returns the current meta identity snapshot, or a zero value if the
// meta DB has not been initialised yet. Lock-free (see H2).
func loadMetaIdent() metaIdent {
	if p := metaIdentPtr.Load(); p != nil {
		return *p
	}
	return metaIdent{}
}

// storeMetaIdent atomically publishes a new meta identity. Callers set the whole
// identity at once so readers never observe a mismatched path/key.
func storeMetaIdent(dir, file string, key []byte) {
	metaIdentPtr.Store(&metaIdent{path: dir, file: file, key: key})
}

// metaPathAndKey returns the full path and encryption key of the active meta DB.
// isSystemDbPath reports whether dbPath is the keyring or the meta database.
func isSystemDbPath(dbPath string) bool {
	if dbPath == "" {
		return false
	}
	if keyStorage.file != "" && dbPath == path.Join(keyStorage.path, keyStorage.file) {
		return true
	}
	metaPath, _ := metaPathAndKey()
	return dbPath == metaPath
}

func metaPathAndKey() (string, []byte) {
	id := loadMetaIdent()
	return path.Join(id.path, id.file), id.key
}

// DefaultConfig returns a Config populated from the current store paths and the
// active meta file. It is used for validation at startup and as a baseline for
// callers that have not persisted their own configuration.
func DefaultConfig() *Config {
	return &Config{
		StorePath:   StorePath,
		SecureNewDb: true,
		MetaStore:   StorePath,
		MetaFile:    loadMetaIdent().file,
	}
}

func writeMetaEntry(key string, value []byte) error {
	if metaStorage.rotatingKey.Load() {
		return errors.New(errDbRotating)
	}
	metaPath, metaKey := metaPathAndKey()
	pool := GetConnectionPool()
	db, err := pool.Get(metaPath, metaKey)
	if err != nil {
		return err
	}
	defer pool.Release(metaPath)
	err = setDbEntry([]byte(key), value, db)
	return err
}

func getMetaEntry(key string) ([]byte, error) {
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

	value := make([]byte, 0)
	err = db.View(func(txn *badger.Txn) error {
		item, e := txn.Get([]byte(key))
		if e != nil {
			if errors.Is(e, badger.ErrKeyNotFound) {
				e = &EMetaKeyNotFound{
					Code:    8404,
					Message: "meta key not found",
					Wrapped: e,
				}
			}
			return e
		}
		// ValueCopy, not item.Value: the slice handed to a Value callback aliases
		// badger's internal buffers and is only valid for the life of the
		// transaction, but value escapes it. Passing the pre-allocated slice as
		// the destination keeps a zero-length result non-nil.
		value, e = item.ValueCopy(value)
		return e
	})
	return value, err
}

// eventSeq disambiguates events recorded within the same millisecond.
var eventSeq atomic.Uint32

// eventKey returns the meta-database key for an event stamped nowMs. It is
// the zero-padded timestamp followed by a per-process sequence number: keyed by
// the millisecond alone, two events in one millisecond (a CreateDatabase
// writes several back to back) landed on the same key and the later silently
// replaced the earlier. The fixed-width timestamp keeps keys in time order,
// and sorts alongside older keys that were just the bare millisecond count.
func eventKey(nowMs int64) string {
	return fmt.Sprintf("%s%013d-%010d", prefixMetaEvent, nowMs, eventSeq.Add(1))
}

// deleteMetaEntry removes one entry from the meta database. Removing one that is
// not there is not an error.
func deleteMetaEntry(key string) error {
	if metaStorage.rotatingKey.Load() {
		return errors.New(errDbRotating)
	}
	metaPath, metaKey := metaPathAndKey()
	pool := GetConnectionPool()
	db, err := pool.Get(metaPath, metaKey)
	if err != nil {
		return err
	}
	defer pool.Release(metaPath)
	return db.Update(func(txn *badger.Txn) error { return txn.Delete([]byte(key)) })
}

// maxEventKeyChars bounds how much of a client-supplied key an audit event or a
// log line repeats.
const maxEventKeyChars = 64

// describeKey renders a client-supplied key for an event or log line: quoted
// (so a key containing a newline cannot forge a line, which %s would let it) and
// cut short (a key can be 64 KB, and each delete wrote it into the audit log).
func describeKey(key string) string {
	runes := []rune(key)
	if len(runes) <= maxEventKeyChars {
		return strconv.Quote(key)
	}
	return strconv.Quote(string(runes[:maxEventKeyChars])) + fmt.Sprintf("... (%d bytes)", len(key))
}

// maxMetaEvents bounds the audit log in the meta database, and eventPruneEvery
// is how many events are written between prunes. Without a bound the log grew for
// ever: one event per create, delete and start, kept as long as the store.
var (
	maxMetaEvents   = 100000
	eventPruneEvery = int64(5000)
	eventsWritten   atomic.Int64
)

// pruneMetaEvents deletes the oldest audit events beyond keep, returning how many
// it removed. Event keys carry their timestamp, so key order is age order.
func pruneMetaEvents(keep int) (int, error) {
	if metaStorage.rotatingKey.Load() {
		return 0, errors.New(errDbRotating)
	}
	metaPath, metaKey := metaPathAndKey()
	pool := GetConnectionPool()
	db, err := pool.Get(metaPath, metaKey)
	if err != nil {
		return 0, err
	}
	defer pool.Release(metaPath)

	// A store upgraded from the versions that never pruned may hold millions of
	// events, so this must not hold their keys (review round 4, A7): count them in
	// one pass, then walk the oldest `excess` again and delete as it goes. The
	// write batch commits in pieces of its own, so memory stays bounded however
	// many there are. Both passes read one snapshot, so events written meanwhile
	// are neither counted nor touched.
	wb := db.NewWriteBatch()
	defer wb.Cancel()
	removed := 0
	err = db.View(func(txn *badger.Txn) error {
		opts := badger.DefaultIteratorOptions
		opts.PrefetchValues = false
		it := txn.NewIterator(opts)
		defer it.Close()
		prefix := []byte(prefixMetaEvent)
		total := 0
		for it.Seek(prefix); it.ValidForPrefix(prefix); it.Next() {
			total++
		}
		excess := total - keep
		if excess <= 0 {
			return nil
		}
		for it.Seek(prefix); it.ValidForPrefix(prefix) && removed < excess; it.Next() {
			if err := wb.Delete(it.Item().KeyCopy(nil)); err != nil {
				return err
			}
			removed++
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	if removed == 0 {
		return 0, nil
	}
	if err := wb.Flush(); err != nil {
		return 0, err
	}
	return removed, nil
}

func writeMetaEvent(eventType EventType, comment string) error {
	if n := eventsWritten.Add(1); eventPruneEvery > 0 && n%eventPruneEvery == 0 {
		if _, err := pruneMetaEvents(maxMetaEvents); err != nil {
			log.Printf("pruning the audit log failed: %v", err)
		}
	}
	now := time.Now().UnixMilli()
	event := Event{
		Type:    eventType,
		Comment: comment,
		TStamp:  now,
	}
	key := eventKey(now)
	value, err := json.Marshal(event)
	if err != nil {
		return err
	}
	return writeMetaEntry(key, value)
}

// configChangeEvent writes the audit event of a configuration change; a variable so
// that a test can make it fail.
var configChangeEvent = func(comment string) error { return writeMetaEvent(EventTypeConfigChange, comment) }

// WriteMetaConfig persists config to the meta database and records a
// configuration-change event.
func WriteMetaConfig(config *Config) error {
	return writeMetaConfig(config, "Updating config")
}

// writeMetaConfig is WriteMetaConfig with the comment of the audit event it records.
func writeMetaConfig(config *Config, comment string) error {
	value, err := json.Marshal(config)
	if err != nil {
		return err
	}
	err = writeMetaEntry(prefixMetaConfig, value)
	if err != nil {
		return err
	}
	// The configuration is stored: from here the change has happened, and an audit
	// event that could not be written is a warning. It used to fail the call, with the
	// new configuration on disk and the old one in memory (UpdateConfigurations sets it
	// only on success), so the two disagreed until a restart and the caller had been told
	// the change was not made (review round 9, R9-L8).
	if err := configChangeEvent(comment); err != nil {
		log.Printf("warning: the configuration was saved, but the event recording the change could not be written: %v", err)
	}
	return nil
}

func getMetaConfig() (*Config, error) {
	entry, err := getMetaEntry(prefixMetaConfig)
	if err != nil {
		return nil, err
	}
	config := &Config{}
	err = json.Unmarshal(entry, config)
	if err != nil {
		return nil, err
	}
	return config, err
}

func writeMetaDbObject(dbName string, dbObject *DbObject, isUpdate bool) error {
	jsonDb, err := json.Marshal(dbObject)
	if err != nil {
		return err
	}
	err = writeMetaEntry(prefixMetaDb+dbName, jsonDb)
	if err != nil {
		return err
	}
	if isUpdate {
		err = metaEventWriter(EventTypeUpdate, "Updated db object: "+dbName)
	} else {
		err = metaEventWriter(EventTypeCreate, "Created db object: "+dbName)
	}
	return err
}

// metaEventWriter writes an audit event; a var so a test can make it fail.
var metaEventWriter = writeMetaEvent

func getMetaDbObject(dbName string) (*DbObject, error) {
	entry, err := getMetaEntry(prefixMetaDb + dbName)
	if err != nil {
		return nil, err
	}
	dbo := &DbObject{}
	if err = json.Unmarshal(entry, dbo); err != nil {
		return nil, err
	}
	// Reads must not mutate state: emitting a meta event here caused an encrypted
	// write on every data operation (GetEntry/InsertEntry/…) and made reads fail
	// outright during key rotation (writeMetaEntry returns errDbRotating). See H1.
	return dbo, nil
}

// WriteToKeyring stores value under key in the keyring database. It returns an
// error if a key rotation is currently in progress.
func WriteToKeyring(key string, value []byte) error {
	if keyStorage.rotatingKey.Load() {
		return errors.New(errDbRotating)
	}
	keyPath := path.Join(keyStorage.path, keyStorage.file)
	pool := GetConnectionPool()
	db, err := pool.Get(keyPath, keyStorage.key)
	if err != nil {
		return err
	}
	defer pool.Release(keyPath)
	err = setDbEntry([]byte(key), value, db)
	return err
}

// writeKeyringEntries stores every entry in a single keyring transaction: either
// all of them are written or none are.
func writeKeyringEntries(entries map[string][]byte) error {
	if keyStorage.rotatingKey.Load() {
		return errors.New(errDbRotating)
	}
	keyPath := path.Join(keyStorage.path, keyStorage.file)
	pool := GetConnectionPool()
	db, err := pool.Get(keyPath, keyStorage.key)
	if err != nil {
		return err
	}
	defer pool.Release(keyPath)
	return db.Update(func(txn *badger.Txn) error {
		for k, v := range entries {
			if err := txn.Set([]byte(k), v); err != nil {
				return err
			}
		}
		return nil
	})
}

// deleteFromKeyring removes key from the keyring. A missing key is not an error.
func deleteFromKeyring(key string) error {
	if keyStorage.rotatingKey.Load() {
		return errors.New(errDbRotating)
	}
	keyPath := path.Join(keyStorage.path, keyStorage.file)
	pool := GetConnectionPool()
	db, err := pool.Get(keyPath, keyStorage.key)
	if err != nil {
		return err
	}
	defer pool.Release(keyPath)
	return db.Update(func(txn *badger.Txn) error {
		return txn.Delete([]byte(key))
	})
}

func getFromKeyring(key string) ([]byte, error) {
	if keyStorage.rotatingKey.Load() {
		return nil, errors.New(errDbRotating)
	}
	keyPath := path.Join(keyStorage.path, keyStorage.file)
	pool := GetConnectionPool()
	db, err := pool.Get(keyPath, keyStorage.key)
	if err != nil {
		return nil, err
	}
	defer pool.Release(keyPath)

	value := make([]byte, 0)
	err = db.View(func(txn *badger.Txn) error {
		item, e := txn.Get([]byte(key))
		if e != nil {
			return e
		}
		// Copy out of the transaction — see getMetaEntry. This one matters most:
		// the escaping slice is an encryption key.
		value, e = item.ValueCopy(value)
		return e
	})
	return value, err
}

func randomValues(length int) ([]byte, error) {
	var alphaNum = []rune("abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ")
	randoms := make([]rune, length)
	size := big.NewInt(int64(len(alphaNum)))
	for i := range randoms {
		index, err := rand.Int(rand.Reader, size)
		if err != nil {
			return nil, fmt.Errorf("reading random bytes: %w", err)
		}
		randoms[i] = alphaNum[int(index.Int64())]
	}
	var dst = []byte(string(randoms))
	return dst, nil
}

func initKeyDb() error {
	keyStorage.path = StorePath
	keyStorage.file = lockDb

	if KMSKeyConfig != nil {
		// A KMS first run that stopped after writing cvc-kms-key.json and before the
		// keyring existed made every restart refuse with errKMSWrappedKeyExists, with
		// nothing to say it was unfinished. The same marker as in the PEM branch tells
		// them apart (review round 6, G-N7).
		if _, err := discardAbandonedFirstRun(); err != nil {
			return fmt.Errorf("discarding an unfinished first start: %w", err)
		}
		// The marker is written only when no wrapped key is there yet: with one in
		// place this is not a first run (a wrong --store-path, an unmounted volume),
		// and a marker left beside a real key would have it moved aside later.
		if _, statErr := os.Stat(path.Join(KeyPath, kmsWrappedKeyFile)); os.IsNotExist(statErr) {
			if err := markInitStarted(); err != nil {
				return fmt.Errorf("recording the start of first-run initialisation: %w", err)
			}
		}
		key, err := kmsInitKey(context.Background(), KMSKeyConfig)
		if err != nil {
			if errors.Is(err, errKMSWrappedKeyExists) {
				if _, mErr := os.Stat(path.Join(KeyPath, initMarkerFile)); mErr == nil {
					err = fmt.Errorf("%w (a first start that did not finish left a marker, %s: if it really did not finish, it is moved aside and started over once the marker is %s old)", err, initMarkerFile, initMarkerStaleAfter)
				}
			}
			return fmt.Errorf("initializing KMS-wrapped keyring key: %w", err)
		}
		keyStorage.key = key
	} else {
		// Refuse to replace an existing private key, as kmsInitKey does for its
		// wrapped key. initKeyDb runs when there is no keyring at StorePath, and
		// that is also what an empty directory at a wrong path or an unmounted
		// volume looks like: generating a new key then would rename away the one
		// every existing database depends on and start a fresh empty store, with
		// no error.
		privatePath := path.Join(KeyPath, privateFile)
		// A first run that stopped after generating the key and before finishing
		// leaves a key and no keyring, which looks exactly like the case below. Its
		// marker says which it is (see initMarkerFile).
		if _, err := discardAbandonedFirstRun(); err != nil {
			return fmt.Errorf("discarding an unfinished first start: %w", err)
		}
		if _, statErr := os.Stat(privatePath); statErr == nil {
			return fmt.Errorf("%w at %s but there is no keyring (%s) in %s: refusing to generate a new key over it (is --store-path %q the store this key belongs to, and is its volume mounted? remove the key file only if no database was ever encrypted with it)",
				errPEMKeyExists, privatePath, lockDb, StorePath, StorePath)
		} else if !os.IsNotExist(statErr) {
			return fmt.Errorf("checking for an existing private key at %s: %w", privatePath, statErr)
		}
		if err := markInitStarted(); err != nil {
			return fmt.Errorf("recording the start of first-run initialisation: %w", err)
		}
		err := genKeypair(false)
		if err != nil {
			return err
		}
		hash, err := hashFile(privatePath)
		if err != nil {
			return err
		}
		legacyKey, err := deriveKeyFromHash(hash)
		if err != nil {
			return fmt.Errorf("error deriving key from hash: %v", err)
		}
		secret, err := keyringSecret()
		if err != nil {
			return err
		}
		// A new keyring with an operator secret stretches it with Argon2id; the
		// parameters are saved beside the key, since opening needs them.
		var kdf *kdfParams
		if secret != "" {
			if kdf, err = newKDFParams(); err != nil {
				return err
			}
			if err = kdf.save(KeyPath); err != nil {
				return fmt.Errorf("saving key derivation parameters: %w", err)
			}
		}
		keyStorage.key, err = deriveKeyringKeyKDF(legacyKey, secret, kdf)
		zeroUnlessShared(legacyKey, keyStorage.key) // review round 6, G-N12
		if err != nil {
			return err
		}
	}

	keyPath := path.Join(keyStorage.path, keyStorage.file)
	pool := GetConnectionPool()
	var err error
	keyStorage.db, err = pool.Get(keyPath, keyStorage.key)
	if err != nil {
		zeroBytes(keyStorage.key) // start-up ends on this; the key need not outlive it
		keyStorage.key = nil
		return err
	}
	pool.Release(keyPath)
	// The keyring exists, so the key is no longer an abandoned first run's to
	// discard. This must happen here and not only on Startup's fresh-directory
	// branch: a pre-created store directory (a mounted volume) reaches initKeyDb
	// through openKeyDb, and a marker left behind there later had the real key
	// thrown away once the volume came up empty.
	clearInitMarker()
	return nil
}

// warnIfNoKDF says so when an operator secret protects a keyring that was made before
// the secret was stretched with Argon2id (no cvc-kdf.json): it is combined with the key by
// a fast derivation, silently, which makes a weak secret cheap to guess if the key file and
// the keyring are ever copied (review round 9).
func warnIfNoKDF(kdf *kdfParams, secret string) {
	if kdf == nil && secret != "" {
		log.Printf("warning: this keyring was made before the operator secret was stretched with Argon2id, so the secret is combined with the key by a fast derivation only: a weak secret is cheap to guess if the key file and keyring are ever copied. To move to the stretched form, create a new store with the secret set and copy the data across; keep the secret long and random meanwhile")
	}
}

func initMetaDb() error {
	fileKey, fErr := randomValues(fileKey)
	if fErr != nil {
		log.Println("Error generating random values:", fErr)
		return fErr
	}
	metaFile := "meta-" + string(fileKey)
	metaKey, fErr := randomKey(keyLength) // full-entropy bytes, not a 62-letter alphabet
	if fErr != nil {
		log.Println("Error generating random values:", fErr)
		return fErr
	}
	// Without these two entries the next start cannot find or open the meta DB,
	// so a failure here must abort initialisation rather than be logged and
	// carried on from. They are written before the directory exists: the other way
	// round, a start killed in between left a directory whose key was never saved,
	// which no later start could open and none would replace ("refusing to create a
	// new meta database over it"), and the store never started again. Killed after
	// the entries, it leaves a keyring that names a directory that is not there, and
	// that start replaces it (review round 8, L1).
	fErr = writeMetaPointer(metaFile, metaKey)
	if fErr != nil {
		return fmt.Errorf("saving meta database location and key to keyring: %w", fErr)
	}
	storeMetaIdent(StorePath, metaFile, metaKey)
	metaPath := path.Join(StorePath, metaFile)
	pool := GetConnectionPool()
	var err error
	metaStorage.db, err = pool.Get(metaPath, metaKey)
	if err != nil {
		return err
	}
	pool.Release(metaPath)
	_ = writeMetaEvent(EventTypeWrite, "wrote keyring")
	fxConfig = DefaultConfig()
	err = WriteMetaConfig(fxConfig)

	return err
}

func openKeyDb() error {
	var keyringFallbackKey []byte // the key from the secret as given, when trimming it changed it
	keyStorage.path = StorePath
	keyStorage.file = lockDb
	keyPath := path.Join(keyStorage.path, keyStorage.file)
	if _, err := os.Stat(keyPath); os.IsNotExist(err) {
		// I'm not finding the key db, init one
		err = initKeyDb()
		if err != nil {
			log.Println("Error opening/initialising key db: ", err)
			return err
		}
	}

	if KMSKeyConfig != nil {
		key, err := kmsOpenKey(context.Background(), KMSKeyConfig)
		if err != nil {
			return fmt.Errorf("opening KMS-wrapped keyring key: %w", err)
		}
		keyStorage.key = key
	} else {
		privatePath := path.Join(KeyPath, privateFile)
		if _, err := os.Stat(privatePath); os.IsNotExist(err) {
			return err
		}
		hash, err := hashFile(privatePath)
		if err != nil {
			return err
		}
		legacyKey, err := deriveKeyFromHash(hash)
		if err != nil {
			return err
		}
		secret, verbatim, err := keyringSecrets()
		if err != nil {
			return err
		}
		kdf, err := loadKDFParams(KeyPath) // nil for a keyring made before the KDF existed
		if err != nil {
			return err
		}
		warnIfNoKDF(kdf, secret)
		keyStorage.key, err = deriveKeyringKeyKDF(legacyKey, secret, kdf)
		if err == nil && verbatim != "" {
			// The environment secret has whitespace around it, which it did not lose before: see
			// openWithVerbatimSecret.
			legacyEnvKey, derr := deriveKeyringKeyKDF(legacyKey, verbatim, kdf)
			if derr != nil {
				err = derr
			}
			keyringFallbackKey = legacyEnvKey
		}
		zeroUnlessShared(legacyKey, keyStorage.key) // review round 6, G-N12
		if err != nil {
			return err
		}
	}

	pool := GetConnectionPool()
	db, usedFallback, err := openKeyringDB(pool, keyPath, keyStorage.key, keyringFallbackKey)
	if err != nil {
		zeroBytes(keyringFallbackKey)
		return err
	}
	if usedFallback { // the key that opened it is the one to keep
		zeroBytes(keyStorage.key)
		keyStorage.key = keyringFallbackKey
	} else {
		zeroBytes(keyringFallbackKey) // nil, or a key that was not needed
	}
	keyStorage.db = db
	pool.Release(keyPath)
	// The key opens a keyring, so a first-run marker beside it is stale: one left
	// by a version that did not clear it on this path must not survive to make
	// the key look discardable later.
	clearInitMarker()
	return nil
}

// openKeyringDB opens the keyring at keyPath with key, and if that fails and fallback is not nil, with
// fallback. fallback is the key from KV_KEYRING_SECRET exactly as given, for a keyring that an earlier
// version keyed with a value that has whitespace around the secret: the environment form is trimmed now, as
// the file form always was, and the trimmed secret does not open that keyring (review round 15, R15-11).
// usedFallback says that it was the fallback that opened it. The error, if both fail, is the first one: the
// secret as trimmed is the one this version uses.
func openKeyringDB(pool *ConnectionPool, keyPath string, key, fallback []byte) (db *badger.DB, usedFallback bool, err error) {
	db, err = pool.Get(keyPath, key)
	if err == nil || fallback == nil {
		return db, false, err
	}
	fdb, ferr := pool.Get(keyPath, fallback)
	if ferr != nil {
		return nil, false, err
	}
	log.Printf("warning: the keyring was opened with %s exactly as given, with whitespace around the secret, as earlier versions used it; this version trims it, as it does the secret read from %s, so a new keyring made with the same value would be keyed differently. Keep the value as it is for this keyring", keyringSecretEnvVar, keyringSecretFileEnvVar)
	return fdb, true, nil
}

// metaDirRE matches the directory names initMetaDb ("meta-" + 8 characters)
// and a meta rotation ("meta-" + 10, which the removed copyMetas made) generate. A user database is named
// "<name>-<16 characters>", so a database called "meta" is also prefixed
// "meta-" but never matches this.
var metaDirRE = regexp.MustCompile(`^meta-([A-Za-z0-9]{8}|[A-Za-z0-9]{10})$`)

// writeMetaPointer records which directory holds the active meta DB and the
// key that opens it, in one keyring transaction so the two can never disagree.
func writeMetaPointer(metaFile string, metaKey []byte) error {
	return writeKeyringEntries(map[string][]byte{
		prefixMetaKey:  metaKey,
		prefixMetaFile: []byte(metaFile),
	})
}

// legacyMetaCandidates lists meta-looking directories under StorePath, newest
// first by modification time. Only stores created before the keyring recorded
// the active meta file need this, and directory mtime is a weak signal (any
// file created inside a directory bumps it), which is why it is a fallback.
func legacyMetaCandidates() ([]string, error) {
	entries, err := os.ReadDir(StorePath)
	if err != nil {
		return nil, err
	}
	type candidate struct {
		name string
		mod  int64
	}
	var found []candidate
	for _, entry := range entries {
		if !entry.IsDir() || !metaDirRE.MatchString(entry.Name()) {
			continue
		}
		info, e := entry.Info()
		if e != nil {
			log.Println("error reading file info: ", e)
			continue
		}
		found = append(found, candidate{entry.Name(), info.ModTime().UnixNano()})
	}
	sort.Slice(found, func(i, j int) bool { return found[i].mod > found[j].mod })
	names := make([]string, len(found))
	for i, c := range found {
		names[i] = c.name
	}
	return names, nil
}

// guardFreshMeta is called before openMetaDb falls back to creating an empty
// meta catalog. It returns an error, instead of letting that happen, when the
// store already holds anything a fresh catalog would orphan: database
// directories in StorePath, or database keys in the keyring. Losing the meta
// directory must be loud — silently starting over would hide the databases and
// let a later CreateDatabase reuse an old name and replace its key. Restore the
// meta directory from backup; only if the store is truly disposable remove the
// leftovers by hand.
func guardFreshMeta(why string) error {
	dirs, err := databaseDirs()
	if err != nil {
		return fmt.Errorf("%s, and the store could not be inspected: %w", why, err)
	}
	keys, err := keyringDatabaseNames()
	if err != nil {
		return fmt.Errorf("%s, and the keyring could not be inspected: %w", why, err)
	}
	if len(dirs) == 0 && len(keys) == 0 {
		return nil
	}
	return fmt.Errorf("%s, but the store still holds databases (directories %v, keyring entries %v): refusing to start a new empty catalog over them. Restore the meta directory from backup; remove those only if the data is disposable. (A directory this server cannot read is counted as a database, since it cannot tell: if one of these is not, make it readable or remove it.)",
		why, dirs, keys)
}

// databaseDirs lists the directories in StorePath that are neither the keyring
// nor a meta catalog — i.e. user databases.
//
// A database is not always at the top: UpdateConfigurations may set store_path to an immediate
// subdirectory of the store (CheckConfigWithinStore), and new databases then land at
// <store>/<sub>/<name>-<id>, so a directory that holds no Badger files itself but has a
// database directory below it is counted, one level down being the deepest store_path can
// put one. Round 10 counted only the top level, and with a catalog gone a store whose
// databases were all in a subdirectory looked empty and was rebuilt (review round 11,
// R11-M3). A symbolic link to a database directory, which is how one is moved to another
// volume, is followed (R11-L8).
func databaseDirs() ([]string, error) {
	entries, err := os.ReadDir(StorePath)
	if err != nil {
		return nil, err
	}
	var dirs []string
	for _, e := range entries {
		if e.Name() == lockDb || metaDirRE.MatchString(e.Name()) || isVolumeJunk(e.Name()) {
			continue
		}
		dir := path.Join(StorePath, e.Name())
		if !isDirectory(e, dir) {
			continue
		}
		// A database, not whatever else a volume root has: lost+found on an ext4 volume,
		// .snapshot, .Trash-1000. Counted, they made the guard refuse a first start on a
		// pre-created volume, for ever, until the directory was removed by hand (review round
		// 10, R10-L1).
		if looksLikeBadgerDir(dir) || holdsBadgerDirBelow(dir) {
			dirs = append(dirs, e.Name())
		}
	}
	return dirs, nil
}

// isVolumeJunk reports whether name is one a mounted volume, a snapshotting file system or a file
// manager puts in the top of a directory: none of them is a database, and none can be a database
// directory's name, which is <name>-<id> with the name made of letters, digits, "_" and "-" only
// (ValidateDbName). Nor may one be the store_path a client sets, or databases would land in a
// directory that is skipped: CheckConfigWithinStore refuses these names. They are skipped
// without being looked into, because a directory that cannot be
// read counts as a database (it is the safe answer), and lost+found on an ext4 volume is owned by
// root with mode 0700: a server that runs as anyone else could not read it, and refused to start on
// the first run, for ever, until it was removed by hand. Round 10 fixed that only for a readable
// lost+found (review round 11).
func isVolumeJunk(name string) bool {
	// Case does not matter: on a case-insensitive file system (macOS, Windows) "Lost+Found" is
	// the directory "lost+found" (review round 12). None of these can be a database directory's
	// name in any case, as each has a character that name cannot (".", "+", "$", "@", "#", " ").
	for _, junk := range []string{"lost+found", ".snapshot", ".zfs", ".Trashes", ".Spotlight-V100", ".fseventsd",
		"System Volume Information", "$RECYCLE.BIN", "@eaDir", "#recycle"} {
		if strings.EqualFold(name, junk) {
			return true
		}
	}
	const trash = ".Trash-"
	return len(name) >= len(trash) && strings.EqualFold(name[:len(trash)], trash)
}

// isDirectory reports whether entry e of a directory, at path p, is a directory, following a
// symbolic link.
func isDirectory(e os.DirEntry, p string) bool {
	if e.IsDir() {
		return true
	}
	if e.Type()&os.ModeSymlink != 0 {
		info, err := os.Stat(p)
		return err == nil && info.IsDir()
	}
	return false
}

// holdsBadgerDirBelow reports whether a directory directly inside dir (not the keyring or a
// meta catalog) looks like a Badger database. A directory that cannot be read is taken to
// hold one, as in looksLikeBadgerDir.
func holdsBadgerDirBelow(dir string) bool {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return true
	}
	for _, e := range entries {
		if e.Name() == lockDb || metaDirRE.MatchString(e.Name()) || isVolumeJunk(e.Name()) {
			continue
		}
		sub := path.Join(dir, e.Name())
		if isDirectory(e, sub) && looksLikeBadgerDir(sub) {
			return true
		}
	}
	return false
}

// looksLikeBadgerDir reports whether dir holds files only a Badger database makes: its
// MANIFEST or key registry, a value log, a table or a memtable. An unreadable directory is
// taken to be one, since refusing is the safe answer when it cannot be looked at.
func looksLikeBadgerDir(dir string) bool {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return true
	}
	for _, e := range entries {
		n := e.Name()
		if n == "MANIFEST" || n == "KEYREGISTRY" || strings.HasSuffix(n, ".vlog") || strings.HasSuffix(n, ".sst") || strings.HasSuffix(n, ".mem") {
			return true
		}
	}
	return false
}

// keyringDatabaseNames lists the databases that have a key in the keyring.
func keyringDatabaseNames() ([]string, error) {
	keyPath := path.Join(keyStorage.path, keyStorage.file)
	pool := GetConnectionPool()
	db, err := pool.Get(keyPath, keyStorage.key)
	if err != nil {
		return nil, err
	}
	defer pool.Release(keyPath)

	var names []string
	err = db.View(func(txn *badger.Txn) error {
		opts := badger.DefaultIteratorOptions
		opts.PrefetchValues = false
		it := txn.NewIterator(opts)
		defer it.Close()
		prefix := []byte(prefixMetaDb)
		for it.Seek(prefix); it.ValidForPrefix(prefix); it.Next() {
			names = append(names, strings.TrimPrefix(string(it.Item().KeyCopy(nil)), prefixMetaDb))
		}
		return nil
	})
	return names, err
}

func openMetaDb() error {
	key, err := getFromKeyring(prefixMetaKey)
	if err != nil {
		if errors.Is(err, badger.ErrKeyNotFound) {
			// A keyring that has never held a meta key means the first start died
			// between creating lock.db and creating the meta DB. If a meta
			// directory exists anyway, though, its key is gone — making a fresh
			// empty catalog would silently orphan every database in it.
			candidates, e := legacyMetaCandidates()
			if e != nil {
				return e
			}
			if len(candidates) > 0 {
				return fmt.Errorf("keyring has no meta database key but %s exists: refusing to create a new meta database over it. If the store holds no databases (an earlier version killed during its first start leaves exactly this), remove %s and start again; otherwise restore the keyring (lock.db) or the key from backup",
					candidates[0], path.Join(StorePath, candidates[0]))
			}
			if e := guardFreshMeta("keyring has no meta database key"); e != nil {
				return e
			}
			return initMetaDb()
		}
		log.Println("error reading keyring for meta key: ", err)
		return err
	}

	pool := GetConnectionPool()
	openMeta := func(name string) error {
		metaPath := path.Join(StorePath, name)
		// The identity is published before the pool opens it: the pool decides whether
		// a database counts against --maxopen by asking isSystemDbPath, which reads
		// this, and opened first the meta database was counted, and could be evicted
		// until the first janitor sweep (review round 7, R7-L21). initMetaDb orders
		// it so too.
		prev := loadMetaIdent()
		storeMetaIdent(StorePath, name, key)
		db, e := pool.Get(metaPath, key)
		if e != nil {
			storeMetaIdent(prev.path, prev.file, prev.key)
			return e
		}
		pool.Release(metaPath)
		metaStorage.db = db
		return nil
	}

	metaFile, err := getFromKeyring(prefixMetaFile)
	switch {
	case err == nil:
		// The keyring says exactly which directory is the meta DB. A leftover from
		// a failed rotation, or a user database that happens to be named like one,
		// can no longer be mistaken for it.
		if _, statErr := os.Stat(path.Join(StorePath, string(metaFile))); os.IsNotExist(statErr) {
			// With the meta directory gone there is nothing to open (and opening it
			// anyway would have badger quietly create an empty one). A fresh
			// catalog is only safe if no database could be lost to it: otherwise
			// the next CreateDatabase with an old name would overwrite that
			// database's key in the keyring.
			if e := guardFreshMeta(fmt.Sprintf("meta database %s recorded in keyring is missing from %s", metaFile, StorePath)); e != nil {
				return e
			}
			log.Printf("warning: meta database %s recorded in keyring is missing from %s and nothing else is stored; creating a new one", metaFile, StorePath)
			return initMetaDb()
		}
		if err = openMeta(string(metaFile)); err != nil {
			return fmt.Errorf("opening meta database %q recorded in keyring: %w", metaFile, err)
		}
	case errors.Is(err, badger.ErrKeyNotFound):
		// Store written before the keyring recorded the file name: fall back to
		// the newest meta-looking directory that the keyring's key can open, then
		// record the answer so later starts take the exact path above.
		candidates, e := legacyMetaCandidates()
		if e != nil {
			log.Println("error reading store dir: ", e)
			return e
		}
		opened := ""
		for _, name := range candidates {
			if e = openMeta(name); e == nil {
				opened = name
				break
			}
			log.Printf("meta candidate %s could not be opened: %v", name, e)
		}
		if opened == "" {
			if len(candidates) > 0 {
				return fmt.Errorf("none of the meta database directories %v could be opened with the keyring's meta key", candidates)
			}
			if e := guardFreshMeta("no meta database directory found"); e != nil {
				return e
			}
			return initMetaDb()
		}
		if e = writeMetaPointer(opened, key); e != nil {
			log.Printf("warning: could not record meta database location %s in keyring: %v", opened, e)
		}
	default:
		log.Println("error reading keyring for meta file: ", err)
		return err
	}

	fxConfig, err = getMetaConfig()
	if err != nil {
		var missing *EMetaKeyNotFound
		if !errors.As(err, &missing) {
			return err
		}
		// initMetaDb writes the configuration last. A catalog without one is a first
		// start that was killed after creating the catalog and before this: nothing
		// else was in it, and the start that never finished is finished here, with the
		// entry it would have written (review round 8, L1). An emptied meta directory
		// looks the same (the pool creates a database in a directory with none), and
		// there the store still holds the databases it listed: starting over then
		// would hide them and let the next CreateDatabase replace their keys. So the
		// repair is only for a store that holds nothing a new catalog would orphan
		// (review round 9, R9-H1).
		if e := guardFreshMeta("the meta database has no configuration entry"); e != nil {
			return e
		}
		log.Printf("warning: the meta database has no configuration entry, as after a first start that did not finish; writing the default one")
		fxConfig = DefaultConfig()
		return WriteMetaConfig(fxConfig)
	}
	reconcileStorePath(fxConfig)
	return nil
}

// staleStorePath reports whether saved, the store_path in the catalog's
// configuration, no longer belongs to this store, and says why. The store directory
// itself and anything inside it belong to it, as does an existing directory outside
// it that is not a store of its own (an embedder may put new databases anywhere). One
// that does not exist is where the store used to be, before it was moved or its
// volume mounted somewhere else, and one that holds a keyring is the old copy of a
// store that was copied. A path that cannot be resolved or inspected is kept: the
// answer is not known.
func staleStorePath(saved string) (reason string, stale bool) {
	root, err := resolveForCheck(StorePath)
	if err != nil {
		return "", false
	}
	got, err := resolveForCheck(saved)
	if err != nil {
		return "", false
	}
	if rel, err := filepath.Rel(root, got); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", false
	}
	info, err := os.Stat(got)
	switch {
	case os.IsNotExist(err):
		return "does not exist", true
	case err != nil || !info.IsDir():
		return "", false
	}
	if _, err := os.Stat(filepath.Join(got, lockDb)); err == nil {
		return "holds the keyring of another store", true
	}
	return "", false
}

// reconcileStorePath replaces a store_path that is left over from before the store
// was moved with the active StorePath, and persists it. The configuration is written
// with the path the store was started on the first time, and CreateDatabase puts new
// databases wherever it says: after a move or a remount new databases were made under
// the old path, which badger created again, outside the store, its backups and
// TightenPermissions, and in a container, in a layer that is gone with it (review
// round 8, M1).
func reconcileStorePath(cfg *Config) {
	if cfg == nil || cfg.StorePath == "" {
		return
	}
	reason, stale := staleStorePath(cfg.StorePath)
	if !stale {
		return
	}
	log.Printf("warning: the store directory saved in the configuration, %q, %s; new databases are created under the active store %q instead, and the saved value has been replaced", cfg.StorePath, reason, StorePath)
	cfg.StorePath = StorePath
	if err := WriteMetaConfig(cfg); err != nil {
		log.Printf("warning: could not save the corrected store directory: %v", err)
	}
}

// GetStorageObject opens the named database and returns a *Storage handle for
// it, loading the encryption key from the keyring for secure databases. The
// returned handle holds a connection-pool reference; the caller must call
// Close on it when finished to release that reference.
func GetStorageObject(dbName string) (*Storage, error) {
	if IsShuttingDown() {
		return nil, errors.New("system is shutting down - operation rejected")
	}
	globalStateMu.RLock()
	defer globalStateMu.RUnlock()

	// we need to know 3 things:
	// 1. does it have an entry in the meta storage?
	// 2. does it have actual db folder in store path?
	// 3. if it's secured, does it have key stored in keyring?
	dbObject, err := getMetaDbObject(dbName)
	if err != nil {
		// Not for a database that is not in the catalog: the name comes from the
		// caller, and a line per request is a way to fill the disk (review round 6, G-N9).
		if !errors.Is(err, badger.ErrKeyNotFound) {
			log.Println("error getting db object: ", err)
		}
		return nil, err
	}
	dbPath := dbObject.location()
	if _, err = os.Stat(dbPath); os.IsNotExist(err) {
		missingFileLog.printf("database file not found: %v", err)
		return nil, err
	}
	var dbKey = make([]byte, 0)
	var b64Decoded = make([]byte, 0)
	if dbObject.Secure && dbObject.Active {
		dbKey, err = getFromKeyring(prefixMetaDb + dbName)
		if err != nil {
			log.Println("unable to find key for db: ", err)
			return nil, err
		}
		b64Decoded, err = b64Decode(string(dbKey))
		// The base64 text is only needed to decode; the decoded key is what the
		// connection pool and badger hold, and must stay intact while the database is
		// open, so only the text is cleared (review round 6, G-N12).
		zeroBytes(dbKey)
		dbKey = nil
		if err != nil {
			log.Println("unable to get db key: ", err)
			return nil, err
		}
	}
	// GetExisting, not Get: this is a database in the catalog, and a directory that
	// has been emptied (a partial restore, an empty mount point) is an error, not a
	// reason to have badger write six files into it and hand back an empty database
	// that bypasses --on-load-failure and every other check (review round 7, R7-L19).
	db, err := GetConnectionPool().GetExisting(dbPath, b64Decoded)
	if err != nil {
		log.Println("error opening database: ", err)
		return nil, err
	}
	storageObject := &Storage{
		db:   db,
		path: path.Dir(dbPath),
		file: dbObject.DbFile,
		key:  dbKey,
		// dbPath is exactly the key used for pool.Get above; Close releases it.
		poolKey: dbPath,
	}
	return storageObject, nil
}

// isControlPlaneDb reports whether dbPath is the keyring (lock.db) or a meta
// catalog directory, as opposed to a user database.
func isControlPlaneDb(dbPath string) bool {
	base := filepath.Base(dbPath)
	return base == lockDb || metaDirRE.MatchString(base)
}

// OpenDatabase opens the BadgerDB at path with the given encryption key (pass
// nil for an unencrypted database) and returns the underlying handle. Most
// callers should go through the connection pool rather than opening directly.
func OpenDatabase(path string, key []byte) (*badger.DB, error) {
	checkTables := verifyTablesOnOpen.Load() && !isControlPlaneDb(path)
	if checkTables {
		// A database whose tables failed the check a moment ago is refused again without reading
		// it again: each request for it would otherwise be a read of the whole database.
		if err := recentTableFailure(filepath.Clean(path)); err != nil {
			return nil, err
		}
	}
	opt := badger.DefaultOptions(path).WithEncryptionKey(key).WithEncryptionKeyRotationDuration(24 * time.Hour)
	opt.IndexCacheSize = 100 << 20
	// The keyring and meta catalog are written rarely and losing a recent write
	// is not recoverable: a database whose key never reached disk is unreadable
	// for good. Fsync them on every write; user databases keep badger's default.
	opt.SyncWrites = isControlPlaneDb(path)
	db, err := badger.Open(opt)
	if err != nil {
		log.Println("Error opening database: ", err)
		return nil, err
	}
	if checkTables {
		clean := filepath.Clean(path)
		if _, done := tablesVerified.Load(clean); !done {
			if err := verifyTablesFn(db); err != nil {
				log.Printf("Error verifying the tables of database %s: %v", path, err)
				_ = db.Close()
				tablesFailed.Store(clean, tableFailure{err: err, at: time.Now()})
				return nil, err
			}
			tablesVerified.Store(clean, struct{}{})
		}
	}
	return db, nil
}

// tableFailure is a database whose tables failed the check, and when.
type tableFailure struct {
	err error
	at  time.Time
}

// tablesFailed is the databases that failed the check, by cleaned path, for tableFailureMemory.
var tablesFailed sync.Map

// tableFailureMemory is how long a failed check is remembered. Short, so that a database restored
// in place is looked at again soon; long enough that a client asking for a damaged database in a
// loop does not make the server read all of it each time.
var tableFailureMemory = time.Minute

// recentTableFailure is the error of a check of this database that failed within tableFailureMemory,
// or nil.
func recentTableFailure(clean string) error {
	v, ok := tablesFailed.Load(clean)
	if !ok {
		return nil
	}
	f := v.(tableFailure)
	if time.Since(f.at) > tableFailureMemory {
		tablesFailed.Delete(clean)
		return nil
	}
	return f.err
}

// tablesVerified is the databases (by cleaned path) whose tables this process has checked. The pool
// closes a database that has been idle for its timeout (30 s) and opens it again when it is next
// used, a background save does so to reclaim the value log, and checking the whole of a database at
// each of those would be a read of all of it every few minutes. The check is of what was on disk when
// the process started; tables written since were checksummed as Badger wrote them.
var tablesVerified sync.Map

// verifyTablesFn is verifyTables; a variable so that a test can count the checks.
var verifyTablesFn = verifyTables

// resetVerifiedTables forgets which databases have been checked (for tests and benchmarks).
func resetVerifiedTables() {
	tablesVerified.Range(func(k, _ any) bool { tablesVerified.Delete(k); return true })
	tablesFailed.Range(func(k, _ any) bool { tablesFailed.Delete(k); return true })
}

// verifyTablesOnOpen is whether OpenDatabase checks every table of a user database after
// opening it (--verify-tables-on-open): see SetVerifyTablesOnOpen.
var verifyTablesOnOpen atomic.Bool

// SetVerifyTablesOnOpen makes OpenDatabase read every block of every table of a user
// database, the first time this process opens it (not each time the pool opens it again), and fail if a block's checksum does not match: a table
// a bit has been flipped in, which Badger otherwise reads as it is (review round 13,
// R13-M1). It costs a read of the whole database at each open (BenchmarkVerifyTablesOnOpen, on an M1,
// files in the page cache: 160 MiB of tables took 12 ms to open and 100 ms with the check, 14 ms and 165 ms
// encrypted, so about 0.6 and 0.9 ms a MiB, one table after another), and fails the open for one bad block, where
// the checksum of a string, a TTL or a collection (cmd/kv-server's payloads) sets only
// that entry aside. It does not cover the value log, nor a table changed while the
// database is open. The keyring and the meta catalog are not checked.
//
// This is db.VerifyChecksum after the open, not Badger's ChecksumVerificationMode
// OnTableRead: that one runs inside Badger's goroutines while the tables are opened, and a
// block it cannot decode there is a nil dereference (table.go:711, Badger v4.9.5) that ends
// the process, for 2 of 30 flips in an encrypted database. Here a panic is a recovered
// error.
func SetVerifyTablesOnOpen(on bool) { verifyTablesOnOpen.Store(on) }

// verifyTables is db.VerifyChecksum with a panic from a table it cannot decode turned into
// an error: it runs on this goroutine, so it can be.
func verifyTables(db *badger.DB) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("table checksum verification failed: a table could not be decoded: %v", r)
		}
	}()
	if err := db.VerifyChecksum(); err != nil {
		return fmt.Errorf("table checksum verification failed: %w", err)
	}
	return nil
}

// CloseDatabase closes the underlying BadgerDB handle directly. Prefer
// pool.Release(path) for pool-managed connections; this is retained for handles
// whose path is not readily available and for tests.
func CloseDatabase(db *badger.DB) error {
	// If the database is managed by the pool, we should really be using pool.Release(path).
	// However, CloseDatabase is used in some places where we have a *badger.DB but not its path easily available,
	// or in tests. For backward compatibility and safety, we still allow direct closing,
	// but the pool will handle its own lifecycle.
	return db.Close()
}

func setDbEntry(key []byte, value []byte, db *badger.DB) error {
	var err error
	err = db.Update(func(txn *badger.Txn) error {
		err := txn.Set(key, value)
		if err != nil {
			return err
		}
		return nil
	})
	if err != nil && !routineWriteError(err) {
		// Cut, because badger's message for a key that is too big carries a hex dump of it.
		metaWriteLog.printf("meta update error: %.200q", err.Error())
	}

	return err
}

func getDbEntry(key []byte, db *badger.DB) ([]byte, error) {
	var err error
	value := make([]byte, 0)
	err = db.View(func(txn *badger.Txn) error {
		item, err := txn.Get(key)
		if err != nil {
			return err
		}
		// Copy out of the transaction — see getMetaEntry.
		value, err = item.ValueCopy(value)
		return err
	})
	if err != nil {
		// A missing key is an ordinary answer, and which key is asked for is up to
		// the caller: logging it let any authenticated reader write a line per
		// request (review round 6, G-N9).
		if !errors.Is(err, badger.ErrKeyNotFound) {
			log.Println("meta get error: ", err)
		}
		return nil, err
	}
	return value, err
}

func batchInsertGeneric(ctx context.Context, values *map[string][]byte, db *badger.DB) error {
	var err error
	wb := db.NewWriteBatch()
	defer wb.Cancel()
	for key, val := range *values {
		err = wb.Set([]byte(key), val)
		if err != nil {
			log.Println("error writing value to batch: ", err)
			return err
		}

		// Check for context cancellation during batch build
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
	}
	return wb.Flush()
}

// batchDeleteGeneric removes every key in keys from db in a single write
// batch, the delete-side counterpart to batchInsertGeneric. Removing a key
// that isn't there is not an error, so callers don't have to check first.
func batchDeleteGeneric(ctx context.Context, keys []string, db *badger.DB) error {
	wb := db.NewWriteBatch()
	defer wb.Cancel()
	for _, key := range keys {
		if err := wb.Delete([]byte(key)); err != nil {
			log.Println("error adding key to delete batch: ", err)
			return err
		}

		// Check for context cancellation during batch build
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
	}
	return wb.Flush()
}

func b64Encode(input []byte) string {
	return base64.StdEncoding.EncodeToString(input)
}

func b64Decode(input string) ([]byte, error) {
	return base64.StdEncoding.DecodeString(input)
}

func getDbKey(dbName string, dbObject *DbObject) ([]byte, error) {
	bDbKey := make([]byte, 0)
	var err error
	if dbObject.Secure {
		bDbKey, err = getFromKeyring(prefixMetaDb + dbName)
		if err != nil {
			return nil, err
		}
		defer zeroBytes(bDbKey) // the base64 text of the key, not needed past the decode (review round 6, G-N12)
		dbKey, e := b64Decode(string(bDbKey))
		if e != nil {
			return nil, e
		}
		return dbKey, nil
	}
	return nil, nil
}

// dbNameOK is the character set CreateDatabase's on-disk directory name is
// allowed to derive from — no path separators, no "..", nothing that could
// escape StorePath once joined into a filesystem path.
var dbNameOK = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// ValidateDbName rejects a database name that isn't safe to embed directly
// into a filesystem path — used by CreateDatabase itself, and by any API
// boundary (e.g. the gRPC server) that wants to reject a bad name early with
// a clear error instead of surfacing whatever failure mode a lower layer
// produces.
func ValidateDbName(dbName string) error {
	// The length first: the pattern ran over the whole name before it was looked at, so a name
	// of a few megabytes was matched in full only to be refused for its length (review round 11).
	// A name that long went on to badger.Open, failed there with the whole path in the
	// message and was logged three times: a 4 MiB name was 12 MiB of log a call
	// (review round 7, R7-L20).
	if len(dbName) > maxDbNameLen {
		return fmt.Errorf("invalid database name: at most %d characters", maxDbNameLen)
	}
	if !dbNameOK.MatchString(dbName) {
		return errors.New("invalid database name: only letters, digits, '-', and '_' are allowed")
	}
	return nil
}

// maxDatabasesEnv names the setting for the most databases CreateDatabase will let exist; 0 or a
// negative value means no cap.
const maxDatabasesEnv = "MAX_DATABASES"

// defaultMaxDatabases is the cap when MAX_DATABASES is not set: well above what the pool keeps open
// (256), and a limit that a loop creating databases reaches in minutes, not never.
const defaultMaxDatabases = 10000

// ErrTooManyDatabases is what CreateDatabase returns, wrapped, once MAX_DATABASES databases exist.
var ErrTooManyDatabases = errors.New("too many databases")

func maxDatabasesFromEnv() int {
	if v := os.Getenv(maxDatabasesEnv); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return max(n, 0)
		}
	}
	return defaultMaxDatabases
}

// maxDbNameLen is the longest database name accepted.
const maxDbNameLen = 128

// limitedLog lets a log line through up to burst times in each window and counts
// the rest, saying how many were held back when the next window opens. The lines it
// guards are written for requests anyone who can call the API can make, in a loop.
type limitedLog struct {
	mu      sync.Mutex
	window  time.Duration
	burst   int
	started time.Time
	n       int
	held    int
}

func newLimitedLog(burst int, window time.Duration) *limitedLog {
	return &limitedLog{burst: burst, window: window}
}

func (l *limitedLog) printf(format string, args ...any) {
	l.mu.Lock()
	now := time.Now()
	var heldBack int
	if l.started.IsZero() || now.Sub(l.started) >= l.window {
		heldBack, l.held, l.n, l.started = l.held, 0, 0, now
	}
	allow := l.n < l.burst
	if allow {
		l.n++
	} else {
		l.held++
	}
	l.mu.Unlock()
	if heldBack > 0 {
		log.Printf("(%d similar log lines were held back in the last %s)", heldBack, l.window)
	}
	if allow {
		log.Printf(format, args...)
	}
}

// The failed writes, and the opens of databases that are not there, are logged
// through limits (review round 7, R7-L20).
var (
	metaWriteLog   = newLimitedLog(5, time.Minute)
	missingFileLog = newLimitedLog(5, time.Minute)
)

// routineWriteError reports whether err is one a caller makes by asking for
// something the store never accepts (a key that is empty, banned, or too big): the
// caller is told, and a line for each only fills the log, and badger puts a 1 KB
// hex dump of the key in some of them.
func routineWriteError(err error) bool {
	return errors.Is(err, badger.ErrInvalidKey) || errors.Is(err, badger.ErrEmptyKey) ||
		errors.Is(err, badger.ErrBannedKey) || errors.Is(err, badger.ErrTxnTooBig)
}

// createDbMu makes CreateDatabase's check-then-create atomic within the
// process. Without it two concurrent calls for the same name both pass the
// existence check, each mints its own key and directory, and the interleaving
// of their keyring and meta writes can leave the catalog pointing at one
// directory while the keyring holds the other's key.
var createDbMu sync.Mutex

// CreateDatabase creates a new database named dbName. When secure is true a
// random encryption key is generated and stored in the keyring. It returns an
// error if a database with the same name already exists. A failure part-way
// leaves nothing behind: the directory and any keyring entry it wrote are
// removed again.
func CreateDatabase(dbName string, secure bool) (err error) {
	if err := ValidateDbName(dbName); err != nil {
		return err
	}
	if IsShuttingDown() {
		return errors.New("system is shutting down - operation rejected")
	}
	// Before anything that records a metric or opens the catalog: called on a store
	// that was never started, CreateDatabase used to panic here (review round 8, L2).
	if !started() {
		return errors.New("storage not initialised: call Startup first")
	}

	ctx := context.Background()
	startTime := time.Now()

	createDbMu.Lock()
	defer createDbMu.Unlock()

	// check first
	exist, err := databaseExist(dbName)
	if err != nil {
		activeMetrics().RecordOperation(ctx, "check", dbName, time.Since(startTime), false)
		return err
	}
	if exist {
		err = errors.New("database already exists")
		activeMetrics().RecordOperation(ctx, "check", dbName, time.Since(startTime), false)
		return err
	}
	// Only the open databases were capped: a caller creating them in a loop grew the directories,
	// the catalog and the keyring without bound (review round 11, R11-L10).
	if limit := maxDatabasesFromEnv(); limit > 0 {
		have, err := ListDatabases()
		if err != nil {
			return err
		}
		if len(have) >= limit {
			activeMetrics().RecordOperation(ctx, "check", dbName, time.Since(startTime), false)
			return fmt.Errorf("%w: %d databases exist (limit %d, %s)", ErrTooManyDatabases, len(have), limit, maxDatabasesEnv)
		}
	}

	globalStateMu.RLock()
	if fxConfig == nil {
		globalStateMu.RUnlock()
		return errors.New("storage not initialised: call Startup first")
	}
	storePath := fxConfig.StorePath
	globalStateMu.RUnlock()

	// Persist an absolute location: a relative one resolves against whatever the
	// working directory happens to be on a later start, and silently points at a
	// different place.
	absStorePath, err := filepath.Abs(storePath)
	if err != nil {
		return fmt.Errorf("resolving store path %q: %w", storePath, err)
	}

	// open db with name and optional key - store the key on keyring
	dbId, err := randomValues(fileIdLength)
	if err != nil {
		return err
	}
	dbActualName := dbName + "-" + string(dbId)
	dbPath := path.Join(absStorePath, dbActualName)
	pool := GetConnectionPool()

	var key []byte
	if secure {
		key, err = randomKey(keyLength)
		if err != nil {
			activeMetrics().RecordEncryptionError("key_generation_failed")
			return err
		}
	}
	if _, err = pool.Get(dbPath, key); err != nil {
		activeMetrics().RecordOperation(ctx, "open", dbName, time.Since(startTime), false)
		return err
	}
	keyringWritten, metaAttempted := false, false
	// On failure, undo whatever this call did: it is the only user of the new
	// directory, so closing it and removing it outright is safe. (Defers are
	// LIFO, so the Release below runs first and the eviction after it.)
	defer func() {
		if err == nil {
			return
		}
		pool.Evict(dbPath)
		if rmErr := os.RemoveAll(dbPath); rmErr != nil {
			log.Printf("error removing abandoned database directory %s: %v", dbPath, rmErr)
		}
		if keyringWritten {
			if delErr := deleteFromKeyring(prefixMetaDb + dbName); delErr != nil {
				log.Printf("error removing abandoned keyring entry for %s: %v", dbName, delErr)
			}
		}
		// writeMetaDbObject writes the catalog entry and then an audit event; if
		// the event (or anything after the entry) failed, the entry was left
		// pointing at the directory removed above and blocked the name for good.
		if metaAttempted {
			if delErr := deleteMetaEntry(prefixMetaDb + dbName); delErr != nil {
				log.Printf("error removing abandoned catalog entry for %s: %v", dbName, delErr)
			}
		}
	}()
	defer pool.Release(dbPath)

	if secure {
		if err = WriteToKeyring(prefixMetaDb+dbName, []byte(b64Encode(key))); err != nil {
			activeMetrics().RecordOperation(ctx, "wrt-keyring", dbName, time.Since(startTime), false)
			return err
		}
		keyringWritten = true
	}

	// create a new DbObject struct and store it in meta db
	dbObject := DbObject{
		DbPath:      absStorePath,
		DbFile:      dbActualName,
		Secure:      secure,
		Created:     time.Now().UnixMilli(),
		Active:      true,
		LastRotated: 0,
		Deleted:     0,
	}
	metaAttempted = true
	err = writeMetaDbObject(dbName, &dbObject, false)
	if err != nil {
		activeMetrics().RecordOperation(ctx, "wrt-meta", dbName, time.Since(startTime), false)
		return err
	}
	duration := time.Since(startTime)

	activeMetrics().RecordOperation(ctx, "create", dbName, duration, true)
	activeMetrics().RecordDatabaseCreated(dbName)
	log.Printf("Database %s created in %v\n", dbName, duration)
	return nil
}

// location returns where the database's directory is on disk. The recorded
// DbPath wins when the directory is really there; otherwise the same
// directory name is looked up under the active StorePath, so a store that was
// moved or remounted (and started with the new --store-path) still resolves.
// If neither exists it returns the recorded location, so callers surface the
// usual not-found error against the path that was expected.
func (o *DbObject) location() string {
	recorded := path.Join(o.DbPath, o.DbFile)
	if _, err := os.Stat(recorded); err == nil {
		return recorded
	}
	if abs, err := filepath.Abs(path.Join(StorePath, o.DbFile)); err == nil {
		if _, err := os.Stat(abs); err == nil {
			return abs
		}
	}
	return recorded
}

func databaseExist(dbName string) (bool, error) {
	// This is only an existence check; it doesn't keep the handle, so release the
	// pool reference immediately rather than pinning the connection forever.
	so, err := GetStorageObject(dbName)
	if err != nil {
		var metaKeyNotFound *EMetaKeyNotFound
		if errors.As(err, &metaKeyNotFound) {
			return false, nil
		}
		return false, err
	}
	so.Close()
	return true, nil
}

// InsertEntry writes value under key in the named database, opening it (and
// loading its key, if secure) as needed. It returns an error if the system is
// shutting down or the database is inactive.
func InsertEntry(dbName string, key string, value []byte) error {
	ctx := context.Background()
	startTime := time.Now()

	if err := ValidateKey(key); err != nil {
		return err
	}

	// Check if we're shutting down
	if IsShuttingDown() {
		return errors.New("system is shutting down - operation rejected")
	}

	dbObject, err := getMetaDbObject(dbName)
	if err != nil {
		return err
	}
	if !dbObject.Active {
		return errors.New(dbName + " - " + errDbInactive)
	}
	dbKey, err := getDbKey(dbName, dbObject)
	if err != nil {
		return err
	}
	dbPath := dbObject.location()
	pool := GetConnectionPool()
	var db *badger.DB
	if dbObject.Secure {
		db, err = pool.GetExisting(dbPath, dbKey)
	} else {
		db, err = pool.GetExisting(dbPath, nil)
	}
	if err != nil {
		return err
	}
	defer pool.Release(dbPath)

	err = setDbEntry([]byte(key), value, db)
	duration := time.Since(startTime)
	success := err == nil
	activeMetrics().RecordOperation(ctx, "write", dbName, duration, success)
	if !success {
		log.Printf("Write operation failed for %s:%s after %v\n", dbName, describeKey(key), duration)
	}
	return err
}

// Close releases this handle's connection-pool reference. Callers that obtain a
// *Storage from GetStorageObject must call Close (typically via defer) when done,
// otherwise the connection stays pinned and the pool can never reclaim it. It is
// safe to call on a handle that is not pool-managed (poolKey == ""), and safe to
// call more than once.
func (t *Storage) Close() {
	if t.poolKey == "" || !t.released.CompareAndSwap(false, true) {
		return
	}
	GetConnectionPool().Release(t.poolKey)
}

// InsertEntry writes value under key in this database.
func (t *Storage) InsertEntry(key string, value []byte) error {
	if err := ValidateKey(key); err != nil {
		return err
	}
	return setDbEntry([]byte(key), value, t.db)
}

// UpdateEntry writes value under key in the named database. It is an alias for
// InsertEntry: writes are upserts.
func UpdateEntry(dbName string, key string, value []byte) error {
	return InsertEntry(dbName, key, value)
}

// UpdateEntry writes value under key in this database (an upsert).
func (t *Storage) UpdateEntry(key string, value []byte) error {
	if err := ValidateKey(key); err != nil {
		return err
	}
	return setDbEntry([]byte(key), value, t.db)
}

// RemoveEntry deletes key from the named database. It returns an error if the
// database is inactive.
func RemoveEntry(dbName string, key string) error {
	ctx := context.Background()
	startTime := time.Now()

	if err := ValidateKey(key); err != nil {
		return err
	}

	if IsShuttingDown() {
		return errors.New("system is shutting down - operation rejected")
	}

	dbObject, err := getMetaDbObject(dbName)
	if err != nil {
		return err
	}
	if !dbObject.Active {
		return errors.New(dbName + " - " + errDbInactive)
	}
	dbKey, err := getDbKey(dbName, dbObject)
	if err != nil {
		return err
	}
	dbPath := dbObject.location()
	pool := GetConnectionPool()

	var db *badger.DB
	if dbObject.Secure {
		db, err = pool.GetExisting(dbPath, dbKey)
	} else {
		db, err = pool.GetExisting(dbPath, nil)
	}
	if err != nil {
		return err
	}
	defer pool.Release(dbPath)

	err = db.Update(func(txn *badger.Txn) error {
		return txn.Delete([]byte(key))
	})
	duration := time.Since(startTime)
	success := err == nil
	activeMetrics().RecordOperation(ctx, "delete", dbName, duration, success)
	if err != nil {
		return err
	}
	_ = writeMetaEvent(EventTypeDelete, "Deleted entry: "+dbName+":"+describeKey(key))
	return err
}

// RemoveEntry deletes key from this database and records a delete event.
func (t *Storage) RemoveEntry(key string) error {
	if err := ValidateKey(key); err != nil {
		return err
	}
	err := t.db.Update(func(txn *badger.Txn) error {
		return txn.Delete([]byte(key))
	})
	_ = writeMetaEvent(EventTypeDelete, "Deleted entry: "+t.file+":"+describeKey(key))
	return err

}

// RemoveEntries deletes all of keys from this database in a single batch and
// records one delete event, rather than the transaction and event per key a
// RemoveEntry loop would cost. Removing a key that isn't there is not an
// error.
//
// A failed flush may have already applied some of the deletes, so the batch is
// not atomic. Deletes are idempotent, so a caller that retries the whole slice
// after an error still ends up in the right place.
func (t *Storage) RemoveEntries(keys []string) error {
	if len(keys) == 0 {
		return nil
	}
	if err := batchDeleteGeneric(context.Background(), keys, t.db); err != nil {
		return err
	}
	_ = writeMetaEvent(EventTypeDelete, "Deleted batch data from db: "+t.file)
	return nil
}

// Sync fsyncs this database's write-ahead log and value log. User databases do
// not fsync every write (the keyring and catalog do), so a caller that needs
// what it has written to survive a power cut — or to be in a block-level
// snapshot taken straight after — calls this once it has finished writing.
func (t *Storage) Sync() error {
	return t.db.Sync()
}

// ReclaimValueLog rewrites value-log files that are mostly garbage, so that the
// space of values since overwritten or deleted goes back to the disk, and reports
// how many it rewrote. At most maxFiles are rewritten per call (a file can be as
// large as MaxValueBytes), so the cost of one call is bounded and a caller that
// makes it regularly keeps pace with what is being written.
//
// Badger never does this by itself, and a value over its 1 MiB threshold is
// stored in the value log and not in the LSM tree: rewriting a big value on every
// save left every earlier copy on disk for good (review round 5, M5: 120 saves of
// a 5 MB key were 600 MB). It is safe to call while the database is being written
// to. A call made while another is running does nothing.
//
// Badger picks the files to rewrite from statistics that its LSM compactions
// collect, so what this reclaims depends on those running: with a store that
// holds small keys too, which a cache store does, they do. A database whose only
// writes are a few huge values does not compact, and nothing is reclaimed from it.
func (t *Storage) ReclaimValueLog(maxFiles int) (rewritten int, err error) {
	for rewritten < maxFiles {
		switch err := t.db.RunValueLogGC(valueLogDiscardRatio); {
		case err == nil:
			rewritten++
		case errors.Is(err, badger.ErrNoRewrite), errors.Is(err, badger.ErrRejected):
			// Nothing to reclaim, or a rewrite already under way.
			return rewritten, nil
		default:
			return rewritten, err
		}
	}
	return rewritten, nil
}

// valueLogDiscardRatio is the share of a value-log file that must be garbage for
// ReclaimValueLog to rewrite it.
const valueLogDiscardRatio = 0.5

// IsDatabaseSecure reports whether the named database is encrypted at rest.
func IsDatabaseSecure(dbName string) (bool, error) {
	dbObject, err := getMetaDbObject(dbName)
	if err != nil {
		return false, err
	}
	return dbObject.Secure, nil
}

// SyncDatabase is Storage.Sync for the named database. It returns an error if
// the database is inactive.
func SyncDatabase(dbName string) error {
	dbObject, err := getMetaDbObject(dbName)
	if err != nil {
		return err
	}
	if !dbObject.Active {
		return errors.New(dbName + " - " + errDbInactive)
	}
	dbKey, err := getDbKey(dbName, dbObject)
	if err != nil {
		return err
	}
	dbPath := dbObject.location()
	pool := GetConnectionPool()
	var db *badger.DB
	if dbObject.Secure {
		db, err = pool.GetExisting(dbPath, dbKey)
	} else {
		db, err = pool.GetExisting(dbPath, nil)
	}
	if err != nil {
		return err
	}
	defer pool.Release(dbPath)
	return db.Sync()
}

// ApplyBatch writes entries and removes removals in this database as one
// change that a crash cannot leave half done. A name in both is written, not
// removed.
//
// One that fits in a single transaction, which a save of what has changed almost
// always does, is applied as one. A change too big for that is applied by staging
// it (see applyStaged): written whole under a reserved prefix, committed by one small
// transaction, and then rolled forward into place, with RecoverStaged finishing it
// after a crash. Until the commit a crash leaves the database exactly as it was, and
// after it, exactly as it will be: a reader that recovers first never sees a mix of
// the two. Applied in pieces, as it used to be (entries first, then removals), a crash
// part-way left the keys of one MULTI restored from different moments (review round
// 16, R16-13).
func (t *Storage) ApplyBatch(entries map[string][]byte, removals []string) error {
	// Before anything is written: a key Badger would refuse part-way through
	// must not leave the part before it behind.
	if err := validateBatchKeys(entries); err != nil {
		return err
	}
	if err := validateBatchValues(entries); err != nil {
		return err
	}
	removals = withoutKeys(removals, entries)
	if len(entries) == 0 && len(removals) == 0 {
		return nil
	}
	err := t.db.Update(func(txn *badger.Txn) error {
		for _, k := range removals {
			if err := txn.Delete([]byte(k)); err != nil {
				return err
			}
		}
		for k, v := range entries {
			if err := txn.Set([]byte(k), v); err != nil {
				return err
			}
		}
		return nil
	})
	if errors.Is(err, badger.ErrTxnTooBig) {
		return t.applyStaged(entries, removals)
	}
	if err == nil {
		_ = writeMetaEvent(EventTypeWrite, "Applied batch to db: "+t.file)
	}
	return err
}

// stagePrefix is the namespace a change too big for one transaction is staged under (see
// applyStaged). It starts with a NUL, which no key a cache store or a client makes does, and
// ValidateKey refuses a key that starts with it, so nothing else can be mistaken for staging
// and staging cannot be forged through the entry calls. Iterations (Each, All, AllReadable)
// leave it out.
const stagePrefix = "\x00kv-stage\x00"

// stageIDLen is the length of a stage's id, which follows the prefix: a time in nanoseconds in
// 16 hex digits and a 4-digit sequence, so that stages sort in the order they were begun.
const stageIDLen = 20

var stageSeq atomic.Uint64

func newStageID() string {
	return fmt.Sprintf("%016x%04x", time.Now().UnixNano(), stageSeq.Add(1)&0xffff)
}

// stageDataKey is where the value of the i-th entry of stage id is held until it is rolled
// forward; stageCommitKey is the commit record, whose value lists every key the change writes
// or removes, in the order they are applied.
func stageDataKey(id string, i int) []byte {
	k := make([]byte, 0, len(stagePrefix)+stageIDLen+9)
	k = append(k, stagePrefix...)
	k = append(k, id...)
	k = append(k, 'd')
	return binary.BigEndian.AppendUint64(k, uint64(i))
}

func stageCommitKey(id string) []byte {
	return []byte(stagePrefix + id + "c")
}

func isStageKey(k []byte) bool {
	return len(k) > 0 && k[0] == 0 && bytes.HasPrefix(k, []byte(stagePrefix))
}

// stageLocks serialises the staged changes of one database (by the path of its directory): a
// recovery that found another's stage half written would discard it.
var stageLocks sync.Map

func stageLock(path string) *sync.Mutex {
	m, _ := stageLocks.LoadOrStore(path, &sync.Mutex{})
	return m.(*sync.Mutex)
}

// Manifest operations: an entry to write (its value staged under stageDataKey of its index)
// and a key to remove.
const (
	stageOpSet    = 'S'
	stageOpDelete = 'D'
)

type stageOp struct {
	op  byte
	key string
}

func appendStageOp(m []byte, op byte, key string) []byte {
	m = append(m, op)
	m = binary.AppendUvarint(m, uint64(len(key)))
	return append(m, key...)
}

func parseStageManifest(m []byte) ([]stageOp, error) {
	var ops []stageOp
	for len(m) > 0 {
		op := m[0]
		n, w := binary.Uvarint(m[1:])
		if (op != stageOpSet && op != stageOpDelete) || w <= 0 || uint64(len(m)-1-w) < n {
			return nil, errors.New("the commit record of a staged change is damaged")
		}
		ops = append(ops, stageOp{op: op, key: string(m[1+w : 1+w+int(n)])})
		m = m[1+w+int(n):]
	}
	return ops, nil
}

// applyStaged applies a change too big for one transaction so that a crash cannot leave it
// half done. Every entry is first written whole under the staging prefix, none of it visible as
// a key; the stage is synced; then one small transaction writes the commit record, a list of
// the keys the change writes and removes. That is the moment the change happens: before it a
// crash leaves the database as it was (RecoverStaged discards the stage), and after it
// RecoverStaged finishes the job. The change is then rolled forward into place in as many
// transactions as it takes, each of which writes a key and deletes its staged copy, so that
// what is left staged is exactly what is not yet applied, and the commit record goes last.
//
// The cost is that a change this big is written twice, and needs the room for both for a while;
// the many small ones that fit in one transaction are not affected. The order of the roll-forward
// (expiry entries first, then the rest, then the removals) no longer protects against a crash,
// since recovery completes the change before anything reads it, and is kept only because it is
// harmless.
func (t *Storage) applyStaged(entries map[string][]byte, removals []string) error {
	mu := stageLock(t.path)
	mu.Lock()
	defer mu.Unlock()
	if err := t.recoverStagedLocked(); err != nil {
		return err
	}

	id := newStageID()
	keys := expiryFirst(entries)
	var manifest []byte
	for _, k := range keys {
		manifest = appendStageOp(manifest, stageOpSet, k)
	}
	for _, k := range removals {
		manifest = appendStageOp(manifest, stageOpDelete, k)
	}
	if len(manifest) > maxEntryValueBytes {
		return &ValidationError{Field: "batch", Code: 6, Message: "the keys of a change are more than " + strconv.Itoa(maxEntryValueBytes) + " bytes in all"}
	}

	wb := t.db.NewWriteBatch()
	defer wb.Cancel()
	for i, k := range keys {
		if err := wb.Set(stageDataKey(id, i), entries[k]); err != nil {
			t.discardStaged([]string{id})
			return err
		}
	}
	if err := wb.Flush(); err != nil {
		t.discardStaged([]string{id})
		return err
	}
	if err := applyCrashPoint("staged"); err != nil {
		return err
	}
	// The staged values are on disk before the record that says they are all there.
	if err := t.db.Sync(); err != nil {
		t.discardStaged([]string{id})
		return err
	}
	if err := t.db.Update(func(txn *badger.Txn) error { return txn.Set(stageCommitKey(id), manifest) }); err != nil {
		t.discardStaged([]string{id})
		return err
	}
	if err := applyCrashPoint("committed"); err != nil {
		return err
	}
	if err := t.rollForwardStaged(id, manifest, false); err != nil {
		return err
	}
	_ = writeMetaEvent(EventTypeWrite, "Wrote batch data to db: "+t.file)
	return nil
}

// rollForwardStaged applies the committed stage id, whose manifest it is given, and deletes the
// commit record. Each key is written and its staged copy deleted in one transaction, so a
// repeat after a crash only does what is left. With lenient, a staged value that is missing is
// taken to have been applied already (recovery); without it, it is an error, since the stage is
// one this process has just written and nothing else removes it.
func (t *Storage) rollForwardStaged(id string, manifest []byte, lenient bool) error {
	ops, err := parseStageManifest(manifest)
	if err != nil {
		return err
	}
	txn := t.db.NewTransaction(true)
	defer func() { txn.Discard() }()
	chunks := 0
	commit := func() error {
		if err := txn.Commit(); err != nil {
			return err
		}
		txn = t.db.NewTransaction(true)
		chunks++
		return applyCrashPoint("applying")
	}
	index := 0
	for _, o := range ops {
		var dataKey []byte
		if o.op == stageOpSet {
			dataKey = stageDataKey(id, index)
			index++
		}
		for attempt := 0; ; attempt++ {
			err := applyStageOp(txn, o, dataKey, lenient)
			if errors.Is(err, badger.ErrTxnTooBig) && attempt == 0 {
				if err := commit(); err != nil {
					return err
				}
				continue
			}
			if err != nil {
				return err
			}
			break
		}
	}
	if err := txn.Commit(); err != nil {
		return err
	}
	if err := applyCrashPoint("applied"); err != nil {
		return err
	}
	return t.db.Update(func(txn *badger.Txn) error { return txn.Delete(stageCommitKey(id)) })
}

func applyStageOp(txn *badger.Txn, o stageOp, dataKey []byte, lenient bool) error {
	if o.op == stageOpDelete {
		return txn.Delete([]byte(o.key))
	}
	item, err := txn.Get(dataKey)
	if errors.Is(err, badger.ErrKeyNotFound) && lenient {
		return nil // applied before the crash
	}
	if err != nil {
		return err
	}
	val, err := item.ValueCopy(nil)
	if err != nil {
		return err
	}
	if err := txn.Set([]byte(o.key), val); err != nil {
		return err
	}
	return txn.Delete(dataKey)
}

// RecoverStaged finishes what a crash cut short in a change too big for one transaction: a stage
// whose commit record was written is rolled forward, and one that was not is discarded, so the
// database is left as one change or the other and never a mix. A caller that reads a database that
// ApplyBatch may have been writing when the process died (the load of the cache store) calls it
// first. It is a read of one prefix when there is nothing to do. It must not be called while a
// change is being applied to the same database by another goroutine, and it is not: it takes the
// lock applyStaged holds.
func (t *Storage) RecoverStaged() error {
	mu := stageLock(t.path)
	mu.Lock()
	defer mu.Unlock()
	return t.recoverStagedLocked()
}

func (t *Storage) recoverStagedLocked() error {
	type stage struct {
		committed bool
		keys      [][]byte
	}
	stages := map[string]*stage{}
	err := t.db.View(func(txn *badger.Txn) error {
		opts := badger.DefaultIteratorOptions
		opts.PrefetchValues = false
		opts.Prefix = []byte(stagePrefix)
		it := txn.NewIterator(opts)
		defer it.Close()
		for it.Rewind(); it.Valid(); it.Next() {
			k := it.Item().KeyCopy(nil)
			if len(k) < len(stagePrefix)+stageIDLen+1 {
				continue
			}
			id := string(k[len(stagePrefix) : len(stagePrefix)+stageIDLen])
			st := stages[id]
			if st == nil {
				st = &stage{}
				stages[id] = st
			}
			st.keys = append(st.keys, k)
			if k[len(stagePrefix)+stageIDLen] == 'c' {
				st.committed = true
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	ids := make([]string, 0, len(stages))
	for id := range stages {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		if !stages[id].committed {
			t.discardStaged([]string{id})
			log.Printf("kv: discarded a change to %s that was staged but never committed (the process stopped part-way); the database is as it was before it", t.file)
			continue
		}
		var manifest []byte
		err := t.db.View(func(txn *badger.Txn) error {
			item, err := txn.Get(stageCommitKey(id))
			if err != nil {
				return err
			}
			manifest, err = item.ValueCopy(nil)
			return err
		})
		if err != nil {
			return err
		}
		if err := t.rollForwardStaged(id, manifest, true); err != nil {
			return err
		}
		log.Printf("kv: finished a change to %s that was committed and cut short (the process stopped part-way)", t.file)
	}
	return nil
}

// discardStaged deletes every key of the given stages, best effort: what is left is found and
// discarded by the next recovery.
func (t *Storage) discardStaged(ids []string) {
	for _, id := range ids {
		prefix := []byte(stagePrefix + id)
		var keys [][]byte
		_ = t.db.View(func(txn *badger.Txn) error {
			opts := badger.DefaultIteratorOptions
			opts.PrefetchValues = false
			opts.Prefix = prefix
			it := txn.NewIterator(opts)
			defer it.Close()
			for it.Rewind(); it.Valid(); it.Next() {
				keys = append(keys, it.Item().KeyCopy(nil))
			}
			return nil
		})
		wb := t.db.NewWriteBatch()
		for _, k := range keys {
			_ = wb.Delete(k)
		}
		_ = wb.Flush()
		wb.Cancel()
	}
}

// applyCrashPoint is called between the phases of applyStaged ("staged", "committed", after each
// transaction of the roll-forward as "applying", and "applied"). A test sets it to return an
// error, which stops the apply there as a crash would, to look at what is on disk at that point.
// nil in production.
var applyCrashPointHook func(phase string) error

func applyCrashPoint(phase string) error {
	if applyCrashPointHook == nil {
		return nil
	}
	return applyCrashPointHook(phase)
}

// SetApplyCrashPoint installs a function called between the phases of a staged change, whose
// error stops it there as a crash would; nil removes it. It is for tests of what a crash leaves
// (the cache store's, in another package), and returns what it replaced.
func SetApplyCrashPoint(hook func(phase string) error) (previous func(phase string) error) {
	previous = applyCrashPointHook
	applyCrashPointHook = hook
	return previous
}

// expiryFirst lists entries' keys with the expiry entries ("e:") ahead of the
// rest, in the order they are applied.
func expiryFirst(entries map[string][]byte) []string {
	ordered := make([]string, 0, len(entries))
	for k := range entries {
		if strings.HasPrefix(k, "e:") {
			ordered = append(ordered, k)
		}
	}
	for k := range entries {
		if !strings.HasPrefix(k, "e:") {
			ordered = append(ordered, k)
		}
	}
	return ordered
}

// maxEntryValueBytes is the largest value Badger accepts: its ValueLogFileSize,
// which no database here overrides. A larger one is refused by txn.Set, so in a
// batch it must be found before the first write, as a bad key is (review
// round 5, H2).
var maxEntryValueBytes = int(badger.DefaultOptions("").ValueLogFileSize)

// MaxValueBytes is the size above which a value cannot be stored in a database:
// a caller that builds a batch can set aside what would be refused, rather than
// have the whole batch fail on it.
func MaxValueBytes() int { return maxEntryValueBytes }

// MaxKeyBytes is the length above which a key cannot be stored in a database: Badger refuses a longer
// one, and a batch holding one fails whole. The key counts as stored, with any prefix a caller adds.
func MaxKeyBytes() int { return maxEntryKeyBytes }

const (
	// maxEntryKeyBytes is the longest key Badger accepts.
	maxEntryKeyBytes = 65000
	// badgerReservedPrefix is the namespace Badger keeps for itself; it refuses
	// to store a key that starts with it.
	badgerReservedPrefix = "!badger!"
)

// validateBatchKeys checks every key a batch holds against what Badger will
// accept — non-empty, within the length limit, outside its reserved namespace —
// so that a bad key is found before the first write rather than part-way through
// a batch already partly committed.
func validateBatchKeys(entries map[string][]byte) error {
	for key := range entries {
		if err := ValidateKey(key); err != nil {
			return err
		}
	}
	return nil
}

// ValidateKey is what a database accepts of a key: non-empty, within the length limit, outside its
// reserved namespace. The single-entry writes (InsertEntry, UpdateEntry, RemoveEntry, and the Storage
// methods) check it before they open or touch anything, as the batch does, so that a bad key is a
// *ValidationError that a caller can answer as a bad argument, and not Badger's own error, which carries a
// hex dump of the key and which no caller can tell from an internal fault (review round 13, R13-L4).
func ValidateKey(key string) error {
	switch {
	case key == "":
		return &ValidationError{Field: "key", Code: 1, Message: "an entry has an empty key", Wrapped: badger.ErrEmptyKey}
	case len(key) > maxEntryKeyBytes:
		return &ValidationError{Field: "key", Code: 2, Message: "an entry's key is longer than " + strconv.Itoa(maxEntryKeyBytes) + " bytes", Wrapped: badger.ErrInvalidKey}
	case strings.HasPrefix(key, badgerReservedPrefix):
		return &ValidationError{Field: "key", Code: 3, Message: "an entry's key starts with the reserved prefix " + badgerReservedPrefix, Wrapped: badger.ErrBannedKey}
	case strings.HasPrefix(key, stagePrefix):
		return &ValidationError{Field: "key", Code: 5, Message: "an entry's key starts with the prefix this library stages big changes under", Wrapped: badger.ErrBannedKey}
	}
	return nil
}

// validateBatchValues is validateBatchKeys for values. Badger refuses a value
// over its limit when it is set, and a batch applied as several transactions has
// by then committed the ones before it; the key is not named, as the others
// above do not name theirs.
func validateBatchValues(entries map[string][]byte) error {
	for _, val := range entries {
		if len(val) > maxEntryValueBytes {
			return &ValidationError{Field: "value", Code: 4, Message: "an entry's value is larger than " + strconv.Itoa(maxEntryValueBytes) + " bytes"}
		}
	}
	return nil
}

// batchInsertAtomic writes entries in one transaction, which Badger applies
// completely or not at all. batchInsertGeneric's WriteBatch, by contrast, splits
// a large batch into several transactions that commit separately, so an error
// part-way leaves the earlier ones durable.
func batchInsertAtomic(db *badger.DB, entries map[string][]byte) error {
	if len(entries) == 0 {
		return nil
	}
	err := db.Update(func(txn *badger.Txn) error {
		for key, val := range entries {
			if err := txn.Set([]byte(key), val); err != nil {
				return err
			}
		}
		return nil
	})
	if errors.Is(err, badger.ErrTxnTooBig) {
		return fmt.Errorf("batch of %d entries is too big for one all-or-nothing write (split it into smaller batches): %w", len(entries), err)
	}
	return err
}

// withoutKeys returns keys without any that are also keys of entries.
func withoutKeys(keys []string, entries map[string][]byte) []string {
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		if _, ok := entries[k]; !ok {
			out = append(out, k)
		}
	}
	return out
}

// BatchInsert writes all entries to the named database as one all-or-nothing
// change: either every entry is stored or none is. Every key is checked before
// anything is written, and the writes go in a single transaction. A batch too
// big for one transaction (about 15% of the memtable, roughly 10 MB of data) is
// refused with an error wrapping badger.ErrTxnTooBig and nothing written; split
// it, accepting that the parts are then separate changes. It returns an error if
// the database is inactive.
func BatchInsert(dbName string, entries map[string][]byte) error {
	if IsShuttingDown() {
		return errors.New("system is shutting down - operation rejected")
	}
	if err := validateBatchKeys(entries); err != nil {
		return err
	}
	dbObject, err := getMetaDbObject(dbName)
	if err != nil {
		return err
	}
	if !dbObject.Active {
		return errors.New(dbName + " - " + errDbInactive)
	}
	dbKey, err := getDbKey(dbName, dbObject)
	if err != nil {
		return err
	}
	dbPath := dbObject.location()

	var db *badger.DB
	pool := GetConnectionPool()
	if dbObject.Secure {
		db, err = pool.GetExisting(dbPath, dbKey)
	} else {
		db, err = pool.GetExisting(dbPath, nil)
	}
	if err != nil {
		return err
	}
	defer pool.Release(dbPath)

	return batchInsertAtomic(db, entries)
}

// BatchInsert writes all entries to this database in a batch and records a write
// event. It is the bulk loader: a batch too large for one transaction is
// committed as several, so — unlike the package-level BatchInsert, which is
// all-or-nothing and refuses what does not fit — an error part-way (the database
// closing, a full disk) can leave the earlier ones durable. Every key is checked
// before the first write, so a bad key can no longer be that error.
func (t *Storage) BatchInsert(entries *map[string][]byte) error {
	if err := validateBatchKeys(*entries); err != nil {
		return err
	}
	err := batchInsertGeneric(context.Background(), entries, t.db)
	_ = writeMetaEvent(EventTypeWrite, "Wrote batch data to db: "+t.file)
	return err
}

// GetEntry reads the value stored under key in the named database. It returns
// an error if the system is shutting down or the database is inactive.
func GetEntry(dbName string, key string) ([]byte, error) {
	ctx := context.Background()
	startTime := time.Now()

	if IsShuttingDown() {
		return nil, errors.New("system is shutting down - operation rejected")
	}

	dbObject, err := getMetaDbObject(dbName)
	if err != nil {
		return nil, err
	}
	if !dbObject.Active {
		return nil, errors.New(dbName + " - " + errDbInactive)
	}
	dbKey, err := getDbKey(dbName, dbObject)
	if err != nil {
		return nil, err
	}

	dbPath := dbObject.location()
	pool := GetConnectionPool()
	var db *badger.DB
	if dbObject.Secure {
		db, err = pool.GetExisting(dbPath, dbKey)
	} else {
		db, err = pool.GetExisting(dbPath, nil)
	}
	if err != nil {
		return nil, err
	}
	defer pool.Release(dbPath)

	value, err := getDbEntry([]byte(key), db)
	duration := time.Since(startTime)
	success := err == nil

	activeMetrics().RecordOperation(ctx, "read", dbName, duration, success)
	return value, err
}

// GetEntry reads the value stored under key in this database.
func (t *Storage) GetEntry(key string) ([]byte, error) {
	return getDbEntry([]byte(key), t.db)
}

// eachIteratorOptions is how Each iterates: keys only, the value of each entry
// read when it is reached (and copied one at a time below). PrefetchSize 64 with
// PrefetchValues left on read the values of the next 64 entries ahead, so 48
// values of 8 MiB left 561 MiB in use at the first callback, against what the doc
// comment says about holding only the current entry (review round 7, R7-14).
func eachIteratorOptions() badger.IteratorOptions {
	opts := badger.DefaultIteratorOptions
	opts.PrefetchValues = false
	return opts
}

// Each calls fn for every key-value pair in this database, in key order, from
// one consistent snapshot. Unlike All it holds only the current entry in
// memory, so it is the way to read a database that may not fit in RAM. The
// value passed to fn is a copy and may be kept. Iteration stops at the first
// error fn returns, or when ctx is done (checked between entries).
func (t *Storage) Each(ctx context.Context, fn func(key string, value []byte) error) error {
	return t.db.View(func(txn *badger.Txn) error {
		it := txn.NewIterator(eachIteratorOptions())
		defer it.Close()
		for it.Rewind(); it.Valid(); it.Next() {
			if err := ctx.Err(); err != nil {
				return err
			}
			item := it.Item()
			if isStageKey(item.Key()) {
				continue
			}
			value, err := item.ValueCopy(nil)
			if err != nil {
				return err
			}
			if err := fn(string(item.KeyCopy(nil)), value); err != nil {
				return err
			}
		}
		return nil
	})
}

// All returns every key-value pair in this database as a map. It buffers the whole
// database; use Each for anything that may be large.
//
// A value Badger cannot read (see AllReadable) is left out and logged, one line each. A
// caller that has to know which were left out, as the load of the cache store does, uses
// AllReadable.
func (t *Storage) All() (map[string][]byte, error) {
	m, unreadable, err := t.AllReadable()
	for _, k := range unreadable {
		log.Printf("kv: the value of %q could not be read and is left out", k)
	}
	return m, err
}

// AllReadable is All that also returns the keys whose values Badger could not read: a
// value-log entry that is cut off or fails its checksum comes back from the iterator as an
// empty value with no error, which All used to drop without a word (review round 13,
// R13-M2). Those keys are not in the map, and are not returned as empty values that a
// reader would take for ones that were stored.
//
// It reads on the calling goroutine with one iterator. It used to be a Badger Stream,
// whose worker goroutines a damaged table could make panic (a slice out of range in
// the block iterator): nothing here could recover a panic on a goroutine of Badger's, so
// the process died, and --on-load-failure could not apply, since the load never returned
// (R13-M1). Here such a panic is turned into the error returned.
func (t *Storage) AllReadable() (m map[string][]byte, unreadable []string, err error) {
	defer func() {
		if r := recover(); r != nil {
			m, unreadable, err = nil, nil, fmt.Errorf("reading the database failed on damaged data: %v", r)
		}
	}()
	m = make(map[string][]byte)
	err = t.db.View(func(txn *badger.Txn) error {
		it := txn.NewIterator(eachIteratorOptions())
		defer it.Close()
		for it.Rewind(); it.Valid(); it.Next() {
			item := it.Item()
			if isStageKey(item.Key()) {
				continue
			}
			value, err := item.ValueCopy(nil)
			if err != nil {
				return err
			}
			if len(value) == 0 && item.ValueSize() > 0 {
				unreadable = append(unreadable, string(item.KeyCopy(nil)))
				continue
			}
			m[string(item.KeyCopy(nil))] = value
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return m, unreadable, nil
}

// ListDatabases returns the meta keys of all databases recorded in the meta
// database. It returns an error if a key rotation is in progress.
func ListDatabases() ([]string, error) {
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
	var dbList []string
	err = db.View(func(txn *badger.Txn) error {
		iterator := txn.NewIterator(badger.DefaultIteratorOptions)
		defer iterator.Close()
		prefix := []byte(prefixMetaDb)
		for iterator.Seek(prefix); iterator.ValidForPrefix(prefix); iterator.Next() {
			item := iterator.Item()
			key := string(item.Key())
			err := item.Value(func(v []byte) error {
				dbList = append(dbList, key)
				return nil
			})
			if err != nil {
				return err
			}
		}
		return nil
	})
	return dbList, err
}

// NewStorage wraps an already-open *badger.DB in a *Storage handle. The
// resulting handle is not pool-managed, so its Close is a no-op; the caller
// remains responsible for the underlying db's lifecycle.
func NewStorage(db *badger.DB, path string, file string, key []byte, rotating bool) *Storage {
	s := &Storage{
		db:   db,
		path: path,
		file: file,
		key:  key,
	}
	s.rotatingKey.Store(rotating)
	return s
}

// ListConfigurations returns the configuration persisted in the meta database.
func ListConfigurations() (*Config, error) {
	globalStateMu.RLock()
	defer globalStateMu.RUnlock()

	if metaStorage.rotatingKey.Load() {
		return nil, errors.New(errDbRotating)
	}

	dbEntry, err := getMetaEntry(prefixMetaConfig)
	if err != nil {
		return nil, err
	}
	config := &Config{}
	err = json.Unmarshal(dbEntry, config)
	if err != nil {
		return nil, err
	}
	return config, nil
}

// errConfigRequired is what a nil Config gets from ValidateConfig and UpdateConfigurationsBy.
var errConfigRequired = errors.New("config is required")

// ValidateConfig checks that config is safe to persist and act on: StorePath
// and MetaStore must be plain filesystem paths (no NUL or control characters,
// not absurdly long, and a directory if they already exist), and MetaFile must
// be a bare file name. StorePath is where CreateDatabase will put new
// databases, so garbage there turns into directories created in odd places.
func ValidateConfig(config *Config) error {
	if config == nil {
		return errConfigRequired
	}
	if err := validateConfigDir("store_path", config.StorePath, true); err != nil {
		return err
	}
	if err := validateConfigDir("meta_store", config.MetaStore, false); err != nil {
		return err
	}
	if config.MetaFile != "" {
		if err := checkPathChars("meta_file", config.MetaFile); err != nil {
			return err
		}
		if strings.ContainsAny(config.MetaFile, `/\`) || config.MetaFile == "." || config.MetaFile == ".." {
			return errors.New("meta_file must be a file name, not a path")
		}
	}
	return nil
}

const maxConfigPathLen = 4096

func checkPathChars(field, value string) error {
	if len(value) > maxConfigPathLen {
		return fmt.Errorf("%s is longer than %d bytes", field, maxConfigPathLen)
	}
	for _, r := range value {
		if r == 0 || unicode.IsControl(r) {
			return fmt.Errorf("%s contains a NUL or control character", field)
		}
	}
	return nil
}

func validateConfigDir(field, value string, required bool) error {
	if value == "" {
		if required {
			return fmt.Errorf("%s must not be empty", field)
		}
		return nil
	}
	if err := checkPathChars(field, value); err != nil {
		return err
	}
	if info, err := os.Stat(value); err == nil && !info.IsDir() {
		return fmt.Errorf("%s %q exists but is not a directory", field, value)
	}
	return nil
}

// CheckConfigWithinStore reports an error unless config's StorePath and
// MetaStore are the active StorePath itself or one of its immediate
// subdirectories. Callers acting on behalf of a remote client should apply it in
// addition to ValidateConfig: ValidateConfig only checks that a path is well
// formed, so without this a client could point new databases at any directory the
// server can write to. Embedding code that wants to relocate the data directory
// itself can skip it.
//
// The path is resolved first, symbolic links included, so a link inside the store
// cannot lead out of it (the check used to be on the text of the path). An
// immediate subdirectory is refused if it is, or would be taken for, a database of
// the server's own: the keyring (lock.db), a catalog (meta-*), or any directory
// that already holds a badger database (it has a MANIFEST), which is every
// database the server has made. Deeper paths are refused whether or not they
// exist (review round 6, G-N11).
func CheckConfigWithinStore(config *Config) error {
	if config == nil {
		return errors.New("config is required")
	}
	root, err := resolveForCheck(StorePath)
	if err != nil {
		return fmt.Errorf("resolving store path: %w", err)
	}
	for field, value := range map[string]string{"store_path": config.StorePath, "meta_store": config.MetaStore} {
		if value == "" {
			continue
		}
		resolved, err := resolveForCheck(value)
		if err != nil {
			return fmt.Errorf("%s: %w", field, err)
		}
		rel, err := filepath.Rel(root, resolved)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return fmt.Errorf("%s must be inside the server's store directory", field)
		}
		if rel == "." {
			continue
		}
		if strings.ContainsRune(rel, filepath.Separator) {
			return fmt.Errorf("%s may be the store directory or a directory directly inside it, not deeper", field)
		}
		if rel == lockDb || metaDirRE.MatchString(rel) {
			return fmt.Errorf("%s names the server's own keyring or catalog directory", field)
		}
		// A name databaseDirs skips without looking into: databases put there would be
		// invisible to the fresh-catalog guard, and an emptied catalog rebuilt over them
		// (review round 12, R12-L2).
		if isVolumeJunk(rel) {
			return fmt.Errorf("%s is named like something a volume or a file manager makes (%q), which the server does not look into for databases: pick another name", field, rel)
		}
		if _, err := os.Stat(filepath.Join(resolved, "MANIFEST")); err == nil {
			return fmt.Errorf("%s is the directory of an existing database", field)
		}
	}
	return nil
}

// CheckKeyPathOutsideStore refuses a keyring directory (KeyPath) that is the store directory (StorePath) or
// is inside it. A backup, a snapshot or a copy of the store would then carry cvc-key.pem with the data it
// protects, and with no KMS and no operator secret that file is the whole key derivation; docs/SECURITY.md
// says to keep the two apart, and nothing checked it (review round 15, R15-6). Both paths are resolved first,
// symbolic links included, and need not exist yet.
func CheckKeyPathOutsideStore() error {
	store, err := resolveForCheck(StorePath)
	if err != nil {
		return fmt.Errorf("resolving the store path: %w", err)
	}
	key, err := resolveForCheck(KeyPath)
	if err != nil {
		return fmt.Errorf("resolving the key path: %w", err)
	}
	rel, err := filepath.Rel(store, key)
	if err != nil {
		return nil // no common root: not inside
	}
	if rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))) {
		return fmt.Errorf("the key path %q is the store path or inside it (%q): a copy of the store would carry the key that protects it; give --key-path a directory of its own, outside --store-path", KeyPath, StorePath)
	}
	return nil
}

// resolveForCheck makes p absolute and follows every symbolic link in it, as far
// as it exists; what does not exist yet is appended as written. A dangling link is
// an error, not "not there yet": whatever it later points at is somewhere the
// check has not seen.
func resolveForCheck(p string) (string, error) {
	cur, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	rest := ""
	for {
		resolved, err := filepath.EvalSymlinks(cur)
		if err == nil {
			return filepath.Join(resolved, rest), nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		if _, lerr := os.Lstat(cur); lerr == nil {
			return "", fmt.Errorf("%s is a symbolic link that leads nowhere", cur)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", err
		}
		rest = filepath.Join(filepath.Base(cur), rest)
		cur = parent
	}
}

// UpdateConfigurations validates config (see ValidateConfig), persists it to the
// meta database and, on success, makes it the active in-memory configuration.
func UpdateConfigurations(config *Config) error {
	return UpdateConfigurationsBy(config, "")
}

// UpdateConfigurationsBy is UpdateConfigurations that records who asked, and what changed, in the log and in
// the audit event: the event said "Updating config" and nothing else, and a caller that may change this can
// stop new databases being encrypted (secure_new_db) or move where they are made (store_path); there was no
// way to tell afterwards what it had been or who had done it (review round 13, R13-N2). by is whatever names
// the caller to whoever reads the log: a verified client's identity, or an address; "" for code in this
// process.
func UpdateConfigurationsBy(config *Config, by string) error {
	if config == nil {
		return errConfigRequired
	}
	if err := ValidateConfig(config); err != nil {
		return err
	}

	globalStateMu.Lock()
	defer globalStateMu.Unlock()

	old, _ := getMetaConfig() // nil if there is none yet: everything is then a change
	changes := describeConfigChange(old, config)
	who := by
	if who == "" {
		who = "this process"
	}
	comment := fmt.Sprintf("Updating config (by %s): %s", who, changes)
	err := writeMetaConfig(config, comment)
	if err == nil {
		fxConfig = config
		log.Printf("Configuration updated by %s: %s", who, changes)
	}
	return err
}

// describeConfigChange lists the fields of next that differ from old, old value first, for the log and the
// audit event; "no change" if none. The paths are quoted and cut, as a log line is no place for a whole
// path of any length.
func describeConfigChange(old, next *Config) string {
	if old == nil {
		old = &Config{}
	}
	var parts []string
	if old.SecureNewDb != next.SecureNewDb {
		parts = append(parts, fmt.Sprintf("secure_new_db %t -> %t", old.SecureNewDb, next.SecureNewDb))
	}
	for _, f := range []struct{ name, from, to string }{
		{"store_path", old.StorePath, next.StorePath},
		{"meta_store", old.MetaStore, next.MetaStore},
		{"meta_file", old.MetaFile, next.MetaFile},
	} {
		if f.from != f.to {
			parts = append(parts, fmt.Sprintf("%s %.200q -> %.200q", f.name, f.from, f.to))
		}
	}
	if len(parts) == 0 {
		return "no change"
	}
	return strings.Join(parts, ", ")
}
