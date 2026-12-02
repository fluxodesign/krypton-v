package grpcserver

import (
	"context"
	"strings"
	"sync"
	"unicode/utf8"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/durationpb"

	kryptonkvv1 "github.com/fluxodesign/krypton-v/gen/kryptonkv/v1"
	"github.com/fluxodesign/krypton-v/internal/grpcguard"
	"github.com/fluxodesign/krypton-v/kryptonkv"
)

// metaDbKeyPrefix is the prefix kryptonkv puts on every database's meta-database
// key. ListDatabases returns those raw keys, but every other RPC takes a bare
// database name, so the prefix is stripped on the way out to keep the two
// consistent. It must match krytonkv's unexported prefixMetaDb.
const metaDbKeyPrefix = "fxstorage_db:"

// Server implements kryptonkvv1.KryptonKVServer, adapting each RPC to the
// equivalent kryptonkv library call.
type Server struct {
	kryptonkvv1.UnimplementedKryptonKVServer

	getAll getAllLimiter

	// reserved is the names of databases the server itself owns (the one the cache store
	// persists to, --persist-db): no RPC reads, writes or creates them, and ListDatabases
	// does not show them. See Reserve.
	reservedMu sync.RWMutex
	reserved   map[string]struct{}
}

// Limits on GetAll streams (review round 11, R11-L9). Each holds a pool reference for as long as it
// runs, and the pool has 256 of them to give: a caller that opened streams on distinct databases and
// read slowly (each within --grpc-send-timeout, which ends one that stops) pinned the pool, so every
// other open failed. A caller, and the server as a whole, have only so many at once. Vars so a test
// can make them small.
var (
	maxGetAllPerCaller = 8
	maxGetAllStreams   = 64
	errTooManyGetAlls  = status.Error(codes.ResourceExhausted, "too many GetAll streams open")
)

// getAllLimiter counts the GetAll streams that are open, in all and by caller.
type getAllLimiter struct {
	mu       sync.Mutex
	total    int
	byCaller map[string]int
}

// acquire takes a place for caller, returning the function that gives it back, or false if the caller
// or the server is at its limit.
func (l *getAllLimiter) acquire(caller string) (release func(), ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.total >= maxGetAllStreams || l.byCaller[caller] >= maxGetAllPerCaller {
		return nil, false
	}
	if l.byCaller == nil {
		l.byCaller = make(map[string]int)
	}
	l.total++
	l.byCaller[caller]++
	var once sync.Once
	return func() {
		once.Do(func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			l.total--
			if l.byCaller[caller]--; l.byCaller[caller] <= 0 {
				delete(l.byCaller, caller)
			}
		})
	}, true
}

// New returns a Server ready to be registered with a grpc.Server.
func New() *Server {
	return &Server{}
}

// Reserve marks databases as owned by the server: from then on every RPC that takes a
// database name refuses these, and ListDatabases leaves them out. The database the cache
// store persists to is such a one. It is an ordinary database to the library, so a caller
// with the full role could write entries into it that the next start loads whatever
// --maxmemory says (which a crash loop in a memory-capped container turned into an
// outage), read the whole cache's contents out of it, and write behind the RESP command
// layer's checks (review round 16, R16-3). The cache store's own listeners are how that
// data is read and changed. Call it before the server starts serving.
func (s *Server) Reserve(names ...string) {
	s.reservedMu.Lock()
	defer s.reservedMu.Unlock()
	if s.reserved == nil {
		s.reserved = make(map[string]struct{}, len(names))
	}
	for _, name := range names {
		s.reserved[name] = struct{}{}
	}
}

func (s *Server) isReserved(dbName string) bool {
	s.reservedMu.RLock()
	defer s.reservedMu.RUnlock()
	_, ok := s.reserved[dbName]
	return ok
}

// checkDbName is checkDbName for a request to this server: it also refuses a reserved name.
func (s *Server) checkDbName(dbName string) error {
	if err := checkDbName(dbName); err != nil {
		return err
	}
	if s.isReserved(dbName) {
		return status.Errorf(codes.PermissionDenied, "database %q belongs to the server (it is where the cache store is persisted) and is not available through this API; use the cache store's own listener", dbName)
	}
	return nil
}

func (s *Server) checkDbNameAndKey(dbName, key string) error {
	if err := s.checkDbName(dbName); err != nil {
		return err
	}
	return checkKey(key)
}

// CreateDatabase creates a new (optionally encrypted) database.
func (s *Server) CreateDatabase(_ context.Context, req *kryptonkvv1.CreateDatabaseRequest) (*kryptonkvv1.CreateDatabaseResponse, error) {
	if err := s.checkDbName(req.GetDbName()); err != nil {
		return nil, err
	}
	// The configuration's secure_new_db was stored and shown but never applied, so
	// a caller could create plaintext databases while it said true. It is applied
	// here, where a remote caller is making the choice; the library's own
	// CreateDatabase stays permissive for the embedding code and the operator's
	// own --persist-secure=false.
	if !req.GetSecure() {
		config, err := kryptonkv.ListConfigurations()
		if err != nil {
			return nil, toStatus(err)
		}
		if config != nil && config.SecureNewDb {
			return nil, status.Error(codes.FailedPrecondition,
				"secure_new_db is enabled: new databases must be created with secure=true (or turn the setting off with UpdateConfigurations)")
		}
	}
	if err := kryptonkv.CreateDatabase(req.GetDbName(), req.GetSecure()); err != nil {
		return nil, toStatus(err)
	}
	return &kryptonkvv1.CreateDatabaseResponse{}, nil
}

// InsertEntry writes a single key/value pair.
func (s *Server) InsertEntry(_ context.Context, req *kryptonkvv1.InsertEntryRequest) (*kryptonkvv1.InsertEntryResponse, error) {
	if err := s.checkDbNameAndKey(req.GetDbName(), req.GetKey()); err != nil {
		return nil, err
	}
	if err := kryptonkv.InsertEntry(req.GetDbName(), req.GetKey(), req.GetValue()); err != nil {
		return nil, toStatus(err)
	}
	return &kryptonkvv1.InsertEntryResponse{}, nil
}

// UpdateEntry overwrites the value at a key. Writes are upserts, so this
// succeeds whether or not the key already exists.
func (s *Server) UpdateEntry(_ context.Context, req *kryptonkvv1.UpdateEntryRequest) (*kryptonkvv1.UpdateEntryResponse, error) {
	if err := s.checkDbNameAndKey(req.GetDbName(), req.GetKey()); err != nil {
		return nil, err
	}
	if err := kryptonkv.UpdateEntry(req.GetDbName(), req.GetKey(), req.GetValue()); err != nil {
		return nil, toStatus(err)
	}
	return &kryptonkvv1.UpdateEntryResponse{}, nil
}

// RemoveEntry deletes a key. Deleting a key that does not exist is not an
// error, matching the underlying store's semantics.
func (s *Server) RemoveEntry(_ context.Context, req *kryptonkvv1.RemoveEntryRequest) (*kryptonkvv1.RemoveEntryResponse, error) {
	if err := s.checkDbNameAndKey(req.GetDbName(), req.GetKey()); err != nil {
		return nil, err
	}
	if err := kryptonkv.RemoveEntry(req.GetDbName(), req.GetKey()); err != nil {
		return nil, toStatus(err)
	}
	return &kryptonkvv1.RemoveEntryResponse{}, nil
}

// BatchInsert writes every entry in the request as one all-or-nothing batch.
func (s *Server) BatchInsert(_ context.Context, req *kryptonkvv1.BatchInsertRequest) (*kryptonkvv1.BatchInsertResponse, error) {
	if err := s.checkDbName(req.GetDbName()); err != nil {
		return nil, err
	}

	protoEntries := req.GetEntries()
	entries := make(map[string][]byte, len(protoEntries))
	for i, entry := range protoEntries {
		key := entry.GetKey()
		if raw := entry.GetRawKey(); len(raw) > 0 {
			// raw_key is the real key and key its display form (what GetAll sends, so that an export can be
			// imported back unchanged). A key that is not that form of it is a different key, and the one
			// stored silently was raw_key's: key "a" with raw_key "b" was stored as "b" (review round 13, R13-N1).
			if key != "" && key != strings.ToValidUTF8(string(raw), "\uFFFD") {
				return nil, status.Errorf(codes.InvalidArgument, "entry %d has a key and a raw_key that are not the same key (key is only the display form of raw_key)", i)
			}
			key = string(raw) // the exact bytes of a key that is not valid UTF-8
		}
		if key == "" {
			return nil, status.Errorf(codes.InvalidArgument, "entry %d has an empty key", i)
		}
		// The batch is a map, so a duplicate key would silently drop one of the
		// two values. Reject it rather than pick a winner.
		if _, dup := entries[key]; dup {
			return nil, status.Errorf(codes.InvalidArgument, "duplicate key %q at entry %d", key, i)
		}
		entries[key] = entry.GetValue()
	}

	// Also with no entries: it is what says the database is there. An empty batch answered OK for one that
	// does not exist (R13-N1).
	if err := kryptonkv.BatchInsert(req.GetDbName(), entries); err != nil {
		return nil, toStatus(err)
	}
	return &kryptonkvv1.BatchInsertResponse{Count: int32(len(entries))}, nil
}

// GetEntry reads the value stored at a key.
func (s *Server) GetEntry(_ context.Context, req *kryptonkvv1.GetEntryRequest) (*kryptonkvv1.GetEntryResponse, error) {
	if err := s.checkDbNameAndKey(req.GetDbName(), req.GetKey()); err != nil {
		return nil, err
	}
	value, err := kryptonkv.GetEntry(req.GetDbName(), req.GetKey())
	if err != nil {
		return nil, toStatus(err)
	}
	return &kryptonkvv1.GetEntryResponse{Value: value}, nil
}

// getAllCaller is who GetAll's per-caller limit counts the call under: its verified client
// certificate, else its address normalized as the throttle and the per-address caps do (an IPv6
// address as its /64). By the raw address a client that owns a /64 had the limit for each of its
// addresses, and eight of them took every place in the server (review round 12, R12-L8).
func getAllCaller(ctx context.Context) string {
	return grpcguard.NormalizeHost(grpcguard.ClientIdentity(ctx))
}

// GetAll streams every entry in a database, one message per entry, in key
// order, straight off a database iterator: only the entry being sent is held in
// memory, so the size of the database does not bound the server's memory (the
// earlier implementation buffered all of it in a map first). The stream flows
// at the client's pace, and a client that disconnects ends it.
func (s *Server) GetAll(req *kryptonkvv1.GetAllRequest, stream grpc.ServerStreamingServer[kryptonkvv1.Entry]) error {
	if err := s.checkDbName(req.GetDbName()); err != nil {
		return err
	}

	release, ok := s.getAll.acquire(getAllCaller(stream.Context()))
	if !ok {
		return errTooManyGetAlls
	}
	defer release()

	store, err := kryptonkv.GetStorageObject(req.GetDbName())
	if err != nil {
		return toStatus(err)
	}
	// Release the pool reference even if the client disconnects mid-stream.
	defer store.Close()

	err = store.Each(stream.Context(), func(key string, value []byte) error {
		return stream.Send(entryFor(key, value))
	})
	return toStatus(err)
}

// entryFor builds the Entry sent for a stored key. Entry.key is a proto string,
// and a string field that is not valid UTF-8 makes the whole message fail to
// marshal — so GetAll aborted at the first such key and every later entry was
// lost. The key is sent with invalid bytes replaced by U+FFFD for display, and
// the exact bytes in raw_key.
func entryFor(key string, value []byte) *kryptonkvv1.Entry {
	if utf8.ValidString(key) {
		return &kryptonkvv1.Entry{Key: key, Value: value}
	}
	return &kryptonkvv1.Entry{Key: strings.ToValidUTF8(key, "\uFFFD"), Value: value, RawKey: []byte(key)}
}

// ListDatabases returns the names of all known databases.
func (s *Server) ListDatabases(_ context.Context, _ *kryptonkvv1.ListDatabasesRequest) (*kryptonkvv1.ListDatabasesResponse, error) {
	keys, err := kryptonkv.ListDatabases()
	if err != nil {
		return nil, toStatus(err)
	}
	names := make([]string, 0, len(keys))
	for _, key := range keys {
		name := strings.TrimPrefix(key, metaDbKeyPrefix)
		if s.isReserved(name) {
			continue
		}
		names = append(names, name)
	}
	return &kryptonkvv1.ListDatabasesResponse{Names: names}, nil
}

// ListConfigurations returns the configuration persisted in the meta database.
func (s *Server) ListConfigurations(_ context.Context, _ *kryptonkvv1.ListConfigurationsRequest) (*kryptonkvv1.ListConfigurationsResponse, error) {
	config, err := kryptonkv.ListConfigurations()
	if err != nil {
		return nil, toStatus(err)
	}
	return &kryptonkvv1.ListConfigurationsResponse{Config: configToProto(config)}, nil
}

// UpdateConfigurations replaces the persisted configuration wholesale. Callers
// wanting a partial update must read-modify-write.
func (s *Server) UpdateConfigurations(ctx context.Context, req *kryptonkvv1.UpdateConfigurationsRequest) (*kryptonkvv1.UpdateConfigurationsResponse, error) {
	if req.GetConfig() == nil {
		return nil, status.Error(codes.InvalidArgument, "config is required")
	}
	config := configFromProto(req.GetConfig())
	// meta_store and meta_file are stored and used by nothing: the catalog is found through the keyring, not
	// through them. A caller that set them was told OK and nothing happened, which is worse than being told
	// they are not settable. An empty one is the current value (a caller that only means to change the other
	// settings need not echo them); one that differs is refused.
	if current, err := kryptonkv.ListConfigurations(); err == nil {
		if config.MetaStore == "" {
			config.MetaStore = current.MetaStore
		}
		if config.MetaFile == "" {
			config.MetaFile = current.MetaFile
		}
		if config.MetaStore != current.MetaStore || config.MetaFile != current.MetaFile {
			return nil, status.Error(codes.InvalidArgument, "meta_store and meta_file cannot be changed: nothing uses them (the catalog is found through the keyring); send the values ListConfigurations gave, or leave them empty")
		}
	}
	// A remote caller may adjust settings, but not relocate the server's data
	// directory to wherever the process can write.
	if err := kryptonkv.ValidateConfig(config); err != nil {
		return nil, status.Error(codes.InvalidArgument, safeText(err))
	}
	if err := kryptonkv.CheckConfigWithinStore(config); err != nil {
		return nil, status.Error(codes.InvalidArgument, safeText(err))
	}
	if err := kryptonkv.UpdateConfigurationsBy(config, grpcguard.ClientIdentity(ctx)); err != nil {
		return nil, toStatus(err)
	}
	return &kryptonkvv1.UpdateConfigurationsResponse{}, nil
}

// GetMetrics returns a snapshot of the process's operation counters and
// latency percentiles.
func (s *Server) GetMetrics(_ context.Context, _ *kryptonkvv1.GetMetricsRequest) (*kryptonkvv1.GetMetricsResponse, error) {
	collector, ok := kryptonkv.GetMetricsCollector().(*kryptonkv.SimpleMetricsCollector)
	if !ok {
		return nil, status.Error(codes.Unavailable, "metrics collection is not enabled")
	}
	m := collector.GetMetrics()
	return &kryptonkvv1.GetMetricsResponse{
		TotalOperations: m.TotalOperations,
		Created:         m.Created,
		Reads:           m.Reads,
		Writes:          m.Writes,
		Deletes:         m.Deletes,
		Errors:          m.Errors,
		DatabasesActive: m.DatabasesActive,
		MeanLatency:     durationpb.New(m.MeanLatency),
		P50Latency:      durationpb.New(m.P50Latency),
		P95Latency:      durationpb.New(m.P95Latency),
		P99Latency:      durationpb.New(m.P99Latency),
		Uptime:          durationpb.New(m.Uptime),
	}, nil
}

// Ping is a trivial liveness check independent of the standard gRPC health
// service registered alongside it.
func (s *Server) Ping(_ context.Context, _ *kryptonkvv1.PingRequest) (*kryptonkvv1.PingResponse, error) {
	return &kryptonkvv1.PingResponse{}, nil
}

// checkDbName rejects an empty database name up front. Without it the lookup
// would fail as a meta-key miss and surface as NotFound, which reads as "no
// such database" rather than "you forgot an argument".
func checkDbName(dbName string) error {
	if dbName == "" {
		return status.Error(codes.InvalidArgument, "db_name is required")
	}
	if err := kryptonkv.ValidateDbName(dbName); err != nil {
		return status.Error(codes.InvalidArgument, safeText(err))
	}
	return nil
}

func checkKey(key string) error {
	if key == "" {
		return status.Error(codes.InvalidArgument, "key is required")
	}
	// The same check the batch path makes: a key over 65,000 bytes, or in Badger's reserved namespace, is
	// a bad argument, and is refused here, not passed on for Badger to refuse with an error that answered
	// Internal and logged a hex dump of the key (review round 13, R13-L4).
	if err := kryptonkv.ValidateKey(key); err != nil {
		return status.Error(codes.InvalidArgument, safeText(err))
	}
	return nil
}

func configToProto(config *kryptonkv.Config) *kryptonkvv1.ConfigMessage {
	if config == nil {
		return nil
	}
	return &kryptonkvv1.ConfigMessage{
		StorePath:   config.StorePath,
		SecureNewDb: config.SecureNewDb,
		MetaStore:   config.MetaStore,
		MetaFile:    config.MetaFile,
	}
}

func configFromProto(msg *kryptonkvv1.ConfigMessage) *kryptonkv.Config {
	return &kryptonkv.Config{
		StorePath:   msg.GetStorePath(),
		SecureNewDb: msg.GetSecureNewDb(),
		MetaStore:   msg.GetMetaStore(),
		MetaFile:    msg.GetMetaFile(),
	}
}
