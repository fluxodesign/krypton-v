package grpcserver

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/proto"

	kryptonkvv1 "github.com/fluxodesign/krypton-v/gen/kryptonkv/v1"
	"github.com/fluxodesign/krypton-v/internal/grpcguard"
	"github.com/fluxodesign/krypton-v/kryptonkv"
)

const bufSize = 1024 * 1024

// kryptonkv keeps its store, keyring and metrics in package-level globals, and
// Startup/Shutdown are not re-entrant from outside the package (the connection
// pool's once cannot be reset). So the whole package shares one server and one
// store, brought up here; individual tests must stay sequential and use
// distinct database names.
var (
	testClient    kryptonkvv1.KryptonKVClient
	testHealthSrv *grpcguard.HealthServer
	testHealth    healthpb.HealthClient
)

func TestMain(m *testing.M) {
	os.Exit(runTests(m))
}

// runTests is split out of TestMain so the deferred cleanup still runs — the
// os.Exit that TestMain has to make would otherwise skip it.
func runTests(m *testing.M) int {
	dir, err := os.MkdirTemp("", "kryptonkv-grpcserver-")
	if err != nil {
		log.Fatalf("creating temp dir: %v", err)
	}
	defer func() { _ = os.RemoveAll(dir) }()

	// Startup only initialises a fresh store when StorePath does not exist yet,
	// so point it at a subdirectory of the temp dir rather than the temp dir
	// itself.
	kryptonkv.StorePath = filepath.Join(dir, "store") + string(os.PathSeparator)
	kryptonkv.KeyPath = filepath.Join(dir, "private")
	if err := os.Setenv("POOL_TIMEOUT_MS", "100"); err != nil {
		log.Fatalf("setting pool timeout: %v", err)
	}
	kryptonkv.Startup()
	// The default configuration has secure_new_db on, which makes CreateDatabase
	// refuse plaintext databases; most tests here want one.
	allowPlaintextDatabases()
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := kryptonkv.Shutdown(ctx, 30*time.Second); err != nil {
			log.Printf("shutdown error: %v", err)
		}
	}()

	lis := bufconn.Listen(bufSize)
	srv := grpc.NewServer()
	kryptonkvv1.RegisterKryptonKVServer(srv, New())
	testHealthSrv = NewHealthServer()
	healthpb.RegisterHealthServer(srv, testHealthSrv)
	go func() {
		if err := srv.Serve(lis); err != nil {
			log.Printf("bufconn server stopped: %v", err)
		}
	}()
	defer srv.Stop()

	conn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return lis.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		log.Fatalf("dialing bufconn: %v", err)
	}
	defer func() { _ = conn.Close() }()

	testClient = kryptonkvv1.NewKryptonKVClient(conn)
	testHealth = healthpb.NewHealthClient(conn)

	return m.Run()
}

func testContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// createDB creates a database for a single test and returns its name.
func createDB(t *testing.T, name string, secure bool) string {
	t.Helper()
	ctx := testContext(t)
	_, err := testClient.CreateDatabase(ctx, &kryptonkvv1.CreateDatabaseRequest{DbName: name, Secure: secure})
	assert.NoError(t, err)
	return name
}

func TestPing(t *testing.T) {
	resp, err := testClient.Ping(testContext(t), &kryptonkvv1.PingRequest{})
	assert.NoError(t, err)
	assert.NotNil(t, resp)
}

func TestHealthServing(t *testing.T) {
	resp, err := testHealth.Check(testContext(t), &healthpb.HealthCheckRequest{})
	assert.NoError(t, err)
	assert.Equal(t, healthpb.HealthCheckResponse_SERVING, resp.GetStatus())

	resp, err = testHealth.Check(testContext(t), &healthpb.HealthCheckRequest{Service: kryptonKVServiceName})
	assert.NoError(t, err)
	assert.Equal(t, healthpb.HealthCheckResponse_SERVING, resp.GetStatus())
}

// grpc-go's own health server keeps an entry for every service name a Watch has
// asked for until the process exits, and the health service needs no password:
// watching distinct names, one after another, grew the server without bound
// (review round 9, R9-H2). Ours must answer for its own names only.
func TestHealthWatchOfUnknownNamesIsNotRetained(t *testing.T) {
	// retained is how many service names grpc-go's health server is holding on to:
	// the keys of its unexported updates map.
	retained := func() int {
		f := reflect.ValueOf(testHealthSrv.Server).Elem().FieldByName("updates")
		return reflect.NewAt(f.Type(), unsafe.Pointer(f.UnsafeAddr())).Elem().Len()
	}
	watch := func(service string) healthpb.HealthCheckResponse_ServingStatus {
		ctx, cancel := context.WithTimeout(testContext(t), 10*time.Second)
		defer cancel()
		stream, err := testHealth.Watch(ctx, &healthpb.HealthCheckRequest{Service: service})
		require.NoError(t, err)
		resp, err := stream.Recv()
		require.NoError(t, err)
		return resp.GetStatus()
	}

	// What it still has to do: report its own names, and say a stranger is unknown.
	assert.Equal(t, healthpb.HealthCheckResponse_SERVING, watch(""))
	assert.Equal(t, healthpb.HealthCheckResponse_SERVING, watch(kryptonKVServiceName))
	assert.Equal(t, healthpb.HealthCheckResponse_SERVICE_UNKNOWN, watch("nobody"))

	before := retained()
	for i := 0; i < 40; i++ {
		assert.Equal(t, healthpb.HealthCheckResponse_SERVICE_UNKNOWN, watch(strings.Repeat("x", 64*1024)+string(rune('a'+i%26))+string(rune('a'+i/26))))
	}
	time.Sleep(200 * time.Millisecond) // the server side of the last cancelled streams
	assert.Equal(t, before, retained(), "the health server kept names that were watched and never registered")
}

func TestCreateDatabaseAndList(t *testing.T) {
	name := createDB(t, "listed-db", false)

	resp, err := testClient.ListDatabases(testContext(t), &kryptonkvv1.ListDatabasesRequest{})
	assert.NoError(t, err)
	// Names come back bare, not as raw "fxstorage_db:" meta keys, so they can be
	// fed straight back into the other RPCs.
	assert.Contains(t, resp.GetNames(), name)
	for _, got := range resp.GetNames() {
		assert.NotContains(t, got, metaDbKeyPrefix)
	}
}

func TestCreateDatabaseAlreadyExists(t *testing.T) {
	name := createDB(t, "duplicate-db", false)

	_, err := testClient.CreateDatabase(testContext(t), &kryptonkvv1.CreateDatabaseRequest{DbName: name})
	assert.Equal(t, codes.AlreadyExists, status.Code(err))
}

func TestCreateDatabaseEmptyName(t *testing.T) {
	_, err := testClient.CreateDatabase(testContext(t), &kryptonkvv1.CreateDatabaseRequest{DbName: ""})
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
}

func TestCreateDatabaseRejectsPathTraversalName(t *testing.T) {
	_, err := testClient.CreateDatabase(testContext(t), &kryptonkvv1.CreateDatabaseRequest{DbName: "../evil"})
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
}

func TestInsertAndGetEntry(t *testing.T) {
	name := createDB(t, "entries-db", false)
	ctx := testContext(t)

	_, err := testClient.InsertEntry(ctx, &kryptonkvv1.InsertEntryRequest{
		DbName: name, Key: "alpha", Value: []byte("one"),
	})
	assert.NoError(t, err)

	resp, err := testClient.GetEntry(ctx, &kryptonkvv1.GetEntryRequest{DbName: name, Key: "alpha"})
	assert.NoError(t, err)
	assert.Equal(t, []byte("one"), resp.GetValue())
}

func TestInsertAndGetEntrySecureDatabase(t *testing.T) {
	name := createDB(t, "secure-entries-db", true)
	ctx := testContext(t)

	value := []byte{0x00, 0x01, 0xff, 0xfe}
	_, err := testClient.InsertEntry(ctx, &kryptonkvv1.InsertEntryRequest{
		DbName: name, Key: "binary", Value: value,
	})
	assert.NoError(t, err)

	resp, err := testClient.GetEntry(ctx, &kryptonkvv1.GetEntryRequest{DbName: name, Key: "binary"})
	assert.NoError(t, err)
	assert.Equal(t, value, resp.GetValue())
}

func TestUpdateEntry(t *testing.T) {
	name := createDB(t, "update-db", false)
	ctx := testContext(t)

	_, err := testClient.InsertEntry(ctx, &kryptonkvv1.InsertEntryRequest{
		DbName: name, Key: "k", Value: []byte("before"),
	})
	assert.NoError(t, err)

	_, err = testClient.UpdateEntry(ctx, &kryptonkvv1.UpdateEntryRequest{
		DbName: name, Key: "k", Value: []byte("after"),
	})
	assert.NoError(t, err)

	resp, err := testClient.GetEntry(ctx, &kryptonkvv1.GetEntryRequest{DbName: name, Key: "k"})
	assert.NoError(t, err)
	assert.Equal(t, []byte("after"), resp.GetValue())
}

func TestRemoveEntry(t *testing.T) {
	name := createDB(t, "remove-db", false)
	ctx := testContext(t)

	_, err := testClient.InsertEntry(ctx, &kryptonkvv1.InsertEntryRequest{
		DbName: name, Key: "doomed", Value: []byte("v"),
	})
	assert.NoError(t, err)

	_, err = testClient.RemoveEntry(ctx, &kryptonkvv1.RemoveEntryRequest{DbName: name, Key: "doomed"})
	assert.NoError(t, err)

	_, err = testClient.GetEntry(ctx, &kryptonkvv1.GetEntryRequest{DbName: name, Key: "doomed"})
	assert.Equal(t, codes.NotFound, status.Code(err))
}

func TestGetEntryUnknownKey(t *testing.T) {
	name := createDB(t, "missing-key-db", false)

	_, err := testClient.GetEntry(testContext(t), &kryptonkvv1.GetEntryRequest{DbName: name, Key: "nope"})
	assert.Equal(t, codes.NotFound, status.Code(err))
}

func TestGetEntryUnknownDatabase(t *testing.T) {
	_, err := testClient.GetEntry(testContext(t), &kryptonkvv1.GetEntryRequest{
		DbName: "no-such-db", Key: "k",
	})
	assert.Equal(t, codes.NotFound, status.Code(err))
}

func TestEntryRPCsRejectEmptyKey(t *testing.T) {
	name := createDB(t, "empty-key-db", false)
	ctx := testContext(t)

	_, err := testClient.InsertEntry(ctx, &kryptonkvv1.InsertEntryRequest{DbName: name, Value: []byte("v")})
	assert.Equal(t, codes.InvalidArgument, status.Code(err))

	_, err = testClient.UpdateEntry(ctx, &kryptonkvv1.UpdateEntryRequest{DbName: name, Value: []byte("v")})
	assert.Equal(t, codes.InvalidArgument, status.Code(err))

	_, err = testClient.RemoveEntry(ctx, &kryptonkvv1.RemoveEntryRequest{DbName: name})
	assert.Equal(t, codes.InvalidArgument, status.Code(err))

	_, err = testClient.GetEntry(ctx, &kryptonkvv1.GetEntryRequest{DbName: name})
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
}

func TestBatchInsertAndGetAll(t *testing.T) {
	name := createDB(t, "batch-db", false)
	ctx := testContext(t)

	want := map[string][]byte{
		"one":   []byte("1"),
		"two":   []byte("2"),
		"three": []byte("3"),
	}
	entries := make([]*kryptonkvv1.Entry, 0, len(want))
	for key, value := range want {
		entries = append(entries, &kryptonkvv1.Entry{Key: key, Value: value})
	}

	resp, err := testClient.BatchInsert(ctx, &kryptonkvv1.BatchInsertRequest{DbName: name, Entries: entries})
	assert.NoError(t, err)
	assert.Equal(t, int32(len(want)), resp.GetCount())

	assert.Equal(t, want, drainGetAll(t, ctx, name))
}

func TestBatchInsertDuplicateKey(t *testing.T) {
	name := createDB(t, "batch-dup-db", false)

	_, err := testClient.BatchInsert(testContext(t), &kryptonkvv1.BatchInsertRequest{
		DbName: name,
		Entries: []*kryptonkvv1.Entry{
			{Key: "same", Value: []byte("a")},
			{Key: "same", Value: []byte("b")},
		},
	})
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
}

func TestBatchInsertEmptyKey(t *testing.T) {
	name := createDB(t, "batch-empty-key-db", false)

	_, err := testClient.BatchInsert(testContext(t), &kryptonkvv1.BatchInsertRequest{
		DbName:  name,
		Entries: []*kryptonkvv1.Entry{{Value: []byte("a")}},
	})
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
}

func TestGetAllEmptyDatabase(t *testing.T) {
	name := createDB(t, "empty-db", false)

	assert.Empty(t, drainGetAll(t, testContext(t), name))
}

func TestGetAllUnknownDatabase(t *testing.T) {
	stream, err := testClient.GetAll(testContext(t), &kryptonkvv1.GetAllRequest{DbName: "no-such-db"})
	assert.NoError(t, err)
	_, err = stream.Recv()
	assert.Equal(t, codes.NotFound, status.Code(err))
}

func TestConfigurationRoundTrip(t *testing.T) {
	ctx := testContext(t)

	resp, err := testClient.ListConfigurations(ctx, &kryptonkvv1.ListConfigurationsRequest{})
	assert.NoError(t, err)
	original := resp.GetConfig()
	assert.NotNil(t, original)
	assert.Equal(t, kryptonkv.StorePath, original.GetStorePath())

	// Restore whatever was there before, so later tests see the store the way
	// Startup left it.
	t.Cleanup(func() {
		_, err := testClient.UpdateConfigurations(context.Background(),
			&kryptonkvv1.UpdateConfigurationsRequest{Config: original})
		assert.NoError(t, err)
	})

	updated := &kryptonkvv1.ConfigMessage{
		StorePath:   original.GetStorePath(),
		SecureNewDb: !original.GetSecureNewDb(),
		MetaStore:   original.GetMetaStore(),
		MetaFile:    original.GetMetaFile(),
	}
	_, err = testClient.UpdateConfigurations(ctx, &kryptonkvv1.UpdateConfigurationsRequest{Config: updated})
	assert.NoError(t, err)

	resp, err = testClient.ListConfigurations(ctx, &kryptonkvv1.ListConfigurationsRequest{})
	assert.NoError(t, err)
	assert.Equal(t, !original.GetSecureNewDb(), resp.GetConfig().GetSecureNewDb())
	assert.Equal(t, original.GetStorePath(), resp.GetConfig().GetStorePath())
}

func TestUpdateConfigurationsRejectsPathsOutsideStore(t *testing.T) {
	ctx := testContext(t)
	resp, err := testClient.ListConfigurations(ctx, &kryptonkvv1.ListConfigurationsRequest{})
	assert.NoError(t, err)
	original := resp.GetConfig()

	for name, mutate := range map[string]func(c *kryptonkvv1.ConfigMessage){
		"store path elsewhere": func(c *kryptonkvv1.ConfigMessage) { c.StorePath = "/tmp/elsewhere" },
		"store path traversal": func(c *kryptonkvv1.ConfigMessage) { c.StorePath = kryptonkv.StorePath + "/../../x" },
		"meta store elsewhere": func(c *kryptonkvv1.ConfigMessage) { c.MetaStore = "/etc" },
		"empty store path":     func(c *kryptonkvv1.ConfigMessage) { c.StorePath = "" },
		"control char in path": func(c *kryptonkvv1.ConfigMessage) { c.StorePath = kryptonkv.StorePath + "/a\nb" },
		"meta file is a path":  func(c *kryptonkvv1.ConfigMessage) { c.MetaFile = "../meta" },
	} {
		t.Run(name, func(t *testing.T) {
			bad := &kryptonkvv1.ConfigMessage{
				StorePath:   original.GetStorePath(),
				SecureNewDb: original.GetSecureNewDb(),
				MetaStore:   original.GetMetaStore(),
				MetaFile:    original.GetMetaFile(),
			}
			mutate(bad)
			_, err := testClient.UpdateConfigurations(ctx, &kryptonkvv1.UpdateConfigurationsRequest{Config: bad})
			assert.Equal(t, codes.InvalidArgument, status.Code(err))

			after, err := testClient.ListConfigurations(ctx, &kryptonkvv1.ListConfigurationsRequest{})
			assert.NoError(t, err)
			assert.Equal(t, original.GetStorePath(), after.GetConfig().GetStorePath())
		})
	}
}

func TestUpdateConfigurationsRequiresConfig(t *testing.T) {
	_, err := testClient.UpdateConfigurations(testContext(t), &kryptonkvv1.UpdateConfigurationsRequest{})
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
}

func TestGetMetrics(t *testing.T) {
	name := createDB(t, "metrics-db", false)
	ctx := testContext(t)

	_, err := testClient.InsertEntry(ctx, &kryptonkvv1.InsertEntryRequest{
		DbName: name, Key: "k", Value: []byte("v"),
	})
	assert.NoError(t, err)
	_, err = testClient.GetEntry(ctx, &kryptonkvv1.GetEntryRequest{DbName: name, Key: "k"})
	assert.NoError(t, err)

	resp, err := testClient.GetMetrics(ctx, &kryptonkvv1.GetMetricsRequest{})
	assert.NoError(t, err)
	assert.Positive(t, resp.GetWrites())
	assert.Positive(t, resp.GetReads())
	assert.Positive(t, resp.GetTotalOperations())
	assert.Positive(t, resp.GetUptime().AsDuration())
}

func drainGetAll(t *testing.T, ctx context.Context, dbName string) map[string][]byte {
	t.Helper()
	stream, err := testClient.GetAll(ctx, &kryptonkvv1.GetAllRequest{DbName: dbName})
	assert.NoError(t, err)

	got := make(map[string][]byte)
	for {
		entry, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return got
		}
		if !assert.NoError(t, err) {
			return got
		}
		got[entry.GetKey()] = entry.GetValue()
	}
}

// allowPlaintextDatabases turns secure_new_db off in the persisted configuration.
func allowPlaintextDatabases() { setSecureNewDb(false) }

func setSecureNewDb(on bool) {
	config, err := kryptonkv.ListConfigurations()
	if err != nil {
		log.Fatalf("reading configuration: %v", err)
	}
	config.SecureNewDb = on
	if err := kryptonkv.UpdateConfigurations(config); err != nil {
		log.Fatalf("updating configuration: %v", err)
	}
}

// --- secure_new_db is enforced (review M-S7) ------------------------------------------

func TestSecureNewDbForbidsCreatingAPlaintextDatabase(t *testing.T) {
	setSecureNewDb(true)
	t.Cleanup(allowPlaintextDatabases)

	_, err := testClient.CreateDatabase(testContext(t), &kryptonkvv1.CreateDatabaseRequest{DbName: "plain-refused", Secure: false})
	assert.Equal(t, codes.FailedPrecondition, status.Code(err))
	assert.Contains(t, err.Error(), "secure_new_db")

	_, err = testClient.CreateDatabase(testContext(t), &kryptonkvv1.CreateDatabaseRequest{DbName: "secure-allowed", Secure: true})
	assert.NoError(t, err)

	resp, err := testClient.ListDatabases(testContext(t), &kryptonkvv1.ListDatabasesRequest{})
	require.NoError(t, err)
	assert.NotContains(t, resp.GetNames(), "plain-refused", "a refused create must leave nothing behind")
	assert.Contains(t, resp.GetNames(), "secure-allowed")
}

func TestPlaintextDatabaseIsAllowedWhenSecureNewDbIsOff(t *testing.T) {
	setSecureNewDb(false)
	_, err := testClient.CreateDatabase(testContext(t), &kryptonkvv1.CreateDatabaseRequest{DbName: "plain-allowed", Secure: false})
	assert.NoError(t, err)
}

// --- GetAll with keys that are not UTF-8 (review, Low) --------------------------------------

func TestEntryForKeepsTheExactBytesOfAnInvalidKey(t *testing.T) {
	ok := entryFor("plain", []byte("v"))
	assert.Equal(t, "plain", ok.GetKey())
	assert.Empty(t, ok.GetRawKey())

	bad := entryFor("a\xffb\xfe", []byte("v"))
	assert.Equal(t, "a�b�", bad.GetKey(), "valid UTF-8, so the message can be marshalled")
	assert.Equal(t, []byte("a\xffb\xfe"), bad.GetRawKey())
	_, err := proto.Marshal(bad)
	assert.NoError(t, err)
	_, err = proto.Marshal(&kryptonkvv1.Entry{Key: "a\xffb"})
	assert.Error(t, err, "a non-UTF-8 string field cannot be marshalled: what aborted GetAll")
}

func TestGetAllStreamsEveryEntryEvenWhenSomeKeysAreNotUTF8(t *testing.T) {
	name := createDB(t, "binary-keys", false)
	keys := []string{"aaa", "bad\xff\xfe-1", "mmm", "bad\x80-2", "zzz"}
	for i, k := range keys {
		require.NoError(t, kryptonkv.InsertEntry(name, k, []byte{byte('0' + i)}))
	}

	stream, err := testClient.GetAll(testContext(t), &kryptonkvv1.GetAllRequest{DbName: name})
	require.NoError(t, err)
	got := map[string][]byte{}
	var raws int
	for {
		entry, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			break
		}
		require.NoError(t, err, "the stream used to end here, at the first key that was not UTF-8")
		key := entry.GetKey()
		if raw := entry.GetRawKey(); len(raw) > 0 {
			key = string(raw)
			raws++
		}
		got[key] = entry.GetValue()
	}
	assert.Len(t, got, len(keys), "no entry was dropped after the bad ones")
	assert.Equal(t, 2, raws)
	for i, k := range keys {
		assert.Equal(t, []byte{byte('0' + i)}, got[k], "%q", k)
	}
}

// What GetAll sends can be sent back to BatchInsert unchanged.
func TestBatchInsertAcceptsRawKeysSoAnExportImportsBack(t *testing.T) {
	src := createDB(t, "export-src", false)
	dst := createDB(t, "export-dst", false)
	require.NoError(t, kryptonkv.InsertEntry(src, "bin\xff", []byte("1")))
	require.NoError(t, kryptonkv.InsertEntry(src, "text", []byte("2")))

	stream, err := testClient.GetAll(testContext(t), &kryptonkvv1.GetAllRequest{DbName: src})
	require.NoError(t, err)
	var entries []*kryptonkvv1.Entry
	for {
		entry, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			break
		}
		require.NoError(t, err)
		entries = append(entries, entry)
	}
	_, err = testClient.BatchInsert(testContext(t), &kryptonkvv1.BatchInsertRequest{DbName: dst, Entries: entries})
	require.NoError(t, err)

	got, err := kryptonkv.GetEntry(dst, "bin\xff")
	require.NoError(t, err, "stored under the original bytes, not the replacement-character form")
	assert.Equal(t, []byte("1"), got)
}

// --- GetAll cannot pin the pool (review round 11, R11-L9) ------------------------------------

// blockedStream is a GetAll stream whose client reads nothing: Send waits until the stream ends.
type blockedStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (b blockedStream) Context() context.Context { return b.ctx }
func (b blockedStream) Send(*kryptonkvv1.Entry) error {
	<-b.ctx.Done()
	return b.ctx.Err()
}

func TestGetAllStreamsAreLimitedPerCallerAndInAll(t *testing.T) {
	prevCaller, prevAll := maxGetAllPerCaller, maxGetAllStreams
	maxGetAllPerCaller, maxGetAllStreams = 2, 3
	t.Cleanup(func() { maxGetAllPerCaller, maxGetAllStreams = prevCaller, prevAll })
	var l getAllLimiter

	r1, ok := l.acquire("a")
	require.True(t, ok)
	_, ok = l.acquire("a")
	require.True(t, ok)
	_, ok = l.acquire("a")
	assert.False(t, ok, "a third from one caller")
	_, ok = l.acquire("b")
	assert.True(t, ok, "another caller is not held up by it")
	_, ok = l.acquire("c")
	assert.False(t, ok, "the server's own limit")

	r1()
	r1() // twice is once
	_, ok = l.acquire("c")
	assert.True(t, ok, "a place given back is free")
	assert.Equal(t, 3, l.total)
}

func TestGetAllRefusesWhenTheCallerIsAtItsLimit(t *testing.T) {
	name := createDB(t, "getall-limited", false)
	prev := maxGetAllPerCaller
	maxGetAllPerCaller = 1
	t.Cleanup(func() { maxGetAllPerCaller = prev })
	srv := New()
	_, ok := srv.getAll.acquire(grpcguard.ClientIdentity(context.Background()))
	require.True(t, ok)

	err := srv.GetAll(&kryptonkvv1.GetAllRequest{DbName: name}, blockedStream{ctx: context.Background()})
	assert.Equal(t, codes.ResourceExhausted, status.Code(err))
}

// readingStream is a GetAll stream whose client takes everything.
type readingStream struct {
	grpc.ServerStream
	sent int
}

func (r *readingStream) Context() context.Context      { return context.Background() }
func (r *readingStream) Send(*kryptonkvv1.Entry) error { r.sent++; return nil }

func TestAGetAllStreamGivesItsPlaceBackWhenItEnds(t *testing.T) {
	name := createDB(t, "getall-places", false)
	require.NoError(t, kryptonkv.InsertEntry(name, "k", []byte("v")))
	srv := New()

	stream := &readingStream{}
	require.NoError(t, srv.GetAll(&kryptonkvv1.GetAllRequest{DbName: name}, stream))
	assert.Equal(t, 1, stream.sent)
	assert.Zero(t, srv.getAll.total, "a finished stream holds no place")

	err := srv.GetAll(&kryptonkvv1.GetAllRequest{DbName: "no-such-db-either"}, &readingStream{})
	assert.Error(t, err)
	assert.Zero(t, srv.getAll.total, "nor one that failed to open its database")
}

// The per-caller limit counts an address as its block, as the throttle and the per-address caps do: a
// client that owns an IPv6 /64 had the limit for each of its addresses, so 8 addresses took every place
// in the server (review round 12, R12-L8).
func TestGetAllCountsCallersByTheirNormalizedAddress(t *testing.T) {
	name := createDB(t, "getall-normalized", false)
	prev := maxGetAllPerCaller
	maxGetAllPerCaller = 1
	t.Cleanup(func() { maxGetAllPerCaller = prev })
	from := func(addr string) context.Context {
		return peer.NewContext(context.Background(), &peer.Peer{Addr: &net.TCPAddr{IP: net.ParseIP(addr), Port: 40000}})
	}
	srv := New()
	_, ok := srv.getAll.acquire(getAllCaller(from("2001:db8:1:2::1")))
	require.True(t, ok)

	err := srv.GetAll(&kryptonkvv1.GetAllRequest{DbName: name}, blockedStream{ctx: from("2001:db8:1:2:ffff::9")})
	assert.Equal(t, codes.ResourceExhausted, status.Code(err), "another address of the same /64 is the same caller")

	// An IPv4-mapped IPv6 address is its IPv4 address.
	_, ok = srv.getAll.acquire(getAllCaller(from("192.0.2.5")))
	require.True(t, ok)
	err = srv.GetAll(&kryptonkvv1.GetAllRequest{DbName: name}, blockedStream{ctx: from("::ffff:192.0.2.5")})
	assert.Equal(t, codes.ResourceExhausted, status.Code(err))

	// A different /64 is another caller, and gets in.
	rel, ok := srv.getAll.acquire(getAllCaller(from("2001:db8:1:3::1")))
	assert.True(t, ok, "another /64 is not held up")
	rel()
	assert.Equal(t, "2001:db8:1:2::/64", getAllCaller(from("2001:db8:1:2::77")))
}

// A key over the limit answered Internal and logged a hex dump of the key (about 4.6 KB for 70,000 bytes, 10 KB for
// three calls), for any caller that could write (review round 13, R13-L4): Badger's error does not wrap
// ErrInvalidKey. It is a bad argument, as the batch path always said.
func TestEntryRPCsRejectAKeyTooLongOrInTheReservedNamespace(t *testing.T) {
	name := createDB(t, "long-key-db", false)
	ctx := testContext(t)
	var logged strings.Builder
	log.SetOutput(&logged)
	defer log.SetOutput(os.Stderr)

	for label, key := range map[string]string{
		"too long": strings.Repeat("k", 70_000),
		"reserved": "!badger!anything",
	} {
		_, err := testClient.InsertEntry(ctx, &kryptonkvv1.InsertEntryRequest{DbName: name, Key: key, Value: []byte("v")})
		assert.Equal(t, codes.InvalidArgument, status.Code(err), "InsertEntry, %s: %v", label, err)
		_, err = testClient.UpdateEntry(ctx, &kryptonkvv1.UpdateEntryRequest{DbName: name, Key: key, Value: []byte("v")})
		assert.Equal(t, codes.InvalidArgument, status.Code(err), "UpdateEntry, %s", label)
		_, err = testClient.RemoveEntry(ctx, &kryptonkvv1.RemoveEntryRequest{DbName: name, Key: key})
		assert.Equal(t, codes.InvalidArgument, status.Code(err), "RemoveEntry, %s", label)
		_, err = testClient.GetEntry(ctx, &kryptonkvv1.GetEntryRequest{DbName: name, Key: key})
		assert.Equal(t, codes.InvalidArgument, status.Code(err), "GetEntry, %s", label)
		assert.NotContains(t, err.Error(), key, "the key is not echoed back")
	}
	assert.Less(t, logged.Len(), 1000, "and nothing like a hex dump of the key is logged: %.200q", logged.String())

	// The longest key a database stores is still accepted, and reads back.
	longest := strings.Repeat("k", kryptonkv.MaxKeyBytes())
	_, err := testClient.InsertEntry(ctx, &kryptonkvv1.InsertEntryRequest{DbName: name, Key: longest, Value: []byte("v")})
	require.NoError(t, err)
	got, err := testClient.GetEntry(ctx, &kryptonkvv1.GetEntryRequest{DbName: name, Key: longest})
	require.NoError(t, err)
	assert.Equal(t, []byte("v"), got.GetValue())
}

// --- BatchInsert (review round 13, R13-N1) ---

// An empty batch answered OK for a database that does not exist, since nothing was passed on to look it up.
func TestAnEmptyBatchChecksThatTheDatabaseIsThere(t *testing.T) {
	_, err := testClient.BatchInsert(testContext(t), &kryptonkvv1.BatchInsertRequest{DbName: "no-such-db-for-empty-batch"})
	assert.Equal(t, codes.NotFound, status.Code(err), "%v", err)

	name := createDB(t, "empty-batch-db", false)
	resp, err := testClient.BatchInsert(testContext(t), &kryptonkvv1.BatchInsertRequest{DbName: name})
	require.NoError(t, err)
	assert.EqualValues(t, 0, resp.GetCount())
}

// key "a" with raw_key "b" was stored as "b", silently. raw_key is the real key and key its display form, so
// two that are not the same key are refused; what GetAll sends (both, the display form lossy) still imports.
func TestBatchInsertRefusesAKeyAndARawKeyThatAreNotTheSameKey(t *testing.T) {
	name := createDB(t, "batch-key-rawkey-db", false)
	ctx := testContext(t)

	_, err := testClient.BatchInsert(ctx, &kryptonkvv1.BatchInsertRequest{DbName: name,
		Entries: []*kryptonkvv1.Entry{{Key: "a", RawKey: []byte("b"), Value: []byte("v")}}})
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
	assert.Contains(t, err.Error(), "raw_key")
	_, err = testClient.GetEntry(ctx, &kryptonkvv1.GetEntryRequest{DbName: name, Key: "b"})
	assert.Equal(t, codes.NotFound, status.Code(err), "nothing was stored")

	binary := "bin\xff\xfe\x01"
	_, err = testClient.BatchInsert(ctx, &kryptonkvv1.BatchInsertRequest{DbName: name, Entries: []*kryptonkvv1.Entry{
		{Key: strings.ToValidUTF8(binary, "�"), RawKey: []byte(binary), Value: []byte("1")}, // as GetAll sends it
		{RawKey: []byte("only-raw"), Value: []byte("2")},                                    // no display form at all
		{Key: "same", RawKey: []byte("same"), Value: []byte("3")},                           // valid UTF-8, both the same
	}})
	require.NoError(t, err)
	all := map[string]string{}
	for k, v := range drainGetAll(t, ctx, name) {
		all[k] = string(v)
	}
	assert.Equal(t, map[string]string{strings.ToValidUTF8(binary, "\uFFFD"): "1", "only-raw": "2", "same": "3"}, all, "keyed here by display form")
	exact, err := kryptonkv.GetEntry(name, binary)
	require.NoError(t, err, "and stored under the exact bytes")
	assert.Equal(t, []byte("1"), exact)
}

// --- UpdateConfigurations (review round 13, R13-N2) ---

func TestUpdateConfigurationsRecordsTheCallerAndRefusesTheSettingsNothingUses(t *testing.T) {
	ctx := testContext(t)
	resp, err := testClient.ListConfigurations(ctx, &kryptonkvv1.ListConfigurationsRequest{})
	require.NoError(t, err)
	original := resp.GetConfig()
	t.Cleanup(func() {
		_, _ = testClient.UpdateConfigurations(context.Background(), &kryptonkvv1.UpdateConfigurationsRequest{Config: original})
	})
	var logged strings.Builder
	log.SetOutput(&logged)
	defer log.SetOutput(os.Stderr)

	// meta_store and meta_file are used by nothing: a different one is refused, not stored and answered OK.
	_, err = testClient.UpdateConfigurations(ctx, &kryptonkvv1.UpdateConfigurationsRequest{Config: &kryptonkvv1.ConfigMessage{
		StorePath: original.GetStorePath(), SecureNewDb: original.GetSecureNewDb(), MetaStore: original.GetMetaStore(), MetaFile: "meta-other",
	}})
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
	assert.Contains(t, err.Error(), "cannot be changed")
	after, err := testClient.ListConfigurations(ctx, &kryptonkvv1.ListConfigurationsRequest{})
	require.NoError(t, err)
	assert.Equal(t, original.GetMetaFile(), after.GetConfig().GetMetaFile())

	// Left empty they are what they were, so a caller that means to change the other settings need not echo them.
	_, err = testClient.UpdateConfigurations(ctx, &kryptonkvv1.UpdateConfigurationsRequest{Config: &kryptonkvv1.ConfigMessage{
		StorePath: original.GetStorePath(), SecureNewDb: !original.GetSecureNewDb(),
	}})
	require.NoError(t, err)
	after, err = testClient.ListConfigurations(ctx, &kryptonkvv1.ListConfigurationsRequest{})
	require.NoError(t, err)
	assert.Equal(t, !original.GetSecureNewDb(), after.GetConfig().GetSecureNewDb())
	assert.Equal(t, original.GetMetaFile(), after.GetConfig().GetMetaFile())
	assert.Equal(t, original.GetMetaStore(), after.GetConfig().GetMetaStore())

	assert.Contains(t, logged.String(), "Configuration updated by ")
	assert.Contains(t, logged.String(), "secure_new_db", "and what it changed")
}

// --- the database the cache store persists to is the server's own (review round 16, R16-3) ---

// Every RPC that takes a database name refuses a reserved one, and ListDatabases does not show it.
// Through the library it is an ordinary database, so a caller with the full role could plant entries
// that the next start loads past --maxmemory, or read the whole cache out of it.
func TestAReservedDatabaseIsNotAvailableThroughAnyRPC(t *testing.T) {
	name := createDB(t, "reserved-store", false)
	other := createDB(t, "not-reserved-store", false)
	require.NoError(t, kryptonkv.InsertEntry(name, "s:existing", []byte("cache data")))
	srv := New()
	srv.Reserve(name)
	ctx := testContext(t)

	denied := func(label string, err error) {
		t.Helper()
		assert.Equal(t, codes.PermissionDenied, status.Code(err), label)
		if err != nil {
			assert.Contains(t, err.Error(), "belongs to the server", label)
		}
	}
	_, err := srv.CreateDatabase(ctx, &kryptonkvv1.CreateDatabaseRequest{DbName: name, Secure: true})
	denied("CreateDatabase", err)
	_, err = srv.InsertEntry(ctx, &kryptonkvv1.InsertEntryRequest{DbName: name, Key: "s:injected", Value: []byte("x")})
	denied("InsertEntry", err)
	_, err = srv.UpdateEntry(ctx, &kryptonkvv1.UpdateEntryRequest{DbName: name, Key: "s:existing", Value: []byte("x")})
	denied("UpdateEntry", err)
	_, err = srv.RemoveEntry(ctx, &kryptonkvv1.RemoveEntryRequest{DbName: name, Key: "s:existing"})
	denied("RemoveEntry", err)
	_, err = srv.BatchInsert(ctx, &kryptonkvv1.BatchInsertRequest{DbName: name, Entries: []*kryptonkvv1.Entry{{Key: "s:b", Value: []byte("x")}}})
	denied("BatchInsert", err)
	_, err = srv.GetEntry(ctx, &kryptonkvv1.GetEntryRequest{DbName: name, Key: "s:existing"})
	denied("GetEntry", err)
	stream := &readingStream{}
	denied("GetAll", srv.GetAll(&kryptonkvv1.GetAllRequest{DbName: name}, stream))
	assert.Zero(t, stream.sent, "nothing was sent")
	assert.Zero(t, srv.getAll.total, "and the refused stream holds no place")

	// Nothing reached the database.
	got, err := kryptonkv.GetEntry(name, "s:existing")
	require.NoError(t, err)
	assert.Equal(t, []byte("cache data"), got)
	_, err = kryptonkv.GetEntry(name, "s:injected")
	assert.Error(t, err)
	_, err = kryptonkv.GetEntry(name, "s:b")
	assert.Error(t, err)

	// It is not listed, and the others are.
	list, err := srv.ListDatabases(ctx, &kryptonkvv1.ListDatabasesRequest{})
	require.NoError(t, err)
	assert.NotContains(t, list.GetNames(), name)
	assert.Contains(t, list.GetNames(), other)

	// Another database is not affected.
	_, err = srv.InsertEntry(ctx, &kryptonkvv1.InsertEntryRequest{DbName: other, Key: "k", Value: []byte("v")})
	assert.NoError(t, err)
}

// A server with nothing reserved (the library, a --run-as-cachestore=false server) behaves as before.
func TestAServerWithNothingReservedServesEveryDatabase(t *testing.T) {
	name := createDB(t, "unreserved-store", false)
	srv := New()
	ctx := testContext(t)
	_, err := srv.InsertEntry(ctx, &kryptonkvv1.InsertEntryRequest{DbName: name, Key: "k", Value: []byte("v")})
	require.NoError(t, err)
	list, err := srv.ListDatabases(ctx, &kryptonkvv1.ListDatabasesRequest{})
	require.NoError(t, err)
	assert.Contains(t, list.GetNames(), name)
}

// The name is checked the way it is stored: an empty one is still an argument error and not a
// "reserved" one, and a name that only resembles the reserved one is not refused.
func TestReservingANameRefusesOnlyThatName(t *testing.T) {
	srv := New()
	srv.Reserve("cachestore")
	assert.Equal(t, codes.InvalidArgument, status.Code(srv.checkDbName("")))
	assert.Equal(t, codes.PermissionDenied, status.Code(srv.checkDbName("cachestore")))
	assert.NoError(t, srv.checkDbName("cachestore2"))
	assert.NoError(t, srv.checkDbName("Cachestore"))
	assert.NoError(t, srv.checkDbName("my-cachestore"))
}
