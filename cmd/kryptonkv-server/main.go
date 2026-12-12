package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"os"
	"os/signal"
	"runtime/debug"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/health/grpc_health_v1"

	kryptonkvv1 "github.com/fluxodesign/krypton-v/gen/kryptonkv/v1"
	"github.com/fluxodesign/krypton-v/internal/filecheck"
	"github.com/fluxodesign/krypton-v/internal/grpcguard"
	"github.com/fluxodesign/krypton-v/internal/grpcserver"
	"github.com/fluxodesign/krypton-v/internal/version"
	"github.com/fluxodesign/krypton-v/kryptonkv"
)

const (
	shutdownTimeout     = 30 * time.Second
	drainTimeout        = 25 * time.Second
	tlsHandshakeTimeout = 10 * time.Second
)

// Env vars read as fallbacks for the credential flags below, so a secret need
// not appear as a CLI argument (visible in `ps`/shell history). An explicit
// flag still overrides the env var. The flags themselves default to "" and
// the env var is applied after flag.Parse: a flag's default is printed by -h,
// which would echo the secret from the environment. Each also has a _FILE
// form (KRYPTONKV_REQUIREPASS_FILE, KRYPTONKV_MASTERAUTH_FILE; see secretFromEnv)
// for secrets mounted as files.
const (
	requirePassEnvVar        = "KRYPTONKV_REQUIREPASS"
	masterAuthEnvVar         = "KRYPTONKV_MASTERAUTH"
	masterAuthUsernameEnvVar = "KRYPTONKV_MASTERAUTH_USERNAME"
)

// cacheStoreListenOff is the --cachestore-listen value (alongside "") that
// disables the plain-text cache-store listener entirely — the equivalent of
// redis.conf's "port 0".
const cacheStoreListenOff = "off"

func main() {
	runAsCachestore := flag.Bool("run-as-cachestore", true, "if true, run as in-memory cache store")
	listenAddr := flag.String("listen", "127.0.0.1:50051", "address for the gRPC API to listen on; loopback-only by default. Binding anywhere else is refused unless --requirepass or --acl-file is set, with or without --tls-grpc: TLS encrypts the traffic but does not replace authentication (mutual TLS alone is not accepted)")
	cacheStoreAddr := flag.String("cachestore-listen", "127.0.0.1:6379", "address for the in-memory cache store's plain-text protocol listener; loopback-only by default since it has no TLS. Binding anywhere else is refused unless --requirepass or --acl-file is set, and then still sends AUTH in plain text, so prefer --cachestore-tls-listen (which also needs a password when off-loopback). Set to \"off\" to disable this listener")
	requirePass := flag.String("requirepass", "", "if set, clients must authenticate with this password before running any command on the cache store's raw listener (via AUTH) or the gRPC API (via the \"x-kryptonkv-password\" metadata key); mutually exclusive with --acl-file (env "+requirePassEnvVar+")")
	aclFile := flag.String("acl-file", "", "path to a JSON file defining named users ([{\"username\":...,\"password\":...,\"role\":\"full\"|\"readonly\"|\"replica\"}]); mutually exclusive with --requirepass. The replica role may authenticate and SYNC and do nothing else: it is the account for another server's --masterauth-username")
	syncReadonlyUsers := flag.Bool("sync-readonly-users", false, "let users with the readonly role SYNC, as a replica does. Off by default: SYNC is the most expensive thing a readonly user can ask for (the writer copies the keyspace and the snapshot is held in memory until the peer has read it), so only the full and replica roles may SYNC, and a replica logs in as an account with the replica role (--acl-file). Turn this on only for replicas that have to log in as a readonly user")
	cacheStoreTLSAddr := flag.String("cachestore-tls-listen", "", "TLS listener address for the cache store's protocol, alongside or instead of --cachestore-listen; empty disables it. Off-loopback it requires --requirepass or --acl-file, even with --tls-auth-clients")
	tlsCertFile := flag.String("tls-cert-file", "", "PEM certificate file; required by any TLS listener (--cachestore-tls-listen or --tls-grpc)")
	tlsKeyFile := flag.String("tls-key-file", "", "PEM private key file; required by any TLS listener")
	tlsCAFile := flag.String("tls-ca-file", "", "PEM CA bundle used to verify client certificates; required when --tls-auth-clients is optional or yes")
	tlsAuthClients := flag.String("tls-auth-clients", "no", "client certificate requirement for TLS listeners: no, optional, or yes (mTLS)")
	tlsMinVersion := flag.String("tls-min-version", "1.2", "minimum TLS version for TLS listeners: 1.2 or 1.3")
	tlsGRPC := flag.Bool("tls-grpc", false, "also serve the gRPC API (--listen) over TLS, using --tls-cert-file/--tls-key-file")
	persistDb := flag.String("persist-db", "cachestore", "kryptonkv database name used to persist the in-memory cache store to disk")
	saveInterval := flag.Duration("save-interval", 60*time.Second, "how often to check whether the in-memory cache store should be saved to disk; 0 turns periodic saving off (it is still saved on shutdown and by SAVE)")
	finalSaveTimeout := flag.Duration("final-save-timeout", 2*time.Minute, "longest to wait, at shutdown, for the final save of the cache store before continuing without it; 0 waits for as long as it takes. Keep it inside the supervisor's stop timeout (docker-compose.yml's stop_grace_period)")
	stopWritesOnSaveError := flag.Bool("stop-writes-on-save-error", true, "refuse writes from clients (with -MISCONF, as Redis does) while the last save has failed, until one succeeds, since they would be acknowledged and not kept. The save is tried again every few seconds meanwhile, and INFO has rdb_last_bgsave_status, rdb_last_save_error and rdb_writes_stopped. Applies only while periodic saving is on (--save-interval above 0); writes from a primary's stream are never refused; a save that only left out values too large for a database does not count. false keeps accepting writes, and says only in INFO and the log that they are not being saved")
	saveMinChanges := flag.Int("save-min-changes", 1, "minimum number of writes since the last save before a save-interval tick actually persists to disk")
	activeExpireInterval := flag.Duration("active-expire-interval", time.Second, "how often to sweep the cache store for keys past their TTL, so an untouched expired key doesn't sit in memory (and get re-persisted) forever")
	maxMemory := flag.String("maxmemory", "0", "approximate memory budget for the cache store (e.g. 100mb, 1gb); 0 disables enforcement")
	execMaxWork := flag.String("exec-max-work", "512mb", "most estimated work the writes in one EXEC may do in all, counted in bytes the queued commands will read or copy (COPY and the *STORE set operations count their sources, LREM and LINSERT their list, SETBIT, SETRANGE and APPEND a string that has to be copied, once). A transaction runs in one turn of the goroutine every client's commands wait for, and --exec-max-time can only cut short its reads, since skipping a write would leave it half done; so a transaction whose writes are estimated over this is refused whole, before anything runs. 0 means no limit")
	execMaxTime := flag.Duration("exec-max-time", defaultExecMaxTime, "longest the reads in one EXEC may run in all: a transaction runs in one turn of the goroutine every client's commands wait for, so many queued KEYS or SMEMBERS (which a readonly user may queue) would stall everyone. Once spent, the reads still to run get an error instead and the writes still run, so a transaction is never left half done. 0 means no limit")
	maxReplyBytes := flag.String("max-reply-bytes", "128mb", "largest reply one command (or one EXEC) may build; a command that would exceed it fails with an error instead, since a reply is held in memory in full and a few request bytes can ask for many copies of a value (MGET with a repeated key, SRANDMEMBER with a negative count, EXEC of many GETs). Does not limit how much a single command like SMEMBERS or KEYS returns up to this size")
	grpcMaxConns := flag.Int("grpc-maxconns", grpcguard.DefaultMaxConns, "maximum simultaneous gRPC connections; further ones are closed at once. 0 disables the limit")
	grpcMaxConnsPerIP := flag.Int("grpc-max-conns-per-ip", grpcguard.DefaultMaxConnsPerIP, "maximum simultaneous gRPC connections from one address, so one client cannot take every slot; 0 disables the limit. Clients behind one NAT or proxy share it")
	grpcAuthTimeout := flag.Duration("grpc-auth-timeout", grpcguard.DefaultAuthTimeout, "close a gRPC connection that has made no accepted call (health checks do not count) within this long, so unauthenticated clients cannot hold connections open; 0 never. A long-lived health-only connection is recycled at this interval")
	grpcMaxStreams := flag.Uint("grpc-max-streams", grpcguard.DefaultMaxStreams, "maximum concurrent streams (in-flight calls) per gRPC connection")
	grpcMaxRecv := flag.String("grpc-max-recv-size", grpcguard.DefaultMaxRecvSize, "largest gRPC request message accepted (e.g. 4mb, 16mb); a BatchInsert larger than this must be split. Only an authenticated call's body is read, but a BatchInsert of tiny entries takes about 30 times its size in memory to decode, so raise this only as far as your batches need")
	grpcIdleTimeout := flag.Duration("grpc-idle-timeout", grpcguard.DefaultIdleTimeout, "close a gRPC connection with no call in flight for this long; 0 never. Quiet connections are also pinged, and dropped if the peer does not answer")
	grpcSendTimeout := flag.Duration("grpc-send-timeout", grpcguard.DefaultSendStall, "end a streaming call (GetAll) whose client has not taken a message for this long, releasing what it held; 0 never")
	persistSecure := flag.Bool("persist-secure", true, "encrypt the persisted cache store at rest, as other kryptonkv databases are (its key lives in the keyring, protected by the PEM, --kms-config and the operator secret). Applies when --persist-db is first created: an existing database keeps the setting it was made with, and an unencrypted one is used as it is with a warning. false stores every key and value in clear text on disk")
	maxMemoryPolicy := flag.String("maxmemory-policy", "noeviction", "eviction policy once --maxmemory is exceeded: noeviction, allkeys-random, volatile-random, or volatile-ttl")
	storePath := flag.String("store-path", kryptonkv.StorePath, "directory for kryptonkv's databases")
	keyPath := flag.String("key-path", kryptonkv.KeyPath, "directory for kryptonkv's keyring")
	kmsConfigFile := flag.String("kms-config", "", "path to a JSON file ({\"provider\":\"aws-kms\",\"region\":...,\"key_id\":...,\"endpoint\":...}, endpoint optional) enabling KMS-backed keyring key management; when set, the keyring's own encryption key is a KMS-wrapped random key instead of one derived from cvc-key.pem")
	kmsRotateTo := flag.String("kms-rotate-to", "", "path to a new KMS config JSON (same shape as --kms-config); rewraps the existing keyring key onto this CMK and exits without starting the server. Requires --kms-config to name the CMK currently wrapping the key. After success, point --kms-config at this file before the next normal startup — only then is it safe to disable/delete the old CMK's key material")
	onKeyCollision := flag.String("on-key-collision", collisionPolicyWarn, "policy when a persisted key collides across types on load: warn (log and purge the losing values) or fail (log and refuse to start)")
	onLoadFailure := flag.String("on-load-failure", loadFailureFail, "policy when the persisted cache store cannot be loaded at startup: fail (refuse to start) or empty (log it and start with an empty cache; saves then go into the same database, so a later restart brings back what it still held mixed with the new data)")
	replicaOf := flag.String("replicaof", "", "if set (host:port), start as a replica of that primary: read-only until REPLICAOF NO ONE, full resync on every (re)connect")
	masterAuth := flag.String("masterauth", "", "password this replica authenticates with against its primary, if the primary requires one (env "+masterAuthEnvVar+")")
	masterAuthUsername := flag.String("masterauth-username", "", "username this replica authenticates with against its primary, alongside --masterauth; empty authenticates as the default user (env "+masterAuthUsernameEnvVar+")")
	replicaOfAllow := flag.String("replicaof-allow", "", "comma-separated hosts this server may be pointed at with REPLICAOF while --masterauth is set (the --replicaof address is always allowed, at its port; a host alone allows every port, host:port that one); \"*\" allows any. --masterauth is sent in plain text, so without this list a client could aim REPLICAOF at a host it controls and read the password")
	replicaTLS := flag.Bool("replica-tls", false, "connect to the primary over TLS (point --replicaof / REPLICAOF at its --cachestore-tls-listen); its certificate is verified. Implied by any other --replica-tls-* flag. Without it the link is plain text and --masterauth crosses the network readable")
	replicaTLSCA := flag.String("replica-tls-ca-file", "", "PEM CA bundle used to verify the primary's certificate; the system roots are used if empty. Implies --replica-tls")
	replicaTLSServerName := flag.String("replica-tls-server-name", "", "override the server name checked against the primary's certificate (by default the host given to --replicaof/REPLICAOF). Implies --replica-tls")
	replicaTLSCert := flag.String("replica-tls-cert-file", "", "PEM client certificate to present to a primary running --tls-auth-clients. Implies --replica-tls")
	replicaTLSKey := flag.String("replica-tls-key-file", "", "PEM client private key, paired with --replica-tls-cert-file")
	replicaMaxSnapshot := flag.String("replica-max-snapshot", "256mb", "largest full-resync snapshot (e.g. 512mb, 2gb) this replica will accept from its primary; bigger is refused rather than buffered. Without --maxmemory a snapshot may take up to 16 times this in memory, so raise it only as far as your dataset needs")
	showVersion := flag.Bool("version", false, "print the version and exit")
	maxClientsPerIP := flag.Int("maxclients-per-ip", 1000, "maximum simultaneous connections from one peer address to the cache store's listeners (counted from accept, so including connections still in a TLS handshake); further ones are refused, so that one source cannot take every --maxclients slot. Clients behind one NAT, proxy or published container port share an address and so share the limit. 0 disables the limit")
	maxClientBuffers := flag.String("max-client-buffers", "1gb", "most memory all clients together may hold in flight: the bytes of commands as they are received (with a fixed cost for each argument, which a command of a million one-byte arguments would otherwise not be charged), of replies while they are being written to a client that is slow to read them, of queued transactions and WATCHed key names, and, as an estimate, of the full-resync snapshots held for replicas (one is always allowed, so a big dataset can still replicate). Each is already limited per connection (256 MiB a command, 64 MiB a transaction, 1 MiB of watched names, --max-reply-bytes a reply), but nothing limited how many connections could each hold that much. Replies may take half of it between them (an eighth for each user in ACL mode), and every connection may always hold a few KiB of command, so slow readers cannot leave no room for anyone else's commands. A client that would go over it is told so and, for a command being received, disconnected; a read whose reply does not fit is replaced by an error, but the reply to a command that has changed something is always sent, and a replica that does not fit retries. 0 disables the limit")
	umaskFlag := flag.String("umask", "077", "the umask the server runs with, in octal, for the files it creates: Badger's value log and write-ahead log are made 0666 less this, so the default keeps them to their owner (under the usual 022 they were readable by every account on the machine, and when --persist-secure is off hold the cache in clear). \"inherit\" keeps the umask the server was started with. Files made by an earlier run with looser modes are tightened at startup either way")
	verifyTablesOnOpen := flag.Bool("verify-tables-on-open", true, "check the checksum of every block of every table of a database the first time it is opened after the server starts, and refuse to open one that fails: the server then does not start (the open comes before the load, so --on-load-failure does not apply, as it does not to any other failure to open the database); restore the database, or start with --verify-tables-on-open=false to read it as it is. It catches a bit flipped in a stored table that the per-value checksums cannot: a key's name, a table's structure, a key that goes missing. It reads the whole database at each start (about 0.6 to 0.9 ms a MiB), which --verify-tables-on-open=false skips, and does not cover the value log, nor a table changed while the server runs. The per-value checksums of strings, TTLs and collections are on regardless, and set one damaged entry aside without stopping the rest")
	maxClients := flag.Int("maxclients", 10000, "maximum simultaneous connections across the cache store's listeners; further connections are refused. 0 disables the limit")
	clientTimeout := flag.Duration("client-timeout", 3*time.Minute, "close a cache store connection that sends nothing for this long between commands; 0 never. Independently of this, a connection that stalls mid-command or stops reading replies for 30s is always dropped. Replica links (after SYNC) are exempt")
	authTimeout := flag.Duration("preauth-timeout", preAuthTimeout, "when a password or ACL is required, how long a connection has to authenticate before it is dropped; an absolute deadline that traffic does not extend. 0 disables it")
	flag.Parse()
	filecheck.WarnCredentialFlags(flag.CommandLine, map[string]string{
		"requirepass": requirePassEnvVar, "masterauth": masterAuthEnvVar,
	})

	if *showVersion {
		fmt.Println(version.String("kryptonkv-server"))
		return
	}

	kryptonkv.SetVerifyTablesOnOpen(*verifyTablesOnOpen)

	// Before anything is created: the umask the files the server makes will get.
	if _, err := applyUmask(*umaskFlag); err != nil {
		log.Fatal(err)
	}

	var secretErr error
	if *requirePass == "" {
		*requirePass, secretErr = secretFromEnv(requirePassEnvVar)
		if secretErr != nil {
			log.Fatalf("%v", secretErr)
		}
	}
	if *masterAuth == "" {
		*masterAuth, secretErr = secretFromEnv(masterAuthEnvVar)
		if secretErr != nil {
			log.Fatalf("%v", secretErr)
		}
	}
	if *masterAuthUsername == "" {
		*masterAuthUsername = os.Getenv(masterAuthUsernameEnvVar)
	}

	if *maxClientsPerIP < 0 {
		log.Fatalf("invalid --maxclients-per-ip %d: must not be negative (0 disables the limit)", *maxClientsPerIP)
	}
	maxClientBuffersN, err := parseByteSize(*maxClientBuffers)
	if err != nil || maxClientBuffersN < 0 {
		log.Fatalf("invalid --max-client-buffers %q: must be a size such as 512mb, or 0 for no limit", *maxClientBuffers)
	}
	if *maxClients < 0 {
		log.Fatalf("invalid --maxclients %d: must not be negative", *maxClients)
	}
	if *clientTimeout < 0 {
		log.Fatalf("invalid --client-timeout %v: must not be negative", *clientTimeout)
	}
	if *authTimeout < 0 {
		log.Fatalf("invalid --preauth-timeout %v: must not be negative", *authTimeout)
	}
	preAuthTimeout = *authTimeout
	maxSnapshotBytes, err := parseByteSize(*replicaMaxSnapshot)
	if err != nil || maxSnapshotBytes <= 0 {
		log.Fatalf("invalid --replica-max-snapshot %q: must be a positive size such as 512mb", *replicaMaxSnapshot)
	}
	if maxSnapshotBytes > maxReplicaSnapshotLimit {
		log.Fatalf("invalid --replica-max-snapshot %q: must not be more than %d bytes (1 TiB)", *replicaMaxSnapshot, maxReplicaSnapshotLimit)
	}

	if *onKeyCollision != collisionPolicyWarn && *onKeyCollision != collisionPolicyFail {
		log.Fatalf("invalid --on-key-collision %q: must be %q or %q", *onKeyCollision, collisionPolicyWarn, collisionPolicyFail)
	}
	if *onLoadFailure != loadFailureFail && *onLoadFailure != loadFailureEmpty {
		log.Fatalf("invalid --on-load-failure %q: must be %q or %q", *onLoadFailure, loadFailureFail, loadFailureEmpty)
	}
	if !validEvictionPolicies[*maxMemoryPolicy] {
		log.Fatalf("invalid --maxmemory-policy %q: must be one of noeviction, allkeys-random, volatile-random, volatile-ttl", *maxMemoryPolicy)
	}
	if *execMaxTime < 0 {
		log.Fatalf("invalid --exec-max-time %s: must not be negative (0 means no limit)", *execMaxTime)
	}
	execMaxWorkN, err := parseByteSize(*execMaxWork)
	if err != nil || execMaxWorkN < 0 {
		log.Fatalf("invalid --exec-max-work %q: must be a size such as 512mb, or 0 for no limit", *execMaxWork)
	}
	maxReplyBytesN, err := parseByteSize(*maxReplyBytes)
	if err != nil || maxReplyBytesN <= 0 {
		log.Fatalf("invalid --max-reply-bytes %q: must be a positive size such as 128mb", *maxReplyBytes)
	}
	if err := checkClientBuffers(maxClientBuffersN, maxReplyBytesN); err != nil {
		log.Fatalf("%v", err)
	}
	if maxClientBuffersN > 0 && maxClientBuffersN < int64(maxCommandBytes) {
		log.Printf("WARNING: --max-client-buffers (%d) is less than the largest command a client may send (%d), so a command that large is refused and its connection closed", maxClientBuffersN, maxCommandBytes)
	}
	grpcMaxRecvBytes, err := parseByteSize(*grpcMaxRecv)
	if err != nil || grpcMaxRecvBytes <= 0 || grpcMaxRecvBytes > 1<<30 {
		log.Fatalf("invalid --grpc-max-recv-size %q: must be a size between 1 byte and 1gb, such as 4mb", *grpcMaxRecv)
	}
	if *grpcMaxConns < 0 || *grpcMaxStreams == 0 || *grpcMaxStreams > math.MaxUint32 || *grpcIdleTimeout < 0 || *grpcSendTimeout < 0 {
		log.Fatalf("invalid gRPC limits: --grpc-maxconns, --grpc-idle-timeout and --grpc-send-timeout must not be negative, and --grpc-max-streams must be between 1 and 4294967295")
	}
	// time.NewTicker panics on a non-positive interval, which used to surface as
	// a goroutine trace after the listeners were bound.
	if *saveInterval < 0 {
		log.Fatalf("invalid --save-interval %s: must not be negative (0 turns periodic saving off)", *saveInterval)
	}
	if *finalSaveTimeout < 0 {
		log.Fatalf("invalid --final-save-timeout %s: must not be negative (0 waits for as long as the save takes)", *finalSaveTimeout)
	}
	if *activeExpireInterval <= 0 {
		log.Fatalf("invalid --active-expire-interval %s: must be positive", *activeExpireInterval)
	}
	maxMemoryBytes, err := parseByteSize(*maxMemory)
	if err != nil {
		log.Fatalf("invalid --maxmemory %q: %v", *maxMemory, err)
	}
	replicaTLSConf, err := replicaTLSOptions{
		enabled:    *replicaTLS,
		caFile:     *replicaTLSCA,
		serverName: *replicaTLSServerName,
		certFile:   *replicaTLSCert,
		keyFile:    *replicaTLSKey,
	}.build()
	if err != nil {
		log.Fatalf("invalid --replica-tls configuration: %v", err)
	}
	if replicaTLSConf == nil && *masterAuth != "" && (*replicaOf == "" || !isLoopbackListenAddr(*replicaOf)) {
		log.Printf("WARNING: --masterauth is sent to the primary in plain text; use --replica-tls (and the primary's --cachestore-tls-listen) so it is encrypted and the primary's identity is verified")
	}
	// Files that hold credentials: a warning, not a refusal, since the shipped
	// compose file deliberately mounts its secrets world-readable in a private
	// directory.
	for _, f := range []struct{ flag, path string }{
		{"--acl-file", *aclFile}, {"--tls-key-file", *tlsKeyFile}, {"--kms-config", *kmsConfigFile},
		{"--kms-rotate-to", *kmsRotateTo}, {"--replica-tls-key-file", *replicaTLSKey},
	} {
		filecheck.Warn(f.flag, f.path)
	}
	if *requirePass != "" && *aclFile != "" {
		log.Fatalf("--requirepass and --acl-file are mutually exclusive: choose one auth model")
	}
	var acl *aclConfig
	if *aclFile != "" {
		acl, err = loadACLFile(*aclFile)
		if err != nil {
			log.Fatalf("invalid --acl-file: %v", err)
		}
	}
	var kmsConfig *kryptonkv.KMSConfig
	if *kmsConfigFile != "" {
		kmsConfig, err = loadKMSConfig(*kmsConfigFile)
		if err != nil {
			log.Fatalf("invalid --kms-config: %v", err)
		}
	}
	if *kmsRotateTo != "" {
		if kmsConfig == nil {
			log.Fatalf("--kms-rotate-to requires --kms-config to also be set")
		}
		newKmsConfig, err := loadKMSConfig(*kmsRotateTo)
		if err != nil {
			log.Fatalf("invalid --kms-rotate-to: %v", err)
		}
		kryptonkv.KeyPath = *keyPath
		if err := kryptonkv.RotateKMSKey(context.Background(), kmsConfig, newKmsConfig); err != nil {
			log.Fatalf("KMS key rotation failed: %v", err)
		}
		log.Printf("KMS keyring key rotated to key_id=%s; update --kms-config to %s before the next restart, then it is safe to retire the old CMK's key material", newKmsConfig.KeyID, *kmsRotateTo)
		os.Exit(0)
	}
	var replicaOfHost, replicaOfPort string
	if *replicaOf != "" {
		replicaOfHost, replicaOfPort, err = net.SplitHostPort(*replicaOf)
		if err != nil {
			log.Fatalf("invalid --replicaof %q: %v", *replicaOf, err)
		}
	}

	plainCacheStoreEnabled := *cacheStoreAddr != "" && *cacheStoreAddr != cacheStoreListenOff
	tlsCacheStoreEnabled := *cacheStoreTLSAddr != ""
	if *replicaOf != "" {
		for _, listen := range []string{*cacheStoreAddr, *cacheStoreTLSAddr} {
			if lh, lp, err := net.SplitHostPort(listen); err == nil && targetsSelf(replicaOfHost, replicaOfPort, lh, lp) {
				log.Fatalf("invalid --replicaof %q: %v (it matches this server's own listen address %s)", *replicaOf, errReplicaOfSelf, listen)
			}
		}
	}
	// The registry of connections is made after the TLS configuration, and a handshake can find a new client
	// CA at any time: the hook reaches the registry through this once it is there.
	var connRegistry atomic.Pointer[clientRegistry]
	tlsOpts := tlsOptions{
		certFile:    *tlsCertFile,
		keyFile:     *tlsKeyFile,
		caFile:      *tlsCAFile,
		authClients: *tlsAuthClients,
		minVersion:  *tlsMinVersion,
		onCAChange: func(pool *x509.CertPool) {
			if reg := connRegistry.Load(); reg != nil {
				if n := reg.closeUnverified(pool); n > 0 {
					log.Printf("cache store: closed %d established connection(s) whose client certificate the reloaded client CA no longer trusts", n)
				}
			}
		},
	}
	switch {
	case tlsOpts.configured() && !tlsCacheStoreEnabled && !*tlsGRPC:
		log.Fatalf("--tls-cert-file/--tls-key-file set but nothing serves TLS: set --cachestore-tls-listen and/or --tls-grpc")
	case !tlsOpts.configured() && (tlsCacheStoreEnabled || *tlsGRPC):
		log.Fatalf("--cachestore-tls-listen or --tls-grpc set without --tls-cert-file/--tls-key-file")
	}
	var tlsConf *tls.Config
	if tlsOpts.configured() {
		tlsConf, err = tlsOpts.build()
		if err != nil {
			log.Fatalf("invalid TLS configuration: %v", err)
		}
		if w := tlsOpts.unusedCAWarning(); w != "" {
			log.Print(w)
		}
	}
	if *runAsCachestore && !plainCacheStoreEnabled && !tlsCacheStoreEnabled {
		log.Fatalf("--run-as-cachestore requires --cachestore-listen and/or --cachestore-tls-listen to be set")
	}
	noAuthConfigured := *requirePass == "" && acl == nil
	if plainCacheStoreEnabled && !isLoopbackListenAddr(*cacheStoreAddr) {
		log.Printf("WARNING: --cachestore-listen=%s is not loopback-only and has no TLS — traffic, including AUTH, travels in plain text; consider --cachestore-tls-listen instead\n", *cacheStoreAddr)
		if noAuthConfigured {
			log.Fatalf("refusing to start: --cachestore-listen=%s is reachable off-loopback with no --requirepass/--acl-file set — anyone who can reach it would have full access; set one of them or bind to loopback", *cacheStoreAddr)
		}
	}
	if tlsCacheStoreEnabled && !isLoopbackListenAddr(*cacheStoreTLSAddr) && noAuthConfigured {
		log.Fatalf("refusing to start: --cachestore-tls-listen=%s is reachable off-loopback with no --requirepass/--acl-file set — anyone who can reach it would have full access; set one of them or bind to loopback", *cacheStoreTLSAddr)
	}
	if !isLoopbackListenAddr(*listenAddr) {
		log.Printf("WARNING: --listen=%s is not loopback-only — the gRPC API is reachable off-loopback\n", *listenAddr)
		if noAuthConfigured {
			log.Fatalf("refusing to start: --listen=%s is reachable off-loopback with no --requirepass/--acl-file set — anyone who can reach it would have full access; set one of them or bind to loopback", *listenAddr)
		}
	}

	kryptonkv.StorePath = *storePath
	kryptonkv.KeyPath = *keyPath
	kryptonkv.KMSKeyConfig = kmsConfig
	if err := kryptonkv.CheckKeyPathOutsideStore(); err != nil {
		log.Fatalf("refusing to start: %v", err)
	}

	rawGRPCLis, err := net.Listen("tcp", *listenAddr)
	if err != nil {
		log.Fatalf("failed to listen on %s: %v", *listenAddr, err)
	}
	if *grpcMaxConnsPerIP < 0 || *grpcAuthTimeout < 0 {
		log.Fatalf("invalid gRPC limits: --grpc-max-conns-per-ip and --grpc-auth-timeout must not be negative")
	}
	lis := grpcguard.NewListener(rawGRPCLis, grpcguard.ConnLimits{
		MaxConns:   *grpcMaxConns,
		MaxPerIP:   *grpcMaxConnsPerIP,
		AuthWithin: *grpcAuthTimeout,
	})

	if startupErr := kryptonkv.Start(); startupErr != nil {
		log.Fatalf("startup failed: %v", startupErr)
	}

	// Files an earlier run made under a looser umask (Badger asks for 0666) are
	// readable by other accounts; the umask above only covers the ones made from now.
	tightened, tightenErr := kryptonkv.TightenPermissions(kryptonkv.StorePath)
	if tightened > 0 {
		log.Printf("cache store: removed group and other access from %d file(s) and directories under %s", tightened, kryptonkv.StorePath)
	}
	if tightenErr != nil {
		log.Printf("WARNING: could not remove group and other access from everything under %s: %v. Anyone who can read those files can read what is stored, in clear when --persist-secure is off", kryptonkv.StorePath, tightenErr)
	}

	// Declared here (rather than inside the block below) so the shutdown
	// sequence can also reach it to force a final save.
	var cmdChannel chan CkvCommand
	// What the RESP SHUTDOWN command fires; main waits on it beside the signals.
	shutdownReq := newShutdownTrigger()
	var cacheStoreLis, cacheStoreTLSLis net.Listener // closed first at shutdown
	if *runAsCachestore {
		if plainCacheStoreEnabled {
			cacheStoreLis, err = net.Listen("tcp", *cacheStoreAddr)
			if err != nil {
				log.Fatalf("failed to listen on %s: %v", *cacheStoreAddr, err)
			}
		}
		if tlsCacheStoreEnabled {
			rawLis, err := net.Listen("tcp", *cacheStoreTLSAddr)
			if err != nil {
				log.Fatalf("failed to listen on %s: %v", *cacheStoreTLSAddr, err)
			}
			cacheStoreTLSLis = tls.NewListener(rawLis, tlsConf)
		}

		if err := kryptonkv.CreateDatabase(*persistDb, *persistSecure); err != nil && !strings.Contains(err.Error(), "already exists") {
			log.Fatalf("failed to create persist database %s: %v", *persistDb, err)
		}
		// The persisted cache store holds every key and value the cache has, and
		// was always written in clear text, outside the keyring/KMS protection every
		// other database gets. New ones are now encrypted by default; an existing
		// plaintext one cannot be converted in place, so say so rather than leave it
		// unremarked.
		if secure, err := kryptonkv.IsDatabaseSecure(*persistDb); err == nil && !secure {
			log.Printf("WARNING: the persisted cache store %q is stored UNENCRYPTED on disk; anyone who can read the data directory can read the whole cache. It cannot be converted in place. To move to an encrypted one, start a second instance with a new --persist-db (encrypted by default) and --replicaof pointing at this server, let it sync, SAVE it, and switch over; see docs/SECURITY.md", *persistDb)
		}
		store, err := loadPersistedStore(*persistDb, *onKeyCollision, *onLoadFailure)
		if err != nil {
			log.Fatalf("%v: refusing to start, since an empty cache would be acknowledging writes it may not keep. Fix the cause (is the keyring the one this database was made with, and is the store volume mounted?) and restart, or start with --on-load-failure=empty to accept an empty cache in its place", err)
		}
		// CONFIG GET save should report the rule actually in effect, not the
		// static placeholder NewDatastore() seeds it with.
		store.config["save"] = fmt.Sprintf("%d %d", int(saveInterval.Seconds()), *saveMinChanges)
		store.autoSave = *saveInterval > 0
		store.stopWritesOnSaveError = *stopWritesOnSaveError && *saveInterval > 0
		store.maxMemory = maxMemoryBytes
		if maxMemoryBytes == 0 {
			// Nothing else bounds it: the growth check, eviction and the replica
			// ceiling all work from this budget. A command a few bytes long can
			// make a string of up to 64 MiB (SETRANGE, SETBIT), so any client that
			// may write can use all the memory there is.
			log.Printf("WARNING: --maxmemory is 0, so the cache store's memory is not limited: any client that may write can grow it until the process is killed (a SETRANGE of a few bytes makes a string of up to %d MiB). Set --maxmemory to a budget, with --maxmemory-policy to say what is evicted at it", maxBulkLength>>20)
		}
		store.maxReplyBytes = maxReplyBytesN
		store.snapshotGate = newSnapshotGate(maxClientBuffersN)
		store.execMaxTime = *execMaxTime
		store.execMaxWork = execMaxWorkN
		store.evictionPolicy = *maxMemoryPolicy
		store.config["maxmemory"] = *maxMemory
		store.config["maxmemory-policy"] = *maxMemoryPolicy
		if store.maxMemory > 0 {
			// loadFromDisk never routes through touch()/recomputeSize (it
			// populates store.keys directly), and maxMemory wasn't set yet
			// while it ran anyway — without this, a server started with
			// --maxmemory against a non-empty persisted dataset would boot
			// reporting used_memory:0 until the first write touched something.
			rebuildSizes(store)
			warnIfLoadedOverBudget(store)
		}

		cmdChannel = make(chan CkvCommand)

		registry := newClientRegistry()
		connRegistry.Store(registry)
		registry.authThrottle = grpcguard.NewAuthThrottle()
		registry.maxClients = int64(*maxClients)
		registry.maxPerIP = *maxClientsPerIP
		registry.buffers = newByteBudget(maxClientBuffersN)
		registry.allowReadonlySync = *syncReadonlyUsers
		registry.idleTimeout = *clientTimeout
		store.connectedClients = registry.count
		store.totalConnectionsReceived = registry.totalConnectionsReceived
		store.takeWatchReleases = registry.watchReleases.take
		store.watchReleaseWake = registry.watchReleases.wake
		repl := &replicationController{
			id:             newReplID(),
			maxMemory:      maxMemoryBytes,
			masterUser:     *masterAuthUsername,
			masterPass:     *masterAuth,
			maxSnapshot:    maxSnapshotBytes,
			allowedMasters: parseAllowedMasters(*replicaOfAllow, replicaOfHost, replicaOfPort),
			tlsConf:        replicaTLSConf,
		}
		store.selfOrigin = repl.id
		store.onReplicaOverflow = repl.overflowed
		store.isReplica = repl.IsReplicating
		if plainCacheStoreEnabled {
			repl.addListener(*cacheStoreAddr)
		}
		if tlsCacheStoreEnabled {
			repl.addListener(*cacheStoreTLSAddr)
		}
		store.replicationInfo = func() (role, masterHost, masterPort, masterLinkStatus string) {
			if !repl.IsReplicating() {
				return "master", "", "", ""
			}
			host, port, linkUp := repl.MasterInfo()
			status := "down"
			if linkUp {
				status = "up"
			}
			return "slave", host, port, status
		}
		store.replicaSyncInfo = repl.SyncInfo
		// Only now does anything run that touches the store: the fields above were
		// written while stateProcessor was already reading them, which a very short
		// --active-expire-interval could have turned into a data race.
		go stateProcessor(cmdChannel, store, *persistDb, *saveMinChanges)
		if *saveInterval > 0 {
			go runPeriodicSave(*saveInterval, cmdChannel)
		}
		go runActiveExpire(*activeExpireInterval, cmdChannel)
		if *replicaOf != "" {
			repl.StartReplicaOf(replicaOfHost, replicaOfPort, cmdChannel)
		}
		// SHUTDOWN reuses the exact graceful path a real SIGTERM already
		// triggers below (grpc drain -> forced save -> kryptonkv.Shutdown), but
		// asks for it in-process rather than by signalling itself: a signal
		// cannot be told from an operator's, and a second one aborts the
		// save.
		triggerShutdown := shutdownReq.Fire

		if cacheStoreLis != nil {
			go serveCacheStore("plain-text", cacheStoreLis, cmdChannel, *requirePass, acl, registry, tlsHandshakeTimeout, triggerShutdown, repl)
		}
		if cacheStoreTLSLis != nil {
			go serveCacheStore("TLS", cacheStoreTLSLis, cmdChannel, *requirePass, acl, registry, tlsHandshakeTimeout, triggerShutdown, repl)
		}
	}

	// Authentication is a tap handle (grpcAuthOption), so a call is refused on
	// its headers, before its body is read and decoded; it is always installed,
	// and when *requirePass is empty and no --acl-file is set it is a no-op on
	// every call. Failed logins are throttled per peer, so passwords cannot be
	// guessed at line rate.
	// Interceptors, outermost first: a panic anywhere below is contained, the
	// unauthenticated health Watch is capped, and a client that stops reading a
	// stream cannot hold it open.
	authThrottle := grpcguard.NewAuthThrottle()
	grpcOpts := append(grpcguard.ServerOptions(grpcguard.Limits{
		MaxConns:    *grpcMaxConns,
		MaxStreams:  uint32(*grpcMaxStreams),
		MaxRecvSize: int(grpcMaxRecvBytes),
		IdleTimeout: *grpcIdleTimeout,
		SendStall:   *grpcSendTimeout,
	}),
		grpcAuthOption(*requirePass, acl, authThrottle),
		grpc.ChainUnaryInterceptor(grpcguard.RecoverUnary()),
		grpc.ChainStreamInterceptor(grpcguard.RecoverStream(), grpcguard.HealthWatchLimit(grpcguard.MaxHealthWatchStreams), grpcguard.SendStall(*grpcSendTimeout)),
	)
	if *tlsGRPC {
		// credentials.NewTLS clones tlsConf, so sharing the one *tls.Config
		// with the cache store's TLS listener is safe.
		grpcOpts = append(grpcOpts, grpc.Creds(credentials.NewTLS(tlsConf)))
	}
	grpcServer := grpc.NewServer(grpcOpts...)
	kryptonKVServer := grpcserver.New()
	if *runAsCachestore {
		// The database the cache store persists to is the server's own: through the gRPC API a
		// full-role caller could plant entries in it that the next start loads past --maxmemory.
		kryptonKVServer.Reserve(*persistDb)
	}
	kryptonkvv1.RegisterKryptonKVServer(grpcServer, kryptonKVServer)
	healthServer := grpcserver.NewHealthServer()
	grpc_health_v1.RegisterHealthServer(grpcServer, healthServer)

	go func() {
		log.Printf("kryptonkv-server listening on %s\n", *listenAddr)
		if err := grpcServer.Serve(lis); err != nil {
			log.Printf("grpc server stopped serving: %v\n", err)
		}
	}()

	sigChan := make(chan os.Signal, 4)
	signal.Notify(sigChan, shutdownSignals()...)
	// A second signal ends the wait (see awaitShutdown): the operator is looking at
	// a shutdown that is not finishing (a stuck drain or save) and wants out. It
	// used to be swallowed, leaving only SIGKILL. Whatever
	// has not been saved by then is lost, as it would be to a kill; it says so.
	cause := awaitShutdown(sigChan, shutdownReq, os.Exit)
	log.Printf("Received shutdown request (%s), initiating shutdown...", cause)

	// Stop routing new traffic here, then drain in-flight RPCs before touching
	// kryptonkv's connection pool (see plan: Shutdown ordering).
	grpcserver.SetNotServing(healthServer)

	grpcguard.EndHealthWatches() // an open health Watch would hold GracefulStop for its whole timeout
	stopped := make(chan struct{})
	go func() {
		grpcServer.GracefulStop()
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-time.After(drainTimeout):
		log.Println("Graceful drain timed out, forcing gRPC server stop")
		grpcServer.Stop()
	}

	// Force a final save before kryptonkv.Shutdown closes the connection pool —
	// BatchInsert would race/fail against a closing pool afterwards. No new
	// RESP connections first; and FINALSAVE makes the command loop refuse
	// everything once it has saved, so no write is acknowledged that the save
	// did not include (see stateProcessor).
	exitCode := 0
	if *runAsCachestore {
		for _, l := range []net.Listener{cacheStoreLis, cacheStoreTLSLis} {
			if l != nil {
				_ = l.Close()
			}
		}
		if !finalSave(cmdChannel, *finalSaveTimeout) {
			exitCode = 1
		}
		// A background save reclaims value-log space after it has reported, through
		// the pool Shutdown is about to close: let it finish first.
		if !waitForBackgroundSaves(backgroundSaveGrace) {
			log.Printf("a background save was still running %s after the final save; shutting down anyway", backgroundSaveGrace)
		}
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	if err := kryptonkv.Shutdown(shutdownCtx, shutdownTimeout); err != nil {
		log.Printf("Shutdown error: %v\n", err)
	} else {
		log.Println("Shutdown complete")
	}
	kryptonkv.ShowMetrics()
	// Non-zero when the final save did not get everything to disk, so that a
	// supervisor (or a script running the server) can tell this shutdown lost data
	// from a clean one.
	os.Exit(exitCode)
}

// checkClientBuffers refuses a --max-client-buffers that cannot hold the largest
// reply --max-reply-bytes allows. Replies may take half of the budget between them
// (see byteBudget), so with less than twice the reply limit every reply of that size
// is a permanent error, not a rare one. 0 is no limit.
func checkClientBuffers(buffers, maxReply int64) error {
	if buffers > 0 && buffers < 2*maxReply {
		return fmt.Errorf("invalid --max-client-buffers %d: replies may hold only half of it, less than --max-reply-bytes (%d), so every reply near that size would be refused; use at least %d, or lower --max-reply-bytes, or 0 for no limit", buffers, maxReply, 2*maxReply)
	}
	return nil
}

// backgroundSaveGrace is how long shutdown waits for a background save's reclaim of
// value-log space, which is bounded work (maxReclaimFilesPerSave files).
const backgroundSaveGrace = 10 * time.Second

// finalSave asks the command loop for FINALSAVE and waits for it, for at most
// timeout (0 waits for as long as the save takes). Bounded, so a command loop
// that is stuck cannot hold the process past everything else's timeout.
// It reports whether the cache store is on disk: false for a save
// that failed, was incomplete, or did not finish in time, each of which has
// already been logged.
func finalSave(cmdChannel chan<- CkvCommand, timeout time.Duration) bool {
	var saveTimeout <-chan time.Time
	if timeout > 0 {
		t := time.NewTimer(timeout)
		defer t.Stop()
		saveTimeout = t.C
	}
	resp := make(chan string, 1)
	select {
	case cmdChannel <- CkvCommand{Op: "FINALSAVE", Resp: resp}:
		select {
		case ack := <-resp:
			if strings.HasPrefix(ack, "-ERR") {
				log.Printf("final cache store save failed: %s", strings.TrimSpace(ack))
				return false
			}
			log.Println("Cache store saved to disk")
			return true
		case <-saveTimeout:
			log.Printf("final cache store save did not finish within --final-save-timeout (%s); continuing with shutdown, and what it had not written is lost", timeout)
			return false
		}
	case <-saveTimeout:
		log.Printf("the cache store's command loop did not take the final save within --final-save-timeout (%s); continuing with shutdown, and what it had not written is lost", timeout)
		return false
	}
}

// loadKMSConfig reads and validates the --kms-config JSON file
// ({"provider":"aws-kms","region":...,"key_id":...,"endpoint":...},
// endpoint optional).
func loadKMSConfig(path string) (*kryptonkv.KMSConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}
	cfg := &kryptonkv.KMSConfig{}
	if err := json.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", path, err)
	}
	if cfg.Provider == "" || cfg.Region == "" || cfg.KeyID == "" {
		return nil, errors.New("kms config must set provider, region, and key_id")
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return cfg, nil
}

// serveCacheStore accepts connections on lis and hands each to
// handleConnection, sharing one code path between the plain-text and TLS
// cache-store listeners — lis is either a raw net.Listener or one wrapped by
// tls.NewListener, and completeTLSHandshake is a no-op for the former. label
// ("plain-text" / "TLS") goes into the log lines so it's obvious from the log
// which port a client arrived on.
func serveCacheStore(label string, lis net.Listener, cmdChan chan<- CkvCommand, requirePass string, acl *aclConfig, registry *clientRegistry, handshakeTimeout time.Duration, triggerShutdown func(), repl *replicationController) {
	log.Printf("kryptonkv-server (cache store, %s) listening on %s\n", label, lis.Addr())
	var backoff time.Duration
	for {
		conn, err := lis.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				log.Printf("cache store (%s) listener closed, no longer accepting\n", label)
				return
			}
			// Anything else — out of file descriptors, a connection reset
			// before we got to it — is a problem with that one accept, not the
			// listener. Returning here would leave the server up but deaf, so
			// back off and keep accepting, as net/http does.
			backoff = min(max(2*backoff, 5*time.Millisecond), time.Second)
			log.Printf("cache store (%s) accept failed: %v; retrying in %v\n", label, err, backoff)
			time.Sleep(backoff)
			continue
		}
		backoff = 0

		host := peerHostOf(conn)
		if !registry.tryAcquire(host) {
			rejectConnection(conn)
			continue
		}
		// Each connection gets its own goroutine so slow or idle clients
		// never block others; all of them funnel commands into the single
		// cmdChan processed by stateProcessor.
		go func(conn net.Conn) {
			defer registry.release(host)
			if err := completeTLSHandshake(conn, handshakeTimeout); err != nil {
				connLog.Printf("tls-handshake", "cache store (%s) TLS handshake with %s failed: %v\n", label, conn.RemoteAddr(), err)
				_ = conn.Close()
				return
			}
			handleConnection(conn, cmdChan, requirePass, acl, registry, triggerShutdown, repl)
		}(conn)
	}
}

// peerHostOf is the address a connection came from, without its port.
func peerHostOf(conn net.Conn) string {
	addr := conn.RemoteAddr().String()
	if host, _, err := net.SplitHostPort(addr); err == nil {
		return host
	}
	return addr
}

// rejectConnection turns away a connection that arrived over the --maxclients
// or --maxclients-per-ip limit. Plain-text peers get Redis's own error line; a TLS peer is just
// closed, since replying would mean completing a handshake we refuse to spend
// resources on.
func rejectConnection(conn net.Conn) {
	if _, isTLS := conn.(*tls.Conn); !isTLS {
		_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
		_, _ = conn.Write([]byte("-ERR max number of clients reached\r\n"))
	}
	_ = conn.Close()
}

// parseAllowedMasters builds the set REPLICAOF may target while --masterauth is
// set: the --replicaof address (at its port only) plus every entry of csv, each a
// host, which allows every port, or host:port, which allows that one. A "*" entry
// is kept in the set and honoured by allowsMaster.
func parseAllowedMasters(csv, startupHost, startupPort string) map[string]struct{} {
	allowed := make(map[string]struct{})
	if startupHost != "" {
		if startupPort != "" {
			allowed[allowedMasterKey(normalizeHost(startupHost), startupPort)] = struct{}{}
		} else {
			allowed[normalizeHost(startupHost)] = struct{}{}
		}
	}
	for _, h := range strings.Split(csv, ",") {
		if h = strings.TrimSpace(h); h == "" {
			continue
		}
		if host, port, err := net.SplitHostPort(h); err == nil && host != "" && port != "" {
			allowed[allowedMasterKey(normalizeHost(host), port)] = struct{}{}
			continue
		}
		allowed[normalizeHost(h)] = struct{}{}
	}
	return allowed
}

// connState is per-connection state that neither Datastore nor stateProcessor
// have any business tracking: authentication, the ACL role/username (if
// any) that authentication produced, the connection's registry id, its
// CLIENT SETNAME name, and any in-progress MULTI transaction. Shared by
// handleAuth/handleHello/handleClient/the MULTI-family handlers.
type connState struct {
	authenticated bool
	role          aclRole // meaningful once authenticated; roleFull outside ACL mode
	aclMode       bool    // the server runs with --acl-file: see limitsRefused
	// What the connection authenticated as under --acl-file, so that a reload of the list that removed or
	// changed that user is noticed at its next command (checkACL): the list's generation then, and a
	// fingerprint of the user. aclBound is false until it has authenticated that way.
	aclBound bool
	aclGen   int64
	aclFP    [32]byte
	username string // "" outside ACL mode
	id       int64
	name     string

	inMulti    bool
	multiError bool // a queuing-time error occurred; EXEC must EXECABORT
	// queuedBytes is the size of what is queued, and queueFull is set once the
	// transaction has outgrown the limits below: its queue is dropped and EXEC
	// will abort.
	queuedBytes int
	queueFull   bool

	// throttle and peerHost slow password guessing on this connection's peer
	// address; see authBlocked and authResult. Nil throttle: no limiting.
	throttle *grpcguard.AuthThrottle
	peerHost string
	// throttleID is who the throttle counts failed logins against: peerHost, or the
	// client's verified certificate (grpcguard.ConnIdentity). Empty means peerHost.
	throttleID string
	queued     []queuedCommand
	// execWrote is whether the last EXEC ran a transaction that had a write in it, which
	// is what makes its reply one that must be sent (see replyMustBeSent).
	execWrote bool
	// execLens and execWrites describe the reply to the last EXEC that ran (nil if it did not):
	// the length of each command's reply in it, and whether that command was a write. See
	// degradedExecReply.
	execLens   []int
	execWrites []bool
	watching   map[string]int64 // key -> baseline, accumulated across WATCH calls

	// buffers is the shared budget for client memory (nil: none), and held what
	// this connection has claimed from it for its queued transaction and its
	// WATCHed key names; watchBytes is the part of held that is the latter.
	buffers    *byteBudget
	held       int64
	watchBytes int64

	// release hands keys this connection no longer watches to the store without
	// waiting for it (clientRegistry.watchReleases.add). Nil in a connState built
	// without a registry, where releaseWatches falls back to sending a command.
	release func(keys []string)
}

// reserve claims n bytes of the shared client-buffer budget for this connection,
// reporting false, and claiming nothing, if they are not there.
func (s *connState) reserve(n int64) bool {
	if !s.buffers.reserve(n) {
		return false
	}
	s.held += n
	return true
}

// unreserve gives back up to n of what the connection holds.
func (s *connState) unreserve(n int64) {
	n = min(n, s.held)
	if n <= 0 {
		return
	}
	s.held -= n
	s.buffers.release(n)
}

// dropQueue discards the queued transaction and returns the memory it held.
func (s *connState) dropQueue() {
	s.unreserve(int64(s.queuedBytes))
	s.queued, s.queuedBytes, s.queueFull = nil, 0, false
}

// isClientCommand reports whether op may be forwarded to stateProcessor on a
// client's behalf: every registered command, plus SAVE/BGSAVE, which
// stateProcessor handles itself because they need its save bookkeeping.
func isClientCommand(op string) bool {
	if _, ok := commandRegistry[op]; ok {
		return true
	}
	return op == "SAVE" || op == "BGSAVE"
}

// reportCloseError logs the error of closing a client connection, rate limited, and says
// nothing for those that only mean the peer has gone: a TLS close to a peer that has gone
// fails with "failed to send closeNotify alert ... broken pipe", once for every connection it
// drops, and each used to be a log line at the connection rate.
func reportCloseError(remote net.Addr, err error) {
	if err == nil || errors.Is(err, net.ErrClosed) || errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ECONNRESET) {
		return
	}
	connLog.Printf("close-error", "Error closing connection from %s: %v\n", remote, err)
}

// handleConnection deals with network I/O and RESP parsing. Commands are read
// one at a time and funnelled into cmdChan, so replies leave in the same order
// the client sent its requests.
//
// requirePass, when non-empty, gates every command but AUTH/HELLO/QUIT behind
// a per-connection authenticated flag — the same minimal pre-auth allowlist
// real Redis itself uses. acl, when non-nil (mutually exclusive with
// requirePass), additionally gates commandRequiresFullRole commands behind
// state.role once authenticated. AUTH, HELLO, RESET, CLIENT and ACL are all
// handled entirely here rather than via commandRegistry (they never touch
// cmdChan/Datastore), since they need either per-connection state the
// single shared stateProcessor goroutine has no business tracking, or
// (QUIT, SHUTDOWN) effects on the connection/process that a Datastore
// command can't express.
func handleConnection(conn net.Conn, cmdChan chan<- CkvCommand, requirePass string, acl *aclConfig, registry *clientRegistry, triggerShutdown func(), repl *replicationController) {
	defer func(conn net.Conn) {
		// A peer that has gone makes a TLS close fail ("failed to send closeNotify alert ...
		// broken pipe"), for every connection it drops: rate limited, and not said at all for
		// the errors that only mean it is gone.
		reportCloseError(conn.RemoteAddr(), conn.Close())
	}(conn)

	// A panic here (parser, MULTI/WATCH bookkeeping, ...) would otherwise kill
	// the whole process, not just this connection.
	defer func() {
		if r := recover(); r != nil {
			connLog.Printf("panic", "Panic serving %s: %v\n%s", conn.RemoteAddr(), r, debug.Stack())
		}
	}()

	entry := registry.register(conn.RemoteAddr().String(), conn.LocalAddr().String())
	registry.setConn(entry.id, conn)
	defer registry.unregister(entry.id)

	reader := newConnRespReader(conn, registry.idleTimeout, clientStallTimeout)
	sw := &stallWriter{conn: conn, stall: clientStallTimeout, minRate: clientMinWriteRate}
	writer := bufio.NewWriter(sw)
	// One channel for the whole connection: this loop never has more than a
	// single command in flight. Buffered by 1 so the processor doesn't block.
	respChan := make(chan string, 1)

	peerHost, _, _ := net.SplitHostPort(conn.RemoteAddr().String())
	state := &connState{
		authenticated: requirePass == "" && acl == nil,
		role:          roleFull,
		aclMode:       acl != nil,
		id:            entry.id,
		throttle:      registry.authThrottle,
		peerHost:      peerHost,
		// Who the throttle counts this connection's failed logins against: its verified
		// client certificate if the handshake produced one, else its address.
		throttleID: grpcguard.ConnIdentity(conn, peerHost),
	}
	// What a connection that has not authenticated may take is held to the same absolute deadline for writes
	// as for reads. Read from the state at each write, so the reply to the AUTH that succeeds is not
	// cut off by it.
	sw.hardDeadline = func() time.Time {
		if state.authenticated || reader.sr == nil {
			return time.Time{}
		}
		return reader.sr.hardDeadline
	}
	if registry != nil && registry.watchReleases != nil {
		state.release = registry.watchReleases.add
	}
	if registry != nil {
		state.buffers = registry.buffers
		reader.shared = registry.buffers
		// Whatever this connection still holds of the shared budget goes back when it
		// ends, however it ends.
		defer reader.releaseHeld()
		defer func() { state.unreserve(state.held) }()
	}
	// Keys this connection WATCHed are tracked by the store only while someone
	// watches them, so let go of them however the connection ends.
	defer releaseWatches(state, cmdChan)

	for {
		reader.setPreAuth(!state.authenticated)
		args, err := reader.ReadCommand()
		if err != nil {
			// On a protocol error the stream is out of sync, so tell the
			// client what happened and hang up. Everything else (EOF, reset)
			// means the connection is already gone.
			var protoErr protocolError
			switch {
			case errors.As(err, &protoErr):
				// What the partial command holds of the shared budget is given back before the
				// reply is written, as for the other errors below: a peer that sends a large
				// argument and then breaks the protocol, and does not read, keeps the flush
				// waiting out the stall with up to 256 MiB held.
				reader.releaseHeld()
				_, _ = fmt.Fprintf(writer, "-ERR Protocol error: %s\r\n", protoErr)
				_ = writer.Flush()
			case errors.Is(err, errCrossProtocol):
				connLog.Printf("cross-protocol", "cache store: possible cross-protocol attack from %s: %v", conn.RemoteAddr(), err)
			case errors.Is(err, io.EOF), errors.Is(err, net.ErrClosed), errors.Is(err, os.ErrDeadlineExceeded):
				// Gone, or idle/stalled past its timeout: nothing to report.
			default:
				connLog.Printf("read-error", "Error reading from %s: %v\n", conn.RemoteAddr(), err)
			}
			// The reply to the last command that ran may still be in the buffer: with a next
			// command partly received it was held, and then dropped unsent when the connection
			// closed, so a write that happened was never acknowledged.
			// What the connection holds of the shared budget is given back first: the flush can
			// wait out a write stall, and the partial command's charge (up to 256 MiB) was held
			// for all of it.
			reader.releaseHeld()
			_ = writer.Flush()
			return
		}

		op := asciiUpper(args[0])

		// Whoever this connection is, the list of users may have changed since it logged in (ACL LOAD): a user
		// that was removed, or whose password or role was changed, is not let go on under the old terms.
		if !state.checkACL(acl) {
			log.Printf("cache store: closing the connection from %s: the ACL was reloaded and the access of %q was removed or changed", conn.RemoteAddr(), state.username)
			reader.releaseHeld()
			_, _ = writer.WriteString(errACLChanged)
			_ = writer.Flush()
			return
		}

		var response string
		switch {
		case op == "AUTH":
			response = handleAuth(requirePass, acl, args[1:], state)
		case op == "HELLO":
			response = handleHello(requirePass, acl, args[1:], state, registry)
		case op == "QUIT":
			_, _ = writer.WriteString(okReply)
			_ = writer.Flush()
			return
		case op == "RESET":
			releaseWatches(state, cmdChan)
			response = handleReset(requirePass, acl, state, registry)
		case !state.authenticated:
			response = errNoAuth
		// The replica role is for SYNC alone (AUTH, HELLO, QUIT and RESET, which a
		// connection needs to get that far, were handled above): everything else,
		// reads included, is refused, MULTI and ACL too.
		case state.role == roleReplica && op != "SYNC":
			response = errNoPerm(op)
		case op == "SYNC" && state.role == roleReadonly && !registry.allowReadonlySync:
			response = errNoPerm(op)
		case op == "ACL":
			response = handleACL(args[1:], state, acl)
		// While inMulti, a disallowed command must fall through to
		// handleQueue instead of being rejected here directly: Redis
		// semantics say a bad command during MULTI is a queuing-time error
		// (EXECABORT at EXEC), not an immediate reply, and handleQueue is
		// what records that (state.multiError).
		case !state.inMulti && state.role == roleReadonly && commandRequiresFullRole(op):
			response = errNoPerm(op)
		case !state.inMulti && state.limitsRefused(op, args[1:]):
			response = errNoPermLimits
		case op == "MULTI":
			response = handleMulti(state)
		case op == "EXEC":
			response = handleExec(state, cmdChan)
		case op == "DISCARD":
			if state.inMulti {
				releaseWatches(state, cmdChan)
			}
			response = handleDiscard(state)
		case op == "WATCH":
			response = handleWatch(args[1:], state, cmdChan)
		case op == "UNWATCH":
			response = handleUnwatch(args[1:], state, cmdChan)
		case op == "CLIENT":
			response = handleClient(args[1:], state, registry)
		case op == "SYNC":
			// Hands the connection off entirely to serveReplica — the normal
			// per-command loop below never runs again for it. Deliberately
			// not gated by commandRequiresFullRole: replicating is bulk-read
			// access, the same class of thing GetAll/KEYS/SCAN already are,
			// so a readonly ACL user could act as (or set up) a replica; it is
			// refused unless --sync-readonly-users (see the case above), because a
			// SYNC is the most expensive thing one can ask for, and the replica
			// role exists for the account a replica logs in as.
			// The per-command read deadline must not outlive this loop: the
			// replica-detection goroutine in serveReplica reads the bare conn.
			_ = conn.SetReadDeadline(time.Time{})
			// And the connection stops being a client: what it queued in MULTI, its
			// WATCHes and the bytes of the SYNC command itself were charged to the
			// shared budget, and would otherwise stay charged, and held, for as long
			// as the replica keeps reading.
			state.inMulti = false
			state.dropQueue()
			releaseWatches(state, cmdChan)
			reader.releaseHeld()
			state.unreserve(state.held)
			serveReplica(conn, writer, cmdChan, repl, args[1:], replPrincipal(state, acl, conn), func() bool { return state.checkACL(acl) })
			return
		case op == "SHUTDOWN":
			// Reachable here (rather than caught by the role-gate case
			// above) whenever state.inMulti is true — that case
			// deliberately steps aside during MULTI so a queued command
			// becomes a queuing-time error instead. SHUTDOWN itself was
			// never queueable (it's handled here, not by handleQueue), so
			// without this check a readonly ACL user could still shut the
			// process down via MULTI; SHUTDOWN.
			if state.role == roleReadonly {
				response = errNoPerm(op)
				break
			}
			log.Printf("cache store: SHUTDOWN received from %s, triggering graceful shutdown", conn.RemoteAddr())
			// What was pipelined ahead of it has run and is in the final save: the replies are
			// still in the buffer, held back because more input was waiting, and went with the
			// connection unsent.
			_ = writer.Flush()
			triggerShutdown()
			return
		case op == "REPLICAOF":
			// Own case, same shape and reason as SHUTDOWN's just above: it
			// sits ahead of the read-only-replica gate below on purpose —
			// REPLICAOF NO ONE's entire purpose is escaping an
			// isReplicating()==true state, so it must never be caught by a
			// gate that itself checks isReplicating(). It's also ahead of
			// the MULTI catch-all for the identical reason SHUTDOWN is: a
			// pseudo-op handled here, not via commandRegistry/handleQueue,
			// so it needs its own inline ACL check to stay blocked for a
			// readonly user even when state.inMulti steps the shared gate
			// aside.
			if state.role == roleReadonly {
				response = errNoPerm(op)
				break
			}
			if err := rejectReplicaOfSelf(args[1:], conn.LocalAddr(), repl.ownListeners()...); err != nil {
				response = "-ERR " + err.Error() + "\r\n"
				break
			}
			response = handleReplicaOf(args[1:], repl, cmdChan)
		// Server-state gate, not connection-role: any write command (or
		// admin command sharing commandRequiresFullRole's list) is refused
		// while this server is itself replicating from another primary,
		// regardless of which role issued it — a write here would just be
		// silently clobbered by the next command the primary streams down.
		// Reuses commandRequiresFullRole rather than duplicating it: a
		// write is a write regardless of *why* it's being blocked. Same
		// !state.inMulti carve-out as the ACL role-gate case above, for the
		// same reason — see handleQueue's matching duplicate check.
		case !state.inMulti && repl.IsReplicating() && replicaRefuses(op, args[1:]):
			response = errReadOnly
		case state.inMulti:
			response = handleQueue(op, args[1:], state, repl)
		case !isClientCommand(op):
			// Never forward an op the registry doesn't know: stateProcessor
			// also understands internal pseudo-ops (REPLSYNC, REPLLOAD,
			// WATCHVERSIONS, EXPIRECYCLE, ...) whose payload fields a
			// client can't fill in, so one arriving from the wire would
			// block it forever or wipe the keyspace.
			response = fmt.Sprintf("-ERR unknown command '%s'\r\n", safeEcho(op))
		default:
			cmd := CkvCommand{Op: op, Args: args[1:], Resp: respChan}
			// Send command to the single thread, then wait for its response.
			cmdChan <- cmd
			response = <-respChan
		}

		out := cleanErrorLine(response)
		response = ""
		// A reply is held whole, in memory, until the peer has taken it, and a peer
		// that reads slowly can keep it for half an hour; a few request bytes can ask
		// for a hundred megabytes of it. So what it holds is claimed from the same
		// budget as the commands clients send, within the share
		// replies may take of it. A read that does not fit is dropped and replaced by
		// an error, which frees it at once and is safe to repeat. A reply to a command
		// that has changed something is never dropped: the error
		// invites a retry that repeats the change, and an LPOP's element is gone.
		heldReply := int64(0)
		if len(out) > replyChargeMin {
			switch {
			case state.buffers.reserveReply(state.username, int64(len(out))):
				heldReply = int64(len(out))
			case state.replyMustBeSent(op, args[1:]):
				// The writes of a transaction have run, and what they answered is all that must
				// be sent: the reads' replies, which are what makes it large, are replaced as a
				// read's is when it does not fit. A writer could otherwise queue reads and any
				// write at all, never read the reply, and hold 128 MiB past the share replies may
				// take, as a readonly user could before round 11.
				if degraded, ok := state.degradedExecReply(op, out); ok {
					connLog.Printf("reply-budget", "cache store: replaced the reads in a %d-byte EXEC reply for %s: the memory for client buffers is full (--max-client-buffers)", len(out), conn.RemoteAddr())
					out = degraded
				}
				if state.buffers.reserveReply(state.username, int64(len(out))) {
					heldReply = int64(len(out))
				} else {
					state.buffers.forceReply(state.username, int64(len(out)))
					heldReply = int64(len(out))
				}
			default:
				connLog.Printf("reply-budget", "cache store: dropped a %d-byte reply for %s: the memory for client buffers is full (--max-client-buffers)", len(out), conn.RemoteAddr())
				out = errClientBuffersFull
			}
		}
		_, werr := writer.WriteString(out)
		out = ""
		state.buffers.releaseReply(state.username, heldReply) // taken by the peer, or the write has failed
		if werr != nil {
			connLog.Printf("write-error", "Error writing response to connection: %v\n", werr)
			return
		}
		// Hold the reply back only while further pipelined commands are
		// already buffered, so a batch leaves in one write while an
		// interactive client still gets an immediate answer.
		if reader.Buffered() == 0 {
			if err := writer.Flush(); err != nil {
				connLog.Printf("write-error", "Error flushing response to connection: %v\n", err)
				return
			}
		}
	}
}

// replyMustBeSent reports whether the reply to op is the only record of something
// the command has already done: any command that writes, and an EXEC that ran a
// transaction with a write in it. An EXEC of reads only is a read like any other, and is
// replaced by an error when its reply does not fit: it was always sent, so a readonly user
// could queue a hundred megabytes of GETs, EXEC, never read the reply, and hold the budget
// past the share replies may take, which left the other connections' larger commands,
// queues and WATCHes refused. What an EXEC with a write must send
// is the writes' replies, not the reads' (degradedExecReply; review round 12, R12-L4).
func (s *connState) replyMustBeSent(op string, args []string) bool {
	if op == "EXEC" {
		return s.execWrote
	}
	return replyIsTheOnlyRecord(op, args)
}

// replyIsTheOnlyRecord reports whether the reply to op is the only record of something it has done. Every
// command in writeOps is, with one exception: a GETEX that cannot remove the key. It is a write for
// everything else (a readonly user may not run it, it is propagated, it counts as a change), but a bare
// GETEX only reads, and GETEX PERSIST only clears a TTL it can clear again, so the value it returns can be
// read again and its reply, which is the whole value, is dropped when it does not fit as a GET's is. Kept
// as a write's, 20 of them over a 600 KB value were a 12 MB reply forced into the budget, the attack of
// round 12 (R12-L4) with GETEX where it used GET. With EX, PX, EXAT or PXAT a
// deadline already reached removes the key and returns its value, and then the reply is the only copy of
// it: those stay writes, whatever the deadline looks like when they are queued.
func replyIsTheOnlyRecord(op string, args []string) bool {
	if op == "GETEX" && (len(args) == 1 || (len(args) == 2 && asciiUpper(args[1]) == "PERSIST")) {
		return false
	}
	return writeOps[op]
}

// degradedExecReply is reply, the answer to an EXEC that ran a write, with the replies of its reads
// replaced by errClientBuffersFull (those longer than it) and the writes' kept, for the connection to send when the whole
// does not fit the budget. ok is false for anything else (not an EXEC, or one with no record of how
// its reply is laid out, or a reply that does not match it), in which case the reply is as it was.
func (s *connState) degradedExecReply(op, reply string) (degraded string, ok bool) {
	if op != "EXEC" || s.execLens == nil || len(s.execLens) != len(s.execWrites) {
		return "", false
	}
	header := "*" + strconv.Itoa(len(s.execLens)) + "\r\n"
	total := len(header)
	for _, n := range s.execLens {
		total += n
	}
	if total != len(reply) || !strings.HasPrefix(reply, header) {
		return "", false
	}
	var b strings.Builder
	b.WriteString(header)
	pos := len(header)
	for i, n := range s.execLens {
		// A read's reply is replaced only if that is shorter: a short one (a :0, a +OK) is kept, or
		// ten thousand of them became ten thousand errors, 17 times the reply that did not fit.
		if s.execWrites[i] || n <= len(errClientBuffersFull) {
			b.WriteString(reply[pos : pos+n])
		} else {
			b.WriteString(errClientBuffersFull)
		}
		pos += n
	}
	return b.String(), true
}

// replyChargeMin is the size above which a reply is charged to the shared client
// buffer budget while it is written. Anything that fits the connection's write
// buffer is copied into it and never waits on the peer.
const replyChargeMin = 4096

// handleAuth implements AUTH password and AUTH username password — run
// before commandRegistry and without ever touching cmdChan, see
// handleConnection's doc comment for why. Outside ACL mode, the 2-arg form
// only recognizes "default" as a username (matching real Redis's own
// implicit default user against a bare --requirepass); in ACL mode, both
// forms look the username up in acl, with the 1-arg form implicitly using
// "default".
func handleAuth(requirePass string, acl *aclConfig, args []string, state *connState) string {
	att := state.authAttempt(acl, authUsername(args), authPassword(args))
	who := loggedUsername(acl, authUsername(args))
	if blocked := state.authBlocked(att, who); blocked != "" {
		return blocked
	}
	reply := handleAuthUnthrottled(requirePass, acl, args, state)
	state.authResult(att, reply, who)
	return reply
}

// authAttempt is how the throttle counts an AUTH or HELLO AUTH:
// in ACL mode by the claimed username, which need not exist, so a
// name that does not exist is throttled exactly like one that does; otherwise by
// the password presented, so a client sending a stale one is blocked alone and
// the right password is not blocked by anyone else's failures.
func (s *connState) authAttempt(acl *aclConfig, username, password string) grpcguard.Attempt {
	who := s.throttleID
	if who == "" {
		who = s.peerHost
	}
	if acl != nil {
		return s.throttle.WithCredential(s.throttle.AccountAttempt(who, username), password)
	}
	return s.throttle.WithCredential(s.throttle.PasswordAttempt(who, password), password)
}

// authBlocked is the reply to give instead of looking at credentials, when this
// connection's peer has failed to authenticate too often lately ("" if not).
func (s *connState) authBlocked(att grpcguard.Attempt, who string) string {
	if wait := s.throttle.Blocked(att); wait > 0 {
		connLog.Printf("auth-throttled", "cache store: authentication from %s%s refused for %s: too many failures", s.peerHost, who, wait.Round(time.Second))
		return fmt.Sprintf("-ERR too many failed authentication attempts; retry in %d s\r\n", int(wait.Seconds())+1)
	}
	return ""
}

// authResult counts reply, the answer to an AUTH or HELLO AUTH made as att,
// against it if it was a wrong password and clears that pair's count if it
// succeeded.
func (s *connState) authResult(att grpcguard.Attempt, reply, who string) {
	switch {
	case reply == okReply:
		s.throttle.Succeed(att)
	case strings.HasPrefix(reply, "-WRONGPASS"), reply == "-ERR invalid password\r\n":
		s.throttle.Fail(att)
		// The gRPC listener has logged these since round 6 (G-N6); the cache store left no
		// trace of anyone guessing. Rate limited, and the name is
		// the claimed one, quoted and cut, never the password.
		connLog.Printf("auth-failed", "cache store: failed authentication from %s%s", s.peerHost, who)
	}
}

// loggedUsername is " as user "name"", for a log line about an attempt in ACL mode, where
// the name is part of what was tried: quoted and cut to 64 characters, since the client
// chose it. Empty without ACLs, where there are no names.
func loggedUsername(acl *aclConfig, username string) string {
	if acl == nil {
		return ""
	}
	return fmt.Sprintf(" as user %q", truncate(username))
}

// authUsername is the username an AUTH with args names: the one-argument form
// logs in as "default".
func authUsername(args []string) string {
	if len(args) == 2 {
		return args[0]
	}
	return "default"
}

// authPassword is the password an AUTH with args presents: the last argument.
func authPassword(args []string) string {
	if len(args) == 0 {
		return ""
	}
	return args[len(args)-1]
}

func handleAuthUnthrottled(requirePass string, acl *aclConfig, args []string, state *connState) string {
	switch len(args) {
	case 1:
		if acl != nil {
			return authenticateACLUser(acl, "default", args[0], state)
		}
		return authenticateRequirePass(requirePass, args[0], state)
	case 2:
		if acl != nil {
			return authenticateACLUser(acl, args[0], args[1], state)
		}
		if args[0] != "default" {
			return "-WRONGPASS invalid username-password pair or user is disabled.\r\n"
		}
		return authenticateRequirePass(requirePass, args[1], state)
	default:
		return wrongArgs("auth")
	}
}

// authenticateRequirePass is the --requirepass (non-ACL) password check,
// shared by handleAuth's 1-arg and "default"-username 2-arg forms.
func authenticateRequirePass(requirePass, password string, state *connState) string {
	if requirePass == "" {
		return "-ERR Client sent AUTH, but no password is set.\r\n"
	}
	if passwordsEqual(password, requirePass) {
		state.authenticated, state.role = true, roleFull
		return okReply
	}
	// A previously-authenticated connection that sends a wrong password is
	// re-gated: AUTH always re-validates, it doesn't just check once.
	state.authenticated = false
	return "-ERR invalid password\r\n"
}

// authenticateACLUser looks up username in acl and, on success, marks state
// authenticated with that user's role. On failure state is left
// unauthenticated, matching authenticateRequirePass's behavior for a wrong
// password.
func authenticateACLUser(acl *aclConfig, username, password string, state *connState) string {
	user, gen, ok := acl.authenticateGen(username, password)
	if !ok {
		state.authenticated = false
		return "-WRONGPASS invalid username-password pair or user is disabled.\r\n"
	}
	state.authenticated = true
	state.role = user.Role
	state.username = user.Username
	state.bindACLUser(user, gen)
	return okReply
}

// bindACLUser notes who the connection authenticated as, and under which generation of the list.
func (s *connState) bindACLUser(user aclUser, gen int64) {
	s.aclBound, s.aclGen, s.aclFP = true, gen, userFingerprint(user)
}

// checkACL is false if the user this connection authenticated as has been removed from the user list, or had
// its password or role changed, since: the connection is then closed, as one whose user is gone should be.
// Cheap when nothing has been reloaded (one comparison); a connection that authenticated outside --acl-file
// has nothing to check.
func (s *connState) checkACL(acl *aclConfig) bool {
	if acl == nil || !s.aclBound || !s.authenticated {
		return true
	}
	gen := acl.generation()
	if gen == s.aclGen {
		return true
	}
	user, ok := acl.lookup(s.username)
	if !ok || userFingerprint(user) != s.aclFP {
		return false
	}
	s.aclGen = gen
	return true
}

// handleHello implements HELLO [protover] [AUTH password] [SETNAME name].
// Real RESP3 (maps, doubles, booleans, push types) isn't implemented
// anywhere in resp.go, so whatever protover the client asks for, the reply
// always reports proto 2 — a client that respects that field falls back to
// RESP2 parsing, which is all this server ever writes.
// handleReset implements RESET: connection-plane like AUTH/HELLO/CLIENT,
// pre-auth exempt like QUIT/HELLO (matches real Redis). Only resets what's
// actually meaningful today — authentication and the CLIENT SETNAME name —
// since MULTI/WATCH/pub-sub don't exist yet to reset.
func handleReset(requirePass string, acl *aclConfig, state *connState, registry *clientRegistry) string {
	state.authenticated = requirePass == "" && acl == nil
	state.role = roleFull
	state.username = ""
	state.aclBound = false
	state.name = ""
	registry.setName(state.id, "")
	// Real Redis's RESET explicitly discards any pending transaction.
	state.inMulti = false
	state.multiError = false
	state.dropQueue()
	state.watching = nil
	return "+RESET\r\n"
}

// handleMulti implements MULTI. A nested MULTI leaves the existing queue
// untouched — it's just rejected — matching Redis: only the first MULTI in
// a run starts a transaction.
func handleMulti(state *connState) string {
	if state.inMulti {
		return "-ERR MULTI calls can not be nested\r\n"
	}
	state.inMulti = true
	state.multiError = false
	state.dropQueue()
	return okReply
}

// handleQueue buffers a command during MULTI instead of forwarding it,
// replying +QUEUED — except an unknown command name, or (ACL mode) a
// command a readonly connection has no permission to run, either of which
// Redis (and this server) remembers as a queuing-time error: EXEC will
// refuse to run any of the queued commands and reply EXECABORT instead.
// Checking role here, rather than threading it into EXECBATCH/
// stateProcessor, is sufficient because every command a connection ever
// queues was named by that same connection, so state.role at queue time is
// exactly the role that should gate it. There's no arity table anywhere in
// this codebase, so a queued command with the right name but wrong argument
// count isn't caught until EXEC actually runs it (see the transactions
// plan's Known gaps).
func handleQueue(op string, args []string, state *connState, repl *replicationController) string {
	if _, exists := commandRegistry[op]; !exists {
		state.multiError = true
		return fmt.Sprintf("-ERR unknown command '%s'\r\n", safeEcho(op))
	}
	if state.role == roleReadonly && commandRequiresFullRole(op) {
		state.multiError = true
		return errNoPerm(op)
	}
	if state.limitsRefused(op, args) {
		state.multiError = true
		return errNoPermLimits
	}
	if repl.IsReplicating() && replicaRefuses(op, args) {
		state.multiError = true
		return errReadOnly
	}
	size := len(op) + 16
	for _, a := range args {
		size += len(a) + 16
	}
	if state.queueFull || len(state.queued) >= maxQueuedCommands || state.queuedBytes+size > maxQueuedBytes {
		// EXEC runs everything it holds as one uninterrupted turn of the writer
		// goroutine, and the queue is memory held for the connection meanwhile.
		// Past the limits the transaction is given up: the queue is dropped (the
		// memory is returned at once) and EXEC will abort.
		state.dropQueue()
		state.queueFull, state.multiError = true, true
		return errTransactionTooLarge
	}
	// And the memory every connection's queue holds together is bounded too, not
	// only each queue: see byteBudget.
	if !state.reserve(int64(size)) {
		state.dropQueue()
		state.queueFull, state.multiError = true, true
		return errClientBuffersFull
	}
	state.queued = append(state.queued, queuedCommand{Op: op, Args: args})
	state.queuedBytes += size
	return "+QUEUED\r\n"
}

// handleDiscard implements DISCARD: cancels a pending transaction without
// running anything.
func handleDiscard(state *connState) string {
	if !state.inMulti {
		return "-ERR DISCARD without MULTI\r\n"
	}
	state.inMulti = false
	state.multiError = false
	state.dropQueue()
	state.watching = nil
	return okReply
}

const (
	// maxWatchedKeys and maxWatchedKeyBytes bound what one connection may
	// WATCH. The store remembers each watched key's name for as long as the
	// connection watches it, and names run to 64 KB, so without a bound one
	// connection could pin as much memory as it had patience to send.
	maxWatchedKeys     = 1024
	maxWatchedKeyBytes = 1 << 20
)

// handleWatch implements WATCH key [key ...]. Reading the keys' current
// versions has to happen on stateProcessor (same invariant as every other
// touch of Datastore), so this sends one WATCHVERSIONS command for the keys not
// already watched and merges the result into state.watching — cumulative, so
// calling WATCH again adds more keys rather than replacing the ones already
// being watched. Watching a key again keeps its first baseline, as in Redis.
func handleWatch(keys []string, state *connState, cmdChan chan<- CkvCommand) string {
	if state.inMulti {
		return "-ERR WATCH inside MULTI is not allowed\r\n"
	}
	if len(keys) == 0 {
		return wrongArgs("watch")
	}
	var fresh []string
	pending := make(map[string]struct{}, len(keys))
	totalBytes := 0
	for k := range state.watching {
		totalBytes += len(k)
	}
	for _, k := range keys {
		if _, ok := state.watching[k]; ok {
			continue
		}
		if _, ok := pending[k]; ok {
			continue
		}
		pending[k] = struct{}{}
		fresh = append(fresh, k)
		totalBytes += len(k)
	}
	if len(state.watching)+len(fresh) > maxWatchedKeys || totalBytes > maxWatchedKeyBytes {
		return "-ERR too many watched keys\r\n"
	}
	if len(fresh) == 0 {
		return okReply
	}
	freshBytes := int64(0)
	for _, k := range fresh {
		freshBytes += int64(len(k))
	}
	if !state.reserve(freshBytes) { // shared with every other connection's: see byteBudget
		return errClientBuffersFull
	}
	state.watchBytes += freshBytes
	versionsResp := make(chan map[string]int64, 1)
	cmdChan <- CkvCommand{Op: "WATCHVERSIONS", Args: fresh, VersionsResp: versionsResp}
	versions := <-versionsResp
	if state.watching == nil {
		state.watching = make(map[string]int64, len(versions))
	}
	for k, v := range versions {
		state.watching[k] = v
	}
	return okReply
}

// handleUnwatch implements UNWATCH: the connection stops watching every key.
// Inside MULTI it is refused, like WATCH — it would otherwise change what the
// transaction's EXEC is checked against.
func handleUnwatch(args []string, state *connState, cmdChan chan<- CkvCommand) string {
	if len(args) != 0 {
		return wrongArgs("unwatch")
	}
	if state.inMulti {
		return "-ERR UNWATCH inside MULTI is not allowed\r\n"
	}
	releaseWatches(state, cmdChan)
	return okReply
}

// releaseWatches tells the store this connection no longer watches the keys it
// does, and forgets them. A no-op when it watches none.
func releaseWatches(state *connState, cmdChan chan<- CkvCommand) {
	state.unreserve(state.watchBytes)
	state.watchBytes = 0
	if len(state.watching) == 0 {
		state.watching = nil
		return
	}
	keys := make([]string, 0, len(state.watching))
	for k := range state.watching {
		keys = append(keys, k)
	}
	state.watching = nil
	if state.release != nil {
		state.release(keys) // never blocks, and never loses them (see watchReleases)
		return
	}
	// No registry to carry them: bounded, since this also runs as a connection
	// ends, possibly while the server is shutting down and nothing is reading the
	// channel any more.
	select {
	case cmdChan <- CkvCommand{Op: "WATCHRELEASE", Args: keys}:
	case <-time.After(time.Second):
	}
}

// handleExec implements EXEC. The connection's transaction state is reset
// up front — regardless of outcome, the connection is back to normal
// non-MULTI state once this returns — then either EXECABORTs (a bad command
// was queued) or sends the whole batch as one EXECBATCH CkvCommand, which
// stateProcessor runs atomically (see datastore.go's EXECBATCH handling).
func handleExec(state *connState, cmdChan chan<- CkvCommand) string {
	// Decided for each EXEC, here, so that a return before the batch runs (EXEC without MULTI, an
	// aborted or refused transaction) does not leave the last EXEC's value for replyMustBeSent to
	// read. Those replies are small and never charged, so it did not matter; it would the day one
	// is not.
	state.execWrote = false
	state.execLens, state.execWrites = nil, nil
	if !state.inMulti {
		return "-ERR EXEC without MULTI\r\n"
	}
	queued := state.queued
	watching := state.watching
	multiError := state.multiError
	state.inMulti = false
	// The queue's arguments stay referenced by the batch until the writer has run it
	// and replied, so what they were charged is given back then and not now: giving
	// it back up front let connections queue tens of megabytes each, hand them to a
	// busy writer, and have the budget read empty while all of it was held.
	defer state.unreserve(int64(state.queuedBytes))
	state.queued, state.queuedBytes, state.queueFull = nil, 0, false
	state.unreserve(state.watchBytes) // the temporary state below does not hold them
	state.watchBytes = 0
	state.watching = nil
	state.multiError = false

	if multiError {
		releaseWatches(&connState{watching: watching, release: state.release}, cmdChan) // EXEC ends the WATCH even when it aborts
		return "-EXECABORT Transaction discarded because of previous errors.\r\n"
	}
	// Each command was checked against the connection's role when it was queued,
	// but the role can have changed since (an AUTH or HELLO as someone else,
	// between MULTI and EXEC), and what is queued then ran with the new one's
	// authority removed, or worse added. Check again, as Redis 7
	// does; the whole transaction is refused, so none of it runs.
	for _, qc := range queued {
		if (state.role == roleReadonly && commandRequiresFullRole(qc.Op)) || state.limitsRefused(qc.Op, qc.Args) {
			releaseWatches(&connState{watching: watching, release: state.release}, cmdChan)
			return errExecNoLongerPermitted
		}
	}

	for _, qc := range queued {
		if replyIsTheOnlyRecord(qc.Op, qc.Args) {
			state.execWrote = true
			break
		}
	}
	resp := make(chan string, 1)
	var lens []int
	cmdChan <- CkvCommand{Op: "EXECBATCH", Batch: queued, Watched: watching, Resp: resp, ExecLens: &lens}
	reply := <-resp
	if lens != nil { // it ran: the writer set this before it replied
		state.execLens = lens
		state.execWrites = make([]bool, len(queued))
		for i, qc := range queued {
			state.execWrites[i] = replyIsTheOnlyRecord(qc.Op, qc.Args)
		}
	}
	return reply
}

func handleHello(requirePass string, acl *aclConfig, args []string, state *connState, registry *clientRegistry) string {
	i := 0
	if i < len(args) {
		if _, err := strconv.Atoi(args[i]); err != nil || (args[i] != "2" && args[i] != "3") {
			return "-NOPROTO unsupported protocol version\r\n"
		}
		i++
	}

	// First every argument is read and checked, and nothing about the connection
	// is changed: a HELLO ... AUTH that succeeded took effect even when a SETNAME
	// after it was invalid and the call as a whole returned an error, and a SETNAME
	// took effect even when the HELLO was refused for want of authentication.
	var (
		username, password string
		haveAuth           bool
		name               string
		haveName           bool
	)
	for i < len(args) {
		switch asciiUpper(args[i]) {
		case "AUTH":
			if i+2 >= len(args) {
				return wrongArgs("hello")
			}
			username, password, haveAuth = args[i+1], args[i+2], true
			i += 3
		case "SETNAME":
			if i+1 >= len(args) {
				return wrongArgs("hello")
			}
			if errReply := validateClientName(args[i+1]); errReply != "" {
				return errReply
			}
			name, haveName = args[i+1], true
			i += 2
		default:
			return errSyntax
		}
	}

	if haveAuth {
		att := state.authAttempt(acl, username, password)
		who := loggedUsername(acl, username)
		if blocked := state.authBlocked(att, who); blocked != "" {
			return blocked
		}
		if acl != nil {
			user, gen, ok := acl.authenticateGen(username, password)
			if !ok {
				state.authResult(att, errWrongPass, who)
				return errWrongPass
			}
			state.authResult(att, okReply, who)
			state.authenticated, state.role, state.username = true, user.Role, user.Username
			state.bindACLUser(user, gen)
		} else {
			// Username is accepted and ignored outside ACL mode: one
			// shared password, same model plain AUTH already uses.
			if requirePass == "" || !passwordsEqual(password, requirePass) {
				state.authResult(att, errWrongPass, who)
				return errWrongPass
			}
			state.authResult(att, okReply, who)
			state.authenticated, state.role = true, roleFull
		}
	}

	if (requirePass != "" || acl != nil) && !state.authenticated {
		return errNoAuth
	}
	if haveName {
		state.name = name
		if registry != nil {
			registry.setName(state.id, name) // as CLIENT SETNAME does: CLIENT LIST shows it
		}
	}

	return arrayReply(
		bulkString("server"), bulkString("kryptonkv"),
		bulkString("version"), bulkString("0.1.0"),
		bulkString("proto"), integer(2),
		bulkString("id"), integer(int(state.id)),
		bulkString("mode"), bulkString("standalone"),
		bulkString("role"), bulkString("master"),
		bulkString("modules"), emptyArray,
	)
}

// handleClient implements CLIENT ID/GETNAME/SETNAME/LIST.
func handleClient(args []string, state *connState, registry *clientRegistry) string {
	if len(args) == 0 {
		return wrongArgs("client")
	}
	switch asciiUpper(args[0]) {
	case "ID":
		return integer(int(state.id))
	case "GETNAME":
		return bulkString(state.name)
	case "SETNAME":
		if len(args) != 2 {
			return wrongArgs("client|setname")
		}
		name := args[1]
		if errReply := validateClientName(name); errReply != "" {
			return errReply
		}
		state.name = name
		registry.setName(state.id, name)
		return okReply
	case "LIST":
		// Every connection's address, and the names its owner chose: for the full
		// role only, like the other commands that show what other users are doing.
		if state.role == roleReadonly {
			return errNoPerm("client|list")
		}
		if len(args) != 1 {
			// Redis's ID/TYPE filters aren't supported — fail loud rather
			// than silently returning an unfiltered list.
			return errSyntax
		}
		return bulkString(registry.list())
	default:
		return fmt.Sprintf("-ERR Unknown CLIENT subcommand or wrong number of arguments for '%s'\r\n", safeEcho(args[0]))
	}
}

// handleACL implements ACL WHOAMI and ACL LIST. Introspection only — users
// are static, loaded once from --acl-file at startup (acl.go), so there's
// no ACL SETUSER/DELUSER to implement (see docs/BOOKLET.md §3.7).
func handleACL(args []string, state *connState, acl *aclConfig) string {
	if len(args) == 0 {
		return wrongArgs("acl")
	}
	switch asciiUpper(args[0]) {
	case "WHOAMI":
		if state.username == "" {
			return bulkString("default")
		}
		return bulkString(state.username)
	case "LOAD":
		// Reads --acl-file again, so that a user can be added, removed or changed without a restart; the
		// connections of the ones removed or changed are closed at their next command. Admin only: it
		// decides who may do anything.
		if acl == nil {
			return "-ERR ACL LOAD needs --acl-file: this server was not started with one\r\n"
		}
		if state.role != roleAdmin {
			return errNoPerm("acl|load")
		}
		removed, changed, added, err := acl.reload()
		if err != nil {
			log.Printf("cache store: ACL LOAD by %s from %s failed, the list in use is unchanged: %v", state.username, state.peerHost, err)
			return cleanErrorLine(fmt.Sprintf("-ERR the ACL file was not loaded, the list in use is unchanged: %v\r\n", err))
		}
		log.Printf("cache store: ACL reloaded by %s from %s: %d user(s) removed, %d changed, %d added", state.username, state.peerHost, removed, changed, added)
		return okReply
	case "LIST":
		// The usernames and roles of everyone with access; full role only.
		if state.role == roleReadonly {
			return errNoPerm("acl|list")
		}
		if acl == nil {
			return bulkString("user default on nopass ~* &* +@all")
		}
		return bulkString(acl.listDescriptions())
	default:
		return fmt.Sprintf("-ERR Unknown ACL subcommand or wrong number of arguments for '%s'\r\n", safeEcho(args[0]))
	}
}

// passwordsEqual reports whether a and b match, comparing in constant time
// over a fixed-size hash of each so that neither a length mismatch nor a
// matching prefix leaks timing information.
func passwordsEqual(a, b string) bool {
	sumA := sha256.Sum256([]byte(a))
	sumB := sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(sumA[:], sumB[:]) == 1
}

// replPrincipal names who a SYNC is on behalf of, for the per-principal limits
// on replica syncs: the ACL user when there is one, else the peer's address.
func replPrincipal(state *connState, acl *aclConfig, conn net.Conn) string {
	if acl != nil && state.username != "" {
		return "user:" + state.username
	}
	if host, _, err := net.SplitHostPort(conn.RemoteAddr().String()); err == nil {
		// As the throttle and the connection caps count a peer (an IPv4-mapped address as its IPv4 one, any
		// other IPv6 address as its /64): by the bare address a client that owns a /64 had the limit for each of
		// its addresses, which are as many as it likes.
		return "ip:" + grpcguard.NormalizeHost(host)
	}
	return "peer:" + conn.RemoteAddr().String()
}

// secretFromEnv returns a credential from the environment: the value of the
// variable name, else the contents of the file named by name+"_FILE" (the form
// Docker and Kubernetes secrets are mounted in, which keeps the secret out of
// `docker inspect` and /proc/<pid>/environ), else "". A _FILE that cannot be
// read, or holds nothing, is an error rather than "no credential": starting with
// the authentication that file was meant to supply quietly missing is the worse
// outcome. Trailing whitespace, such as the newline editors add, is trimmed.
func secretFromEnv(name string) (string, error) {
	if v := os.Getenv(name); v != "" {
		return v, nil
	}
	path := os.Getenv(name + "_FILE")
	if path == "" {
		return "", nil
	}
	// As the CLI and the sentinel do for the same kind of file, and the server does for
	// its keyring secret, ACL file and key files: a password file anyone can read is
	// worth a line (the server's _FILE passwords).
	filecheck.Warn(name+"_FILE", path)
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("reading %s_FILE: %w", name, err)
	}
	secret := strings.TrimRight(string(data), " \t\r\n")
	if secret == "" {
		return "", fmt.Errorf("%s_FILE=%s is empty: refusing to start without the credential it is meant to hold", name, path)
	}
	return secret, nil
}

// replicaRefuses reports whether a replica must refuse op (with -READONLY): the
// writes and admin commands in commandRequiresFullRole, which it would
// otherwise let a client apply to data the next streamed command overwrites.
// The read-only form of CONFIG, CONFIG GET, is not among them — it changes
// nothing, and refusing it left a replica's settings unreadable (an operator
// checking maxmemory or the save rule on one got READONLY).
func replicaRefuses(op string, args []string) bool {
	if !commandRequiresFullRole(op) {
		return false
	}
	return !(op == "CONFIG" && len(args) > 0 && asciiEqualFold(args[0], "GET"))
}
