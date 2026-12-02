package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	kryptonkvsentinelv1 "github.com/fluxodesign/krypton-v/gen/kryptonkv-sentinel/v1"
	"github.com/fluxodesign/krypton-v/internal/filecheck"
	"github.com/fluxodesign/krypton-v/internal/grpcguard"
	"github.com/fluxodesign/krypton-v/internal/version"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/health/grpc_health_v1"
)

// drainTimeout bounds how long shutdown waits for in-flight RPCs to finish
// before forcing the gRPC server to stop — mirrors kryptonkv-server's own
// constant of the same name and purpose.
const drainTimeout = 25 * time.Second

// respDialTimeout bounds every outbound RESP dial (health pings, INFO
// polls, REPLICAOF/REPLICAOF NO ONE) — short, since these are all
// presumably-nearby cache-store nodes, not a public API.
const respDialTimeout = 2 * time.Second

// Env vars read as fallback defaults for the credential flags below, so a
// secret need not appear as a CLI argument (visible in `ps`/shell history).
// An explicit flag still overrides the env var — see envOr. Named
// distinctly from kryptonkv-server's own KRYPTONKV_* vars since a sentinel and
// a server commonly run on the same host/container.
const (
	monitorUsernameEnvVar = "KRYPTONKV_SENTINEL_MONITOR_USERNAME"
	monitorPasswordEnvVar = "KRYPTONKV_SENTINEL_MONITOR_PASSWORD"
	peerPasswordEnvVar    = "KRYPTONKV_SENTINEL_PEER_PASSWORD"
	clientPasswordEnvVar  = "KRYPTONKV_SENTINEL_CLIENT_PASSWORD"
)

// sentinelMaxRecvSize bounds a request: every sentinel RPC carries a few
// addresses and numbers, so 1 MiB is far beyond any real one.
const sentinelMaxRecvSize = 1 << 20

func main() {
	showVersion := flag.Bool("version", false, "print the version and exit")
	monitorName := flag.String("monitor-name", "", "name of the primary/replica set this sentinel monitors (required)")
	monitorAddr := flag.String("monitor-addr", "", "host:port of the monitored primary (required)")
	monitorReplicas := flag.String("monitor-replicas", "", "comma-separated host:port list of the monitored primary's replicas — static, no auto-discovery (INFO only reports a replica count, never addresses; see docs/BOOKLET.md §4.7)")
	quorum := flag.Int("quorum", 2, "number of sentinels (including this one) that must agree the primary is down before failing over; must be a strict majority of the fleet (this sentinel + --sentinel-peers), or two disjoint sentinel subsets could each independently reach quorum")
	downAfter := flag.Int("down-after", 5, "consecutive failed pings before this sentinel marks the primary SDOWN")
	failoverCooldown := flag.Duration("failover-cooldown", defaultFailoverCooldown, "after granting another sentinel's vote, how long this sentinel stays out of elections itself, leaving the failover to the candidate it backed; if that candidate's Announce is slow or lost, this is how long before this sentinel may try instead. 0 disables it, which can allow a second failover straight after the first")
	pingInterval := flag.Duration("ping-interval", time.Second, "how often to ping the monitored primary")
	// The credential flags default to "" rather than envOr(...): a flag's
	// default is printed by -h, which would echo the secret from the
	// environment. The env var is applied after parsing.
	monitorUsername := flag.String("monitor-username", "", "username this sentinel authenticates with against the monitored primary/replicas, alongside --monitor-password (env "+monitorUsernameEnvVar+")")
	monitorPassword := flag.String("monitor-password", "", "password this sentinel authenticates with against the monitored primary/replicas, if required (env "+monitorPasswordEnvVar+")")
	sentinelPeers := flag.String("sentinel-peers", "", "comma-separated gRPC host:port list of the other sentinels monitoring the same primary")
	replicaPriority := flag.String("replica-priority", "", "comma-separated host:port list: on failover, the first healthy entry wins promotion; empty falls back to the first healthy entry in --monitor-replicas")
	peerPassword := flag.String("peer-password", "", "shared secret every sentinel in the fleet must present on RequestVote/Announce/IsMasterDownByAddr calls; required when --listen is not loopback (env "+peerPasswordEnvVar+")")
	stateFileFlag := flag.String("state-file", "", "file this sentinel saves its votes, epoch and current primary in, so a restart does not forget them (default ./kryptonkv-sentinel-<monitor-name>.state, made absolute at startup and logged; it must be on storage that survives the process, e.g. a container volume); \"off\" disables it, which is unsafe: a restarted sentinel can then vote twice in one epoch and goes back to the --monitor-addr it was started with")
	voteHoldoff := flag.Duration("vote-holdoff", defaultVoteHoldoff, "when this sentinel starts without a saved state (a first start, or a lost --state-file volume, which look the same), how long it grants no vote and starts no election, and afterwards refuses every epoch it was asked about meanwhile, so that it cannot vote twice in an epoch it voted in and forgot. 0 disables it. Restoring an old state file does not trigger it, and an old file has forgotten newer votes: delete it instead (docs/BACKUP.md)")
	grpcAuthTimeout := flag.Duration("grpc-auth-timeout", grpcguard.DefaultAuthTimeout, "close a gRPC connection to --listen that has made no authenticated call (health checks, and calls that need no credential, do not count) within this long, so unauthenticated clients cannot hold connections open; 0 never. A long-lived health-only connection is recycled at this interval")
	refusePlaintext := flag.Bool("refuse-plaintext-credentials", false, "refuse to start if --monitor-password would be sent to a non-loopback monitored node without --monitor-tls, or --peer-password would travel to or from a non-loopback sentinel without TLS on --listen (--tls-cert-file/--tls-key-file); by default each of these is only warned about")
	listenAddr := flag.String("listen", "127.0.0.1:53000", "address for this sentinel's own gRPC service to listen on; loopback-only by default — widen deliberately with --peer-password set")
	// Credential: defaults to "" for the same reason as the others (see above).
	clientPassword := flag.String("client-password", "", "if set, GetMasterAddr and GetReplicas (the discovery calls applications make, which reveal the fleet's topology) require it in the \"x-kryptonkv-sentinel-client-password\" metadata key; separate from --peer-password, so a client can never vote or announce. The health service stays open (env "+clientPasswordEnvVar+")")
	monitorTLS := flag.Bool("monitor-tls", false, "dial the monitored primary and replicas over TLS (their --cachestore-tls-listen); their certificates are always verified")
	monitorTLSCAFile := flag.String("monitor-tls-ca-file", "", "PEM CA bundle used to verify the monitored nodes' certificates; the system roots are used if empty. Implies --monitor-tls")
	monitorTLSServerName := flag.String("monitor-tls-server-name", "", "override the server name checked against the monitored nodes' certificates (by default the host in each node's address). Implies --monitor-tls")
	monitorTLSCertFile := flag.String("monitor-tls-cert-file", "", "PEM client certificate to present to monitored nodes running --tls-auth-clients. Implies --monitor-tls")
	monitorTLSKeyFile := flag.String("monitor-tls-key-file", "", "PEM client private key, paired with --monitor-tls-cert-file")
	tlsCertFile := flag.String("tls-cert-file", "", "PEM certificate file; enables TLS on --listen")
	tlsKeyFile := flag.String("tls-key-file", "", "PEM private key file; enables TLS on --listen")
	tlsCAFile := flag.String("tls-ca-file", "", "PEM CA bundle used to verify client certificates (required when --tls-auth-clients is optional or yes) and, when --listen serves TLS, the other sentinels' server certificates; the system roots are used for the latter if empty")
	tlsAuthClients := flag.String("tls-auth-clients", "no", "client certificate requirement for --listen: no, optional, or yes (mTLS)")
	tlsMinVersion := flag.String("tls-min-version", "1.2", "minimum TLS version for --listen: 1.2 or 1.3")
	flag.Parse()
	filecheck.WarnCredentialFlags(flag.CommandLine, map[string]string{
		"monitor-password": monitorPasswordEnvVar, "peer-password": peerPasswordEnvVar, "client-password": clientPasswordEnvVar,
	})

	if *showVersion {
		fmt.Println(version.String("kryptonkv-sentinel"))
		return
	}

	if *monitorName == "" {
		log.Fatalf("--monitor-name is required")
	}
	if *monitorUsername == "" {
		*monitorUsername = os.Getenv(monitorUsernameEnvVar)
	}
	for _, c := range []struct {
		flag *string
		env  string
	}{{monitorPassword, monitorPasswordEnvVar}, {peerPassword, peerPasswordEnvVar}, {clientPassword, clientPasswordEnvVar}} {
		if *c.flag == "" {
			secret, err := secretFromEnv(c.env) // the variable, else its _FILE form
			if err != nil {
				log.Fatalf("%v", err)
			}
			*c.flag = secret
		}
	}
	if err := validateDistinctPasswords(*peerPassword, *clientPassword); err != nil {
		log.Fatalf("%v", err)
	}
	filecheck.Warn("--tls-key-file", *tlsKeyFile)
	filecheck.Warn("--monitor-tls-key-file", *monitorTLSKeyFile)
	if err := validatePingInterval(*pingInterval); err != nil {
		log.Fatalf("%v", err)
	}
	if err := validateNodeAddr(*monitorAddr); err != nil {
		log.Fatalf("invalid --monitor-addr %q: %v", *monitorAddr, err)
	}
	if *quorum <= 0 {
		log.Fatalf("--quorum must be positive, got %d", *quorum)
	}
	if *downAfter <= 0 {
		log.Fatalf("--down-after must be positive, got %d", *downAfter)
	}

	if *grpcAuthTimeout < 0 {
		log.Fatalf("--grpc-auth-timeout must not be negative, got %s", *grpcAuthTimeout)
	}
	if *failoverCooldown < 0 {
		log.Fatalf("--failover-cooldown must not be negative, got %s", *failoverCooldown)
	}

	knownReplicas, err := splitAddrList(*monitorReplicas, "--monitor-replicas")
	if err != nil {
		log.Fatalf("%v", err)
	}
	peers, err := splitAddrList(*sentinelPeers, "--sentinel-peers")
	if err != nil {
		log.Fatalf("%v", err)
	}
	priority, err := splitAddrList(*replicaPriority, "--replica-priority")
	if err != nil {
		log.Fatalf("%v", err)
	}

	if err := validateReplicaPriority(priority, newMonitoredSet(*monitorAddr, knownReplicas)); err != nil {
		log.Fatalf("%v", err)
	}

	peers, err = dedupePeers(peers, *listenAddr)
	if err != nil {
		log.Fatalf("%v", err)
	}
	if err := validateQuorumFloor(*quorum, len(peers)); err != nil {
		log.Fatalf("%v", err)
	}

	stateFile, err := resolveStatePath(*stateFileFlag, *monitorName)
	if err != nil {
		log.Fatalf("%v", err)
	}
	if stateFile == "" {
		log.Printf("WARNING: --state-file=off: this sentinel will forget its votes, epoch and current primary on restart, and can vote twice in one epoch after one")
	}
	if *voteHoldoff < 0 {
		log.Fatalf("--vote-holdoff must not be negative, got %s", *voteHoldoff)
	}

	tlsOpts := tlsOptions{
		certFile:    *tlsCertFile,
		keyFile:     *tlsKeyFile,
		caFile:      *tlsCAFile,
		authClients: *tlsAuthClients,
		minVersion:  *tlsMinVersion,
	}
	if err := tlsOpts.checkNotIgnored(); err != nil {
		log.Fatalf("%v", err)
	}

	if !isLoopbackListenAddr(*listenAddr) {
		if tlsOpts.configured() {
			log.Printf("WARNING: --listen=%s is not loopback-only — the sentinel's gRPC service is reachable off-loopback\n", *listenAddr)
		} else {
			log.Printf("WARNING: --listen=%s is not loopback-only — the sentinel's gRPC service is reachable off-loopback, and inter-sentinel traffic (including --peer-password) is plaintext; set --tls-cert-file/--tls-key-file to encrypt it\n", *listenAddr)
		}
		if *peerPassword == "" {
			log.Fatalf("refusing to start: --listen=%s is reachable off-loopback with no --peer-password set — anyone who can reach it could forge votes and failover announcements; set one or bind to loopback", *listenAddr)
		}
		if *clientPassword == "" {
			log.Printf("WARNING: --listen=%s is not loopback-only and no --client-password is set — anyone who can reach it can ask where the primary and replicas are; set one to gate GetMasterAddr/GetReplicas (connections that only make those calls are closed after --grpc-auth-timeout)\n", *listenAddr)
		}
	}

	if w := discoveryOnlyWarning(*listenAddr, *peerPassword, *clientPassword, *grpcAuthTimeout); w != "" {
		log.Print(w)
	}

	monitorTLSConf, err := monitorTLSOptions{
		enabled:    *monitorTLS,
		caFile:     *monitorTLSCAFile,
		serverName: *monitorTLSServerName,
		certFile:   *monitorTLSCertFile,
		keyFile:    *monitorTLSKeyFile,
	}.build()
	if err != nil {
		log.Fatalf("invalid --monitor-tls configuration: %v", err)
	}
	if monitorTLSConf == nil && *monitorPassword != "" {
		for _, node := range append([]string{*monitorAddr}, knownReplicas...) {
			if !isLoopbackListenAddr(node) {
				log.Printf("WARNING: --monitor-password is sent to %s in plain text; use --monitor-tls (the node's --cachestore-tls-listen) so it is encrypted and the node's identity is verified\n", node)
				break
			}
		}
	}

	if *refusePlaintext {
		nodes := append([]string{*monitorAddr}, knownReplicas...)
		if problems := plaintextCredentialProblems(*monitorPassword, monitorTLSConf != nil, nodes, *peerPassword, tlsOpts.configured(), *listenAddr, peers); len(problems) > 0 {
			log.Fatalf("refusing to start (--refuse-plaintext-credentials): %s", strings.Join(problems, "; "))
		}
	}

	var tlsConf *tls.Config
	// Outbound dials to peers mirror the inbound side: a sentinel whose
	// --listen serves TLS reaches its peers over TLS too (verifying them with
	// --tls-ca-file or the system roots, and presenting its own certificate),
	// otherwise a TLS fleet could not talk to itself.
	peerDialOpts := []grpc.DialOption{grpc.WithTransportCredentials(insecure.NewCredentials())}
	if tlsOpts.configured() {
		tlsConf, err = tlsOpts.build()
		if err != nil {
			log.Fatalf("invalid TLS configuration: %v", err)
		}
		clientConf, err := tlsOpts.clientConfig()
		if err != nil {
			log.Fatalf("invalid TLS configuration: %v", err)
		}
		peerDialOpts = []grpc.DialOption{grpc.WithTransportCredentials(credentials.NewTLS(clientConf))}
	}
	if *peerPassword != "" {
		peerDialOpts = append(peerDialOpts, grpc.WithPerRPCCredentials(peerPasswordCreds{password: *peerPassword, secure: tlsOpts.configured()}))
	}
	peerPool := newPeerConns(peerDialOpts...)
	defer peerPool.Close()

	selfID, err := newSelfID(*listenAddr)
	if err != nil {
		log.Fatalf("generating sentinel id: %v", err)
	}

	s := &sentinel{
		name:   *monitorName,
		quorum: *quorum,
		// Unique per process, not just the listen address: two sentinels on
		// different hosts commonly share a listen string such as ":53000", and
		// with identical IDs each would count the other's vote as its own and
		// both could win the same epoch.
		selfID:            selfID,
		downAfter:         *downAfter,
		pingInterval:      *pingInterval,
		primaryAddr:       *monitorAddr,
		knownReplicas:     knownReplicas,
		replicaPriority:   priority,
		peers:             peers,
		monitored:         newMonitoredSet(*monitorAddr, knownReplicas),
		votedFor:          make(map[int64]string),
		electionRetryBase: *pingInterval,
		voteCooldown:      *failoverCooldown,
		statePath:         stateFile,
		roleCheckEvery:    reconcileEveryTicks,
		resyncEvery:       resyncEveryTicks,
		dialRESP: func(addr string) (*respClient, error) {
			return dialRESPClientTLS(addr, *monitorUsername, *monitorPassword, respDialTimeout, monitorTLSConf)
		},
		dialPeer: peerPool.client,
	}

	if stateFile != "" {
		// Taken once the flags and TLS settings have been accepted, so that a start that
		// is refused for them leaves nothing behind, and before the state file is read.
		// For the life of the process: the lock goes with it, on any exit.
		if _, err := acquireStateLock(stateFile); err != nil {
			log.Fatalf("%v", err)
		}
		if n := removeStaleStateTemps(stateFile); n > 0 {
			log.Printf("removed %d temporary state file(s) left beside %s by an earlier crash", n, stateFile)
		}
	}

	stateFound, err := s.loadStateFound()
	if err != nil {
		log.Fatalf("%v", err)
	}
	if stateFound && s.restoreVoteHoldoff(*voteHoldoff) {
		// Restarted inside a holdoff: the file main writes below would otherwise
		// have ended it at once.
		log.Printf("sentinel(%s): resuming the vote holdoff saved before a restart: no vote and no election until %s (--vote-holdoff)", s.name, s.voteHoldoffUntil.Format(time.RFC3339))
	}
	if !stateFound && *voteHoldoff > 0 {
		// A first start and a lost volume look the same from here, and in the
		// second the votes this sentinel gave are gone with it.
		s.voteHoldoffUntil = time.Now().Add(*voteHoldoff)
		where := "no state file at " + stateFile
		if stateFile == "" {
			where = "state saving is off"
		}
		log.Printf("sentinel(%s): %s — treating this as a first start. If this sentinel has run before, the votes it gave were lost with it: it will grant no vote and start no election for %s, and will not vote in any epoch it is asked about meanwhile (--vote-holdoff)", s.name, where, *voteHoldoff)
	}
	if s.statePath != "" {
		// Write once now, so an unwritable location fails at startup rather
		// than the first time a vote needs saving.
		s.mu.Lock()
		err := s.persistLocked()
		s.mu.Unlock()
		if err != nil {
			log.Fatalf("%v", err)
		}
		log.Printf("sentinel(%s): state file %s (epoch %d, primary %s)", s.name, s.statePath, s.configEpoch, s.primaryAddr)
	}

	rawLis, err := net.Listen("tcp", *listenAddr)
	if err != nil {
		log.Fatalf("failed to listen on %s: %v", *listenAddr, err)
	}
	lis := grpcguard.NewListener(rawLis, grpcguard.ConnLimits{MaxConns: grpcguard.DefaultMaxConns, MaxPerIP: grpcguard.DefaultMaxConnsPerIP, AuthWithin: *grpcAuthTimeout})

	// The one listener that is deliberately reachable beyond loopback gets the
	// same hardening as the server's gRPC listener: size,
	// connection, stream and idle limits, a handler panic contained to its call,
	// the unauthenticated health Watch capped, and wrong passwords throttled.
	grpcOpts := append(grpcguard.ServerOptions(grpcguard.Limits{
		MaxConns:    grpcguard.DefaultMaxConns,
		MaxStreams:  grpcguard.DefaultMaxStreams,
		MaxRecvSize: sentinelMaxRecvSize,
		IdleTimeout: grpcguard.DefaultIdleTimeout,
		SendStall:   grpcguard.DefaultSendStall,
	}),
		grpc.ChainUnaryInterceptor(grpcguard.RecoverUnary()),
		authOption(*peerPassword, *clientPassword, grpcguard.NewAuthThrottle()),
		grpc.ChainStreamInterceptor(grpcguard.RecoverStream(), grpcguard.HealthWatchLimit(grpcguard.MaxHealthWatchStreams), grpcguard.SendStall(grpcguard.DefaultSendStall)),
	)
	if tlsConf != nil {
		grpcOpts = append(grpcOpts, grpc.Creds(credentials.NewTLS(tlsConf)))
	}
	grpcServer := grpc.NewServer(grpcOpts...)
	kryptonkvsentinelv1.RegisterSentinelServer(grpcServer, &sentinelServer{s: s})
	healthServer := NewHealthServer()
	grpc_health_v1.RegisterHealthServer(grpcServer, healthServer)

	ctx, cancel := context.WithCancel(context.Background())
	go runMonitorLoop(ctx, s, *pingInterval)

	go func() {
		log.Printf("kryptonkv-sentinel(%s) listening on %s\n", *monitorName, *listenAddr)
		if err := grpcServer.Serve(lis); err != nil {
			log.Printf("grpc server stopped serving: %v\n", err)
		}
	}()

	sigChan := make(chan os.Signal, 2)
	signal.Notify(sigChan, syscall.SIGTERM, syscall.SIGINT)
	<-sigChan
	log.Println("Received shutdown signal, initiating shutdown...")
	// A second signal ends the wait instead of being swallowed.
	go func() {
		<-sigChan
		log.Println("Received a second shutdown signal; exiting now without waiting for the shutdown in progress")
		os.Exit(1)
	}()

	cancel()
	SetNotServing(healthServer)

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
	log.Println("Shutdown complete")
}

// splitAddrList splits a comma-separated host:port list, validating each
// entry. Returns nil (not an empty non-nil slice) for an empty input, so a
// flag left unset behaves identically to not being on the command line at
// all.
func splitAddrList(csv, flagName string) ([]string, error) {
	if csv == "" {
		return nil, nil
	}
	parts := strings.Split(csv, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if err := validateNodeAddr(p); err != nil {
			return nil, fmt.Errorf("invalid %s entry %q: %w", flagName, p, err)
		}
		out = append(out, p)
	}
	return out, nil
}

// validateQuorumFloor rejects a quorum that isn't a strict majority of the
// fleet (this sentinel plus peerCount others). Anything less allows two
// disjoint sentinel subsets to each independently reach "quorum" and run a
// conflicting failover — genuine split-brain, not just the reduced-but-not-
// eliminated kind the design accepts elsewhere.
func validateQuorumFloor(quorum, peerCount int) error {
	fleet := peerCount + 1
	if quorum > fleet {
		return fmt.Errorf("--quorum %d exceeds the %d-sentinel fleet (this sentinel + %d --sentinel-peers): it could never be reached, so no failover would ever happen", quorum, fleet, peerCount)
	}
	if 2*quorum <= fleet {
		return fmt.Errorf("--quorum %d is not a strict majority of the %d-sentinel fleet (this sentinel + %d --sentinel-peers); need at least %d", quorum, fleet, peerCount, fleet/2+1)
	}
	return nil
}

// newSelfID returns this sentinel's candidate id for RequestVote: its listen
// address plus a random suffix, so it is unique per process even when several
// sentinels on different hosts use the same --listen string.
func newSelfID(listen string) (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return listen + "#" + hex.EncodeToString(b[:]), nil
}

// validatePingInterval rejects an interval time.NewTicker would panic on. A
// tiny one is a different kind of mistake — it hammers the primary — so it is
// refused too.
func validatePingInterval(d time.Duration) error {
	if d <= 0 {
		return fmt.Errorf("--ping-interval must be positive, got %v", d)
	}
	if d < time.Millisecond {
		return fmt.Errorf("--ping-interval %v is too short; the minimum is 1ms", d)
	}
	return nil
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
	// As the CLI does for the same files, and the sentinel does for its key files: a
	// password file anyone can read is worth a line.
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
