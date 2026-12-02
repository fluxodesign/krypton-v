package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log"
	"net"
	"os"
	"sync"
	"time"
)

// tlsOptions collects the raw --tls-* flag values needed to build a
// *tls.Config for the cache-store and (optionally) gRPC listeners.
type tlsOptions struct {
	certFile    string
	keyFile     string
	caFile      string
	authClients string // "no" (default), "optional", or "yes"
	minVersion  string // "1.2" (default) or "1.3"
	// onCAChange, if set, is called with the new pool each time the client CA file is read again and has
	// changed, on a goroutine of its own (see clientRegistry.closeUnverified).
	onCAChange func(*x509.CertPool)
}

// configured reports whether any TLS listener should exist at all — main.go
// uses this to decide whether tls.go's validation and build() run at all.
func (o tlsOptions) configured() bool {
	return o.certFile != "" || o.keyFile != ""
}

// unusedCAWarning is what to tell the operator who gave --tls-ca-file and left
// --tls-auth-clients at its default of "no": the CA is read only to verify client
// certificates, which are not asked for then, so the connection is not the mutual TLS they
// expect and every client is accepted without a certificate.
// "" when there is nothing to say.
func (o tlsOptions) unusedCAWarning() string {
	if o.caFile == "" || (o.authClients != "" && o.authClients != "no") {
		return ""
	}
	return fmt.Sprintf("WARNING: --tls-ca-file %s is set but --tls-auth-clients is %q, so client certificates are not asked for and it is not used: clients are accepted without one. Set --tls-auth-clients=yes (or optional) for mutual TLS", o.caFile, o.authClients)
}

// build turns o into a *tls.Config, failing loud on anything that would
// otherwise silently degrade the connection's security (a half-set key
// pair, an unparseable CA bundle, an unrecognized --tls-auth-clients value)
// rather than falling back to a weaker default.
func (o tlsOptions) build() (*tls.Config, error) {
	if (o.certFile == "") != (o.keyFile == "") {
		return nil, fmt.Errorf("--tls-cert-file and --tls-key-file must be set together")
	}
	if o.certFile == "" {
		return nil, fmt.Errorf("--tls-cert-file and --tls-key-file are required")
	}

	// Loaded now, so a bad pair stops startup, and then re-read when the files
	// change (see certReloader): rotating a certificate used to need a restart,
	// which drops every client and replica.
	reloader, err := newCertReloader(o.certFile, o.keyFile)
	if err != nil {
		return nil, err
	}

	var minVersion uint16
	switch o.minVersion {
	case "", "1.2":
		minVersion = tls.VersionTLS12
	case "1.3":
		minVersion = tls.VersionTLS13
	default:
		return nil, fmt.Errorf("invalid --tls-min-version %q: must be %q or %q", o.minVersion, "1.2", "1.3")
	}

	var clientAuth tls.ClientAuthType
	switch o.authClients {
	case "", "no":
		clientAuth = tls.NoClientCert
	case "optional":
		clientAuth = tls.VerifyClientCertIfGiven
	case "yes":
		clientAuth = tls.RequireAndVerifyClientCert
	default:
		return nil, fmt.Errorf("invalid --tls-auth-clients %q: must be %q, %q or %q", o.authClients, "no", "optional", "yes")
	}

	conf := &tls.Config{
		GetCertificate: reloader.GetCertificate,
		MinVersion:     minVersion,
		ClientAuth:     clientAuth,
		// A protocol of its own. A client that offers application protocols and none of ours, a browser
		// told by a page to connect here with h2 or http/1.1 (a cross-protocol attack), is refused at the
		// handshake; one that offers none, as a Redis client does not, is served as before.
		NextProtos: []string{"resp"},
	}

	if clientAuth == tls.VerifyClientCertIfGiven || clientAuth == tls.RequireAndVerifyClientCert {
		if o.caFile == "" {
			return nil, fmt.Errorf("--tls-auth-clients=%s requires --tls-ca-file", o.authClients)
		}
		// Re-read when the file changes, like the key pair: a client CA that was
		// retired kept working until restart.
		caReload, err := newCAReloader(o.caFile, conf)
		if err != nil {
			return nil, err
		}
		caReload.onChange = o.onCAChange
		conf.ClientCAs = caReload.current().ClientCAs
		conf.GetConfigForClient = caReload.GetConfigForClient
	}

	return conf, nil
}

// certReloaderCheckEvery is how often, at most, a handshake looks at the key pair's
// files to see whether they have changed.
const certReloaderCheckEvery = 5 * time.Second

// certReloader serves a TLS key pair and picks up a new one when either file
// changes, so that a renewed certificate takes effect for new connections
// without a restart. The files are looked at, not read, on at
// most one handshake in every certReloaderCheckEvery, and only read when their
// modification time or size has changed. A pair that fails to load (a renewal in
// the middle of writing its two files, or a bad one) leaves the old one in
// service, is logged once, and is tried again when the files change again.
type certReloader struct {
	certFile, keyFile string
	every             time.Duration
	now               func() time.Time

	mu        sync.Mutex
	cert      *tls.Certificate
	loaded    pairStamp // of the pair in cert
	failed    pairStamp // of the last pair that did not load, so it is logged once
	checked   time.Time
	reloading bool // one handshake is looking at the files; the rest go on with cert
}

// pairStamp is what changes when the files of a key pair do.
type pairStamp struct {
	certMod, keyMod   time.Time
	certSize, keySize int64
}

// unstatablePair and unstatableCA are the stamps of files that cannot be looked at. They are
// not the zero value, which is what "nothing has failed" is remembered as: with the zero
// value the "cannot look at" line never fired, and an operator was not told that a
// certificate or CA file had disappeared.
var (
	unstatablePair = pairStamp{certSize: -1}
	unstatableCA   = caStamp{size: -1}
)

func statPair(certFile, keyFile string) (pairStamp, error) {
	ci, err := os.Stat(certFile)
	if err != nil {
		return unstatablePair, err
	}
	ki, err := os.Stat(keyFile)
	if err != nil {
		return unstatablePair, err
	}
	return pairStamp{ci.ModTime(), ki.ModTime(), ci.Size(), ki.Size()}, nil
}

// newCertReloader loads the pair, failing if it cannot be loaded.
func newCertReloader(certFile, keyFile string) (*certReloader, error) {
	r := &certReloader{certFile: certFile, keyFile: keyFile, every: certReloaderCheckEvery, now: time.Now}
	stamp, err := statPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("loading TLS key pair: %w", err)
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("loading TLS key pair: %w", err)
	}
	r.cert, r.loaded, r.checked = &cert, stamp, r.now()
	return r, nil
}

// GetCertificate is the tls.Config callback. The files are looked at with the lock
// released, and by one handshake at a time: a stat or a read that hangs (a network
// filesystem under the certificate) used to hold the mutex, and with it every
// handshake, for as long as it hung. Now only the handshake that found the check
// due waits for it, and the others are served the pair already loaded.
func (r *certReloader) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	r.mu.Lock()
	now := r.now()
	due := !r.reloading && now.Sub(r.checked) >= r.every
	loaded, failed := r.loaded, r.failed
	if due {
		r.checked, r.reloading = now, true
	}
	cert := r.cert
	r.mu.Unlock()
	if !due {
		return cert, nil
	}

	next, nextStamp, nextFailed := r.reloadIfChanged(loaded, failed)

	r.mu.Lock()
	defer r.mu.Unlock()
	r.reloading = false
	if next != nil {
		r.cert, r.loaded, r.failed = next, nextStamp, pairStamp{}
	} else {
		r.failed = nextFailed
	}
	return r.cert, nil
}

// reloadIfChanged looks at the files, given the stamps of the pair in service and
// of the last one that failed, and returns the new pair if there is one. It
// returns the stamp of a pair that failed to load, to be remembered. It takes no
// lock: it does file I/O.
func (r *certReloader) reloadIfChanged(loaded, failed pairStamp) (cert *tls.Certificate, stamp, nowFailed pairStamp) {
	stamp, err := statPair(r.certFile, r.keyFile)
	if err != nil {
		if stamp != failed {
			failed = stamp
			log.Printf("TLS certificate: cannot look at %s and %s (%v); still serving the one loaded", r.certFile, r.keyFile, err)
		}
		return nil, pairStamp{}, failed
	}
	if stamp == loaded {
		// Back as it was (a remounted volume, a restore with cp -p): nothing is failing now, and
		// a failure still remembered would hide the next outage.
		return nil, pairStamp{}, pairStamp{}
	}
	if stamp == failed {
		return nil, pairStamp{}, failed
	}
	pair, err := tls.LoadX509KeyPair(r.certFile, r.keyFile)
	if err != nil {
		log.Printf("TLS certificate: the new key pair in %s and %s did not load (%v); still serving the one loaded, and will try again when the files change", r.certFile, r.keyFile, err)
		return nil, pairStamp{}, stamp
	}
	log.Printf("TLS certificate: loaded the new key pair from %s", r.certFile)
	return &pair, stamp, pairStamp{}
}

// caReloader serves the client CA pool of a listener and picks up a changed
// --tls-ca-file, on the same terms as certReloader: looked at on at most one
// handshake in every certReloaderCheckEvery, read only when its modification time
// or size has changed, and a file that does not parse leaves the old pool in
// service and is logged once. crypto/tls reads ClientCAs from the config of the
// handshake, so the pool is swapped by handing each handshake, through
// GetConfigForClient, a copy of the listener's config that carries the current one.
// The copy is rebuilt only when the pool changes, which also gives it new session
// ticket keys: no connection resumed from before a CA was retired can skip the
// check against the new pool.
type caReloader struct {
	path  string
	every time.Duration
	now   func() time.Time
	base  *tls.Config // the listener's settings, without GetConfigForClient

	mu        sync.Mutex
	conf      *tls.Config // base with the current pool
	loaded    caStamp     // of the file the pool in conf came from
	failed    caStamp     // of the last file that did not load, so it is logged once
	checked   time.Time
	reloading bool // one handshake is looking at the file; the rest go on with conf
	// onChange is called, on a goroutine of its own, with each new pool that is put in service.
	onChange func(*x509.CertPool)
}

// caStamp is what changes when the CA file does.
type caStamp struct {
	mod  time.Time
	size int64
}

func statCA(path string) (caStamp, error) {
	info, err := os.Stat(path)
	if err != nil {
		return unstatableCA, err
	}
	return caStamp{info.ModTime(), info.Size()}, nil
}

// newCAReloader loads the file, failing if it cannot be loaded. base is cloned, so
// it can go on to carry GetConfigForClient itself.
func newCAReloader(path string, base *tls.Config) (*caReloader, error) {
	r := &caReloader{path: path, every: certReloaderCheckEvery, now: time.Now, base: base.Clone()}
	stamp, err := statCA(path) // before the read: a change in between is seen next time
	if err != nil {
		return nil, fmt.Errorf("reading --tls-ca-file %s: %w", path, err)
	}
	pool, err := loadCACertPool(path)
	if err != nil {
		return nil, err
	}
	r.conf, r.loaded, r.checked = r.withPool(pool), stamp, r.now()
	return r, nil
}

func (r *caReloader) withPool(pool *x509.CertPool) *tls.Config {
	conf := r.base.Clone()
	conf.ClientCAs = pool
	return conf
}

// current is the config of a handshake now, without checking the file.
func (r *caReloader) current() *tls.Config {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.conf
}

// GetConfigForClient is the tls.Config callback; the file is looked at without the
// lock, by one handshake at a time, as in certReloader.GetCertificate.
func (r *caReloader) GetConfigForClient(*tls.ClientHelloInfo) (*tls.Config, error) {
	r.mu.Lock()
	now := r.now()
	due := !r.reloading && now.Sub(r.checked) >= r.every
	loaded, failed := r.loaded, r.failed
	if due {
		r.checked, r.reloading = now, true
	}
	conf := r.conf
	r.mu.Unlock()
	if !due {
		return conf, nil
	}

	pool, stamp, nextFailed := r.reloadIfChanged(loaded, failed)

	r.mu.Lock()
	defer r.mu.Unlock()
	r.reloading = false
	if pool != nil {
		r.conf, r.loaded, r.failed = r.withPool(pool), stamp, caStamp{}
		if r.onChange != nil {
			go r.onChange(pool) // not here: this is a handshake, and the connections it would look at include this one
		}
	} else {
		r.failed = nextFailed
	}
	return r.conf, nil
}

// reloadIfChanged is certReloader's for the CA file: the new pool if there is one,
// else the stamp of a file that failed. It takes no lock.
func (r *caReloader) reloadIfChanged(loaded, failed caStamp) (pool *x509.CertPool, stamp, nowFailed caStamp) {
	stamp, err := statCA(r.path)
	if err != nil {
		if stamp != failed {
			failed = stamp
			log.Printf("TLS client CA: cannot look at %s (%v); still using the one loaded", r.path, err)
		}
		return nil, caStamp{}, failed
	}
	if stamp == loaded {
		return nil, caStamp{}, caStamp{} // back as it was: see certReloader
	}
	if stamp == failed {
		return nil, caStamp{}, failed
	}
	pool, err = loadCACertPool(r.path)
	if err != nil {
		log.Printf("TLS client CA: the new %s did not load (%v); still using the one loaded, and will try again when the file changes", r.path, err)
		return nil, caStamp{}, stamp
	}
	log.Printf("TLS client CA: loaded the new pool from %s", r.path)
	return pool, stamp, caStamp{}
}

func loadCACertPool(path string) (*x509.CertPool, error) {
	pemBytes, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading --tls-ca-file %s: %w", path, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, fmt.Errorf("--tls-ca-file %s contains no parseable PEM certificate", path)
	}
	return pool, nil
}

// isLoopbackListenAddr reports whether addr — a listen address in the form
// net.Listen already accepts ("host:port") — is reachable only from the
// local machine. An empty host (":6379"), a wildcard ("0.0.0.0:6379"), or an
// unresolved hostname all count as NOT loopback: the callers of this
// function use it to decide whether to warn about a plaintext or
// unauthenticated listener, and erring toward "not loopback" means the
// warning fires rather than staying silent on an address this function
// can't actually prove is safe.
func isLoopbackListenAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "" {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	return ip.IsLoopback()
}

// completeTLSHandshake runs conn's TLS handshake under timeout before
// handleConnection ever sees it, so a peer that opens a socket and never
// speaks TLS can't pin a goroutine forever — handleConnection itself sets no
// deadlines of its own. A no-op for a non-TLS conn (the plaintext listener
// passes its raw net.Conn straight through this same call site).
func completeTLSHandshake(conn net.Conn, timeout time.Duration) error {
	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return tlsConn.HandshakeContext(ctx)
}

// replicaTLSOptions configures this server's TLS connection to its primary when
// it is a replica, independent of whether its own listeners serve TLS.
type replicaTLSOptions struct {
	enabled    bool
	caFile     string
	serverName string
	certFile   string
	keyFile    string
}

// configured reports whether any --replica-tls* flag was given; naming a CA or
// certificate implies TLS rather than being silently ignored.
func (o replicaTLSOptions) configured() bool {
	return o.enabled || o.caFile != "" || o.serverName != "" || o.certFile != "" || o.keyFile != ""
}

// build returns the client config for the replication link, or nil when TLS is
// not requested. The primary's certificate is always verified: against
// --replica-tls-ca-file when given, the system roots otherwise. A client
// certificate (for a primary running --tls-auth-clients) is presented when
// --replica-tls-cert-file/--replica-tls-key-file are set.
func (o replicaTLSOptions) build() (*tls.Config, error) {
	if !o.configured() {
		return nil, nil
	}
	conf := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: o.serverName}
	if o.caFile != "" {
		pemBytes, err := os.ReadFile(o.caFile)
		if err != nil {
			return nil, fmt.Errorf("reading --replica-tls-ca-file %s: %w", o.caFile, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("--replica-tls-ca-file %s contains no parseable PEM certificate", o.caFile)
		}
		conf.RootCAs = pool
	}
	if (o.certFile == "") != (o.keyFile == "") {
		return nil, fmt.Errorf("--replica-tls-cert-file and --replica-tls-key-file must be set together")
	}
	if o.certFile != "" {
		cert, err := tls.LoadX509KeyPair(o.certFile, o.keyFile)
		if err != nil {
			return nil, fmt.Errorf("loading --replica-tls client key pair: %w", err)
		}
		conf.Certificates = []tls.Certificate{cert}
	}
	return conf, nil
}
