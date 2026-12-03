package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"log"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testCA is an in-memory ECDSA CA used to sign leaf certificates for these
// tests — nothing is committed as a fixture, everything is generated fresh
// per test run.
type testCA struct {
	cert    *x509.Certificate
	certPEM []byte
	key     *ecdsa.PrivateKey
}

func newTestCA(t *testing.T) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "krpytonkv-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	return &testCA{
		cert:    cert,
		certPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		key:     key,
	}
}

// issueLeaf signs a new ECDSA leaf certificate for 127.0.0.1/localhost, for
// either server or client use depending on extKeyUsage, and returns its
// cert/key PEM encodings.
func (ca *testCA) issueLeaf(t *testing.T, serial int64, extKeyUsage x509.ExtKeyUsage) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{extKeyUsage},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	require.NoError(t, err)

	keyDER, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)

	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM
}

func writeTempFile(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(path, data, 0o600))
	return path
}

func TestTLSOptionsBuild(t *testing.T) {
	dir := t.TempDir()
	ca := newTestCA(t)
	serverCertPEM, serverKeyPEM := ca.issueLeaf(t, 2, x509.ExtKeyUsageServerAuth)
	certFile := writeTempFile(t, dir, "server-cert.pem", serverCertPEM)
	keyFile := writeTempFile(t, dir, "server-key.pem", serverKeyPEM)
	caFile := writeTempFile(t, dir, "ca.pem", ca.certPEM)
	badCertFile := writeTempFile(t, dir, "bad-cert.pem", []byte("not a cert"))
	emptyCAFile := writeTempFile(t, dir, "empty-ca.pem", []byte("not a pem certificate either"))

	tests := []struct {
		name    string
		opts    tlsOptions
		wantErr string
	}{
		{
			name:    "only cert set",
			opts:    tlsOptions{certFile: certFile},
			wantErr: "must be set together",
		},
		{
			name:    "only key set",
			opts:    tlsOptions{keyFile: keyFile},
			wantErr: "must be set together",
		},
		{
			name:    "unreadable cert file",
			opts:    tlsOptions{certFile: filepath.Join(dir, "does-not-exist.pem"), keyFile: keyFile},
			wantErr: "loading TLS key pair",
		},
		{
			name:    "invalid key pair",
			opts:    tlsOptions{certFile: badCertFile, keyFile: keyFile},
			wantErr: "loading TLS key pair",
		},
		{
			name:    "invalid min version",
			opts:    tlsOptions{certFile: certFile, keyFile: keyFile, minVersion: "1.1"},
			wantErr: "invalid --tls-min-version",
		},
		{
			name:    "invalid auth clients",
			opts:    tlsOptions{certFile: certFile, keyFile: keyFile, authClients: "maybe"},
			wantErr: "invalid --tls-auth-clients",
		},
		{
			name:    "optional without ca file",
			opts:    tlsOptions{certFile: certFile, keyFile: keyFile, authClients: "optional"},
			wantErr: "requires --tls-ca-file",
		},
		{
			name:    "yes without ca file",
			opts:    tlsOptions{certFile: certFile, keyFile: keyFile, authClients: "yes"},
			wantErr: "requires --tls-ca-file",
		},
		{
			name:    "ca file with no parseable pem certificate",
			opts:    tlsOptions{certFile: certFile, keyFile: keyFile, authClients: "yes", caFile: emptyCAFile},
			wantErr: "contains no parseable PEM certificate",
		},
		{
			name: "defaults",
			opts: tlsOptions{certFile: certFile, keyFile: keyFile},
		},
		{
			name: "tls 1.3",
			opts: tlsOptions{certFile: certFile, keyFile: keyFile, minVersion: "1.3"},
		},
		{
			name: "optional with ca file",
			opts: tlsOptions{certFile: certFile, keyFile: keyFile, authClients: "optional", caFile: caFile},
		},
		{
			name: "yes with ca file",
			opts: tlsOptions{certFile: certFile, keyFile: keyFile, authClients: "yes", caFile: caFile},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			conf, err := tt.opts.build()
			if tt.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.wantErr)
				return
			}
			require.NoError(t, err)
			require.NotNil(t, conf)

			wantMinVersion := uint16(tls.VersionTLS12)
			if tt.opts.minVersion == "1.3" {
				wantMinVersion = tls.VersionTLS13
			}
			assert.Equal(t, wantMinVersion, conf.MinVersion)

			wantClientAuth := tls.NoClientCert
			switch tt.opts.authClients {
			case "optional":
				wantClientAuth = tls.VerifyClientCertIfGiven
			case "yes":
				wantClientAuth = tls.RequireAndVerifyClientCert
			}
			assert.Equal(t, wantClientAuth, conf.ClientAuth)

			if tt.opts.caFile != "" {
				assert.NotNil(t, conf.ClientCAs)
			} else {
				assert.Nil(t, conf.ClientCAs)
			}
		})
	}
}

func TestIsLoopbackListenAddr(t *testing.T) {
	tests := []struct {
		addr string
		want bool
	}{
		{"127.0.0.1:6379", true},
		{"localhost:6379", true},
		{"[::1]:6379", true},
		{":6379", false},
		{"0.0.0.0:6379", false},
		{"10.0.0.5:6379", false},
		{"not-a-valid-addr", false},
	}
	for _, tt := range tests {
		t.Run(tt.addr, func(t *testing.T) {
			assert.Equal(t, tt.want, isLoopbackListenAddr(tt.addr))
		})
	}
}

// startServeCacheStore starts a real TCP listener — wrapped in TLS when
// tlsConf is non-nil — driven by serveCacheStore, with a fake stateProcessor
// consumer that replies okReply to anything on cmdChan. Same trick as
// main_test.go's harness, one layer up: a real network listener rather than
// net.Pipe, since serveCacheStore's own job is the Accept loop.
func startServeCacheStore(t *testing.T, requirePass string, tlsConf *tls.Config, handshakeTimeout time.Duration) (addr string, forwarded func() int32) {
	t.Helper()

	rawLis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	var lis net.Listener = rawLis
	if tlsConf != nil {
		lis = tls.NewListener(rawLis, tlsConf)
	}

	cmdChan := make(chan CkvCommand)
	var count atomic.Int32
	go func() {
		for cmd := range cmdChan {
			count.Add(1)
			cmd.Resp <- okReply
		}
	}()

	registry := newClientRegistry()
	go serveCacheStore("TLS", lis, cmdChan, requirePass, nil, registry, handshakeTimeout, func() {}, nil)

	t.Cleanup(func() { _ = lis.Close() })

	return lis.Addr().String(), count.Load
}

func TestServeCacheStoreTLSEndToEnd(t *testing.T) {
	ca := newTestCA(t)
	certPEM, keyPEM := ca.issueLeaf(t, 2, x509.ExtKeyUsageServerAuth)
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	require.NoError(t, err)

	caPool := x509.NewCertPool()
	require.True(t, caPool.AppendCertsFromPEM(ca.certPEM))

	serverConf := &tls.Config{Certificates: []tls.Certificate{cert}}
	addr, forwarded := startServeCacheStore(t, "secret", serverConf, time.Second)

	conn, err := tls.Dial("tcp", addr, &tls.Config{RootCAs: caPool})
	require.NoError(t, err)
	defer func(conn *tls.Conn) {
		assert.NoError(t, conn.Close())
	}(conn)
	reader := bufio.NewReader(conn)

	_, err = conn.Write([]byte("AUTH secret\r\n"))
	require.NoError(t, err)
	assert.Equal(t, okReply, readReply(t, reader))

	_, err = conn.Write([]byte("GET k\r\n"))
	require.NoError(t, err)
	assert.Equal(t, okReply, readReply(t, reader))
	assert.EqualValues(t, 1, forwarded())
}

func TestServeCacheStoreTLSMutualAuth(t *testing.T) {
	ca := newTestCA(t)
	serverCertPEM, serverKeyPEM := ca.issueLeaf(t, 3, x509.ExtKeyUsageServerAuth)
	serverCert, err := tls.X509KeyPair(serverCertPEM, serverKeyPEM)
	require.NoError(t, err)

	caPool := x509.NewCertPool()
	require.True(t, caPool.AppendCertsFromPEM(ca.certPEM))

	serverConf := &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    caPool,
	}
	addr, forwarded := startServeCacheStore(t, "", serverConf, time.Second)

	// No client certificate presented: the connection must fail — either the
	// handshake itself is rejected (TLS 1.2), or, under TLS 1.3, the client
	// half completes but the server then closes the connection once its own
	// handshake fails to verify a certificate that was never sent.
	noCertConn, dialErr := tls.Dial("tcp", addr, &tls.Config{RootCAs: caPool})
	if dialErr == nil {
		// Close's error is not asserted: the server has rejected this connection, so the
		// closeNotify alert may well hit a connection it has already reset.
		defer func() { _ = noCertConn.Close() }()
		require.NoError(t, noCertConn.SetDeadline(time.Now().Add(2*time.Second)))
		_, writeErr := noCertConn.Write([]byte("PING\r\n"))
		var readErr error
		if writeErr == nil {
			_, readErr = noCertConn.Read(make([]byte, 1))
		}
		assert.True(t, writeErr != nil || readErr != nil, "expected the connection to fail without a client certificate")
	}

	// A CA-signed client certificate: the handshake succeeds and the
	// connection works normally.
	clientCertPEM, clientKeyPEM := ca.issueLeaf(t, 4, x509.ExtKeyUsageClientAuth)
	clientCert, err := tls.X509KeyPair(clientCertPEM, clientKeyPEM)
	require.NoError(t, err)

	conn, err := tls.Dial("tcp", addr, &tls.Config{RootCAs: caPool, Certificates: []tls.Certificate{clientCert}})
	require.NoError(t, err)
	defer func(conn *tls.Conn) {
		assert.NoError(t, conn.Close())
	}(conn)

	reader := bufio.NewReader(conn)
	_, err = conn.Write([]byte("PING\r\n"))
	require.NoError(t, err)
	assert.Equal(t, okReply, readReply(t, reader))
	assert.EqualValues(t, 1, forwarded())
}

func TestServeCacheStoreHandshakeTimeout(t *testing.T) {
	ca := newTestCA(t)
	certPEM, keyPEM := ca.issueLeaf(t, 5, x509.ExtKeyUsageServerAuth)
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	require.NoError(t, err)

	serverConf := &tls.Config{Certificates: []tls.Certificate{cert}}
	addr, _ := startServeCacheStore(t, "", serverConf, 100*time.Millisecond)

	conn, err := net.Dial("tcp", addr)
	require.NoError(t, err)
	defer func(conn net.Conn) {
		assert.NoError(t, conn.Close())
	}(conn)

	// Never send a ClientHello — the server's handshake timeout should close
	// the connection from its end well before this generous deadline.
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(2*time.Second)))
	buf := make([]byte, 1)
	_, err = conn.Read(buf)
	assert.Error(t, err)
}

// A CA file with the default of not asking for client certificates is read by nothing, and the
// operator who gave it expects mutual TLS.
func TestACAFileWithoutClientCertificateVerificationIsWarnedAbout(t *testing.T) {
	for _, mode := range []string{"", "no"} {
		w := tlsOptions{caFile: "/etc/ca.pem", authClients: mode}.unusedCAWarning()
		assert.Contains(t, w, "/etc/ca.pem", "mode %q", mode)
		assert.Contains(t, w, "mutual TLS")
	}
	assert.Empty(t, tlsOptions{caFile: "/etc/ca.pem", authClients: "yes"}.unusedCAWarning(), "used")
	assert.Empty(t, tlsOptions{caFile: "/etc/ca.pem", authClients: "optional"}.unusedCAWarning(), "used")
	assert.Empty(t, tlsOptions{authClients: "no"}.unusedCAWarning(), "no CA, nothing expected")
}

// --- ALPN ---

// The listener names a protocol of its own, so a client that offers application protocols and none of ours (a
// browser sent here by a page, with h2 or http/1.1) fails at the handshake, while one that offers none, as a
// Redis client does not, is served as it was.
func TestTheTLSListenerRefusesAClientThatOffersOnlyOtherApplicationProtocols(t *testing.T) {
	dir := t.TempDir()
	ca := newTestCA(t)
	certPEM, keyPEM := ca.issueLeaf(t, 2, x509.ExtKeyUsageServerAuth)
	conf, err := tlsOptions{
		certFile: writeTempFile(t, dir, "cert.pem", certPEM),
		keyFile:  writeTempFile(t, dir, "key.pem", keyPEM),
	}.build()
	require.NoError(t, err)
	assert.Equal(t, []string{"resp"}, conf.NextProtos)

	lis, err := tls.Listen("tcp", "127.0.0.1:0", conf)
	require.NoError(t, err)
	t.Cleanup(func() { _ = lis.Close() })
	go func() {
		for {
			c, err := lis.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func(c net.Conn) {
					assert.NoError(t, c.Close())
				}(c)
				_ = c.(*tls.Conn).Handshake()
			}()
		}
	}()
	roots := x509.NewCertPool()
	roots.AddCert(ca.cert)
	dial := func(protos ...string) (*tls.Conn, error) {
		return tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", lis.Addr().String(),
			&tls.Config{RootCAs: roots, ServerName: "127.0.0.1", NextProtos: protos})
	}

	_, err = dial("h2", "http/1.1")
	assert.Error(t, err, "a browser's offer, with none of ours")

	c, err := dial()
	require.NoError(t, err, "a client that offers no protocol is served")
	assert.Empty(t, c.ConnectionState().NegotiatedProtocol)
	_ = c.Close()

	c, err = dial("h2", "resp")
	require.NoError(t, err, "one that offers ours among others is too")
	assert.Equal(t, "resp", c.ConnectionState().NegotiatedProtocol)
	_ = c.Close()
}

/*
 * TLS reload tests
 */
// --- a renewed TLS certificate is picked up without a restart -----

// keyPair is a certificate and key on disk that a test can replace.
type keyPair struct {
	t                 *testing.T
	ca                *testCA
	certFile, keyFile string
	mod               time.Time
}

func newKeyPair(t *testing.T, ca *testCA, serial int64) *keyPair {
	t.Helper()
	dir := t.TempDir()
	kp := &keyPair{t: t, ca: ca, certFile: filepath.Join(dir, "cert.pem"), keyFile: filepath.Join(dir, "key.pem"), mod: time.Now().Add(-time.Hour)}
	kp.replaceWith(serial)
	return kp
}

// replaceWith writes a new pair with serial, as a renewal would, and gives the files
// a modification time later than before so the change is seen whatever the
// filesystem's clock resolution.
func (kp *keyPair) replaceWith(serial int64) {
	kp.t.Helper()
	certPEM, keyPEM := kp.ca.issueLeaf(kp.t, serial, x509.ExtKeyUsageServerAuth)
	kp.write(certPEM, keyPEM)
}

func (kp *keyPair) write(certPEM, keyPEM []byte) {
	kp.t.Helper()
	require.NoError(kp.t, os.WriteFile(kp.certFile, certPEM, 0o600))
	require.NoError(kp.t, os.WriteFile(kp.keyFile, keyPEM, 0o600))
	kp.mod = kp.mod.Add(time.Minute)
	require.NoError(kp.t, os.Chtimes(kp.certFile, kp.mod, kp.mod))
	require.NoError(kp.t, os.Chtimes(kp.keyFile, kp.mod, kp.mod))
}

// serving is the serial number of the certificate the reloader hands out now.
func serving(t *testing.T, r *certReloader) int64 {
	t.Helper()
	cert, err := r.GetCertificate(nil)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	require.NoError(t, err)
	return leaf.SerialNumber.Int64()
}

func newTestReloader(t *testing.T, kp *keyPair) (*certReloader, *time.Time) {
	t.Helper()
	r, err := newCertReloader(kp.certFile, kp.keyFile)
	require.NoError(t, err)
	clock := time.Unix(5000, 0)
	r.now = func() time.Time { return clock }
	r.checked = clock
	return r, &clock
}

func TestCertReloaderPicksUpARenewedPair(t *testing.T) {
	ca := newTestCA(t)
	kp := newKeyPair(t, ca, 10)
	r, clock := newTestReloader(t, kp)
	assert.Equal(t, int64(10), serving(t, r))

	kp.replaceWith(11)
	assert.Equal(t, int64(10), serving(t, r), "the files are not looked at on every handshake")

	*clock = clock.Add(certReloaderCheckEvery + time.Second)
	assert.Equal(t, int64(11), serving(t, r), "the first handshake after the interval sees the new pair")
	assert.Equal(t, int64(11), serving(t, r))
}

// R7-L3: while one handshake is looking at the files, which can hang on a network
// filesystem, the others are served the pair already loaded and do not wait.
func TestCertReloaderServesTheLoadedPairWhileAnotherHandshakeIsReloading(t *testing.T) {
	ca := newTestCA(t)
	kp := newKeyPair(t, ca, 10)
	r, clock := newTestReloader(t, kp)
	kp.replaceWith(11)
	*clock = clock.Add(certReloaderCheckEvery + time.Second)

	r.mu.Lock()
	r.reloading = true // a handshake is in the middle of it
	r.mu.Unlock()

	done := make(chan int64, 1)
	go func() { done <- serving(t, r) }()
	select {
	case n := <-done:
		assert.Equal(t, int64(10), n, "served the pair it has, without looking at the files")
	case <-time.After(2 * time.Second):
		t.Fatal("a handshake waited for another's reload")
	}
	r.mu.Lock()
	assert.True(t, r.reloading, "and did not end the other's")
	r.reloading = false
	r.mu.Unlock()
	assert.Equal(t, int64(11), serving(t, r), "once it is over the next handshake picks the new pair up")
}

func TestCertReloaderKeepsServingThePairItHasWhenTheNewOneIsBad(t *testing.T) {
	ca := newTestCA(t)
	kp := newKeyPair(t, ca, 10)
	r, clock := newTestReloader(t, kp)
	step := func() { *clock = clock.Add(certReloaderCheckEvery + time.Second) }

	kp.write([]byte("not a certificate"), []byte("not a key"))
	step()
	assert.Equal(t, int64(10), serving(t, r), "garbage in the files does not take the listener down")

	// A renewal that is half written: the new certificate with the old key.
	certPEM, _ := ca.issueLeaf(t, 12, x509.ExtKeyUsageServerAuth)
	_, oldKey := ca.issueLeaf(t, 13, x509.ExtKeyUsageServerAuth)
	kp.write(certPEM, oldKey)
	step()
	assert.Equal(t, int64(10), serving(t, r), "a certificate and a key that do not match")

	// Then the second file lands.
	kp.replaceWith(14)
	step()
	assert.Equal(t, int64(14), serving(t, r), "tried again as soon as the files change")
}

func TestCertReloaderSurvivesTheFilesGoingAway(t *testing.T) {
	ca := newTestCA(t)
	kp := newKeyPair(t, ca, 10)
	r, clock := newTestReloader(t, kp)

	require.NoError(t, os.Remove(kp.certFile))
	*clock = clock.Add(certReloaderCheckEvery + time.Second)
	assert.NotPanics(t, func() { assert.Equal(t, int64(10), serving(t, r)) })

	kp.replaceWith(11) // put back
	*clock = clock.Add(certReloaderCheckEvery + time.Second)
	assert.Equal(t, int64(11), serving(t, r))
}

func TestCertReloaderRefusesABadPairAtStartup(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.pem")
	require.NoError(t, os.WriteFile(bad, []byte("nope"), 0o600))

	_, err := newCertReloader(bad, bad)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "loading TLS key pair")
	_, err = newCertReloader(filepath.Join(dir, "missing.pem"), bad)
	assert.Error(t, err)
}

func TestTLSOptionsBuildServesThroughTheReloader(t *testing.T) {
	ca := newTestCA(t)
	kp := newKeyPair(t, ca, 10)

	conf, err := tlsOptions{certFile: kp.certFile, keyFile: kp.keyFile}.build()

	require.NoError(t, err)
	assert.NotNil(t, conf.GetCertificate)
	assert.Empty(t, conf.Certificates, "a pair fixed at startup could not be renewed")
}

// A real handshake: a client connecting after the renewal is served the new
// certificate, and one connected before it is not disturbed.
func TestARenewedCertificateIsServedToNewConnections(t *testing.T) {
	ca := newTestCA(t)
	kp := newKeyPair(t, ca, 10)
	r, clock := newTestReloader(t, kp)
	addr, _ := startServeCacheStore(t, "", &tls.Config{GetCertificate: r.GetCertificate}, 5*time.Second)

	roots := x509.NewCertPool()
	roots.AddCert(ca.cert)
	dial := func() *tls.Conn {
		conn, err := tls.Dial("tcp", addr, &tls.Config{RootCAs: roots, ServerName: "127.0.0.1"})
		require.NoError(t, err)
		return conn
	}
	serial := func(c *tls.Conn) int64 { return c.ConnectionState().PeerCertificates[0].SerialNumber.Int64() }

	before := dial()
	defer func(before *tls.Conn) {
		assert.NoError(t, before.Close())
	}(before)
	assert.Equal(t, int64(10), serial(before))

	kp.replaceWith(11)
	*clock = clock.Add(certReloaderCheckEvery + time.Second)

	after := dial()
	defer func(after *tls.Conn) {
		assert.NoError(t, after.Close())
	}(after)
	assert.Equal(t, int64(11), serial(after), "a connection made after the renewal")
	assert.Equal(t, int64(10), serial(before), "and the earlier one is as it was")
	_, err := before.Write([]byte("PING\r\n"))
	assert.NoError(t, err, "still open")
}

// --- a changed --tls-ca-file is picked up without a restart ---

func TestTLSOptionsBuildHandsEachHandshakeTheCurrentClientCAs(t *testing.T) {
	ca := newTestCA(t)
	kp := newKeyPair(t, ca, 10)
	caFile := writeTempFile(t, t.TempDir(), "ca.pem", ca.certPEM)

	conf, err := tlsOptions{certFile: kp.certFile, keyFile: kp.keyFile, caFile: caFile, authClients: "yes"}.build()

	require.NoError(t, err)
	assert.NotNil(t, conf.ClientCAs)
	require.NotNil(t, conf.GetConfigForClient, "the pool is looked up per handshake")
	per, err := conf.GetConfigForClient(nil)
	require.NoError(t, err)
	assert.NotNil(t, per.GetCertificate, "the config of a handshake keeps the listener's certificate source")
	assert.Equal(t, tls.RequireAndVerifyClientCert, per.ClientAuth)
	assert.Equal(t, uint16(tls.VersionTLS12), per.MinVersion)
	assert.Nil(t, per.GetConfigForClient, "no recursion")

	noAuth, err := tlsOptions{certFile: kp.certFile, keyFile: kp.keyFile}.build()
	require.NoError(t, err)
	assert.Nil(t, noAuth.GetConfigForClient, "nothing to reload when clients are not asked for a certificate")
}

// A real handshake: a client certificate from a CA that has been removed from the
// file is turned away on a connection made after the change, and one from the new
// CA is let in.
func TestARetiredClientCAStopsBeingTrustedWithoutARestart(t *testing.T) {
	oldCA, newCA := newTestCA(t), newTestCA(t)
	kp := newKeyPair(t, oldCA, 10)
	caFile := writeTempFile(t, t.TempDir(), "ca.pem", oldCA.certPEM)
	mod := time.Now().Add(-time.Hour)
	require.NoError(t, os.Chtimes(caFile, mod, mod))

	base := &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.RequireAndVerifyClientCert}
	cert, err := tls.LoadX509KeyPair(kp.certFile, kp.keyFile)
	require.NoError(t, err)
	base.Certificates = []tls.Certificate{cert}
	r, err := newCAReloader(caFile, base)
	require.NoError(t, err)
	clock := time.Unix(5000, 0)
	r.now = func() time.Time { return clock }
	r.checked = clock
	conf := base.Clone()
	conf.ClientCAs = r.current().ClientCAs
	conf.GetConfigForClient = r.GetConfigForClient
	addr, _ := startServeCacheStore(t, "", conf, 5*time.Second)

	roots := x509.NewCertPool()
	roots.AddCert(oldCA.cert)
	clientOf := func(ca *testCA, serial int64) tls.Certificate {
		certPEM, keyPEM := ca.issueLeaf(t, serial, x509.ExtKeyUsageClientAuth)
		c, err := tls.X509KeyPair(certPEM, keyPEM)
		require.NoError(t, err)
		return c
	}
	// TLS 1.3 finishes the client's handshake before the server has judged its
	// certificate, so the verdict is whether the connection then works.
	admitted := func(c tls.Certificate) bool {
		conn, err := tls.Dial("tcp", addr, &tls.Config{RootCAs: roots, ServerName: "127.0.0.1", Certificates: []tls.Certificate{c}})
		if err != nil {
			return false
		}
		// Close's error is not asserted: this is also called with certificates the server
		// rejects, and the closeNotify alert may hit a connection it has already reset.
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := conn.Write([]byte("PING\r\n")); err != nil {
			return false
		}
		buf := make([]byte, 16)
		n, err := conn.Read(buf)
		return err == nil && n > 0 && buf[0] == '+'
	}
	oldClient, newClient := clientOf(oldCA, 20), clientOf(newCA, 21)
	require.True(t, admitted(oldClient), "trusted to begin with")
	require.False(t, admitted(newClient), "not yet trusted")

	require.NoError(t, os.WriteFile(caFile, newCA.certPEM, 0o600))
	later := mod.Add(time.Minute)
	require.NoError(t, os.Chtimes(caFile, later, later))

	assert.True(t, admitted(oldClient), "inside the check interval nothing has been looked at")
	clock = clock.Add(certReloaderCheckEvery + time.Second)
	assert.False(t, admitted(oldClient), "the retired CA is no longer trusted")
	assert.True(t, admitted(newClient), "and the new one is")

	// A file that does not parse leaves the pool in service.
	require.NoError(t, os.WriteFile(caFile, []byte("not a certificate"), 0o600))
	require.NoError(t, os.Chtimes(caFile, later.Add(time.Minute), later.Add(time.Minute)))
	clock = clock.Add(certReloaderCheckEvery + time.Second)
	assert.True(t, admitted(newClient), "a bad file changes nothing")
}

// A certificate or CA file that has vanished is said once: the "cannot look at" line never fired,
// because the stamp of a file that cannot be statted was the zero value, which is also what "nothing
// has failed" is remembered as.
func TestAVanishedCertificateIsReportedOnceAndAgainAfterItComesBack(t *testing.T) {
	var logs lockedBuilder
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	ca := newTestCA(t)
	kp := newKeyPair(t, ca, 10)
	r, clock := newTestReloader(t, kp)

	require.NoError(t, os.Remove(kp.certFile))
	for range 3 {
		*clock = clock.Add(certReloaderCheckEvery + time.Second)
		assert.Equal(t, int64(10), serving(t, r), "the pair in service goes on serving")
	}
	assert.Equal(t, 1, strings.Count(logs.String(), "cannot look at"), "said once, not at every look: %q", logs.String())

	kp.replaceWith(11)
	*clock = clock.Add(certReloaderCheckEvery + time.Second)
	assert.Equal(t, int64(11), serving(t, r))
	require.NoError(t, os.Remove(kp.certFile))
	*clock = clock.Add(certReloaderCheckEvery + time.Second)
	serving(t, r)
	assert.Equal(t, 2, strings.Count(logs.String(), "cannot look at"), "and again when it goes a second time")
}

func TestAVanishedClientCAFileIsReportedOnce(t *testing.T) {
	var logs lockedBuilder
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	r := &caReloader{path: filepath.Join(t.TempDir(), "gone.pem")}
	loaded := caStamp{size: 5} // the pool in service

	_, _, failed := r.reloadIfChanged(loaded, caStamp{})
	assert.Equal(t, unstatableCA, failed, "remembered as a failure, which is what stops the line repeating")
	_, _, failed = r.reloadIfChanged(loaded, failed)
	_, _, _ = r.reloadIfChanged(loaded, failed)

	assert.Equal(t, 1, strings.Count(logs.String(), "TLS client CA: cannot look at"), "%q", logs.String())
}

// A file that comes back with the modification time and size it had when it was loaded is the pair in
// service again, not a failure to go on remembering: the second outage was not said.
func TestAnOutageIsReportedAgainWhenTheFileComesBackUnchanged(t *testing.T) {
	var logs lockedBuilder
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	ca := newTestCA(t)
	kp := newKeyPair(t, ca, 10)
	r, _ := newTestReloader(t, kp)
	loaded, err := statPair(kp.certFile, kp.keyFile)
	require.NoError(t, err)
	content, err := os.ReadFile(kp.certFile)
	require.NoError(t, err)

	require.NoError(t, os.Remove(kp.certFile))
	_, _, failed := r.reloadIfChanged(loaded, pairStamp{})
	assert.Equal(t, unstatablePair, failed)

	require.NoError(t, os.WriteFile(kp.certFile, content, 0o600))
	require.NoError(t, os.Chtimes(kp.certFile, loaded.certMod, loaded.certMod))
	_, _, failed = r.reloadIfChanged(loaded, failed)
	assert.Equal(t, pairStamp{}, failed, "it is back, and nothing is failing")

	require.NoError(t, os.Remove(kp.certFile))
	_, _, _ = r.reloadIfChanged(loaded, failed)
	assert.Equal(t, 2, strings.Count(logs.String(), "cannot look at"), "%q", logs.String())
}

func TestAClientCAOutageIsReportedAgainWhenTheFileComesBackUnchanged(t *testing.T) {
	var logs lockedBuilder
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	path := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(path, []byte("pem"), 0o600))
	r := &caReloader{path: path}
	loaded, err := statCA(path)
	require.NoError(t, err)

	require.NoError(t, os.Remove(path))
	_, _, failed := r.reloadIfChanged(loaded, caStamp{})
	require.Equal(t, unstatableCA, failed)

	require.NoError(t, os.WriteFile(path, []byte("pem"), 0o600))
	require.NoError(t, os.Chtimes(path, loaded.mod, loaded.mod))
	_, _, failed = r.reloadIfChanged(loaded, failed)
	assert.Equal(t, caStamp{}, failed)

	require.NoError(t, os.Remove(path))
	_, _, _ = r.reloadIfChanged(loaded, failed)
	assert.Equal(t, 2, strings.Count(logs.String(), "TLS client CA: cannot look at"), "%q", logs.String())
}

// --- an established connection is looked at again when the client CA changes ---

// A client CA that was retired stopped being trusted for new connections at once, but a connection that
// had been made under it went on working until it closed, for hours or days.
func TestAnEstablishedConnectionWhoseClientCAWasRetiredIsClosedAndOthersAreNot(t *testing.T) {
	oldCA, newCA := newTestCA(t), newTestCA(t)
	kp := newKeyPair(t, oldCA, 10)
	caFile := writeTempFile(t, t.TempDir(), "ca.pem", oldCA.certPEM)
	mod := time.Now().Add(-time.Hour)
	require.NoError(t, os.Chtimes(caFile, mod, mod))

	registry := newClientRegistry()
	base := &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.RequireAndVerifyClientCert}
	cert, err := tls.LoadX509KeyPair(kp.certFile, kp.keyFile)
	require.NoError(t, err)
	base.Certificates = []tls.Certificate{cert}
	r, err := newCAReloader(caFile, base)
	require.NoError(t, err)
	clock := time.Unix(5000, 0)
	r.now = func() time.Time { return clock }
	r.checked = clock
	r.onChange = func(pool *x509.CertPool) { registry.closeUnverified(pool) }
	conf := base.Clone()
	conf.ClientCAs = r.current().ClientCAs
	conf.GetConfigForClient = r.GetConfigForClient

	rawLis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	lis := tls.NewListener(rawLis, conf)
	cmdChan := make(chan CkvCommand)
	go func() {
		for cmd := range cmdChan {
			cmd.Resp <- okReply
		}
	}()
	go serveCacheStore("TLS", lis, cmdChan, "", nil, registry, 5*time.Second, func() {}, nil)
	t.Cleanup(func() { _ = lis.Close() })

	roots := x509.NewCertPool()
	roots.AddCert(oldCA.cert)
	clientOf := func(ca *testCA, serial int64) tls.Certificate {
		certPEM, keyPEM := ca.issueLeaf(t, serial, x509.ExtKeyUsageClientAuth)
		c, err := tls.X509KeyPair(certPEM, keyPEM)
		require.NoError(t, err)
		return c
	}
	connect := func(c tls.Certificate) *tls.Conn {
		conn, err := tls.Dial("tcp", rawLis.Addr().String(), &tls.Config{RootCAs: roots, ServerName: "127.0.0.1", Certificates: []tls.Certificate{c}})
		require.NoError(t, err)
		t.Cleanup(func() { _ = conn.Close() })
		return conn
	}
	ping := func(conn *tls.Conn) bool {
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := conn.Write([]byte("PING\r\n")); err != nil {
			return false
		}
		buf := make([]byte, 16)
		n, err := conn.Read(buf)
		return err == nil && n > 0 && buf[0] == '+'
	}

	oldClient := connect(clientOf(oldCA, 20))
	require.True(t, ping(oldClient), "trusted to begin with, and established")

	// The file now trusts the other CA only; the next handshake reads it.
	require.NoError(t, os.WriteFile(caFile, newCA.certPEM, 0o600))
	later := mod.Add(time.Minute)
	require.NoError(t, os.Chtimes(caFile, later, later))
	clock = clock.Add(certReloaderCheckEvery + time.Second)
	newClient := connect(clientOf(newCA, 21)) // this handshake finds the new pool

	require.Eventually(t, func() bool { return !ping(oldClient) }, 5*time.Second, 50*time.Millisecond,
		"the connection made under the retired CA is closed, without a new handshake of its own")
	assert.True(t, ping(newClient), "the one the new CA signed is not")
}

// What closeUnverified does with a pool, directly: a certificate that still verifies stays, one that does not
// goes, and a connection with no client certificate is left alone.
func TestCloseUnverifiedClosesOnlyWhatTheNewPoolDoesNotTrust(t *testing.T) {
	trusted, other := newTestCA(t), newTestCA(t)
	kp := newKeyPair(t, trusted, 10)
	srvCert, err := tls.LoadX509KeyPair(kp.certFile, kp.keyFile)
	require.NoError(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(trusted.cert)
	serverConf := &tls.Config{Certificates: []tls.Certificate{srvCert}, ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: roots, MinVersion: tls.VersionTLS12}
	rawLis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	lis := tls.NewListener(rawLis, serverConf)
	t.Cleanup(func() { _ = lis.Close() })

	registry := newClientRegistry()
	accepted := make(chan net.Conn, 4)
	go func() {
		for {
			c, err := lis.Accept()
			if err != nil {
				return
			}
			_ = c.(*tls.Conn).Handshake()
			e := registry.register(c.RemoteAddr().String(), c.LocalAddr().String())
			registry.setConn(e.id, c)
			accepted <- c
		}
	}()
	dial := func(c *tls.Certificate) *tls.Conn {
		cfg := &tls.Config{RootCAs: roots, ServerName: "127.0.0.1"}
		if c != nil {
			cfg.Certificates = []tls.Certificate{*c}
		}
		conn, err := tls.Dial("tcp", rawLis.Addr().String(), cfg)
		require.NoError(t, err)
		t.Cleanup(func() { _ = conn.Close() })
		return conn
	}
	certPEM, keyPEM := trusted.issueLeaf(t, 30, x509.ExtKeyUsageClientAuth)
	leaf, err := tls.X509KeyPair(certPEM, keyPEM)
	require.NoError(t, err)
	withCert, without := dial(&leaf), dial(nil)
	<-accepted
	<-accepted

	assert.Equal(t, 0, registry.closeUnverified(roots), "a pool that still trusts it closes nothing")
	otherPool := x509.NewCertPool()
	otherPool.AddCert(other.cert)
	assert.Equal(t, 1, registry.closeUnverified(otherPool), "the one with a certificate the pool does not trust")

	_ = withCert.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, err = withCert.Read(make([]byte, 1))
	assert.Error(t, err, "is closed")
	_ = without.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	_, err = without.Read(make([]byte, 1))
	var ne net.Error
	assert.True(t, errors.As(err, &ne) && ne.Timeout(), "and the one with no certificate is still open (nothing to read, not closed): %v", err)
}
