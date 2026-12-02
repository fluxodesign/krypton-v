package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
)

// tlsOptions mirrors cmd/kryptonkv-server/tls.go's type of the same name —
// duplicated rather than imported (that file is package-main-private to a
// different binary, and not factored into any shared package in this
// repo), matching this codebase's existing precedent of small
// self-contained duplication over cross-binary sharing. Only the fields
// this binary's single gRPC listener actually needs are kept —
// isLoopbackListenAddr/completeTLSHandshake (kryptonkv-server's manual
// tls.NewListener path) have no equivalent here, since grpc.Creds handles
// the TLS handshake internally.
type tlsOptions struct {
	certFile    string
	keyFile     string
	caFile      string
	authClients string // "no" (default), "optional", or "yes"
	minVersion  string // "1.2" (default) or "1.3"
}

func (o tlsOptions) configured() bool {
	return o.certFile != "" || o.keyFile != ""
}

// checkNotIgnored refuses TLS options given without the certificate that turns TLS
// on. --tls-auth-clients=yes with a --tls-ca-file and no --tls-cert-file started a
// plaintext listener that believed it demanded client certificates, with no word
// of it: the options are only read once there is a certificate.
func (o tlsOptions) checkNotIgnored() error {
	if o.configured() {
		return nil
	}
	if o.caFile != "" {
		return fmt.Errorf("--tls-ca-file is set but --tls-cert-file and --tls-key-file are not: TLS is off, so the CA would be ignored")
	}
	if o.authClients != "" && o.authClients != "no" {
		return fmt.Errorf("--tls-auth-clients=%s is set but --tls-cert-file and --tls-key-file are not: TLS is off, so client certificates would not be asked for", o.authClients)
	}
	return nil
}

func (o tlsOptions) build() (*tls.Config, error) {
	if (o.certFile == "") != (o.keyFile == "") {
		return nil, fmt.Errorf("--tls-cert-file and --tls-key-file must be set together")
	}
	if o.certFile == "" {
		return nil, fmt.Errorf("--tls-cert-file and --tls-key-file are required")
	}

	cert, err := tls.LoadX509KeyPair(o.certFile, o.keyFile)
	if err != nil {
		return nil, fmt.Errorf("loading TLS key pair: %w", err)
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
		Certificates: []tls.Certificate{cert},
		MinVersion:   minVersion,
		ClientAuth:   clientAuth,
	}

	if clientAuth == tls.VerifyClientCertIfGiven || clientAuth == tls.RequireAndVerifyClientCert {
		if o.caFile == "" {
			return nil, fmt.Errorf("--tls-auth-clients=%s requires --tls-ca-file", o.authClients)
		}
		pool, err := loadCACertPool(o.caFile)
		if err != nil {
			return nil, err
		}
		conf.ClientCAs = pool
	}

	return conf, nil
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

// clientConfig is the TLS configuration for this sentinel's outbound dials to
// its peers, used whenever its own --listen serves TLS: a fleet is symmetric,
// so a sentinel that insists on TLS inbound has to speak it outbound too, or
// no peer could ever reach it back (and vice versa). Peers' certificates are
// verified against --tls-ca-file when given, the system roots otherwise, and
// this sentinel presents its own certificate, which is what a peer running
// --tls-auth-clients=yes asks for.
func (o tlsOptions) clientConfig() (*tls.Config, error) {
	if !o.configured() {
		return nil, fmt.Errorf("TLS is not configured")
	}
	cert, err := tls.LoadX509KeyPair(o.certFile, o.keyFile)
	if err != nil {
		return nil, fmt.Errorf("loading TLS key pair: %w", err)
	}
	minVersion := uint16(tls.VersionTLS12)
	if o.minVersion == "1.3" {
		minVersion = tls.VersionTLS13
	}
	conf := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: minVersion}
	if o.caFile != "" {
		pool, err := loadCACertPool(o.caFile)
		if err != nil {
			return nil, err
		}
		conf.RootCAs = pool
	}
	return conf, nil
}

// monitorTLSOptions configures the sentinel's TLS connections to the nodes it
// monitors, independent of whether its own --listen serves TLS.
type monitorTLSOptions struct {
	enabled    bool
	caFile     string
	serverName string
	certFile   string
	keyFile    string
}

// configured reports whether any --monitor-tls* flag was given; as with the
// CLI, naming a CA or certificate implies TLS rather than being silently
// ignored.
func (o monitorTLSOptions) configured() bool {
	return o.enabled || o.caFile != "" || o.serverName != "" || o.certFile != "" || o.keyFile != ""
}

// build returns the client config for dialling monitored nodes, or nil when
// TLS is not requested. Nodes' certificates are always verified: against
// --monitor-tls-ca-file when given, the system roots otherwise. A client
// certificate (for nodes running --tls-auth-clients) is presented when
// --monitor-tls-cert-file/--monitor-tls-key-file are set.
func (o monitorTLSOptions) build() (*tls.Config, error) {
	if !o.configured() {
		return nil, nil
	}
	conf := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: o.serverName}
	if o.caFile != "" {
		pool, err := loadCACertPool(o.caFile)
		if err != nil {
			return nil, fmt.Errorf("--monitor-tls-ca-file: %w", err)
		}
		conf.RootCAs = pool
	}
	if (o.certFile == "") != (o.keyFile == "") {
		return nil, fmt.Errorf("--monitor-tls-cert-file and --monitor-tls-key-file must be set together")
	}
	if o.certFile != "" {
		cert, err := tls.LoadX509KeyPair(o.certFile, o.keyFile)
		if err != nil {
			return nil, fmt.Errorf("loading --monitor-tls client key pair: %w", err)
		}
		conf.Certificates = []tls.Certificate{cert}
	}
	return conf, nil
}
