package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"os"

	kryptonkvv1 "github.com/fluxodesign/krypton-v/gen/kryptonkv/v1"
	"github.com/fluxodesign/krypton-v/internal/filecheck"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
)

// grpcPasswordMetadataKey and grpcUsernameMetadataKey must match
// cmd/kryptonkv-server's constants of the same names — the metadata keys a
// --requirepass- or --acl-file-gated kryptonkv-server checks on every RPC.
// grpcUsernameMetadataKey is only meaningful in ACL mode; a server using
// plain --requirepass ignores it if sent.
const (
	grpcPasswordMetadataKey = "x-kryptonkv-password"
	grpcUsernameMetadataKey = "x-kryptonkv-username"
)

// dialOptions carries the CLI's --tls-*/--username/--password global flags
// through to dial. Zero value (tls false, username/password/everything else
// empty) reproduces the old plaintext/unauthenticated behavior exactly.
type dialOptions struct {
	tls        bool
	caFile     string
	certFile   string
	keyFile    string
	serverName string
	skipVerify bool
	username   string
	password   string
	// maxRecvBytes is the largest response message the client accepts; 0 keeps
	// grpc-go's 4 MiB default.
	maxRecvBytes int
}

// callCreds attaches --username/--password as per-RPC metadata, the
// gRPC-side equivalent of RESP's AUTH. RequireTransportSecurity is
// deliberately false: requiring --tls whenever --password is set would be
// stricter than the posture already accepted for RESP AUTH, which travels
// in plaintext unless a TLS listener is used — matching that existing,
// already-reviewed tradeoff is more consistent than inventing a stricter
// rule for only one of the two surfaces (see docs/BOOKLET.md §3.7). The CLI
// warns instead when a password is about to cross the network unencrypted.
type callCreds struct {
	username, password string
}

func (c callCreds) GetRequestMetadata(context.Context, ...string) (map[string]string, error) {
	md := map[string]string{grpcPasswordMetadataKey: c.password}
	if c.username != "" {
		md[grpcUsernameMetadataKey] = c.username
	}
	return md, nil
}

func (callCreds) RequireTransportSecurity() bool { return false }

// credentials turns o into the grpc transport credentials dial should use:
// plaintext when TLS isn't requested, otherwise a TLS config using the
// system roots unless --tls-ca-file overrides them, and a client certificate
// when --tls-cert-file/--tls-key-file are set (the client side of a server's
// --tls-auth-clients=yes).
func (o dialOptions) credentials() (credentials.TransportCredentials, error) {
	if !o.tls {
		return insecure.NewCredentials(), nil
	}

	conf := &tls.Config{
		ServerName:         o.serverName,
		InsecureSkipVerify: o.skipVerify,
	}

	if o.caFile != "" {
		pemBytes, err := os.ReadFile(o.caFile)
		if err != nil {
			return nil, fmt.Errorf("reading --tls-ca-file %s: %w", o.caFile, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("--tls-ca-file %s contains no parseable PEM certificate", o.caFile)
		}
		conf.RootCAs = pool
	}

	if (o.certFile == "") != (o.keyFile == "") {
		return nil, fmt.Errorf("--tls-cert-file and --tls-key-file must be set together")
	}
	if o.certFile != "" {
		// The sentinel and the server warn about a key file others can read; the CLI
		// accepted one in silence.
		filecheck.Warn("--tls-key-file", o.keyFile)
		cert, err := tls.LoadX509KeyPair(o.certFile, o.keyFile)
		if err != nil {
			return nil, fmt.Errorf("loading TLS key pair: %w", err)
		}
		conf.Certificates = []tls.Certificate{cert}
	}

	return credentials.NewTLS(conf), nil
}

// dial prepares a connection to kryptonkv-server, plaintext and unauthenticated
// unless opts requests TLS. The connection is lazy: the first RPC is what
// actually reaches the network, so a wrong address surfaces as an Unavailable
// status from that RPC rather than an error here.
func dial(addr string, opts dialOptions) (kryptonkvv1.KryptonKVClient, io.Closer, error) {
	creds, err := opts.credentials()
	if err != nil {
		return nil, nil, err
	}
	dialOpts := []grpc.DialOption{grpc.WithTransportCredentials(creds)}
	if opts.password != "" || opts.username != "" {
		dialOpts = append(dialOpts, grpc.WithPerRPCCredentials(callCreds{username: opts.username, password: opts.password}))
	}
	if opts.maxRecvBytes > 0 {
		dialOpts = append(dialOpts, grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(opts.maxRecvBytes)))
	}
	conn, err := grpc.NewClient(addr, dialOpts...)
	if err != nil {
		return nil, nil, err
	}
	return kryptonkvv1.NewKryptonKVClient(conn), conn, nil
}
