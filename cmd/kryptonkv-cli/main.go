package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	kryptonkvv1 "github.com/fluxodesign/krypton-v/gen/kryptonkv/v1"
	"github.com/fluxodesign/krypton-v/internal/filecheck"
	"github.com/fluxodesign/krypton-v/internal/version"
	"google.golang.org/grpc/status"
)

const (
	defaultAddr    = "localhost:50051"
	addrEnvVar     = "KRYPTONKV_ADDR"
	passwordEnvVar = "KRYPTONKV_PASSWORD"
	usernameEnvVar = "KRYPTONKV_USERNAME"
)

// Exit codes: anything the user can fix by re-reading the usage text exits with
// exitUsage, everything else (RPC failures, unreadable files) with exitErr.
const (
	exitOK    = 0
	exitErr   = 1
	exitUsage = 2
)

// env carries everything a subcommand needs: a connected client, where to write
// output, and the global output/timeout settings.
type env struct {
	client  kryptonkvv1.KryptonKVClient
	out     io.Writer
	jsonOut bool
	timeout time.Duration
	// tty is true when out is a person's terminal, where server-supplied
	// values are escaped before printing (see escapeText).
	tty bool
}

// ctx returns the context for a single RPC. For the streaming commands this
// bounds the whole stream, not each message, so `all` on a large database may
// need a longer --timeout.
func (e *env) ctx() (context.Context, context.CancelFunc) {
	if e.timeout <= 0 {
		return context.WithCancel(context.Background()) // --timeout 0: no limit
	}
	return context.WithTimeout(context.Background(), e.timeout)
}

// command is one entry in the subcommand dispatch table.
type command struct {
	name    string
	usage   string
	summary string
	run     func(e *env, args []string) error
}

var commands = []command{
	{"db", "db create [--secure] <name> | db list", "create or list databases", cmdDb},
	{"put", "put (<db> <key> <value> | --value-file <file|-> <db> <key>)", "insert a new entry", cmdPut},
	{"update", "update (<db> <key> <value> | --value-file <file|-> <db> <key>)", "overwrite an existing entry", cmdUpdate},
	{"rm", "rm <db> <key>", "remove an entry", cmdRemove},
	{"batch-insert", "batch-insert --file entries.json <db>", "insert many entries in one call", cmdBatchInsert},
	{"get", "get [--raw | --escape] <db> <key>", "read a single entry", cmdGet},
	{"all", "all <db>", "stream every entry in a database", cmdAll},
	{"config", "config get | config set <json-file>", "read or patch the server configuration", cmdConfig},
	{"metrics", "metrics", "print the server's metrics snapshot", cmdMetrics},
	{"ping", "ping", "check that the server answers", cmdPing},
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// The CLI's response size limit. grpc-go's own 4 MiB default is below what the
// server will accept on a write, so a value the CLI stored could not be read
// back. 64 MiB covers any value a server at its default
// limits holds; the ceiling is the server's own largest --grpc-max-recv-size.
const (
	defaultMaxRecvMB = 64
	maxMaxRecvMB     = 1024
)

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("kryptonkv-cli", flag.ContinueOnError)
	// The flag package prints an argument it cannot parse as it was typed ("flag provided but
	// not defined: -<what was typed>"), which may be an escape sequence.
	fs.SetOutput(escapingWriter{stderr})
	addr := fs.String("addr", envOr(addrEnvVar, defaultAddr), "address of kryptonkv-server")
	jsonOut := fs.Bool("json", false, "emit machine-readable JSON instead of plain text")
	timeout := fs.Duration("timeout", 30*time.Second, "timeout for a single RPC; 0 means no timeout")
	// These default to "" and read their env vars after parsing: a flag's
	// default is printed by -h, which would otherwise echo the password from
	// the environment onto the screen.
	password := fs.String("password", "", "password for kryptonkv-server, if it was started with --requirepass or --acl-file; prefer the environment variable, since a flag value is visible in ps (env "+passwordEnvVar+")")
	username := fs.String("username", "", "username for kryptonkv-server, if it was started with --acl-file (env "+usernameEnvVar+")")
	maxRecvMB := fs.Int("max-recv-size-mb", defaultMaxRecvMB, "largest response message to accept, in MiB; the server takes writes up to its --grpc-max-recv-size (up to 1 GiB), so raise this to read back a value that large")
	tlsFlag := fs.Bool("tls", false, "connect to kryptonkv-server over TLS")
	tlsCAFile := fs.String("tls-ca-file", "", "PEM CA bundle to verify the server's certificate; system roots are used if empty")
	tlsCertFile := fs.String("tls-cert-file", "", "PEM client certificate, for servers with --tls-auth-clients set")
	tlsKeyFile := fs.String("tls-key-file", "", "PEM client private key, paired with --tls-cert-file")
	tlsServerName := fs.String("tls-server-name", "", "override the server name used for TLS certificate verification")
	showVersion := fs.Bool("version", false, "print the version and exit")
	tlsSkipVerify := fs.Bool("tls-skip-verify", false, "skip TLS certificate verification (insecure, for testing only)")
	fs.Usage = func() { printUsage(stderr, fs) }

	if err := fs.Parse(args); err != nil {
		// flag has already written the error and the usage text to stderr.
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	filecheck.WarnCredentialFlags(fs, map[string]string{"password": passwordEnvVar})

	if *showVersion {
		_, _ = fmt.Fprintln(stdout, version.String("kryptonkv-cli"))
		return exitOK
	}
	if *maxRecvMB < 1 || *maxRecvMB > maxMaxRecvMB {
		_, _ = fmt.Fprintf(stderr, "--max-recv-size-mb must be between 1 and %d, got %d\n", maxMaxRecvMB, *maxRecvMB)
		return exitUsage
	}
	if *timeout < 0 {
		_, _ = fmt.Fprintf(stderr, "--timeout must not be negative, got %s (use 0 for no timeout)\n", *timeout)
		return exitUsage
	}

	if *password == "" {
		secret, err := secretFromEnv(passwordEnvVar) // the variable, else KRYPTONKV_PASSWORD_FILE
		if err != nil {
			_, _ = fmt.Fprintln(stderr, "kryptonkv-cli:", err)
			return exitErr
		}
		*password = secret
	}
	if *username == "" {
		*username = os.Getenv(usernameEnvVar)
	}

	// Passing any --tls-* flag implies --tls, so e.g. a --tls-ca-file can't be
	// silently ignored because --tls itself was left unset.
	useTLS := *tlsFlag || *tlsCAFile != "" || *tlsCertFile != "" || *tlsKeyFile != "" || *tlsServerName != "" || *tlsSkipVerify

	rest := fs.Args()
	if len(rest) == 0 {
		printUsage(stderr, fs)
		return exitUsage
	}

	cmd := lookup(rest[0])
	if cmd == nil {
		_, _ = fmt.Fprintf(stderr, "unknown command %q\n\n", rest[0])
		printUsage(stderr, fs)
		return exitUsage
	}

	if *password != "" && !useTLS && !isLoopbackAddr(*addr) {
		_, _ = fmt.Fprintf(stderr, "warning: sending credentials to %s over an unencrypted connection; anyone on the network path can read them (use --tls)\n", escapeText(*addr, ""))
	}
	if *tlsSkipVerify {
		_, _ = fmt.Fprintln(stderr, "warning: --tls-skip-verify is set; the server's identity is not being checked")
	}

	client, closer, err := dial(*addr, dialOptions{
		tls:        useTLS,
		caFile:     *tlsCAFile,
		certFile:   *tlsCertFile,
		keyFile:    *tlsKeyFile,
		serverName: *tlsServerName,
		skipVerify: *tlsSkipVerify,
		username:   *username,
		password:   *password,

		maxRecvBytes: *maxRecvMB << 20,
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "cannot reach %s: %s\n", escapeText(*addr, ""), escapeText(err.Error(), ""))
		return exitErr
	}
	defer func() { _ = closer.Close() }()

	e := &env{client: client, out: stdout, jsonOut: *jsonOut, timeout: *timeout, tty: isTerminal(stdout)}
	if err := cmd.run(e, rest[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			_, _ = fmt.Fprintf(stderr, "usage: kryptonkv-cli [global flags] %s\n", cmd.usage)
			return exitOK
		}
		if ue, ok := errors.AsType[usageError](err); ok {
			// What the user typed can be in the message (an unknown flag, a bad value).
			if msg := ue.Error(); msg != "" {
				_, _ = fmt.Fprintln(stderr, escapeText(msg, ""))
			}
			_, _ = fmt.Fprintf(stderr, "usage: kryptonkv-cli [global flags] %s\n", cmd.usage)
			return exitUsage
		}
		// The message may be text the server chose.
		_, _ = fmt.Fprintln(stderr, escapeText(formatRPCError(err).Error(), ""))
		return exitErr
	}
	return exitOK
}

func lookup(name string) *command {
	for i := range commands {
		if commands[i].name == name {
			return &commands[i]
		}
	}
	return nil
}

func printUsage(w io.Writer, fs *flag.FlagSet) {
	_, _ = fmt.Fprintln(w, "usage: kryptonkv-cli [global flags] <command> [arguments]")
	_, _ = fmt.Fprintln(w, "\ncommands:")
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	for _, c := range commands {
		_, _ = fmt.Fprintf(tw, "  %s\t%s\n", c.usage, c.summary)
	}
	_ = tw.Flush()
	_, _ = fmt.Fprintln(w, "\nA command's own flags go before its arguments; everything after the first")
	_, _ = fmt.Fprintln(w, "argument is taken literally, so a value that starts with \"-\" is safe there.")
	_, _ = fmt.Fprintln(w, "Put \"--\" before a first argument that starts with \"-\".")
	_, _ = fmt.Fprintln(w, "\nglobal flags:")
	fs.PrintDefaults()
}

// isLoopbackAddr reports whether addr (host or host:port) names this machine,
// where an unencrypted connection does not cross a network.
func isLoopbackAddr(addr string) bool {
	host := addr
	if h, _, err := net.SplitHostPort(addr); err == nil {
		host = h
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// usageError marks a failure the user can fix by re-reading the usage text.
type usageError struct{ err error }

func (u usageError) Error() string { return u.err.Error() }
func (u usageError) Unwrap() error { return u.err }

func usagef(format string, args ...any) error {
	return usageError{fmt.Errorf(format, args...)}
}

// flagError turns a subcommand FlagSet failure into a usage error, leaving
// -h/--help alone so the caller can print usage and exit successfully.
func flagError(err error) error {
	if errors.Is(err, flag.ErrHelp) {
		return err
	}
	return usageError{err}
}

// parseFlags parses a subcommand's flags, which must come before its
// positional arguments: parsing stops at the first one, and everything after it
// is positional even if it starts with "-". Otherwise a
// value like "--value-file=/etc/passwd" passed to put by a script would be read
// as the flag, not stored as text. "--" ends the flags explicitly, for a first
// positional that starts with "-".
func parseFlags(fs *flag.FlagSet, args []string) ([]string, error) {
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	return fs.Args(), nil
}

// formatRPCError renders a gRPC status as "Code: message", dropping the
// "rpc error: code = ..." prefix the status package produces by default.
func formatRPCError(err error) error {
	if st, ok := status.FromError(err); ok {
		return fmt.Errorf("%s: %s", st.Code(), st.Message())
	}
	return err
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
	// As the servers do for their own credential files: a password file anyone can
	// read is worth a line.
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
