package grpcserver

import (
	"context"
	"errors"
	"io/fs"
	"log"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/dgraph-io/badger/v4"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/fluxodesign/krypton-v/kryptonkv"
)

// The kryptonkv library returns most of its failures as plain strings built from
// unexported constants, so there is nothing to match on with errors.Is. These
// are the substrings of those messages that carry a code more useful than
// Internal. Brittle by construction — see the plan's "Decisions" section; the
// typed errors above them are matched properly and take precedence.
const (
	msgShuttingDown = "shutting down"
	msgRotatingKey  = "rotating key"
	msgAlreadyExist = "already exists"
	msgInactiveDb   = "inactive db"
	msgKeyMismatch  = "encryption key mismatch"
)

// internalMessage is what a client sees for a failure that is not one of the
// recognised kinds. The real error goes to the server log instead: it can
// contain anything the library or the filesystem put in it.
const internalMessage = "internal error"

// pathBody is what may follow the first character of a path: anything but
// white space and the characters that end a path inside an error message
// (quotes, a comma, semicolon or bracket). A colon belongs to it unless it is
// the one that introduces the next part of a wrapped error ("open /x: no such
// file"), so /data/a:b/c stays whole.
const pathBody = `(?:[^\s'":,;()]|:[^\s'":,;()])*`

// pathLike matches the filesystem paths that library and OS errors embed:
// absolute and ./ ../ ~/ prefixed ones, UNC paths, Windows drive paths (spaces
// allowed inside the directories) and bare names of the files the store keeps.
// The first group is what stood before the path and is kept: a path starts at
// a boundary, so "and/or" and "2026/10/10" are not mistaken for one.
//
// This is a safety net, not the mechanism. What it cannot know — a space in the
// last component of an unknown path, a relative path with no leading "./" — is
// covered by redactKnownRoots, which replaces the paths the server was
// configured with.
var pathLike = regexp.MustCompile(
	`(^|[^\w./~\\-])(?:` +
		`\\\\` + pathBody + // \\host\share\x
		`|[A-Za-z]:\\(?:[^'":,;()\\\n]+\\)*[^\s'":,;()\\]*` + // C:\Program Files\x
		`|(?:~|\.{1,2})?/` + pathBody + // /abs  ./rel  ../up  ~/home
		`|[\w.-]+\.(?:db|vlog|sst|pem|key|lock|state|json|tmp)\b` + // lock.db
		`)`)

// redactKnownRoots replaces, wherever they occur in s, the directories this
// server was configured with (and the same as absolute paths), together with
// whatever path hangs below them. Unlike the pattern above this is exact: it
// needs no guess about where a path with a space ends, nor whether "store/db" is
// a path or two words.
func redactKnownRoots(s string) string {
	for _, root := range knownRoots() {
		below := `(?:[/\\]` + pathBody + `)`
		if strings.ContainsAny(root, `/\\`) {
			below += "?"
		} // else a one-word relative root ("store") counts only with something below it
		re := regexp.MustCompile(`(^|[^\w.-])` + regexp.QuoteMeta(root) + below)
		s = re.ReplaceAllString(s, "${1}<path>")
	}
	return s
}

// knownRoots returns the store and key directories as configured and as
// absolute paths, longest first so a root inside another is replaced whole.
func knownRoots() []string {
	var roots []string
	add := func(p string) {
		p = strings.TrimRight(p, `/\`)
		if len(p) < 2 { // "", "/", "."
			return
		}
		for _, have := range roots {
			if have == p {
				return
			}
		}
		roots = append(roots, p)
	}
	for _, p := range []string{kryptonkv.StorePath, kryptonkv.KeyPath} {
		add(p)
		if abs, err := filepath.Abs(p); err == nil && p != "" {
			add(abs)
		}
	}
	sort.Slice(roots, func(i, j int) bool { return len(roots[i]) > len(roots[j]) })
	return roots
}

// safeText returns err's text with filesystem paths removed. A *fs.PathError is
// reduced to its operation and cause first (so "open /var/lib/x/db: no such
// file or directory" becomes "open: no such file or directory"), then the
// configured directories and anything else path-shaped left in the text — a
// wrapper's own message, a relative path — is replaced with "<path>".
func safeText(err error) string {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Op + ": " + pe.Err.Error()
	}
	return pathLike.ReplaceAllString(redactKnownRoots(err.Error()), "${1}<path>")
}

// SafeText is safeText for the other listeners of the server: text that a client who may not see the server's
// directories can be shown (review round 15, R15-3).
func SafeText(err error) string { return safeText(err) }

// toStatus converts a kryptonkv (or badger) error into a gRPC status error.
// It returns nil for a nil error and passes through errors that already carry
// a status, so handlers can mix their own status.Error calls with library
// errors and funnel everything through one call.
func toStatus(err error) error {
	if err == nil {
		return nil
	}
	if _, ok := status.FromError(err); ok {
		return err
	}

	var validation *kryptonkv.ValidationError
	if errors.As(err, &validation) {
		return status.Error(codes.InvalidArgument, safeText(err))
	}

	var metaKeyNotFound *kryptonkv.EMetaKeyNotFound
	if errors.As(err, &metaKeyNotFound) {
		return status.Error(codes.NotFound, safeText(err))
	}

	switch {
	case errors.Is(err, badger.ErrKeyNotFound), errors.Is(err, fs.ErrNotExist):
		return status.Error(codes.NotFound, safeText(err))
	case errors.Is(err, badger.ErrEmptyKey), errors.Is(err, badger.ErrInvalidKey),
		errors.Is(err, badger.ErrBannedKey):
		return status.Error(codes.InvalidArgument, safeText(err))
	case errors.Is(err, badger.ErrConflict):
		return status.Error(codes.Aborted, safeText(err))
	case errors.Is(err, kryptonkv.ErrTooManyDatabases):
		return status.Error(codes.ResourceExhausted, safeText(err))
	case errors.Is(err, badger.ErrTxnTooBig):
		return status.Error(codes.ResourceExhausted, safeText(err))
	case errors.Is(err, badger.ErrDBClosed), errors.Is(err, badger.ErrBlockedWrites):
		return status.Error(codes.Unavailable, safeText(err))
	case errors.Is(err, context.DeadlineExceeded):
		return status.Error(codes.DeadlineExceeded, safeText(err))
	case errors.Is(err, context.Canceled):
		return status.Error(codes.Canceled, safeText(err))
	case errors.Is(err, fs.ErrPermission):
		return status.Error(codes.PermissionDenied, safeText(err))
	}

	// Substring fallbacks for the library's plain-string errors.
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, msgShuttingDown), strings.Contains(msg, msgRotatingKey):
		return status.Error(codes.Unavailable, safeText(err))
	case strings.Contains(msg, msgAlreadyExist):
		return status.Error(codes.AlreadyExists, safeText(err))
	case strings.Contains(msg, msgInactiveDb):
		return status.Error(codes.FailedPrecondition, safeText(err))
	case strings.Contains(msg, msgKeyMismatch):
		return status.Error(codes.FailedPrecondition, safeText(err))
	}

	return internalStatus(err)
}

// internalStatus logs err in full and answers with a generic Internal status.
func internalStatus(err error) error {
	log.Printf("grpc: internal error: %v", err)
	return status.Error(codes.Internal, internalMessage)
}
