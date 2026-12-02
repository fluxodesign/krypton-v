package grpcserver

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"testing"

	"github.com/dgraph-io/badger/v4"
	"github.com/stretchr/testify/assert"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/fluxodesign/krypton-v/kryptonkv"
)

func TestToStatus(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want codes.Code
	}{
		{"validation error", &kryptonkv.ValidationError{Field: "StorePath", Code: 5001, Message: "bad"}, codes.InvalidArgument},
		{
			"wrapped validation error",
			fmt.Errorf("startup: %w", &kryptonkv.ValidationError{Field: "KeyPath", Code: 5002, Message: "bad"}),
			codes.InvalidArgument,
		},
		{
			"meta key not found",
			&kryptonkv.EMetaKeyNotFound{Code: 8404, Message: "meta key not found", Wrapped: badger.ErrKeyNotFound},
			codes.NotFound,
		},
		{"badger key not found", badger.ErrKeyNotFound, codes.NotFound},
		{"missing file", fmt.Errorf("stat store/db: %w", fs.ErrNotExist), codes.NotFound},
		{"empty key", badger.ErrEmptyKey, codes.InvalidArgument},
		{"reserved key prefix", badger.ErrInvalidKey, codes.InvalidArgument},
		{"txn conflict", badger.ErrConflict, codes.Aborted},
		{"txn too big", badger.ErrTxnTooBig, codes.ResourceExhausted},
		{"too many databases", fmt.Errorf("%w: 3 databases exist (limit 3, MAX_DATABASES)", kryptonkv.ErrTooManyDatabases), codes.ResourceExhausted},
		{"db closed", badger.ErrDBClosed, codes.Unavailable},
		{"deadline exceeded", context.DeadlineExceeded, codes.DeadlineExceeded},
		{"canceled", context.Canceled, codes.Canceled},
		{"permission denied", fmt.Errorf("open store: %w", fs.ErrPermission), codes.PermissionDenied},

		// The library's plain-string errors, quoted verbatim from kryptonkv.
		{"shutting down", errors.New("system is shutting down - operation rejected"), codes.Unavailable},
		{"rotating key", errors.New("maintenance: rotating key"), codes.Unavailable},
		{"already exists", errors.New("database already exists"), codes.AlreadyExists},
		{"inactive db", errors.New("mydb - error: trying to access inactive db"), codes.FailedPrecondition},
		{"key mismatch", errors.New("encryption key mismatch for already open database"), codes.FailedPrecondition},

		{"unrecognised", errors.New("something went sideways"), codes.Internal},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := toStatus(tt.err)
			assert.Equal(t, tt.want, status.Code(got))
			// The text passes through unchanged unless it carries a path (see
			// TestToStatusNeverRevealsFilesystemPaths) or is an unrecognised
			// failure, which is replaced wholesale (see TestToStatusHidesUnrecognisedErrors).
			if tt.want != codes.Internal && tt.name != "missing file" {
				assert.Equal(t, tt.err.Error(), status.Convert(got).Message())
			}
		})
	}
}

func TestToStatusNil(t *testing.T) {
	assert.Nil(t, toStatus(nil))
}

func TestToStatusPassesThroughExistingStatus(t *testing.T) {
	original := status.Error(codes.InvalidArgument, "db_name is required")
	assert.Equal(t, original, toStatus(original))
}

// "already exists" must not win over a typed error that says otherwise: the
// substring fallbacks only run once every errors.As/errors.Is check has missed.
func TestToStatusTypedErrorBeatsSubstring(t *testing.T) {
	err := &kryptonkv.ValidationError{Field: "db", Code: 1, Message: "database already exists"}
	assert.Equal(t, codes.InvalidArgument, status.Code(toStatus(err)))
}

func TestToStatusNeverRevealsFilesystemPaths(t *testing.T) {
	withRoots(t, "store", "")
	for name, err := range map[string]error{
		"path error":          &fs.PathError{Op: "open", Path: "/var/lib/kryptonkv/store/orders-AbCd1234AbCd1234/MANIFEST", Err: fs.ErrNotExist},
		"wrapped path error":  fmt.Errorf("opening db: %w", &fs.PathError{Op: "stat", Path: "/srv/secret/store", Err: fs.ErrPermission}),
		"path in a wrapper":   fmt.Errorf("stat /home/ops/store/db: %w", fs.ErrNotExist),
		"relative path":       fmt.Errorf("stat store/db: %w", fs.ErrNotExist),
		"dot-relative path":   fmt.Errorf("stat ./store/db: %w", fs.ErrNotExist),
		"tilde path":          fmt.Errorf("stat ~/store: %w", fs.ErrNotExist),
		"windows path":        fmt.Errorf(`stat C:\data\store: %w`, fs.ErrNotExist),
		"validation w/ path":  &kryptonkv.ValidationError{Field: "StorePath", Code: 1, Message: "cannot write to /mnt/volume/store"},
		"already exists path": errors.New("database at /var/lib/kryptonkv/store/x-1234 already exists"),
	} {
		t.Run(name, func(t *testing.T) {
			msg := status.Convert(toStatus(err)).Message()
			for _, leak := range []string{"/var", "/srv", "/home", "/mnt", "store/db", "~/", `C:\`, "MANIFEST", "secret", "ops"} {
				assert.NotContains(t, msg, leak)
			}
		})
	}

	// The cause survives, so the error is still diagnosable.
	msg := status.Convert(toStatus(&fs.PathError{Op: "open", Path: "/var/lib/x", Err: fs.ErrNotExist})).Message()
	assert.Equal(t, "open: file does not exist", msg)
	assert.Equal(t, codes.AlreadyExists, status.Code(toStatus(errors.New("database at /var/x already exists"))), "classification still sees the original text")
}

func TestToStatusHidesUnrecognisedErrors(t *testing.T) {
	err := toStatus(errors.New("badger: failed reading /var/lib/kryptonkv/store/secret-db/000001.vlog at offset 77"))
	assert.Equal(t, codes.Internal, status.Code(err))
	assert.Equal(t, internalMessage, status.Convert(err).Message(), "a client gets no detail from a failure nobody classified")
}

func TestSafeTextLeavesOrdinaryMessagesAlone(t *testing.T) {
	for _, msg := range []string{
		"database already exists",
		"mydb - error: trying to access inactive db",
		"encryption key mismatch for already open database",
		"key is required",
		"entry 3 has an empty key",
	} {
		assert.Equal(t, msg, safeText(errors.New(msg)))
	}
}

// withRoots sets the directories the server was configured with for one test.
func withRoots(t *testing.T, store, keys string) {
	t.Helper()
	prevStore, prevKeys := kryptonkv.StorePath, kryptonkv.KeyPath
	kryptonkv.StorePath, kryptonkv.KeyPath = store, keys
	t.Cleanup(func() { kryptonkv.StorePath, kryptonkv.KeyPath = prevStore, prevKeys })
}

// The configured directories are replaced exactly, whatever they contain; the
// pattern alone had to guess where "/var/lib/my store" ended and left " store".
func TestSafeTextRedactsTheConfiguredDirectoriesExactly(t *testing.T) {
	withRoots(t, "/var/lib/my store", "/etc/kryptonkv keys")

	for name, in := range map[string]string{
		"space in the root":       "cannot open /var/lib/my store/orders-AbCd/MANIFEST: no such file",
		"the root itself":         "store path /var/lib/my store is not writable",
		"key directory":           "reading /etc/kryptonkv keys/cvc-key.pem failed",
		"quoted":                  `stat "/var/lib/my store/x"`,
		"root with a colon below": "open /var/lib/my store/a:b/c: denied",
	} {
		t.Run(name, func(t *testing.T) {
			out := safeText(errors.New(in))
			for _, leak := range []string{"my store", "lib", "kryptonkv keys", "orders", "AbCd", "MANIFEST", "a:b", "etc"} {
				assert.NotContains(t, out, leak)
			}
			assert.Contains(t, out, "<path>")
		})
	}

	assert.Equal(t, "cannot open <path>: no such file", safeText(errors.New("cannot open /var/lib/my store/x/y: no such file")), "what follows the path is kept")
}

func TestSafeTextRelativeRootNeedsSomethingBelowIt(t *testing.T) {
	withRoots(t, "store", "")
	assert.Equal(t, "failed to store the entry", safeText(errors.New("failed to store the entry")), "the word is not a path")
	assert.NotContains(t, safeText(errors.New("stat store/orders-1234: gone")), "orders")
}

func TestSafeTextShapesTheOldPatternGotWrong(t *testing.T) {
	withRoots(t, "", "")

	// Ordinary text that merely contains a slash is not a path.
	for _, msg := range []string{
		"key and/or value is required",
		"expired on 2026/10/10 at noon",
		"ratio 3/4 exceeded",
		"entry 3 of 10/20",
	} {
		assert.Equal(t, msg, safeText(errors.New(msg)))
	}

	// Paths of kinds it used to miss or split.
	for in, want := range map[string]string{
		"open /data/a:b/c: no such file":                    "open <path>: no such file",
		`open "C:\Program Files\kryptonkv\x": no such file`: `open "<path>": no such file`,
		`open C:\Program Files\kryptonkv\db failed`:         `open <path> failed`,
		`open \\fileserver\share\store\db: denied`:          `open <path>: denied`,
		"lock.db is held by another process":                "<path> is held by another process",
		"cannot read 000001.vlog at offset 7":               "cannot read <path> at offset 7",
		"cannot read cvc-key.pem":                           "cannot read <path>",
		"in ../up/one and ./here/two and ~/home/x":          "in <path> and <path> and <path>",
	} {
		assert.Equal(t, want, safeText(errors.New(in)), in)
	}
}
