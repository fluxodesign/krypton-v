package filecheck

import (
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func file(t *testing.T, dirMode, fileMode os.FileMode) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "d")
	require.NoError(t, os.Mkdir(dir, 0o700))
	p := filepath.Join(dir, "secret")
	require.NoError(t, os.WriteFile(p, []byte("x"), 0o600))
	require.NoError(t, os.Chmod(p, fileMode))
	require.NoError(t, os.Chmod(dir, dirMode))
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	return p
}

func TestExposure(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("mode bits")
	}
	assert.Empty(t, Exposure(file(t, 0o755, 0o600)), "owner only")
	assert.Empty(t, Exposure(file(t, 0o700, 0o644)), "readable, but in a directory no one else can enter: the compose layout")
	assert.Contains(t, Exposure(file(t, 0o755, 0o644)), "readable by users other than its owner")
	assert.Contains(t, Exposure(file(t, 0o755, 0o640)), "readable by users other than its owner")
	assert.Contains(t, Exposure(file(t, 0o700, 0o666)), "writable", "writable by others is reported whatever the directory")
	assert.Contains(t, Exposure(file(t, 0o700, 0o620)), "writable", "and by the group")
	assert.Empty(t, Exposure(filepath.Join(t.TempDir(), "missing")), "a missing file is the caller's error to report")
	Warn("--x", "") // no path: nothing to say
}

// --- a container runtime's secrets directory ---------------------------

// secretsDir makes dir, of mode dirMode, inside a directory that stands in for /run/secrets,
// names it as one of the runtime's secret directories for the rest of the test, and returns it.
func secretsDir(t *testing.T, dirMode os.FileMode) string {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir()) // macOS's temp dir is behind a symlink
	require.NoError(t, err)
	dir := filepath.Join(root, "run", "secrets")
	require.NoError(t, os.MkdirAll(dir, 0o700))
	require.NoError(t, os.Chmod(dir, dirMode))
	prev := runtimeSecretDirs
	runtimeSecretDirs = []string{dir + "/"}
	t.Cleanup(func() { runtimeSecretDirs = prev; _ = os.Chmod(dir, 0o700) })
	return dir
}

func secretIn(t *testing.T, dir string, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(dir, "kryptonkv_password")
	require.NoError(t, os.WriteFile(p, []byte("x"), 0o600))
	require.NoError(t, os.Chmod(p, mode))
	return p
}

// Docker and Compose mount a secret at /run/secrets as the host's file, mode 0644, in a
// directory they make 0755: the layout docker-compose.yml sets up, and every start and every
// healthcheck warned about it.
func TestASecretInAContainerRuntimesSecretsDirectoryIsNotReportedAsReadable(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("mode bits")
	}
	dir := secretsDir(t, 0o755)
	assert.Empty(t, Exposure(secretIn(t, dir, 0o644)), "world-readable, as the runtime mounts it")
	assert.Empty(t, Exposure(secretIn(t, dir, 0o640)), "group-readable")
}

func TestTheRuntimeSecretsDirectoryIsNotAnExceptionForWhatIsReallyExposed(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("mode bits")
	}
	dir := secretsDir(t, 0o755)
	assert.Contains(t, Exposure(secretIn(t, dir, 0o666)), "writable", "a secret others can write is reported there too")
	assert.Contains(t, Exposure(secretIn(t, dir, 0o620)), "writable")

	// Others can write to the directory, so they can replace the file, and it is reported.
	open := secretsDir(t, 0o777)
	assert.Contains(t, Exposure(secretIn(t, open, 0o644)), "readable by users other than its owner")
	group := secretsDir(t, 0o775)
	assert.Contains(t, Exposure(secretIn(t, group, 0o644)), "readable by users other than its owner")
}

func TestOnlyFilesUnderTheRuntimeSecretsDirectoryAreTolerated(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("mode bits")
	}
	dir := secretsDir(t, 0o755)

	// A directory beside it, whose name only starts the same way.
	beside := dir + "2"
	require.NoError(t, os.Mkdir(beside, 0o755))
	assert.Contains(t, Exposure(secretIn(t, beside, 0o644)), "readable by users other than its owner")

	// A link inside it to a file that is somewhere else is judged by where it leads.
	elsewhere := filepath.Join(t.TempDir(), "d")
	require.NoError(t, os.Mkdir(elsewhere, 0o755))
	target := secretIn(t, elsewhere, 0o644)
	link := filepath.Join(dir, "link")
	require.NoError(t, os.Symlink(target, link))
	assert.Contains(t, Exposure(link), "readable by users other than its owner")

	// And a path that climbs out of it by "..".
	assert.Contains(t, Exposure(filepath.Join(dir, "..", "secrets2", "kryptonkv_password")), "readable by users other than its owner")
}

// The directory that counts is the one the file is in, not the one a link to it is in.
func TestTheDirectoryOfALinksTargetIsTheOneThatCounts(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("mode bits")
	}
	open := filepath.Dir(file(t, 0o755, 0o644)) // a world-readable secret in a directory anyone can enter
	closed := filepath.Join(t.TempDir(), "closed")
	require.NoError(t, os.Mkdir(closed, 0o700))
	link := filepath.Join(closed, "secret")
	require.NoError(t, os.Symlink(filepath.Join(open, "secret"), link))

	assert.Contains(t, Exposure(link), "readable by users other than its owner", "it was reported as fine: the link is in a closed directory")

	// And the other way round: a link in an open directory to a secret in a closed one.
	safe := file(t, 0o700, 0o644)
	loose := filepath.Join(t.TempDir(), "loose")
	require.NoError(t, os.Mkdir(loose, 0o755))
	link = filepath.Join(loose, "secret")
	require.NoError(t, os.Symlink(safe, link))
	assert.Empty(t, Exposure(link), "the file itself is where nobody can enter")
}

// An owner-only secret in a directory others can write to cannot be read by them, but they can
// replace it.
func TestASecretInADirectoryOthersCanWriteToIsReported(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("mode bits")
	}
	prev := hasPrivateGroup
	t.Cleanup(func() { hasPrivateGroup = prev })
	hasPrivateGroup = func(os.FileInfo) bool { return false } // whatever this machine's groups are
	assert.Contains(t, Exposure(file(t, 0o777, 0o600)), "directory that other users can write to")
	assert.Contains(t, Exposure(file(t, 0o770, 0o600)), "directory that other users can write to", "the group's write too")
	assert.Empty(t, Exposure(file(t, 0o755, 0o600)), "a directory only its owner writes: fine")
	assert.Empty(t, Exposure(file(t, 0o700, 0o600)))
	assert.Empty(t, Exposure(file(t, os.ModeSticky|0o777, 0o600)), "a sticky one, as /tmp is: they cannot rename what is not theirs")
}

// 0775 is what a home directory is under the default umask on Debian and Ubuntu, with the user's own
// group: a 0600 file in it warned about "other users" that did not exist.
func TestGroupWriteInTheOwnersPrivateGroupIsNotReported(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("mode bits")
	}
	prev := hasPrivateGroup
	t.Cleanup(func() { hasPrivateGroup = prev })

	hasPrivateGroup = func(os.FileInfo) bool { return true }
	assert.Empty(t, Exposure(file(t, 0o775, 0o600)), "group-write, and the group is the owner's alone")
	assert.Contains(t, Exposure(file(t, 0o777, 0o600)), "directory that other users can write to", "world-write is reported whatever the group")
	assert.Contains(t, Exposure(file(t, 0o757, 0o600)), "directory that other users can write to")

	hasPrivateGroup = func(os.FileInfo) bool { return false }
	assert.Contains(t, Exposure(file(t, 0o775, 0o600)), "directory that other users can write to", "a shared group")
}

func TestOwnerHasPrivateGroupIsFalseForADirectoryNotOwnedByTheProcess(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("ownership")
	}
	info, err := os.Stat(t.TempDir())
	require.NoError(t, err)
	_ = ownerHasPrivateGroup(info) // must not panic, whatever this machine's groups are
	root, err := os.Stat("/")
	require.NoError(t, err)
	if os.Geteuid() != 0 {
		assert.False(t, ownerHasPrivateGroup(root), "/ is root's")
	}
}

// --- directory sync ---

func TestDirSyncUnsupportedIsWhatAFileSystemSaysItDoesNotDoAndNotAFailure(t *testing.T) {
	for _, err := range []error{
		syscall.EINVAL, syscall.ENOTSUP, syscall.EOPNOTSUPP, syscall.ENOSYS, syscall.ENOTTY, syscall.EBADF,
		errors.ErrUnsupported, fmt.Errorf("wrapped: %w", syscall.EBADF), &os.PathError{Op: "sync", Path: "/mnt/x", Err: syscall.ENOTTY},
	} {
		assert.True(t, DirSyncUnsupported(err), "%v is what an odd FUSE, SMB or 9p mount answers a directory sync with", err)
	}
	for _, err := range []error{syscall.EIO, syscall.ENOSPC, syscall.EROFS, syscall.EACCES, errors.New("other"), nil} {
		assert.False(t, DirSyncUnsupported(err), "%v is a failure of the write, or not an error", err)
	}
}

// --- credential flags on the command line ---

func TestWarnCredentialFlagsNamesTheFlagsGivenAValueAndNeverTheValue(t *testing.T) {
	var logged strings.Builder
	log.SetOutput(&logged)
	defer log.SetOutput(os.Stderr)
	envFor := map[string]string{"requirepass": "KRYPTONKV_REQUIREPASS", "masterauth": "KRYPTONKV_MASTERAUTH"}

	parse := func(args ...string) {
		fs := flag.NewFlagSet("t", flag.ContinueOnError)
		fs.String("requirepass", "", "")
		fs.String("masterauth", "", "")
		fs.String("listen", "", "")
		require.NoError(t, fs.Parse(args))
		WarnCredentialFlags(fs, envFor)
	}

	parse("--listen", ":1", "--requirepass", "s3cret-value")
	assert.Contains(t, logged.String(), "--requirepass was given on the command line")
	assert.Contains(t, logged.String(), "KRYPTONKV_REQUIREPASS_FILE")
	assert.NotContains(t, logged.String(), "s3cret-value", "the value is never printed")
	assert.NotContains(t, logged.String(), "--listen", "a flag that is not a credential is not mentioned")
	assert.NotContains(t, logged.String(), "masterauth")

	logged.Reset()
	parse("--listen", ":1")
	assert.Empty(t, logged.String(), "nothing given, nothing said")

	parse("--requirepass", "") // given, and empty: nothing is exposed
	assert.Empty(t, logged.String())

	parse("--masterauth=x", "--requirepass=y")
	assert.Less(t, strings.Index(logged.String(), "--masterauth"), strings.Index(logged.String(), "--requirepass"), "in a fixed order")
}
