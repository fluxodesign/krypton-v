package filecheck

import (
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"
)

// runtimeSecretDirs are where a container runtime mounts the secrets it hands a
// process: Docker, Compose and Swarm at /run/secrets, and Kubernetes' service-account
// credentials under /var/run/secrets. The runtime makes each file readable by the user the
// container runs as, which is what its mode is for, so a mode that lets others read it is
// not something the operator did wrong, and "chmod 600" would not even leave the process
// able to read it. Who on the host can reach the file is up to the host (the shipped
// compose file keeps its secrets in a 0700 directory), which a process in the container
// cannot see. A var so a test can name a directory of its own.
var runtimeSecretDirs = []string{"/run/secrets/", "/var/run/secrets/"}

// inRuntimeSecretDir reports whether p, with symbolic links resolved, is under one of
// runtimeSecretDirs, and returns the directory it is in.
func inRuntimeSecretDir(p string) (dir string, ok bool) {
	if realPath, err := filepath.EvalSymlinks(p); err == nil {
		p = realPath
	}
	p = filepath.Clean(p)
	for _, d := range runtimeSecretDirs {
		if strings.HasPrefix(p, d) {
			return filepath.Dir(p), true
		}
	}
	return "", false
}

// Exposure describes how other users of the machine can get at the file at path,
// or "" if they cannot (or the file cannot be examined: a missing file is the
// caller's own error to report, and nothing is claimed about one).
//
// A file readable by its group or by others is tolerated when its directory
// admits neither: that is how the shipped docker-compose.yml wants its secrets
// (the files world-readable so the container's user can read them, in a 0700
// directory that keeps everyone else out). Inside the container that directory is
// /run/secrets, which the runtime makes 0755, so a file there is tolerated too, as
// long as no one but its owner can write to the directory (see runtimeSecretDirs;
// review round 8, L17). A file others can write is always reported, whatever the
// directory: it can be replaced with one that points the server somewhere else.
func Exposure(path string) string {
	if runtime.GOOS == "windows" {
		return "" // mode bits do not mean what they do elsewhere
	}
	info, err := os.Stat(path)
	if err != nil {
		return ""
	}
	mode := info.Mode().Perm()
	if mode&0o022 != 0 {
		return fmt.Sprintf("is writable by users other than its owner (mode %04o)", mode)
	}
	if mode&0o044 != 0 {
		// The directory the file is in, not the one the link to it is in: Stat followed the
		// link for the file, and the unresolved parent was where the link was, so a world-
		// readable secret in an open directory, reached by a link in a closed one, was
		// reported as fine (review round 9, R9-L4).
		where := path
		if realPath, checkErr := filepath.EvalSymlinks(path); checkErr == nil {
			where = realPath
		}
		dir, err := os.Stat(filepath.Dir(where))
		if err == nil && dir.Mode().Perm()&0o077 == 0 {
			return ""
		}
		if secrets, ok := inRuntimeSecretDir(path); ok {
			if info, err := os.Stat(secrets); err == nil && info.Mode().Perm()&0o022 == 0 {
				return ""
			}
		}
		return fmt.Sprintf("is readable by users other than its owner (mode %04o)", mode)
	}
	// Owner only, but in a directory others can write to (and it is not sticky): they cannot
	// read it, and they can rename it away and put one of their own in its place, which points
	// the server at whatever they like (review round 10, R10-L11).
	where := path
	if realPath, checkErr := filepath.EvalSymlinks(path); checkErr == nil {
		where = realPath
	}
	if dir, err := os.Stat(filepath.Dir(where)); err == nil && dir.Mode()&os.ModeSticky == 0 {
		perm := dir.Mode().Perm()
		// Group-write alone is the user's own private group on a distribution that makes one
		// per account (a home directory at 0775): no one else is in it. The mode says "other
		// users" for everything else (review round 11, R11-L7).
		if perm&0o002 != 0 || (perm&0o020 != 0 && !hasPrivateGroup(dir)) {
			return fmt.Sprintf("is in a directory that other users can write to (mode %04o), so it can be replaced", perm)
		}
	}
	return ""
}

// hasPrivateGroup is ownerHasPrivateGroup, a var so a test can say what the machine's groups are.
var hasPrivateGroup = ownerHasPrivateGroup

// Warn logs a warning if the file named by flagName (at path) is exposed (see
// Exposure). It does nothing for an empty path. It never fails startup: a
// container that mounts a secret world-readable for its own user is a normal
// deployment, and the operator is the one who can tell.
func Warn(flagName, path string) {
	if path == "" {
		return
	}
	if why := Exposure(path); why != "" {
		log.Printf("WARNING: %s %s %s; it holds credentials, so keep it to its owner (chmod 600), or in a directory only its owner can enter", flagName, path, why)
	}
}

// DirSyncUnsupported reports whether err is a file system saying it cannot fsync a directory, as
// opposed to failing to: the answers of FUSE, SMB, 9p and the like for something they do not do. Those
// are not failures of the write whose rename the sync was to make durable, and callers pass them; anything
// else, notably EIO, is a real failure and is not here. The sentinel's state file and the library's key
// files share it (review round 13, R13-N5): each had its own list, of EINVAL and a few more, and a file
// system that answered EBADF or ENOTTY failed the write, and with it the start-up that has to write the
// state once.
func DirSyncUnsupported(err error) bool {
	if errors.Is(err, errors.ErrUnsupported) {
		return true
	}
	for _, errno := range []error{syscall.EINVAL, syscall.ENOTSUP, syscall.EOPNOTSUPP, syscall.ENOSYS, syscall.ENOTTY, syscall.EBADF} {
		if errors.Is(err, errno) {
			return true
		}
	}
	return false
}

// WarnCredentialFlags says, for each of the flags in envFor that was given on the command line with a value,
// that it is visible to every user of the machine (in the process list, /proc/<pid>/cmdline and the shell's
// history), and names the environment variable, and its _FILE form, that carries the same credential without
// that (review round 13, R13-N9: the help text of each flag said so, and nothing was said to the operator who
// used one). The value is never printed. Call after fs has been parsed; envFor maps a flag's name to the
// variable.
func WarnCredentialFlags(fs *flag.FlagSet, envFor map[string]string) {
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) {
		if _, ok := envFor[f.Name]; ok && f.Value.String() != "" {
			set[f.Name] = true
		}
	})
	names := make([]string, 0, len(set))
	for n := range set {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		log.Printf("WARNING: --%s was given on the command line, where every user of this machine can read it (ps, /proc/<pid>/cmdline, shell history); use %s, or %s_FILE with a file only its owner can read", n, envFor[n], envFor[n])
	}
}
