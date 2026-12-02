//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package main

import (
	"errors"
	"fmt"
	"os"
	"sync"
	"syscall"
)

// heldStateLocks keeps every lock file open for as long as its lock is held. The only other
// reference was the closure acquireStateLock returns, which main does not keep, so the *os.File
// became unreachable and its finalizer closed the descriptor, which gave the lock up, at the
// first garbage collection.
var (
	heldStateLocksMu sync.Mutex
	heldStateLocks   = map[*os.File]struct{}{}
)

// acquireStateLock takes an exclusive lock on a file beside the state file, for as long
// as the process lives or release is called, and fails if another process holds it.
// Two sentinels of one monitor started from the same directory, or on the same volume,
// each overwrote the other's votes, so that after a restart a sentinel could vote again
// in an epoch it had voted in, the failure the file exists to prevent.
// The lock is on a file of its own because the state file is replaced, by a
// rename, every time it is written, which would leave the lock on the old file.
//
// It is an flock, held by the open file description, so a crash gives it up and there
// is nothing to clean up after one. It guards against two processes on one host sharing
// a directory, or a volume mounted by one host at a time, and is only as good as
// flock is on a network file system, which is not saying much.
//
// statePath is the path resolveStatePath returned, with symbolic links already followed:
// the lock, the state file that is read and the one that is written are one name. The round-10
// version followed a link here and nowhere else, on the belief that the atomic write replaces
// a link's target; it replaces the link, so the lock and the data disagreed.
func acquireStateLock(statePath string) (release func(), err error) {
	lockPath := statePath + ".lock"
	// Not through a link: one planted beside the state file in a shared directory made the
	// sentinel open its target read-write (it is not written, but it should not be opened.
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.EMLINK) {
			return nil, fmt.Errorf("the state lock %s is a symbolic link; remove it, the sentinel makes it itself", lockPath)
		}
		return nil, fmt.Errorf("opening the state lock %s: %w", lockPath, err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, fmt.Errorf("another sentinel process is using the state file %s (it holds %s): two sentinels must not share one, each would overwrite the other's votes; give each its own --state-file", statePath, lockPath)
		}
		return nil, fmt.Errorf("locking %s: %w", lockPath, err)
	}
	heldStateLocksMu.Lock()
	heldStateLocks[f] = struct{}{}
	heldStateLocksMu.Unlock()
	return func() {
		heldStateLocksMu.Lock()
		delete(heldStateLocks, f)
		heldStateLocksMu.Unlock()
		_ = f.Close() // closing the file gives up the lock
	}, nil
}
