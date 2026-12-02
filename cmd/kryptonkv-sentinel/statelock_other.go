//go:build !(linux || darwin || freebsd || netbsd || openbsd || dragonfly)

package main

import "log"

// acquireStateLock does nothing where there is no flock: two sentinels sharing a state file
// are not detected there. It says so, once, at start-up, so that this is
// not found out from a double vote.
func acquireStateLock(statePath string) (release func(), err error) {
	log.Printf("WARNING: this platform has no file locking, so a second sentinel using the state file %s would not be detected; give each sentinel its own --state-file", statePath)
	return func() {}, nil
}
