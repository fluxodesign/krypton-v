package main

import (
	"fmt"
	"strconv"
	"syscall"
)

// umaskInherit is --umask's value for keeping the one the server was started with.
const umaskInherit = "inherit"

// parseUmask reads --umask: an octal number up to 0777, or "inherit".
func parseUmask(s string) (mask int, inherit bool, err error) {
	if s == umaskInherit {
		return 0, true, nil
	}
	n, err := strconv.ParseUint(s, 8, 32)
	if err != nil || n > 0o777 {
		return 0, false, fmt.Errorf("invalid --umask %q: want an octal number up to 777, or %q", s, umaskInherit)
	}
	return int(n), false, nil
}

// applyUmask sets the process's umask from --umask and returns the one it replaced.
// The data files the server makes (Badger's value log and write-ahead log, and
// whatever it makes later as they rotate) get 0666 less this mask, and Badger asks
// for 0666: under the 022 most shells start with they were readable by every
// account on the machine, and the plain-text ones held the whole cache (review
// round 5). The default, 077, keeps them to their owner; it affects only files this
// process creates from here on.
func applyUmask(s string) (previous int, err error) {
	mask, inherit, err := parseUmask(s)
	if err != nil {
		return 0, err
	}
	if inherit {
		previous = syscall.Umask(0)
		syscall.Umask(previous)
		return previous, nil
	}
	return syscall.Umask(mask), nil
}
