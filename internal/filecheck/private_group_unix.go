//go:build unix

package filecheck

import (
	"os"
	"os/user"
	"strconv"
	"syscall"
)

// ownerHasPrivateGroup reports whether info, a directory, belongs to the user running this process
// and to that user's private group: a group named for the user, as Debian, Ubuntu and Fedora give each
// account. The group-write bit of such a directory (0775 under the default umask 002) lets no one else
// in (review round 11, R11-L7).
func ownerHasPrivateGroup(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Geteuid() {
		return false
	}
	u, err := user.LookupId(strconv.Itoa(int(st.Uid)))
	if err != nil {
		return false
	}
	g, err := user.LookupGroupId(strconv.Itoa(int(st.Gid)))
	return err == nil && g.Name == u.Username
}
