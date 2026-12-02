//go:build !unix

package filecheck

import "os"

// ownerHasPrivateGroup: without Unix ownership there is nothing to say, and a group-writable
// directory is reported as it always was.
func ownerHasPrivateGroup(os.FileInfo) bool { return false }
