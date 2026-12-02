package kryptonkv

import (
	"io/fs"
	"os"
	"path/filepath"
)

// TightenPermissions removes group and other access from every file and directory
// under root, not root itself, and returns how many it changed. Badger makes its
// value log, write-ahead log and the like with 0666 less the process's umask, so
// under a common 022 they are readable by every account on the machine: the
// store's directory is 0700, which protects them only while it stays so (a bind
// mount, or a restore with another umask, does not), and a database that is not
// encrypted holds every key and value in them in clear. Symbolic links are left
// alone and not followed. It keeps going past an entry it cannot change and
// returns the first such error with the count of those it could.
//
// A root that is itself a symbolic link is followed once, to the directory it names:
// --store-path as a link to the real directory used to be walked as a single entry and
// nothing under it tightened, with no word of it. Each chmod is
// made through an os.Root on that directory, so that an entry replaced by a symbolic link
// between the walk's look at it and the chmod cannot send the chmod outside the store.
func TightenPermissions(root string) (changed int, err error) {
	dir, err := filepath.EvalSymlinks(root)
	if err != nil {
		return 0, err
	}
	sandbox, err := os.OpenRoot(dir)
	if err != nil {
		return 0, err
	}
	defer func() { _ = sandbox.Close() }()
	root = dir
	walkErr := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			if err == nil {
				err = walkErr
			}
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if path == root || d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		info, infoErr := d.Info()
		if infoErr != nil {
			if err == nil {
				err = infoErr
			}
			return nil
		}
		mode := info.Mode().Perm()
		if mode&0o077 == 0 {
			return nil
		}
		rel, relErr := filepath.Rel(root, path)
		if relErr != nil {
			if err == nil {
				err = relErr
			}
			return nil
		}
		if chmodErr := sandbox.Chmod(rel, mode&^0o077); chmodErr != nil {
			if err == nil {
				err = chmodErr
			}
			return nil
		}
		changed++
		return nil
	})
	if err == nil {
		err = walkErr
	}
	return changed, err
}
