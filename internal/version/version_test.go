package version

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestFormat(t *testing.T) {
	assert.Equal(t, "kryptonkv-server v1.2.3 (commit 0123456789ab, 2026-10-01T12:00:00Z, go1.27.2)",
		format("kryptonkv-server", "v1.2.3", "go1.27.2", map[string]string{
			"vcs.revision": "0123456789abcdef0123456789abcdef01234567",
			"vcs.time":     "2026-10-01T12:00:00Z",
			"vcs.modified": "false",
		}))
	assert.Equal(t, "kryptonkv-cli dev (commit abc+dirty, go1.27.2)",
		format("kryptonkv-cli", "dev", "go1.27.2", map[string]string{"vcs.revision": "abc", "vcs.modified": "true"}),
		"uncommitted changes are flagged")
	assert.Equal(t, "kryptonkv-sentinel dev (go1.27.2)", format("kryptonkv-sentinel", "dev", "go1.27.2", nil),
		"no VCS information is not an error")
}

func TestStringNamesTheBinaryAndVersion(t *testing.T) {
	s := String("kryptonkv-server")
	assert.True(t, strings.HasPrefix(s, "kryptonkv-server "+Version+" ("), s)
	assert.Contains(t, s, "go1.")
}

// A container build has no git for the toolchain to read the commit from, so the`
// one given at link time stands in; a commit the toolchain did record wins.
func TestCommitFromTheLinkerFillsInWhenTheToolchainRecordedNone(t *testing.T) {
	prevVersion, prevCommit := Version, Commit
	t.Cleanup(func() { Version, Commit = prevVersion, prevCommit })
	Version, Commit = "v9.9.9", "0123456789abcdef0123456789abcdef01234567"

	// go test records no VCS information, so the stamped commit is what shows.
	assert.Contains(t, String("kryptonkv-server"), "v9.9.9 (commit 0123456789ab")

	Commit = ""
	assert.NotContains(t, String("kryptonkv-server"), "commit")
}
