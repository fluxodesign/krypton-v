package version

import (
	"fmt"
	"runtime"
	"runtime/debug"
	"strings"
)

// Version is the release version. The default marks a build that was not given
// one; release builds set it at link time:
//
//	go build -ldflags "-X github.com/fluxodesign/krypton-v/internal/version.Version=v1.2.3" ./cmd/...
//
// (the Makefile's build target does this from `git describe`).
var Version = "dev"

// Commit is the full commit hash, set at link time by builds made where the Go
// toolchain cannot record it itself (a container build, which has no git):
//
//	-X github.com/fluxodesign/krypton-v/internal/version.Commit=<hash>
//
// It is only used when the toolchain recorded none.
var Commit = ""

// String returns a one-line description of binary's build: the version, the
// commit and its date when the toolchain recorded them (go build inside a git
// checkout does), whether the tree had uncommitted changes, and the Go version.
func String(binary string) string {
	settings := buildSettings()
	if settings["vcs.revision"] == "" && Commit != "" {
		settings = map[string]string{"vcs.revision": Commit}
	}
	return format(binary, Version, runtime.Version(), settings)
}

// buildSettings returns the vcs.* settings the Go toolchain embedded in the
// binary, keyed by name; empty when there are none (go run, go test, a build
// outside a checkout).
func buildSettings() map[string]string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return nil
	}
	settings := make(map[string]string, len(info.Settings))
	for _, s := range info.Settings {
		settings[s.Key] = s.Value
	}
	return settings
}

func format(binary, ver, goVersion string, settings map[string]string) string {
	var details []string
	if rev := settings["vcs.revision"]; rev != "" {
		if len(rev) > 12 {
			rev = rev[:12]
		}
		if settings["vcs.modified"] == "true" {
			rev += "+dirty"
		}
		details = append(details, "commit "+rev)
	}
	if t := settings["vcs.time"]; t != "" {
		details = append(details, t)
	}
	details = append(details, goVersion)
	return fmt.Sprintf("%s %s (%s)", binary, ver, strings.Join(details, ", "))
}
