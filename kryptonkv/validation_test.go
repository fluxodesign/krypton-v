package kryptonkv

import (
	"runtime/debug"
	"testing"
)

// validateGCConfig can only read the GC percent by setting it, so it must put
// the original value back; leaving it at -1 would disable the GC for the whole
// process.
func TestValidateGCConfigRestoresGCPercent(t *testing.T) {
	original := debug.SetGCPercent(50)
	t.Cleanup(func() { debug.SetGCPercent(original) })

	if err := validateGCConfig(); err != nil {
		t.Fatalf("validateGCConfig: %v", err)
	}
	if got := debug.SetGCPercent(50); got != 50 {
		t.Fatalf("GC percent after validateGCConfig = %d, want 50", got)
	}
}
