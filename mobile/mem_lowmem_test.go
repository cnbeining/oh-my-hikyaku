//go:build with_low_memory

package mobile

import (
	"runtime/debug"
	"testing"
)

func TestLowMemoryLimit(t *testing.T) {
	applyMemoryProfile()
	if got := debug.SetMemoryLimit(-1); got != 48<<20 {
		t.Errorf("Go memory limit = %d; want 48 MiB", got)
	}
}
