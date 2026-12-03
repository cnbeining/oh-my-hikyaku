//go:build with_low_memory

package mobile

import (
	"runtime/debug"
	"sync"
)

var memoryProfile sync.Once

func applyMemoryProfile() {
	memoryProfile.Do(func() { debug.SetMemoryLimit(48 << 20) })
}
