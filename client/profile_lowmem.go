//go:build with_low_memory

package client

import (
	"github.com/SukkaW/hikyaku/proxy"
	"github.com/xtaci/smux"
)

const (
	defaultWarmCarriers   = 2
	lowMemoryStreamWindow = 1 << 20
)

func DefaultCarriers() int { return 2 }

// DefaultMuxConfig returns a fresh configuration for this build profile.
func DefaultMuxConfig() *smux.Config {
	c := proxy.MuxConfig()
	c.MaxReceiveBuffer = 8 << 20
	// A 6 Mbit/s GEO link at 700 ms RTT needs about 500 KiB in flight.
	c.MaxStreamBuffer = lowMemoryStreamWindow
	return c
}
