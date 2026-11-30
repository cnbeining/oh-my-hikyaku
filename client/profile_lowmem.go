//go:build with_low_memory

package client

import (
	"github.com/SukkaW/hikyaku/proxy"
	"github.com/xtaci/smux"
)

func DefaultCarriers() int { return 1 }

// DefaultMuxConfig returns a fresh configuration for this build profile.
func DefaultMuxConfig() *smux.Config {
	c := proxy.MuxConfig()
	// Leave carrier receive headroom when several streams stop reading.
	c.MaxReceiveBuffer = 8 << 20
	c.MaxStreamBuffer = 128 << 10
	return c
}
