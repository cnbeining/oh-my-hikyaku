//go:build !with_low_memory

package client

import (
	"github.com/SukkaW/hikyaku/proxy"
	"github.com/xtaci/smux"
)

const defaultWarmCarriers = 1

func DefaultCarriers() int { return 4 }

// DefaultMuxConfig returns a fresh configuration for this build profile.
func DefaultMuxConfig() *smux.Config { return proxy.MuxConfig() }
