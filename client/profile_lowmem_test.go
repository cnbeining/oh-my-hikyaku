//go:build with_low_memory

package client

import "testing"

func TestLowMemoryProfile(t *testing.T) {
	c := newTestClient(t, Options{Server: testEndpoint, PSK: []byte("low-memory-test")})
	p := c.pool
	if carriers, warm := len(p.carriers), p.warmCount; carriers != 2 || warm != 2 {
		t.Errorf("carriers = %d, warm carriers = %d; want 2 of each", carriers, warm)
	}
	if cfg := p.muxConfig; cfg.MaxStreamBuffer != 1<<20 || cfg.MaxReceiveBuffer != 8<<20 {
		t.Errorf("stream window = %d, carrier receive limit = %d; want 1 MiB and 8 MiB", cfg.MaxStreamBuffer, cfg.MaxReceiveBuffer)
	}
}
