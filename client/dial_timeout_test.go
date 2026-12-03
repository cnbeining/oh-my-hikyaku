package client

import (
	"testing"
	"time"

	"github.com/SukkaW/hikyaku/proxy"
)

func TestCarrierDialTimeout(t *testing.T) {
	for _, tc := range []struct {
		mode               string
		unknown, geo, slow int
	}{
		{proxy.TransportRaw, 5, 5, 6},
		{proxy.TransportTLS, 5, 5, 11},
		{proxy.TransportWS, 7, 7, 16},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			for _, sample := range []struct {
				rtt     time.Duration
				seconds int
			}{
				{0, tc.unknown},
				{750 * time.Millisecond, tc.geo},
				{2500 * time.Millisecond, tc.slow},
				{10 * time.Second, 20},
			} {
				want := time.Duration(sample.seconds) * time.Second
				if got := carrierDialTimeout(tc.mode, sample.rtt); got != want {
					t.Errorf("RTT %s: timeout %s, want %s", sample.rtt, got, want)
				}
			}
		})
	}
}

func TestPoolDialTimeoutUsesBestCurrentCarrier(t *testing.T) {
	const server = "host.test:443"
	transport, err := proxy.NewClientTransport(proxy.ClientTransportConfig{Mode: proxy.TransportWS, ServerAddr: server})
	if err != nil {
		t.Fatal(err)
	}
	p := &pool{
		snap:     dialSnapshot{gen: 2, server: server, transport: transport},
		carriers: []*carrier{nil, {gen: 2, srtt: 3 * time.Second}, {gen: 2}},
		standby:  []*carrier{{gen: 1, srtt: 100 * time.Millisecond}, {gen: 2, srtt: 2 * time.Second}},
	}
	if got := p.dialTimeout(p.snap); got != 13*time.Second {
		t.Errorf("with current carriers: timeout %s, want 13s", got)
	}
	next := p.snap
	next.gen++
	next.server = "other.test:443"
	if got := p.dialTimeout(next); got != 7*time.Second {
		t.Errorf("for a new destination: timeout %s, want 7s", got)
	}
}
