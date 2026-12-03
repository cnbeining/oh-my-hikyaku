package client

import (
	"time"

	"github.com/SukkaW/hikyaku/proxy"
)

func (p *pool) dialTimeout(snap dialSnapshot) time.Duration {
	p.mu.Lock()
	defer p.mu.Unlock()
	var best time.Duration
	if snap.server == p.snap.server {
		for _, carriers := range [][]*carrier{p.carriers, p.standby} {
			for _, c := range carriers {
				if c == nil || c.gen != p.snap.gen {
					continue
				}
				c.mu.Lock()
				rtt := c.srtt
				c.mu.Unlock()
				if rtt > 0 && (best == 0 || rtt < best) {
					best = rtt
				}
			}
		}
	}
	return carrierDialTimeout(snap.transport.Mode(), best)
}

func carrierDialTimeout(mode string, rtt time.Duration) time.Duration {
	roundTrips := time.Duration(1)
	switch mode {
	case proxy.TransportTLS:
		roundTrips = 2
	case proxy.TransportWS:
		roundTrips = 3
	}
	const capTimeout = 20 * time.Second
	rtt = min(max(rtt, time.Second), capTimeout)
	return min(max(5*time.Second, time.Second+2*roundTrips*rtt), capTimeout)
}
