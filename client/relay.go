package client

import "net"

// DRSOverhead returns the write overhead of a DialTCP stream's current carrier.
// shortcut: Relay samples this once; resample if replays across transport changes need exact sizing.
func DRSOverhead(stream net.Conn) int {
	r, ok := stream.(*replayStream)
	if !ok {
		return 0
	}
	a, _ := r.snapshot()
	return a.stream.c.conn.DRSOverhead()
}
