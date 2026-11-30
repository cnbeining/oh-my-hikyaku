package client

import (
	"context"
	"sync"
	"time"

	"github.com/SukkaW/hikyaku/proxy"
)

// UDPConn carries independently addressed datagrams over one stream.
type UDPConn struct {
	stream          *carrierStream
	readMu, writeMu sync.Mutex
}

// OpenUDP sends the association request. ReadPacket consumes the server's result.
func (c *Client) OpenUDP(ctx context.Context) (*UDPConn, error) {
	s, err := c.pool.open(ctx, proxy.UDPRequest)
	if err != nil {
		return nil, err
	}
	return &UDPConn{stream: s}, nil
}

// ReadPacket returns a payload backed by buf. A datagram that does not fit is
// discarded and reported as io.ErrShortBuffer.
func (u *UDPConn) ReadPacket(buf []byte) (proxy.Addr, []byte, error) {
	u.readMu.Lock()
	defer u.readMu.Unlock()
	return proxy.ReadPacket(u.stream, buf)
}
func (u *UDPConn) WritePacket(dst proxy.Addr, payload []byte) error {
	u.writeMu.Lock()
	defer u.writeMu.Unlock()
	return proxy.WritePacket(u.stream, dst, payload)
}
func (u *UDPConn) SetDeadline(t time.Time) error      { return u.stream.SetDeadline(t) }
func (u *UDPConn) SetReadDeadline(t time.Time) error  { return u.stream.SetReadDeadline(t) }
func (u *UDPConn) SetWriteDeadline(t time.Time) error { return u.stream.SetWriteDeadline(t) }
func (u *UDPConn) Close() error                       { return u.stream.Close() }

// Abort sends a RESET before Close, like the TCP stream's Abort.
func (u *UDPConn) Abort() { u.stream.Abort() }
