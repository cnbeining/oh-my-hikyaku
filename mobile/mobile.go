// Package mobile exposes local Hikyaku proxies through a gomobile-compatible API.
package mobile

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/SukkaW/hikyaku/client"
	"github.com/SukkaW/hikyaku/proxy"
	"github.com/things-go/go-socks5"
	"github.com/things-go/go-socks5/statute"
)

// Config configures a tunnel. Both listeners are unauthenticated and must bind to loopback.
type Config struct {
	SocksListen string // defaults to 127.0.0.1:1080
	HTTPListen  string // empty disables HTTP
	Server      string // required host:port
	PSK         string // required
	Carriers    int    // <= 0 uses the client's build-time default
	Transport   string // empty, raw, tls, or ws
	SNI         string
	VerifyName  string
	Pin         string
	Insecure    bool
	WSPath      string // defaults to /ws/ in ws mode
	WSHost      string
}

// Tunnel owns a client and its local listeners.
type Tunnel struct {
	client        *client.Client
	socks, http   *net.TCPListener
	httpServer    *http.Server
	httpTransport *http.Transport
	logs          logRing
	wg            sync.WaitGroup
	stopOnce      sync.Once
	stopErr       error
	reloadMu      sync.Mutex
	mu            sync.Mutex
	stopped       bool
	conns         map[*net.TCPConn]struct{}
}

// Start binds the local listeners and warms the first carrier in the background.
func Start(cfg *Config) (*Tunnel, error) {
	transport, err := makeTransport(cfg)
	if err != nil {
		return nil, err
	}
	t := &Tunnel{conns: make(map[*net.TCPConn]struct{})}
	t.client, err = client.New(client.Options{
		Server: cfg.Server, PSK: []byte(cfg.PSK), Carriers: cfg.Carriers, Transport: transport, Logf: t.logs.printf,
	})
	if err != nil {
		return nil, err
	}
	t.socks, err = listenLocal(cmp.Or(cfg.SocksListen, "127.0.0.1:1080"))
	if err != nil {
		return nil, errors.Join(fmt.Errorf("SOCKS5: %w", err), t.Stop())
	}
	if cfg.HTTPListen != "" {
		t.http, err = listenLocal(cfg.HTTPListen)
		if err != nil {
			return nil, errors.Join(fmt.Errorf("HTTP: %w", err), t.Stop())
		}
		t.httpServer = t.newHTTPServer()
	}
	applyMemoryProfile()
	t.logs.printf("started: SOCKS5 %s, HTTP %s", t.SocksAddr(), t.HTTPAddr())
	if t.httpServer != nil {
		t.wg.Go(t.serveHTTP)
	}
	t.wg.Go(t.serveSOCKS)
	t.client.Warm()
	return t, nil
}

func makeTransport(cfg *Config) (*proxy.ClientTransport, error) {
	if cfg == nil {
		return nil, errors.New("config is required")
	}
	return proxy.NewClientTransport(proxy.ClientTransportConfig{
		Mode: cfg.Transport, ServerAddr: cfg.Server, ServerName: cfg.SNI,
		VerifyName: cfg.VerifyName, Pin: cfg.Pin, Insecure: cfg.Insecure,
		WSPath: cfg.WSPath, WSHost: cfg.WSHost,
	})
}

func listenLocal(addr string) (*net.TCPListener, error) {
	endpoint, err := net.ResolveTCPAddr("tcp", addr)
	if err != nil {
		return nil, err
	}
	if !endpoint.IP.IsLoopback() {
		return nil, errors.New("proxy listen address must be loopback")
	}
	return net.ListenTCP("tcp", endpoint)
}

// Reload replaces carrier settings without rebinding listeners or changing the carrier count.
func (t *Tunnel) Reload(cfg *Config) error {
	t.reloadMu.Lock()
	defer t.reloadMu.Unlock()
	if !t.Running() {
		return net.ErrClosed
	}
	transport, err := makeTransport(cfg)
	if err == nil {
		err = t.client.Reload(cfg.Server, []byte(cfg.PSK), transport)
	}
	if err != nil {
		t.logs.printf("reload failed: %v", err)
		return err
	}
	if t.httpTransport != nil {
		t.httpTransport.CloseIdleConnections()
	}
	t.logs.printf("reloaded: %s (SNI %q)", cfg.Server, transport.ServerName())
	return nil
}

// Stop closes the listeners, their active connections, and the client.
func (t *Tunnel) Stop() error {
	t.stopOnce.Do(func() {
		t.mu.Lock()
		t.stopped = true
		for conn := range t.conns {
			conn.Close()
		}
		t.mu.Unlock()
		for _, ln := range []*net.TCPListener{t.socks, t.http} {
			if ln != nil {
				t.recordClose(ln.Close())
			}
		}
		if t.httpServer != nil {
			t.recordClose(t.httpServer.Close())
		}
		if t.client != nil {
			t.recordClose(t.client.Close())
		}
		t.wg.Wait()
		t.reloadMu.Lock()
		if t.httpTransport != nil {
			t.httpTransport.CloseIdleConnections()
		}
		t.logs.printf("stopped")
		t.reloadMu.Unlock()
	})
	return t.stopErr
}

func (t *Tunnel) recordClose(err error) {
	if err != nil && !errors.Is(err, net.ErrClosed) {
		t.stopErr = errors.Join(t.stopErr, err)
	}
}

// Running reports whether the local tunnel has started and is not stopping.
func (t *Tunnel) Running() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.socks != nil && !t.stopped
}

// SocksAddr returns the bound SOCKS5 address.
func (t *Tunnel) SocksAddr() string {
	if t.socks == nil {
		return ""
	}
	return t.socks.Addr().String()
}

// HTTPAddr returns the bound HTTP address, or empty if HTTP is disabled.
func (t *Tunnel) HTTPAddr() string {
	if t.http == nil {
		return ""
	}
	return t.http.Addr().String()
}

// RecentLogs returns the latest 120 log lines, oldest first.
func (t *Tunnel) RecentLogs() string {
	r := &t.logs
	r.mu.Lock()
	defer r.mu.Unlock()
	return strings.Join(r.lines[r.next:], "") + strings.Join(r.lines[:r.next], "")
}

type logRing struct {
	mu    sync.Mutex
	lines [120]string
	next  int
}

func (r *logRing) printf(format string, args ...any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	message := strings.TrimSuffix(fmt.Sprintf(format, args...), "\n")
	for line := range strings.SplitSeq(message, "\n") {
		r.lines[r.next] = time.Now().Format(time.RFC3339) + " " + line + "\n"
		r.next = (r.next + 1) % len(r.lines)
	}
}

// Track accepted sockets, including HTTP CONNECT sockets that net/http no longer owns.
type localListener struct {
	*net.TCPListener
	tunnel *Tunnel
}

func (l localListener) Accept() (net.Conn, error) {
	conn, err := l.AcceptTCP()
	if err != nil {
		return nil, err
	}
	t := l.tunnel
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.stopped {
		conn.Close()
		return nil, net.ErrClosed
	}
	t.conns[conn] = struct{}{}
	return &localConn{TCPConn: conn, tunnel: t}, nil
}

type localConn struct {
	*net.TCPConn
	tunnel *Tunnel
}

func (c *localConn) Close() error {
	err := c.TCPConn.Close()
	c.tunnel.mu.Lock()
	delete(c.tunnel.conns, c.TCPConn)
	c.tunnel.mu.Unlock()
	return err
}

func (t *Tunnel) serveSOCKS() {
	server := socks5.NewServer(
		socks5.WithResolver(remoteResolver{}),
		socks5.WithRule(socks5.NewPermitConnAndAss()),
		socks5.WithConnectHandle(t.connect),
		socks5.WithAssociateHandle(t.associate),
	)
	ln := proxy.KeepAccepting(localListener{t.socks, t})
	for {
		conn, err := ln.Accept()
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				t.logs.printf("SOCKS5 listener: %v", err)
			}
			return
		}
		t.wg.Go(func() {
			if err := server.ServeConn(conn); err != nil && t.Running() {
				t.logs.printf("SOCKS5: %v", err)
			}
		})
	}
}

const udpTimeout = 5 * time.Minute

// udpTimeouts are sing-box's default UDP timeouts for the protocols it recognizes by
// port. Other ports keep udpTimeout.
var udpTimeouts = map[int]time.Duration{
	53:   10 * time.Second, // DNS
	123:  10 * time.Second, // NTP
	3478: 10 * time.Second, // STUN
	443:  30 * time.Second, // QUIC
}

var errNotConn = errors.New("SOCKS5 writer is not a connection")

// remoteResolver leaves domain names alone, so the hikyaku server resolves them
// instead of the cabin's DNS, and no round trip is spent before the stream opens.
type remoteResolver struct{}

func (remoteResolver) Resolve(ctx context.Context, _ string) (context.Context, net.IP, error) {
	return ctx, nil, nil
}

func (t *Tunnel) connect(ctx context.Context, writer io.Writer, request *socks5.Request) error {
	conn, ok := writer.(net.Conn)
	if !ok {
		return errNotConn
	}
	stream, err := t.client.DialTCP(ctx, toAddr(*request.DestAddr))
	if err != nil {
		socks5.SendReply(writer, statute.RepHostUnreachable, nil)
		return err
	}
	// Reply without waiting for the server, so the app's first bytes ride the stream's
	// first flight.
	if err := socks5.SendReply(writer, statute.RepSuccess, request.LocalAddr); err != nil {
		stream.Close()
		return err
	}
	// go-socks5 parsed the request through request.Reader, which may already hold
	// bytes the client sent right behind it.
	proxy.Relay(&bufferedConn{Conn: conn, reader: request.Reader}, stream, client.DRSOverhead(stream))
	return nil
}

// associate relays a SOCKS5 UDP association over one udp-over-tcp stream. It lasts
// as long as the client's control connection (RFC 1928 section 7), or until no
// packet has passed in either direction for its idle timeout (see udpIdle), and
// udpTimeout before its first packet.
func (t *Tunnel) associate(ctx context.Context, writer io.Writer, request *socks5.Request) error {
	conn, ok := writer.(net.Conn)
	if !ok {
		return errNotConn
	}
	local, _ := request.LocalAddr.(*net.TCPAddr)
	peer, _ := request.RemoteAddr.(*net.TCPAddr)
	if local == nil || peer == nil {
		socks5.SendReply(writer, statute.RepServerFailure, nil)
		return errNotConn
	}
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: local.IP, Zone: local.Zone})
	if err != nil {
		socks5.SendReply(writer, statute.RepServerFailure, nil)
		return err
	}
	defer udp.Close()
	stream, err := t.client.OpenUDP(ctx)
	if err != nil {
		socks5.SendReply(writer, statute.RepServerFailure, nil)
		return err
	}
	defer stream.Close()
	if err := socks5.SendReply(writer, statute.RepSuccess, udp.LocalAddr()); err != nil {
		return err
	}

	t.relayUDP(conn, request.Reader, peer.IP, udp, stream)
	return nil
}

func (t *Tunnel) relayUDP(conn net.Conn, reader io.Reader, peerIP net.IP, udp *net.UDPConn, stream *client.UDPConn) {
	var peerUDP atomic.Pointer[net.UDPAddr]
	var active atomic.Int64 // unix nanoseconds of the last packet either way
	active.Store(time.Now().UnixNano())
	var pumps sync.WaitGroup
	pumps.Go(func() {
		defer conn.Close()
		buf := make([]byte, proxy.MaxPacket)
		var idle time.Duration
		for {
			timeout := cmp.Or(idle, udpTimeout)
			udp.SetReadDeadline(time.Unix(0, active.Load()).Add(timeout))
			n, from, err := udp.ReadFromUDP(buf)
			// A reply that arrived meanwhile moved the deadline on.
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() && time.Since(time.Unix(0, active.Load())) < timeout {
				continue
			}
			if err != nil {
				return
			}
			if !from.IP.Equal(peerIP) {
				continue
			}
			d, err := statute.ParseDatagram(buf[:n])
			if err != nil || d.Frag != 0 {
				continue
			}
			peerUDP.Store(from)
			active.Store(time.Now().UnixNano())
			idle = udpIdle(idle, d.DstAddr.Port)
			if err := stream.WritePacket(toAddr(d.DstAddr), d.Data); err != nil {
				if errors.Is(err, proxy.ErrBadPacket) {
					continue
				}
				return
			}
		}
	})
	pumps.Go(func() {
		defer conn.Close()
		t.receiveUDP(udp, stream, &peerUDP, &active)
	})
	io.Copy(io.Discard, reader)
	udp.Close()
	stream.Close()
	pumps.Wait()
}

func (t *Tunnel) receiveUDP(udp *net.UDPConn, stream *client.UDPConn, peerUDP *atomic.Pointer[net.UDPAddr], active *atomic.Int64) {
	buf := make([]byte, proxy.MaxPacket)
	for {
		source, payload, err := stream.ReadPacket(buf)
		if errors.Is(err, proxy.ErrBadPacket) {
			continue
		}
		if err != nil {
			var failed *proxy.ResultError
			if errors.As(err, &failed) {
				t.logs.printf("udp: %v", err)
			}
			return
		}
		if to := peerUDP.Load(); to != nil {
			reply := statute.Datagram{DstAddr: toSpec(source), Data: payload}
			if _, err := udp.WriteToUDP(reply.Bytes(), to); err == nil {
				active.Store(time.Now().UnixNano())
			}
		}
	}
}

// udpIdle returns an association's idle timeout once it has also sent to port, given
// its timeout so far (0 before its first packet). One association can carry packets to
// many destinations, so it keeps the longest timeout among them.
func udpIdle(current time.Duration, port int) time.Duration {
	timeout, ok := udpTimeouts[port]
	if !ok {
		timeout = udpTimeout
	}
	return max(current, timeout)
}

func toAddr(spec statute.AddrSpec) proxy.Addr {
	if spec.FQDN != "" {
		return proxy.Addr{Domain: spec.FQDN, Port: uint16(spec.Port)}
	}
	ip, _ := netip.AddrFromSlice(spec.IP)
	return proxy.Addr{IP: ip.Unmap(), Port: uint16(spec.Port)}
}

func toSpec(addr proxy.Addr) statute.AddrSpec {
	if addr.Domain != "" {
		return statute.AddrSpec{FQDN: addr.Domain, Port: int(addr.Port), AddrType: statute.ATYPDomain}
	}
	spec := statute.AddrSpec{IP: addr.IP.AsSlice(), Port: int(addr.Port), AddrType: statute.ATYPIPv6}
	if addr.IP.Is4() {
		spec.AddrType = statute.ATYPIPv4
	}
	return spec
}

type bufferedConn struct {
	net.Conn
	reader io.Reader
}

func (c *bufferedConn) Read(b []byte) (int, error) {
	return c.reader.Read(b)
}

// SetLinger lets proxy.Relay reset the app's connection when its stream fails.
func (c *bufferedConn) SetLinger(sec int) error {
	if l, ok := c.Conn.(interface{ SetLinger(sec int) error }); ok {
		return l.SetLinger(sec)
	}
	return nil
}

// CloseWrite lets proxy.Relay half-close the app's connection.
func (c *bufferedConn) CloseWrite() error {
	if w, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return w.CloseWrite()
	}
	return nil
}
