package client

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SukkaW/hikyaku/internal/testutil"
	"github.com/SukkaW/hikyaku/proxy"
	"github.com/xtaci/smux"
)

// Each peer accepts exactly one carrier. It keeps the smux session alive after
// FIN so an observed carrier close cannot be caused by the echo handler exiting.
type poolPeer struct {
	addr      string
	transport *proxy.ServerTransport
	wrapped   chan error
	hello     chan error
	sni       string // published by wrapped
}

func newPoolPeer(t *testing.T, cfg proxy.ServerTransportConfig, psk string, allowHello <-chan struct{}) *poolPeer {
	t.Helper()
	transport, err := proxy.NewServerTransport(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	peer := &poolPeer{addr: ln.Addr().String(), transport: transport, wrapped: make(chan error, 1), hello: make(chan error, 1)}
	done := make(chan struct{})
	ctx := t.Context()
	go func() {
		defer close(done)
		raw, err := ln.Accept()
		ln.Close()
		if err != nil {
			return
		}
		defer raw.Close()
		stop := context.AfterFunc(ctx, func() { raw.Close() })
		defer stop()
		conn, err := transport.Wrap(ctx, raw)
		if tc, ok := conn.(interface{ ConnectionState() tls.ConnectionState }); ok {
			peer.sni = tc.ConnectionState().ServerName
		}
		peer.wrapped <- err
		if err != nil {
			return
		}
		if allowHello != nil {
			select {
			case <-allowHello:
			case <-ctx.Done():
				return
			}
		}
		pc, err := proxy.ServerHandshake(conn, []byte(psk), proxy.NewReplayFilter())
		peer.hello <- err
		if err == nil {
			servePoolEcho(t, pc)
		}
	}()
	t.Cleanup(func() { ln.Close(); <-done })
	return peer
}

func servePoolEcho(t *testing.T, pc *proxy.Conn) {
	session, err := smux.Server(pc, proxy.MuxConfig())
	if err != nil {
		t.Error(err)
		return
	}
	defer session.Close()
	for {
		s, err := session.AcceptStream()
		if err != nil {
			return
		}
		if _, _, err := proxy.ReadRequest(s); err == nil && proxy.WriteAck(s) == nil && proxy.WriteResult(s, proxy.ResultOK, "") == nil {
			io.Copy(s, s)
		}
		s.Close()
	}
}

func poolStep(t *testing.T, step string, ch <-chan error) error {
	t.Helper()
	select {
	case err := <-ch:
		return err
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", step)
		return nil
	}
}

func (peer *poolPeer) client(t *testing.T, cfg proxy.ClientTransportConfig) *proxy.ClientTransport {
	t.Helper()
	cfg.Mode, cfg.ServerAddr = peer.transport.Mode(), peer.addr
	transport, err := proxy.NewClientTransport(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return transport
}

func poolAutoCert(t *testing.T, mode string) proxy.ServerTransportConfig {
	return proxy.ServerTransportConfig{Mode: mode, AutoCert: true, AutoCertPath: filepath.Join(t.TempDir(), "identity.pem")}
}

func newTestPool(t *testing.T, server string, psk []byte, carriers int) *pool {
	t.Helper()
	p := newPool(server, psk, carriers)
	t.Cleanup(p.close)
	return p
}

// Supply the one opened slot directly: these tests need no perpetual maintain loop.
func singleCarrierPool(t *testing.T, peer *poolPeer, psk string, cfg proxy.ClientTransportConfig) (*pool, *carrier) {
	t.Helper()
	p := newPoolWithTransport(peer.addr, []byte(psk), 1, peer.client(t, cfg))
	t.Cleanup(p.close)
	c, err := p.dial()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.session.Close() })
	p.mu.Lock()
	p.opened, p.carriers[0] = 1, c
	p.mu.Unlock()
	return p, c
}

func poolEchoStream(t *testing.T, p *pool) *replayStream {
	t.Helper()
	s, err := newReplayStream(t.Context(), p, proxy.Addr{Domain: "echo.test", Port: 80})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func poolEcho(t *testing.T, s *replayStream, msg string) {
	t.Helper()
	if err := s.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(s, msg); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(s, got); err != nil || string(got) != msg {
		t.Fatalf("echo: got %q, want %q (err %v)", got, msg, err)
	}
}

func TestPoolTransport(t *testing.T) {
	const psk = "transport-test"
	named := testutil.NamedCert(t, "origin.test")
	for _, tc := range []struct {
		name string
		srv  proxy.ServerTransportConfig
		cfg  proxy.ClientTransportConfig
	}{
		{"decoupled names", named, proxy.ClientTransportConfig{ServerName: "edge.test", VerifyName: "origin.test", CAFile: named.CertFile}},
		{"pinned auto cert", poolAutoCert(t, proxy.TransportTLS), proxy.ClientTransportConfig{}},
		{"insecure", poolAutoCert(t, proxy.TransportTLS), proxy.ClientTransportConfig{Insecure: true}},
		{"WebSocket over TLS", poolAutoCert(t, proxy.TransportWS), proxy.ClientTransportConfig{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			peer := newPoolPeer(t, tc.srv, psk, nil)
			if tc.cfg == (proxy.ClientTransportConfig{}) {
				tc.cfg.Pin = peer.transport.Pin()
			}
			p, c := singleCarrierPool(t, peer, psk, tc.cfg)
			if err := poolStep(t, "outer handshake", peer.wrapped); err != nil || peer.sni != tc.cfg.ServerName {
				t.Fatalf("outer handshake: SNI %q, want %q (err %v)", peer.sni, tc.cfg.ServerName, err)
			}
			stream := poolEchoStream(t, p)
			wantOverhead := 22
			if peer.transport.Mode() == proxy.TransportWS {
				wantOverhead = 30
			}
			if got := DRSOverhead(stream); got != wantOverhead {
				t.Errorf("relay overhead = %d, want %d", got, wantOverhead)
			}
			poolEcho(t, stream, "stream payload")
			if !c.conn.Acked() {
				t.Fatal("stream answered without Hikyaku acknowledgement")
			}
		})
	}
}

func TestPoolTransportRejectsUntrustedPeer(t *testing.T) {
	const psk = "trust-test"
	named := testutil.NamedCert(t, "origin.test")
	for name, cfg := range map[string]proxy.ClientTransportConfig{
		"wrong name": {CAFile: named.CertFile, VerifyName: "wrong.test"},
		"wrong pin":  {Pin: "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="},
	} {
		t.Run(name, func(t *testing.T) {
			peer := newPoolPeer(t, named, psk, nil)
			p := newPoolWithTransport(peer.addr, []byte(psk), 1, peer.client(t, cfg))
			t.Cleanup(p.close)
			c, err := p.dial()
			if c != nil {
				c.session.Close()
			}
			if err == nil || !strings.Contains(err.Error(), "transport:") {
				t.Fatalf("dial error = %v, want transport failure", err)
			}
			if err := poolStep(t, "server TLS rejection", peer.wrapped); err == nil {
				t.Fatal("server reached the Hikyaku hello after a failed trust check")
			}
		})
	}
}

func TestPoolTransportWrongPSK(t *testing.T) {
	peer := newPoolPeer(t, poolAutoCert(t, proxy.TransportTLS), "right", nil)
	_, c := singleCarrierPool(t, peer, "wrong", proxy.ClientTransportConfig{Pin: peer.transport.Pin()})
	if err := poolStep(t, "TLS", peer.wrapped); err != nil {
		t.Fatal(err)
	}
	if err := poolStep(t, "Hikyaku rejection", peer.hello); err == nil {
		t.Fatal("server accepted the wrong PSK")
	}
	waitFor(t, "client to observe rejection", func() bool { return c.conn.ReadErr() != nil })
	if c.conn.Acked() {
		t.Fatal("TLS success counted as a Hikyaku acknowledgement")
	}
}

func TestPoolReload(t *testing.T) {
	first := newPoolPeer(t, poolAutoCert(t, proxy.TransportTLS), "old key", nil)
	p, old := singleCarrierPool(t, first, "old key", proxy.ClientTransportConfig{Pin: first.transport.Pin(), ServerName: "old.test"})
	stream := poolEchoStream(t, p)
	poolEcho(t, stream, "before reload")
	if err := poolStep(t, "old TLS", first.wrapped); err != nil || first.sni != "old.test" {
		t.Fatalf("old handshake: SNI %q, err %v", first.sni, err)
	}

	// Model an opener paused after selection but before smux registers its stream.
	p.mu.Lock()
	old.pendingOpens++
	reserved := old.state
	p.mu.Unlock()
	reloadWhileServing(t, p, stream)
	fresh := poolEchoStream(t, p)
	c := fresh.stream().c
	t.Cleanup(func() { c.session.Close() })
	p.mu.Lock()
	staleOpen := p.reservationValid(old, reserved)
	rotated := c.id > old.id && c == p.carriers[0] && c.gen == old.gen+1 && c.gen == p.snap.gen && c.state == carrierActive && c.pendingOpens == 0
	draining := old.state == carrierDraining && slices.Contains(p.standby, old) && old.pendingOpens == 1
	p.mu.Unlock()
	if staleOpen {
		t.Fatal("opener published a lease on the drained generation")
	}
	if !rotated || !draining || !c.conn.Acked() {
		t.Fatalf("reload state: rotated=%v draining=%v acked=%v", rotated, draining, c.conn.Acked())
	}
	poolEcho(t, fresh, "new generation")
	poolEcho(t, stream, "old stream still works")
	if a, state := stream.snapshot(); state != replayPassThrough || a.stream.c != old {
		t.Fatal("original stream was replayable or moved to another carrier")
	}
	stream.Close()
	select {
	case <-old.session.CloseChan():
		t.Fatal("old carrier retired with a pending open")
	case <-time.After(2 * healthCheck):
	}
	p.mu.Lock()
	old.pendingOpens--
	p.mu.Unlock()
	waitFor(t, "old carrier to retire after the final stream and reservation", old.session.IsClosed)
}

func reloadWhileServing(t *testing.T, p *pool, stream *replayStream) {
	t.Helper()
	old := stream.stream().c
	allowHello := make(chan struct{})
	next := newPoolPeer(t, poolAutoCert(t, proxy.TransportTLS), "new key", allowHello)
	transport := next.client(t, proxy.ClientTransportConfig{Pin: next.transport.Pin(), ServerName: "new.test"})
	reloaded := make(chan error, 1)
	go func() { reloaded <- p.reload(next.addr, []byte("new key"), transport) }()
	if err := poolStep(t, "replacement TLS", next.wrapped); err != nil || next.sni != "new.test" {
		t.Fatalf("replacement handshake: SNI %q, err %v", next.sni, err)
	}
	poolEcho(t, stream, "while replacement awaits its hello")
	p.mu.Lock()
	stillServing := p.carriers[0] == old && p.snap.gen == old.gen && old.state != carrierDraining
	p.mu.Unlock()
	if !stillServing {
		t.Fatal("working carrier changed before the replacement's Hikyaku acknowledgement")
	}
	close(allowHello)
	if err := poolStep(t, "reload", reloaded); err != nil {
		t.Fatal(err)
	}
}

func TestPoolReloadRejected(t *testing.T) {
	first := newPoolPeer(t, poolAutoCert(t, proxy.TransportTLS), "old key", nil)
	p, old := singleCarrierPool(t, first, "old key", proxy.ClientTransportConfig{Pin: first.transport.Pin()})
	stream := poolEchoStream(t, p)
	poolEcho(t, stream, "before rejected reload")
	p.mu.Lock()
	before := p.snap
	p.mu.Unlock()
	next := newPoolPeer(t, poolAutoCert(t, proxy.TransportTLS), "new key", nil)
	if err := p.reload(next.addr, []byte("wrong key"), next.client(t, proxy.ClientTransportConfig{Pin: next.transport.Pin()})); err == nil {
		t.Fatal("reload accepted a TLS-verified carrier with the wrong PSK")
	}
	if err := poolStep(t, "replacement TLS", next.wrapped); err != nil {
		t.Fatal(err)
	}
	if err := poolStep(t, "replacement hello rejection", next.hello); err == nil {
		t.Fatal("replacement accepted the wrong PSK")
	}
	p.mu.Lock()
	unchanged := p.snap.gen == before.gen && p.snap.server == before.server && p.snap.transport == before.transport && string(p.snap.psk) == "old key"
	active := p.carriers[0] == old && old.state != carrierDraining && len(p.standby) == 0
	p.mu.Unlock()
	if !unchanged || !active || p.pick() != old {
		t.Fatalf("failed reload altered working pool: unchanged snapshot=%v active=%v", unchanged, active)
	}
	poolEcho(t, stream, "after rejected reload")
}

func TestPoolReloadRollsOpenedSlots(t *testing.T) {
	const psk = "rolling-test"
	server := fakeServer(t, psk, func(_ *proxy.Conn, s *smux.Session) {
		defer s.Close()
		s.AcceptStream() // wait for the carrier to retire
	})
	p := newTestPool(t, server, []byte(psk), 3)
	p.opened = len(p.carriers)
	old := make([]*carrier, p.opened)
	for i := range old {
		c, err := p.dial()
		if err != nil {
			t.Fatal(err)
		}
		defer c.session.Close()
		p.set(i, c)
		old[i] = c
	}
	if err := p.reload(server, []byte(psk), p.snapshot().transport); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "all opened slots to rotate", func() bool {
		p.mu.Lock()
		defer p.mu.Unlock()
		for i, c := range p.carriers {
			if c == nil || c.gen != old[i].gen+1 || !c.conn.Acked() {
				return false
			}
		}
		return true
	})
	// Complete a private roll dial after its observed owner has been displaced.
	candidate, err := p.dialAcked(p.snapshot())
	if err != nil {
		t.Fatal(err)
	}
	defer p.discard(candidate)
	p.mu.Lock()
	swapped := p.swap(1, old[1], candidate)
	p.mu.Unlock()
	if swapped {
		t.Fatal("stale roller replaced a newer slot owner")
	}
	for i, c := range old {
		var lastPing time.Time
		if _, v := p.watchSample(c, time.Now(), &lastPing, true); v != closed || !lastPing.IsZero() {
			t.Fatalf("stale watcher pinged or watched replacement in slot %d", i)
		}
		if p.remove(c, silent) || p.remove(c, closed) || p.set(i, c) {
			t.Fatalf("stale watcher or dial overwrote replacement in slot %d", i)
		}
	}
	p.mu.Lock()
	fresh := slices.Clone(p.carriers)
	p.mu.Unlock()
	for _, c := range fresh {
		c.session.Close()
	}
}

func TestPoolCarrierTransitions(t *testing.T) {
	allowed := map[carrierState][]carrierState{
		carrierEarly:     {carrierActive, carrierDraining, carrierClosed},
		carrierVerifying: {carrierActive, carrierStandby, carrierClosed},
		carrierActive:    {carrierStandby, carrierDraining, carrierClosed},
		carrierStandby:   {carrierDraining, carrierClosed},
		carrierDraining:  {carrierClosed},
	}
	p := &pool{}
	p.mu.Lock()
	defer p.mu.Unlock()
	for from := carrierEarly; from <= carrierClosed; from++ {
		for to := carrierEarly; to <= carrierClosed; to++ {
			c := &carrier{state: from}
			want := slices.Contains(allowed[from], to)
			if ok := p.transitionCarrier(c, to); ok != want || ok && c.state != to || !ok && c.state != from {
				t.Errorf("%s -> %s: accepted=%t, final=%s", from, to, ok, c.state)
			}
		}
	}
}

func TestPoolDrainingNeverPicked(t *testing.T) {
	peer := newPoolPeer(t, poolAutoCert(t, proxy.TransportTLS), "drain", nil)
	p, old := singleCarrierPool(t, peer, "drain", proxy.ClientTransportConfig{Pin: peer.transport.Pin()})
	waitFor(t, "old carrier acknowledgement", old.conn.Acked)
	p.mu.Lock()
	p.transitionCarrier(old, carrierDraining)
	p.mu.Unlock()
	if p.pick() != nil {
		t.Fatal("picked a drain-only active carrier")
	}
	p.mu.Lock()
	p.carriers[0], p.standby = nil, []*carrier{old}
	p.mu.Unlock()
	if p.pick() != nil {
		t.Fatal("picked a drain-only standby in the absence of an active carrier")
	}
}

func TestPoolRetiresSilentStandbyWithOpenStream(t *testing.T) {
	const psk = "silent-standby"
	p := newTestPool(t, fakeServer(t, psk, func(*proxy.Conn, *smux.Session) {}), []byte(psk), 1)
	p.opened = 1 // no maintainer or replacement
	c, err := p.dial()
	if err != nil {
		t.Fatal(err)
	}
	defer c.session.Close()
	if !p.set(0, c) {
		t.Fatal("could not publish carrier")
	}
	waitFor(t, "carrier acknowledgement", c.conn.Acked)
	s, err := c.session.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	c.mu.Lock()
	c.pings[c.nextPing] = ping{sent: time.Now().Add(-deadAfter)}
	c.nextPing++
	c.mu.Unlock()
	if !p.remove(c, silent) {
		t.Fatal("could not move carrier to standby")
	}
	waitFor(t, "silent carrier to retire with an open stream", c.session.IsClosed)
}

func TestPoolDisplaceOutsideLock(t *testing.T) {
	peer := newPoolPeer(t, poolAutoCert(t, proxy.TransportTLS), "displace", nil)
	p, c := singleCarrierPool(t, peer, "displace", proxy.ClientTransportConfig{Pin: peer.transport.Pin()})
	waitFor(t, "carrier acknowledged", c.conn.Acked)
	s, err := p.openStream(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	late, err := p.openStream(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer late.Close()
	called := false
	s.track(func() {
		if !p.mu.TryLock() {
			t.Fatal("callback under pool lock")
		}
		defer p.mu.Unlock()
		called = true
		if c.state != carrierStandby || p.carriers[0] != nil {
			t.Fatal("notified before displacement committed")
		}
	})
	if !p.remove(c, silent) || !called {
		t.Fatal("missing displacement")
	}
	lateCalled := make(chan error, 1)
	late.track(func() { lateCalled <- nil })
	poolStep(t, "late displacement callback", lateCalled)
}

func TestPoolVerifyingNeverPicked(t *testing.T) {
	peer := newPoolPeer(t, poolAutoCert(t, proxy.TransportTLS), "private", nil)
	p := newPoolWithTransport(peer.addr, []byte("private"), 1, peer.client(t, proxy.ClientTransportConfig{Pin: peer.transport.Pin()}))
	t.Cleanup(p.close)
	c, err := p.dialAcked(p.snapshot())
	if err != nil {
		t.Fatal(err)
	}
	defer p.discard(c)
	p.opened = 1
	// Even accidental slice membership cannot make a verifying carrier selectable.
	p.carriers[0], p.standby = c, []*carrier{c}
	if p.pick() != nil {
		t.Fatal("picked private acknowledged candidate")
	}
}

func TestPoolPreludeFailureSticky(t *testing.T) {
	const psk = "result-error"
	p := newTestPool(t, fakeServer(t, psk, func(_ *proxy.Conn, session *smux.Session) {
		defer session.Close()
		s, err := session.AcceptStream()
		if err != nil {
			return
		}
		defer s.Close()
		proxy.WriteAck(s)
		proxy.WriteResult(s, proxy.ResultRefused, "destination refused")
		// A second valid prelude would be consumed if Read incorrectly restarted.
		proxy.WriteAck(s)
		proxy.WriteResult(s, proxy.ResultOK, "")
		s.Write([]byte("not payload"))
		io.Copy(io.Discard, s)
	}), []byte(psk), 1)
	p.opened = 1
	c, err := p.dial()
	if err != nil {
		t.Fatal(err)
	}
	defer c.session.Close()
	p.set(0, c)
	s, err := p.openStream(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 1)
	n, first := io.Copy(io.Discard, s)
	var refused *proxy.ResultError
	if n != 0 || !errors.As(first, &refused) || refused.Code != proxy.ResultRefused {
		t.Fatalf("copy: %d bytes, %v; want no payload and a refused result", n, first)
	}
	if n, err := s.Read(buf); n != 0 || err != first || s.prelude != preludeFailed {
		t.Fatalf("second read: %d, %v", n, err)
	}
}

func TestPoolKeepsSpare(t *testing.T) {
	psk := "spare-carrier-test"
	p := newTestPool(t, testutil.StartServer(t, psk), []byte(psk), 4)

	// The first stream rides the first carrier while it is still unacknowledged.
	first, err := p.openStream(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	first.Close()
	waitFor(t, "first carrier acknowledged", func() bool { return p.acked() >= 1 })

	second, err := p.openStream(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	waitFor(t, "an idle spare beside the busy carrier", func() bool { return p.acked() >= 2 })
	p.mu.Lock()
	opened := p.opened
	p.mu.Unlock()
	if opened != 2 {
		t.Fatalf("opened %d slots, want 2: one busy carrier and one spare", opened)
	}
}

func TestQuickestSkipsGoingAway(t *testing.T) {
	psk := "goaway-pick-test"
	p := newTestPool(t, testutil.StartServer(t, psk), []byte(psk), 4)
	first, err := p.openStream(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	first.Close()
	waitFor(t, "first carrier acknowledged", func() bool { return p.acked() >= 1 })
	second, err := p.openStream(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	waitFor(t, "two acknowledged carriers", func() bool { return p.acked() >= 2 })
	p.mu.Lock()
	defer p.mu.Unlock()
	carriers := p.carriers
	for _, c := range carriers {
		if c != nil {
			p.promote(c)
		}
	}
	// Between GOAWAY and the next health check the carrier is still in its slot; mark
	// the one that would be picked.
	going := quickest(carriers)
	if going == nil {
		t.Fatal("no carrier picked")
	}
	reason := "test"
	going.goaway.Store(&reason)
	for range 20 {
		c := quickest(carriers)
		if c == nil {
			t.Fatal("picked no carrier, want the one whose server is not going away")
		}
		if c.goaway.Load() != nil {
			t.Fatalf("picked carrier %d, whose server is going away", c.slot)
		}
	}
}

// A carrier whose server is going away takes no new stream even when nothing else is
// left, such as before its acknowledgement or before watch moves it to standby.
func TestPickSkipsGoingAway(t *testing.T) {
	psk := "goaway-fallback-test"
	p := newTestPool(t, testutil.StartServer(t, psk), []byte(psk), 1)
	p.opened = 1 // the test supplies the carrier itself, so no health check moves it
	c, err := p.dial()
	if err != nil {
		t.Fatal(err)
	}
	defer c.session.Close()
	p.set(0, c)
	reason := "test"
	c.goaway.Store(&reason)
	if got := p.pick(); got != nil {
		t.Fatalf("picked carrier %d, whose server is going away", got.slot)
	}
}

func TestPoolWarm(t *testing.T) {
	const psk = "warm-pool-test"
	server := testutil.StartServer(t, psk)
	for _, tc := range []struct {
		name       string
		warm, want int
	}{
		{"build default", 0, defaultWarmCarriers},
		{"single", -1, 1},
		{"capped", 5, 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newTestClient(t, Options{Server: server, PSK: []byte(psk), Carriers: 4, WarmCarriers: tc.warm})
			c.Warm()
			c.Warm() // Repeated warm-up must not open additional slots.
			p := c.pool
			p.mu.Lock()
			opened := p.opened
			p.mu.Unlock()
			if opened != tc.want {
				t.Fatalf("opened %d slots, want %d", opened, tc.want)
			}
			waitFor(t, "warm carriers acknowledged without any request", func() bool { return p.acked() == tc.want })
		})
	}
}

func TestPoolWarmAndGrow(t *testing.T) {
	const psk = "warm-grow-test"
	c := newTestClient(t, Options{Server: testutil.StartServer(t, psk), PSK: []byte(psk), Carriers: 4, WarmCarriers: 2})
	p := c.pool
	c.Warm()
	waitFor(t, "two warm carriers acknowledged without any request", func() bool { return p.acked() == 2 })

	open := func() *carrierStream {
		s, err := p.openStream(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		return s
	}
	first := open()
	p.mu.Lock()
	opened := p.opened
	p.mu.Unlock()
	if opened != 2 {
		t.Fatalf("opened %d slots with a warm carrier still in reserve, want 2", opened)
	}
	if second := open(); second.c == first.c {
		t.Fatal("second stream shares a busy carrier instead of using the idle one")
	}
	waitFor(t, "a third carrier acknowledged to replace the used spare", func() bool { return p.acked() == 3 })
}

// A carrier that fails to open a stream after it was picked hands the request to the
// next usable one instead of failing it.
func TestOpenStreamRetriesAnotherCarrier(t *testing.T) {
	psk := "open-retry-test"
	silent, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { silent.Close() })
	go func() {
		for {
			conn, err := silent.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { conn.Close() })
		}
	}()
	broken, err := newTestPool(t, silent.Addr().String(), []byte(psk), 1).dial()
	if err != nil {
		t.Fatal(err)
	}
	defer broken.session.Close()
	// Its writes now fail while its reads, and so the carrier, stay up.
	if err := broken.conn.Conn.(*dialCloseConn).Conn.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}

	p := newTestPool(t, testutil.StartServer(t, psk), []byte(psk), 2)
	p.opened = 2 // the test supplies the carriers itself
	p.set(0, broken)
	type opened struct {
		s   *carrierStream
		err error
	}
	done := make(chan opened, 1)
	go func() {
		s, err := p.openStream(t.Context())
		if err == nil {
			s.Close()
		}
		done <- opened{s, err}
	}()
	good, err := p.dial()
	if err != nil {
		t.Fatal(err)
	}
	defer good.session.Close()
	good.slot = 1
	waitFor(t, "the good carrier acknowledged", good.conn.Acked)
	time.Sleep(100 * time.Millisecond) // so the broken carrier is tried first
	p.set(1, good)
	select {
	case o := <-done:
		if o.err != nil {
			t.Fatalf("openStream failed with %v, want the stream on the good carrier", o.err)
		}
		if o.s.c != good {
			t.Fatalf("stream opened on carrier %d, want the good one", o.s.c.slot)
		}
	case <-time.After(carrierWait):
		t.Fatal("openStream never returned")
	}
}

// A burst that arrives while the first carrier is still connecting, as when Surge
// starts the client and sends requests at once, waits for it instead of failing.
func TestPoolWarmBurst(t *testing.T) {
	psk := "warm-burst-test"
	p := newTestPool(t, testutil.StartServer(t, psk), []byte(psk), 4)
	p.warm()
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s, err := p.openStream(t.Context())
			if err != nil {
				t.Error(err)
				return
			}
			s.Close()
		}()
	}
	wg.Wait()
}

// Streams opened at once on one carrier reach the server in stream id order, which
// the server's handling of a RESET that overtakes its stream's SYN relies on.
func TestPoolWakesWaiters(t *testing.T) {
	psk := "wake-waiters-test"
	p := newTestPool(t, testutil.StartServer(t, psk), []byte(psk), 1)
	p.opened = 1 // the test supplies the carrier itself, so it decides when one appears
	done := make(chan error, 1)
	go func() {
		s, err := p.openStream(t.Context())
		if err == nil {
			s.Close()
		}
		done <- err
	}()
	time.Sleep(100 * time.Millisecond)
	c, err := p.dial()
	if err != nil {
		t.Fatal(err)
	}
	defer c.session.Close()
	appeared := time.Now()
	p.set(0, c)
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
		if waited := time.Since(appeared); waited >= healthCheck/2 {
			t.Fatalf("waiter woke %s after the carrier appeared, so it relied on the %s fallback", waited, healthCheck)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("waiter never woke")
	}
}

func (p *pool) acked() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := 0
	for _, c := range p.carriers {
		if c != nil && c.conn.Acked() {
			n++
		}
	}
	return n
}

func TestPingInterval(t *testing.T) {
	cases := []struct {
		name                   string
		sinceData, sinceStream time.Duration
		streams                int
		want                   time.Duration
	}{
		{"data flowing", 0, time.Hour, 1, busyPing},
		{"quiet with a stream open", time.Second, time.Hour, 1, warmPing},
		{"quiet soon after a stream closed", time.Second, 10 * time.Second, 0, warmPing},
		{"idle", time.Minute, time.Minute, 0, coldPing},
	}
	for _, c := range cases {
		if got := pingInterval(c.sinceData, c.sinceStream, c.streams); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
}

type closeCountingDialConn struct {
	net.Conn
	closes atomic.Int32
}

func (c *closeCountingDialConn) Close() error {
	c.closes.Add(1)
	return c.Conn.Close()
}

func TestHandshakeCancellationClosesRawOnce(t *testing.T) {
	raw, peer := net.Pipe()
	defer raw.Close()
	defer peer.Close()
	if err := peer.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	counted := &closeCountingDialConn{Conn: raw}
	p := newPool("test", bytes.Repeat([]byte{1}, 32), 1)
	defer p.cancel()
	p.dialContext = func(context.Context, string, string) (net.Conn, error) { return counted, nil }
	done := make(chan error, 1)
	go func() { _, err := p.handshake(p.snap); done <- err }()
	if _, err := io.ReadFull(peer, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	p.cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("handshake: %v, want cancellation", err)
	}
	if n := counted.closes.Load(); n != 1 {
		t.Fatalf("raw socket closed %d times, want once", n)
	}
}

// A write to a stream the server reset fails as a reset, so the relay ends the app's
// connection without sending a RESET back.
func TestWriteAfterResetIsReset(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	client, err := smux.Client(clientConn, proxy.MuxConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, err := smux.Server(serverConn, proxy.MuxConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	st, err := client.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	go server.AcceptStream()
	c := &carrier{}
	s := c.newStream(st)
	c.control(proxy.CtrlReset, proxy.ResetBody(st.ID(), proxy.ResetAborted))
	deadline := time.Now().Add(5 * time.Second)
	for {
		_, err := s.Write([]byte("late"))
		if errors.Is(err, proxy.ErrReset) {
			return
		}
		if err != nil || time.Now().After(deadline) {
			t.Fatalf("write after RESET: %v, want proxy.ErrReset", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestChoose(t *testing.T) {
	ms := time.Millisecond
	cases := []struct {
		name    string
		waits   []time.Duration
		streams []int
		want    int
	}{
		{"a clearly quicker carrier beats fewer streams", []time.Duration{600 * ms, 1200 * ms}, []int{3, 0}, 0},
		{"within the band, fewest streams wins", []time.Duration{600 * ms, 700 * ms}, []int{3, 0}, 1},
		{"the band is at least minWaitBand", []time.Duration{30 * ms, 45 * ms}, []int{2, 0}, 1},
		{"just outside a small band", []time.Duration{30 * ms, 60 * ms}, []int{2, 0}, 0},
		{"an unknown wait counts as tied", []time.Duration{-1, 600 * ms}, []int{0, 2}, 0},
		{"all unknown falls back to fewest streams", []time.Duration{-1, -1}, []int{1, 0}, 1},
		{"equal carriers keep slot order", []time.Duration{600 * ms, 600 * ms}, []int{1, 1}, 0},
	}
	for _, c := range cases {
		if got := choose(c.waits, c.streams); got != c.want {
			t.Errorf("%s: chose %d, want %d", c.name, got, c.want)
		}
	}
}

func TestExpectedWait(t *testing.T) {
	now := time.Now()
	c := &carrier{pings: make(map[uint32]ping), waiting: make(map[*carrierStream]time.Time)}
	if got := c.expectedWait(now); got >= 0 {
		t.Fatalf("no samples and nothing outstanding: %s, want unknown", got)
	}
	c.sample(600 * time.Millisecond)
	if got := c.expectedWait(now); got != 600*time.Millisecond {
		t.Fatalf("latest round trip only: %s, want 600ms", got)
	}
	c.pings[1] = ping{sent: now.Add(-2 * time.Second)}
	if got := c.expectedWait(now); got != 2*time.Second {
		t.Fatalf("with a ping unanswered for 2s: %s, want 2s", got)
	}
	delete(c.pings, 1)
	c.waiting[&carrierStream{}] = now.Add(-time.Second)
	if got := c.expectedWait(now); got != time.Second {
		t.Fatalf("with an acknowledgement 1s overdue: %s, want 1s", got)
	}
}

func TestQuietSamples(t *testing.T) {
	c := &carrier{pings: make(map[uint32]ping)}
	pong := func(id uint32) { c.control(proxy.CtrlPong, binary.BigEndian.AppendUint32(nil, id)) }
	c.pings[1] = ping{sent: time.Now(), quiet: true}
	c.pings[2] = ping{sent: time.Now(), quiet: false}
	pong(1)
	pong(2)
	if len(c.quiet) != 1 {
		t.Fatalf("%d quiet samples, want only the quiet ping's", len(c.quiet))
	}

	now := time.Now()
	ms := time.Millisecond
	c.quiet = []sample{{now.Add(-quietWindow - time.Second), 100 * ms}, {now, 900 * ms}, {now, 600 * ms}}
	if _, ok := c.quietMedian(now); ok {
		t.Fatal("judged from 2 recent samples; one is older than the window")
	}
	c.quiet = append(c.quiet, sample{now, 700 * ms})
	if got, ok := c.quietMedian(now); !ok || got != 700*ms {
		t.Fatalf("median %s, %v; want 700ms from the 3 recent samples", got, ok)
	}
}

func TestSlowerThan(t *testing.T) {
	ms := time.Millisecond
	cases := []struct {
		name       string
		mine, best time.Duration
		want       bool
	}{
		{"GEO, under half the best", 900 * ms, 620 * ms, false},
		{"GEO, over half the best", 1000 * ms, 620 * ms, true},
		{"Starlink, under the 200 ms floor", 220 * ms, 30 * ms, false},
		{"Starlink, over the 200 ms floor", 240 * ms, 30 * ms, true},
	}
	for _, c := range cases {
		if got := slowerThan(c.mine, c.best); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

func TestReplyDeadline(t *testing.T) {
	ms := time.Millisecond
	c := &carrier{}
	if got := c.replyDeadline(); got != maxReplyDeadline {
		t.Fatalf("before any round trip: %s, want %s", got, maxReplyDeadline)
	}
	c.sample(620 * ms)
	if got := c.replyDeadline(); got != maxReplyDeadline {
		t.Fatalf("after one 620ms round trip: %s, want the %s cap, which 5 round trips pass", got, maxReplyDeadline)
	}
	mid := &carrier{}
	mid.sample(300 * ms)
	if got := mid.replyDeadline(); got != 1500*ms {
		t.Fatalf("after one 300ms round trip: %s, want 5 round trips, above 300ms + 4 x 150ms", got)
	}
	steady := &carrier{}
	for range 50 {
		steady.sample(30 * ms)
	}
	if got := steady.replyDeadline(); got != minReplyDeadline {
		t.Fatalf("steady 30ms round trips: %s, want the %s floor", got, minReplyDeadline)
	}
	jumpy := &carrier{}
	for i := range 50 {
		jumpy.sample(time.Duration(500+2000*(i%2)) * ms)
	}
	if got := jumpy.replyDeadline(); got != maxReplyDeadline {
		t.Fatalf("round trips swinging 500-2500ms: %s, want the %s cap", got, maxReplyDeadline)
	}
}

// fakeServer accepts carriers and runs smux on them like the real server, but answers
// no pings; onCarrier runs for each one.
func fakeServer(t *testing.T, psk string, onCarrier func(*proxy.Conn, *smux.Session)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { conn.Close() })
			go func() {
				c, err := proxy.ServerHandshake(conn, []byte(psk), proxy.NewReplayFilter())
				if err != nil {
					return
				}
				session, err := smux.Server(c, proxy.MuxConfig())
				if err != nil {
					return
				}
				onCarrier(c, session)
			}()
		}
	}()
	return ln.Addr().String()
}

func (p *pool) standing() []*carrier {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]*carrier(nil), p.standby...)
}

func TestUnansweredPingStandsBy(t *testing.T) {
	psk := "unanswered-ping-test"
	p := newTestPool(t, fakeServer(t, psk, func(*proxy.Conn, *smux.Session) {}), []byte(psk), 1)
	p.warm()
	waitFor(t, "the carrier acknowledged", func() bool { return p.acked() == 1 })
	deadline := time.Now().Add(healthCheck + maxReplyDeadline + 3*time.Second)
	for len(p.standing()) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("a carrier whose pings go unanswered kept its slot")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestDataKeepsCarrierAlive(t *testing.T) {
	psk := "data-keeps-alive-test"
	stop := make(chan struct{})
	p := newTestPool(t, fakeServer(t, psk, func(_ *proxy.Conn, s *smux.Session) {
		st, err := s.AcceptStream()
		if err != nil {
			return
		}
		tick := time.NewTicker(200 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-stop:
				return
			case <-tick.C:
				if _, err := st.Write(make([]byte, 64)); err != nil {
					return
				}
			}
		}
	}), []byte(psk), 1)
	p.warm()
	waitFor(t, "the carrier acknowledged", func() bool { return p.acked() == 1 })
	// Opened through the pool, so its acknowledgement is awaited as well.
	if _, err := p.openStream(t.Context()); err != nil {
		t.Fatal(err)
	}
	// The server answers no pings and acknowledges no stream but keeps sending data,
	// which proves it alive.
	time.Sleep(maxReplyDeadline + 2*healthCheck + time.Second)
	if len(p.standing()) != 0 {
		t.Fatal("a carrier still delivering data stood by because its pings or acknowledgement went unanswered")
	}
	close(stop)
	deadline := time.Now().Add(maxReplyDeadline + 3*time.Second)
	for len(p.standing()) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the carrier kept its slot after its data stopped as well")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// pingServer answers pings like the real server, except the ones drop picks, which it
// discards as the real server does when its pong queue is full.
func pingServer(t *testing.T, psk string, drop func(id uint32) bool) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { conn.Close() })
			go func() {
				c, err := proxy.ServerHandshake(conn, []byte(psk), proxy.NewReplayFilter())
				if err != nil {
					return
				}
				pongs := make(chan []byte, 64)
				c.OnControl(func(cmd byte, body []byte) {
					if cmd == proxy.CtrlPing && !drop(binary.BigEndian.Uint32(body)) {
						pongs <- bytes.Clone(body)
					}
				})
				if _, err := smux.Server(c, proxy.MuxConfig()); err != nil {
					return
				}
				for id := range pongs {
					if c.WriteControl(proxy.CtrlPong, id) != nil {
						return
					}
				}
			}()
		}
	}()
	return ln.Addr().String()
}

func TestDroppedPingsKeepCarrier(t *testing.T) {
	psk := "dropped-pings-test"
	p := newTestPool(t, pingServer(t, psk, func(id uint32) bool { return id < 3 }), []byte(psk), 1)
	p.warm()
	waitFor(t, "the carrier acknowledged", func() bool { return p.acked() == 1 })
	p.mu.Lock()
	c := p.carriers[0]
	p.mu.Unlock()
	// An open stream keeps the carrier warm, so it is pinged every 0.5 s.
	if _, err := c.session.OpenStream(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(maxReplyDeadline + 2*healthCheck + time.Second)
	if n := len(p.standing()); n != 0 {
		t.Fatalf("%d carriers on standby; the server dropped three pings but answers the rest", n)
	}
	c.mu.Lock()
	outstanding := len(c.pings)
	c.mu.Unlock()
	if outstanding > 1 {
		t.Fatalf("%d pings still outstanding, want the dropped ones forgotten", outstanding)
	}
}

func TestGoAwayStandsBy(t *testing.T) {
	psk := "goaway-test"
	var carriers atomic.Int32
	p := newTestPool(t, fakeServer(t, psk, func(c *proxy.Conn, _ *smux.Session) {
		carriers.Add(1)
		c.WriteControl(proxy.CtrlGoAway, []byte{proxy.GoAwayShutdown, 4, 't', 'e', 's', 't'})
	}), []byte(psk), 1)
	p.warm()
	waitFor(t, "the carrier to stand by", func() bool { return len(p.standing()) > 0 })
	if reason := p.standing()[0].goaway.Load(); reason == nil || *reason != "test" {
		t.Fatalf("standby carrier's GOAWAY reason %v, want the server's", reason)
	}
	// The successor of a server that is shutting down may already be listening, so the
	// slot redials at once instead of after a back-off.
	deadline := time.Now().Add(minBackoff / 2)
	for carriers.Load() < 2 {
		if time.Now().After(deadline) {
			t.Fatalf("no redial within %s of GOAWAY, want one at once", minBackoff/2)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// A server that closes every carrier before acknowledging it, as for a client with the
// wrong PSK, gets backed-off redials instead of a dial every health check.
func TestRejectedCarriersBackOff(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var accepted atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			conn.Close()
		}
	}()
	p := newTestPool(t, ln.Addr().String(), []byte("wrong-psk"), 1)
	p.warm()
	time.Sleep(5 * time.Second)
	// Backing off 1, 2 and 4 s after each rejection allows about three dials in 5 s.
	if n := accepted.Load(); n > 4 {
		t.Fatalf("%d carriers dialed in 5 s to a server that rejects them all, want at most 4", n)
	}
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
