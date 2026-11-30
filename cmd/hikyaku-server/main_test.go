package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/SukkaW/hikyaku/proxy"
	"github.com/xtaci/smux"
	"golang.org/x/net/websocket"
)

func TestServerLifecycleTransitions(t *testing.T) {
	transition := func(life *ServerLifecycleFSM, to serverState) bool {
		life.mu.Lock()
		defer life.mu.Unlock()
		return life.transition(to)
	}
	rt := &serverRuntime{}
	life := newServerLifecycle(nil, rt)
	if life.state.String() != "serving" || transition(life, serverServing) {
		t.Fatal("expected serving and no self-transition")
	}
	raw, peer := net.Pipe()
	defer raw.Close()
	defer peer.Close()
	tok, snapshot, ok := life.enroll(raw)
	if !ok || snapshot != rt || tok.state != tokenHandshaking {
		t.Fatal("serving server did not enroll the handshake with its runtime")
	}
	if _, ok := life.promote(tok, nil, nil); ok {
		t.Fatal("promoted a token without a completed session")
	}
	if transition(life, serverStopped) || !transition(life, serverDraining) || life.state.String() != "draining" {
		t.Fatal("a serving server with enrolled work must enter draining before stopping")
	}
	if _, _, ok := life.enroll(raw); ok || transition(life, serverServing) || life.swapRuntime(&serverRuntime{}) != nil {
		t.Fatal("draining server reopened admission or swapped its runtime")
	}
	life.release(tok)
	life.release(tok)
	select {
	case <-life.empty:
	default:
		t.Fatal("releasing the last token did not wake the drain waiter")
	}
	if tok.state != tokenReleased || len(life.tokens) != 0 {
		t.Fatal("released token was not removed exactly once")
	}
	if !transition(life, serverStopped) || life.state.String() != "stopped" {
		t.Fatal("draining server could not stop")
	}
	if transition(life, serverServing) || transition(life, serverDraining) || transition(life, serverStopped) {
		t.Fatal("stopped is not terminal")
	}
	if _, _, ok := life.enroll(raw); ok {
		t.Fatal("stopped server accepted an enrollment")
	}
	if !transition(newServerLifecycle(nil, rt), serverStopped) {
		t.Fatal("an empty server could not stop directly")
	}
}

func TestPingAndGoAway(t *testing.T) {
	addr, life, rt := startRawTestServer(t)
	got := make(chan []byte, 4)
	c, session := testMuxCarrier(t, dialTestServer(t, addr), rt.psk, func(cmd byte, body []byte) {
		got <- append([]byte{cmd}, body...)
	})
	next := func(what string) []byte {
		t.Helper()
		select {
		case m := <-got:
			return m
		case <-time.After(3 * time.Second):
			t.Fatalf("no %s from the server", what)
			return nil
		}
	}

	if err := c.WriteControl(proxy.CtrlPing, []byte{0, 0, 0, 7}); err != nil {
		t.Fatal(err)
	}
	if m := next("pong"); !bytes.Equal(m, []byte{proxy.CtrlPong, 0, 0, 0, 7}) {
		t.Fatalf("got %v, want a pong echoing the ping's id", m)
	}

	stream := testUDPAssociation(t, session)
	go life.stop()
	if m := next("GOAWAY"); len(m) < 3 || m[0] != proxy.CtrlGoAway || m[1] != proxy.GoAwayShutdown || int(m[2]) != len(m)-3 {
		t.Fatalf("got %v, want GOAWAY for a shutdown with its reason", m)
	}
	assertExistingAssociation(t, stream)
	session.Close()
	waitStopped(t, life, 2*time.Second)
}

func TestGoAwayReachesEnrolledHandshakeDuringShutdown(t *testing.T) {
	addr, life, rt := startRawTestServer(t)
	raw := dialTestServer(t, addr)
	waitLifecycle(t, life, "carrier enrollment", func() bool { return len(life.tokens) == 1 })
	go life.stop()
	waitLifecycle(t, life, "draining", func() bool { return life.state == serverDraining })

	got := make(chan byte, 1)
	_, session := testMuxCarrier(t, raw, rt.psk, func(cmd byte, _ []byte) { got <- cmd })
	select {
	case cmd := <-got:
		if cmd != proxy.CtrlGoAway {
			t.Fatalf("got control %d, want GOAWAY", cmd)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the handshake enrolled before shutdown was not told to go away")
	}
	life.mu.Lock()
	active := false
	for tok := range life.tokens {
		active = tok.state == tokenActive && tok.pc != nil && tok.sess != nil
	}
	draining := life.state == serverDraining
	life.mu.Unlock()
	if !draining || !active {
		t.Fatal("drain did not account for the carrier that finished handshaking")
	}
	session.Close()
	waitStopped(t, life, 2*time.Second)
}

func TestShutdownGraceClosesUnresponsiveCarriers(t *testing.T) {
	addr, life, rt := startRawTestServer(t)
	stalled := dialTestServer(t, addr) // Never sends a hello.
	silent := dialTestServer(t, addr)  // Sends a hello but never reads GOAWAY.
	if _, err := proxy.ClientHandshake(silent, rt.psk); err != nil {
		t.Fatal(err)
	}
	waitLifecycle(t, life, "one active carrier and one handshake", func() bool {
		if len(life.tokens) != 2 {
			return false
		}
		for tok := range life.tokens {
			if tok.state == tokenActive {
				return true
			}
		}
		return false
	})
	start := time.Now()
	go life.stop()
	waitStopped(t, life, shutdownGrace+time.Second)
	if elapsed := time.Since(start); elapsed < shutdownGrace {
		t.Fatalf("stop returned after %v, before the %v grace elapsed", elapsed, shutdownGrace)
	}
	for _, conn := range []net.Conn{stalled, silent} {
		if err := conn.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := io.Copy(io.Discard, conn); err != nil {
			t.Fatalf("carrier was not closed at grace expiry: %v", err)
		}
	}
	waitLifecycle(t, life, "all tokens released", func() bool { return len(life.tokens) == 0 })
}

func waitLifecycle(t *testing.T, life *ServerLifecycleFSM, what string, ready func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		life.mu.Lock()
		ok := ready()
		life.mu.Unlock()
		if ok {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func waitStopped(t *testing.T, life *ServerLifecycleFSM, timeout time.Duration) {
	t.Helper()
	select {
	case <-life.done:
	case <-time.After(timeout):
		t.Fatalf("server did not stop within %v", timeout)
	}
}

func TestEarlyResetForAnyUnopenedStream(t *testing.T) {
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
	accepted := make(map[uint32]*smux.Stream)
	for range 2 {
		if _, err := client.OpenStream(); err != nil {
			t.Fatal(err)
		}
		st, err := server.AcceptStream()
		if err != nil {
			t.Fatal(err)
		}
		accepted[st.ID()] = st
	}
	// Stream 5's SYN overtook stream 3's, and 3's RESET came before its SYN.
	s := newStreams()
	if !s.add(&resettable{Stream: accepted[5]}) {
		t.Fatal("stream 5 was refused")
	}
	s.reset(3)
	if s.add(&resettable{Stream: accepted[3]}) {
		t.Fatal("a stream the client reset before its SYN arrived was accepted")
	}
}

// A write to a stream the client reset fails as a reset, so the relay ends the
// destination connection without sending a RESET back.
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
	if _, err := client.OpenStream(); err != nil {
		t.Fatal(err)
	}
	accepted, err := server.AcceptStream()
	if err != nil {
		t.Fatal(err)
	}
	rs := &resettable{Stream: accepted}
	s := newStreams()
	s.add(rs)
	s.reset(rs.ID())
	deadline := time.Now().Add(5 * time.Second)
	for {
		_, err := rs.Write([]byte("late"))
		if errors.Is(err, proxy.ErrReset) {
			return
		}
		if err != nil || time.Now().After(deadline) {
			t.Fatalf("write after RESET: %v, want proxy.ErrReset", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestIdleCarrierClosed(t *testing.T) {
	psk := make([]byte, 32)
	rand.Read(psk)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			return
		}
		t.Cleanup(func() { conn.Close() })
		proxy.ClientHandshake(conn, psk) // then send nothing at all
	}()
	conn, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	c, err := proxy.ServerHandshake(conn, psk, proxy.NewReplayFilter())
	if err != nil {
		t.Fatal(err)
	}
	session, err := smux.Server(c, proxy.MuxConfig())
	if err != nil {
		t.Fatal(err)
	}
	go closeWhenIdle(c, session, 300*time.Millisecond)
	select {
	case <-session.CloseChan():
	case <-time.After(5 * time.Second):
		t.Fatal("server kept a carrier that sent nothing")
	}
}

// failingListener returns errs from Accept in turn.
type failingListener struct {
	net.Listener
	errs []error
}

func (l *failingListener) Accept() (net.Conn, error) {
	err := l.errs[0]
	l.errs = l.errs[1:]
	return nil, err
}

func TestServeSurvivesAcceptErrors(t *testing.T) {
	ln := &failingListener{errs: []error{syscall.EMFILE, net.ErrClosed}}
	if err := serve(ln, []byte("psk"), newOutbound()); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("serve returned %v, want it to keep accepting until the listener closes", err)
	}
}

func TestResetBeforeStreamOpens(t *testing.T) {
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	dialed := make(chan struct{}, 1)
	go func() {
		if conn, err := target.Accept(); err == nil {
			conn.Close()
			dialed <- struct{}{}
		}
	}()
	c, session := startCarrier(t, nil)
	// smux numbers a client's first stream 3; the RESET goes out ahead of its SYN.
	if err := c.WriteControl(proxy.CtrlReset, proxy.ResetBody(3, proxy.ResetAborted)); err != nil {
		t.Fatal(err)
	}
	stream, err := session.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	if stream.ID() != 3 {
		t.Fatalf("first stream is %d, want 3", stream.ID())
	}
	if _, err := stream.Write(connectTo(t, target.Addr())); err != nil {
		t.Fatal(err)
	}
	stream.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, err := stream.Read(make([]byte, 1)); n != 0 || err == nil || errors.Is(err, smux.ErrTimeout) {
		t.Fatalf("read %d bytes, %v; want the reset stream closed without an answer", n, err)
	}
	select {
	case <-dialed:
		t.Fatal("server dialed the destination of a stream the client had reset")
	case <-time.After(time.Second):
	}
}

func startRawTestServer(t *testing.T) (string, *ServerLifecycleFSM, *serverRuntime) {
	t.Helper()
	cfg, rt, err := testServerOptions(t, "-listen=127.0.0.1:0", "-psk=test").load(nil)
	if err != nil {
		t.Fatal(err)
	}
	addr, life := startTestServer(t, cfg.Listen, rt)
	return addr, life, rt
}

func startTestServer(t *testing.T, listen string, rt *serverRuntime) (string, *ServerLifecycleFSM) {
	t.Helper()
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		t.Fatal(err)
	}
	life := newServerLifecycle(ln, rt)
	stopped := make(chan error, 1)
	go func() { stopped <- life.serve() }()
	t.Cleanup(func() {
		life.stop()
		if err := <-stopped; !errors.Is(err, net.ErrClosed) {
			t.Errorf("server stopped: %v", err)
		}
	})
	return ln.Addr().String(), life
}

func dialTestServer(t *testing.T, addr string) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return conn
}

func wrapTestCarrier(t *testing.T, addr, mode, pin, path string) (net.Conn, error) {
	t.Helper()
	raw := dialTestServer(t, addr)
	if mode == proxy.TransportWS && pin == "" {
		// The production WebSocket client always uses TLS.
		cfg, err := websocket.NewConfig("ws://"+addr+path, "http://"+addr)
		if err != nil {
			t.Fatal(err)
		}
		conn, err := websocket.NewClient(cfg, raw)
		if err != nil {
			return nil, err
		}
		conn.PayloadType = websocket.BinaryFrame
		return conn, nil
	}
	transport, err := proxy.NewClientTransport(proxy.ClientTransportConfig{Mode: mode, ServerAddr: addr, Pin: pin, WSPath: path})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return transport.Wrap(ctx, raw)
}

func testCarrierSession(t *testing.T, addr string, rt *serverRuntime, path string) *smux.Session {
	t.Helper()
	conn, err := wrapTestCarrier(t, addr, rt.transport.Mode(), rt.transport.Pin(), path)
	if err != nil {
		t.Fatal(err)
	}
	_, session := testMuxCarrier(t, conn, rt.psk, nil)
	return session
}

func testMuxCarrier(t *testing.T, conn net.Conn, psk []byte, onControl func(byte, []byte)) (*proxy.Conn, *smux.Session) {
	t.Helper()
	c, err := proxy.ClientHandshake(conn, psk)
	if err != nil {
		t.Fatal(err)
	}
	if onControl != nil {
		c.OnControl(onControl)
	}
	session, err := smux.Client(c, proxy.MuxConfig())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { session.Close() })
	return c, session
}

func testUDPAssociation(t *testing.T, session *smux.Session) *smux.Stream {
	t.Helper()
	stream, err := session.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stream.Close() })
	if err := stream.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Write(proxy.UDPRequest); err != nil {
		t.Fatal(err)
	}
	readReplies(t, stream)
	return stream
}

func TestServeCarrierTransports(t *testing.T) {
	for _, tc := range []struct{ name, mode, tls string }{
		{"raw", proxy.TransportRaw, ""},
		{"explicit TLS", proxy.TransportTLS, "tls: {cert: identity.pem, key: identity.pem}\n"},
		{"AutoCert TLS", proxy.TransportTLS, "tls: {auto_cert: true}\n"},
		{"WebSocket TLS", proxy.TransportWS, "tls: {auto_cert: true}\n"},
		{"WebSocket plaintext", proxy.TransportWS, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if tc.name == "explicit TLS" {
				testIdentity(t, filepath.Join(dir, "identity.pem"))
			}
			path := filepath.Join(dir, "server.yaml")
			writeConfig(t, path, "listen: 127.0.0.1:0\npsk: test\ntransport: "+tc.mode+"\nws: {path: /carrier}\n"+tc.tls)
			cfg, rt, err := testServerOptions(t, "-config", path).load(nil)
			if err != nil {
				t.Fatal(err)
			}
			addr, _ := startTestServer(t, cfg.Listen, rt)
			testUDPAssociation(t, testCarrierSession(t, addr, rt, cfg.WS.Path))
		})
	}
}

func TestStalledTLSDoesNotBlockAccept(t *testing.T) {
	pem := filepath.Join(t.TempDir(), "identity.pem")
	testIdentity(t, pem)
	cfg, rt, err := testServerOptions(t, "-psk=test", "-listen=127.0.0.1:0", "-transport=tls", "-tls-cert="+pem, "-tls-key="+pem).load(nil)
	if err != nil {
		t.Fatal(err)
	}
	addr, _ := startTestServer(t, cfg.Listen, rt)
	stalled := dialTestServer(t, addr)
	if _, err := stalled.Write([]byte{0x16}); err != nil { // Incomplete TLS handshake record.
		t.Fatal(err)
	}
	testUDPAssociation(t, testCarrierSession(t, addr, rt, ""))

	oldTLS := tls.Client(dialTestServer(t, addr), &tls.Config{MaxVersion: tls.VersionTLS12, InsecureSkipVerify: true})
	if err := oldTLS.Handshake(); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("TLS 1.2 handshake = %v; want prompt rejection", err)
	}
}

func TestBadWebSocketRequestClosesCarrier(t *testing.T) {
	cfg, rt, err := testServerOptions(t, "-listen=127.0.0.1:0", "-psk=test", "-transport=ws").load(nil)
	if err != nil {
		t.Fatal(err)
	}
	addr, _ := startTestServer(t, cfg.Listen, rt)
	conn := dialTestServer(t, addr)
	if _, err := io.WriteString(conn, "GET /ws/ HTTP/1.1\r\nHost: localhost\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("got %s; want bad request", resp.Status)
	}
	if _, err := reader.ReadByte(); !errors.Is(err, io.EOF) {
		t.Fatalf("after invalid upgrade: %v; want EOF", err)
	}
	testUDPAssociation(t, testCarrierSession(t, addr, rt, cfg.WS.Path))
}

func TestReloadServerRotatesNewCarriers(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yaml")
	oldPin := testIdentity(t, filepath.Join(dir, "old.pem"))
	newPin := testIdentity(t, filepath.Join(dir, "new.pem"))
	writeConfig(t, path, tlsReloadYAML("old", "127.0.0.1:0", "tls"))
	opts := testServerOptions(t, "-config", path, "-tls-auto-cert=false")
	initial, first, err := opts.load(nil)
	if err != nil {
		t.Fatal(err)
	}
	addr, life := startTestServer(t, initial.Listen, first)
	oldSession := testCarrierSession(t, addr, first, "")
	oldStream := testUDPAssociation(t, oldSession)
	// TLS cannot complete until the server enrolls the socket. Leave AEAD pending.
	pending, err := wrapTestCarrier(t, addr, proxy.TransportTLS, oldPin, "")
	if err != nil {
		t.Fatal(err)
	}

	for _, body := range []string{
		tlsReloadYAML("new", "127.0.0.1:1", "tls"),
		tlsReloadYAML("new", initial.Listen, "raw"),
		tlsReloadYAML("absent", initial.Listen, "tls"),
		tlsReloadYAML("new", initial.Listen, "tls") + "dns: [invalid://dns]\n",
	} {
		writeConfig(t, path, body)
		if err := reloadServer(opts, initial, life); err == nil || life.rt != first {
			t.Fatalf("invalid reload: error = %v, runtime unchanged = %t", err, life.rt == first)
		}
	}
	testUDPAssociation(t, testCarrierSession(t, addr, first, ""))

	writeConfig(t, path, tlsReloadYAML("new", initial.Listen, "tls"))
	if err := reloadServer(opts, initial, life); err != nil {
		t.Fatal(err)
	}
	next := life.rt
	if next.transport.Pin() != newPin || string(next.psk) != "new" || next.out == first.out {
		t.Fatal("reload did not apply the new identity, PSK and outbound")
	}
	testUDPAssociation(t, testCarrierSession(t, addr, next, ""))
	_, pendingSession := testMuxCarrier(t, pending, first.psk, nil)
	testUDPAssociation(t, pendingSession)
	testUDPAssociation(t, oldSession)
	assertExistingAssociation(t, oldStream)
	assertOldCredentialsRejected(t, addr, oldPin, first, next)
}

func tlsReloadYAML(identity, listen, mode string) string {
	return fmt.Sprintf("listen: %q\npsk: %s\ntransport: %s\ntls: {auto_cert: true, cert: %s.pem, key: %s.pem}\n", listen, identity, mode, identity, identity)
}

func assertExistingAssociation(t *testing.T, stream *smux.Stream) {
	t.Helper()
	target, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	if err := target.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	dst := addrOf(t, target.LocalAddr())
	if err := proxy.WritePacket(stream, dst, []byte("existing association")); err != nil {
		t.Fatal(err)
	}
	var buf [64]byte
	n, from, err := target.ReadFrom(buf[:])
	if err != nil || string(buf[:n]) != "existing association" {
		t.Fatalf("existing UDP stream: received %q, error = %v", buf[:n], err)
	}
	if _, err := target.WriteTo(buf[:n], from); err != nil {
		t.Fatal(err)
	}
	if source, body, err := proxy.ReadPacket(stream, buf[:]); err != nil || source != dst || string(body) != "existing association" {
		t.Fatalf("existing UDP stream echo: received %q from %s, error = %v", body, source, err)
	}
}

func assertOldCredentialsRejected(t *testing.T, addr, oldPin string, first, next *serverRuntime) {
	t.Helper()
	if _, err := wrapTestCarrier(t, addr, proxy.TransportTLS, oldPin, ""); err == nil || !strings.Contains(err.Error(), "SPKI pin mismatch") {
		t.Fatalf("old TLS pin: %v; want pin mismatch", err)
	}
	conn, err := wrapTestCarrier(t, addr, proxy.TransportTLS, next.transport.Pin(), "")
	if err != nil {
		t.Fatal(err)
	}
	c, err := proxy.ClientHandshake(conn, first.psk)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("old PSK: %v; want connection closed", err)
	}
}
