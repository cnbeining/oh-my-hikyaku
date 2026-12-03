package client

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SukkaW/hikyaku/internal/testutil"
	"github.com/SukkaW/hikyaku/proxy"
	"github.com/xtaci/smux"
)

// stallingOrigin never answers its first connection and answers "ok" on later ones,
// reporting the first bytes each connection received.
func stallingOrigin(t *testing.T, firstFlight int) (string, <-chan []byte) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	received := make(chan []byte, 4)
	var accepted atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			n := accepted.Add(1)
			go func() {
				defer conn.Close()
				buf := make([]byte, firstFlight)
				if _, err := io.ReadFull(conn, buf); err != nil {
					return
				}
				received <- buf
				if n == 1 {
					io.Copy(io.Discard, conn)
					return
				}
				conn.Write([]byte("ok"))
			}()
		}
	}()
	return ln.Addr().String(), received
}

// Use a real app-side TCP connection so replay failures exercise Relay's reset behavior.
func replayRelay(t *testing.T, p *pool, origin string) (net.Conn, *replayStream) {
	t.Helper()
	addr := netip.MustParseAddrPort(origin)
	stream, err := newReplayStream(t.Context(), p, proxy.Addr{IP: addr.Addr(), Port: addr.Port()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stream.Close() })
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	app, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { app.Close() })
	local, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	go proxy.Relay(local, stream, DRSOverhead(stream))
	return app, stream
}

func TestReplay(t *testing.T) {
	key := make([]byte, 32)
	rand.Read(key)
	psk := base64.StdEncoding.EncodeToString(key)
	server := testutil.StartServer(t, psk)

	closeSession := func(c *carrier) { c.session.Close() }
	run := func(t *testing.T, firstFlight []byte, kill func(*carrier)) (net.Conn, <-chan []byte) {
		p := newTestPool(t, server, []byte(psk), 2)
		origin, received := stallingOrigin(t, len(firstFlight))
		conn, stream := replayRelay(t, p, origin)
		if _, err := conn.Write(firstFlight); err != nil {
			t.Fatal(err)
		}
		select {
		case <-received:
		case <-time.After(5 * time.Second):
			t.Fatal("origin never got the first flight")
		}
		// Kill the carrier holding the stream before the origin answers.
		busy := stream.stream().c
		kill(busy)
		conn.SetReadDeadline(time.Now().Add(10 * time.Second))
		return conn, received
	}

	t.Run("TLS stream moves to another carrier", func(t *testing.T) {
		hello := []byte{0x16, 0x03, 0x01, 0x00, 0x04, 'p', 'i', 'n', 'g'}
		conn, received := run(t, hello, closeSession)
		got := make([]byte, 2)
		if _, err := io.ReadFull(conn, got); err != nil || string(got) != "ok" {
			t.Fatalf("read %q, %v; want the replayed stream's answer", got, err)
		}
		if again := <-received; !bytes.Equal(again, hello) {
			t.Fatalf("replayed first flight %q, want %q", again, hello)
		}
	})

	t.Run("TLS stream moves when its carrier's connection fails", func(t *testing.T) {
		hello := []byte{0x16, 0x03, 0x01, 0x00, 0x04, 'p', 'i', 'n', 'g'}
		// Only the TCP connection fails; smux leaves the session open until the pool's
		// next health check.
		conn, received := run(t, hello, func(c *carrier) { c.conn.Conn.Close() })
		got := make([]byte, 2)
		if _, err := io.ReadFull(conn, got); err != nil || string(got) != "ok" {
			t.Fatalf("read %q, %v; want the replayed stream's answer", got, err)
		}
		if again := <-received; !bytes.Equal(again, hello) {
			t.Fatalf("replayed first flight %q, want %q", again, hello)
		}
	})

	t.Run("plain stream is not replayed", func(t *testing.T) {
		conn, received := run(t, []byte("GET /x\r\n\r"), closeSession)
		if _, err := conn.Read(make([]byte, 2)); err == nil {
			t.Fatal("plain stream survived its carrier")
		}
		select {
		case <-received:
			t.Fatal("plain stream was replayed to the origin")
		case <-time.After(time.Second):
		}
	})
}

func TestReplayTransitions(t *testing.T) {
	allowed := map[replayState][]replayState{
		replayPending:     {replayEligible, replayPassThrough, replayClosed},
		replayEligible:    {replayMoving, replayPassThrough, replayClosed},
		replayMoving:      {replayEligible, replayPassThrough, replayClosed},
		replayPassThrough: {replayClosed},
	}
	for from := replayPending; from <= replayClosed; from++ {
		for to := replayPending; to <= replayClosed; to++ {
			s := &carrierStream{c: &carrier{session: new(smux.Session), conn: new(proxy.Conn)}}
			r := &replayStream{state: from, attempt: replayAttempt{1, s}}
			if from == replayMoving {
				r.moved = make(chan struct{})
			}
			r.mu.Lock()
			ok := r.transition(to)
			r.mu.Unlock()
			if ok != slices.Contains(allowed[from], to) || ok && r.state != to || !ok && r.state != from {
				t.Errorf("%s -> %s: accepted=%t, final=%s", from, to, ok, r.state)
			}
		}
	}
}

func TestReplayBufferLimit(t *testing.T) {
	c := &carrier{session: new(smux.Session), conn: new(proxy.Conn)}
	r := &replayStream{attempt: replayAttempt{1, &carrierStream{c: c}}}
	r.mu.Lock()
	defer r.mu.Unlock()
	hello := make([]byte, maxReplayBuffer)
	hello[0], hello[1] = 0x16, 0x03
	r.prepareWrite(hello)
	if r.state != replayEligible || len(r.sent) != maxReplayBuffer {
		t.Fatal("exactly 64 KiB should be replayable")
	}
	r.prepareWrite([]byte{1})
	r.prepareWrite(hello)
	if r.state != replayPassThrough || r.sent != nil || len(c.displacements()) != 0 {
		t.Fatal("overflow retained or rearmed replay")
	}
}

// Use one carrier for all attempts: carrier identity alone cannot isolate late events.
func TestReplayAttemptsRestoreFIN(t *testing.T) {
	const psk = "move-fin"
	hello := []byte{0x16, 0x03, 'f', 'i', 'n'}
	received := make(chan []byte, 3)
	p := newTestPool(t, fakeServer(t, psk, func(_ *proxy.Conn, session *smux.Session) {
		for {
			s, err := session.AcceptStream()
			if err != nil {
				return
			}
			if _, _, err := proxy.ReadRequest(s); err != nil {
				return
			}
			flight, err := io.ReadAll(s) // completes only after FIN, on every attempt
			if err != nil {
				return
			}
			received <- flight
		}
	}), []byte(psk), 1)
	p.opened = 1
	c, err := p.dial()
	if err != nil {
		t.Fatal(err)
	}
	defer c.session.Close()
	p.set(0, c)
	r := poolEchoStream(t, p)
	if _, err := r.Write(hello); err != nil {
		t.Fatal(err)
	}
	if err := r.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= maxReplays+1; i++ {
		select {
		case got := <-received:
			if !bytes.Equal(got, hello) {
				t.Fatalf("attempt %d received %x", i, got)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("attempt %d never got FIN", i)
		}
		waitFor(t, "move publication", func() bool { _, state := r.snapshot(); return state != replayMoving })
		a, state := r.snapshot()
		callbacks := c.displacements()
		if a.attemptID != uint64(i) {
			t.Fatalf("attempt ID = %d, want %d", a.attemptID, i)
		}
		if i == maxReplays+1 {
			if state != replayPassThrough || len(callbacks) != 0 {
				t.Fatal("retry budget did not disable replay")
			}
			return
		}
		if state != replayEligible || len(callbacks) != 1 {
			t.Fatalf("state=%s, callbacks=%d", state, len(callbacks))
		}
		callbacks[0]()
		waitFor(t, "replacement ready", func() bool {
			current, state := r.snapshot()
			return current.attemptID > a.attemptID && state != replayMoving
		})
		callbacks[0]() // late notification for the previous stream on the same carrier
		if r.markAnswered(a, nil) || r.markAnswered(a, &proxy.ResultError{Code: proxy.ResultRefused}) || r.afterFailure(a, io.ErrUnexpectedEOF) != nil {
			t.Fatal("old attempt delivered a late payload/error")
		}
		r.fail(a, io.ErrUnexpectedEOF)
	}
}

type gatedOpener struct {
	start, release chan struct{}
	s              *carrierStream
}

func (g gatedOpener) openStream(context.Context) (*carrierStream, error) {
	close(g.start)
	<-g.release
	return g.s, nil
}

func TestReplayCloseDuringReplacement(t *testing.T) {
	peer := newPoolPeer(t, poolAutoCert(t, proxy.TransportTLS), "late", nil)
	p, c := singleCarrierPool(t, peer, "late", proxy.ClientTransportConfig{Pin: peer.transport.Pin()})
	r := poolEchoStream(t, p)
	fresh, err := p.openStream(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Close()
	gate := gatedOpener{make(chan struct{}), make(chan struct{}), fresh}
	r.opener = gate
	if _, err := r.Write([]byte{0x16, 0x03}); err != nil {
		t.Fatal(err)
	}
	old, _ := r.snapshot()
	r.abandon(old)
	select {
	case <-gate.start:
	case <-time.After(5 * time.Second):
		t.Fatal("replacement did not start")
	}
	r.Close()
	close(gate.release)
	waitFor(t, "late candidate to be closed", func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.streams[fresh.ID()] == nil
	})
	if a, state := r.snapshot(); a != old || state != replayClosed {
		t.Fatalf("close resurrected %s attempt %d", state, a.attemptID)
	}
}

func TestReplayDestinationResultIsTerminal(t *testing.T) {
	const psk = "refused"
	p := newTestPool(t, fakeServer(t, psk, func(_ *proxy.Conn, session *smux.Session) {
		s, err := session.AcceptStream()
		if err != nil {
			return
		}
		defer s.Close()
		if _, _, err := proxy.ReadRequest(s); err != nil {
			return
		}
		proxy.WriteAck(s)
		proxy.WriteResult(s, proxy.ResultRefused, "origin refused")
	}), []byte(psk), 1)
	p.opened = 1
	c, err := p.dial()
	if err != nil {
		t.Fatal(err)
	}
	defer c.session.Close()
	p.set(0, c)
	r := poolEchoStream(t, p)
	r.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := r.Write([]byte{0x16, 0x03}); err != nil {
		t.Fatal(err)
	}
	_, err = r.Read(make([]byte, 1))
	var result *proxy.ResultError
	if !errors.As(err, &result) || result.Code != proxy.ResultRefused {
		t.Fatalf("read: %v", err)
	}
	if n, again := r.Write([]byte{0}); n != 0 || again != err {
		t.Fatalf("late write: %d, %v", n, again)
	}
	if a, state := r.snapshot(); state != replayClosed || a.attemptID != 1 {
		t.Fatalf("destination failure: %s on attempt %d", state, a.attemptID)
	}
}

func TestReplayAnsweredWithoutWriteLock(t *testing.T) {
	peer := newPoolPeer(t, poolAutoCert(t, proxy.TransportTLS), "answered", nil)
	p, c := singleCarrierPool(t, peer, "answered", proxy.ClientTransportConfig{Pin: peer.transport.Pin()})
	r := poolEchoStream(t, p)
	hello := []byte{0x16, 0x03}
	if _, err := r.Write(hello); err != nil {
		t.Fatal(err)
	}
	callbacks := c.displacements()
	if len(callbacks) != 1 {
		t.Fatal("missing displacement callback")
	}
	r.writeMu.Lock() // as held by an app writer blocked in smux
	defer r.writeMu.Unlock()
	done := make(chan error, 1)
	go func() { _, err := io.ReadFull(r, make([]byte, len(hello))); done <- err }()
	if err := poolStep(t, "payload during blocked write", done); err != nil {
		t.Fatal(err)
	}
	callbacks[0]()
	if a, state := r.snapshot(); a.attemptID != 1 || state != replayPassThrough {
		t.Fatal("answered stream moved")
	}
}

func TestCutOffResponseIsReset(t *testing.T) {
	key := make([]byte, 32)
	rand.Read(key)
	psk := base64.StdEncoding.EncodeToString(key)
	p := newTestPool(t, testutil.StartServer(t, psk), []byte(psk), 2)
	origin, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer origin.Close()
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		conn, err := origin.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		conn.Write([]byte("partial"))
		<-stop
	}()
	conn, stream := replayRelay(t, p, origin.Addr().String())
	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.ReadFull(conn, make([]byte, len("partial"))); err != nil {
		t.Fatal(err)
	}
	busy := stream.stream().c
	busy.conn.Conn.Close()
	if _, err := conn.Read(make([]byte, 1)); err == nil || errors.Is(err, io.EOF) {
		t.Fatalf("read after the carrier died: %v, want a reset rather than a clean end", err)
	}
}

// A stream moved off a carrier is reset before its FIN reaches the server, so the
// server aborts the destination connection instead of half-closing it.
func TestAbandonResetsStream(t *testing.T) {
	psk := []byte("abandon-test")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	type event struct {
		reset bool
		id    uint32
	}
	events := make(chan event, 8)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		t.Cleanup(func() { conn.Close() })
		c, err := proxy.ServerHandshake(conn, psk, proxy.NewReplayFilter())
		if err != nil {
			return
		}
		c.OnControl(func(cmd byte, body []byte) {
			if id, _, ok := proxy.ParseReset(body); cmd == proxy.CtrlReset && ok {
				events <- event{reset: true, id: id}
			}
		})
		session, err := smux.Server(c, proxy.MuxConfig())
		if err != nil {
			return
		}
		for {
			s, err := session.AcceptStream()
			if err != nil {
				return
			}
			// Never answered, so the stream stays replayable.
			go func() {
				io.Copy(io.Discard, s)
				events <- event{id: s.ID()}
			}()
		}
	}()
	p := newTestPool(t, ln.Addr().String(), psk, 1)
	p.warm()
	waitFor(t, "the carrier acknowledged", func() bool { return p.acked() == 1 })
	r, err := newReplayStream(t.Context(), p, proxy.Addr{Domain: "example.com", Port: 443})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if _, err := r.Write([]byte{0x16, 0x03, 0x01, 0x00, 0x00}); err != nil {
		t.Fatal(err)
	}
	old := r.stream()
	go r.Read(make([]byte, 1))
	for _, displace := range old.c.displacements() {
		displace()
	}
	for _, want := range []event{{reset: true, id: old.ID()}, {id: old.ID()}} {
		select {
		case got := <-events:
			if got != want {
				t.Fatalf("server saw %+v, want %+v: the moved stream's RESET before its FIN", got, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("server never saw %+v for the moved stream", want)
		}
	}
	waitFor(t, "the stream to move", func() bool { return r.stream() != old })
}
