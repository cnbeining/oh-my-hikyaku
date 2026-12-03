package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/SukkaW/hikyaku/proxy"
	"github.com/xtaci/smux"
)

const (
	handshakeTimeout = 10 * time.Second
	shutdownGrace    = 5 * time.Second
	// idleTimeout closes a carrier the client stopped pinging; an idle carrier is
	// pinged every 15 s, so this is four missed pings.
	idleTimeout = 60 * time.Second
)

var goAwayBody = func() []byte {
	const reason = "server shutting down"
	return append([]byte{proxy.GoAwayShutdown, byte(len(reason))}, reason...)
}()

// Each accepted carrier keeps its snapshot for the lifetime of its streams.
type serverRuntime struct {
	psk       []byte
	transport *proxy.ServerTransport
	out       *outbound
}

type serverState uint8

const (
	serverServing serverState = iota
	serverDraining
	serverStopped
)

func (s serverState) String() string {
	switch s {
	case serverServing:
		return "serving"
	case serverDraining:
		return "draining"
	case serverStopped:
		return "stopped"
	default:
		return fmt.Sprintf("serverState(%d)", s)
	}
}

type carrierTokenState uint8

const (
	tokenHandshaking carrierTokenState = iota
	tokenActive
	tokenReleased
)

type carrierToken struct {
	raw net.Conn

	// Guarded by the owning FSM's mutex.
	state carrierTokenState
	pc    *proxy.Conn
	sess  *smux.Session
}

// ServerLifecycleFSM owns admission, runtime publication, and shutdown for one listener.
type ServerLifecycleFSM struct {
	ln net.Listener
	mu sync.Mutex

	state  serverState
	rt     *serverRuntime
	tokens map[*carrierToken]struct{} // includes handshaking and active carriers
	empty  chan struct{}              // closed when the last enrolled carrier leaves during drain
	done   chan struct{}              // closed when stop finishes closing the listener and carriers
}

func newServerLifecycle(ln net.Listener, rt *serverRuntime) *ServerLifecycleFSM {
	return &ServerLifecycleFSM{
		ln: ln, rt: rt, tokens: make(map[*carrierToken]struct{}),
		empty: make(chan struct{}), done: make(chan struct{}),
	}
}

// transition checks the state change; the caller holds life.mu.
func (life *ServerLifecycleFSM) transition(to serverState) bool {
	switch life.state {
	case serverServing:
		if to != serverDraining && (to != serverStopped || len(life.tokens) != 0) {
			return false
		}
	case serverDraining:
		if to != serverStopped {
			return false
		}
	default:
		return false
	}
	life.state = to
	return true
}

func (life *ServerLifecycleFSM) enroll(raw net.Conn) (*carrierToken, *serverRuntime, bool) {
	life.mu.Lock()
	defer life.mu.Unlock()
	if life.state != serverServing {
		return nil, nil, false
	}
	tok := &carrierToken{raw: raw, state: tokenHandshaking}
	life.tokens[tok] = struct{}{}
	return tok, life.rt, true
}

func (life *ServerLifecycleFSM) promote(tok *carrierToken, pc *proxy.Conn, sess *smux.Session) (shouldGoAway, ok bool) {
	life.mu.Lock()
	defer life.mu.Unlock()
	if _, enrolled := life.tokens[tok]; !enrolled || tok.state != tokenHandshaking || life.state == serverStopped || pc == nil || sess == nil {
		return false, false
	}
	tok.state, tok.pc, tok.sess = tokenActive, pc, sess
	return life.state == serverDraining, true
}

func (life *ServerLifecycleFSM) release(tok *carrierToken) {
	life.mu.Lock()
	defer life.mu.Unlock()
	if _, enrolled := life.tokens[tok]; !enrolled {
		return
	}
	tok.state, tok.pc, tok.sess = tokenReleased, nil, nil
	delete(life.tokens, tok)
	if life.state == serverDraining && len(life.tokens) == 0 {
		close(life.empty)
	}
}

func (life *ServerLifecycleFSM) swapRuntime(next *serverRuntime) *serverRuntime {
	life.mu.Lock()
	defer life.mu.Unlock()
	if life.state != serverServing {
		return nil
	}
	prev := life.rt
	life.rt = next
	return prev
}

func main() {
	opts, err := parseServerFlags(flag.NewFlagSet(os.Args[0], flag.ExitOnError), os.Args[1:])
	if err != nil {
		log.Fatal(err)
	}
	cfg, rt, err := opts.load(nil)
	if err != nil {
		log.Fatal(err)
	}
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		log.Fatal(err)
	}
	life := newServerLifecycle(ln, rt)
	if opts.path != "" {
		installReload(func() {
			if err := reloadServer(opts, cfg, life); err != nil {
				log.Printf("SIGHUP: reload failed: %v", err)
			}
		})
	}
	logTLSIdentity(rt.transport)
	log.Printf("listening on %s", ln.Addr())
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(signals)
	served := make(chan error, 1)
	go func() { served <- life.serve() }()
	select {
	case <-signals:
		life.stop()
		err = <-served
	case err = <-served:
		life.stop()
	}
	if !errors.Is(err, net.ErrClosed) {
		log.Fatal(err)
	}
}

func logTLSIdentity(t *proxy.ServerTransport) {
	if t.UsesTLS() {
		log.Printf("TLS pin: %s (certificate: %q)", t.Pin(), t.CertPath())
	}
}

func reloadServer(opts serverOptions, initial ServerConfig, life *ServerLifecycleFSM) error {
	_, next, err := opts.load(&initial)
	if err != nil {
		return err
	}
	// Existing carriers still use the old outbound. Its upstreams clean up once unreachable.
	prev := life.swapRuntime(next)
	if prev == nil {
		return errors.New("server is shutting down")
	}
	log.Print("SIGHUP: server configuration reloaded")
	if next.transport.Pin() != prev.transport.Pin() || next.transport.CertPath() != prev.transport.CertPath() {
		logTLSIdentity(next.transport)
	}
	return nil
}

// stop seals admission before notifying carriers, then waits for release or expiry.
func (life *ServerLifecycleFSM) stop() {
	life.mu.Lock()
	if life.state != serverServing {
		life.mu.Unlock()
		<-life.done
		return
	}
	defer close(life.done)
	if life.transition(serverStopped) {
		life.mu.Unlock()
		life.ln.Close()
		return
	}
	life.transition(serverDraining)
	grace := time.NewTimer(shutdownGrace)
	defer grace.Stop()
	carriers := make([]*proxy.Conn, 0, len(life.tokens))
	for tok := range life.tokens {
		if tok.state == tokenActive {
			carriers = append(carriers, tok.pc)
		}
	}
	life.mu.Unlock()

	life.ln.Close()
	log.Printf("shutting down: sending GOAWAY to %d carriers", len(carriers))
	for _, pc := range carriers {
		// A carrier whose writes are stuck must not hold up the others.
		go pc.WriteControl(proxy.CtrlGoAway, goAwayBody)
	}
	select {
	case <-life.empty:
	case <-grace.C:
	}
	life.closeRemaining()
}

func (life *ServerLifecycleFSM) closeRemaining() {
	life.mu.Lock()
	life.transition(serverStopped)
	remaining := make([]net.Conn, 0, len(life.tokens))
	for tok := range life.tokens {
		remaining = append(remaining, tok.raw)
	}
	life.mu.Unlock()

	// Closing raw sockets interrupts both handshakes and blocked carrier writes.
	for _, raw := range remaining {
		raw.Close()
	}
}

func serve(ln net.Listener, psk []byte, out *outbound) error {
	transport, err := proxy.NewServerTransport(proxy.ServerTransportConfig{Mode: proxy.TransportRaw})
	if err != nil {
		return err
	}
	return newServerLifecycle(ln, &serverRuntime{psk: psk, transport: transport, out: out}).serve()
}

func (life *ServerLifecycleFSM) serve() error {
	ln := proxy.KeepAccepting(life.ln)
	replay := proxy.NewReplayFilter()
	for {
		conn, err := ln.Accept()
		if err != nil {
			return err
		}
		tok, rt, ok := life.enroll(conn)
		if !ok {
			conn.Close()
			continue
		}
		go life.serveCarrier(tok, rt, replay)
	}
}

func acceptCarrier(raw net.Conn, rt *serverRuntime, replay *proxy.ReplayFilter) (*proxy.Conn, error) {
	if err := proxy.TuneCarrier(raw); err != nil {
		log.Printf("carrier %s: %v", raw.RemoteAddr(), err)
	}
	deadline := time.Now().Add(handshakeTimeout)
	if err := raw.SetDeadline(deadline); err != nil {
		return nil, fmt.Errorf("set handshake deadline: %w", err)
	}
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	conn, err := rt.transport.Wrap(ctx, raw)
	if err != nil {
		return nil, fmt.Errorf("transport: %w", err)
	}
	c, err := proxy.ServerHandshake(conn, rt.psk, replay)
	if err != nil {
		return nil, fmt.Errorf("handshake: %w", err)
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return nil, fmt.Errorf("clear handshake deadline: %w", err)
	}
	return c, nil
}

func (life *ServerLifecycleFSM) serveCarrier(tok *carrierToken, rt *serverRuntime, replay *proxy.ReplayFilter) {
	defer life.release(tok)
	raw := tok.raw
	defer raw.Close()
	c, err := acceptCarrier(raw, rt, replay)
	if err != nil {
		log.Printf("carrier %s: %v", raw.RemoteAddr(), err)
		return
	}
	pongs := make(chan []byte, 8)
	streams := newStreams()
	c.OnControl(func(cmd byte, body []byte) {
		switch cmd {
		case proxy.CtrlPing:
			select {
			case pongs <- bytes.Clone(body):
			default: // never block the reader; the client pings again
			}
		case proxy.CtrlReset:
			if id, _, ok := proxy.ParseReset(body); ok {
				streams.reset(id)
			}
		}
	})
	session, err := smux.Server(c, proxy.MuxConfig())
	if err != nil {
		log.Printf("carrier %s: %v", raw.RemoteAddr(), err)
		return
	}
	defer session.Close()
	shouldGoAway, ok := life.promote(tok, c, session)
	if !ok {
		return
	}
	if shouldGoAway {
		go c.WriteControl(proxy.CtrlGoAway, goAwayBody)
	}
	go answerPings(c, session, pongs)
	go closeWhenIdle(c, session, idleTimeout)
	serveStreams(c, session, streams, rt.out)
}

func serveStreams(c *proxy.Conn, session *smux.Session, streams *streams, out *outbound) {
	for {
		stream, err := session.AcceptStream()
		if err != nil {
			return
		}
		rs := &resettable{Stream: stream, conn: c}
		if !streams.add(rs) {
			stream.Close()
			continue
		}
		go func() {
			defer streams.remove(rs.ID())
			out.handle(rs, c.DRSOverhead())
		}()
	}
}

// streams tracks a carrier's open streams by id, so the client's RESET can abort one.
// A RESET can overtake its stream's SYN, which waits in smux's queue, so a RESET for
// an id with no open stream is kept until headerTimeout in case its SYN follows.
type streams struct {
	mu     sync.Mutex
	open   map[uint32]*resettable
	early  map[uint32]time.Time // when each early RESET arrived
	pruned time.Time
}

func newStreams() *streams {
	return &streams{open: make(map[uint32]*resettable), early: make(map[uint32]time.Time)}
}

// add records an accepted stream, reporting false if the client already reset it.
func (s *streams) add(stream *resettable) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := stream.ID()
	_, reset := s.early[id]
	delete(s.early, id)
	if !reset {
		s.open[id] = stream
	}
	return !reset
}

func (s *streams) remove(id uint32) {
	s.mu.Lock()
	delete(s.open, id)
	s.mu.Unlock()
}

// reset runs on the carrier's reading goroutine. It marks the stream before smux
// reads the FIN that follows the RESET, and leaves the close, which writes a FIN of
// its own, to another goroutine.
func (s *streams) reset(id uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if stream, ok := s.open[id]; ok {
		stream.reset.Store(true)
		go stream.Stream.Close()
		return
	}
	now := time.Now()
	// Pruning at most once a second keeps a burst of RESETs from costing quadratic time.
	if now.Sub(s.pruned) > time.Second {
		s.pruned = now
		for early, at := range s.early {
			if now.Sub(at) > headerTimeout {
				delete(s.early, early)
			}
		}
	}
	s.early[id] = now
}

// resettable is a stream whose Abort resets the client's end too, and whose reads and
// writes fail with proxy.ErrReset once the client resets it.
type resettable struct {
	*smux.Stream
	conn  *proxy.Conn
	reset atomic.Bool
}

// Abort writes the RESET before the relay closes the stream, so it reaches the client
// ahead of the stream's FIN; a carrier whose writes are stuck holds the relay until it
// closes.
func (s *resettable) Abort() {
	s.conn.WriteControl(proxy.CtrlReset, proxy.ResetBody(s.ID(), proxy.ResetAborted))
}

func (s *resettable) Read(b []byte) (int, error) {
	n, err := s.Stream.Read(b)
	if err != nil && s.reset.Load() {
		err = proxy.ErrReset
	}
	return n, err
}

// Write reports a reset as the reset it is, so the relay does not send a RESET back.
func (s *resettable) Write(b []byte) (int, error) {
	n, err := s.Stream.Write(b)
	if err != nil && s.reset.Load() {
		err = proxy.ErrReset
	}
	return n, err
}

// WriteTo keeps smux's copy loop, which io.Copy uses instead of Read and which ends
// cleanly at a FIN, but reports a reset the way Read does.
func (s *resettable) WriteTo(w io.Writer) (int64, error) {
	n, err := s.Stream.WriteTo(w)
	if s.reset.Load() {
		err = proxy.ErrReset
	}
	return n, err
}

func answerPings(c *proxy.Conn, session *smux.Session, pongs <-chan []byte) {
	for {
		select {
		case id := <-pongs:
			if c.WriteControl(proxy.CtrlPong, id) != nil {
				return
			}
		case <-session.CloseChan():
			return
		}
	}
}

// closeWhenIdle closes a carrier that has sent nothing for timeout, which smux's own
// keepalive timeout did before.
func closeWhenIdle(c *proxy.Conn, session *smux.Session, timeout time.Duration) {
	tick := time.NewTicker(timeout / 4)
	defer tick.Stop()
	for {
		select {
		case <-session.CloseChan():
			return
		case <-tick.C:
			if time.Since(c.LastRead()) >= timeout {
				log.Printf("carrier %s: nothing received for %s, closing", c.RemoteAddr(), timeout)
				session.Close()
				return
			}
		}
	}
}
