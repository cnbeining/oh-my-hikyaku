package client

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/SukkaW/hikyaku/proxy"
	"github.com/xtaci/smux"
)

const (
	dialTimeout  = 5 * time.Second
	minBackoff   = time.Second
	maxBackoff   = 5 * time.Second
	suspectAfter = 5 * time.Second
	healthCheck  = 500 * time.Millisecond
	carrierWait  = 10 * time.Second
	carrierPoll  = 50 * time.Millisecond
	slowStrikes  = 3
	slowEvery    = 2 * time.Second
	metricsEvery = 30 * time.Second
	probeWait    = 5 * time.Second
	// A ping or acknowledgement is overdue after TCP's retransmission timeout for the
	// carrier (RFC 6298: SRTT + 4·RTTVAR) but never under replyRoundTrips smoothed
	// round trips, kept within minReplyDeadline and maxReplyDeadline, and
	// maxReplyDeadline until a round trip is measured. The round-trip floor keeps GEO,
	// whose queues and loss recovery stretch replies well past RTTVAR, at the cap.
	minReplyDeadline = time.Second
	maxReplyDeadline = 3 * time.Second
	replyRoundTrips  = 5
	// Slowness is judged only from pongs to pings sent while a carrier carried no
	// data, so a busy carrier's own queue cannot make it look slow: the median of its
	// last quietSamples such round trips within quietWindow, needing minQuietSamples,
	// against the best other carrier's, with a margin of half the best or
	// minSlowMargin, whichever is larger.
	quietSamples    = 5
	minQuietSamples = 3
	quietWindow     = 10 * time.Second
	minSlowMargin   = 200 * time.Millisecond
	// Pings go out only when a carrier is quiet: often while it was in use recently,
	// which keeps the server's congestion window from shrinking during reading
	// pauses, and rarely once idle. A busy carrier still gets one every second, so its
	// expected wait stays current under load.
	quietAfter = 500 * time.Millisecond
	warmFor    = 30 * time.Second
	warmPing   = 500 * time.Millisecond
	coldPing   = 15 * time.Second
	busyPing   = time.Second
	// deadAfter closes a standby carrier whose ping has gone unanswered this long.
	deadAfter = 30 * time.Second
	// minWaitBand is the least a carrier's expected wait may exceed the best one's and
	// still count as tied; otherwise the band is a quarter of the best.
	minWaitBand = 20 * time.Millisecond
)

var errNoCarrier = errors.New("no carrier is ready")

type carrierState uint8

const (
	carrierEarly carrierState = iota
	carrierVerifying
	carrierActive
	carrierStandby
	carrierDraining
	carrierClosed
)

func (s carrierState) String() string {
	names := [...]string{"early", "verifying", "active", "standby", "draining", "closed"}
	if int(s) >= len(names) {
		return fmt.Sprintf("carrierState(%d)", s)
	}
	return names[s]
}

// transitionCarrier is the only writer of published carrier state. The caller holds p.mu.
func (p *pool) transitionCarrier(c *carrier, to carrierState) bool {
	var legal bool
	switch c.state {
	case carrierEarly:
		legal = to == carrierActive || to == carrierDraining || to == carrierClosed
	case carrierVerifying:
		legal = to == carrierActive || to == carrierStandby || to == carrierClosed
	case carrierActive:
		legal = to == carrierStandby || to == carrierDraining || to == carrierClosed
	case carrierStandby:
		legal = to == carrierDraining || to == carrierClosed
	case carrierDraining:
		legal = to == carrierClosed
	}
	if legal {
		c.state = to
	}
	return legal
}

var nextCarrierID atomic.Uint64

type carrier struct {
	pool         *pool
	id           uint64 // immutable, including while a dial is private
	gen          uint64
	state        carrierState // guarded by pool.mu
	pendingOpens int          // guarded by pool.mu
	slot         int
	session      *smux.Session
	conn         *proxy.Conn
	ready        time.Time
	latest       atomic.Int64 // the latest of those round trips in nanoseconds; 0 until the first

	lastStream atomic.Int64           // unix nanoseconds when a stream last closed
	goaway     atomic.Pointer[string] // the server's reason, once it sent GOAWAY
	pingNow    chan bool              // asks for a ping; true if the carrier is quiet

	mu           sync.Mutex
	displacedGen uint64 // guarded by mu
	unanswered   map[*carrierStream]func()
	waiting      map[*carrierStream]time.Time // streams still waiting for their acknowledgement
	streams      map[uint32]*carrierStream    // open streams by id, for the server's RESET
	pings        map[uint32]ping              // pings still waiting for their pong
	nextPing     uint32
	quiet        []sample      // round trips of pings sent while quiet, oldest first
	srtt         time.Duration // smoothed round trip from pongs and acknowledgements (RFC 6298); 0 until the first
	rttvar       time.Duration // its variation
}

func (c *carrier) displacements() []func() {
	c.mu.Lock()
	defer c.mu.Unlock()
	callbacks := make([]func(), 0, len(c.unanswered))
	for _, f := range c.unanswered {
		callbacks = append(callbacks, f)
	}
	return callbacks
}

type ping struct {
	sent  time.Time
	quiet bool // the carrier carried no data when it was sent
}

type sample struct {
	at  time.Time
	rtt time.Duration
}

type dialSnapshot struct {
	gen       uint64
	server    string
	psk       []byte
	transport *proxy.ClientTransport
}

// pool opens carriers on demand, up to a fixed number of slots; an opened slot is
// nil while its carrier is down and keeps being redialed. Silent carriers wait on
// standby until their slot has a replacement.
type pool struct {
	ctx         context.Context
	cancel      context.CancelFunc
	closeOnce   sync.Once
	wg          sync.WaitGroup // admissions are serialized with cancellation under mu
	dialContext func(context.Context, string, string) (net.Conn, error)
	muxConfig   *smux.Config
	logf        func(string, ...any)
	private     map[*carrier]struct{} // established but not yet published
	snap        dialSnapshot
	mu          sync.Mutex
	carriers    []*carrier
	standby     []*carrier
	opened      int
	changed     chan struct{} // closed and replaced whenever a carrier becomes usable
	probing     atomic.Bool
}

func newPool(server string, psk []byte, carriers int) *pool {
	raw, err := proxy.NewClientTransport(proxy.ClientTransportConfig{Mode: proxy.TransportRaw})
	if err != nil {
		panic(err)
	}
	return newPoolWithTransport(server, psk, carriers, raw)
}

func newPoolWithTransport(server string, psk []byte, carriers int, transport *proxy.ClientTransport) *pool {
	return newClientPool(Options{Server: server, PSK: psk, Carriers: carriers, Transport: transport,
		DialContext: (&net.Dialer{}).DialContext, MuxConfig: proxy.MuxConfig(), Logf: log.Printf})
}

func newClientPool(opts Options) *pool {
	ctx, cancel := context.WithCancel(context.Background())
	return &pool{ctx: ctx, cancel: cancel, dialContext: opts.DialContext, muxConfig: opts.MuxConfig, logf: opts.Logf,
		snap:     dialSnapshot{server: opts.Server, psk: bytes.Clone(opts.PSK), transport: opts.Transport},
		carriers: make([]*carrier, opts.Carriers), private: make(map[*carrier]struct{}), changed: make(chan struct{})}
}

func (p *pool) begin() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ctx.Err() != nil {
		return false
	}
	p.wg.Add(1)
	return true
}

func (p *pool) close() {
	p.closeOnce.Do(func() {
		p.mu.Lock()
		p.cancel()
		closing := p.private
		p.private = nil
		for _, c := range p.carriers {
			if c != nil {
				closing[c] = struct{}{}
			}
		}
		for _, c := range p.standby {
			closing[c] = struct{}{}
		}
		for c := range closing {
			p.transitionCarrier(c, carrierClosed)
		}
		clear(p.carriers)
		p.standby = nil
		p.wake()
		p.mu.Unlock()
		for c := range closing {
			c.session.Close()
		}
		p.wg.Wait()
	})
}

func (p *pool) sleep(d time.Duration) bool {
	select {
	case <-p.ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}

// warm opens the first carrier before any request, so one that arrives a round trip
// later finds it connected. Requests that arrive sooner wait for it as before and
// still ride its first flight.
func (p *pool) warm() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.opened == 0 {
		p.grow()
	}
}

// grow starts maintaining one more slot; the caller holds p.mu.
func (p *pool) grow() {
	if slot := p.opened; p.ctx.Err() == nil && slot < len(p.carriers) {
		p.wg.Go(func() { p.maintain(slot) })
		p.opened++
	}
}

// One maintainer owns each opened slot, including any carrier installed by reload.
func (p *pool) maintain(slot int) {
	var backoff time.Duration
	for p.ctx.Err() == nil {
		p.mu.Lock()
		c, snap := p.carriers[slot], p.snap
		p.mu.Unlock()
		if c == nil {
			var err error
			c, err = p.dialCarrier(snap, carrierEarly)
			if err == nil {
				if !p.set(slot, c) {
					p.discard(c)
					continue
				}
				p.logf("carrier %d: ready", slot)
			} else {
				p.logf("carrier %d: %v", slot, err)
			}
		}
		if c != nil {
			v := p.watch(c)
			if !p.remove(c, v) || c.conn.Acked() {
				backoff = 0
				continue
			}
		}
		// An unacknowledged first flight (e.g. wrong PSK) also backs off.
		backoff = min(max(2*backoff, minBackoff), maxBackoff)
		if !p.sleep(backoff) {
			return
		}
	}
}

// Never publish an in-flight dial over a verified replacement.
func (p *pool) set(slot int, c *carrier) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ctx.Err() != nil || c == nil || c.id == 0 || c.gen != p.snap.gen || c.state != carrierEarly || slot < 0 || slot >= len(p.carriers) ||
		p.carriers[slot] != nil || slices.Contains(p.carriers, c) {
		return false
	}
	delete(p.private, c)
	c.slot = slot
	p.carriers[slot] = c
	p.promote(c)
	p.wake()
	return true
}

// slotMatches checks the original carrier identity, not just its slot number.
func (p *pool) slotMatches(slot int, id uint64) bool {
	return id != 0 && slot >= 0 && slot < len(p.carriers) && p.carriers[slot] != nil && p.carriers[slot].id == id
}

// Only an ordinary slot owner promotes on acknowledgement; verification publishes separately.
func (p *pool) promote(c *carrier) {
	if c.state == carrierEarly && c.conn.Acked() {
		p.transitionCarrier(c, carrierActive)
	}
}

// A watcher can return a verdict after reload has already swapped its carrier.
func (p *pool) remove(c *carrier, v verdict) bool {
	p.mu.Lock()
	if !p.slotMatches(c.slot, c.id) || c.state == carrierDraining && v != closed {
		p.mu.Unlock()
		return false
	}
	p.promote(c)
	to := carrierClosed
	if v == goingAway || v != closed && c.goaway.Load() != nil {
		to = carrierDraining
	} else if v != closed && c.state == carrierActive {
		to = carrierStandby
	}
	if !p.transitionCarrier(c, to) {
		p.mu.Unlock()
		return false
	}
	p.carriers[c.slot] = nil
	var notify []func()
	if to != carrierClosed {
		p.standby = append(p.standby, c)
		c.mu.Lock()
		c.displacedGen++
		c.mu.Unlock()
		p.wg.Go(func() { p.retire(c) })
		if to == carrierStandby {
			notify = c.displacements()
		}
	}
	p.wake()
	p.mu.Unlock()
	if to == carrierClosed {
		c.session.Close()
		p.logf("carrier %d: %s after %s: %s", c.slot, v, c.lifetime(), c.closeReason())
	} else {
		p.logf("carrier %d: %s after %s, %s", c.slot, v, c.lifetime(), to)
		for _, displace := range notify {
			displace()
		}
	}
	return true
}

// wake releases requests waiting for a carrier; the caller holds p.mu.
func (p *pool) wake() {
	close(p.changed)
	p.changed = make(chan struct{})
}

func (p *pool) snapshot() dialSnapshot {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.snap
}

func (p *pool) dial() (*carrier, error) { return p.dialCarrier(p.snapshot(), carrierEarly) }

func (p *pool) dialCarrier(snap dialSnapshot, state carrierState) (*carrier, error) {
	if !p.begin() {
		return nil, net.ErrClosed
	}
	defer p.wg.Done()
	pc, err := p.handshake(snap)
	if err != nil {
		return nil, err
	}
	c := &carrier{pool: p, id: nextCarrierID.Add(1), state: state, gen: snap.gen, conn: pc, pings: make(map[uint32]ping), pingNow: make(chan bool, 1)}
	pc.OnControl(c.control)
	p.mu.Lock()
	if p.ctx.Err() == nil {
		c.session, err = smux.Client(pc, p.muxConfig)
		if err == nil {
			c.ready = time.Now()
			p.private[c] = struct{}{}
			p.wg.Go(c.sendPings)
			p.mu.Unlock()
			return c, nil
		}
	} else {
		err = net.ErrClosed
	}
	p.mu.Unlock()
	pc.Close()
	return nil, err
}

type dialCloseConn struct {
	net.Conn
	close func() error
}

func (c *dialCloseConn) Close() error { return c.close() }

func (p *pool) handshake(snap dialSnapshot) (*proxy.Conn, error) {
	ctx, cancel := context.WithTimeout(p.ctx, dialTimeout)
	defer cancel()
	start := time.Now()
	raw, err := p.dialContext(ctx, "tcp", snap.server)
	tcpElapsed := time.Since(start)
	report := func(tlsElapsed time.Duration, ws101 time.Time, accepted bool) {
		var wsElapsed time.Duration
		if !ws101.IsZero() {
			wsElapsed = ws101.Sub(start)
		}
		p.logf("carrier dial %s: tcp=%s tls=%s ws101=%s early_data=%t", snap.server, tcpElapsed, tlsElapsed, wsElapsed, accepted)
	}
	if err != nil {
		report(0, time.Time{}, false)
		return nil, fmt.Errorf("tcp dial: %w", err)
	}
	// Cancellation and transport cleanup can both close the socket.
	raw = &dialCloseConn{Conn: raw, close: sync.OnceValue(raw.Close)}
	interrupted := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { raw.Close(); close(interrupted) })
	conn, err := snap.transport.WrapDial(ctx, raw, report)
	var pc *proxy.Conn
	if err != nil {
		err = fmt.Errorf("transport: %w", err)
	} else if pc, err = proxy.ClientHandshake(conn, snap.psk); err != nil {
		err = fmt.Errorf("hikyaku hello: %w", err)
	}
	if !stop() {
		<-interrupted
		err = ctx.Err()
	}
	if err != nil {
		if conn != nil {
			conn.Close()
		} else {
			raw.Close()
		}
		return nil, err
	}
	return pc, nil
}

// TLS/WS verify the outer peer, not its Hikyaku PSK. smux's reader checks the hello.
func (p *pool) dialAcked(snap dialSnapshot) (*carrier, error) {
	if !p.begin() {
		return nil, net.ErrClosed
	}
	defer p.wg.Done()
	c, err := p.dialCarrier(snap, carrierVerifying)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(probeWait)
	for c.goaway.Load() == nil && !c.down() && time.Now().Before(deadline) {
		if c.conn.Acked() {
			return c, nil
		}
		if !p.sleep(carrierPoll) {
			p.discard(c)
			return nil, net.ErrClosed
		}
	}
	err = c.conn.ReadErr()
	p.discard(c)
	if err != nil {
		return nil, fmt.Errorf("hikyaku acknowledgement: %w", err)
	}
	return nil, errors.New("no usable Hikyaku acknowledgement")
}

// discard terminates a private dial that will never be published.
func (p *pool) discard(c *carrier) {
	p.mu.Lock()
	delete(p.private, c)
	p.transitionCarrier(c, carrierClosed)
	p.mu.Unlock()
	c.session.Close()
}

func (p *pool) reload(server string, psk []byte, transport *proxy.ClientTransport) error {
	if !p.begin() {
		return net.ErrClosed
	}
	defer p.wg.Done()
	next := dialSnapshot{gen: p.snapshot().gen + 1, server: server, psk: bytes.Clone(psk), transport: transport}
	first, err := p.dialAcked(next)
	if err != nil {
		return err
	}
	p.mu.Lock()
	slot := slices.IndexFunc(p.carriers[:p.opened], func(c *carrier) bool { return c != nil })
	slot = max(slot, 0)
	if p.snap.gen+1 != next.gen || !p.swap(slot, p.carriers[slot], first) {
		p.mu.Unlock()
		p.discard(first)
		return errors.New("reload superseded or replacement unavailable")
	}
	p.snap = next
	if p.opened == 0 {
		p.grow()
	}
	for _, c := range p.carriers[:p.opened] {
		if c != nil && c != first && c.state != carrierDraining {
			p.transitionCarrier(c, carrierDraining)
		}
	}
	for _, c := range p.standby {
		if c.state == carrierStandby {
			p.transitionCarrier(c, carrierDraining)
		}
	}
	opened := p.opened
	p.wg.Go(func() { p.roll(next, opened) })
	p.mu.Unlock()
	return nil
}

// swap commits a verified candidate only if the observed slot still matches, under p.mu.
func (p *pool) swap(slot int, old, fresh *carrier) bool {
	if p.ctx.Err() != nil || p.carriers[slot] != old || !fresh.verified() {
		return false
	}
	if old != nil {
		if !p.slotMatches(slot, old.id) || old.state != carrierDraining && !p.transitionCarrier(old, carrierDraining) {
			return false
		}
		p.standby = append(p.standby, old)
		p.wg.Go(func() { p.retire(old) })
	}
	delete(p.private, fresh)
	fresh.slot = slot
	p.carriers[slot] = fresh
	p.transitionCarrier(fresh, carrierActive) // verified() checked the source state under this lock
	p.wake()
	return true
}

// Later slots rotate one at a time. A superseded dial must never publish its result.
func (p *pool) roll(next dialSnapshot, opened int) {
	for slot := 0; slot < opened; {
		p.mu.Lock()
		old, gen := p.carriers[slot], p.snap.gen
		rotate := old != nil && old.state == carrierDraining
		p.mu.Unlock()
		if p.ctx.Err() != nil || gen != next.gen {
			return
		}
		if !rotate {
			slot++
			continue
		}
		c, err := p.dialAcked(next)
		if err != nil {
			p.logf("carrier %d: retrying rotation: %v", slot, err)
			if !p.sleep(minBackoff) {
				return
			}
			continue
		}
		p.mu.Lock()
		swapped := p.snap.gen == next.gen && old.state == carrierDraining && p.swap(slot, old, c)
		p.mu.Unlock()
		if swapped {
			slot++
		} else {
			p.discard(c)
		}
	}
}

func (c *carrier) lifetime() time.Duration {
	return time.Since(c.ready).Round(time.Second)
}

// closeReason explains why the session ended; one the pool closed itself reaches
// the reader as net.ErrClosed.
func (c *carrier) closeReason() string {
	if err := c.conn.ReadErr(); err != nil && !errors.Is(err, net.ErrClosed) {
		return err.Error()
	}
	return "closed"
}

// down reports whether c can carry no more streams. smux reports a failed connection
// to its streams but leaves the session open until watch closes it.
func (c *carrier) down() bool {
	return c.session.IsClosed() || c.conn.ReadErr() != nil
}

// verified is checked again at publication, since GOAWAY or EOF may race the dial.
func (c *carrier) verified() bool {
	return c.state == carrierVerifying && c.conn.Acked() && !c.down() && c.goaway.Load() == nil
}

// control handles the server's control messages on the carrier's reading goroutine.
func (c *carrier) control(cmd byte, body []byte) {
	switch cmd {
	case proxy.CtrlPong:
		if len(body) != 4 {
			return
		}
		id := binary.BigEndian.Uint32(body)
		c.mu.Lock()
		pg, ok := c.pings[id]
		delete(c.pings, id)
		// The server answers pings in order and drops them when it falls behind, so an
		// older ping still waiting will never be answered.
		for older := range c.pings {
			if older < id {
				delete(c.pings, older)
			}
		}
		if ok && pg.quiet {
			c.quiet = append(c.quiet, sample{time.Now(), time.Since(pg.sent)})
			if len(c.quiet) > quietSamples {
				c.quiet = c.quiet[1:]
			}
		}
		c.mu.Unlock()
		if ok {
			c.sample(time.Since(pg.sent))
		}
	case proxy.CtrlGoAway:
		reason := "server going away"
		if len(body) >= 2 && len(body) >= 2+int(body[1]) {
			reason = string(body[2 : 2+int(body[1])])
		}
		c.goaway.Store(&reason)
	case proxy.CtrlReset:
		if id, _, ok := proxy.ParseReset(body); ok {
			c.mu.Lock()
			s := c.streams[id]
			c.mu.Unlock()
			if s != nil {
				// Marked here, before smux reads the FIN that follows the RESET.
				s.reset.Store(true)
				// Closing writes a FIN, which must not block this reading goroutine.
				c.run(func() { s.Stream.Close() })
			}
		}
	}
}

// run schedules carrier callbacks without holding the reader or replay lock.
func (c *carrier) run(f func()) {
	if c.pool == nil { // Standalone carrier without a pool lifecycle.
		go f()
		return
	}
	p := c.pool
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ctx.Err() == nil {
		p.wg.Go(f)
	}
}

// sendPings writes the pings asked for on pingNow. It runs apart from the health
// checks, so a carrier whose writes are stuck cannot stall them: its ping is
// recorded before the write and simply goes overdue.
func (c *carrier) sendPings() {
	for {
		select {
		case quiet := <-c.pingNow:
			c.mu.Lock()
			id := c.nextPing
			c.nextPing++
			c.pings[id] = ping{sent: time.Now(), quiet: quiet}
			c.mu.Unlock()
			var body [4]byte
			binary.BigEndian.PutUint32(body[:], id)
			if c.conn.WriteControl(proxy.CtrlPing, body[:]) != nil {
				return
			}
		case <-c.session.CloseChan():
			return
		}
	}
}

func (c *carrier) ping(now time.Time) {
	quiet := !c.conn.ReceivingData() && now.Sub(c.conn.LastData()) >= quietAfter && now.Sub(c.conn.LastSent()) >= quietAfter
	select {
	case c.pingNow <- quiet:
	default:
	}
}

// quietMedian returns the median of c's recent quiet round trips, if it has enough.
func (c *carrier) quietMedian(now time.Time) (time.Duration, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var recent []time.Duration
	for _, s := range c.quiet {
		if now.Sub(s.at) <= quietWindow {
			recent = append(recent, s.rtt)
		}
	}
	if len(recent) < minQuietSamples {
		return 0, false
	}
	slices.Sort(recent)
	return recent[len(recent)/2], true
}

// pingInterval picks how often to ping a carrier from how long ago its last smux
// data arrived, how long ago its last stream closed, and how many it has open.
func pingInterval(sinceData, sinceStream time.Duration, streams int) time.Duration {
	switch {
	case sinceData < quietAfter:
		return busyPing
	case streams > 0 || sinceStream < warmFor:
		return warmPing
	default:
		return coldPing
	}
}

// pongOverdue reports whether a ping has waited at least d for its pong.
func (c *carrier) pongOverdue(d time.Duration) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, pg := range c.pings {
		if time.Since(pg.sent) >= d {
			return true
		}
	}
	return false
}

// unresponsive reports whether c has left a ping unanswered for d and delivered no
// data for as long. A busy carrier's pong can wait behind its own queue while its
// data keeps arriving, which proves it alive.
func (c *carrier) unresponsive(d time.Duration) bool {
	return c.pongOverdue(d) && time.Since(c.conn.LastData()) >= d
}

// ackOverdue reports whether a stream has waited past c's reply deadline for its
// acknowledgement while no data arrived for as long either; like a pong, an
// acknowledgement can wait behind a busy carrier's own queue.
func (c *carrier) ackOverdue() bool {
	d := c.replyDeadline()
	if time.Since(c.conn.LastData()) < d {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, opened := range c.waiting {
		if time.Since(opened) >= d {
			return true
		}
	}
	return false
}

// replyDeadline is how long a ping or acknowledgement on c may take before c is
// suspect.
func (c *carrier) replyDeadline() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.srtt == 0 {
		return maxReplyDeadline
	}
	return min(max(c.srtt+4*c.rttvar, replyRoundTrips*c.srtt, minReplyDeadline), maxReplyDeadline)
}

type verdict string

const (
	closed    verdict = "closed"
	silent    verdict = "silent"
	noAck     verdict = "acknowledgement overdue"
	slow      verdict = "slow"
	goingAway verdict = "server going away"
)

// A health cohort contains values only. Draining and private carriers neither
// mask an outage nor serve as the baseline for replacing another carrier.
type carrierHealth struct {
	id           uint64
	acked        bool
	unresponsive bool
	ackOverdue   bool
	age          time.Duration
	median       time.Duration // -1 unless an ordinary slot has enough quiet samples
}

type healthCohort []carrierHealth

// healthSnapshot samples pool membership under p.mu. Only the watched carrier
// needs its stream acknowledgements checked; quiet medians are sampled every slowEvery.
func (p *pool) healthSnapshot(now time.Time, watching *carrier, compare bool) healthCohort {
	var cohort healthCohort
	for _, c := range slices.Concat(p.carriers, p.standby) {
		if c == nil || c.state != carrierEarly && c.state != carrierActive && c.state != carrierStandby || c.down() || c.goaway.Load() != nil {
			continue
		}
		h := carrierHealth{id: c.id, acked: c.conn.Acked(), age: now.Sub(c.ready), median: -1}
		h.unresponsive = h.acked && c.unresponsive(c.replyDeadline())
		h.ackOverdue = c == watching && c.ackOverdue()
		if compare && h.acked && c.state != carrierStandby {
			if median, ok := c.quietMedian(now); ok {
				h.median = median
			}
		}
		cohort = append(cohort, h)
	}
	return cohort
}

func (cohort healthCohort) linkQuiet() bool {
	seen := false
	for _, h := range cohort {
		if h.acked {
			if !h.unresponsive {
				return false
			}
			seen = true
		}
	}
	return seen
}

// A link outage suppresses first-flight expiry, stream ACK and slow-strike verdicts.
func (cohort healthCohort) evaluate(id uint64, quiet bool) verdict {
	var mine carrierHealth
	best := time.Duration(-1)
	for _, h := range cohort {
		if h.id == id {
			mine = h
		} else if h.median >= 0 && (best < 0 || h.median < best) {
			best = h.median
		}
	}
	switch {
	case mine.id != id:
		return "" // GOAWAY or EOF during sampling; watch checks them on the next tick.
	case mine.unresponsive || !quiet && !mine.acked && mine.age >= suspectAfter:
		return silent
	case !quiet && mine.ackOverdue:
		return noAck
	case !quiet && mine.median >= 0 && best >= 0 && slowerThan(mine.median, best):
		return slow
	default:
		return ""
	}
}

func slowerThan(mine, best time.Duration) bool {
	return mine-best >= max(best/2, minSlowMargin)
}

func (p *pool) watchSample(c *carrier, now time.Time, lastPing *time.Time, compare bool) (healthCohort, verdict) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.slotMatches(c.slot, c.id) || c.down() {
		return nil, closed
	}
	if c.state == carrierDraining {
		return nil, "" // Only the roller or a transport failure ends this watch.
	}
	if c.state != carrierEarly && c.state != carrierActive {
		return nil, closed
	}
	if c.goaway.Load() != nil {
		return nil, goingAway
	}
	p.promote(c)
	sinceStream := now.Sub(time.Unix(0, c.lastStream.Load()))
	interval := pingInterval(now.Sub(c.conn.LastData()), sinceStream, c.session.NumStreams())
	// Half a tick of slack avoids doubling the 500ms warm ping interval.
	if now.Sub(*lastPing) >= interval-healthCheck/2 {
		*lastPing = now
		c.ping(now)
	}
	return p.healthSnapshot(now, c, compare), ""
}

func (p *pool) watch(c *carrier) verdict {
	tick := time.NewTicker(healthCheck)
	defer tick.Stop()
	var strikes int
	var lastPing time.Time
	lastSlowCheck, lastLog := time.Now(), time.Now()
	for {
		select {
		case <-p.ctx.Done():
			return closed
		case <-c.session.CloseChan():
			return closed
		case now := <-tick.C:
			compare := now.Sub(lastSlowCheck) >= slowEvery
			cohort, v := p.watchSample(c, now, &lastPing, compare)
			if v != "" {
				return v
			}
			if cohort == nil {
				continue
			}
			quiet := cohort.linkQuiet()
			if quiet {
				p.probeOutage()
				strikes = 0
			}
			v = cohort.evaluate(c.id, quiet)
			if compare && !quiet {
				lastSlowCheck = now
				if v == slow {
					strikes++
					if strikes < slowStrikes {
						v = ""
					}
				} else {
					strikes = 0
				}
			}
			if v != "" {
				return v
			}
			if now.Sub(lastLog) >= metricsEvery {
				lastLog = now
				c.mu.Lock()
				srtt := c.srtt
				c.mu.Unlock()
				p.logf("carrier %d: rtt %s, reply deadline %s, %d streams", c.slot, srtt.Round(time.Millisecond), c.replyDeadline().Round(time.Millisecond), c.session.NumStreams())
			}
		}
	}
}

func (p *pool) linkQuiet() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.healthSnapshot(time.Now(), nil, false).linkQuiet()
}

// probeOutage dials one fresh carrier at a time while the link stays quiet.
// Carriers whose path state was lost may never hear back, so the first acknowledged
// probe is what ends the outage; it then serves from standby until slot 0 has an
// acknowledged carrier again.
func (p *pool) probeOutage() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ctx.Err() != nil || !p.probing.CompareAndSwap(false, true) {
		return
	}
	p.wg.Go(func() {
		defer p.probing.Store(false)
		p.logf("link: no carrier answered a ping in time, probing")
		for p.linkQuiet() {
			c, err := p.dialAcked(p.snapshot())
			if err != nil {
				if !p.sleep(minBackoff) {
					return
				}
				continue
			}
			p.mu.Lock()
			if p.ctx.Err() != nil || c.gen != p.snap.gen || !c.verified() || !p.transitionCarrier(c, carrierStandby) {
				p.mu.Unlock()
				p.discard(c)
				continue
			}
			delete(p.private, c)
			p.standby = append(p.standby, c)
			p.wg.Go(func() { p.retire(c) })
			p.wake()
			p.mu.Unlock()
			p.logf("link: probe acknowledged, outage over")
			return
		}
	})
}

// A retirer owns only the displaced identity, never its former slot.
func (p *pool) retire(c *carrier) {
	tick := time.NewTicker(healthCheck)
	defer tick.Stop()
	for {
		select {
		case <-p.ctx.Done():
			return
		case <-c.session.CloseChan():
		case <-tick.C:
		}
		p.mu.Lock()
		i := slices.IndexFunc(p.standby, func(s *carrier) bool { return s.id == c.id })
		if i < 0 || p.standby[i] != c || c.state != carrierStandby && c.state != carrierDraining {
			p.mu.Unlock()
			return
		}
		if c.state == carrierStandby && c.goaway.Load() != nil {
			p.transitionCarrier(c, carrierDraining)
		}
		replacement := p.carriers[c.slot]
		idle := c.pendingOpens == 0 && c.session.NumStreams() == 0
		if c.down() || c.pongOverdue(deadAfter) || idle && (c.state == carrierDraining || replacement != nil && replacement.conn.Acked()) {
			p.transitionCarrier(c, carrierClosed)
			p.standby = slices.Delete(p.standby, i, i+1)
			p.wake()
			p.mu.Unlock()
			c.session.Close()
			p.logf("carrier %d: retired after %s: %s", c.slot, c.lifetime(), c.closeReason())
			return
		}
		if c.state == carrierStandby {
			c.ping(time.Now())
		}
		p.mu.Unlock()
	}
}

// openStream waits for a usable carrier when none is ready yet, such as right
// after start or an outage, so the stream rides the new carrier's first flight.
func (p *pool) openStream(ctx context.Context) (*carrierStream, error) {
	return p.open(ctx, nil)
}

type openResult struct {
	stream *carrierStream
	err    error
}

func (p *pool) open(ctx context.Context, request []byte) (*carrierStream, error) {
	if !p.begin() {
		return nil, net.ErrClosed
	}
	defer p.wg.Done()
	wait, cancel := context.WithTimeoutCause(ctx, carrierWait, errNoCarrier)
	defer cancel()
	for wait.Err() == nil {
		p.mu.Lock()
		changed := p.changed
		c := p.pickLocked()
		var result chan openResult
		if c != nil {
			from := c.state
			c.pendingOpens++
			result = make(chan openResult)
			p.wg.Go(func() { p.openReserved(wait, c, from, request, result) })
		}
		p.mu.Unlock()
		if result != nil {
			select {
			case r := <-result:
				if r.stream != nil || r.err != nil {
					return r.stream, r.err
				}
			case <-wait.Done():
				return nil, context.Cause(wait)
			case <-p.ctx.Done():
				return nil, net.ErrClosed
			}
		}
		select {
		case <-changed:
		case <-time.After(healthCheck): // A recovered standby raises no signal.
		case <-wait.Done():
			return nil, context.Cause(wait)
		case <-p.ctx.Done():
			return nil, net.ErrClosed
		}
	}
	return nil, context.Cause(wait)
}

// smux has no context-aware SYN. The worker owns the reservation and any late
// stream until the caller accepts it; cancellation never kills a shared carrier.
func (p *pool) openReserved(ctx context.Context, c *carrier, from carrierState, request []byte, result chan<- openResult) {
	s, err := c.session.OpenStream()
	p.mu.Lock()
	c.pendingOpens--
	var stream *carrierStream
	if err == nil && ctx.Err() == nil && p.ctx.Err() == nil && p.reservationValid(c, from) {
		stream = c.newStream(s)
	}
	p.mu.Unlock()
	var r openResult
	if stream != nil {
		r.stream = stream
		if request != nil {
			deadline, _ := ctx.Deadline()
			stream.SetWriteDeadline(deadline)
			_, r.err = stream.Write(request)
			stream.SetWriteDeadline(time.Time{})
			if r.err != nil {
				r.stream = nil
			}
		}
	}
	select {
	case result <- r:
		if r.stream != nil {
			return
		}
	case <-ctx.Done():
	case <-p.ctx.Done():
	}
	if stream != nil {
		stream.Close()
	} else if s != nil {
		s.Close()
	}
}

// A reservation may survive early -> active, but cannot follow a slot to its
// replacement or deliver a new stream on a carrier that has since been displaced.
func (p *pool) reservationValid(c *carrier, from carrierState) bool {
	if from == carrierStandby {
		return c.selectable(carrierStandby) && slices.Contains(p.standby, c)
	}
	return p.slotMatches(c.slot, c.id) && (c.selectable(carrierEarly) || c.selectable(carrierActive))
}

func (p *pool) pick() *carrier {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.pickLocked()
}

func (p *pool) pickLocked() *carrier {
	if p.ctx.Err() != nil {
		return nil
	}
	if p.opened == 0 {
		p.grow()
	}
	for _, c := range p.carriers {
		if c != nil {
			p.promote(c)
		}
	}
	best := quickest(p.carriers)
	if best != nil && (best.load() > 0 || !p.spare(best)) {
		// Keep an idle carrier in reserve: open another in the background as soon as
		// this one takes a stream, so a request that arrives during a long download
		// gets a carrier of its own instead of queueing behind it.
		p.grow()
	}
	if best == nil {
		// A standby carrier takes new streams only once it answers pings or delivers
		// data again; that proves more than a new carrier still waiting for its
		// acknowledgement. One the server is closing never does.
		best = fewestStreams(p.standby, carrierStandby)
	}
	if best == nil {
		best = fewestStreams(p.carriers, carrierEarly)
	}
	return best
}

// spare reports whether a slot other than c's has an idle carrier or is still
// opening one; the caller holds p.mu.
func (p *pool) spare(c *carrier) bool {
	for slot := range p.opened {
		if slot == c.slot {
			continue
		}
		if o := p.carriers[slot]; o == nil || o.selectable(carrierEarly) || o.selectable(carrierActive) && o.load() == 0 {
			return true
		}
	}
	return false
}

// Selection and load are sampled with p.mu held, including opens not yet in smux.
func (c *carrier) load() int { return c.session.NumStreams() + c.pendingOpens }

func (c *carrier) selectable(want carrierState) bool {
	switch want {
	case carrierEarly, carrierActive, carrierStandby:
		return c.state == want && !c.down() && c.goaway.Load() == nil &&
			(want != carrierStandby || !c.unresponsive(c.replyDeadline()))
	}
	return false
}

func fewestStreams(carriers []*carrier, want carrierState) *carrier {
	var best *carrier
	for _, c := range carriers {
		if c == nil || !c.selectable(want) {
			continue
		}
		if best == nil || c.load() < best.load() {
			best = c
		}
	}
	return best
}

// quickest picks the acknowledged carrier where a new stream should hear back
// soonest, skipping any whose server is going away before watch moves it to standby.
func quickest(carriers []*carrier) *carrier {
	now := time.Now()
	var acked []*carrier
	var waits []time.Duration
	var streams []int
	for _, c := range carriers {
		if c == nil || !c.selectable(carrierActive) {
			continue
		}
		acked = append(acked, c)
		waits = append(waits, c.expectedWait(now))
		streams = append(streams, c.load())
	}
	if len(acked) == 0 {
		return nil
	}
	return acked[choose(waits, streams)]
}

// choose returns which carrier to use from each one's expected wait, negative when
// unknown, and stream count. Waits within a band of the best count as tied, and so
// do unknown ones; among the tied, the fewest streams wins.
func choose(waits []time.Duration, streams []int) int {
	fastest := time.Duration(-1)
	for _, w := range waits {
		if w >= 0 && (fastest < 0 || w < fastest) {
			fastest = w
		}
	}
	limit := fastest + max(fastest/4, minWaitBand)
	best := -1
	for i, w := range waits {
		if fastest >= 0 && w > limit {
			continue
		}
		if best < 0 || streams[i] < streams[best] {
			best = i
		}
	}
	return best
}

// expectedWait estimates how long a new stream's request would wait for its
// acknowledgement on c: the latest round trip, or longer while a ping or an
// acknowledgement has gone unanswered for longer than that, which shows a stall
// before any reply returns. It is negative while c has neither.
func (c *carrier) expectedWait(now time.Time) time.Duration {
	wait := time.Duration(-1)
	if latest := c.latest.Load(); latest != 0 {
		wait = time.Duration(latest)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, pg := range c.pings {
		wait = max(wait, now.Sub(pg.sent))
	}
	for _, opened := range c.waiting {
		wait = max(wait, now.Sub(opened))
	}
	return wait
}

type preludeState uint8

const (
	preludeAwaitAck preludeState = iota
	preludeAwaitResult
	preludePayload
	preludeFailed
)

// carrierStream strips the server's acknowledgement and result from the front of a
// stream: the acknowledgement becomes a round-trip sample for its carrier, and a
// failed result ends the stream with the server's reason.
type carrierStream struct {
	*smux.Stream
	c                *carrier
	openDisplacedGen uint64
	opened           time.Time
	requested        atomic.Int64 // unix nanoseconds of the first write, which carries the request
	readMu           sync.Mutex   // serialize prelude consumption, including concurrent net.Conn reads
	prelude          preludeState
	preludeErr       error
	reset            atomic.Bool // the server reset the stream; its reads and writes then fail with proxy.ErrReset
}

func (c *carrier) newStream(s *smux.Stream) *carrierStream {
	c.mu.Lock()
	cs := &carrierStream{Stream: s, c: c, opened: time.Now(), openDisplacedGen: c.displacedGen}
	if c.waiting == nil {
		c.waiting = make(map[*carrierStream]time.Time)
	}
	c.waiting[cs] = cs.opened
	if c.streams == nil {
		c.streams = make(map[uint32]*carrierStream)
	}
	c.streams[s.ID()] = cs
	c.mu.Unlock()
	return cs
}

func (s *carrierStream) track(onDisplace func()) {
	c := s.c
	c.mu.Lock()
	if c.displacedGen != s.openDisplacedGen || s.carrierDown() {
		c.mu.Unlock()
		// Registration can hold the replay lock, which the callback also needs.
		c.run(onDisplace)
		return
	}
	if c.unanswered == nil {
		c.unanswered = make(map[*carrierStream]func())
	}
	c.unanswered[s] = onDisplace
	c.mu.Unlock()
}

func (s *carrierStream) untrack() {
	s.c.mu.Lock()
	delete(s.c.unanswered, s)
	s.c.mu.Unlock()
}

func (s *carrierStream) carrierDown() bool { return s.c.down() }

func (s *carrierStream) Write(b []byte) (int, error) {
	s.requested.CompareAndSwap(0, time.Now().UnixNano())
	n, err := s.Stream.Write(b)
	// Reported as the reset it is, so the relay does not send a RESET back.
	if err != nil && s.reset.Load() {
		err = proxy.ErrReset
	}
	return n, err
}

func (s *carrierStream) Read(b []byte) (n int, err error) {
	s.readMu.Lock()
	defer s.readMu.Unlock()
	switch s.prelude {
	case preludeFailed:
		return 0, s.preludeErr
	case preludeAwaitAck:
		if err = proxy.ReadAck(s.Stream); err != nil {
			break
		}
		s.c.acknowledged(s, time.Since(time.Unix(0, s.requested.Load())))
		s.prelude = preludeAwaitResult
		fallthrough
	case preludeAwaitResult:
		if err = proxy.ReadResult(s.Stream); err != nil {
			break
		}
		s.prelude = preludePayload
		fallthrough
	case preludePayload:
		n, err = s.Stream.Read(b)
	}
	if err != nil && s.reset.Load() {
		err = proxy.ErrReset
	}
	if err != nil && s.prelude != preludePayload {
		s.prelude, s.preludeErr = preludeFailed, err
	}
	return n, err
}

// WriteTo hides smux's copy loop so io.Copy still goes through Read.
func (s *carrierStream) WriteTo(w io.Writer) (int64, error) {
	return io.Copy(w, struct{ io.Reader }{s})
}

func (s *carrierStream) Close() error {
	s.c.mu.Lock()
	delete(s.c.waiting, s)
	delete(s.c.streams, s.ID())
	s.c.mu.Unlock()
	s.c.lastStream.Store(time.Now().UnixNano())
	return s.Stream.Close()
}

// Abort resets the server's end of the stream too. It writes the RESET before the
// relay closes the stream, so it reaches the server ahead of the stream's FIN; a
// carrier whose writes are stuck holds the relay until the pool closes it.
func (s *carrierStream) Abort() {
	s.c.conn.WriteControl(proxy.CtrlReset, proxy.ResetBody(s.ID(), proxy.ResetAborted))
}

func (c *carrier) acknowledged(s *carrierStream, rtt time.Duration) {
	c.mu.Lock()
	delete(c.waiting, s)
	c.mu.Unlock()
	c.sample(rtt)
}

func (c *carrier) sample(rtt time.Duration) {
	c.latest.Store(int64(rtt))
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.srtt == 0 {
		c.srtt, c.rttvar = rtt, rtt/2
		return
	}
	diff := c.srtt - rtt
	if diff < 0 {
		diff = -diff
	}
	c.rttvar += (diff - c.rttvar) / 4
	c.srtt += (rtt - c.srtt) / 8
}
