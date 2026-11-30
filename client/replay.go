package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/SukkaW/hikyaku/proxy"
)

const (
	maxReplayBuffer = 64 << 10
	maxReplays      = 2
	requestDelay    = 10 * time.Millisecond
)

type replayState uint8

const (
	replayPending replayState = iota
	replayEligible
	replayMoving
	replayPassThrough
	replayClosed
)

func (s replayState) String() string {
	names := [...]string{"pending", "eligible", "moving", "pass-through", "closed"}
	if int(s) >= len(names) {
		return fmt.Sprintf("replayState(%d)", s)
	}
	return names[s]
}

type streamOpener interface {
	openStream(context.Context) (*carrierStream, error)
}

// The ID and stream are published together under mu.
type replayAttempt struct {
	attemptID uint64
	stream    *carrierStream
}

type replayStream struct {
	opener      streamOpener
	destination proxy.Addr
	connect     []byte // immutable CONNECT prefix, also used for retries

	writeMu         sync.Mutex // serializes app writes, the CONNECT timer and FIN
	mu              sync.Mutex // protects the FSM and binding; never held across I/O
	attempt         replayAttempt
	state           replayState
	sent            []byte
	moved           chan struct{} // waiters wake on leaving replayMoving
	replays         int
	writeHalfClosed bool
	request         []byte // nil once the initial CONNECT has been claimed for writing
	flush           *time.Timer
	terminalErr     error
}

func newReplayStream(ctx context.Context, opener streamOpener, destination proxy.Addr) (*replayStream, error) {
	request, err := proxy.AppendConnect(nil, destination)
	if err != nil {
		return nil, err
	}
	s, err := opener.openStream(ctx)
	if err != nil {
		return nil, err
	}
	r := &replayStream{opener: opener, destination: destination, connect: request, request: request, attempt: replayAttempt{1, s}}
	r.flush = time.AfterFunc(requestDelay, r.flushRequest)
	return r, nil
}

func (r *replayStream) snapshot() (replayAttempt, replayState) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.attempt, r.state
}

// transition is called with mu held. Registration belongs to this exact attempt,
// even when a subsequent move picks the same carrier again.
func (r *replayStream) transition(to replayState) bool {
	var legal bool
	switch r.state {
	case replayPending:
		legal = to == replayEligible || to == replayPassThrough || to == replayClosed
	case replayEligible:
		legal = to == replayMoving || to == replayPassThrough || to == replayClosed
	case replayMoving:
		legal = to == replayEligible || to == replayPassThrough || to == replayClosed
	case replayPassThrough:
		legal = to == replayClosed
	}
	if !legal {
		return false
	}
	a := r.attempt
	if r.state == replayEligible {
		a.stream.untrack()
	}
	if r.state == replayMoving {
		close(r.moved)
		r.moved = nil
	}
	if to == replayMoving {
		r.moved = make(chan struct{})
	}
	r.state = to
	if to == replayEligible {
		a.stream.track(func() { r.abandon(a) })
	}
	if to == replayClosed || to == replayPassThrough {
		r.sent = nil
	}
	return true
}

// flushPending runs under writeMu. A timer write failure must wake a blocked reader.
func (r *replayStream) flushPending() error {
	r.mu.Lock()
	request, a := r.request, r.attempt
	r.request = nil
	r.mu.Unlock()
	if request != nil {
		if _, err := a.stream.Write(request); err != nil {
			return r.fail(a, err)
		}
	}
	return nil
}

func (r *replayStream) flushRequest() {
	r.writeMu.Lock()
	defer r.writeMu.Unlock()
	r.flushPending()
}

// ready waits with mu released: neither a blocked app write nor a reader owns a move.
// The caller holds mu on entry and return.
func (r *replayStream) ready() (replayAttempt, error) {
	for r.state == replayMoving {
		done := r.moved
		r.mu.Unlock()
		<-done
		r.mu.Lock()
	}
	return r.attempt, r.terminalErr
}

func (r *replayStream) Write(b []byte) (int, error) {
	r.writeMu.Lock()
	defer r.writeMu.Unlock()
	r.mu.Lock()
	a, err := r.ready()
	if err != nil {
		r.mu.Unlock()
		return 0, err
	}
	if r.writeHalfClosed {
		r.mu.Unlock()
		return 0, io.ErrClosedPipe
	}
	out := r.prepareWrite(b)
	r.mu.Unlock()
	if _, err := a.stream.Write(out); err != nil {
		if err = r.afterFailure(a, err); err != nil {
			return 0, err
		}
	}
	return len(b), nil
}

// Only a TLS handshake first flight can safely be resent to the origin.
func (r *replayStream) prepareWrite(b []byte) []byte {
	if r.state == replayPending && len(b) != 0 {
		if len(b) >= 2 && b[0] == 0x16 && b[1] == 0x03 && len(b) <= maxReplayBuffer {
			r.transition(replayEligible)
		} else {
			r.transition(replayPassThrough)
		}
	}
	if r.state == replayEligible {
		if len(b) <= maxReplayBuffer-len(r.sent) {
			r.sent = append(r.sent, b...)
		} else {
			r.transition(replayPassThrough)
		}
	}
	if r.request != nil {
		r.flush.Stop()
		b = append(r.request[:len(r.request):len(r.request)], b...)
		r.request = nil
	}
	return b
}

func (r *replayStream) Read(b []byte) (int, error) {
	for {
		r.mu.Lock()
		a, err := r.ready()
		r.mu.Unlock()
		if err != nil {
			return 0, err
		}
		n, err := a.stream.Read(b)
		var failed *proxy.ResultError
		if n > 0 || errors.As(err, &failed) {
			if !r.markAnswered(a, failed) {
				continue
			}
			if failed != nil {
				a.stream.c.pool.logf("%s: %v", r.destination, failed)
				a.stream.Close()
			}
			return n, err
		}
		if err == nil {
			return 0, nil
		}
		if err = r.afterFailure(a, err); err != nil {
			return 0, err
		}
	}
}

// Never take writeMu here: a blocked writer may need the app to consume this byte.
func (r *replayStream) markAnswered(a replayAttempt, failure *proxy.ResultError) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if a.attemptID != r.attempt.attemptID || r.state == replayMoving || r.state == replayClosed {
		return false
	}
	if failure != nil {
		r.transition(replayClosed)
		r.terminalErr, r.request = failure, nil
	} else {
		r.transition(replayPassThrough)
	}
	return true
}

// Only a failure on the current binding can start a retry. Old writes are already
// in the replayed flight; old reads retry instead of delivering bytes or errors.
func (r *replayStream) afterFailure(a replayAttempt, cause error) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if a.attemptID == r.attempt.attemptID && r.state == replayEligible && a.stream.carrierDown() {
		r.startMove(a, false)
	}
	current, err := r.ready()
	if err != nil {
		return err
	}
	if current.attemptID != a.attemptID {
		return nil
	}
	return cause
}

func (r *replayStream) abandon(a replayAttempt) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.attempt.attemptID == a.attemptID && r.state == replayEligible {
		r.startMove(a, true)
	}
}

// Only the eligible -> moving winner may replace this attempt. It owns a fixed
// snapshot of the flight and FIN; later app writes and half-closes wait in ready.
func (r *replayStream) startMove(old replayAttempt, reset bool) {
	r.transition(replayMoving)
	r.replays++
	flight := append(r.connect[:len(r.connect):len(r.connect)], r.sent...)
	go func() {
		if reset {
			old.stream.SetDeadline(time.Now())
			old.stream.Abort() // RESET before FIN; never stall the replacement dial
		}
		old.stream.Close()
	}()
	go r.replace(old, flight, r.writeHalfClosed)
}

func (r *replayStream) replace(old replayAttempt, flight []byte, fin bool) {
	// The original dial context only governs opening, not the established connection.
	s, err := r.opener.openStream(context.Background())
	if err != nil {
		r.fail(old, err)
		return
	}
	r.mu.Lock()
	if r.state != replayMoving || r.attempt.attemptID != old.attemptID {
		r.mu.Unlock()
		s.Close()
		return
	}
	a := replayAttempt{old.attemptID + 1, s}
	r.attempt = a // Close can interrupt the resend, but ready() cannot use it yet.
	r.mu.Unlock()
	if _, err = s.Write(flight); err == nil && fin {
		err = s.CloseWrite()
	}
	if err != nil {
		r.fail(a, err)
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.state != replayMoving || r.attempt.attemptID != a.attemptID {
		return
	}
	if r.replays == maxReplays {
		r.transition(replayPassThrough)
	} else {
		r.transition(replayEligible)
	}
}

func (r *replayStream) fail(a replayAttempt, cause error) error {
	r.mu.Lock()
	if a.attemptID != r.attempt.attemptID {
		r.mu.Unlock()
		return cause
	}
	if !r.transition(replayClosed) {
		err := r.terminalErr
		r.mu.Unlock()
		return err
	}
	r.terminalErr, r.request = cause, nil
	r.mu.Unlock()
	a.stream.Close()
	return cause
}

func (r *replayStream) Close() error {
	r.mu.Lock()
	r.flush.Stop()
	s := r.attempt.stream
	changed := r.transition(replayClosed)
	if changed {
		r.terminalErr, r.request = net.ErrClosed, nil
	}
	r.mu.Unlock()
	if changed {
		return s.Close()
	}
	return nil
}

func (r *replayStream) CloseWrite() error {
	r.writeMu.Lock()
	defer r.writeMu.Unlock()
	r.flush.Stop()
	if err := r.flushPending(); err != nil {
		return err
	}
	r.mu.Lock()
	a, err := r.ready()
	if err != nil {
		r.mu.Unlock()
		return err
	}
	if r.writeHalfClosed {
		r.mu.Unlock()
		return io.ErrClosedPipe
	}
	r.writeHalfClosed = true
	r.mu.Unlock()
	if err := a.stream.CloseWrite(); err != nil {
		return r.afterFailure(a, err)
	}
	return nil
}

func (r *replayStream) stream() *carrierStream             { a, _ := r.snapshot(); return a.stream }
func (r *replayStream) Abort()                             { r.stream().Abort() }
func (r *replayStream) LocalAddr() net.Addr                { return r.stream().LocalAddr() }
func (r *replayStream) RemoteAddr() net.Addr               { return r.stream().RemoteAddr() }
func (r *replayStream) SetDeadline(t time.Time) error      { return r.stream().SetDeadline(t) }
func (r *replayStream) SetReadDeadline(t time.Time) error  { return r.stream().SetReadDeadline(t) }
func (r *replayStream) SetWriteDeadline(t time.Time) error { return r.stream().SetWriteDeadline(t) }
