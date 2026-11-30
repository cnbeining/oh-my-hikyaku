package proxy

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"unicode/utf8"
)

const (
	wsContinuation = 0x0
	wsBinary       = 0x2
	wsClose        = 0x8
	wsPing         = 0x9
	wsPong         = 0xa
)

type wsMessageState uint8

const (
	wsMsgWhole wsMessageState = iota
	wsMsgFragmented
)

func (s wsMessageState) String() string {
	switch s {
	case wsMsgWhole:
		return "whole"
	case wsMsgFragmented:
		return "fragmented"
	default:
		return fmt.Sprintf("wsMessageState(%d)", uint8(s))
	}
}

type wsLifecycleState uint8

const (
	wsStateOpen wsLifecycleState = iota
	wsStatePeerClosing
	wsStateFailed
	wsStateClosed
)

func (s wsLifecycleState) String() string {
	switch s {
	case wsStateOpen:
		return "open"
	case wsStatePeerClosing:
		return "peer closing"
	case wsStateFailed:
		return "failed"
	case wsStateClosed:
		return "closed"
	default:
		return fmt.Sprintf("wsLifecycleState(%d)", uint8(s))
	}
}

type wsControlState uint8

const (
	wsCtrlIdle wsControlState = iota
	wsCtrlPongPending
	wsCtrlClosePending
	wsCtrlCloseSent
)

func (s wsControlState) String() string {
	switch s {
	case wsCtrlIdle:
		return "idle"
	case wsCtrlPongPending:
		return "pong pending"
	case wsCtrlClosePending:
		return "close pending"
	case wsCtrlCloseSent:
		return "close sent"
	default:
		return fmt.Sprintf("wsControlState(%d)", uint8(s))
	}
}

var errWSPeerClose = errors.New("WebSocket peer sent Close")

type wsConn struct {
	net.Conn
	client bool

	readMu     sync.Mutex
	r          *bufio.Reader
	message    wsMessageState
	remaining  uint64
	mask       [4]byte
	maskOffset int
	readErr    error

	writeMu  sync.Mutex
	wbuf     []byte
	writeErr error

	stateMu   sync.Mutex
	state     wsLifecycleState
	closeOnce sync.Once
	closeErr  error

	ctrlMu      sync.Mutex
	ctrlState   wsControlState
	ctrlPayload []byte
}

func (c *wsConn) transitionState(to wsLifecycleState) bool {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	if c.state == wsStateOpen && to == wsStatePeerClosing ||
		(c.state == wsStateOpen || c.state == wsStatePeerClosing) && (to == wsStateFailed || to == wsStateClosed) {
		c.state = to
		return true
	}
	return false
}

func (c *wsConn) lifecycleState() wsLifecycleState {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	return c.state
}

func (c *wsConn) Close() error {
	c.closeOnce.Do(func() {
		c.transitionState(wsStateClosed)
		c.closeErr = c.Conn.Close()
	})
	return c.closeErr
}

func (c *wsConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if c.readErr != nil || len(p) == 0 {
		return 0, c.readErr
	}
	for c.remaining == 0 {
		if err := c.nextFrame(); err != nil {
			return 0, c.rememberReadError(err)
		}
	}
	n, err := c.r.Read(p[:min(uint64(len(p)), c.remaining)])
	if !c.client {
		wsMask(p[:n], c.mask, c.maskOffset)
		c.maskOffset = (c.maskOffset + n) & 3
	}
	c.remaining -= uint64(n)
	if err != nil {
		err = c.rememberReadError(err)
	}
	return n, err
}

func (c *wsConn) rememberReadError(err error) error {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return err
	}
	switch {
	case err == errWSPeerClose:
		err = io.EOF
	case err == io.EOF && (c.remaining != 0 || c.r.Buffered() != 0 || c.message == wsMsgFragmented) && c.lifecycleState() != wsStateClosed:
		err = io.ErrUnexpectedEOF
		c.transitionState(wsStateFailed)
	case err == io.EOF:
		c.transitionState(wsStateClosed)
	default:
		c.transitionState(wsStateFailed)
	}
	c.readErr = err
	return err
}

// Peek until the whole header (and, for controls, payload) is available. A read
// timeout then consumes nothing, even halfway through an extended length or mask.
func (c *wsConn) nextFrame() error {
	b, err := c.r.Peek(2)
	if err != nil {
		return err
	}
	op, fin := b[0]&15, b[0]&0x80 != 0
	length := uint64(b[1] & 127)
	if b[0]&0x70 != 0 || (b[1]&0x80 != 0) == c.client {
		return errors.New("invalid WebSocket RSV or mask bits")
	}
	switch op {
	case wsContinuation, wsBinary:
		if (op == wsContinuation) != (c.message == wsMsgFragmented) {
			return errors.New("unexpected WebSocket fragment")
		}
	case wsClose, wsPing, wsPong:
		if !fin || length > 125 {
			return errors.New("invalid WebSocket control frame")
		}
	default:
		return fmt.Errorf("unsupported WebSocket opcode %d", op)
	}
	length, size, err := c.frameLength(length)
	if err != nil {
		return err
	}
	if !c.client {
		size += 4
	}
	if op >= wsClose {
		return c.readControl(op, size, int(length))
	}
	b, err = c.r.Peek(size)
	if err != nil {
		return err
	}
	if !c.client {
		copy(c.mask[:], b[size-4:])
	}
	c.r.Discard(size) // already peeked
	c.remaining, c.maskOffset = length, 0
	if fin {
		c.message = wsMsgWhole
	} else {
		c.message = wsMsgFragmented
	}
	return nil
}

func (c *wsConn) frameLength(length uint64) (uint64, int, error) {
	switch length {
	case 126:
		b, err := c.r.Peek(4)
		if err != nil {
			return 0, 0, err
		}
		if n := binary.BigEndian.Uint16(b[2:]); n >= 126 {
			return uint64(n), 4, nil
		}
	case 127:
		b, err := c.r.Peek(10)
		if err != nil {
			return 0, 0, err
		}
		if n := binary.BigEndian.Uint64(b[2:]); n > 65535 && n < 1<<63 {
			return n, 10, nil
		}
	default:
		return length, 2, nil
	}
	return 0, 0, errors.New("invalid WebSocket payload length")
}

func (c *wsConn) readControl(op byte, size, length int) error {
	b, err := c.r.Peek(size + length)
	if err != nil {
		return err
	}
	p := b[size:]
	if !c.client {
		wsMask(p, [4]byte(b[size-4:size]), 0)
	}
	switch op {
	case wsClose:
		if !wsValidClose(p) {
			return errors.New("invalid WebSocket close payload")
		}
		if c.transitionState(wsStatePeerClosing) {
			c.queueControl(wsClose, p)
		}
		err = errWSPeerClose
	case wsPing:
		c.queueControl(wsPong, p)
	}
	c.r.Discard(len(b))
	return err
}

func wsValidClose(p []byte) bool {
	if len(p) < 2 {
		return len(p) == 0
	}
	code := binary.BigEndian.Uint16(p)
	return ((code >= 1000 && code <= 1014 && code != 1004 && code != 1005 && code != 1006) || (code >= 3000 && code < 5000)) && utf8.Valid(p[2:])
}

func (c *wsConn) queueControl(op byte, payload []byte) {
	c.ctrlMu.Lock()
	defer c.ctrlMu.Unlock()
	if c.ctrlState != wsCtrlIdle && c.ctrlState != wsCtrlPongPending {
		return
	}
	switch op {
	case wsPong:
		c.ctrlState = wsCtrlPongPending
	case wsClose:
		c.ctrlState = wsCtrlClosePending
	default:
		return
	}
	c.ctrlPayload = bytes.Clone(payload)
	if c.writeMu.TryLock() {
		go c.flushControlsAndUnlock() // Reads must not wait for socket writes.
	}
}

// popControl requires ctrlMu and the writer, so a popped Close owns the last reply.
func (c *wsConn) popControl() (byte, []byte) {
	payload := c.ctrlPayload
	switch c.ctrlState {
	case wsCtrlPongPending:
		c.ctrlState, c.ctrlPayload = wsCtrlIdle, nil
		return wsPong, payload
	case wsCtrlClosePending:
		c.ctrlState, c.ctrlPayload = wsCtrlCloseSent, nil
		return wsClose, payload
	default:
		return 0, nil
	}
}

func (c *wsConn) flushControlsAndUnlock() {
	for {
		c.ctrlMu.Lock()
		op, payload := c.popControl()
		if op == 0 {
			// Queue check and writer release must be atomic with respect to queueControl.
			c.writeMu.Unlock()
			c.ctrlMu.Unlock()
			return
		}
		c.ctrlMu.Unlock()
		if state := c.lifecycleState(); state == wsStateOpen || state == wsStatePeerClosing && op == wsClose {
			c.writeFrame(op, payload) // writeFrame records errors for the next Write.
		}
	}
}

func wsMask(p []byte, key [4]byte, offset int) {
	for i := range p {
		p[i] ^= key[(offset+i)&3]
	}
}

func (c *wsConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.flushControlsAndUnlock()
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	var written int
	for len(p) != 0 {
		if c.lifecycleState() != wsStateOpen {
			return written, net.ErrClosed
		}
		n, err := c.writeFrame(wsBinary, p[:min(len(p), 64<<10)])
		written += n
		if err != nil {
			return written, err
		}
		p = p[n:]
	}
	return written, nil
}

// writeFrame holds the header and payload together so even a large client write
// needs only one socket write per frame, without masking the caller's slice.
func (c *wsConn) writeFrame(op byte, p []byte) (int, error) {
	b := append(c.wbuf[:0], 0x80|op)
	switch n := len(p); {
	case n <= 125:
		b = append(b, byte(n))
	case n <= 65535:
		b = binary.BigEndian.AppendUint16(append(b, 126), uint16(n))
	default:
		b = binary.BigEndian.AppendUint64(append(b, 127), uint64(n))
	}
	var mask [4]byte
	if c.client {
		rand.Read(mask[:])
		b[1] |= 0x80
		b = append(b, mask[:]...)
	}
	header := len(b)
	c.wbuf = append(b, p...)
	if c.client {
		wsMask(c.wbuf[header:], mask, 0)
	}
	n, err := c.Conn.Write(c.wbuf)
	if n != len(c.wbuf) && err == nil {
		err = io.ErrShortWrite
	}
	if err != nil {
		c.writeErr = err
		c.transitionState(wsStateFailed)
		c.Close() // another frame cannot follow an incomplete one
	}
	return max(0, n-header), err
}
