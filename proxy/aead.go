package proxy

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	saltSize = 32
	// maxChunk is the longest chunk a sender writes.
	maxChunk = maxRecvChunk
	// maxRecvChunk is the longest chunk a receiver accepts, the most a 15-bit length
	// holds.
	maxRecvChunk = 1<<15 - 1
	// readBuffer is the carrier's read buffer; a server allocates it only once the
	// client's hello authenticates.
	readBuffer = 64 << 10
	// helloVersion is the wire protocol version; every format before the first
	// release is 0, and numbering starts there.
	helloVersion = 0

	replayGeneration     = 12 * time.Hour
	replayGenerationSize = 100_000

	// controlFlag marks a chunk as a carrier control message rather than smux data;
	// chunks are at most maxRecvChunk long, so the length's top bit is free.
	controlFlag = 0x8000
)

var ErrReplay = errors.New("replayed handshake")

// ReplayFilter remembers client salts in two generations: a new one starts once the
// current one is replayGeneration old or holds replayGenerationSize salts, and the
// oldest is dropped, so a salt is remembered for one to two generations. Salts are
// random, so their first 8 bytes are key enough.
type ReplayFilter struct {
	mu       sync.Mutex
	current  map[uint64]struct{}
	previous map[uint64]struct{}
	started  time.Time
}

func NewReplayFilter() *ReplayFilter {
	return &ReplayFilter{current: make(map[uint64]struct{}), previous: make(map[uint64]struct{}), started: time.Now()}
}

func (f *ReplayFilter) firstSeen(salt []byte, now time.Time) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := binary.BigEndian.Uint64(salt)
	if _, ok := f.current[key]; ok {
		return false
	}
	if _, ok := f.previous[key]; ok {
		return false
	}
	if now.Sub(f.started) >= replayGeneration || len(f.current) >= replayGenerationSize {
		f.previous, f.current, f.started = f.current, make(map[uint64]struct{}), now
	}
	f.current[key] = struct{}{}
	return true
}

type aeadReadState uint8

const (
	aeadHeader aeadReadState = iota
	aeadClientAwaitAck
	aeadPending
	aeadFailed
)

func (s aeadReadState) String() string {
	switch s {
	case aeadClientAwaitAck:
		return "awaiting acknowledgement"
	case aeadHeader:
		return "header"
	case aeadPending:
		return "pending plaintext"
	case aeadFailed:
		return "failed"
	default:
		return fmt.Sprintf("aeadReadState(%d)", uint8(s))
	}
}

type aeadWriteState uint8

const (
	aeadWriteReady aeadWriteState = iota
	aeadWriteFailed
)

// Conn encrypts a carrier with AES-256-GCM in length-prefixed chunks. Each Write
// becomes as few chunks as possible, so a smux frame never straddles two chunks.
// Reads are expected from one goroutine at a time, as smux does; writes are
// serialized, so control messages can go out while smux writes.
type Conn struct {
	net.Conn
	r *bufio.Reader

	rx        aeadDirection
	readState aeadReadState
	rbuf      []byte
	pending   []byte

	wmu        sync.Mutex
	tx         aeadDirection
	writeState aeadWriteState
	writeErr   error
	wbuf       []byte

	psk        []byte
	clientSalt []byte
	acked      atomic.Bool

	control  func(cmd byte, body []byte)
	lastRead atomic.Int64 // unix nanoseconds of the last authenticated chunk
	lastData atomic.Int64 // unix nanoseconds of the last chunk carrying smux data
	lastSent atomic.Int64 // unix nanoseconds of the last smux data written
	// receiving is set while a smux data chunk's payload is still arriving.
	receiving atomic.Bool
	readErr   atomic.Pointer[error]
}

// ClientHandshake sends the client salt and hello and returns at once, so streams
// can follow in the same flight. The server's acknowledgement is checked on the
// first Read; until then the PSK is unconfirmed.
func ClientHandshake(conn net.Conn, psk []byte) (*Conn, error) {
	c := newConn(conn)
	c.r = bufio.NewReaderSize(conn, readBuffer)
	c.readState = aeadClientAwaitAck
	c.psk = psk
	c.clientSalt = make([]byte, saltSize)
	rand.Read(c.clientSalt)
	var err error
	if c.tx, err = newAEADDirection(psk, c.clientSalt, "hikyaku c2s"); err != nil {
		return nil, err
	}
	if err := c.writeWithPrefix(c.clientSalt, []byte{helloVersion}, false); err != nil {
		return nil, err
	}
	return c, nil
}

func ServerHandshake(conn net.Conn, psk []byte, replay *ReplayFilter) (*Conn, error) {
	c := newConn(conn)
	// Until the hello authenticates, read exactly what it takes straight from conn: a
	// peer without the PSK then costs no buffers, and the client's early data behind
	// the hello stays unread for the reader made afterwards.
	clientSalt := make([]byte, saltSize)
	if _, err := io.ReadFull(conn, clientSalt); err != nil {
		return nil, err
	}
	var err error
	if c.rx, err = newAEADDirection(psk, clientSalt, "hikyaku c2s"); err != nil {
		return nil, err
	}
	hello, err := c.readHello()
	if err != nil {
		return nil, fmt.Errorf("read client hello: %w", err)
	}
	if !replay.firstSeen(clientSalt, time.Now()) {
		return nil, ErrReplay
	}
	c.r = bufio.NewReaderSize(conn, readBuffer)
	// The hello names the newest version the client speaks; the server answers with
	// the newest one both speak, which the client then accepts or gives up on.
	version := min(hello, helloVersion)

	serverSalt := make([]byte, saltSize)
	rand.Read(serverSalt)
	if c.tx, err = newAEADDirection(psk, append(serverSalt, clientSalt...), "hikyaku s2c"); err != nil {
		return nil, err
	}
	if err := c.writeWithPrefix(serverSalt, []byte{version}, false); err != nil {
		return nil, err
	}
	return c, nil
}

func newConn(conn net.Conn) *Conn {
	c := &Conn{Conn: conn}
	// Counting from creation makes a carrier that never hears back look silent.
	c.lastRead.Store(time.Now().UnixNano())
	c.lastData.Store(c.lastRead.Load())
	return c
}

// readHello reads the client's one-byte hello chunk with exact reads, before the
// server has any buffers; see ServerHandshake.
func (c *Conn) readHello() (byte, error) {
	buf := make([]byte, 2+c.rx.aead.Overhead())
	hello, _, err := c.rx.openChunk(c.Conn, buf, func(length uint16) error {
		if length != 1 {
			return errors.New("unexpected client hello")
		}
		return nil
	}, nil)
	if err != nil {
		return 0, err
	}
	return hello[0], nil
}

type aeadDirection struct {
	aead   cipher.AEAD
	nonce  [12]byte
	length [2]byte
}

func newAEADDirection(psk, salt []byte, info string) (aeadDirection, error) {
	key, err := hkdf.Key(sha256.New, psk, salt, info, 32)
	if err != nil {
		return aeadDirection{}, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return aeadDirection{}, err
	}
	aead, err := cipher.NewGCM(block)
	return aeadDirection{aead: aead}, err
}

func (d *aeadDirection) sealChunk(dst, payload []byte, control bool) []byte {
	length := uint16(len(payload))
	if control {
		length |= controlFlag
	}
	binary.BigEndian.PutUint16(d.length[:], length)
	dst = d.aead.Seal(dst, d.nonce[:], d.length[:], nil)
	increment(&d.nonce)
	dst = d.aead.Seal(dst, d.nonce[:], payload, nil)
	increment(&d.nonce)
	return dst
}

// checkLength can reject an authenticated length before any payload is read.
func (d *aeadDirection) openChunk(r io.Reader, buf []byte, checkLength func(uint16) error, receiving func(bool)) ([]byte, bool, error) {
	overhead := d.aead.Overhead()
	header := buf[:2+overhead]
	if _, err := io.ReadFull(r, header); err != nil {
		return nil, false, err
	}
	lengthBytes, err := d.open(header)
	if err != nil {
		return nil, false, err
	}
	length := binary.BigEndian.Uint16(lengthBytes)
	if checkLength != nil {
		if err := checkLength(length); err != nil {
			return nil, false, err
		}
	}
	n := int(length &^ controlFlag)
	if n == 0 || n > len(buf)-overhead {
		return nil, false, fmt.Errorf("invalid chunk length %d", n)
	}
	control := length&controlFlag != 0
	payload := buf[:n+overhead]
	if receiving != nil && !control {
		receiving(true)
	}
	_, err = io.ReadFull(r, payload)
	if receiving != nil && !control {
		receiving(false)
	}
	if err != nil {
		return nil, false, err
	}
	plain, err := d.open(payload)
	return plain, control, err
}

func (d *aeadDirection) open(ciphertext []byte) ([]byte, error) {
	plain, err := d.aead.Open(ciphertext[:0], d.nonce[:], ciphertext, nil)
	if err == nil {
		increment(&d.nonce)
	}
	return plain, err
}

// LastRead reports when the peer's most recent chunk arrived.
func (c *Conn) LastRead() time.Time {
	return time.Unix(0, c.lastRead.Load())
}

// LastData reports when the peer's most recent smux data arrived; control messages
// do not count.
func (c *Conn) LastData() time.Time {
	return time.Unix(0, c.lastData.Load())
}

// ReceivingData reports whether a chunk of smux data is partly received, which
// LastData only shows once the whole chunk has arrived.
func (c *Conn) ReceivingData() bool {
	return c.receiving.Load()
}

// LastSent reports when smux data was last written; control messages do not count.
func (c *Conn) LastSent() time.Time {
	return time.Unix(0, c.lastSent.Load())
}

// Acked reports whether the server has acknowledged a client handshake.
func (c *Conn) Acked() bool {
	return c.acked.Load()
}

// OnControl sets the handler for the peer's control messages; set it before smux
// starts reading. It runs on the reading goroutine, so it must not block, and body
// is only valid during the call.
func (c *Conn) OnControl(handle func(cmd byte, body []byte)) {
	c.control = handle
}

// WriteControl sends a control message, which smux on the other side never sees.
func (c *Conn) WriteControl(cmd byte, body []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	return c.writeWithPrefix(nil, append([]byte{cmd}, body...), true)
}

// ReadErr returns the first error the carrier hit while reading, if any.
func (c *Conn) ReadErr() error {
	if err := c.readErr.Load(); err != nil {
		return *err
	}
	return nil
}

func (c *Conn) transitionRead(to aeadReadState) bool {
	switch c.readState {
	case aeadClientAwaitAck:
		if to != aeadHeader && to != aeadFailed {
			return false
		}
	case aeadHeader, aeadPending:
		if to != aeadPending && to != aeadHeader && to != aeadFailed {
			return false
		}
	default:
		return false
	}
	c.readState = to
	return true
}

func (c *Conn) Read(b []byte) (int, error) {
	switch c.readState {
	case aeadFailed:
		return 0, c.ReadErr()
	case aeadClientAwaitAck:
		if err := c.awaitAck(); err != nil {
			return 0, c.failRead(err)
		}
	}
	if c.readState == aeadHeader {
		if err := c.readChunk(); err != nil {
			return 0, c.failRead(err)
		}
	}
	n := copy(b, c.pending)
	c.pending = c.pending[n:]
	next := aeadPending
	if len(c.pending) == 0 {
		next = aeadHeader
	}
	c.transitionRead(next)
	return n, nil
}

func (c *Conn) failRead(err error) error {
	if c.transitionRead(aeadFailed) {
		// smux ends streams with its own frames; carrier EOF cuts them off.
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		c.readErr.Store(&err)
	}
	return c.ReadErr()
}

// awaitAck finishes a client handshake on the first Read: the server salt and
// acknowledgement arrive after whatever the client already sent behind its hello.
func (c *Conn) awaitAck() error {
	serverSalt := make([]byte, saltSize)
	if _, err := io.ReadFull(c.r, serverSalt); err != nil {
		return err
	}
	// Binding the client salt keeps a recorded server response from being replayed to a new carrier.
	rx, err := newAEADDirection(c.psk, append(serverSalt, c.clientSalt...), "hikyaku s2c")
	if err != nil {
		return err
	}
	c.rx = rx
	ack, control, err := c.rx.openChunk(c.r, c.readBuffer(), nil, nil)
	if err != nil {
		return fmt.Errorf("read server acknowledgement: %w", err)
	}
	c.lastRead.Store(time.Now().UnixNano())
	if control {
		return errors.New("read server acknowledgement: unexpected control message")
	}
	if len(ack) != 1 {
		return errors.New("unexpected server acknowledgement")
	}
	if ack[0] != helloVersion {
		return fmt.Errorf("server speaks protocol version %d, this client speaks %d", ack[0], helloVersion)
	}
	c.transitionRead(aeadHeader)
	c.acked.Store(true)
	return nil
}

func (c *Conn) Write(b []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if err := c.writeWithPrefix(nil, b, false); err != nil {
		return 0, err
	}
	if len(b) != 0 {
		c.lastSent.Store(time.Now().UnixNano())
	}
	return len(b), nil
}

// writeWithPrefix requires wmu once the connection is shared.
func (c *Conn) writeWithPrefix(prefix, b []byte, control bool) error {
	if c.writeState == aeadWriteFailed {
		return c.writeErr
	}
	c.wbuf = append(c.wbuf[:0], prefix...)
	for len(b) > 0 {
		n := min(len(b), maxChunk)
		c.wbuf = c.tx.sealChunk(c.wbuf, b[:n], control)
		b = b[n:]
	}
	n, err := c.Conn.Write(c.wbuf)
	if err == nil && n != len(c.wbuf) {
		err = io.ErrShortWrite
	}
	if err != nil {
		c.writeState, c.writeErr = aeadWriteFailed, err
	}
	return err
}

func (c *Conn) readBuffer() []byte {
	if c.rbuf == nil {
		c.rbuf = make([]byte, maxRecvChunk+c.rx.aead.Overhead())
	}
	return c.rbuf
}

// readChunk queues the next data chunk, dispatching any preceding controls inline.
func (c *Conn) readChunk() error {
	buf := c.readBuffer()
	for {
		plain, control, err := c.rx.openChunk(c.r, buf, nil, c.receiving.Store)
		if err != nil {
			return err
		}
		now := time.Now().UnixNano()
		c.lastRead.Store(now)
		if !control {
			c.lastData.Store(now)
			c.pending = plain
			c.transitionRead(aeadPending)
			return nil
		}
		if c.control != nil {
			c.control(plain[0], plain[1:])
		}
		c.transitionRead(aeadHeader)
	}
}

func increment(nonce *[12]byte) {
	for i := range nonce {
		nonce[i]++
		if nonce[i] != 0 {
			return
		}
	}
}
