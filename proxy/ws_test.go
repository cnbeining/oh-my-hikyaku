package proxy

import (
	"bufio"
	"bytes"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

const wireWSRequest = "GET /stream HTTP/1.1\r\nHost: carrier.test\r\nUpgrade: WebSocket\r\nConnection: keep-alive, UpGrAdE\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"

type wireWSResult struct {
	conn net.Conn
	err  error
}

// Drive one real upgrade against a scripted wire peer rather than another wsConn.
func wireWSStart(t *testing.T, raw, peer net.Conn, client bool) <-chan wireWSResult {
	t.Helper()
	for _, c := range []net.Conn{raw, peer} {
		if err := c.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	done := make(chan wireWSResult, 1)
	go func() {
		var c net.Conn
		var err error
		if client {
			c, err = clientWSUpgrade(raw, "/stream", "carrier.test")
		} else {
			c, err = serverWSUpgrade(raw, "/stream")
		}
		done <- wireWSResult{c, err}
	}()
	return done
}

func wireWSReply(t *testing.T, peer net.Conn) string {
	t.Helper()
	req, err := http.ReadRequest(bufio.NewReader(peer))
	if err != nil {
		t.Fatal(err)
	}
	if req.Method != "GET" || req.RequestURI != "/stream" || req.Host != "carrier.test" || req.Proto != "HTTP/1.1" {
		t.Fatalf("unexpected upgrade request: %s %s %s Host: %s", req.Method, req.RequestURI, req.Proto, req.Host)
	}
	if !strings.EqualFold(req.Header.Get("Upgrade"), "websocket") || !strings.EqualFold(req.Header.Get("Connection"), "upgrade") || req.Header.Get("Sec-WebSocket-Version") != "13" {
		t.Fatalf("unexpected upgrade headers: %v", req.Header)
	}
	key := req.Header.Get("Sec-WebSocket-Key")
	if decoded, err := base64.StdEncoding.DecodeString(key); err != nil || len(decoded) != 16 {
		t.Fatalf("invalid client key: %q", key)
	}
	digest := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	return "HTTP/1.1 101 Switching Protocols\r\nConnection: keep-alive, UpGrAdE\r\nUpgrade: WebSocket\r\nSec-WebSocket-Accept: " + base64.StdEncoding.EncodeToString(digest[:]) + "\r\n\r\n"
}

func wireWSSend(t *testing.T, c net.Conn, b []byte) {
	t.Helper()
	if n, err := c.Write(b); err != nil || n != len(b) {
		t.Fatalf("wire Write: %d/%d bytes, %v", n, len(b), err)
	}
}

func wireWSOpen(t *testing.T, raw, peer net.Conn, client bool, tail []byte) net.Conn {
	t.Helper()
	done := wireWSStart(t, raw, peer, client)
	head := wireWSRequest
	if client {
		head = wireWSReply(t, peer)
	}
	wireWSSend(t, peer, append([]byte(head), tail...))
	if !client {
		resp, err := http.ReadResponse(bufio.NewReader(peer), nil)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != 101 || resp.Header.Get("Sec-WebSocket-Accept") != "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" || !strings.EqualFold(resp.Header.Get("Connection"), "upgrade") || !strings.EqualFold(resp.Header.Get("Upgrade"), "websocket") {
			t.Fatalf("unexpected upgrade response: %s %v", resp.Status, resp.Header)
		}
	}
	r := <-done
	if r.err != nil {
		t.Fatal(r.err)
	}
	return r.conn
}

func TestWireWSServerRejections(t *testing.T) {
	for _, tc := range []struct {
		old, replacement string
		status           int
	}{
		{"GET", "POST", 404}, {"/stream", "/stream?query", 404},
		{"WebSocket\r\n", "h2c\r\n", 400}, {"UpGrAdE", "not-upgrade", 400},
		{"dGhlIHNhbXBsZSBub25jZQ==", "YQ==", 400}, {"13\r\n", "12\r\n", 426},
	} {
		t.Run(tc.replacement, func(t *testing.T) {
			raw, peer := tcpPair(t)
			done := wireWSStart(t, raw, peer, false)
			wireWSSend(t, peer, []byte(strings.Replace(wireWSRequest, tc.old, tc.replacement, 1)))
			resp, err := http.ReadResponse(bufio.NewReader(peer), nil)
			if err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode != tc.status || (tc.status == 426 && resp.Header.Get("Sec-WebSocket-Version") != "13") {
				t.Fatalf("unexpected rejection: %s %v", resp.Status, resp.Header)
			}
			if r := <-done; r.err == nil {
				t.Fatal("upgrade succeeded")
			}
		})
	}
}

func TestWireWSClientRejections(t *testing.T) {
	for _, tc := range []struct{ old, replacement string }{
		{"101", "200"}, {"WebSocket\r\n", "h2c\r\n"}, {"UpGrAdE", "not-upgrade"}, {"Accept: ", "Accept: wrong"},
	} {
		t.Run(tc.replacement, func(t *testing.T) {
			raw, peer := tcpPair(t)
			done := wireWSStart(t, raw, peer, true)
			wireWSSend(t, peer, []byte(strings.Replace(wireWSReply(t, peer), tc.old, tc.replacement, 1)))
			if r := <-done; r.err == nil {
				t.Fatal("upgrade succeeded")
			}
		})
	}
}

func TestWireWSHeaderLimit(t *testing.T) {
	for _, client := range []bool{false, true} {
		raw, peer := tcpPair(t)
		done := wireWSStart(t, raw, peer, client)
		head := wireWSRequest
		if client {
			head = wireWSReply(t, peer)
		}
		// Put the terminating empty line exactly one byte beyond the cap.
		head = strings.TrimSuffix(head, "\r\n") + "X-Pad: "
		wireWSSend(t, peer, []byte(head+strings.Repeat("x", (16<<10)+1-len(head)-4)+"\r\n\r\n"))
		if r := <-done; r.err == nil || errors.Is(r.err, os.ErrDeadlineExceeded) {
			t.Fatalf("client=%t: expected header-limit error, got %v", client, r.err)
		}
	}
}

// Short test frames use a fixed, non-uniform mask to expose offset mistakes.
func wireWSShort(op byte, masked bool, payload string) []byte {
	b := []byte{op, byte(len(payload))}
	if !masked {
		return append(b, payload...)
	}
	b[1] |= 0x80
	b = append(b, 1, 2, 3, 4)
	for i := range len(payload) {
		b = append(b, payload[i]^b[2+i%4])
	}
	return b
}

func wireWSRead(t *testing.T, r io.Reader, n int) []byte {
	t.Helper()
	p := make([]byte, n)
	if _, err := io.ReadFull(r, p); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestWireWSFragmentStream(t *testing.T) {
	for _, client := range []bool{false, true} {
		raw, peer := tcpPair(t)
		// Pipeline the first fragment in the same write as the HTTP headers.
		ws := wireWSOpen(t, raw, peer, client, wireWSShort(0x02, !client, "fragment"))
		for _, want := range []byte("fragment") {
			if got := wireWSRead(t, ws, 1)[0]; got != want {
				t.Fatalf("client=%t: fragment byte %x, want %x", client, got, want)
			}
		}
		for _, frame := range [][]byte{wireWSShort(0x89, !client, "echo"), wireWSShort(0x8a, !client, "ignored"), wireWSShort(0x00, !client, ""), wireWSShort(0x80, !client, "end")} {
			wireWSSend(t, peer, frame)
		}
		if got := wireWSRead(t, ws, 3); string(got) != "end" {
			t.Fatalf("continuation: %q", got)
		}
		if got := wireWSFrame(t, peer, 0x8a, client, 4); string(got) != "echo" {
			t.Fatalf("pong: %q", got)
		}
	}
}

func TestWSLifecycleTransitions(t *testing.T) {
	states := []wsLifecycleState{wsStateOpen, wsStatePeerClosing, wsStateFailed, wsStateClosed}
	for _, from := range states {
		for _, to := range states {
			c := &wsConn{state: from}
			want := from < wsStateFailed && to > from
			if ok := c.transitionState(to); ok != want || ok && c.state != to || !ok && c.state != from {
				t.Fatalf("%s -> %s: accepted=%t, state=%s", from, to, ok, c.state)
			}
		}
	}
}

func TestWSControlTransitions(t *testing.T) {
	c := &wsConn{}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	pop := func(wantOp byte, wantPayload string, wantState wsControlState) {
		t.Helper()
		c.ctrlMu.Lock()
		defer c.ctrlMu.Unlock()
		if op, p := c.popControl(); op != wantOp || string(p) != wantPayload || c.ctrlState != wantState {
			t.Fatalf("pop: op=%#x, payload=%q, state=%s", op, p, c.ctrlState)
		}
	}
	c.queueControl(wsPong, []byte("old"))
	c.queueControl(wsPong, []byte("new"))
	pop(wsPong, "new", wsCtrlIdle)
	c.queueControl(wsPong, []byte("superseded"))
	c.queueControl(wsClose, []byte("close"))
	c.queueControl(wsPong, []byte("too late"))
	pop(wsClose, "close", wsCtrlCloseSent)
	c.queueControl(wsPong, []byte("after close"))
	c.queueControl(wsClose, nil)
	pop(0, "", wsCtrlCloseSent)
}

func TestWSWriteFailureIsSticky(t *testing.T) {
	raw, _ := tcpPair(t)
	calls := 0
	c := &wsConn{Conn: fsmWriteConn{Conn: raw, write: func([]byte) (int, error) {
		calls++
		return 2, nil // only the WebSocket header was written
	}}}
	for range 2 {
		if n, err := c.Write([]byte("data")); n != 0 || err != io.ErrShortWrite {
			t.Fatalf("short write: %d, %v", n, err)
		}
	}
	if calls != 1 || c.lifecycleState() != wsStateFailed {
		t.Fatalf("socket calls=%d, state=%s after failed write", calls, c.lifecycleState())
	}
}

func TestWireWSCloseReply(t *testing.T) {
	for _, client := range []bool{false, true} {
		raw, peer := tcpPair(t)
		ws := wireWSOpen(t, raw, peer, client, nil).(*wsConn)
		// Hold the writer so the Ping's Pong is still queued when Close arrives.
		ws.writeMu.Lock()
		wireWSSend(t, peer, bytes.Join([][]byte{
			wireWSShort(0x02, !client, ""), // Close during an unfinished message is still clean EOF.
			wireWSShort(0x89, !client, "ping"), wireWSShort(0x88, !client, ""),
		}, nil))
		if n, err := ws.Read(make([]byte, 1)); n != 0 || err != io.EOF {
			t.Fatalf("after Close: %d, %v", n, err)
		}
		ws.flushControlsAndUnlock()
		ws.writeMu.Lock()
		ws.queueControl(wsPong, []byte("must not go on the wire"))
		ws.flushControlsAndUnlock()
		if err := ws.Close(); err != nil {
			t.Fatal(err)
		}
		wireWSFrame(t, peer, 0x88, client, 125)
		if n, err := peer.Read(make([]byte, 1)); n != 0 || err != io.EOF {
			t.Fatalf("expected EOF after Close reply, got %d bytes, %v", n, err)
		}
	}
}

func wireWSFrame(t *testing.T, r io.Reader, op byte, masked bool, limit int) []byte {
	t.Helper()
	h := wireWSRead(t, r, 2)
	if h[0] != op || (h[1]&0x80 != 0) != masked {
		t.Fatalf("frame header %x: want opcode/FIN %x, mask %t", h, op, masked)
	}
	n := uint64(h[1] & 127)
	switch n {
	case 126:
		n = uint64(binary.BigEndian.Uint16(wireWSRead(t, r, 2)))
	case 127:
		n = binary.BigEndian.Uint64(wireWSRead(t, r, 8))
	}
	if n > uint64(limit) {
		t.Fatalf("frame length %d exceeds %d", n, limit)
	}
	var key []byte
	if masked {
		key = wireWSRead(t, r, 4)
	}
	p := wireWSRead(t, r, int(n))
	if masked {
		for i := range p {
			p[i] ^= key[i%4]
		}
	}
	return p
}

func TestWireWSLargeWrites(t *testing.T) {
	for _, client := range []bool{false, true} {
		for _, size := range []int{32801, 64 << 10, 256 << 10} {
			t.Run(fmt.Sprintf("client=%t/%d", client, size), func(t *testing.T) {
				raw, peer := tcpPair(t)
				ws := wireWSOpen(t, raw, peer, client, nil)
				want := make([]byte, size)
				for i := range want {
					want[i] = byte(i*31 + i/256)
				}
				p := bytes.Clone(want)
				done := make(chan error, 1)
				go func() {
					n, err := ws.Write(p)
					if err == nil && n != size {
						err = io.ErrShortWrite
					}
					done <- err
				}()
				for off := 0; off < size; {
					frame := wireWSFrame(t, peer, 0x82, client, size-off)
					if len(frame) == 0 || !bytes.Equal(frame, want[off:off+len(frame)]) {
						t.Fatalf("bad payload at offset %d", off)
					}
					off += len(frame)
				}
				if err := <-done; err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(p, want) {
					t.Fatal("Write mutated caller buffer")
				}
			})
		}
	}
}

func TestWireWSRejectFrames(t *testing.T) {
	for _, tc := range []struct {
		name   string
		client bool
		frame  []byte
	}{
		{"masked from server", true, wireWSShort(0x82, true, "a")},
		{"unmasked from client", false, wireWSShort(0x82, false, "a")},
		{"text", true, wireWSShort(0x81, false, "a")},
		{"reserved opcode", true, wireWSShort(0x83, false, "a")},
		{"reserved bit", true, wireWSShort(0xc2, false, "a")},
		{"orphan continuation", true, wireWSShort(0x80, false, "a")},
		{"fragmented ping", true, wireWSShort(0x09, false, "a")},
		{"long pong", true, append([]byte{0x8a, 126, 0, 126}, make([]byte, 126)...)},
		{"length MSB", true, []byte{0x82, 127, 0x80, 0, 0, 0, 0, 0, 0, 0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, peer := tcpPair(t)
			ws := wireWSOpen(t, raw, peer, tc.client, nil)
			// A valid following frame makes silently skipping a bad frame observable.
			wireWSSend(t, peer, append(tc.frame, wireWSShort(0x82, !tc.client, "b")...))
			p := make([]byte, 1)
			n, err := ws.Read(p)
			if n != 0 || err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("expected protocol rejection, got %d, %v", n, err)
			}
			if n, again := ws.Read(p); n != 0 || again != err {
				t.Fatalf("read after protocol rejection: %d, %v", n, again)
			}
		})
	}
}

func TestWireWSStreamsLargeFrame(t *testing.T) {
	raw, peer := tcpPair(t)
	ws := wireWSOpen(t, raw, peer, true, nil)
	payload := bytes.Repeat([]byte("abcd"), 1<<15)
	header := binary.BigEndian.AppendUint64([]byte{0x82, 127}, uint64(len(payload)))
	wireWSSend(t, peer, append(header, payload[0]))
	if got := wireWSRead(t, ws, 1); got[0] != payload[0] {
		t.Fatalf("first byte = %x", got)
	}
	// The header-size limit must no longer apply after the upgrade.
	for off := 1; off < len(payload); {
		chunk := payload[off:min(off+4096, len(payload))]
		wireWSSend(t, peer, chunk)
		if got := wireWSRead(t, ws, len(chunk)); !bytes.Equal(got, chunk) {
			t.Fatalf("bad payload at offset %d", off)
		}
		off += len(chunk)
	}
}

func TestWireWSTruncatedMessage(t *testing.T) {
	raw, peer := tcpPair(t)
	ws := wireWSOpen(t, raw, peer, true, wireWSShort(0x02, false, "fragment")).(*wsConn)
	wireWSRead(t, ws, len("fragment"))
	if err := peer.Close(); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if n, err := ws.Read(make([]byte, 1)); n != 0 || err != io.ErrUnexpectedEOF || ws.lifecycleState() != wsStateFailed {
			t.Fatalf("truncated message: %d, %v, state=%s", n, err, ws.lifecycleState())
		}
	}
}

func TestWireWSReadDeadline(t *testing.T) {
	raw, peer := tcpPair(t)
	ws := wireWSOpen(t, raw, peer, true, nil)
	if err := ws.SetReadDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := ws.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("Read error: %v, want deadline exceeded", err)
	}
	if err := ws.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	wireWSSend(t, peer, wireWSShort(0x82, false, "a"))
	if err := peer.Close(); err != nil {
		t.Fatal(err)
	}
	if got := wireWSRead(t, ws, 1); string(got) != "a" {
		t.Fatalf("read after clearing deadline: %q", got)
	}
}

func TestWireWSTimeoutWithinHeader(t *testing.T) {
	raw, peer := tcpPair(t)
	ws := wireWSOpen(t, raw, peer, true, nil)
	wireWSSend(t, peer, []byte{0x82, 126, 0}) // missing the low length byte
	if err := ws.SetReadDeadline(time.Now().Add(25 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if _, err := ws.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("partial header: %v", err)
	}
	if err := ws.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte{'x'}, 126)
	wireWSSend(t, peer, append([]byte{126}, payload...))
	if got := wireWSRead(t, ws, len(payload)); !bytes.Equal(got, payload) {
		t.Fatal("lost frame after read deadline")
	}
}

func TestWireWSTimeoutWithinMaskedFragment(t *testing.T) {
	raw, peer := tcpPair(t)
	frame := wireWSShort(0x02, true, "masked")
	ws := wireWSOpen(t, raw, peer, false, frame[:7])
	if got := wireWSRead(t, ws, 1); string(got) != "m" {
		t.Fatalf("first byte: %q", got)
	}
	if err := ws.SetReadDeadline(time.Now()); err != nil {
		t.Fatal(err)
	}
	if n, err := ws.Read(make([]byte, 1)); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("partial fragment: %d, %v", n, err)
	}
	if err := ws.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	wireWSSend(t, peer, append(frame[7:], wireWSShort(0x80, true, "!")...))
	if got := wireWSRead(t, ws, len("asked!")); string(got) != "asked!" {
		t.Fatalf("fragment after timeout: %q", got)
	}
}

func TestWireWSPongAfterBusyWrite(t *testing.T) {
	raw, peer := net.Pipe()
	defer raw.Close()
	defer peer.Close()
	ws := wireWSOpen(t, raw, peer, true, nil)
	written := make(chan error, 1)
	go func() {
		_, err := io.WriteString(ws, "out")
		written <- err
	}()
	// The pipe keeps the write blocked until the rest of the frame is read.
	first := wireWSRead(t, peer, 1)
	sent := make(chan error, 1)
	go func() {
		frames := append(wireWSShort(0x89, false, "old"), wireWSShort(0x89, false, "echo")...)
		_, err := peer.Write(append(frames, wireWSShort(0x82, false, "ok")...))
		sent <- err
	}()
	if got := wireWSRead(t, ws, 2); string(got) != "ok" {
		t.Fatalf("read while write stalled: %q", got)
	}
	if err := <-sent; err != nil {
		t.Fatal(err)
	}
	if got := wireWSFrame(t, io.MultiReader(bytes.NewReader(first), peer), 0x82, true, 3); string(got) != "out" {
		t.Fatalf("data: %q", got)
	}
	if got := wireWSFrame(t, peer, 0x8a, true, 4); string(got) != "echo" {
		t.Fatalf("pong: %q", got)
	}
	if err := <-written; err != nil {
		t.Fatal(err)
	}
}

func TestWireWSCloseUnblocksWrite(t *testing.T) {
	raw, peer := net.Pipe()
	defer raw.Close()
	defer peer.Close()
	ws := wireWSOpen(t, raw, peer, true, nil)
	written := make(chan error, 1)
	go func() {
		_, err := ws.Write(make([]byte, 64<<10))
		written <- err
	}()
	// Reading just the first header byte proves Write has reached the pipe;
	// the rest cannot drain until the peer reads again.
	wireWSRead(t, peer, 1)
	// Control replies must not block the full-duplex reader behind that write.
	go peer.Write(append(wireWSShort(0x89, false, "ping"), wireWSShort(0x82, false, "ok")...))
	if got := wireWSRead(t, ws, 2); string(got) != "ok" {
		t.Fatalf("read while write stalled: %q", got)
	}
	closed := make(chan error, 1)
	go func() { closed <- ws.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("Close waited for a stalled write")
	}
	select {
	case err := <-written:
		if err == nil {
			t.Fatal("incomplete Write succeeded")
		}
	case <-time.After(time.Second):
		t.Fatal("Close left Write blocked")
	}
}
