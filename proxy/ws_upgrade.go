package proxy

import (
	"bufio"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
)

const (
	wsHeaderLimit = 16 << 10
	wsEarlyMarker = "hikyaku-ef"
	wsEarlyCap    = 4096
	wsEarlyRawCap = wsEarlyCap / 4 * 3
)

// Switching the source underneath bufio retains any frames read with the headers.
type wsHeaderSource struct{ io.Reader }

func wsHeaderReader(conn net.Conn) (*bufio.Reader, *wsHeaderSource) {
	src := &wsHeaderSource{io.LimitReader(conn, wsHeaderLimit)}
	return bufio.NewReader(src), src
}

func wsAccept(key string) string {
	sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	return base64.StdEncoding.EncodeToString(sum[:])
}

func wsHasToken(h http.Header, name, token string) bool {
	for _, line := range h.Values(name) {
		for v := range strings.SplitSeq(line, ",") {
			if strings.EqualFold(strings.Trim(v, " \t"), token) {
				return true
			}
		}
	}
	return false
}

func wsUpgrading(h http.Header) bool {
	return wsHasToken(h, "Connection", "upgrade") && wsHasToken(h, "Upgrade", "websocket")
}

func wsSingleHeader(h http.Header, name string) string {
	if v := h.Values(name); len(v) == 1 {
		return v[0]
	}
	return ""
}

func validateWSHost(host string) error {
	u, err := url.Parse("http://" + host)
	if err != nil || host == "" || u.Host != host || u.Hostname() == "" {
		return errors.New("invalid WebSocket host")
	}
	return nil
}

func clientWSUpgrade(conn net.Conn, path, host string) (net.Conn, error) {
	key, _, err := writeWSRequest(conn, path, host, nil)
	if err != nil {
		return nil, err
	}
	r, _, err := readWSResponse(conn, key, false)
	if err != nil {
		return nil, err
	}
	return &wsConn{Conn: conn, r: r, client: true}, nil
}

func writeWSRequest(conn net.Conn, path, host string, early []byte) (string, int, error) {
	var nonce [16]byte
	rand.Read(nonce[:])
	key := base64.StdEncoding.EncodeToString(nonce[:])
	req := "GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: " + key + "\r\nSec-WebSocket-Version: 13\r\n"
	if len(req)+2 > wsHeaderLimit {
		return "", 0, errors.New("WebSocket request headers too large")
	}
	const offer = "Sec-WebSocket-Protocol: " + wsEarlyMarker + ", "
	encodedBudget := max(0, min(wsEarlyCap, wsHeaderLimit-len(req)-len(offer)-4))
	prefixLen := min(len(early), base64.RawURLEncoding.DecodedLen(encodedBudget))
	if prefixLen != 0 {
		req += offer + base64.RawURLEncoding.EncodeToString(early[:prefixLen]) + "\r\n"
	}
	req += "\r\n"
	n, err := io.WriteString(conn, req)
	if n != len(req) && err == nil {
		err = io.ErrShortWrite
	}
	return key, prefixLen, err
}

func readWSResponse(conn net.Conn, key string, offered bool) (*bufio.Reader, bool, error) {
	r, src := wsHeaderReader(conn)
	resp, err := http.ReadResponse(r, nil)
	if err != nil {
		return nil, false, fmt.Errorf("read WebSocket response: %w", err)
	}
	if resp.Proto != "HTTP/1.1" || resp.StatusCode != http.StatusSwitchingProtocols || !wsUpgrading(resp.Header) || wsSingleHeader(resp.Header, "Sec-WebSocket-Accept") != wsAccept(key) {
		return nil, false, fmt.Errorf("invalid WebSocket upgrade response: %s", resp.Status)
	}
	protocols := resp.Header.Values("Sec-WebSocket-Protocol")
	accepted := offered && len(protocols) == 1 && protocols[0] == wsEarlyMarker
	if len(resp.Header.Values("Sec-WebSocket-Extensions")) != 0 || len(protocols) != 0 && !accepted {
		return nil, false, errors.New("unsolicited WebSocket extension or subprotocol")
	}
	src.Reader = conn
	return r, accepted, nil
}

func serverWSUpgrade(conn net.Conn, path string) (net.Conn, error) {
	r, src := wsHeaderReader(conn)
	req, err := http.ReadRequest(r)
	if err != nil {
		return nil, fmt.Errorf("read WebSocket request: %w", err)
	}
	if req.Method != http.MethodGet || req.URL.RequestURI() != path {
		return nil, wsReject(conn, http.StatusNotFound)
	}
	key := wsSingleHeader(req.Header, "Sec-WebSocket-Key")
	nonce, err := base64.StdEncoding.Strict().DecodeString(key)
	if req.Proto != "HTTP/1.1" || req.Host == "" || !wsUpgrading(req.Header) || err != nil || len(nonce) != 16 || req.ContentLength != 0 || len(req.TransferEncoding) != 0 {
		return nil, wsReject(conn, http.StatusBadRequest)
	}
	if wsSingleHeader(req.Header, "Sec-WebSocket-Version") != "13" {
		return nil, wsReject(conn, http.StatusUpgradeRequired)
	}
	prefix, err := wsEarlyPrefix(req.Header)
	if err != nil {
		return nil, wsReject(conn, http.StatusBadRequest)
	}
	selected := ""
	if len(prefix) != 0 {
		selected = "Sec-WebSocket-Protocol: " + wsEarlyMarker + "\r\n"
	}
	if _, err := io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: "+wsAccept(key)+"\r\n"+selected+"\r\n"); err != nil {
		return nil, err
	}
	src.Reader = conn
	return &wsConn{Conn: conn, r: r, prefix: prefix}, nil
}

func wsEarlyPrefix(h http.Header) ([]byte, error) {
	var markers, others int
	var payload string
	for _, line := range h.Values("Sec-WebSocket-Protocol") {
		for token := range strings.SplitSeq(line, ",") {
			token = strings.Trim(token, " \t")
			if token == wsEarlyMarker {
				markers++
			} else {
				others++
				payload = token
			}
		}
	}
	if markers == 0 {
		return nil, nil
	}
	if markers != 1 || others != 1 || len(payload) == 0 || len(payload) > wsEarlyCap || strings.ContainsAny(payload, "\r\n") {
		return nil, errors.New("invalid WebSocket first-flight offer")
	}
	return base64.RawURLEncoding.Strict().DecodeString(payload)
}

func wsReject(conn net.Conn, code int) error {
	status := fmt.Sprintf("%d %s", code, http.StatusText(code))
	var extra string
	if code == http.StatusUpgradeRequired {
		extra = "Sec-WebSocket-Version: 13\r\n"
	}
	if _, err := io.WriteString(conn, "HTTP/1.1 "+status+"\r\n"+extra+"Connection: close\r\nContent-Length: 0\r\n\r\n"); err != nil {
		return err
	}
	return fmt.Errorf("WebSocket upgrade: %s", status)
}
