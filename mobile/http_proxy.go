package mobile

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/SukkaW/hikyaku/client"
	"github.com/SukkaW/hikyaku/proxy"
)

func (t *Tunnel) newHTTPServer() *http.Server {
	t.httpTransport = &http.Transport{
		DisableCompression: true,
		MaxIdleConns:       16,
		IdleConnTimeout:    30 * time.Second,
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			dst, err := parseAddr(addr)
			if err != nil {
				return nil, err
			}
			return t.client.DialTCP(ctx, dst)
		},
	}
	return &http.Server{
		ReadHeaderTimeout: 10 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			t.mu.Lock()
			if t.stopped {
				t.mu.Unlock()
				http.Error(w, "proxy stopped", http.StatusServiceUnavailable)
				return
			}
			t.wg.Add(1)
			t.mu.Unlock()
			defer t.wg.Done()
			if r.Method == http.MethodConnect {
				t.connectHTTP(w, r)
				return
			}
			t.forwardHTTP(w, r)
		}),
	}
}

func (t *Tunnel) serveHTTP() {
	if err := t.httpServer.Serve(localListener{t.http, t}); err != nil &&
		!errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
		t.logs.printf("HTTP listener: %v", err)
	}
}

func (t *Tunnel) connectHTTP(w http.ResponseWriter, r *http.Request) {
	dst, err := parseAddr(r.URL.Host)
	if err != nil {
		http.Error(w, "CONNECT requires host:port", http.StatusBadRequest)
		return
	}
	stream, err := t.client.DialTCP(r.Context(), dst)
	if err != nil {
		t.logs.printf("HTTP CONNECT: %v", err)
		http.Error(w, "upstream unavailable", http.StatusBadGateway)
		return
	}
	defer stream.Close()
	conn, rw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		t.logs.printf("HTTP hijack: %v", err)
		http.Error(w, "cannot establish tunnel", http.StatusInternalServerError)
		return
	}
	defer conn.Close()
	if _, err := rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	if err := rw.Flush(); err != nil {
		return
	}
	proxy.Relay(&bufferedConn{Conn: conn, reader: rw.Reader}, stream, client.DRSOverhead(stream))
}

func (t *Tunnel) forwardHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Scheme != "http" || r.URL.Host == "" || r.URL.User != nil {
		http.Error(w, "expected an absolute http URL", http.StatusBadRequest)
		return
	}
	out := r.Clone(r.Context())
	out.RequestURI = ""
	out.Host = out.URL.Host
	stripHopHeaders(out.Header)
	resp, err := t.httpTransport.RoundTrip(out)
	if err != nil {
		t.logs.printf("HTTP forward: %v", err)
		http.Error(w, "upstream unavailable", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	stripHopHeaders(resp.Header)
	for key, values := range resp.Header {
		w.Header()[key] = values
	}
	w.WriteHeader(resp.StatusCode)
	if _, err := io.Copy(w, resp.Body); err != nil {
		t.logs.printf("HTTP response: %v", err)
		panic(http.ErrAbortHandler) // Never make a truncated upstream response look complete.
	}
}

func parseAddr(addr string) (proxy.Addr, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return proxy.Addr{}, err
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 || host == "" {
		return proxy.Addr{}, errors.New("invalid destination host or port")
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Zone() != "" {
			return proxy.Addr{}, errors.New("destination IP must not have a zone")
		}
		return proxy.Addr{IP: ip.Unmap(), Port: uint16(n)}, nil
	}
	return proxy.Addr{Domain: host, Port: uint16(n)}, nil
}

func stripHopHeaders(h http.Header) {
	for _, value := range h.Values("Connection") {
		for token := range strings.SplitSeq(value, ",") {
			h.Del(strings.TrimSpace(token))
		}
	}
	for _, name := range []string{"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "TE", "Trailer", "Transfer-Encoding", "Upgrade"} {
		h.Del(name)
	}
}
