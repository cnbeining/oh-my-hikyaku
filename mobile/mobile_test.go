package mobile_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SukkaW/hikyaku/mobile"
	"github.com/SukkaW/hikyaku/proxy"
	"github.com/things-go/go-socks5/statute"
	"github.com/xtaci/smux"
)

const (
	timeout  = 5 * time.Second
	psk      = "mobile-test-psk"
	echoAddr = "echo.test:8080"
)

func TestTunnel(t *testing.T) {
	cfg, names := testServer(t)
	tunnel, err := mobile.Start(&cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tunnel.Stop() })
	if !tunnel.Running() {
		t.Fatal("tunnel did not start")
	}
	awaitSNI(t, names, cfg.SNI)

	tcp, _ := socksRequest(t, tunnel.SocksAddr(), statute.CommandConnect, echoAddr)
	testWrite(t, tcp, []byte("socks"))
	checkEcho(t, tcp, "socks")
	control := checkUDP(t, tunnel.SocksAddr())
	connect, reader := checkCONNECT(t, tunnel.HTTPAddr())
	checkPlainHTTP(t, tunnel.HTTPAddr())

	cfg.SNI = "after.test"
	if err := tunnel.Reload(&cfg); err != nil {
		t.Fatal(err)
	}
	awaitSNI(t, names, cfg.SNI)
	testWrite(t, connect, []byte("still connected"))
	checkEcho(t, reader, "still connected")
	fresh, _ := socksRequest(t, tunnel.SocksAddr(), statute.CommandConnect, echoAddr)
	testWrite(t, fresh, []byte("reloaded"))
	checkEcho(t, fresh, "reloaded")

	incompleteSOCKS := dialLocal(t, tunnel.SocksAddr())
	incompleteHTTP := dialLocal(t, tunnel.HTTPAddr())
	if err := tunnel.Stop(); err != nil {
		t.Fatal(err)
	}
	if err := tunnel.Stop(); err != nil {
		t.Fatal(err)
	}
	if tunnel.Running() {
		t.Fatal("tunnel still running after Stop")
	}
	for _, conn := range []net.Conn{tcp, control, connect, fresh, incompleteSOCKS, incompleteHTTP} {
		n, err := conn.Read(make([]byte, 1))
		if netErr, ok := err.(net.Error); n != 0 || err == nil || ok && netErr.Timeout() {
			t.Fatalf("connection not closed: read %d, %v", n, err)
		}
	}
	logs := tunnel.RecentLogs()
	for _, event := range []string{"started", "carrier 0: ready", "reloaded", "stopped"} {
		if !strings.Contains(logs, event) {
			t.Errorf("missing %q in logs:\n%s", event, logs)
		}
	}
}

func TestImmediateRestart(t *testing.T) {
	cfg, _ := testServer(t)
	for range 8 {
		tunnel, err := mobile.Start(&cfg)
		if err != nil {
			t.Fatal(err)
		}
		cfg.SocksListen, cfg.HTTPListen = tunnel.SocksAddr(), tunnel.HTTPAddr()
		if err := tunnel.Stop(); err != nil {
			t.Fatal(err)
		}
	}
}

func dialLocal(t *testing.T, addr string) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		t.Fatal(err)
	}
	return conn
}

func testWrite(t *testing.T, w io.Writer, data []byte) {
	t.Helper()
	if n, err := w.Write(data); err != nil || n != len(data) {
		t.Fatalf("write: %d, %v", n, err)
	}
}

func checkEcho(t *testing.T, r io.Reader, want string) {
	t.Helper()
	got := make([]byte, len(want))
	if _, err := io.ReadFull(r, got); err != nil || string(got) != want {
		t.Fatalf("echo = %q, %v; want %q", got, err, want)
	}
}

func socksRequest(t *testing.T, addr string, command byte, dst string) (net.Conn, statute.AddrSpec) {
	t.Helper()
	conn := dialLocal(t, addr)
	testWrite(t, conn, []byte{5, 1, 0})
	method, err := statute.ParseMethodReply(conn)
	if err != nil || method.Ver != 5 || method.Method != 0 {
		t.Fatalf("SOCKS5 method: %+v, %v", method, err)
	}
	spec, err := statute.ParseAddrSpec(dst)
	if err != nil {
		t.Fatal(err)
	}
	req := statute.Request{Version: 5, Command: command, DstAddr: spec}
	testWrite(t, conn, req.Bytes())
	reply, err := statute.ParseReply(conn)
	if err != nil || reply.Response != statute.RepSuccess {
		t.Fatalf("SOCKS5 reply: %+v, %v", reply, err)
	}
	return conn, reply.BndAddr
}

func checkUDP(t *testing.T, addr string) net.Conn {
	t.Helper()
	control, relay := socksRequest(t, addr, statute.CommandAssociate, "0.0.0.0:0")
	udp, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: relay.IP, Port: relay.Port})
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	if err := udp.SetDeadline(time.Now().Add(timeout)); err != nil {
		t.Fatal(err)
	}
	packet, err := statute.NewDatagram("127.0.0.1:5353", []byte("udp"))
	if err != nil {
		t.Fatal(err)
	}
	testWrite(t, udp, packet.Bytes())
	buf := make([]byte, 128)
	n, err := udp.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	reply, err := statute.ParseDatagram(buf[:n])
	if err != nil || reply.DstAddr.String() != packet.DstAddr.String() || string(reply.Data) != "udp" {
		t.Fatalf("UDP reply: %+v, %v", reply, err)
	}
	return control
}

func checkCONNECT(t *testing.T, addr string) (net.Conn, *bufio.Reader) {
	t.Helper()
	conn := dialLocal(t, addr)
	testWrite(t, conn, []byte("CONNECT "+echoAddr+" HTTP/1.1\r\nHost: "+echoAddr+"\r\n\r\npipelined"))
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT: %v, %v", resp, err)
	}
	checkEcho(t, reader, "pipelined")
	return conn, reader
}

func checkPlainHTTP(t *testing.T, addr string) {
	t.Helper()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Inbound-Hop") != "" {
			t.Error("origin received hop-by-hop request header")
		}
		w.Header().Set("Connection", "X-Outbound-Hop")
		w.Header().Set("X-Outbound-Hop", "strip me")
		w.Header().Set("X-End-To-End", "keep me")
		w.WriteHeader(http.StatusCreated)
		fmt.Fprint(w, "forwarded")
	}))
	t.Cleanup(origin.Close)
	tr := &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: addr})}
	defer tr.CloseIdleConnections()
	c := &http.Client{Transport: tr, Timeout: timeout}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, origin.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Connection", "X-Inbound-Hop")
	req.Header.Set("X-Inbound-Hop", "strip me")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil || string(body) != "forwarded" || resp.StatusCode != http.StatusCreated ||
		resp.Header.Get("X-Outbound-Hop") != "" || resp.Header.Get("X-End-To-End") != "keep me" {
		t.Fatalf("forwarded response: %s, %v, %q, %v", resp.Status, resp.Header, body, err)
	}
}

func testServer(t *testing.T) (mobile.Config, <-chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tr, err := proxy.NewServerTransport(proxy.ServerTransportConfig{
		Mode: proxy.TransportTLS, AutoCert: true, AutoCertPath: filepath.Join(t.TempDir(), "identity.pem"),
	})
	if err != nil {
		ln.Close()
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	names := make(chan string, 16)
	replay := proxy.NewReplayFilter()
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Go(func() { testCarrier(ctx, tr, raw, replay, names) })
		}
	})
	t.Cleanup(func() { cancel(); ln.Close(); wg.Wait() })
	return mobile.Config{
		SocksListen: "127.0.0.1:0", HTTPListen: "127.0.0.1:0", Server: ln.Addr().String(),
		PSK: psk, Transport: proxy.TransportTLS, Pin: tr.Pin(), SNI: "before.test",
	}, names
}

func testCarrier(ctx context.Context, tr *proxy.ServerTransport, raw net.Conn, replay *proxy.ReplayFilter, names chan<- string) {
	defer raw.Close()
	defer context.AfterFunc(ctx, func() { raw.Close() })()
	conn, err := tr.Wrap(ctx, raw)
	if err != nil {
		return
	}
	state := conn.(interface{ ConnectionState() tls.ConnectionState }).ConnectionState()
	select {
	case names <- state.ServerName:
	case <-ctx.Done():
		return
	}
	pc, err := proxy.ServerHandshake(conn, []byte(psk), replay)
	if err != nil {
		return
	}
	session, err := smux.Server(pc, proxy.MuxConfig())
	if err != nil {
		return
	}
	var wg sync.WaitGroup
	defer wg.Wait()
	defer session.Close()
	for {
		stream, err := session.AcceptStream()
		if err != nil {
			return
		}
		wg.Go(func() { testRelay(stream, pc.DRSOverhead()) })
	}
}

func testRelay(stream *smux.Stream, overhead int) {
	defer stream.Close()
	dst, udp, err := proxy.ReadRequest(stream)
	if err != nil || proxy.WriteAck(stream) != nil {
		return
	}
	if !udp && dst.String() != echoAddr {
		origin, err := net.DialTimeout("tcp", dst.String(), timeout)
		if err != nil {
			proxy.WriteResult(stream, proxy.ResultRefused, err.Error())
			return
		}
		defer origin.Close()
		if proxy.WriteResult(stream, proxy.ResultOK, "") == nil {
			proxy.Relay(origin, stream, overhead)
		}
		return
	}
	if proxy.WriteResult(stream, proxy.ResultOK, "") != nil {
		return
	}
	if !udp {
		io.Copy(stream, stream)
		return
	}
	buf := make([]byte, proxy.MaxPacket)
	for {
		source, payload, err := proxy.ReadPacket(stream, buf)
		if err != nil || proxy.WritePacket(stream, source, payload) != nil {
			return
		}
	}
}

func awaitSNI(t *testing.T, names <-chan string, want string) {
	t.Helper()
	deadline := time.After(timeout)
	for {
		select {
		case got := <-names:
			if got == want {
				return
			}
		case <-deadline:
			t.Fatalf("did not observe TLS SNI %q", want)
		}
	}
}
