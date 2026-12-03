package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const transportAddr = "127.0.0.1:443"

func transportClient(t *testing.T, cfg ClientTransportConfig) *ClientTransport {
	t.Helper()
	client, err := NewClientTransport(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func transportServer(t *testing.T, cfg ServerTransportConfig) *ServerTransport {
	t.Helper()
	server, err := NewServerTransport(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return server
}

func transportTCP(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	c, s := tcpPair(t)
	for _, conn := range []net.Conn{c, s} {
		if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	return c, s
}

func wrapTransportPair(t *testing.T, client *ClientTransport, server *ServerTransport, wantOK bool) (net.Conn, net.Conn) {
	t.Helper()
	c, s := transportTCP(t)
	return wrapTransportTCP(t, t.Context(), c, s, client, server, wantOK)
}

func wrapTransportTCP(t *testing.T, ctx context.Context, c, s net.Conn, client *ClientTransport, server *ServerTransport, wantOK bool) (net.Conn, net.Conn) {
	t.Helper()
	var sc net.Conn
	serverErr := make(chan error, 1)
	go func() {
		var err error
		sc, err = server.Wrap(ctx, s)
		if err != nil {
			s.Close()
		}
		serverErr <- err
	}()
	cc, err := client.Wrap(ctx, c)
	if err != nil || !wantOK {
		c.Close()
	}
	serr := <-serverErr
	if !wantOK {
		if err == nil {
			t.Fatal("client accepted untrusted peer")
		}
		return nil, nil
	}
	if err != nil || serr != nil {
		t.Fatalf("wrap: client %v, server %v", err, serr)
	}
	if client.Mode() == TransportRaw && (cc != c || sc != s) {
		t.Fatal("raw transport changed the connection")
	}
	return cc, sc
}

func transportMessage(t *testing.T, dst, src net.Conn, msg string) {
	t.Helper()
	if n, err := io.WriteString(src, msg); err != nil || n != len(msg) {
		t.Fatalf("write: n=%d err=%v", n, err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(dst, buf); err != nil || string(buf) != msg {
		t.Fatalf("read: got %q, want %q, err=%v", buf, msg, err)
	}
}

func TestTransportRoundTrips(t *testing.T) {
	for _, mode := range []string{TransportRaw, TransportTLS, TransportWS} {
		t.Run(mode, func(t *testing.T) {
			scfg := ServerTransportConfig{Mode: mode, ListenAddr: transportAddr}
			ccfg := ClientTransportConfig{Mode: mode, ServerAddr: transportAddr, DisableWSEarlyData: true}
			if mode != TransportRaw {
				scfg.AutoCert, scfg.AutoCertPath = true, filepath.Join(t.TempDir(), "cert.pem")
			}
			server := transportServer(t, scfg)
			ccfg.Pin = server.Pin()
			client := transportClient(t, ccfg)
			if client.Mode() != mode || server.Mode() != mode || server.UsesTLS() != (mode != TransportRaw) {
				t.Fatal("unexpected transport mode or TLS status")
			}
			if mode != TransportRaw && (!client.tlsConfig.DynamicRecordSizingDisabled || !server.tlsConfig.DynamicRecordSizingDisabled) {
				t.Fatal("carrier TLS must not split Hikyaku's frames with dynamic record sizing")
			}
			c, s := wrapTransportPair(t, client, server, true)
			transportMessage(t, s, c, "up\x00\xff")
			transportMessage(t, c, s, "down\x00\xff")

			psk := newPSK()
			result := serve(s, psk, NewReplayFilter())
			clientProxy, err := ClientHandshake(c, psk)
			if err != nil {
				t.Fatal(err)
			}
			r := <-result
			if r.err != nil {
				t.Fatal(r.err)
			}
			transportMessage(t, r.conn, clientProxy, "authenticated request")
			transportMessage(t, clientProxy, r.conn, "authenticated response")
			if !clientProxy.Acked() {
				t.Fatal("client did not authenticate server acknowledgement")
			}
		})
	}
}

type transportIssuer struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func issueTransportCert(t *testing.T, parent *transportIssuer, template x509.Certificate) transportIssuer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if template.NotBefore.IsZero() {
		template.NotBefore = time.Now().Add(-time.Hour)
		template.NotAfter = time.Now().Add(time.Hour)
	}
	if parent == nil {
		parent = &transportIssuer{&template, key}
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, parent.cert, &key.PublicKey, parent.key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return transportIssuer{cert, key}
}

func transportPEM(t *testing.T, path string, blocks ...pem.Block) string {
	t.Helper()
	var buf bytes.Buffer
	for _, block := range blocks {
		if err := pem.Encode(&buf, &block); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(path, buf.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func transportPKI(t *testing.T, leaf x509.Certificate) (ServerTransportConfig, string) {
	t.Helper()
	ca := x509.Certificate{SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	ca.Subject = pkix.Name{CommonName: "transport test root"}
	root := issueTransportCert(t, nil, ca)
	ca.Subject.CommonName = "transport test issuer"
	ca.SerialNumber = big.NewInt(2)
	intermediate := issueTransportCert(t, &root, ca)
	leaf.SerialNumber = big.NewInt(3)
	issued := issueTransportCert(t, &intermediate, leaf)
	key, err := x509.MarshalECPrivateKey(issued.key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cert := transportPEM(t, filepath.Join(dir, "chain.pem"), pem.Block{Type: "CERTIFICATE", Bytes: issued.cert.Raw}, pem.Block{Type: "CERTIFICATE", Bytes: intermediate.cert.Raw})
	keyPath := transportPEM(t, filepath.Join(dir, "key.pem"), pem.Block{Type: "EC PRIVATE KEY", Bytes: key})
	caPath := transportPEM(t, filepath.Join(dir, "ca.pem"), pem.Block{Type: "CERTIFICATE", Bytes: root.cert.Raw})
	return ServerTransportConfig{Mode: TransportTLS, CertFile: cert, KeyFile: keyPath}, caPath
}

func TestTransportPKIResumption(t *testing.T) {
	scfg, caPath := transportPKI(t, x509.Certificate{DNSNames: []string{"origin.test"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	server := transportServer(t, scfg)
	if server.CertPath() != scfg.CertFile {
		t.Fatalf("CertPath = %q", server.CertPath())
	}
	cfg := ClientTransportConfig{Mode: TransportTLS, ServerAddr: transportAddr, VerifyName: "origin.test", ServerName: "front.test", CAFile: caPath}
	client := transportClient(t, cfg)
	for _, resumed := range []bool{false, true} {
		c, s := wrapTransportPair(t, client, server, true)
		state := s.(interface{ ConnectionState() tls.ConnectionState }).ConnectionState()
		if state.Version != tls.VersionTLS13 || state.ServerName != "front.test" || state.DidResume != resumed {
			t.Fatalf("version=%x SNI=%q resumed=%v, want TLS 1.3, front.test, %t", state.Version, state.ServerName, state.DidResume, resumed)
		}
		// A TLS 1.3 client processes post-handshake session tickets during Read.
		transportMessage(t, c, s, "ticket received")
		c.Close()
		s.Close()
	}
	cfg.VerifyName = ""
	wrapTransportPair(t, transportClient(t, cfg), server, true) // verify the IP SAN, not front.test
	cfg.ServerName, cfg.ServerAddr = "origin.test", "wrong.test:443"
	wrapTransportPair(t, transportClient(t, cfg), server, false) // SNI matches, implicit verification target does not
	cfg.ServerAddr, cfg.VerifyName = transportAddr, "wrong.test"
	wrapTransportPair(t, transportClient(t, cfg), server, false)
	cfg.ServerName, cfg.VerifyName, cfg.CAFile = "front.test", "origin.test", ""
	wrapTransportPair(t, transportClient(t, cfg), server, false)

	// With matching SNI and origin, the standard TLS verifier uses the same roots.
	cfg = ClientTransportConfig{Mode: TransportTLS, ServerAddr: "origin.test:443", CAFile: caPath}
	wrapTransportPair(t, transportClient(t, cfg), server, true)
	cfg.CAFile = ""
	wrapTransportPair(t, transportClient(t, cfg), server, false)
}

func TestTransportAutoCert(t *testing.T) {
	path := filepath.Join(t.TempDir(), "private", "identity.pem")
	cfg := ServerTransportConfig{Mode: TransportTLS, AutoCert: true, AutoCertPath: path}
	first := transportServer(t, cfg)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 || first.CertPath() != path {
		t.Fatalf("cert mode=%o path=%q", info.Mode().Perm(), first.CertPath())
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := tls.X509KeyPair(before, before)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(identity.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if key, ok := leaf.PublicKey.(*ecdsa.PublicKey); !ok || key.Curve != elliptic.P256() || leaf.Subject.CommonName != "hikyaku" {
		t.Fatalf("unexpected AutoCert identity: %v, %T", leaf.Subject, leaf.PublicKey)
	}
	digest := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	pin := "sha256/" + base64.StdEncoding.EncodeToString(digest[:])
	restarted := transportServer(t, cfg)
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(after, before) || first.Pin() != pin || restarted.Pin() != pin || CertSPKIPin(leaf) != pin {
		t.Fatalf("AutoCert did not preserve PEM and SPKI pin %s: %v", pin, err)
	}
	ccfg := ClientTransportConfig{Mode: TransportTLS, ServerAddr: transportAddr, ServerName: "arbitrary.test", Pin: pin}
	wrapTransportPair(t, transportClient(t, ccfg), restarted, true)
	ccfg.Pin = "sha256/" + base64.StdEncoding.EncodeToString(make([]byte, 32))
	wrapTransportPair(t, transportClient(t, ccfg), restarted, false)
	ccfg.Pin, ccfg.Insecure = "", true
	client := transportClient(t, ccfg)
	if !client.Insecure() || client.ServerName() != ccfg.ServerName {
		t.Fatal("unexpected client accessors")
	}
	wrapTransportPair(t, client, restarted, true)
}

func TestTransportAutoCertIgnoresStaleTemp(t *testing.T) {
	path := filepath.Join(t.TempDir(), "identity.pem")
	if err := os.WriteFile(path+".tmp", []byte("incomplete"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := ServerTransportConfig{Mode: TransportTLS, AutoCert: true, AutoCertPath: path}
	first := transportServer(t, cfg)
	if got := transportServer(t, cfg).Pin(); got == "" || got != first.Pin() {
		t.Fatalf("AutoCert restart pin = %q, want %q", got, first.Pin())
	}
}

func TestTransportCorruptAutoCert(t *testing.T) {
	path := filepath.Join(t.TempDir(), "identity.pem")
	if err := os.WriteFile(path, []byte("broken"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewServerTransport(ServerTransportConfig{Mode: TransportTLS, AutoCert: true, AutoCertPath: path}); err == nil {
		t.Fatal("accepted corrupt identity")
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != "broken" {
		t.Fatalf("corrupt identity overwritten: %q, %v", got, err)
	}
}

func TestTransportCertValidity(t *testing.T) {
	for name, start := range map[string]time.Time{"expired": time.Now().Add(-24 * time.Hour), "future": time.Now().Add(24 * time.Hour)} {
		t.Run(name, func(t *testing.T) {
			end := start.Add(time.Hour)
			scfg, _ := transportPKI(t, x509.Certificate{NotBefore: start, NotAfter: end})
			if _, err := NewServerTransport(scfg); err == nil ||
				!strings.Contains(err.Error(), start.UTC().Format(time.RFC3339)) ||
				!strings.Contains(err.Error(), end.UTC().Format(time.RFC3339)) {
				t.Errorf("expected rejection with certificate validity bounds, got %v", err)
			}

			// Serve the invalid certificate directly to also exercise client pin verification.
			pair, err := tls.LoadX509KeyPair(scfg.CertFile, scfg.KeyFile)
			if err != nil {
				t.Fatal(err)
			}
			leaf, err := x509.ParseCertificate(pair.Certificate[0])
			if err != nil {
				t.Fatal(err)
			}
			server := &ServerTransport{mode: TransportTLS, tlsConfig: carrierTLSConfig(TransportTLS)}
			server.tlsConfig.Certificates = []tls.Certificate{pair}
			client := transportClient(t, ClientTransportConfig{Mode: TransportTLS, ServerAddr: transportAddr, Pin: CertSPKIPin(leaf)})
			wrapTransportPair(t, client, server, false)
		})
	}
}

func TestTransportValidators(t *testing.T) {
	if name, err := ValidateDNSName("FrOnT.Example."); err != nil || name != "front.example" {
		t.Fatalf("normalized DNS name: %q, %v", name, err)
	}
	for _, name := range []string{"", "127.0.0.1", "::1", "a:443", "https://a", "a b", "*.test", "-a.test", "a-.test", "a..b", "a_b", strings.Repeat("a", 64)} {
		if _, err := ValidateDNSName(name); err == nil {
			t.Errorf("accepted DNS name %q", name)
		}
	}
	if path, err := ValidateWSPath("/relay/socket/"); err != nil || path != "/relay/socket/" {
		t.Fatalf("WS path: %q, %v", path, err)
	}
	for _, path := range []string{"", "ws", "/ws?a", "/ws#a", "/a b", "/a\r\nb", "/a\x7f"} {
		if _, err := ValidateWSPath(path); err == nil {
			t.Errorf("accepted WS path %q", path)
		}
	}
	digest := sha256.Sum256([]byte("test key"))
	encoded := base64.StdEncoding.EncodeToString(digest[:])
	if got, err := ParseSPKIPin("sha256/" + encoded); err != nil || got != digest {
		t.Fatalf("pin digest: %x, %v", got, err)
	}
	for _, pin := range []string{"", encoded, "sha1/" + encoded, "sha256/%%%", "sha256/YQ==", "sha256/" + base64.StdEncoding.EncodeToString(make([]byte, 33))} {
		if _, err := ParseSPKIPin(pin); err == nil {
			t.Errorf("accepted SPKI pin %q", pin)
		}
	}
}

func TestClientTransportConfig(t *testing.T) {
	if transportClient(t, ClientTransportConfig{ServerAddr: transportAddr}).Mode() != TransportRaw {
		t.Fatal("empty mode did not default to raw")
	}
	for addr, want := range map[string]string{transportAddr: "", "[::1]:443": "", "OrIgIn.Test:443": "origin.test"} {
		client := transportClient(t, ClientTransportConfig{Mode: TransportTLS, ServerAddr: addr})
		if client.ServerName() != want || client.Insecure() {
			t.Errorf("%s: SNI=%q insecure=%t", addr, client.ServerName(), client.Insecure())
		}
	}
	_, ca := transportPKI(t, x509.Certificate{})
	pin := "sha256/" + base64.StdEncoding.EncodeToString(make([]byte, 32))
	empty := transportPEM(t, filepath.Join(t.TempDir(), "empty.pem"))
	for name, cfg := range map[string]ClientTransportConfig{
		"mode": {Mode: "bogus"}, "bad SNI": {ServerName: "127.0.0.1"}, "bad pin": {Pin: "sha256/?"},
		"insecure name": {Insecure: true, VerifyName: "origin.test"}, "insecure CA": {Insecure: true, CAFile: ca},
		"insecure pin": {Insecure: true, Pin: pin}, "pin name": {Pin: pin, VerifyName: "origin.test"},
		"pin CA": {Pin: pin, CAFile: ca}, "empty CA": {CAFile: empty}, "missing CA": {CAFile: empty + ".missing"},
		"bad path":              {Mode: TransportWS, WSPath: "missing-slash"},
		"host header injection": {Mode: TransportWS, WSHost: "origin.test\r\nX-Extra: yes"},
	} {
		if cfg.Mode == "" {
			cfg.Mode = TransportTLS
		}
		cfg.ServerAddr = transportAddr
		if _, err := NewClientTransport(cfg); err == nil {
			t.Errorf("accepted %s", name)
		}
	}
}

func TestServerTransportConfig(t *testing.T) {
	raw := transportServer(t, ServerTransportConfig{})
	if raw.Mode() != TransportRaw || raw.UsesTLS() || raw.Pin() != "" || raw.CertPath() != "" {
		t.Fatal("unexpected raw server defaults")
	}
	for _, addr := range []string{"127.0.0.1:0", "[::1]:0", "localhost:0"} {
		s := transportServer(t, ServerTransportConfig{Mode: TransportWS, ListenAddr: addr})
		if s.UsesTLS() || s.Pin() != "" {
			t.Errorf("%s: expected plaintext WS", addr)
		}
	}
	for _, addr := range []string{":8444", "0.0.0.0:8444", "[::]:8444", "192.0.2.1:8444"} {
		if _, err := NewServerTransport(ServerTransportConfig{Mode: TransportWS, ListenAddr: addr}); err == nil {
			t.Errorf("accepted plaintext WS on %s", addr)
		}
	}
	scfg, _ := transportPKI(t, x509.Certificate{})
	for _, mode := range []string{TransportTLS, TransportWS} {
		for name, cfg := range map[string]ServerTransportConfig{
			"cert only": {CertFile: scfg.CertFile}, "key only": {KeyFile: scfg.KeyFile},
			"missing AutoCert path": {AutoCert: true},
			"mixed identity":        {AutoCert: true, AutoCertPath: filepath.Join(t.TempDir(), "id.pem"), CertFile: scfg.CertFile, KeyFile: scfg.KeyFile},
		} {
			cfg.Mode, cfg.ListenAddr = mode, transportAddr
			if _, err := NewServerTransport(cfg); err == nil {
				t.Errorf("%s accepted %s", mode, name)
			}
		}
	}
	for _, cfg := range []ServerTransportConfig{{Mode: "bogus"}, {Mode: TransportTLS}, {Mode: TransportWS, ListenAddr: transportAddr, WSPath: "/bad?"}} {
		if _, err := NewServerTransport(cfg); err == nil {
			t.Errorf("accepted %+v", cfg)
		}
	}
}

type transportReadSignal struct {
	net.Conn
	once    sync.Once
	reading chan struct{}
}

func (c *transportReadSignal) Read(p []byte) (int, error) {
	c.once.Do(func() { close(c.reading) })
	return c.Conn.Read(p)
}

// Wait for actual handshake/upgrade I/O before cancelling, not just goroutine startup.
func interruptTransport(t *testing.T, deadline bool, wrap func(context.Context, net.Conn) (net.Conn, error), ready func(net.Conn)) {
	t.Helper()
	raw, peer := transportTCP(t)
	var ctx context.Context
	var cancel context.CancelFunc
	if deadline {
		ctx, cancel = context.WithTimeout(t.Context(), 500*time.Millisecond)
	} else {
		ctx, cancel = context.WithCancel(t.Context())
	}
	defer cancel()
	observed := &transportReadSignal{Conn: raw, reading: make(chan struct{})}
	done := make(chan error, 1)
	go func() {
		_, err := wrap(ctx, observed)
		done <- err
	}()
	if ready != nil {
		ready(peer)
	} else {
		select {
		case <-observed.reading:
		case err := <-done:
			t.Fatalf("Wrap ended before reading: %v", err)
		case <-time.After(2 * time.Second):
			t.Fatal("Wrap did not start reading")
		}
	}
	if !deadline {
		cancel()
	}
	expires, _ := ctx.Deadline()
	select {
	case err := <-done:
		if err == nil || (deadline && time.Now().Before(expires)) {
			t.Fatalf("Wrap did not honor context: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Wrap remained blocked")
	}
}

func TestTransportWrapInterruption(t *testing.T) {
	scfg, _ := transportPKI(t, x509.Certificate{})
	pair, err := tls.LoadX509KeyPair(scfg.CertFile, scfg.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{TransportTLS, TransportWS} {
		ccfg := ClientTransportConfig{Mode: mode, ServerAddr: transportAddr, Insecure: true, DisableWSEarlyData: true}
		serverCfg := scfg
		if mode == TransportWS {
			serverCfg = ServerTransportConfig{Mode: mode, ListenAddr: transportAddr}
		}
		server := transportServer(t, serverCfg)
		for _, kind := range []string{"cancel", "deadline"} {
			t.Run(mode+"/server/"+kind, func(t *testing.T) { interruptTransport(t, kind == "deadline", server.Wrap, nil) })
			t.Run(mode+"/client/"+kind, func(t *testing.T) {
				var ready func(net.Conn)
				cfg := ccfg
				if mode == TransportWS {
					host, path := transportAddr, "/ws/"
					if kind == "cancel" {
						host, path = "front.test", "/carrier/"
						cfg.WSHost, cfg.WSPath = host, path
					}
					ready = func(peer net.Conn) {
						tc := tls.Server(peer, &tls.Config{Certificates: []tls.Certificate{pair}, NextProtos: []string{"h2", "http/1.1"}})
						req, err := http.ReadRequest(bufio.NewReader(tc))
						if err != nil {
							t.Fatal(err)
						}
						if req.Host != host || req.RequestURI != path || tc.ConnectionState().NegotiatedProtocol != "http/1.1" {
							t.Fatalf("unexpected WS upgrade: host=%q path=%q ALPN=%q", req.Host, req.RequestURI, tc.ConnectionState().NegotiatedProtocol)
						}
					}
				}
				interruptTransport(t, kind == "deadline", transportClient(t, cfg).Wrap, ready)
			})
		}
	}
}

func TestTransportWrapPreservesCallerDeadline(t *testing.T) {
	scfg, _ := transportPKI(t, x509.Certificate{})
	for _, mode := range []string{TransportTLS, TransportWS} {
		t.Run(mode, func(t *testing.T) {
			scfg.Mode = mode
			server := transportServer(t, scfg)
			client := transportClient(t, ClientTransportConfig{Mode: mode, ServerAddr: transportAddr, Pin: server.Pin(), DisableWSEarlyData: true})
			c, s := transportTCP(t)
			deadline := time.Now().Add(500 * time.Millisecond)
			for _, raw := range []net.Conn{c, s} {
				if err := raw.SetReadDeadline(deadline); err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			cc, sc := wrapTransportTCP(t, ctx, c, s, client, server, true)
			cancel() // cancellation after Wrap returns must not poison application I/O
			transportMessage(t, cc, sc, "still open")
			done := make(chan error, 2)
			for _, conn := range []net.Conn{cc, sc} {
				go func() { _, err := conn.Read(make([]byte, 1)); done <- err }()
			}
			for range 2 {
				select {
				case err := <-done:
					if !errors.Is(err, os.ErrDeadlineExceeded) || time.Now().Before(deadline) {
						t.Fatalf("caller deadline did not expire as set: %v", err)
					}
				case <-time.After(2 * time.Second):
					t.Fatal("Wrap cleared or extended caller deadline")
				}
			}
		})
	}
}

type transportCloseCounter struct {
	*recordingConn
	closes int
}

func (c *transportCloseCounter) Close() error {
	c.closes++
	return c.Conn.Close()
}

func TestWrapCarrierTLSClose(t *testing.T) {
	c, s := transportTCP(t)
	raw := &transportCloseCounter{recordingConn: &recordingConn{Conn: c}}
	scfg, _ := transportPKI(t, x509.Certificate{})
	server := transportServer(t, scfg)
	done := make(chan error, 1)
	go func() { _, err := server.Wrap(t.Context(), s); done <- err }()
	tc := tls.Client(raw, &tls.Config{InsecureSkipVerify: true})
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	wrapped := WrapCarrierTLS(tc, raw)
	written := raw.written.Len()
	wrapped.Close()
	wrapped.Close()
	if raw.closes != 1 || raw.written.Len() != written {
		t.Fatalf("Close called raw.Close %d times, wrote %d TLS bytes", raw.closes, raw.written.Len()-written)
	}
}

func TestTransportRejectsTLS12(t *testing.T) {
	scfg, _ := transportPKI(t, x509.Certificate{})
	pair, err := tls.LoadX509KeyPair(scfg.CertFile, scfg.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{TransportTLS, TransportWS} {
		scfg.Mode = mode
		server := transportServer(t, scfg)
		client := transportClient(t, ClientTransportConfig{Mode: mode, ServerAddr: transportAddr, Insecure: true})
		for _, side := range []string{"client", "server"} {
			t.Run(mode+"/"+side, func(t *testing.T) {
				raw, peer := transportTCP(t)
				legacy := &tls.Config{MaxVersion: tls.VersionTLS12, InsecureSkipVerify: true, Certificates: []tls.Certificate{pair}, NextProtos: []string{"http/1.1"}}
				wrap, tc := client.Wrap, tls.Server(peer, legacy)
				if side == "server" {
					wrap, tc = server.Wrap, tls.Client(peer, legacy)
				}
				done := make(chan error, 1)
				go func() { _, err := wrap(t.Context(), raw); done <- err }()
				err := tc.Handshake()
				peer.Close()
				if wrapErr := <-done; err == nil || wrapErr == nil {
					t.Fatalf("accepted TLS 1.2: TLS error %v, wrap error %v", err, wrapErr)
				}
			})
		}
	}
}
