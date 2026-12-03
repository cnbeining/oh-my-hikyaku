package proxy

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
)

const (
	TransportRaw  = "raw"
	TransportTLS  = "tls"
	TransportWS   = "ws"
	DefaultWSPath = "/ws/"
)

type ClientTransportConfig struct {
	Mode               string
	ServerAddr         string // dial host:port; supplies the default verification name and HTTP Host
	ServerName         string // wire SNI, independent of certificate verification
	VerifyName         string
	CAFile             string
	Pin                string // sha256/<base64 leaf SPKI digest>, instead of PKI verification
	Insecure           bool
	WSPath             string
	WSHost             string
	DisableWSEarlyData bool
}

type ServerTransportConfig struct {
	Mode         string
	ListenAddr   string // plaintext WebSocket is restricted to loopback
	CertFile     string
	KeyFile      string
	AutoCert     bool
	AutoCertPath string // persistent combined certificate and key PEM
	WSPath       string
}

type ClientTransport struct {
	mode, path, host string
	insecure         bool
	wsEarly          bool
	tlsConfig        *tls.Config
}

type ServerTransport struct {
	mode, path, certPath, pin string
	tlsConfig                 *tls.Config
}

func (t *ClientTransport) ServerName() string {
	if t.tlsConfig == nil {
		return ""
	}
	return t.tlsConfig.ServerName
}

func (t *ClientTransport) Mode() string     { return t.mode }
func (t *ClientTransport) Insecure() bool   { return t.insecure }
func (t *ServerTransport) Mode() string     { return t.mode }
func (t *ServerTransport) Pin() string      { return t.pin }
func (t *ServerTransport) CertPath() string { return t.certPath }
func (t *ServerTransport) UsesTLS() bool    { return t.tlsConfig != nil }

// DRSOverhead returns the outer framing cost in the carrier's write direction.
func (c *Conn) DRSOverhead() int {
	const tlsOverhead = 5 + 1 + 16
	switch outer := c.Conn.(type) {
	case *wsConn:
		// Even plaintext loopback WS has TLS on the far side of the terminator.
		if outer.client {
			return tlsOverhead + 8
		}
		return tlsOverhead + 4
	case *carrierTLS:
		return tlsOverhead
	default:
		return 0
	}
}

func transportMode(mode string) (string, error) {
	switch mode {
	case "", TransportRaw:
		return TransportRaw, nil
	case TransportTLS, TransportWS:
		return mode, nil
	default:
		return "", fmt.Errorf("unknown transport mode %q", mode)
	}
}

// ValidateDNSName returns the normalized ASCII hostname suitable for wire SNI.
func ValidateDNSName(name string) (string, error) {
	name = strings.TrimSuffix(name, ".")
	if len(name) == 0 || len(name) > 253 || net.ParseIP(name) != nil {
		return "", fmt.Errorf("invalid DNS hostname %q", name)
	}
	for label := range strings.SplitSeq(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("invalid DNS label %q", label)
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return "", fmt.Errorf("invalid DNS label %q", label)
			}
		}
	}
	return strings.ToLower(name), nil
}

func ValidateWSPath(path string) (string, error) {
	if !strings.HasPrefix(path, "/") || strings.ContainsAny(path, "?#") || strings.IndexFunc(path, func(c rune) bool { return unicode.IsSpace(c) || unicode.IsControl(c) }) >= 0 {
		return "", fmt.Errorf("invalid WebSocket path %q", path)
	}
	u, err := url.ParseRequestURI(path)
	if err != nil {
		return "", err
	}
	return u.RequestURI(), nil
}

func wsPath(path string) (string, error) {
	if path == "" {
		return DefaultWSPath, nil
	}
	return ValidateWSPath(path)
}

func ParseSPKIPin(pin string) (digest [32]byte, err error) {
	encoded, ok := strings.CutPrefix(pin, "sha256/")
	if !ok || len(encoded) != base64.StdEncoding.EncodedLen(len(digest)) {
		return digest, errors.New("expected sha256/<base64 SPKI digest>")
	}
	decoded, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil || len(decoded) != len(digest) {
		return digest, errors.New("invalid SHA-256 SPKI digest")
	}
	copy(digest[:], decoded)
	return digest, nil
}

func CertSPKIPin(cert *x509.Certificate) string {
	digest := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return "sha256/" + base64.StdEncoding.EncodeToString(digest[:])
}

func carrierTLSConfig(mode string) *tls.Config {
	config := &tls.Config{MinVersion: tls.VersionTLS13, DynamicRecordSizingDisabled: true}
	if mode == TransportWS {
		config.NextProtos = []string{"http/1.1"}
	}
	return config
}

func NewClientTransport(cfg ClientTransportConfig) (*ClientTransport, error) {
	mode, err := transportMode(cfg.Mode)
	if err != nil {
		return nil, err
	}
	t := &ClientTransport{mode: mode, insecure: cfg.Insecure, wsEarly: !cfg.DisableWSEarlyData}
	if mode == TransportRaw {
		if cfg.ServerName != "" || cfg.Insecure || cfg.Pin != "" || cfg.CAFile != "" || cfg.VerifyName != "" {
			return nil, errors.New("TLS settings require a TLS or WebSocket carrier")
		}
		return t, nil
	}
	t.tlsConfig, err = clientTLSConfig(cfg)
	if err != nil {
		return nil, err
	}
	if mode == TransportWS {
		t.path, err = wsPath(cfg.WSPath)
		if err != nil {
			return nil, err
		}
		t.host = cfg.WSHost
		if t.host == "" {
			t.host = cfg.ServerAddr
		}
		if err := validateWSHost(t.host); err != nil {
			return nil, err
		}
	}
	return t, nil
}

func clientTLSConfig(cfg ClientTransportConfig) (*tls.Config, error) {
	var host string
	var err error
	if cfg.ServerAddr != "" {
		var port string
		host, port, err = net.SplitHostPort(cfg.ServerAddr)
		if err != nil {
			return nil, err
		}
		if host == "" || port == "" {
			return nil, errors.New("empty server host or port")
		}
	}
	config := carrierTLSConfig(cfg.Mode)
	sni := cfg.ServerName
	if sni == "" && net.ParseIP(host) == nil {
		sni = host
	}
	if sni != "" {
		config.ServerName, err = ValidateDNSName(sni)
		if err != nil {
			return nil, err
		}
	}
	if err := configureTrust(config, cfg, host); err != nil {
		return nil, err
	}
	config.ClientSessionCache = tls.NewLRUClientSessionCache(64)
	return config, nil
}

func configureTrust(config *tls.Config, cfg ClientTransportConfig, host string) error {
	if cfg.Insecure || cfg.Pin != "" {
		if cfg.VerifyName != "" || cfg.CAFile != "" || cfg.Insecure && cfg.Pin != "" {
			return errors.New("insecure, pin and PKI verification modes are mutually exclusive")
		}
		config.InsecureSkipVerify = true
		if cfg.Insecure {
			return nil
		}
		pin, err := ParseSPKIPin(cfg.Pin)
		if err != nil {
			return err
		}
		config.VerifyConnection = func(cs tls.ConnectionState) error { return verifyPin(cs, pin) }
		return nil
	}
	return configurePKI(config, cfg, host)
}

func verifyPin(cs tls.ConnectionState, pin [32]byte) error {
	if len(cs.PeerCertificates) == 0 {
		return errors.New("server sent no certificate")
	}
	leaf := cs.PeerCertificates[0]
	now := time.Now()
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return errors.New("pinned certificate outside its validity period")
	}
	got := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	if subtle.ConstantTimeCompare(pin[:], got[:]) != 1 {
		return errors.New("server SPKI pin mismatch")
	}
	return nil
}

func configurePKI(config *tls.Config, cfg ClientTransportConfig, host string) error {
	target := cfg.VerifyName
	if target == "" {
		target = host
	}
	if net.ParseIP(target) == nil {
		name, err := ValidateDNSName(target)
		if err != nil {
			return err
		}
		target = name
	}
	var roots *x509.CertPool
	if cfg.CAFile != "" {
		bundle, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return err
		}
		roots = x509.NewCertPool()
		if !roots.AppendCertsFromPEM(bundle) {
			return fmt.Errorf("no CA certificates in %q", cfg.CAFile)
		}
	}
	if config.ServerName == target {
		config.RootCAs = roots
		return nil
	}
	// SNI controls the ClientHello only. Verify the configured origin on every
	// handshake, including resumptions, even when it is an IP or differs from SNI.
	config.InsecureSkipVerify = true
	config.VerifyConnection = func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) == 0 {
			return errors.New("server sent no certificate")
		}
		intermediates := x509.NewCertPool()
		for _, cert := range cs.PeerCertificates[1:] {
			intermediates.AddCert(cert)
		}
		_, err := cs.PeerCertificates[0].Verify(x509.VerifyOptions{
			DNSName: target, Roots: roots, Intermediates: intermediates,
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		})
		return err
	}
	return nil
}

func NewServerTransport(cfg ServerTransportConfig) (*ServerTransport, error) {
	mode, err := transportMode(cfg.Mode)
	if err != nil {
		return nil, err
	}
	t := &ServerTransport{mode: mode}
	hasFiles := cfg.CertFile != "" || cfg.KeyFile != ""
	if mode == TransportRaw {
		if cfg.AutoCert || hasFiles {
			return nil, errors.New("certificate requires a TLS or WebSocket carrier")
		}
		return t, nil
	}
	if mode == TransportWS {
		t.path, err = wsPath(cfg.WSPath)
		if err != nil {
			return nil, err
		}
		if !hasFiles && !cfg.AutoCert {
			if err := checkLoopback(cfg.ListenAddr); err != nil {
				return nil, err
			}
			return t, nil
		}
	}
	var cert tls.Certificate
	switch {
	case cfg.AutoCert && !hasFiles && cfg.AutoCertPath != "":
		t.certPath = cfg.AutoCertPath
		cert, err = loadAutoCert(t.certPath)
	case !cfg.AutoCert && cfg.CertFile != "" && cfg.KeyFile != "":
		t.certPath = cfg.CertFile
		cert, err = tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
	default:
		return nil, errors.New("configure either a certificate and key pair or AutoCert with a persistent path")
	}
	if err != nil {
		return nil, err
	}
	cert.Leaf, err = parseServerLeaf(cert.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("server certificate %q: %w", t.certPath, err)
	}
	t.pin = CertSPKIPin(cert.Leaf)
	t.tlsConfig = carrierTLSConfig(mode)
	t.tlsConfig.Certificates = []tls.Certificate{cert}
	return t, nil
}

func parseServerLeaf(der []byte) (*x509.Certificate, error) {
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return nil, fmt.Errorf("outside its validity period (NotBefore %s, NotAfter %s)",
			leaf.NotBefore.Format(time.RFC3339), leaf.NotAfter.Format(time.RFC3339))
	}
	return leaf, nil
}

func checkLoopback(addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if host == "" || port == "" {
		return errors.New("plaintext WebSocket requires a loopback listen address")
	}
	ips, err := net.LookupIP(host)
	if err != nil {
		return err
	}
	if len(ips) == 0 {
		return fmt.Errorf("no IPs for listen host %q", host)
	}
	for _, ip := range ips {
		if !ip.IsLoopback() {
			return fmt.Errorf("plaintext WebSocket listen address %q is not loopback", addr)
		}
	}
	return nil
}

func loadAutoCert(path string) (tls.Certificate, error) {
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		return readIdentity(path)
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return tls.Certificate{}, err
	}
	data, err := newIdentityPEM()
	if err != nil {
		return tls.Certificate{}, err
	}
	f, err := os.CreateTemp(dir, ".autocert-*.tmp")
	if err != nil {
		return tls.Certificate{}, err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err = f.Chmod(0600); err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	if err := errors.Join(err, f.Close()); err != nil {
		return tls.Certificate{}, err
	}
	if err := publishIdentity(tmp, path); errors.Is(err, os.ErrExist) {
		return readIdentity(path)
	} else if err != nil {
		return tls.Certificate{}, fmt.Errorf("publish AutoCert %q: %w", path, err)
	}
	return tls.X509KeyPair(data, data)
}

func publishIdentity(tmp, path string) error {
	err := os.Link(tmp, path)
	if !errors.Is(err, syscall.EXDEV) && !errors.Is(err, syscall.ENOSYS) &&
		!errors.Is(err, syscall.ENOTSUP) && !errors.Is(err, syscall.EOPNOTSUPP) && !errors.Is(err, syscall.EPERM) {
		return err
	}
	if _, err := os.Stat(path); err == nil {
		return os.ErrExist
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	// A concurrent start can still publish after Stat, so plain Rename is unsafe.
	if renameErr := renameIdentityNoReplace(tmp, path); renameErr != nil {
		return errors.Join(err, renameErr)
	}
	return nil
}

func readIdentity(path string) (tls.Certificate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return tls.Certificate{}, err
	}
	cert, err := tls.X509KeyPair(data, data)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("load AutoCert %q: %w", path, err)
	}
	return cert, nil
}

func newIdentityPEM() ([]byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	leaf := &x509.Certificate{
		Subject:   pkix.Name{CommonName: "hikyaku"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(10, 0, 0),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	// CreateCertificate generates a random serial when SerialNumber is nil.
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	private, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	return append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: private})...), nil
}

type carrierTLS struct {
	*tls.Conn
	raw  net.Conn
	once sync.Once
	err  error
}

// WrapCarrierTLS bypasses TLS close_notify: teardown must not wait for a dead peer.
func WrapCarrierTLS(tc *tls.Conn, raw net.Conn) net.Conn { return &carrierTLS{Conn: tc, raw: raw} }

func (c *carrierTLS) Close() error {
	c.once.Do(func() { c.err = c.raw.Close() })
	return c.err
}

func carrierHandshake(ctx context.Context, tc *tls.Conn, raw net.Conn) (net.Conn, error) {
	if err := tc.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	return WrapCarrierTLS(tc, raw), nil
}

func (t *ClientTransport) Wrap(ctx context.Context, raw net.Conn) (net.Conn, error) {
	return t.WrapDial(ctx, raw, nil)
}

// WrapDial reports TLS duration and the time of a validated 101 (zero if absent).
// With a pending upgrade the callback may run asynchronously.
func (t *ClientTransport) WrapDial(ctx context.Context, raw net.Conn, report func(time.Duration, time.Time, bool)) (net.Conn, error) {
	if t.mode == TransportRaw {
		if report != nil {
			report(0, time.Time{}, false)
		}
		return raw, nil
	}
	start := time.Now()
	conn, err := carrierHandshake(ctx, tls.Client(raw, t.tlsConfig.Clone()), raw)
	tlsElapsed := time.Since(start)
	if err != nil || t.mode != TransportWS {
		if report != nil {
			report(tlsElapsed, time.Time{}, false)
		}
		return conn, err
	}
	if t.wsEarly {
		deadline, _ := ctx.Deadline()
		var wsReport func(time.Time, bool)
		if report != nil {
			wsReport = func(at time.Time, accepted bool) { report(tlsElapsed, at, accepted) }
		}
		return newPendingWSConn(conn, t.path, t.host, deadline, wsReport), nil
	}
	conn, err = upgradeContext(ctx, raw, func() (net.Conn, error) { return clientWSUpgrade(conn, t.path, t.host) })
	if report != nil {
		var at time.Time
		if err == nil {
			at = time.Now()
		}
		report(tlsElapsed, at, false)
	}
	return conn, err
}

func (t *ServerTransport) Wrap(ctx context.Context, raw net.Conn) (net.Conn, error) {
	if t.mode == TransportRaw {
		return raw, nil
	}
	conn := raw
	if t.UsesTLS() {
		var err error
		conn, err = carrierHandshake(ctx, tls.Server(raw, t.tlsConfig), raw)
		if err != nil || t.mode != TransportWS {
			return conn, err
		}
	} else if addr, ok := raw.LocalAddr().(*net.TCPAddr); ok && !addr.IP.IsLoopback() {
		return nil, errors.New("plaintext WebSocket received on non-loopback socket")
	}
	return upgradeContext(ctx, raw, func() (net.Conn, error) { return serverWSUpgrade(conn, t.path) })
}

// net.Conn has no deadline getter. Interrupt only a cancelled upgrade, without
// changing an existing (possibly shorter) caller deadline on the success path.
func upgradeContext(ctx context.Context, raw net.Conn, upgrade func() (net.Conn, error)) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	conn, err := upgrade()
	if !stop() {
		return nil, ctx.Err()
	}
	return conn, err
}
