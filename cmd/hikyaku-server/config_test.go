package main

import (
	"flag"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/SukkaW/hikyaku/proxy"
)

func testServerOptions(t *testing.T, args ...string) serverOptions {
	t.Helper()
	fs := flag.NewFlagSet("hikyaku-server", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	opts, err := parseServerFlags(fs, args)
	if err != nil {
		t.Fatal(err)
	}
	return opts
}

func writeConfig(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
}

func testIdentity(t *testing.T, path string) string {
	t.Helper()
	transport, err := proxy.NewServerTransport(proxy.ServerTransportConfig{
		Mode: proxy.TransportTLS, AutoCert: true, AutoCertPath: path,
	})
	if err != nil {
		t.Fatal(err)
	}
	return transport.Pin()
}

func TestServerConfigStrictYAML(t *testing.T) {
	for _, tc := range []struct{ name, suffix, want string }{
		{"unknown field", "unknown: true\n", "field unknown not found"},
		{"unknown nested field", "tls: {unknown: true}\n", "field unknown not found"},
		{"second document", "---\npsk: another\n", "single YAML document"},
		{"empty second document", "---\n", "single YAML document"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "server.yaml")
			writeConfig(t, path, "psk: test\n"+tc.suffix)
			_, rt, err := testServerOptions(t, "-config", path).load(nil)
			if rt != nil || err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("runtime = %v, error = %v; want %q", rt, err, tc.want)
			}
		})
	}
}

func TestServerConfigBlankListen(t *testing.T) {
	for _, listen := range []string{"", " \t "} {
		path := filepath.Join(t.TempDir(), "server.yaml")
		writeConfig(t, path, "psk: test\nlisten: '"+listen+"'\n")
		for _, args := range [][]string{{"-psk=test", "-listen=" + listen}, {"-config", path}} {
			_, rt, err := testServerOptions(t, args...).load(nil)
			if rt != nil || err == nil || !strings.Contains(err.Error(), "listen address must not be empty") {
				t.Errorf("%v: runtime = %v, error = %v; want empty listen error", args, rt, err)
			}
		}
	}
}

func TestServerConfigIncompatibleTransportFlags(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yaml")
	writeConfig(t, path, "psk: test\ntransport: tls\ntls: {auto_cert: true}\n")
	for _, tc := range []struct {
		args []string
		flag string
	}{
		{nil, "-tls-cert=cert.pem"},
		{nil, "-tls-key="},
		{nil, "-tls-auto-cert=true"},
		{nil, "-ws-path=" + proxy.DefaultWSPath},
		{[]string{"-config", path}, "-ws-path=/custom"},
		{[]string{"-config", path, "-transport=raw"}, "-tls-key=key.pem"},
	} {
		args := append([]string{"-psk=test"}, tc.args...)
		args = append(args, tc.flag)
		want := strings.SplitN(tc.flag, "=", 2)[0] + " requires -transport="
		_, rt, err := testServerOptions(t, args...).load(nil)
		if rt != nil || err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%v: runtime = %v, error = %v; want %q", args, rt, err, want)
		}
	}
}

func TestServerConfigPositionalArgs(t *testing.T) {
	fs := flag.NewFlagSet("hikyaku-server", flag.ContinueOnError)
	_, err := parseServerFlags(fs, []string{"-psk=test", "stray", "-transport=tls"})
	if err == nil || !strings.Contains(err.Error(), "unexpected positional arguments") {
		t.Fatalf("got %v, want unexpected positional arguments", err)
	}
}

func TestServerConfigValidation(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"missing PSK", nil, "-psk is required"},
		{"unknown transport", []string{"-psk=test", "-transport=other"}, "unknown transport"},
		{"empty transport", []string{"-psk=test", "-transport="}, "transport cannot be empty"},
		{"TLS without identity", []string{"-psk=test", "-transport=tls"}, "certificate and key"},
		{"invalid WebSocket path", []string{"-psk=test", "-transport=ws", "-ws-path=invalid"}, "invalid WebSocket path"},
		{"non-loopback plaintext", []string{"-psk=test", "-transport=ws"}, "loopback"},
		{"invalid DNS", []string{"-psk=test", "-dns=invalid://dns"}, "-dns invalid://dns"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, rt, err := testServerOptions(t, tc.args...).load(nil)
			if rt != nil || err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("runtime = %v, error = %v; want %q", rt, err, tc.want)
			}
		})
	}
}

func TestServerConfigPrecedence(t *testing.T) {
	cfg, rt, err := testServerOptions(t, "-psk=cli").load(nil)
	if err != nil || cfg.Listen != ":8444" || cfg.Transport != proxy.TransportRaw || cfg.WS.Path != proxy.DefaultWSPath || string(rt.psk) != "cli" {
		t.Fatalf("legacy defaults: config = %+v, error = %v", cfg, err)
	}
	path := filepath.Join(t.TempDir(), "server.yaml")
	writeConfig(t, path, "listen: 127.0.0.1:0\npsk: yaml\ndns: [1.1.1.1]\ntransport: ws\ntls: {auto_cert: true}\nws: {path: /yaml}\n")
	cfg, rt, err = testServerOptions(t, "-config", path).load(nil)
	if err != nil || cfg.Listen != "127.0.0.1:0" || cfg.WS.Path != "/yaml" || string(rt.psk) != "yaml" || !rt.transport.UsesTLS() || !slices.Equal(cfg.DNS, []string{"1.1.1.1"}) {
		t.Fatalf("YAML layer: config = %+v, error = %v", cfg, err)
	}
	opts := testServerOptions(t, "-config", path, "-psk=cli", "-dns=8.8.8.8", "-dns=9.9.9.9", "-ws-path=/cli", "-tls-auto-cert=false")
	cfg, rt, err = opts.load(nil)
	if err != nil || cfg.TLS.AutoCert || rt.transport.UsesTLS() || cfg.WS.Path != "/cli" || string(rt.psk) != "cli" || !slices.Equal(cfg.DNS, []string{"8.8.8.8", "9.9.9.9"}) {
		t.Fatalf("CLI layer: config = %+v, error = %v", cfg, err)
	}
	writeConfig(t, path, "listen: 127.0.0.1:0\npsk: yaml\ntransport: tls\ntls: {cert: absent.pem, key: absent.key}\nws: {path: /yaml}\n")
	cfg, rt, err = testServerOptions(t, "-config", path, "-listen=:8444", "-transport=raw", "-tls-auto-cert=false").load(nil)
	if err != nil || cfg.Listen != ":8444" || rt.transport.Mode() != proxy.TransportRaw {
		t.Fatalf("raw override: config = %+v, error = %v", cfg, err)
	}
}

func TestServerConfigCertificatePaths(t *testing.T) {
	configDir, cliDir := t.TempDir(), t.TempDir()
	t.Chdir(cliDir)
	path := filepath.Join(configDir, "server.yaml")
	yamlPEM := filepath.Join(configDir, "identity.pem")
	yamlPin := testIdentity(t, yamlPEM)
	cliPEM := filepath.Join(cliDir, "identity.pem")
	cliPin := testIdentity(t, cliPEM)
	writeConfig(t, path, "psk: yaml\ntransport: tls\ntls: {cert: identity.pem, key: identity.pem}\n")
	for _, tc := range []struct {
		name, pem, pin string
		args           []string
	}{
		{"YAML relative to config", yamlPEM, yamlPin, nil},
		{"CLI relative to cwd", cliPEM, cliPin, []string{"-tls-cert=identity.pem", "-tls-key=identity.pem"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, rt, err := testServerOptions(t, append([]string{"-config", path}, tc.args...)...).load(nil)
			if err != nil || cfg.TLS.Cert != tc.pem || cfg.TLS.Key != tc.pem || rt.transport.Pin() != tc.pin {
				t.Fatalf("certificate paths = %+v, error = %v; want %q", cfg.TLS, err, tc.pem)
			}
		})
	}
}

func TestServerAutoCertPath(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	for _, env := range []string{"HOME", "XDG_CONFIG_HOME", "AppData", "home"} {
		t.Setenv(env, dir)
	}
	userConfig, err := os.UserConfigDir()
	if err != nil {
		t.Fatal(err)
	}
	writeConfig(t, "server.yaml", "psk: yaml\ntransport: tls\ntls: {auto_cert: true}\n")
	for _, tc := range []struct {
		name, path string
		args       []string
	}{
		{"YAML", filepath.Join(dir, "server.yaml.auto.pem"), []string{"-config", "./server.yaml"}},
		{"flags only", filepath.Join(userConfig, "hikyaku", "server.auto.pem"), []string{"-psk=cli", "-transport=tls", "-tls-auto-cert"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := testServerOptions(t, tc.args...)
			cfg, first, err := opts.load(nil)
			if err != nil || first.transport.CertPath() != tc.path {
				t.Fatalf("AutoCert configuration: err = %v, want path %q (config %+v)", err, tc.path, cfg)
			}
			_, next, err := opts.load(&cfg)
			if err != nil || next.transport.Pin() == "" || next.transport.Pin() != first.transport.Pin() {
				t.Fatalf("AutoCert pin not preserved: %v", err)
			}
		})
	}
}
