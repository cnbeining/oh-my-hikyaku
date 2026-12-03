package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SukkaW/hikyaku/client"
	"github.com/SukkaW/hikyaku/proxy"
)

func writeClientYAML(t *testing.T, data string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "client.yaml")
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestConfigDefaults(t *testing.T) {
	cfg, transport, err := loadClientConfig([]string{"-server", "localhost:443", "-psk", "key"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Listen != "127.0.0.1:1080" || cfg.Carriers != client.DefaultCarriers() || cfg.WS.Path != proxy.DefaultWSPath || !cfg.WS.EarlyData || transport.Mode() != "raw" {
		t.Fatal("unexpected client defaults")
	}
}

func TestConfigStrictYAML(t *testing.T) {
	for _, bad := range []string{"extra: true", "tls: {sni: test}", "ws: {url: /test}", "---\nlisten: localhost:1081", "---", "carriers: ["} {
		path := writeClientYAML(t, "server: localhost:443\npsk: key\n"+bad+"\n")
		if _, _, err := loadClientConfig([]string{"-config", path}); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestConfigPrecedence(t *testing.T) {
	path := writeClientYAML(t, `server: localhost:443
psk: file-key
listen: localhost:1000
carriers: 8
transport: ws
tls: {server_name: file.example, insecure: true}
ws: {path: /file, host: file.example, early_data: false}
`)
	args := []string{"-config", path, "-psk", "cli-key", "-tls-sni", "cli.example", "-tls-insecure=false", "-carriers", "4", "-ws-path", "/cli"}
	cfg, transport, err := loadClientConfig(args)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server != "localhost:443" || cfg.Listen != "localhost:1000" || cfg.WS.Host != "file.example" || cfg.WS.EarlyData || transport.Mode() != "ws" {
		t.Fatal("YAML settings not applied")
	}
	if cfg.PSK != "cli-key" || transport.ServerName() != "cli.example" || transport.Insecure() || cfg.Carriers != 4 || cfg.WS.Path != "/cli" {
		t.Fatal("explicit flags did not override YAML")
	}
	if cfg, _, err := loadClientConfig(append(args, "-ws-early-data=true")); err != nil || !cfg.WS.EarlyData {
		t.Fatalf("flag did not override YAML: early_data=%t, err=%v", cfg.WS.EarlyData, err)
	}
	if err := os.WriteFile(path, []byte("server: next.example:444\ntransport: ws\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, transport, err = loadClientConfig(args)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server != "next.example:444" || cfg.Listen != "127.0.0.1:1080" || cfg.PSK != "cli-key" || transport.ServerName() != "cli.example" {
		t.Fatal("reread did not use fresh defaults, YAML, and original flags")
	}
}

func TestConfigRawOverride(t *testing.T) {
	path := writeClientYAML(t, "transport: tls\nserver: localhost:443\npsk: key\ntls: {ca: missing.pem, insecure: true}\nws: {path: invalid}\n")
	_, transport, err := loadClientConfig([]string{"-config", path, "-transport", "raw"})
	if err != nil {
		t.Fatal(err)
	}
	if transport.Mode() != "raw" || transport.Insecure() {
		t.Fatal("inactive YAML settings applied to raw transport")
	}
}

func TestConfigRelativeCA(t *testing.T) {
	t.Chdir(t.TempDir())
	path := writeClientYAML(t, "transport: tls\nserver: localhost:443\npsk: key\ntls: {ca: ca.pem}\n")
	yamlCA := filepath.Join(filepath.Dir(path), "ca.pem")
	_, err := proxy.NewServerTransport(proxy.ServerTransportConfig{Mode: "tls", AutoCert: true, AutoCertPath: yamlCA})
	if err != nil {
		t.Fatal(err)
	}
	args := []string{"-config", path}
	if _, _, err := loadClientConfig(args); err != nil {
		t.Fatalf("loading CA relative to YAML: %v", err)
	}
	if err := os.Rename(yamlCA, "ca.pem"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadClientConfig(append(args, "-tls-ca", "ca.pem")); err != nil {
		t.Fatalf("loading explicit CA relative to CWD: %v", err)
	}
}

func TestConfigBlankListen(t *testing.T) {
	const base = "server: localhost:443\npsk: key\n"
	for _, listen := range []string{"", " \t "} {
		path := writeClientYAML(t, base+"listen: '"+listen+"'\n")
		for _, args := range [][]string{
			{"-server=localhost:443", "-psk=key", "-listen=" + listen},
			{"-config", path},
		} {
			if _, _, err := loadClientConfig(args); err == nil || !strings.Contains(err.Error(), "listen address must not be empty") {
				t.Errorf("%v: got %v, want empty listen error", args, err)
			}
		}
	}
}

func TestConfigIncompatibleTransportFlags(t *testing.T) {
	path := writeClientYAML(t, "server: localhost:443\npsk: key\ntransport: tls\n")
	for _, tc := range []struct {
		args []string
		flag string
	}{
		{nil, "-tls-sni=example.com"},
		{nil, "-tls-verify-name="},
		{nil, "-tls-ca=ca.pem"},
		{nil, "-tls-pin=pin"},
		{nil, "-tls-insecure=false"},
		{nil, "-ws-path=" + proxy.DefaultWSPath},
		{nil, "-ws-host="},
		{nil, "-ws-early-data=false"},
		{[]string{"-config", path}, "-ws-path=/custom"},
		{[]string{"-config", path, "-transport=raw"}, "-tls-sni=example.com"},
	} {
		args := append([]string{"-server=localhost:443", "-psk=key"}, tc.args...)
		args = append(args, tc.flag)
		want := strings.SplitN(tc.flag, "=", 2)[0] + " requires -transport="
		if _, _, err := loadClientConfig(args); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%v: got %v, want %q", args, err, want)
		}
	}
}

func TestConfigValidation(t *testing.T) {
	args := []string{"-server", "localhost:443", "-psk", "key"}
	for _, extra := range [][]string{{"-server", "localhost"}, {"-server", ":443"}, {"-psk="}, {"-carriers", "0"}, {"-transport", "other"}} {
		if _, _, err := loadClientConfig(append(args, extra...)); err == nil {
			t.Errorf("accepted %v", extra)
		}
	}
	for _, flag := range []string{"-tls-verify-name", "-tls-ca", "-tls-pin"} {
		extra := []string{"-transport", "tls", "-tls-insecure", flag, "test"}
		if _, _, err := loadClientConfig(append(args, extra...)); err == nil || !strings.Contains(err.Error(), "mutually exclusive") {
			t.Errorf("-tls-insecure with %s: got %v", flag, err)
		}
	}
}
