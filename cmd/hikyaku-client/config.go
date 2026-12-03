package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"

	"github.com/SukkaW/hikyaku/client"
	"github.com/SukkaW/hikyaku/proxy"
	"go.yaml.in/yaml/v3"
)

type ClientConfig struct {
	Listen    string          `yaml:"listen"`
	Server    string          `yaml:"server"`
	PSK       string          `yaml:"psk"`
	Carriers  int             `yaml:"carriers"`
	Transport string          `yaml:"transport"`
	TLS       ClientTLSConfig `yaml:"tls"`
	WS        ClientWSConfig  `yaml:"ws"`

	configPath string
}

type ClientTLSConfig struct {
	ServerName string `yaml:"server_name"`
	VerifyName string `yaml:"verify_name"`
	CA         string `yaml:"ca"`
	Pin        string `yaml:"pin"`
	Insecure   bool   `yaml:"insecure"`
}

type ClientWSConfig struct {
	Path      string `yaml:"path"`
	Host      string `yaml:"host"`
	EarlyData bool   `yaml:"early_data"`
}

func clientFlags(cfg *ClientConfig) *flag.FlagSet {
	fs := flag.NewFlagSet("hikyaku-client", flag.ContinueOnError)
	fs.StringVar(&cfg.configPath, "config", "", "YAML configuration file")
	fs.StringVar(&cfg.Listen, "listen", "127.0.0.1:1080", "SOCKS5 listen address")
	fs.StringVar(&cfg.Server, "server", "", "server address (host:port)")
	fs.StringVar(&cfg.PSK, "psk", "", "pre-shared key, any string")
	fs.IntVar(&cfg.Carriers, "carriers", client.DefaultCarriers(), "maximum number of carriers")
	fs.StringVar(&cfg.Transport, "transport", proxy.TransportRaw, "carrier transport (raw, tls, ws)")
	fs.StringVar(&cfg.TLS.ServerName, "tls-sni", "", "outer TLS SNI hostname")
	fs.StringVar(&cfg.TLS.VerifyName, "tls-verify-name", "", "outer TLS certificate verification name")
	fs.StringVar(&cfg.TLS.CA, "tls-ca", "", "outer TLS CA certificate file")
	fs.StringVar(&cfg.TLS.Pin, "tls-pin", "", "outer TLS certificate SPKI pin")
	fs.BoolVar(&cfg.TLS.Insecure, "tls-insecure", false, "disable outer TLS certificate verification")
	fs.StringVar(&cfg.WS.Path, "ws-path", proxy.DefaultWSPath, "WebSocket request path")
	fs.StringVar(&cfg.WS.Host, "ws-host", "", "WebSocket Host header override")
	fs.BoolVar(&cfg.WS.EarlyData, "ws-early-data", true, "send the first flight in the WebSocket upgrade")
	return fs
}

func readClientYAML(path string, cfg *ClientConfig) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	dec := yaml.NewDecoder(f)
	dec.KnownFields(true)
	if err := dec.Decode(cfg); err != nil {
		return err
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); err != io.EOF {
		if err != nil {
			return err
		}
		return errors.New("expected one YAML document")
	}
	if cfg.TLS.CA != "" && !filepath.IsAbs(cfg.TLS.CA) {
		cfg.TLS.CA = filepath.Join(filepath.Dir(path), cfg.TLS.CA)
	}
	return nil
}

func loadClientConfig(args []string) (ClientConfig, *proxy.ClientTransport, error) {
	var cli, cfg ClientConfig
	fs := clientFlags(&cli)
	if err := fs.Parse(args); err != nil {
		return cfg, nil, err
	}
	if fs.NArg() != 0 {
		return cfg, nil, errors.New("unexpected positional arguments")
	}
	if cli.configPath == "" {
		cfg = cli
	} else {
		merged := clientFlags(&cfg)
		if err := readClientYAML(cli.configPath, &cfg); err != nil {
			return cfg, nil, fmt.Errorf("config %s: %w", cli.configPath, err)
		}
		var mergeErr error
		fs.Visit(func(f *flag.Flag) {
			if mergeErr == nil {
				mergeErr = merged.Set(f.Name, f.Value.String())
			}
		})
		if mergeErr != nil {
			return cfg, nil, mergeErr
		}
		if cfg.Transport == proxy.TransportRaw {
			// Discard inactive YAML settings, not explicit flags.
			cfg.TLS, cfg.WS = cli.TLS, cli.WS
		}
	}
	var flagErr error
	fs.Visit(func(f *flag.Flag) {
		if flagErr != nil {
			return
		}
		switch {
		case cfg.Transport == proxy.TransportRaw && strings.HasPrefix(f.Name, "tls-"):
			flagErr = fmt.Errorf("-%s requires -transport=tls or -transport=ws", f.Name)
		case (cfg.Transport == proxy.TransportRaw || cfg.Transport == proxy.TransportTLS) && strings.HasPrefix(f.Name, "ws-"):
			flagErr = fmt.Errorf("-%s requires -transport=ws", f.Name)
		}
	})
	if flagErr != nil {
		return cfg, nil, flagErr
	}
	transport, err := cfg.clientTransport()
	return cfg, transport, err
}

func (cfg ClientConfig) clientTransport() (*proxy.ClientTransport, error) {
	if strings.TrimSpace(cfg.Listen) == "" {
		return nil, errors.New("listen address must not be empty")
	}
	host, port, err := net.SplitHostPort(cfg.Server)
	if err != nil || host == "" || port == "" {
		return nil, errors.New("-server requires host:port")
	}
	if cfg.PSK == "" {
		return nil, errors.New("-psk is required")
	}
	if cfg.Carriers < 1 {
		return nil, errors.New("-carriers must be at least 1")
	}
	if cfg.Transport == "" {
		return nil, errors.New("transport cannot be empty")
	}
	return proxy.NewClientTransport(proxy.ClientTransportConfig{
		Mode: cfg.Transport, ServerAddr: cfg.Server,
		ServerName: cfg.TLS.ServerName, VerifyName: cfg.TLS.VerifyName,
		CAFile: cfg.TLS.CA, Pin: cfg.TLS.Pin, Insecure: cfg.TLS.Insecure,
		WSPath: cfg.WS.Path, WSHost: cfg.WS.Host, DisableWSEarlyData: !cfg.WS.EarlyData,
	})
}
