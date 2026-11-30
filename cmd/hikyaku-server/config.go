package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/SukkaW/hikyaku/proxy"
	"go.yaml.in/yaml/v3"
)

type ServerConfig struct {
	Listen    string          `yaml:"listen"`
	PSK       string          `yaml:"psk"`
	DNS       []string        `yaml:"dns"`
	Transport string          `yaml:"transport"`
	TLS       ServerTLSConfig `yaml:"tls"`
	WS        ServerWSConfig  `yaml:"ws"`
}

type ServerTLSConfig struct {
	AutoCert bool   `yaml:"auto_cert"`
	Cert     string `yaml:"cert"`
	Key      string `yaml:"key"`
}

type ServerWSConfig struct {
	Path string `yaml:"path"`
}

func defaultServerConfig() ServerConfig {
	return ServerConfig{Listen: ":8444", Transport: proxy.TransportRaw, WS: ServerWSConfig{Path: proxy.DefaultWSPath}}
}

type serverOptions struct {
	path      string
	overrides ServerConfig
	flags     *flag.FlagSet
}

func parseServerFlags(fs *flag.FlagSet, args []string) (serverOptions, error) {
	o := serverOptions{flags: fs, overrides: defaultServerConfig()}
	cfg := &o.overrides
	fs.StringVar(&o.path, "config", "", "YAML config file")
	fs.StringVar(&cfg.Listen, "listen", cfg.Listen, "carrier listen address")
	fs.StringVar(&cfg.PSK, "psk", "", "pre-shared key, any string")
	fs.Func("dns", "DNS server for destinations, repeatable: an IP, or a udp://, tcp://, tls://, https://, quic://, h3:// or sdns:// address (default: the system resolver)", func(s string) error {
		cfg.DNS = append(cfg.DNS, s)
		return nil
	})
	fs.StringVar(&cfg.Transport, "transport", cfg.Transport, "carrier transport: raw, tls, or ws")
	fs.StringVar(&cfg.TLS.Cert, "tls-cert", "", "TLS certificate chain PEM file")
	fs.StringVar(&cfg.TLS.Key, "tls-key", "", "TLS private key PEM file")
	fs.BoolVar(&cfg.TLS.AutoCert, "tls-auto-cert", false, "use a persistent self-signed TLS certificate")
	fs.StringVar(&cfg.WS.Path, "ws-path", cfg.WS.Path, "WebSocket upgrade path")
	if err := fs.Parse(args); err != nil {
		return serverOptions{}, err
	}
	if fs.NArg() > 0 {
		return serverOptions{}, errors.New("unexpected positional arguments")
	}
	for _, path := range []*string{&o.path, &cfg.TLS.Cert, &cfg.TLS.Key} {
		if *path != "" {
			abs, err := filepath.Abs(*path)
			if err != nil {
				return serverOptions{}, err
			}
			*path = abs
		}
	}
	return o, nil
}

func (o serverOptions) load(previous *ServerConfig) (ServerConfig, *serverRuntime, error) {
	cfg := defaultServerConfig()
	if o.path != "" {
		if err := readServerYAML(o.path, &cfg); err != nil {
			return cfg, nil, fmt.Errorf("config %q: %w", o.path, err)
		}
	}
	o.applyOverrides(&cfg)
	if strings.TrimSpace(cfg.Listen) == "" {
		return cfg, nil, errors.New("listen address must not be empty")
	}
	if cfg.Transport == "" {
		return cfg, nil, errors.New("transport cannot be empty")
	}
	if err := o.validateTransportFlags(cfg.Transport); err != nil {
		return cfg, nil, err
	}
	if previous != nil && (cfg.Listen != previous.Listen || cfg.Transport != previous.Transport) {
		return cfg, nil, errors.New("changing listen or transport requires a restart")
	}
	rt, err := cfg.runtime(o.path)
	return cfg, rt, err
}

func readServerYAML(path string, cfg *ServerConfig) error {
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
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err != nil {
			return err
		}
		return errors.New("expected a single YAML document")
	}
	for _, file := range []*string{&cfg.TLS.Cert, &cfg.TLS.Key} {
		if *file != "" && !filepath.IsAbs(*file) {
			*file = filepath.Join(filepath.Dir(path), *file)
		}
	}
	return nil
}

func (o serverOptions) applyOverrides(cfg *ServerConfig) {
	o.flags.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "listen":
			cfg.Listen = o.overrides.Listen
		case "psk":
			cfg.PSK = o.overrides.PSK
		case "dns":
			cfg.DNS = o.overrides.DNS
		case "transport":
			cfg.Transport = o.overrides.Transport
		case "tls-cert":
			cfg.TLS.Cert = o.overrides.TLS.Cert
		case "tls-key":
			cfg.TLS.Key = o.overrides.TLS.Key
		case "tls-auto-cert":
			cfg.TLS.AutoCert = o.overrides.TLS.AutoCert
		case "ws-path":
			cfg.WS.Path = o.overrides.WS.Path
		}
	})
}

func (o serverOptions) validateTransportFlags(mode string) error {
	var err error
	o.flags.Visit(func(f *flag.Flag) {
		if err != nil {
			return
		}
		switch f.Name {
		case "tls-cert", "tls-key", "tls-auto-cert":
			if mode == proxy.TransportRaw && (f.Name != "tls-auto-cert" || o.overrides.TLS.AutoCert) {
				err = fmt.Errorf("-%s requires -transport=tls or -transport=ws", f.Name)
			}
		case "ws-path":
			if mode == proxy.TransportRaw || mode == proxy.TransportTLS {
				err = errors.New("-ws-path requires -transport=ws")
			}
		}
	})
	return err
}

func (cfg ServerConfig) runtime(configPath string) (*serverRuntime, error) {
	if cfg.PSK == "" {
		return nil, errors.New("-psk is required")
	}
	out := newOutbound()
	if len(cfg.DNS) > 0 {
		r, err := newDNSResolver(cfg.DNS)
		if err != nil {
			return nil, err
		}
		out.dialer.resolve = r.lookup
	}
	tc := proxy.ServerTransportConfig{Mode: cfg.Transport, ListenAddr: cfg.Listen, WSPath: cfg.WS.Path}
	if cfg.Transport != proxy.TransportRaw {
		tc.CertFile, tc.KeyFile, tc.AutoCert = cfg.TLS.Cert, cfg.TLS.Key, cfg.TLS.AutoCert
		if tc.AutoCert && (cfg.Transport == proxy.TransportTLS || cfg.Transport == proxy.TransportWS) {
			if configPath != "" {
				tc.AutoCertPath = configPath + ".auto.pem"
			} else {
				dir, err := os.UserConfigDir()
				if err != nil {
					return nil, fmt.Errorf("AutoCert path: %w", err)
				}
				tc.AutoCertPath = filepath.Join(dir, "hikyaku", "server.auto.pem")
			}
		}
	}
	transport, err := proxy.NewServerTransport(tc)
	if err != nil {
		return nil, fmt.Errorf("transport: %w", err)
	}
	return &serverRuntime{psk: []byte(cfg.PSK), transport: transport, out: out}, nil
}
