package main

import (
	"errors"
	"flag"
	"log"
	"net"
	"os"

	"github.com/SukkaW/hikyaku/client"
	"github.com/SukkaW/hikyaku/proxy"
)

func warnInsecure(transport *proxy.ClientTransport) {
	if transport.Insecure() {
		log.Print("WARNING: outer TLS certificate verification is disabled (-tls-insecure / tls.insecure: true)")
	}
}

func main() {
	args := os.Args[1:]
	cfg, transport, err := loadClientConfig(args)
	if errors.Is(err, flag.ErrHelp) {
		return
	}
	if err != nil {
		log.Fatal(err)
	}
	warnInsecure(transport)
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		log.Fatal(err)
	}
	c, err := client.New(client.Options{Server: cfg.Server, PSK: []byte(cfg.PSK), Carriers: cfg.Carriers, Transport: transport})
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("SOCKS5 listening on %s", ln.Addr())
	c.Warm()
	if cfg.configPath != "" {
		installReload(args, cfg, c)
	}
	h := &inbound{client: c}
	err = h.serve(ln)
	c.Close()
	log.Fatal(err)
}
