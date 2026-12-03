// Package client opens TCP connections and addressed UDP associations over shared Hikyaku carriers.
package client

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"

	"github.com/SukkaW/hikyaku/proxy"
	"github.com/xtaci/smux"
)

type Options struct {
	Server       string // host:port
	PSK          []byte
	Carriers     int                                                     // <= 0 uses DefaultCarriers
	WarmCarriers int                                                     // 0 uses the build profile; negative warms one; capped at Carriers
	Transport    *proxy.ClientTransport                                  // nil selects raw TCP
	DialContext  func(context.Context, string, string) (net.Conn, error) // nil uses net.Dialer; must honor cancellation
	MuxConfig    *smux.Config                                            // nil uses DefaultMuxConfig
	Logf         func(string, ...any)                                    // nil uses log.Printf
}

type Client struct{ pool *pool }

// New configures a client without starting any carrier dials.
func New(opts Options) (*Client, error) {
	transport, err := clientTransport(opts.Server, opts.PSK, opts.Transport)
	if err != nil {
		return nil, err
	}
	opts.Transport = transport
	if opts.Carriers <= 0 {
		opts.Carriers = DefaultCarriers()
	}
	if opts.WarmCarriers == 0 {
		opts.WarmCarriers = defaultWarmCarriers
	}
	if opts.MuxConfig == nil {
		opts.MuxConfig = DefaultMuxConfig()
	} else {
		cfg := *opts.MuxConfig
		opts.MuxConfig = &cfg
	}
	if err := smux.VerifyConfig(opts.MuxConfig); err != nil {
		return nil, fmt.Errorf("mux config: %w", err)
	}
	if opts.Logf == nil {
		opts.Logf = log.Printf
	}
	if opts.DialContext == nil {
		opts.DialContext = (&net.Dialer{}).DialContext
	}
	return &Client{pool: newClientPool(opts)}, nil
}

func clientTransport(server string, psk []byte, transport *proxy.ClientTransport) (*proxy.ClientTransport, error) {
	host, port, err := net.SplitHostPort(server)
	if err != nil || host == "" || port == "" {
		return nil, errors.New("server requires host:port")
	}
	if len(psk) == 0 {
		return nil, errors.New("PSK must not be empty")
	}
	if transport == nil {
		return proxy.NewClientTransport(proxy.ClientTransportConfig{Mode: proxy.TransportRaw})
	}
	switch transport.Mode() {
	case proxy.TransportRaw, proxy.TransportTLS, proxy.TransportWS:
		return transport, nil
	default:
		return nil, errors.New("uninitialized transport")
	}
}

// Warm starts opening the configured warm carriers in the background.
func (c *Client) Warm() { c.pool.warm() }

// DialTCP opens a stream without waiting for the destination's reply. The returned
// connection also implements CloseWrite() error and Abort(). Cancellation after
// DialTCP returns does not interrupt the connection or its first-flight retries.
func (c *Client) DialTCP(ctx context.Context, dst proxy.Addr) (net.Conn, error) {
	s, err := newReplayStream(ctx, c.pool, dst)
	if err != nil {
		return nil, err
	}
	return s, nil
}

// Reload verifies a replacement carrier before changing the live configuration.
func (c *Client) Reload(server string, psk []byte, transport *proxy.ClientTransport) error {
	transport, err := clientTransport(server, psk, transport)
	if err != nil {
		return err
	}
	return c.pool.reload(server, psk, transport)
}

// Close stops the pool and closes all its streams. It is safe to call repeatedly.
func (c *Client) Close() error { c.pool.close(); return nil }
