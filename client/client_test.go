package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/SukkaW/hikyaku/internal/testutil"
	"github.com/SukkaW/hikyaku/proxy"
)

const testEndpoint = "127.0.0.1:0" // Only reachable through the injected dialer.

func newTestClient(t *testing.T, opts Options) *Client {
	t.Helper()
	c, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func clientResult(f func() error) <-chan error {
	ch := make(chan error, 1)
	go func() { ch <- f() }()
	return ch
}

func TestClientCloseIdle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		opts := Options{Server: testEndpoint, PSK: []byte("idle"), Carriers: 1,
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				calls.Add(1)
				return nil, errors.New("unexpected dial")
			},
		}
		c := newTestClient(t, opts)
		c.Close()
		c.Close()
		c.Warm()
		if _, err := c.DialTCP(t.Context(), proxy.Addr{Domain: "echo.test", Port: 80}); err == nil {
			t.Error("DialTCP succeeded after Close")
		}
		if _, err := c.OpenUDP(t.Context()); err == nil {
			t.Error("OpenUDP succeeded after Close")
		}
		if err := c.Reload(opts.Server, opts.PSK, opts.Transport); err == nil {
			t.Error("Reload succeeded after Close")
		}
		synctest.Wait()
		if n := calls.Load(); n != 0 {
			t.Errorf("idle/closed client dialed %d times", n)
		}
	})
}

func TestClientCloseWaitsForDial(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		canceled, release := make(chan struct{}), make(chan struct{})
		c := newTestClient(t, Options{Server: testEndpoint, PSK: []byte("wait"), Carriers: 1,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				<-ctx.Done()
				close(canceled)
				<-release // Keep the worker alive after it observes cancellation.
				return nil, ctx.Err()
			},
		})
		c.Warm()
		synctest.Wait()
		closed := clientResult(func() error { c.Close(); return nil })
		synctest.Wait()
		select {
		case <-canceled:
		default:
			t.Error("Close did not cancel the pending carrier dial")
		}
		select {
		case <-closed:
			close(release)
			t.Fatal("Close returned before the dialer exited")
		default:
		}
		close(release)
		poolStep(t, "Close after dialer exit", closed)
	})
}

func TestClientCloseDuringRetries(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		c := newTestClient(t, Options{Server: testEndpoint, PSK: []byte("retry"), Carriers: 1,
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				calls.Add(1)
				return nil, errors.New("carrier unavailable")
			},
		})
		c.Warm()
		waitFor(t, "a retry through the injected dialer", func() bool { return calls.Load() >= 2 })
		synctest.Wait() // The retry has failed and the maintainer is in backoff.
		n, start := calls.Load(), time.Now()
		c.Close()
		if elapsed := time.Since(start); elapsed != 0 {
			t.Errorf("Close waited for the retry timer (%v)", elapsed)
		}
		time.Sleep(time.Minute)
		if got := calls.Load(); got != n {
			t.Errorf("dial count after Close = %d, was %d", got, n)
		}
	})
}

func TestClientCancelPendingOpen(t *testing.T) {
	for _, network := range []string{"tcp", "udp"} {
		t.Run(network, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var calls atomic.Int32
				c := newTestClient(t, Options{Server: testEndpoint, PSK: []byte("cancel"), Carriers: 1,
					DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
						calls.Add(1)
						<-ctx.Done()
						return nil, ctx.Err()
					},
				})
				ctx, cancel := context.WithCancel(t.Context())
				result := clientResult(func() error {
					if network == "udp" {
						_, err := c.OpenUDP(ctx)
						return err
					}
					_, err := c.DialTCP(ctx, proxy.Addr{Domain: "echo.test", Port: 80})
					return err
				})
				synctest.Wait()
				if n := calls.Load(); n != 1 {
					t.Errorf("cold %s open made %d injected dials, want 1", network, n)
				}
				cancel()
				if err := poolStep(t, "canceled open", result); !errors.Is(err, context.Canceled) {
					t.Errorf("open after cancellation: %v, want context.Canceled", err)
				}
			})
		})
	}
}

// Echo on an in-memory carrier. done signals peer-observed shutdown, not just
// that the client has removed a session from its pool.
func clientEchoPipe(t *testing.T, key string, done chan<- struct{}) net.Conn {
	local, remote := net.Pipe()
	go func() {
		defer close(done)
		defer remote.Close()
		pc, err := proxy.ServerHandshake(remote, []byte(key), proxy.NewReplayFilter())
		if err != nil {
			t.Error(err)
			return
		}
		servePoolEcho(t, pc)
	}()
	return local
}

func clientEchoTCP(t *testing.T, c *Client) net.Conn {
	t.Helper()
	s, err := c.DialTCP(t.Context(), proxy.Addr{Domain: "echo.test", Port: 80})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	if err := s.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(s, "ping"); err != nil {
		t.Fatal(err)
	}
	var buf [4]byte
	if _, err := io.ReadFull(s, buf[:]); err != nil || string(buf[:]) != "ping" {
		t.Fatalf("TCP echo = %q, %v", buf, err)
	}
	return s
}

// Keep smux out of synctest bubbles: its global pool reuses channels across tests.
func TestClientDialerAcrossReload(t *testing.T) {
	const next = "127.0.0.2:0"
	type call struct {
		address string
		done    chan struct{}
	}
	calls := make(chan call, 8)
	opts := Options{Server: testEndpoint, PSK: []byte(testEndpoint), Carriers: 2,
		DialContext: func(_ context.Context, network, address string) (net.Conn, error) {
			if network != "tcp" || address != testEndpoint && address != next {
				return nil, fmt.Errorf("unexpected dial: %s %s", network, address)
			}
			done := make(chan struct{})
			calls <- call{address, done}
			return clientEchoPipe(t, address, done), nil
		},
	}
	c := newTestClient(t, opts)
	c.Warm()
	waitFor(t, "warm carrier acknowledgement", func() bool {
		c.pool.mu.Lock()
		defer c.pool.mu.Unlock()
		first := c.pool.carriers[0]
		return first != nil && first.conn.Acked()
	})
	clientEchoTCP(t, c) // Hold the original generation open across reload.
	waitFor(t, "spare carrier before reload", func() bool {
		c.pool.mu.Lock()
		defer c.pool.mu.Unlock()
		return c.pool.carriers[1] != nil
	})
	if err := c.Reload(next, []byte(next), opts.Transport); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "warm, spare, reload and rolling replacement dials", func() bool { return len(calls) >= 4 })
	clientEchoTCP(t, c)
	c.Close()
	for _, want := range []string{testEndpoint, testEndpoint, next, next} {
		got := <-calls
		if got.address != want {
			t.Errorf("dialed %q, want %q", got.address, want)
		}
		select {
		case <-got.done:
		case <-time.After(5 * time.Second):
			t.Errorf("peer %q still has a session after Close", got.address)
		}
	}
}

func TestClientUDPEcho(t *testing.T) {
	const key = "udp-echo"
	echo, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	peer := clientResult(func() error {
		var buf [256]byte
		n, from, err := echo.ReadFromUDP(buf[:])
		if err == nil {
			_, err = echo.WriteToUDP(buf[:n], from)
		}
		return err
	})
	c := newTestClient(t, Options{Server: testutil.StartServer(t, key), PSK: []byte(key), Carriers: 1})
	u, err := c.OpenUDP(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	addr := echo.LocalAddr().(*net.UDPAddr).AddrPort()
	dst := proxy.Addr{IP: addr.Addr().Unmap(), Port: addr.Port()}
	if err := u.WritePacket(dst, []byte("\x00ping\xff")); err != nil {
		t.Fatal(err)
	}
	if err := poolStep(t, "UDP peer echo", peer); err != nil {
		t.Fatal(err)
	}
	reply := clientResult(func() error {
		src, payload, err := u.ReadPacket(make([]byte, proxy.MaxPacket))
		if err == nil && (src != dst || string(payload) != "\x00ping\xff") {
			return fmt.Errorf("UDP echo from %v: %q", src, payload)
		}
		return err
	})
	if err := poolStep(t, "UDP reply", reply); err != nil {
		t.Fatal(err)
	}
}

func TestClientCloseUnblocksUDPRead(t *testing.T) {
	for _, owner := range []string{"association", "client"} {
		t.Run(owner, func(t *testing.T) {
			c := newTestClient(t, Options{Server: testEndpoint, PSK: []byte("blocked"), Carriers: 1,
				DialContext: func(context.Context, string, string) (net.Conn, error) {
					return clientEchoPipe(t, "blocked", make(chan struct{})), nil
				},
			})
			u, err := c.OpenUDP(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			read := clientResult(func() error {
				_, _, err := u.ReadPacket(make([]byte, proxy.MaxPacket))
				return err
			})
			waitFor(t, "ReadPacket to enter its read loop", func() bool {
				if !u.readMu.TryLock() {
					return true
				}
				u.readMu.Unlock()
				return false
			})
			select {
			case err := <-read:
				t.Fatalf("empty association read returned before Close: %v", err)
			default:
			}
			if owner == "association" {
				u.Close()
			} else {
				c.Close()
			}
			if err := poolStep(t, "blocked ReadPacket", read); err == nil {
				t.Fatal("blocked ReadPacket returned no error after Close")
			}
		})
	}
}
