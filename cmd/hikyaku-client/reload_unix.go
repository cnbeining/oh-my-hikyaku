//go:build unix

package main

import (
	"errors"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/SukkaW/hikyaku/client"
)

func installReload(args []string, initial ClientConfig, c *client.Client) {
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	go func() {
		for range hup {
			if err := reloadClient(args, initial, c); err != nil {
				log.Printf("SIGHUP: reload failed: %v", err)
			} else {
				log.Print("SIGHUP: client configuration reloaded")
			}
		}
	}()
}

func reloadClient(args []string, initial ClientConfig, c *client.Client) error {
	cfg, transport, err := loadClientConfig(args)
	if err != nil {
		return err
	}
	if cfg.Listen != initial.Listen || cfg.Carriers != initial.Carriers || cfg.Transport != initial.Transport {
		return errors.New("changing listen, carriers or transport requires a restart")
	}
	warnInsecure(transport)
	return c.Reload(cfg.Server, []byte(cfg.PSK), transport)
}
