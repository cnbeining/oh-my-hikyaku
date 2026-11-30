//go:build unix

package main

import (
	"os"
	"os/signal"
	"syscall"
)

func installReload(reload func()) {
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	go func() {
		for range hup {
			reload()
		}
	}()
}
