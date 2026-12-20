//go:build linux || darwin || freebsd || openbsd || netbsd || dragonfly

package main

import (
	"os"
	"os/signal"
	"syscall"
)

func notifyReload() (<-chan struct{}, func()) {
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGHUP)

	reloadCh := make(chan struct{}, 1)
	done := make(chan struct{})

	go func() {
		for {
			select {
			case <-done:
				return
			case <-sigCh:
				select {
				case reloadCh <- struct{}{}:
				default:
				}
			}
		}
	}()

	stop := func() {
		signal.Stop(sigCh)
		close(done)
	}
	return reloadCh, stop
}
