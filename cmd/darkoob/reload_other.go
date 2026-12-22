//go:build !linux && !darwin && !freebsd && !openbsd && !netbsd && !dragonfly

package main

import "os"

func notifyReload() (<-chan os.Signal, func()) {
	return nil, func() {}
}
