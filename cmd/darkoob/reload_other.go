//go:build !linux && !darwin && !freebsd && !openbsd && !netbsd && !dragonfly

package main

func notifyReload() (<-chan struct{}, func()) {
	return nil, func() {}
}
