//go:build !linux

package tun

import "fmt"

func openTUN(string, int) (tunDevice, string, error) {
	return nil, "", fmt.Errorf("io/tun is only supported on Linux")
}
