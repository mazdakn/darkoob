//go:build !linux

package afpacket

import "fmt"

func openSocket(_ string) (packetSource, error) {
	return nil, fmt.Errorf("afpacket is only supported on linux")
}
