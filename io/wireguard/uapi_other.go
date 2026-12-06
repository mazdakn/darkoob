//go:build !linux && !darwin && !freebsd && !openbsd

package wireguard

import (
	"fmt"
	"net"

	"golang.zx2c4.com/wireguard/device"
)

func openUAPIListener(string, *device.Device) (net.Listener, error) {
	return nil, fmt.Errorf("wireguard UAPI socket is not supported on this platform")
}

// QueryUAPI connects to the WireGuard UAPI socket for iface.
func QueryUAPI(string) (string, error) {
	return "", fmt.Errorf("wireguard UAPI socket is not supported on this platform")
}

// QueryUAPISocket connects to the WireGuard UAPI socket at sockPath.
func QueryUAPISocket(string) (string, error) {
	return "", fmt.Errorf("wireguard UAPI socket is not supported on this platform")
}
