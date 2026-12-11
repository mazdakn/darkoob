//go:build linux || darwin || freebsd || openbsd

package wireguard

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"time"

	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/ipc"
)

func openUAPIListener(iface string, dev *device.Device) (net.Listener, error) {
	if err := validateUAPIInterface(iface); err != nil {
		return nil, fmt.Errorf("open UAPI socket %q: %w", iface, err)
	}
	fileUAPI, err := ipc.UAPIOpen(iface)
	if err != nil {
		return nil, fmt.Errorf("open UAPI socket %q: %w", iface, err)
	}
	ln, err := ipc.UAPIListen(iface, fileUAPI)
	if err != nil {
		_ = fileUAPI.Close()
		return nil, fmt.Errorf("listen UAPI socket %q: %w", iface, err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go dev.IpcHandle(c)
		}
	}()
	return ln, nil
}

// QueryUAPI connects to the standard WireGuard UAPI Unix socket for iface
// (/var/run/wireguard/<iface>.sock) and returns the raw UAPI `get=1` output.
func QueryUAPI(iface string) (string, error) {
	if iface == "" {
		iface = "wg0"
	}
	if err := validateUAPIInterface(iface); err != nil {
		return "", fmt.Errorf("invalid UAPI interface: %w", err)
	}
	return QueryUAPISocket(fmt.Sprintf("/var/run/wireguard/%s.sock", iface))
}

// QueryUAPISocket connects to the WireGuard UAPI Unix socket at sockPath and
// returns the raw UAPI `get=1` output.
func QueryUAPISocket(sockPath string) (string, error) {
	c, err := net.Dial("unix", sockPath)
	if err != nil {
		return "", fmt.Errorf("dial %s: %w", sockPath, err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))

	if _, err := io.WriteString(c, "get=1\n\n"); err != nil {
		return "", err
	}
	if uc, ok := c.(*net.UnixConn); ok {
		_ = uc.CloseWrite()
	}

	var buf bytes.Buffer
	tmp := make([]byte, 4096)
	for {
		n, readErr := c.Read(tmp)
		if n > 0 {
			buf.Write(tmp[:n])
			if bytes.HasSuffix(buf.Bytes(), []byte("\n\n")) {
				break
			}
		}
		if readErr != nil {
			if readErr == io.EOF {
				break
			}
			return "", readErr
		}
	}
	return buf.String(), nil
}
