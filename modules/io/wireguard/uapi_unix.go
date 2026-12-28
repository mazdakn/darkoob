//go:build linux || darwin || freebsd || openbsd

package wireguard

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"syscall"
	"time"

	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/ipc"

	"github.com/mazdakn/darkoob/internal/netutil"
)

const (
	maxUAPIConns         = 32
	uapiConnDeadline     = 10 * time.Second
	maxUAPIResponseBytes = 4 << 20
	minUAPIAcceptBackoff = 5 * time.Millisecond
	maxUAPIAcceptBackoff = 500 * time.Millisecond
)

type uapiServer struct {
	ln  net.Listener
	dev *device.Device

	mu     sync.Mutex
	closed bool
	done   chan struct{}
	conns  map[net.Conn]struct{}
	wg     sync.WaitGroup
}

func newUAPIServer(ln net.Listener, dev *device.Device) *uapiServer {
	s := &uapiServer{
		ln:    ln,
		dev:   dev,
		done:  make(chan struct{}),
		conns: make(map[net.Conn]struct{}),
	}
	s.wg.Go(s.acceptLoop)
	return s
}

func isTransientUAPIAcceptErr(err error) bool {
	return errors.Is(err, syscall.EMFILE) ||
		errors.Is(err, syscall.ENFILE) ||
		errors.Is(err, syscall.ECONNABORTED) ||
		errors.Is(err, syscall.ECONNRESET)
}

func (s *uapiServer) acceptLoop() {
	var backoff time.Duration
	for {
		c, err := s.ln.Accept()
		if err != nil {
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			if closed || errors.Is(err, net.ErrClosed) {
				return
			}
			if isTransientUAPIAcceptErr(err) {
				if backoff == 0 {
					backoff = minUAPIAcceptBackoff
				} else {
					backoff = min(backoff*2, maxUAPIAcceptBackoff)
				}
				timer := time.NewTimer(backoff)
				select {
				case <-s.done:
					timer.Stop()
					return
				case <-timer.C:
				}
				continue
			}
			return
		}
		backoff = 0
		s.mu.Lock()
		if s.closed || len(s.conns) >= maxUAPIConns {
			s.mu.Unlock()
			_ = c.Close()
			continue
		}
		s.conns[c] = struct{}{}
		s.wg.Go(func() {
			defer func() {
				s.mu.Lock()
				delete(s.conns, c)
				s.mu.Unlock()
				_ = c.Close()
			}()
			_ = c.SetDeadline(time.Now().Add(uapiConnDeadline))
			s.dev.IpcHandle(c)
		})
		s.mu.Unlock()
	}
}

func (s *uapiServer) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	close(s.done)
	active := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		active = append(active, c)
	}
	s.mu.Unlock()

	err := s.ln.Close()
	for _, c := range active {
		_ = c.Close()
	}
	s.wg.Wait()
	return err
}

func openUAPIListener(iface string, dev *device.Device) (io.Closer, error) {
	if err := netutil.ValidateIfaceName(iface); err != nil {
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
	return newUAPIServer(ln, dev), nil
}

// QueryUAPI connects to the standard WireGuard UAPI Unix socket for iface
// (/var/run/wireguard/<iface>.sock) and returns the raw UAPI `get=1` output.
func QueryUAPI(iface string) (string, error) {
	if iface == "" {
		iface = "wg0"
	}
	if err := netutil.ValidateIfaceName(iface); err != nil {
		return "", fmt.Errorf("invalid UAPI interface: %w", err)
	}
	return QueryUAPISocket(fmt.Sprintf("/var/run/wireguard/%s.sock", iface))
}

// QueryUAPISocket connects to the WireGuard UAPI Unix socket at sockPath and
// returns the raw UAPI `get=1` output.
func QueryUAPISocket(sockPath string) (string, error) {
	c, err := net.DialTimeout("unix", sockPath, 5*time.Second)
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
			if buf.Len()+n > maxUAPIResponseBytes {
				return "", fmt.Errorf("UAPI response exceeds maximum size (%d bytes)", maxUAPIResponseBytes)
			}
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
