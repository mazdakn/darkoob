//go:build linux || darwin || freebsd || openbsd

package wireguard

import (
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestUAPIServerTracksAndClosesIdleConnsBeforeDeviceClose(t *testing.T) {
	priv, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	tun, err := New(WithPrivateKey(priv), WithListenPort(0))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = tun.Close() }()

	sockPath := filepath.Join(t.TempDir(), "uapi.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("net.Listen unix: %v", err)
	}

	srv := newUAPIServer(ln, tun.dev)

	// Verify normal UAPI query works.
	status, err := QueryUAPISocket(sockPath)
	if err != nil {
		t.Fatalf("QueryUAPISocket: %v", err)
	}
	if !strings.Contains(status, "private_key=") {
		t.Fatalf("unexpected UAPI output: %q", status)
	}

	// Open an idle client connection that never sends anything.
	idle, err := net.Dial("unix", sockPath)
	if err != nil {
		t.Fatalf("Dial idle: %v", err)
	}
	defer func() { _ = idle.Close() }()

	// Wait briefly for the server to accept and track the idle connection.
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		srv.mu.Lock()
		n := len(srv.conns)
		srv.mu.Unlock()
		if n == 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Close must forcefully close the idle connection and return promptly.
	done := make(chan error, 1)
	go func() {
		done <- srv.Close()
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("uapiServer.Close: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("uapiServer.Close blocked on idle connection")
	}

	// Idempotent second Close.
	if err := srv.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}
