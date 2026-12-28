//go:build unix

package pcap

import (
	"path/filepath"
	"syscall"
	"testing"
)

func TestWriterRejectsFIFOWithoutBlocking(t *testing.T) {
	fifoPath := filepath.Join(t.TempDir(), "pipe.pcap")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("Mkfifo: %v", err)
	}
	if _, err := New(Config{Path: fifoPath}); err == nil {
		t.Fatal("expected New on FIFO to fail without blocking")
	}
}
