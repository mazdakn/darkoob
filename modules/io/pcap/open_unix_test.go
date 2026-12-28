//go:build unix

package pcap

import (
	"os"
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

func TestReaderRejectsFIFOAndSymlinkWithoutBlocking(t *testing.T) {
	dir := t.TempDir()

	fifoPath := filepath.Join(dir, "in.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("Mkfifo: %v", err)
	}
	if _, err := NewReader(ReaderConfig{Path: fifoPath}); err == nil {
		t.Fatal("expected NewReader on FIFO to fail without blocking")
	}

	realPath := filepath.Join(dir, "real.pcap")
	w, err := New(Config{Path: realPath})
	if err != nil {
		t.Fatalf("New Writer: %v", err)
	}
	_ = w.Close()

	linkPath := filepath.Join(dir, "link.pcap")
	if err := os.Symlink(realPath, linkPath); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	if _, err := NewReader(ReaderConfig{Path: linkPath}); err == nil {
		t.Fatal("expected NewReader on symlink to fail")
	}
}
