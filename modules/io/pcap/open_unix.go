//go:build unix

package pcap

import (
	"os"
	"syscall"
)

// openInputFile opens path for PCAP input without following symlinks or
// blocking on FIFOs, rejecting directories and named pipes.
func openInputFile(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	return validateInputFile(f, path)
}

// openOutputFile opens path for PCAP output without following symlinks or
// blocking on FIFOs, and tightens regular-file permissions to 0o600 even if
// the file already existed.
func openOutputFile(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600)
	if err != nil {
		return nil, err
	}
	return validateOutputFile(f, path)
}
