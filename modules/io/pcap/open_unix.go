//go:build unix

package pcap

import (
	"fmt"
	"os"
	"syscall"
)

// openOutputFile opens path for PCAP output without following symlinks and
// tightens regular-file permissions to 0o600 even if the file already existed.
func openOutputFile(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if info.Mode().IsRegular() && info.Mode().Perm() != 0o600 {
		if err := f.Chmod(0o600); err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("chmod %q: %w", path, err)
		}
	}
	return f, nil
}
