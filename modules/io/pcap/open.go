package pcap

import (
	"fmt"
	"os"
)

func validateInputFile(f *os.File, path string) (*os.File, error) {
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if info.IsDir() {
		_ = f.Close()
		return nil, fmt.Errorf("%q is a directory", path)
	}
	if info.Mode()&os.ModeNamedPipe != 0 {
		_ = f.Close()
		return nil, fmt.Errorf("refusing to open FIFO %q", path)
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("%q is not a regular file", path)
	}
	return f, nil
}

func validateOutputFile(f *os.File, path string) (*os.File, error) {
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if info.Mode()&os.ModeNamedPipe != 0 {
		_ = f.Close()
		return nil, fmt.Errorf("refusing to open FIFO %q", path)
	}
	if !info.Mode().IsRegular() && path != os.DevNull {
		_ = f.Close()
		return nil, fmt.Errorf("%q is not a regular file", path)
	}
	if info.Mode().IsRegular() && info.Mode().Perm() != 0o600 {
		if err := f.Chmod(0o600); err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("chmod %q: %w", path, err)
		}
	}
	return f, nil
}
