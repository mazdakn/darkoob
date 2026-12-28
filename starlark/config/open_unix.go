//go:build unix

package config

import (
	"os"
	"syscall"
)

func openSandboxedFile(root *os.Root, path string) (*os.File, error) {
	return root.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}
