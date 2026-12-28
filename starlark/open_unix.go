//go:build unix

package starlark

import (
	"os"
	"syscall"
)

func openScriptFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}
