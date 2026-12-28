//go:build !unix

package starlark

import "os"

func openScriptFile(path string) (*os.File, error) {
	return os.Open(path)
}
