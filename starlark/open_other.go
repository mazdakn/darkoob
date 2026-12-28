//go:build !unix

package starlark

import "os"

func openScriptFile(path string) (*os.File, error) {
	return os.Open(path)
}

func openRootScriptFile(root *os.Root, path string) (*os.File, error) {
	return root.Open(path)
}
