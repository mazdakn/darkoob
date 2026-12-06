package lab

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
)

type agentBuilder struct {
	name      string
	moduleRel string // path relative to the fv module root (e.g. "." or "..")
	pkgPath   string // Go package path relative to moduleRel (e.g. "./cmd/darkoob")

	once sync.Once
	path string
	err  error
}

var (
	darkoobBinary = &agentBuilder{name: "darkoob", moduleRel: "..", pkgPath: "./cmd/darkoob"}
	wgAgent       = &agentBuilder{name: "wg-agent", moduleRel: ".", pkgPath: "./cmd/wgagent"}
)

// build compiles the static pure-Go binary once per test process into a
// deterministic path in os.TempDir() via atomic rename so repeated runs do not
// accumulate orphaned temp binaries.
func (b *agentBuilder) build() (string, error) {
	b.once.Do(func() {
		_, thisFile, _, _ := runtime.Caller(0)
		fvRoot := filepath.Clean(filepath.Join(filepath.Dir(thisFile), "..", ".."))
		buildDir := filepath.Clean(filepath.Join(fvRoot, b.moduleRel))

		tmpFile, err := os.CreateTemp("", "darkoob-fv-"+b.name+"-*")
		if err != nil {
			b.err = fmt.Errorf("create temp %s binary: %w", b.name, err)
			return
		}
		tmpPath := tmpFile.Name()
		_ = tmpFile.Close()

		cmd := exec.Command("go", "build", "-o", tmpPath, b.pkgPath)
		cmd.Dir = buildDir
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux")
		if out, err := cmd.CombinedOutput(); err != nil {
			_ = os.Remove(tmpPath)
			b.err = fmt.Errorf("compile %s: %w (%s)", b.name, err, strings.TrimSpace(string(out)))
			return
		}

		destPath := filepath.Join(os.TempDir(), "darkoob-fv-"+b.name)
		if err := os.Rename(tmpPath, destPath); err != nil {
			_ = os.Remove(tmpPath)
			b.err = fmt.Errorf("install %s binary: %w", b.name, err)
			return
		}
		b.path = destPath
	})
	return b.path, b.err
}
