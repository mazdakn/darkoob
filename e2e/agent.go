package e2e

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
)

var (
	darkoobBuildOnce sync.Once
	darkoobBuildPath string
	darkoobBuildErr  error
)

func resolveDarkoobBinDir(userCacheDir func() (string, error)) (string, error) {
	if baseDir, err := userCacheDir(); err == nil && baseDir != "" {
		binDir := filepath.Join(baseDir, "darkoob-e2e")
		if err := os.MkdirAll(binDir, 0o700); err != nil {
			return "", fmt.Errorf("create darkoob binary dir: %w", err)
		}
		return binDir, nil
	}
	binDir, err := os.MkdirTemp("", "darkoob-e2e-*")
	if err != nil {
		return "", fmt.Errorf("create temp darkoob binary dir: %w", err)
	}
	return binDir, nil
}

// buildDarkoobBinary compiles the static pure-Go darkoob binary once per test
// process into a private user-cache directory (or a unique 0o700 temp dir if
// UserCacheDir is unavailable) via atomic rename so repeated runs do not
// accumulate orphaned temp binaries or use a predictable path in shared /tmp.
func buildDarkoobBinary() (string, error) {
	darkoobBuildOnce.Do(func() {
		_, thisFile, _, _ := runtime.Caller(0)
		repoRoot := filepath.Clean(filepath.Join(filepath.Dir(thisFile), ".."))

		binDir, err := resolveDarkoobBinDir(os.UserCacheDir)
		if err != nil {
			darkoobBuildErr = err
			return
		}

		tmpFile, err := os.CreateTemp(binDir, "darkoob-*")
		if err != nil {
			darkoobBuildErr = fmt.Errorf("create temp darkoob binary: %w", err)
			return
		}
		tmpPath := tmpFile.Name()
		_ = tmpFile.Close()

		cmd := exec.Command("go", "build", "-o", tmpPath, "./cmd/darkoob")
		cmd.Dir = repoRoot
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux")
		if out, err := cmd.CombinedOutput(); err != nil {
			_ = os.Remove(tmpPath)
			darkoobBuildErr = fmt.Errorf("compile darkoob: %w (%s)", err, strings.TrimSpace(string(out)))
			return
		}

		destPath := filepath.Join(binDir, "darkoob")
		if err := os.Rename(tmpPath, destPath); err != nil {
			_ = os.Remove(tmpPath)
			darkoobBuildErr = fmt.Errorf("install darkoob binary: %w", err)
			return
		}
		darkoobBuildPath = destPath
	})
	return darkoobBuildPath, darkoobBuildErr
}
