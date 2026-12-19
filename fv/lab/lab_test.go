package lab

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
)

func TestCleanupAllActiveLabsRunsEveryLabCleanup(t *testing.T) {
	var cleaned atomic.Int32
	newStubLab := func() *Lab {
		l := &Lab{
			networks: make(map[string]*Network),
			nodes:    make(map[string]*Node),
		}
		l.sigStop = func() { unregisterActiveLab(l) }
		l.onCleanup(func(context.Context) { cleaned.Add(1) })
		registerActiveLab(l)
		return l
	}

	l1 := newStubLab()
	l2 := newStubLab()
	l3 := newStubLab()

	// Unregistering l3 simulates a lab that already finished normally.
	if err := l3.Cleanup(context.Background()); err != nil {
		t.Fatalf("l3.Cleanup: %v", err)
	}
	if cleaned.Load() != 1 {
		t.Fatalf("cleaned after l3 = %d; want 1", cleaned.Load())
	}

	// Shared signal cleanup must clean all remaining active labs (l1 and l2).
	cleanupAllActiveLabs()
	if cleaned.Load() != 3 {
		t.Fatalf("cleaned after cleanupAllActiveLabs = %d; want 3", cleaned.Load())
	}

	// Idempotent subsequent cleanups.
	_ = l1.Cleanup(context.Background())
	_ = l2.Cleanup(context.Background())
	if cleaned.Load() != 3 {
		t.Fatalf("cleaned after redundant cleanups = %d; want 3", cleaned.Load())
	}
}

func TestSanitizeName(t *testing.T) {
	cases := map[string]string{
		"TestFoo/sub:1":  "testfoo-sub-1",
		"wg_0":           "wg-0",
		"../evil;$(id)":  "evil---id-",
		"...---":         "item",
		"":               "item",
		"node.1-primary": "node.1-primary",
	}
	for in, want := range cases {
		if got := sanitizeName(in); got != want {
			t.Errorf("sanitizeName(%q) = %q; want %q", in, got, want)
		}
	}
}

func TestDaemonConfigValidation(t *testing.T) {
	if err := (daemonConfig{}).withDefaults().validate(); err == nil {
		t.Fatal("expected error for empty cmd")
	}
	if err := (daemonConfig{cmd: []string{"true"}}).withDefaults().validate(); err == nil {
		t.Fatal("expected error for missing logPath/pidPath")
	}
	if err := (daemonConfig{
		cmd:        []string{"true"},
		logPath:    "/tmp/a.log",
		pidPath:    "/tmp/a.pid",
		stopSignal: "BADSIG",
	}).withDefaults().validate(); err == nil {
		t.Fatal("expected error for invalid stop signal")
	}
}

func TestDaemonScriptsArgvSafetyAndLifecycle(t *testing.T) {
	runArgs := func(args []string) (string, error) {
		out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}

	dir := t.TempDir()
	logPath := filepath.Join(dir, "d.log")
	pidPath := filepath.Join(dir, "d.pid")
	cfgPath := filepath.Join(dir, "secret.star")
	pwnPath := filepath.Join(dir, "pwned")

	// Pre-seed a stale log with the ready pattern to prove startDaemon clears it first,
	// and pass shell metacharacters in argv to prove they are never interpreted.
	if err := os.WriteFile(logPath, []byte("Engine Started\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}

	trickyArg := "Engine Started $(touch " + pwnPath + ") 'quoted'"
	cfg := (daemonConfig{
		label:        "test-daemon",
		configPath:   cfgPath,
		removeConfig: true,
		cmd:          []string{"sh", "-c", `printf '%s\n' "$1"; exec sleep 30`, "_", trickyArg},
		logPath:      logPath,
		pidPath:      pidPath,
		readyPattern: "engine started",
		readyFold:    true,
		stopSignal:   "TERM",
		pollSleep:    "0.01",
		maxPolls:     50,
		stopPolls:    50,
	}).withDefaults()

	if out, err := runArgs(buildDaemonStartArgs(cfg, true)); err != nil {
		t.Fatalf("daemonStartScript failed: %v (out=%q)", err, out)
	}
	if _, err := os.Stat(pwnPath); !os.IsNotExist(err) {
		t.Fatal("shell metacharacter in argv was executed")
	}
	if _, err := os.Stat(cfgPath); !os.IsNotExist(err) {
		t.Fatal("removeConfig file should be removed after startup")
	}

	// Stop the running daemon gracefully.
	if out, err := runArgs(buildDaemonStopArgs(pidPath, "TERM", 50, "0.01")); err != nil {
		t.Fatalf("daemonStopScript failed: %v (out=%q)", err, out)
	}
	rawPID, err := os.ReadFile(pidPath)
	if err != nil {
		t.Fatalf("read pid file: %v", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(rawPID)))
	if err != nil {
		t.Fatalf("parse pid: %v", err)
	}
	if err := syscall.Kill(pid, 0); err == nil {
		t.Fatalf("daemon pid %d still alive after stop", pid)
	}

	// Timeout failure must remove private config AND terminate the spawned daemon.
	if err := os.WriteFile(cfgPath, []byte("secret2"), 0o600); err != nil {
		t.Fatal(err)
	}
	failCfg := (daemonConfig{
		label:        "timeout-daemon",
		configPath:   cfgPath,
		removeConfig: true,
		cmd:          []string{"sleep", "30"},
		logPath:      logPath,
		pidPath:      pidPath,
		readyPattern: "never-printed",
		pollSleep:    "0.01",
		maxPolls:     3,
	}).withDefaults()

	if _, err := runArgs(buildDaemonStartArgs(failCfg, true)); err == nil {
		t.Fatal("expected timeout error from daemonStartScript")
	}
	if _, err := os.Stat(cfgPath); !os.IsNotExist(err) {
		t.Fatal("removeConfig file must be deleted even when startup fails")
	}

	// Separate readyCmd wait script succeeds once condition passes.
	marker := filepath.Join(dir, "ready.flag")
	waitCfg := (daemonConfig{
		label:     "wait-daemon",
		cmd:       []string{"sh", "-c", `sleep 0.03; : > "$1"; exec sleep 30`, "_", marker},
		logPath:   logPath,
		pidPath:   pidPath,
		readyCmd:  []string{"test", "-f", marker},
		pollSleep: "0.01",
		maxPolls:  50,
	}).withDefaults()

	if out, err := runArgs(buildDaemonStartArgs(waitCfg, false)); err != nil {
		t.Fatalf("start for wait test failed: %v (out=%q)", err, out)
	}
	t.Cleanup(func() {
		_, _ = runArgs(buildDaemonStopArgs(pidPath, "TERM", 50, "0.01"))
	})
	if out, err := runArgs(buildDaemonWaitArgs(waitCfg)); err != nil {
		t.Fatalf("daemonWaitScript failed: %v (out=%q)", err, out)
	}
}
