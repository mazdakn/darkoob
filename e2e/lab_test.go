package e2e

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
	"time"
)

func TestCleanupAllActiveLabsRunsEveryLabCleanup(t *testing.T) {
	var cleaned atomic.Int32
	newStubLab := func() *Lab {
		l := &Lab{
			networks: make(map[string]*Network),
			nodes:    make(map[string]*Node),
		}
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

func TestDaemonScriptsArgvSafetyAndLifecycle(t *testing.T) {
	runArgs := func(args []string) (string, error) {
		out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}

	dir := t.TempDir()
	logPath := filepath.Join(dir, "d.log")
	pidPath := filepath.Join(dir, "d.pid")
	pwnPath := filepath.Join(dir, "pwned")

	// Pre-seed a stale log with the ready pattern to prove startDaemon clears it first,
	// and pass shell metacharacters in argv to prove they are never interpreted.
	if err := os.WriteFile(logPath, []byte("Engine Started\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	trickyArg := "Engine Started $(touch " + pwnPath + ") 'quoted'"
	startArgs := buildDaemonStartArgs(logPath, pidPath, "Engine Started", 50, "0.01",
		[]string{"sh", "-c", `printf '%s\n' "$1"; exec sleep 30`, "_", trickyArg})
	if out, err := runArgs(startArgs); err != nil {
		t.Fatalf("daemonStartScript failed: %v (out=%q)", err, out)
	}
	if _, err := os.Stat(pwnPath); !os.IsNotExist(err) {
		t.Fatal("shell metacharacter in argv was executed")
	}

	rawPID, err := os.ReadFile(pidPath)
	if err != nil {
		t.Fatalf("read pid file: %v", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(rawPID)))
	if err != nil {
		t.Fatalf("parse pid: %v", err)
	}

	// Stop the running daemon gracefully and verify the stale PID file is removed.
	if out, err := runArgs(buildDaemonStopArgs(pidPath, "TERM", 50, "0.01")); err != nil {
		t.Fatalf("daemonStopScript failed: %v (out=%q)", err, out)
	}
	if _, err := os.Stat(pidPath); !os.IsNotExist(err) {
		t.Fatalf("expected pid file %s to be removed after stop", pidPath)
	}
	if err := syscall.Kill(pid, 0); err == nil {
		t.Fatalf("daemon pid %d still alive after stop", pid)
	}

	// Early crash (zombie child) must fail fast instead of waiting for all polls.
	crashStart := time.Now()
	crashArgs := buildDaemonStartArgs(logPath, pidPath, "never-printed", 200, "0.05",
		[]string{"sh", "-c", "echo boom; exit 1"})
	if out, err := runArgs(crashArgs); err == nil {
		t.Fatal("expected crash error from daemonStartScript")
	} else if !strings.Contains(out, "boom") {
		t.Fatalf("expected crash log output to include boom, got %q", out)
	}
	if elapsed := time.Since(crashStart); elapsed > 2*time.Second {
		t.Fatalf("early crash detection took %v (zombie not detected)", elapsed)
	}

	// Timeout failure must fail and terminate the spawned daemon.
	failArgs := buildDaemonStartArgs(logPath, pidPath, "never-printed", 3, "0.01", []string{"sleep", "30"})
	if _, err := runArgs(failArgs); err == nil {
		t.Fatal("expected timeout error from daemonStartScript")
	}

	// Stopping an already-zombie child must succeed quickly without hitting SIGKILL timeout.
	zombieCmd := exec.Command("sh", "-c", "exit 0")
	if err := zombieCmd.Start(); err != nil {
		t.Fatalf("start zombie child: %v", err)
	}
	defer func() { _ = zombieCmd.Wait() }()
	// Give the child a moment to exit into Z state (still unreaped until Wait).
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if stat, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(zombieCmd.Process.Pid), "stat")); err == nil && strings.Contains(string(stat), ") Z ") {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err := os.WriteFile(pidPath, []byte(strconv.Itoa(zombieCmd.Process.Pid)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stopStart := time.Now()
	if out, err := runArgs(buildDaemonStopArgs(pidPath, "TERM", 200, "0.05")); err != nil {
		t.Fatalf("daemonStopScript on zombie failed: %v (out=%q)", err, out)
	}
	if elapsed := time.Since(stopStart); elapsed > 2*time.Second {
		t.Fatalf("zombie stop took %v (zombie not detected)", elapsed)
	}
	if _, err := os.Stat(pidPath); !os.IsNotExist(err) {
		t.Fatalf("expected pid file %s to be removed after zombie stop", pidPath)
	}
}

func TestResolveDarkoobBinDirFallbackIsUnique(t *testing.T) {
	failCache := func() (string, error) { return "", os.ErrNotExist }
	d1, err := resolveDarkoobBinDir(failCache)
	if err != nil {
		t.Fatalf("resolveDarkoobBinDir #1: %v", err)
	}
	defer func() { _ = os.RemoveAll(d1) }()
	d2, err := resolveDarkoobBinDir(failCache)
	if err != nil {
		t.Fatalf("resolveDarkoobBinDir #2: %v", err)
	}
	defer func() { _ = os.RemoveAll(d2) }()

	if d1 == d2 {
		t.Fatalf("expected unique fallback temp dirs, both returned %q", d1)
	}
	if filepath.Base(d1) == "darkoob-e2e" {
		t.Fatalf("fallback dir %q must not use predictable name", d1)
	}
	info, err := os.Stat(d1)
	if err != nil {
		t.Fatalf("stat %q: %v", d1, err)
	}
	if info.Mode().Perm() != 0o700 {
		t.Fatalf("fallback dir perms = %o; want 700", info.Mode().Perm())
	}
}

func TestLabCreateAfterCleanupReturnsError(t *testing.T) {
	l := &Lab{
		networks: make(map[string]*Network),
		nodes:    make(map[string]*Node),
	}
	if err := l.Cleanup(context.Background()); err != nil {
		t.Fatalf("Cleanup: %v", err)
	}
	if _, err := l.CreateNetwork(context.Background(), "n1", "172.28.10.0/24", "172.28.10.1"); err == nil {
		t.Fatal("expected error from CreateNetwork after Cleanup")
	}
	if _, err := l.CreateNode(context.Background(), "node1"); err == nil {
		t.Fatal("expected error from CreateNode after Cleanup")
	}
	var ran atomic.Bool
	l.onCleanup(func(context.Context) { ran.Store(true) })
	if ran.Load() {
		t.Fatal("onCleanup callback should not have run")
	}
}
