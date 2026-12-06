package lab

import (
	"context"
	"fmt"
	"strings"
	"sync"
)

// DarkoobProcess represents a running darkoob process inside a Node.
type DarkoobProcess struct {
	node    *Node
	name    string
	pidFile string
	logFile string

	mu      sync.Mutex
	stopped bool
}

// StartDarkoob writes a Starlark pipeline config inside the Node, starts
// `darkoob run`, and waits until readyPattern (defaults to "darkoob started")
// appears in the process log.
func (n *Node) StartDarkoob(ctx context.Context, name, starlarkCfg, readyPattern string) (*DarkoobProcess, error) {
	if n.t != nil {
		n.t.Helper()
	}
	if name == "" {
		name = "darkoob"
	}
	if readyPattern == "" {
		readyPattern = "darkoob started"
	}

	darkoobPath, err := n.EnsureDarkoob(ctx)
	if err != nil {
		return nil, err
	}

	safeName := sanitizeName(name)
	configPath := fmt.Sprintf("/tmp/darkoob-%s.star", safeName)
	logPath := fmt.Sprintf("/tmp/darkoob-%s.log", safeName)
	pidPath := fmt.Sprintf("/tmp/darkoob-%s.pid", safeName)

	cmdStr := fmt.Sprintf("%s run -c %s", darkoobPath, configPath)
	startScript := fmt.Sprintf(
		"umask 077 && cat <<'EOF' > %s\n%s\nEOF\n"+
			"%s > %s 2>&1 & echo $! > %s; "+
			"for i in $(seq 1 100); do "+
			"  if grep -q '%s' %s 2>/dev/null; then exit 0; fi; "+
			"  if ! kill -0 $(cat %s) 2>/dev/null; then cat %s >&2; exit 1; fi; "+
			"  sleep 0.02; "+
			"done; cat %s >&2; exit 1",
		configPath, strings.TrimRight(starlarkCfg, "\n"),
		cmdStr, logPath, pidPath,
		readyPattern, logPath,
		pidPath, logPath,
		logPath,
	)

	if out, err := n.Exec(ctx, []string{"sh", "-c", startScript}); err != nil {
		return nil, fmt.Errorf("start darkoob %q on %s: %w (output: %s)", name, n.Name, err, out)
	}

	proc := &DarkoobProcess{
		node:    n,
		name:    name,
		pidFile: pidPath,
		logFile: logPath,
	}
	n.onCleanup(func(cleanupCtx context.Context) {
		_ = proc.Stop(cleanupCtx)
	})
	return proc, nil
}

// StartDarkoobEcho starts `darkoob echo` inside the Node listening on listenAddr
// with an optional payload prefix, waiting until the echo server is ready.
func (n *Node) StartDarkoobEcho(ctx context.Context, name, listenAddr, prefix string) (*DarkoobProcess, error) {
	if n.t != nil {
		n.t.Helper()
	}
	if name == "" {
		name = "echo"
	}

	darkoobPath, err := n.EnsureDarkoob(ctx)
	if err != nil {
		return nil, err
	}

	safeName := sanitizeName(name)
	logPath := fmt.Sprintf("/tmp/darkoob-echo-%s.log", safeName)
	pidPath := fmt.Sprintf("/tmp/darkoob-echo-%s.pid", safeName)

	args := []string{darkoobPath, "echo", "--listen", listenAddr}
	if prefix != "" {
		args = append(args, "--prefix", fmt.Sprintf("'%s'", prefix))
	}
	cmdStr := strings.Join(args, " ")

	startScript := fmt.Sprintf(
		"%s > %s 2>&1 & echo $! > %s; "+
			"for i in $(seq 1 100); do "+
			"  if grep -q 'darkoob echo started' %s 2>/dev/null; then exit 0; fi; "+
			"  if ! kill -0 $(cat %s) 2>/dev/null; then cat %s >&2; exit 1; fi; "+
			"  sleep 0.02; "+
			"done; cat %s >&2; exit 1",
		cmdStr, logPath, pidPath,
		logPath,
		pidPath, logPath,
		logPath,
	)

	if out, err := n.Exec(ctx, []string{"sh", "-c", startScript}); err != nil {
		return nil, fmt.Errorf("start darkoob echo %q on %s: %w (output: %s)", name, n.Name, err, out)
	}

	proc := &DarkoobProcess{
		node:    n,
		name:    name,
		pidFile: pidPath,
		logFile: logPath,
	}
	n.onCleanup(func(cleanupCtx context.Context) {
		_ = proc.Stop(cleanupCtx)
	})
	return proc, nil
}

// Stop gracefully stops the darkoob process inside the Node with SIGINT.
func (p *DarkoobProcess) Stop(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.stopped {
		return nil
	}
	if err := p.node.stopPIDFile(ctx, p.pidFile, "INT", 50, "0.02"); err != nil {
		return fmt.Errorf("stop darkoob %q on %s: %w", p.name, p.node.Name, err)
	}
	p.stopped = true
	return nil
}

// Log returns the captured stdout/stderr log of the darkoob process.
func (p *DarkoobProcess) Log(ctx context.Context) (string, error) {
	return p.node.Exec(ctx, []string{"sh", "-c", fmt.Sprintf("cat %s 2>/dev/null || true", p.logFile)})
}
