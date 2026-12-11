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

	mu      sync.Mutex
	stopped bool
}

// darkoobDaemonSpec describes a background darkoob process started inside a Node.
type darkoobDaemonSpec struct {
	configPath   string
	configBody   string
	removeConfig bool
	cmdStr       string
	logPath      string
	pidPath      string
	readyPattern string
}

// startDarkoobDaemon launches a darkoob process in the background inside n and
// waits until readyPattern appears in logPath (or returns an error if the
// process exits prematurely or times out).
func (n *Node) startDarkoobDaemon(ctx context.Context, spec darkoobDaemonSpec) (string, error) {
	var script strings.Builder
	if spec.configPath != "" {
		fmt.Fprintf(&script, "umask 077 && cat <<'EOF' > %s\n%s\nEOF\n",
			spec.configPath, strings.TrimRight(spec.configBody, "\n"))
	}
	onReady := "exit 0"
	if spec.removeConfig && spec.configPath != "" {
		onReady = fmt.Sprintf("rm -f %s; exit 0", spec.configPath)
	}
	fmt.Fprintf(&script,
		"%s > %s 2>&1 & echo $! > %s; "+
			"for i in $(seq 1 100); do "+
			"  if grep -q '%s' %s 2>/dev/null; then %s; fi; "+
			"  if ! kill -0 $(cat %s) 2>/dev/null; then cat %s >&2; exit 1; fi; "+
			"  sleep 0.02; "+
			"done; cat %s >&2; exit 1",
		spec.cmdStr, spec.logPath, spec.pidPath,
		spec.readyPattern, spec.logPath, onReady,
		spec.pidPath, spec.logPath,
		spec.logPath,
	)
	return n.Exec(ctx, []string{"sh", "-c", script.String()})
}

func (n *Node) newDarkoobProcess(name, pidPath string) *DarkoobProcess {
	proc := &DarkoobProcess{
		node:    n,
		name:    name,
		pidFile: pidPath,
	}
	n.onCleanup(func(cleanupCtx context.Context) {
		_ = proc.Stop(cleanupCtx)
	})
	return proc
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

	if out, err := n.startDarkoobDaemon(ctx, darkoobDaemonSpec{
		configPath:   configPath,
		configBody:   starlarkCfg,
		cmdStr:       fmt.Sprintf("%s run -c %s", darkoobPath, configPath),
		logPath:      logPath,
		pidPath:      pidPath,
		readyPattern: readyPattern,
	}); err != nil {
		return nil, fmt.Errorf("start darkoob %q on %s: %w (output: %s)", name, n.Name, err, out)
	}

	return n.newDarkoobProcess(name, pidPath), nil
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

	if out, err := n.startDarkoobDaemon(ctx, darkoobDaemonSpec{
		cmdStr:       strings.Join(args, " "),
		logPath:      logPath,
		pidPath:      pidPath,
		readyPattern: "darkoob echo started",
	}); err != nil {
		return nil, fmt.Errorf("start darkoob echo %q on %s: %w (output: %s)", name, n.Name, err, out)
	}

	return n.newDarkoobProcess(name, pidPath), nil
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
