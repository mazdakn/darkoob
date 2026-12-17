package lab

import (
	"context"
	"fmt"
	"strings"
)

// DarkoobProcess represents a running darkoob process inside a Node.
type DarkoobProcess struct {
	proc managedProcess
}

func (n *Node) newDarkoobProcess(name, pidPath string) *DarkoobProcess {
	p := &DarkoobProcess{
		proc: n.newManagedProcess(fmt.Sprintf("darkoob %q", name), pidPath, "INT", "0.02"),
	}
	n.onCleanup(func(cleanupCtx context.Context) {
		_ = p.Stop(cleanupCtx)
	})
	return p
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

	darkoobPath, err := n.ensureDarkoob(ctx)
	if err != nil {
		return nil, err
	}

	safeName := sanitizeName(name)
	configPath := fmt.Sprintf("/tmp/darkoob-%s.star", safeName)
	logPath := fmt.Sprintf("/tmp/darkoob-%s.log", safeName)
	pidPath := fmt.Sprintf("/tmp/darkoob-%s.pid", safeName)

	if out, err := n.startDaemon(ctx, daemonSpec{
		configPath:   configPath,
		configBody:   starlarkCfg,
		privateCfg:   true,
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

	darkoobPath, err := n.ensureDarkoob(ctx)
	if err != nil {
		return nil, err
	}

	safeName := sanitizeName(name)
	logPath := fmt.Sprintf("/tmp/darkoob-echo-%s.log", safeName)
	pidPath := fmt.Sprintf("/tmp/darkoob-echo-%s.pid", safeName)

	args := []string{shellQuote(darkoobPath), "echo", "--listen", shellQuote(listenAddr)}
	if prefix != "" {
		args = append(args, "--prefix", shellQuote(prefix))
	}

	if out, err := n.startDaemon(ctx, daemonSpec{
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
	return p.proc.stop(ctx)
}
