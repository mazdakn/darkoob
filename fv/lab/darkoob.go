package lab

import (
	"context"
	"fmt"
)

// DarkoobProcess represents a running darkoob process inside a Node.
type DarkoobProcess struct {
	daemon *Daemon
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

	d, err := n.startDaemon(ctx, daemonConfig{
		label:        fmt.Sprintf("darkoob %q", name),
		configPath:   configPath,
		configBody:   starlarkCfg,
		privateCfg:   true,
		cmd:          []string{darkoobPath, "run", "-c", configPath},
		logPath:      logPath,
		pidPath:      pidPath,
		readyPattern: readyPattern,
		stopSignal:   "INT",
	})
	if err != nil {
		return nil, err
	}

	return &DarkoobProcess{daemon: d}, nil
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

	args := []string{darkoobPath, "echo", "--listen", listenAddr}
	if prefix != "" {
		args = append(args, "--prefix", prefix)
	}

	d, err := n.startDaemon(ctx, daemonConfig{
		label:        fmt.Sprintf("darkoob echo %q", name),
		cmd:          args,
		logPath:      logPath,
		pidPath:      pidPath,
		readyPattern: "darkoob echo started",
		stopSignal:   "INT",
	})
	if err != nil {
		return nil, err
	}

	return &DarkoobProcess{daemon: d}, nil
}

// Stop gracefully stops the darkoob process inside the Node with SIGINT.
func (p *DarkoobProcess) Stop(ctx context.Context) error {
	return p.daemon.Stop(ctx)
}
