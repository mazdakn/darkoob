package lab

import (
	"context"
	"fmt"
	"strconv"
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

// StartDarkoobEcho starts a darkoob UDP echo pipeline inside the Node listening
// on listenAddr with an optional payload prefix, waiting until the listener is active.
func (n *Node) StartDarkoobEcho(ctx context.Context, name, listenAddr, prefix string) (*DarkoobProcess, error) {
	if n.t != nil {
		n.t.Helper()
	}
	if name == "" {
		name = "echo"
	}

	cfg := fmt.Sprintf(
		"srv = io.udp_server(\"srv\", listen = %s)\n"+
			"tx  = transform.echo(\"echo\", prefix = %s)\n"+
			"chain(\"echo\", input = srv, transforms = [tx], output = srv.reply)\n",
		strconv.Quote(listenAddr),
		strconv.Quote(prefix),
	)
	return n.StartDarkoob(ctx, "echo-"+name, cfg, "udp listener active")
}

// Stop gracefully stops the darkoob process inside the Node with SIGINT.
func (p *DarkoobProcess) Stop(ctx context.Context) error {
	return p.daemon.Stop(ctx)
}
