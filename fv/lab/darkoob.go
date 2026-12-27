package lab

import (
	"context"
	"fmt"
	"strconv"
)

// StartDarkoob writes a Starlark pipeline config inside the Node, starts
// `darkoob run`, and waits until readyPattern (defaults to "darkoob started")
// appears in the process log.
func (n *Node) StartDarkoob(ctx context.Context, name, starlarkCfg, readyPattern string) (*Daemon, error) {
	if name == "" {
		name = "darkoob"
	}
	if readyPattern == "" {
		readyPattern = "darkoob started"
	}
	return n.startDarkoob(ctx, name, fmt.Sprintf("darkoob %q", name), starlarkCfg, readyPattern, false)
}

func (n *Node) startDarkoob(ctx context.Context, name, label, starlarkCfg, readyPattern string, removeConfig bool) (*Daemon, error) {
	darkoobPath, err := n.ensureDarkoob(ctx)
	if err != nil {
		return nil, err
	}

	safeName := sanitizeName(name)
	configPath := fmt.Sprintf("/tmp/darkoob-%s.star", safeName)
	logPath := fmt.Sprintf("/tmp/darkoob-%s.log", safeName)
	pidPath := fmt.Sprintf("/tmp/darkoob-%s.pid", safeName)

	return n.startDaemon(ctx, daemonConfig{
		label:        label,
		configPath:   configPath,
		configBody:   starlarkCfg,
		removeConfig: removeConfig,
		cmd:          []string{darkoobPath, "run", "-c", configPath},
		logPath:      logPath,
		pidPath:      pidPath,
		readyPattern: readyPattern,
		stopSignal:   "INT",
	})
}

// RunDarkoob writes a Starlark pipeline config inside the Node and runs
// `darkoob run` synchronously to completion (e.g. offline pcap replay).
func (n *Node) RunDarkoob(ctx context.Context, name, starlarkCfg string) (string, error) {
	if name == "" {
		name = "run"
	}
	darkoobPath, err := n.ensureDarkoob(ctx)
	if err != nil {
		return "", err
	}
	configPath := fmt.Sprintf("/tmp/darkoob-%s.star", sanitizeName(name))
	if err := n.Container.CopyToContainer(ctx, []byte(starlarkCfg), configPath, 0o600); err != nil {
		return "", fmt.Errorf("copy config %s on %s: %w", configPath, n.Name, err)
	}
	return n.Exec(ctx, []string{darkoobPath, "run", "-c", configPath})
}

// StartDarkoobEcho starts a darkoob UDP or TCP echo pipeline inside the Node
// listening on listenAddr with an optional payload prefix, waiting until the
// listener is active.
func (n *Node) StartDarkoobEcho(ctx context.Context, proto, name, listenAddr, prefix string) (*Daemon, error) {
	var serverFn, ready string
	switch proto {
	case "udp":
		serverFn, ready = "io.udp_server", "udp listener active"
	case "tcp":
		serverFn, ready = "io.tcp_server", "tcp listener active"
	default:
		return nil, fmt.Errorf("StartDarkoobEcho: unsupported proto %q (want udp or tcp)", proto)
	}
	if name == "" {
		name = "echo"
	}

	cfg := fmt.Sprintf(
		"srv = %s(\"srv\", listen = %s)\n"+
			"tx  = transform.echo(\"echo\", prefix = %s)\n"+
			"chain(\"echo\", input = srv, transforms = [tx], output = srv.reply)\n",
		serverFn,
		strconv.Quote(listenAddr),
		strconv.Quote(prefix),
	)
	return n.StartDarkoob(ctx, "echo-"+name, cfg, ready)
}
