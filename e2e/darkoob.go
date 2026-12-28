package e2e

import (
	"context"
	"fmt"
	"strconv"
)

func (n *Node) writeDarkoobConfig(ctx context.Context, name, starlarkCfg string) (darkoobPath, configPath, safeName string, err error) {
	darkoobPath, err = n.ensureDarkoob(ctx)
	if err != nil {
		return "", "", "", err
	}
	safeName = sanitizeName(name)
	configPath = fmt.Sprintf("/tmp/darkoob-%s.star", safeName)
	if err := n.Container.CopyToContainer(ctx, []byte(starlarkCfg), configPath, 0o600); err != nil {
		return "", "", "", fmt.Errorf("copy config %s on %s: %w", configPath, n.Name, err)
	}
	return darkoobPath, configPath, safeName, nil
}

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
	darkoobPath, configPath, safeName, err := n.writeDarkoobConfig(ctx, name, starlarkCfg)
	if err != nil {
		return nil, err
	}

	logPath := fmt.Sprintf("/tmp/darkoob-%s.log", safeName)
	pidPath := fmt.Sprintf("/tmp/darkoob-%s.pid", safeName)

	return n.startDaemon(
		ctx,
		fmt.Sprintf("darkoob %q", name),
		logPath,
		pidPath,
		readyPattern,
		darkoobPath, "run", "-c", configPath,
	)
}

// RunDarkoob writes a Starlark pipeline config inside the Node and runs
// `darkoob run` synchronously to completion (e.g. offline pcap replay).
func (n *Node) RunDarkoob(ctx context.Context, name, starlarkCfg string) (string, error) {
	if name == "" {
		name = "run"
	}
	darkoobPath, configPath, _, err := n.writeDarkoobConfig(ctx, name, starlarkCfg)
	if err != nil {
		return "", err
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
