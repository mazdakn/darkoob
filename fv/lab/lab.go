package lab

import (
	"context"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/network"
	"github.com/moby/moby/client"
	"github.com/testcontainers/testcontainers-go"
	tcexec "github.com/testcontainers/testcontainers-go/exec"
	tcnetwork "github.com/testcontainers/testcontainers-go/network"
)

const (
	// DefaultImage is the default container image used for lab nodes.
	// Neither wireguard-tools nor tcpdump are required inside the image.
	DefaultImage = "alpine:latest"

	// LabelManagedBy identifies Docker resources (containers and networks) managed by darkoob/fv.
	LabelManagedBy = "org.darkoob.fv.managed"

	// LabelTestName identifies the Go test name that created a Docker resource.
	LabelTestName = "org.darkoob.fv.test"

	// LabelNetworkName identifies the logical network name inside a Lab.
	LabelNetworkName = "org.darkoob.fv.network"

	// LabelNodeName identifies the logical node name inside a Lab.
	LabelNodeName = "org.darkoob.fv.node"

	// LabelRunID identifies the test process that created a Docker resource so
	// stale-resource sweeps never tear down active parallel tests in the same process.
	LabelRunID = "org.darkoob.fv.run"

	containerDarkoobPath = "/tmp/darkoob"
)

// Lab manages the lifecycle of networks and container nodes for a single Go test.
type Lab struct {
	t           testing.TB
	mu          sync.Mutex
	networks    map[string]*Network
	nodes       map[string]*Node
	cleanups    []func(context.Context)
	cleanupOnce sync.Once
	sigStop     func()
}

// Network represents an isolated Docker bridge network with a dedicated IPv4 subnet.
type Network struct {
	Name       string
	Subnet     string
	HostBridge string
	DockerNet  *testcontainers.DockerNetwork
}

// NetworkAttachment binds a Node to a Lab Network with an explicit static IPv4 address.
type NetworkAttachment struct {
	Network *Network
	IPv4    string
}

// NodeOption customizes a Node's configuration prior to startup.
type NodeOption func(*nodeConfig)

type nodeConfig struct {
	image       string
	attachments []NetworkAttachment
	sysctls     map[string]string
	capAdd      []string
	cmd         []string
}

// WithNetwork attaches the Node to a Network with a static IPv4 address.
// Call multiple times to create a multi-homed node (such as a router/gateway).
func WithNetwork(net *Network, ipv4 string) NodeOption {
	return func(c *nodeConfig) {
		c.attachments = append(c.attachments, NetworkAttachment{
			Network: net,
			IPv4:    ipv4,
		})
	}
}

// WithIPForwarding enables IPv4 packet forwarding and disables ICMP redirect sending on the Node.
func WithIPForwarding() NodeOption {
	return func(c *nodeConfig) {
		c.sysctls["net.ipv4.ip_forward"] = "1"
		c.sysctls["net.ipv4.conf.all.send_redirects"] = "0"
		c.sysctls["net.ipv4.conf.default.send_redirects"] = "0"
	}
}

// Node represents a running container participating in a networking scenario.
type Node struct {
	t         testing.TB
	lab       *Lab
	Name      string
	Container testcontainers.Container
	IPs       map[string]string // keyed by Network.Name

	binMu      sync.Mutex
	copiedBins map[string]bool
}

var (
	staleSweepOnce sync.Once
	processRunID   = fmt.Sprintf("%d-%d", os.Getpid(), time.Now().UnixNano())

	activeLabsMu   sync.Mutex
	activeLabs     = make(map[*Lab]struct{})
	sigHandlerOnce sync.Once
)

func registerActiveLab(l *Lab) {
	activeLabsMu.Lock()
	activeLabs[l] = struct{}{}
	activeLabsMu.Unlock()

	sigHandlerOnce.Do(func() {
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
		go func() {
			<-sigCh
			cleanupAllActiveLabs()
			os.Exit(130)
		}()
	})
}

func unregisterActiveLab(l *Lab) {
	activeLabsMu.Lock()
	delete(activeLabs, l)
	activeLabsMu.Unlock()
}

func cleanupAllActiveLabs() {
	activeLabsMu.Lock()
	labs := make([]*Lab, 0, len(activeLabs))
	for l := range activeLabs {
		labs = append(labs, l)
		delete(activeLabs, l)
	}
	activeLabsMu.Unlock()

	if len(labs) == 0 {
		return
	}
	cleanCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	var wg sync.WaitGroup
	for _, l := range labs {
		labInst := l
		wg.Go(func() {
			_ = labInst.Cleanup(cleanCtx)
		})
	}
	wg.Wait()
}

// New creates a new Lab tied to the lifecycle of t.
// On first invocation in a test process it sweeps any stale lab resources from
// previous interrupted runs (safe for parallel tests), registers t.Cleanup, and
// registers with a shared process-wide SIGINT/SIGTERM handler so interrupted
// parallel tests all clean up before exiting.
func New(t testing.TB) *Lab {
	t.Helper()
	l := &Lab{
		t:        t,
		networks: make(map[string]*Network),
		nodes:    make(map[string]*Node),
	}

	// Best-effort sweep once per test process so concurrent/parallel tests do
	// not tear down each other's active containers or networks.
	staleSweepOnce.Do(func() {
		sweepCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		_ = cleanupStaleResources(sweepCtx)
		cancel()
	})

	l.sigStop = func() {
		unregisterActiveLab(l)
	}
	registerActiveLab(l)

	t.Cleanup(func() {
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cleanCancel()
		_ = l.Cleanup(cleanCtx)
	})

	return l
}

// onCleanup registers a callback to be invoked in LIFO order before containers are terminated during Lab.Cleanup.
func (l *Lab) onCleanup(fn func(context.Context)) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.cleanups = append(l.cleanups, fn)
}

// Cleanup tears down all container nodes and bridge networks created by this Lab.
// It is idempotent and safe to call via defer topo.Cleanup(context.Background()), t.Cleanup, or signal handlers.
func (l *Lab) Cleanup(ctx context.Context) error {
	var firstErr error
	l.cleanupOnce.Do(func() {
		if l.sigStop != nil {
			l.sigStop()
		}

		l.mu.Lock()
		cleanups := make([]func(context.Context), len(l.cleanups))
		copy(cleanups, l.cleanups)
		l.cleanups = nil

		nodes := make([]*Node, 0, len(l.nodes))
		for _, n := range l.nodes {
			nodes = append(nodes, n)
		}
		networks := make([]*Network, 0, len(l.networks))
		for _, net := range l.networks {
			networks = append(networks, net)
		}
		l.nodes = make(map[string]*Node)
		l.networks = make(map[string]*Network)
		l.mu.Unlock()

		for i := len(cleanups) - 1; i >= 0; i-- {
			cleanups[i](ctx)
		}

		for _, n := range nodes {
			if n.Container != nil {
				if err := testcontainers.TerminateContainer(n.Container); err != nil && firstErr == nil {
					firstErr = err
				}
			}
		}
		for _, net := range networks {
			if net.DockerNet != nil {
				if err := net.DockerNet.Remove(ctx); err != nil && firstErr == nil {
					firstErr = err
				}
			}
		}
	})
	return firstErr
}

func withDockerClient(ctx context.Context, fn func(client.APIClient) error) error {
	cli, err := testcontainers.NewDockerClientWithOpts(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = cli.Close() }()
	return fn(cli)
}

func forceRemoveContainer(ctx context.Context, cli client.APIClient, id string) {
	_, _ = cli.ContainerRemove(ctx, id, client.ContainerRemoveOptions{
		Force:         true,
		RemoveVolumes: true,
	})
}

func forceRemoveContainersByFilter(ctx context.Context, cli client.APIClient, f client.Filters) {
	ctrs, err := cli.ContainerList(ctx, client.ContainerListOptions{
		All:     true,
		Filters: f,
	})
	if err != nil {
		return
	}
	for _, c := range ctrs.Items {
		forceRemoveContainer(ctx, cli, c.ID)
	}
}

// cleanupStaleResources removes any leftover Docker containers and networks labeled with LabelManagedBy ("org.darkoob.fv.managed=true").
func cleanupStaleResources(ctx context.Context) error {
	return withDockerClient(ctx, func(cli client.APIClient) error {
		f := make(client.Filters).Add("label", LabelManagedBy+"=true")
		forceRemoveContainersByFilter(ctx, cli, f)

		nets, err := cli.NetworkList(ctx, client.NetworkListOptions{
			Filters: f,
		})
		if err == nil {
			for _, nw := range nets.Items {
				_, _ = cli.NetworkRemove(ctx, nw.ID, client.NetworkRemoveOptions{})
			}
		}
		return nil
	})
}

func removeContainerIfExists(ctx context.Context, name string) {
	_ = withDockerClient(ctx, func(cli client.APIClient) error {
		f := make(client.Filters).
			Add("label", LabelManagedBy+"=true").
			Add("name", "^/"+name+"$")
		ctrs, err := cli.ContainerList(ctx, client.ContainerListOptions{
			All:     true,
			Filters: f,
		})
		if err != nil {
			return nil
		}
		for _, c := range ctrs.Items {
			// Do not tear down active containers created by parallel tests in this process.
			if c.Labels[LabelRunID] == processRunID {
				continue
			}
			forceRemoveContainer(ctx, cli, c.ID)
		}
		return nil
	})
}

func removeOverlappingNetworks(ctx context.Context, prefix netip.Prefix) {
	_ = withDockerClient(ctx, func(cli client.APIClient) error {
		f := make(client.Filters).Add("label", LabelManagedBy+"=true")
		nets, err := cli.NetworkList(ctx, client.NetworkListOptions{
			Filters: f,
		})
		if err != nil {
			return nil
		}

		for _, nw := range nets.Items {
			if nw.Name == "bridge" || nw.Name == "host" || nw.Name == "none" {
				continue
			}
			// Do not tear down active networks created by parallel tests in this process.
			if nw.Labels[LabelRunID] == processRunID {
				continue
			}
			overlaps := false
			for _, cfg := range nw.IPAM.Config {
				if cfg.Subnet.IsValid() && cfg.Subnet.Overlaps(prefix) {
					overlaps = true
					break
				}
			}
			if !overlaps {
				continue
			}

			// Disconnect and remove any containers still attached to the conflicting network
			if inspected, err := cli.NetworkInspect(ctx, nw.ID, client.NetworkInspectOptions{}); err == nil {
				for cid := range inspected.Network.Containers {
					forceRemoveContainer(ctx, cli, cid)
				}
			}
			_, _ = cli.NetworkRemove(ctx, nw.ID, client.NetworkRemoveOptions{})
		}
		return nil
	})
}

// CreateNetwork creates an isolated bridge network with an explicit IPv4 subnet (e.g. "172.28.10.0/24")
// and host bridge gateway IP (e.g. "172.28.10.1") so containers can use deterministic static IPs.
func (l *Lab) CreateNetwork(ctx context.Context, name, subnet, hostBridgeIP string) (*Network, error) {
	if l.t != nil {
		l.t.Helper()
	}

	prefix, err := netip.ParsePrefix(subnet)
	if err != nil {
		return nil, fmt.Errorf("parse subnet %q for network %s: %w", subnet, name, err)
	}
	gwAddr, err := netip.ParseAddr(hostBridgeIP)
	if err != nil {
		return nil, fmt.Errorf("parse gateway IP %q for network %s: %w", hostBridgeIP, name, err)
	}

	removeOverlappingNetworks(ctx, prefix)

	labels := map[string]string{
		LabelManagedBy:   "true",
		LabelRunID:       processRunID,
		LabelNetworkName: name,
	}
	if l.t != nil {
		labels[LabelTestName] = l.t.Name()
	}

	dockerNet, err := tcnetwork.New(
		ctx,
		tcnetwork.WithDriver("bridge"),
		tcnetwork.WithLabels(labels),
		tcnetwork.WithIPAM(&network.IPAM{
			Driver: "default",
			Config: []network.IPAMConfig{
				{
					Subnet:  prefix,
					Gateway: gwAddr,
				},
			},
		}),
	)
	if err != nil {
		return nil, fmt.Errorf("create network %s (%s): %w", name, subnet, err)
	}

	net := &Network{
		Name:       name,
		Subnet:     subnet,
		HostBridge: hostBridgeIP,
		DockerNet:  dockerNet,
	}
	l.mu.Lock()
	l.networks[name] = net
	l.mu.Unlock()
	return net, nil
}

// CreateNode starts a container node with NET_ADMIN capability and /dev/net/tun access,
// attaching it to all requested networks.
func (l *Lab) CreateNode(ctx context.Context, name string, opts ...NodeOption) (*Node, error) {
	if l.t != nil {
		l.t.Helper()
	}

	cfg := &nodeConfig{
		image:   DefaultImage,
		sysctls: make(map[string]string),
		capAdd:  []string{"NET_ADMIN", "NET_RAW"},
		// Trap SIGTERM so container teardown completes immediately instead of waiting 10s
		cmd: []string{"sh", "-c", "trap 'exit 0' TERM INT; sleep infinity & wait"},
	}
	for _, opt := range opts {
		opt(cfg)
	}

	ips := make(map[string]string, len(cfg.attachments))
	parsedAddrs := make(map[string]netip.Addr, len(cfg.attachments))
	for _, att := range cfg.attachments {
		addr, err := netip.ParseAddr(att.IPv4)
		if err != nil {
			return nil, fmt.Errorf("invalid IPv4 %q for node %s on network %s: %w", att.IPv4, name, att.Network.Name, err)
		}
		ips[att.Network.Name] = att.IPv4
		parsedAddrs[att.Network.DockerNet.Name] = addr
	}

	removeContainerIfExists(ctx, name)

	labels := map[string]string{
		LabelManagedBy: "true",
		LabelRunID:     processRunID,
		LabelNodeName:  name,
	}
	if l.t != nil {
		labels[LabelTestName] = l.t.Name()
	}

	req := testcontainers.ContainerRequest{
		Name:   name,
		Image:  cfg.image,
		Cmd:    cfg.cmd,
		Labels: labels,
		ConfigModifier: func(cc *container.Config) {
			cc.Hostname = name
		},
		HostConfigModifier: func(hc *container.HostConfig) {
			hc.CapAdd = cfg.capAdd
			hc.Sysctls = cfg.sysctls
			hc.Devices = []container.DeviceMapping{
				{
					PathOnHost:        "/dev/net/tun",
					PathInContainer:   "/dev/net/tun",
					CgroupPermissions: "rwm",
				},
			}
		},
		EndpointSettingsModifier: func(settings map[string]*network.EndpointSettings) {
			for _, att := range cfg.attachments {
				netName := att.Network.DockerNet.Name
				settings[netName] = &network.EndpointSettings{
					NetworkID: att.Network.DockerNet.ID,
					Aliases:   []string{name},
					IPAMConfig: &network.EndpointIPAMConfig{
						IPv4Address: parsedAddrs[netName],
					},
				}
			}
		},
	}

	ctr, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: req,
		Started:          true,
	})
	if err != nil {
		if ctr != nil {
			_ = testcontainers.TerminateContainer(ctr)
		}
		return nil, fmt.Errorf("start node %s: %w", name, err)
	}

	node := &Node{
		t:         l.t,
		lab:       l,
		Name:      name,
		Container: ctr,
		IPs:       ips,
	}
	l.mu.Lock()
	l.nodes[name] = node
	l.mu.Unlock()
	return node, nil
}

// Exec runs a command inside the Node and returns its combined stdout/stderr output.
// It returns a non-nil error if the command exits with a non-zero status code.
func (n *Node) Exec(ctx context.Context, cmd []string) (string, error) {
	code, reader, err := n.Container.Exec(ctx, cmd, tcexec.Multiplexed())
	if err != nil {
		return "", fmt.Errorf("exec %v on %s: %w", cmd, n.Name, err)
	}

	var out string
	if reader != nil {
		b, readErr := io.ReadAll(reader)
		if readErr != nil {
			return "", fmt.Errorf("read exec output for %v on %s: %w", cmd, n.Name, readErr)
		}
		out = strings.TrimSpace(string(b))
	}

	if code != 0 {
		return out, fmt.Errorf("command %v on %s exited with %d: %s", cmd, n.Name, code, out)
	}
	return out, nil
}

// AddRoute adds an IPv4 static route inside the Node via the specified next-hop gateway IP.
func (n *Node) AddRoute(ctx context.Context, dstCIDR, viaGatewayIP string) error {
	_, err := n.Exec(ctx, []string{"ip", "route", "replace", dstCIDR, "via", viaGatewayIP})
	if err != nil {
		return fmt.Errorf("add route %s via %s on %s: %w", dstCIDR, viaGatewayIP, n.Name, err)
	}
	return nil
}

// Ping sends ICMP echo requests from the Node to targetIP and fails if any packets are lost.
func (n *Node) Ping(ctx context.Context, targetIP string, count int) (string, error) {
	return n.Exec(ctx, []string{
		"ping", "-c", fmt.Sprintf("%d", count), "-W", "3", targetIP,
	})
}

// ensureDarkoob builds (once per test process) and copies the darkoob binary
// into the Node, returning its path inside the container.
func (n *Node) ensureDarkoob(ctx context.Context) (string, error) {
	if n.t != nil {
		n.t.Helper()
	}
	return n.ensureBinary(ctx, darkoobBinary, containerDarkoobPath)
}

func (n *Node) ensureBinary(ctx context.Context, builder *agentBuilder, containerPath string) (string, error) {
	n.binMu.Lock()
	defer n.binMu.Unlock()

	if n.copiedBins[containerPath] {
		return containerPath, nil
	}

	hostBin, err := builder.build()
	if err != nil {
		return "", err
	}
	if err := n.Container.CopyFileToContainer(ctx, hostBin, containerPath, 0o755); err != nil {
		return "", fmt.Errorf("copy %s to %s: %w", builder.name, n.Name, err)
	}
	if n.copiedBins == nil {
		n.copiedBins = make(map[string]bool)
	}
	n.copiedBins[containerPath] = true
	return containerPath, nil
}

func (n *Node) onCleanup(fn func(context.Context)) {
	if n.lab != nil {
		n.lab.onCleanup(fn)
	} else if n.t != nil {
		n.t.Cleanup(func() {
			fn(context.Background())
		})
	}
}

// daemonSpec describes a background daemon started inside a Node and polled
// until ready.
type daemonSpec struct {
	mkdirs       []string
	cleanPaths   []string
	configPath   string
	configBody   string
	privateCfg   bool
	removeConfig bool
	cmdStr       string
	selfDaemon   bool
	logPath      string
	pidPath      string
	readyCheck   string
	readyPattern string
	pollSleep    string
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func uniqueHeredocDelimiter(body string) string {
	delim := "DARKOOB_EOF"
	for i := 1; ; i++ {
		found := false
		for line := range strings.SplitSeq(body, "\n") {
			if line == delim {
				found = true
				break
			}
		}
		if !found {
			return delim
		}
		delim = fmt.Sprintf("DARKOOB_EOF_%d", i)
	}
}

func (n *Node) startDaemon(ctx context.Context, spec daemonSpec) (string, error) {
	var script strings.Builder
	if len(spec.mkdirs) > 0 {
		fmt.Fprintf(&script, "mkdir -p %s &&\n", strings.Join(spec.mkdirs, " "))
	}
	if len(spec.cleanPaths) > 0 {
		fmt.Fprintf(&script, "rm -f %s &&\n", strings.Join(spec.cleanPaths, " "))
	}
	if spec.configPath != "" {
		prefix := ""
		if spec.privateCfg {
			prefix = "umask 077 && "
		}
		body := strings.TrimRight(spec.configBody, "\n")
		if body == "" {
			fmt.Fprintf(&script, "%s: > %s\n", prefix, shellQuote(spec.configPath))
		} else {
			delim := uniqueHeredocDelimiter(body)
			fmt.Fprintf(&script, "%scat <<'%s' > %s\n%s\n%s\n", prefix, delim, shellQuote(spec.configPath), body, delim)
		}
	}

	readyCheck := spec.readyCheck
	if readyCheck == "" {
		readyCheck = fmt.Sprintf("grep -q %s %s 2>/dev/null", shellQuote(spec.readyPattern), shellQuote(spec.logPath))
	}
	onReady := "exit 0"
	if spec.removeConfig && spec.configPath != "" {
		onReady = fmt.Sprintf("rm -f %s; exit 0", spec.configPath)
	}
	pollSleep := spec.pollSleep
	if pollSleep == "" {
		pollSleep = "0.02"
	}

	var deadCheck string
	if spec.selfDaemon {
		fmt.Fprintf(&script, "%s &&\n", spec.cmdStr)
		deadCheck = fmt.Sprintf("[ -f %s ] && ! kill -0 $(cat %s) 2>/dev/null", spec.pidPath, spec.pidPath)
	} else {
		fmt.Fprintf(&script, "%s > %s 2>&1 &\necho $! > %s\n", spec.cmdStr, spec.logPath, spec.pidPath)
		deadCheck = fmt.Sprintf("! kill -0 $(cat %s) 2>/dev/null", spec.pidPath)
	}

	fmt.Fprintf(&script,
		"for i in $(seq 1 100); do "+
			"  if %s; then %s; fi; "+
			"  if %s; then cat %s >&2; exit 1; fi; "+
			"  sleep %s; "+
			"done; cat %s >&2; exit 1",
		readyCheck, onReady,
		deadCheck, spec.logPath,
		pollSleep, spec.logPath,
	)
	return n.Exec(ctx, []string{"sh", "-c", script.String()})
}

// managedProcess tracks a background PID file inside a Node with idempotent
// Stop semantics.
type managedProcess struct {
	node      *Node
	label     string
	pidFile   string
	signal    string
	pollSleep string

	mu      sync.Mutex
	stopped bool
}

func (n *Node) newManagedProcess(label, pidFile, sig, pollSleep string) managedProcess {
	return managedProcess{
		node:      n,
		label:     label,
		pidFile:   pidFile,
		signal:    sig,
		pollSleep: pollSleep,
	}
}

func (p *managedProcess) stop(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.stopped {
		return nil
	}
	if err := p.node.stopPIDFile(ctx, p.pidFile, p.signal, 50, p.pollSleep); err != nil {
		return fmt.Errorf("stop %s on %s: %w", p.label, p.node.Name, err)
	}
	p.stopped = true
	return nil
}

func (n *Node) stopPIDFile(ctx context.Context, pidFile, sig string, maxPolls int, pollSleep string) error {
	quotedPID := shellQuote(pidFile)
	stopScript := fmt.Sprintf(
		"if [ -f %s ]; then "+
			"  pid=$(cat %s); "+
			"  kill -%s \"$pid\" 2>/dev/null || true; "+
			"  for i in $(seq 1 %d); do "+
			"    kill -0 \"$pid\" 2>/dev/null || exit 0; "+
			"    sleep %s; "+
			"  done; "+
			"  kill -KILL \"$pid\" 2>/dev/null || true; "+
			"  echo \"process $pid did not exit gracefully after SIG%s; sent SIGKILL\" >&2; "+
			"  exit 1; "+
			"fi",
		quotedPID, quotedPID, sig, maxPolls, pollSleep, sig,
	)
	_, err := n.Exec(ctx, []string{"sh", "-c", stopScript})
	return err
}

func (n *Node) ensureAlpinePackage(ctx context.Context, pkg string, checkBins ...string) error {
	checks := make([]string, len(checkBins))
	for i, bin := range checkBins {
		checks[i] = fmt.Sprintf("command -v %s >/dev/null 2>&1", bin)
	}
	installCmd := fmt.Sprintf("(%s) || apk add --no-cache --no-scripts %s", strings.Join(checks, " && "), pkg)
	if out, err := n.Exec(ctx, []string{"sh", "-c", installCmd}); err != nil {
		return fmt.Errorf("install %s on %s: %w (output: %s)", pkg, n.Name, err, out)
	}
	return nil
}
