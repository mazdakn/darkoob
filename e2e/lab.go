package e2e

import (
	"context"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"os"
	"os/signal"
	"slices"
	"strconv"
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
	// defaultImage is the default container image used for lab nodes.
	// Neither wireguard-tools nor tcpdump are required inside the image.
	defaultImage = "alpine:latest"

	labelManagedBy   = "org.darkoob.e2e.managed"
	labelTestName    = "org.darkoob.e2e.test"
	labelNetworkName = "org.darkoob.e2e.network"
	labelNodeName    = "org.darkoob.e2e.node"

	containerDarkoobPath = "/tmp/darkoob"
)

// Lab manages the lifecycle of networks and container nodes for a single Go test.
type Lab struct {
	t           testing.TB
	mu          sync.Mutex
	cleanedUp   bool
	networks    map[string]*Network
	nodes       map[string]*Node
	cleanups    []func(context.Context)
	cleanupOnce sync.Once
}

// Network represents an isolated Docker bridge network with a dedicated IPv4 subnet.
type Network struct {
	Name      string
	Subnet    string
	DockerNet *testcontainers.DockerNetwork
}

// NetworkAttachment binds a Node to a Lab Network with an explicit static IPv4 address.
type NetworkAttachment struct {
	Network *Network
	IPv4    string
}

// Attach returns a NetworkAttachment binding a Node to n with the given static IPv4 address.
func (n *Network) Attach(ipv4 string) NetworkAttachment {
	return NetworkAttachment{Network: n, IPv4: ipv4}
}

// Node represents a running container participating in a networking scenario.
type Node struct {
	lab       *Lab
	Name      string
	Container testcontainers.Container

	binMu         sync.Mutex
	darkoobCopied bool
}

var (
	staleSweepOnce sync.Once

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
	labs := slices.Collect(maps.Keys(activeLabs))
	clear(activeLabs)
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
	if l.cleanedUp {
		return
	}
	l.cleanups = append(l.cleanups, fn)
}

func (l *Lab) isCleanedUp() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.cleanedUp
}

// Cleanup tears down all container nodes and bridge networks created by this Lab.
// It is idempotent and safe to call via defer topo.Cleanup(context.Background()), t.Cleanup, or signal handlers.
func (l *Lab) Cleanup(ctx context.Context) error {
	var firstErr error
	l.cleanupOnce.Do(func() {
		unregisterActiveLab(l)

		l.mu.Lock()
		l.cleanedUp = true
		cleanups := l.cleanups
		nodes := l.nodes
		networks := l.networks
		l.cleanups = nil
		l.nodes = nil
		l.networks = nil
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

// cleanupStaleResources removes any leftover Docker containers and networks labeled with labelManagedBy.
func cleanupStaleResources(ctx context.Context) error {
	cli, err := testcontainers.NewDockerClientWithOpts(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = cli.Close() }()

	f := make(client.Filters).Add("label", labelManagedBy+"=true")
	if ctrs, err := cli.ContainerList(ctx, client.ContainerListOptions{All: true, Filters: f}); err == nil {
		for _, c := range ctrs.Items {
			_, _ = cli.ContainerRemove(ctx, c.ID, client.ContainerRemoveOptions{Force: true, RemoveVolumes: true})
		}
	}
	if nets, err := cli.NetworkList(ctx, client.NetworkListOptions{Filters: f}); err == nil {
		for _, nw := range nets.Items {
			_, _ = cli.NetworkRemove(ctx, nw.ID, client.NetworkRemoveOptions{})
		}
	}
	return nil
}

// CreateNetwork creates an isolated bridge network with an explicit IPv4 subnet (e.g. "172.28.10.0/24")
// and host bridge gateway IP (e.g. "172.28.10.1") so containers can use deterministic static IPs.
func (l *Lab) CreateNetwork(ctx context.Context, name, subnet, hostBridgeIP string) (*Network, error) {
	if l.isCleanedUp() {
		return nil, fmt.Errorf("create network %s: lab already cleaned up", name)
	}
	prefix, err := netip.ParsePrefix(subnet)
	if err != nil {
		return nil, fmt.Errorf("parse subnet %q for network %s: %w", subnet, name, err)
	}
	gwAddr, err := netip.ParseAddr(hostBridgeIP)
	if err != nil {
		return nil, fmt.Errorf("parse gateway IP %q for network %s: %w", hostBridgeIP, name, err)
	}

	labels := map[string]string{
		labelManagedBy:   "true",
		labelNetworkName: name,
	}
	if l.t != nil {
		labels[labelTestName] = l.t.Name()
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
		Name:      name,
		Subnet:    subnet,
		DockerNet: dockerNet,
	}
	l.mu.Lock()
	if l.cleanedUp {
		l.mu.Unlock()
		rmCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_ = dockerNet.Remove(rmCtx)
		return nil, fmt.Errorf("create network %s: lab already cleaned up", name)
	}
	l.networks[name] = net
	l.mu.Unlock()
	return net, nil
}

// CreateNode starts a container node with NET_ADMIN/NET_RAW capabilities and
// /dev/net/tun access, attaching it to all requested networks.
func (l *Lab) CreateNode(ctx context.Context, name string, nets ...NetworkAttachment) (*Node, error) {
	if l.isCleanedUp() {
		return nil, fmt.Errorf("start node %s: lab already cleaned up", name)
	}
	parsedAddrs := make(map[string]netip.Addr, len(nets))
	for _, att := range nets {
		addr, err := netip.ParseAddr(att.IPv4)
		if err != nil {
			return nil, fmt.Errorf("invalid IPv4 %q for node %s on network %s: %w", att.IPv4, name, att.Network.Name, err)
		}
		parsedAddrs[att.Network.DockerNet.Name] = addr
	}

	labels := map[string]string{
		labelManagedBy: "true",
		labelNodeName:  name,
	}
	if l.t != nil {
		labels[labelTestName] = l.t.Name()
	}

	req := testcontainers.ContainerRequest{
		Name:  name,
		Image: defaultImage,
		// Trap SIGTERM so container teardown completes immediately instead of waiting 10s.
		Cmd:    []string{"sh", "-c", "trap 'exit 0' TERM INT; sleep infinity & wait"},
		Labels: labels,
		ConfigModifier: func(cc *container.Config) {
			cc.Hostname = name
		},
		HostConfigModifier: func(hc *container.HostConfig) {
			hc.CapAdd = []string{"NET_ADMIN", "NET_RAW"}
			hc.Devices = []container.DeviceMapping{
				{
					PathOnHost:        "/dev/net/tun",
					PathInContainer:   "/dev/net/tun",
					CgroupPermissions: "rwm",
				},
			}
		},
		EndpointSettingsModifier: func(settings map[string]*network.EndpointSettings) {
			for _, att := range nets {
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
		lab:       l,
		Name:      name,
		Container: ctr,
	}
	l.mu.Lock()
	if l.cleanedUp {
		l.mu.Unlock()
		_ = testcontainers.TerminateContainer(ctr)
		return nil, fmt.Errorf("start node %s: lab already cleaned up", name)
	}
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

// SendUDP sends payload over UDP to host:port using nc with a 1-second timeout
// and returns the trimmed reply.
func (n *Node) SendUDP(ctx context.Context, host string, port int, payload string) (string, error) {
	return n.Exec(ctx, []string{
		"sh", "-c", `printf '%s' "$1" | nc -u -w 1 "$2" "$3"`, "_",
		payload, host, strconv.Itoa(port),
	})
}

// SendTCP sends payload over TCP to host:port using nc with a 1-second timeout
// and returns the trimmed reply.
func (n *Node) SendTCP(ctx context.Context, host string, port int, payload string) (string, error) {
	return n.Exec(ctx, []string{
		"sh", "-c", `printf '%s' "$1" | nc -w 1 "$2" "$3"`, "_",
		payload, host, strconv.Itoa(port),
	})
}

// ensureDarkoob builds (once per test process) and copies the darkoob binary
// into the Node, returning its path inside the container.
func (n *Node) ensureDarkoob(ctx context.Context) (string, error) {
	n.binMu.Lock()
	defer n.binMu.Unlock()

	if n.darkoobCopied {
		return containerDarkoobPath, nil
	}

	hostBin, err := buildDarkoobBinary()
	if err != nil {
		return "", err
	}
	if err := n.Container.CopyFileToContainer(ctx, hostBin, containerDarkoobPath, 0o755); err != nil {
		return "", fmt.Errorf("copy darkoob to %s: %w", n.Name, err)
	}
	n.darkoobCopied = true
	return containerDarkoobPath, nil
}

func (n *Node) onCleanup(fn func(context.Context)) {
	if n.lab != nil {
		n.lab.onCleanup(fn)
	}
}
