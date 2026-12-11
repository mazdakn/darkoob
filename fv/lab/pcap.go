package lab

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
)

var captureCounter uint64

const defaultCaptureSnapLen = 65535

// CaptureOption configures a PacketCapture started on a Node.
type CaptureOption func(*captureConfig)

type captureConfig struct {
	iface         string
	bpfFilter     string
	saveDir       string
	saveOnFailure bool
}

// WithInterface specifies the network interface to capture on (defaults to "any").
func WithInterface(iface string) CaptureOption {
	return func(c *captureConfig) {
		c.iface = iface
	}
}

// WithBPFFilter sets a capture filter expression translated into a darkoob
// transform.filter stage (e.g. "udp port 51820", "icmp", "udp", "tcp", "host 10.100.0.1").
func WithBPFFilter(filter string) CaptureOption {
	return func(c *captureConfig) {
		c.bpfFilter = filter
	}
}

// WithSaveOnFailure automatically writes the .pcap file to dir when the test fails.
func WithSaveOnFailure(dir string) CaptureOption {
	return func(c *captureConfig) {
		c.saveDir = dir
		c.saveOnFailure = true
	}
}

// PacketCapture represents an active or completed darkoob capture on a Node.
type PacketCapture struct {
	node          *Node
	containerPath string
	pidFile       string

	mu      sync.Mutex
	stopped bool
}

// StartCapture copies darkoob into the Node, runs a Starlark afpacket -> [filter] -> pcap
// pipeline on the target interface, and waits until the AF_PACKET socket is active.
func (n *Node) StartCapture(ctx context.Context, opts ...CaptureOption) (*PacketCapture, error) {
	if n.t != nil {
		n.t.Helper()
	}

	darkoobPath, err := n.EnsureDarkoob(ctx)
	if err != nil {
		return nil, err
	}

	cfg := &captureConfig{
		iface: "any",
	}
	for _, opt := range opts {
		opt(cfg)
	}

	id := atomic.AddUint64(&captureCounter, 1)
	base := fmt.Sprintf("/tmp/capture-%d", id)
	pcapPath := base + ".pcap"
	configPath := base + ".star"
	pidPath := base + ".pid"
	logPath := base + ".log"

	starlarkCfg, err := buildCaptureStarlarkConfig(cfg, pcapPath)
	if err != nil {
		return nil, fmt.Errorf("build darkoob capture config on %s: %w", n.Name, err)
	}

	cmdStr := fmt.Sprintf("%s run -c %s", darkoobPath, configPath)
	startScript := fmt.Sprintf(
		"cat <<'EOF' > %s\n%sEOF\n"+
			"%s > %s 2>&1 & echo $! > %s; "+
			"for i in $(seq 1 100); do "+
			"  if grep -q 'afpacket capture active' %s 2>/dev/null; then exit 0; fi; "+
			"  if ! kill -0 $(cat %s) 2>/dev/null; then cat %s >&2; exit 1; fi; "+
			"  sleep 0.02; "+
			"done; "+
			"cat %s >&2; exit 1",
		configPath, starlarkCfg,
		cmdStr, logPath, pidPath,
		logPath,
		pidPath, logPath,
		logPath,
	)

	if out, err := n.Exec(ctx, []string{"sh", "-c", startScript}); err != nil {
		return nil, fmt.Errorf("start darkoob capture (%s) on %s: %w (output: %s)", cmdStr, n.Name, err, out)
	}

	cap := &PacketCapture{
		node:          n,
		containerPath: pcapPath,
		pidFile:       pidPath,
	}

	n.onCleanup(func(cleanupCtx context.Context) {
		_ = cap.Stop(cleanupCtx)

		if cfg.saveOnFailure && n.t != nil && n.t.Failed() {
			testName := "capture"
			if n.t != nil {
				testName = n.t.Name()
			}
			fileName := fmt.Sprintf("%s-%s-%s-%d.pcap",
				sanitizeName(testName), sanitizeName(n.Name), sanitizeName(cfg.iface), id)
			destPath := filepath.Join(cfg.saveDir, fileName)
			if err := cap.SaveToFile(cleanupCtx, destPath); err != nil {
				if n.t != nil {
					n.t.Logf("warning: failed to save pcap for %s: %v", n.Name, err)
				}
			} else if n.t != nil {
				n.t.Logf("saved packet capture to %s", destPath)
			}
		}
	})

	return cap, nil
}

func buildCaptureStarlarkConfig(cfg *captureConfig, pcapPath string) (string, error) {
	rules, err := parseFilterRules(cfg.bpfFilter)
	if err != nil {
		return "", err
	}

	var b strings.Builder
	fmt.Fprintf(&b, "src = io.afpacket(\"src\", iface = %s, snaplen = %d)\n",
		strconv.Quote(cfg.iface), defaultCaptureSnapLen)
	fmt.Fprintf(&b, "out = io.pcap(\"out\", path = %s, snaplen = %d, link_type = \"raw\", sync = True)\n",
		strconv.Quote(pcapPath), defaultCaptureSnapLen)

	if len(rules) > 0 {
		b.WriteString("flt = transform.filter(\"flt\", default_action = \"drop\", rules = [\n")
		for _, r := range rules {
			fmt.Fprintf(&b, "    %s,\n", r)
		}
		b.WriteString("])\n")
		b.WriteString("chain(\"capture\", input = src, transforms = [flt], output = out)\n")
	} else {
		b.WriteString("chain(\"capture\", input = src, output = out)\n")
	}

	return b.String(), nil
}

// parseFilterRules translates common BPF-style filter expressions into darkoob
// Starlark transform.filter rules:
//   - "" (match all)
//   - "icmp"
//   - "udp" / "tcp"
//   - "port <N>" / "udp port <N>" / "tcp port <N>"
//   - "host <IP>"
func parseFilterRules(expr string) ([]string, error) {
	expr = strings.TrimSpace(strings.ToLower(expr))
	if expr == "" {
		return nil, nil
	}

	tokens := strings.Fields(expr)
	switch {
	case len(tokens) == 1 && tokens[0] == "icmp":
		return []string{`rule(proto = ["icmp", "icmpv6"], action = "accept")`}, nil

	case len(tokens) == 1 && (tokens[0] == "udp" || tokens[0] == "tcp"):
		return []string{fmt.Sprintf(`rule(proto = %q, action = "accept")`, tokens[0])}, nil

	case len(tokens) == 2 && tokens[0] == "port":
		port, err := parseFilterPort(tokens[1])
		if err != nil {
			return nil, err
		}
		return []string{
			fmt.Sprintf(`rule(proto = ["udp", "tcp"], src_port = %d, action = "accept")`, port),
			fmt.Sprintf(`rule(proto = ["udp", "tcp"], dst_port = %d, action = "accept")`, port),
		}, nil

	case len(tokens) == 3 && (tokens[0] == "udp" || tokens[0] == "tcp") && tokens[1] == "port":
		port, err := parseFilterPort(tokens[2])
		if err != nil {
			return nil, err
		}
		return []string{
			fmt.Sprintf(`rule(proto = %q, src_port = %d, action = "accept")`, tokens[0], port),
			fmt.Sprintf(`rule(proto = %q, dst_port = %d, action = "accept")`, tokens[0], port),
		}, nil

	case len(tokens) == 2 && tokens[0] == "host":
		addr, err := netip.ParseAddr(tokens[1])
		if err != nil {
			return nil, fmt.Errorf("invalid IP %q", tokens[1])
		}
		quoted := strconv.Quote(addr.String())
		return []string{
			fmt.Sprintf(`rule(src_net = %s, action = "accept")`, quoted),
			fmt.Sprintf(`rule(dst_net = %s, action = "accept")`, quoted),
		}, nil

	default:
		return nil, fmt.Errorf("unsupported filter expression %q", expr)
	}
}

func parseFilterPort(s string) (int, error) {
	port, err := strconv.Atoi(s)
	if err != nil || port < 0 || port > 65535 {
		return 0, fmt.Errorf("invalid port %q", s)
	}
	return port, nil
}

// Stop gracefully stops the darkoob capture process inside the Node and waits for it to flush.
func (c *PacketCapture) Stop(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.stopped {
		return nil
	}

	if err := c.node.stopPIDFile(ctx, c.pidFile, "INT", 50, "0.02"); err != nil {
		return fmt.Errorf("stop darkoob capture on %s: %w", c.node.Name, err)
	}

	c.stopped = true
	return nil
}

// Packets reads the captured .pcap bytes from the container and decodes them natively
// in Go using pcapgo.NewReader and gopacket.NewPacket.
func (c *PacketCapture) Packets(ctx context.Context) ([]gopacket.Packet, error) {
	return c.node.ReadPCAPFile(ctx, c.containerPath)
}

// ReadPCAPFile copies a .pcap file at containerPath from the Node and decodes
// its records into typed gopacket.Packet values.
func (n *Node) ReadPCAPFile(ctx context.Context, containerPath string) ([]gopacket.Packet, error) {
	rc, err := n.Container.CopyFileFromContainer(ctx, containerPath)
	if err != nil {
		return nil, fmt.Errorf("copy pcap %s from %s: %w", containerPath, n.Name, err)
	}
	raw, readErr := io.ReadAll(rc)
	_ = rc.Close()
	if readErr != nil {
		return nil, fmt.Errorf("read pcap stream %s from %s: %w", containerPath, n.Name, readErr)
	}

	reader, err := pcapgo.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("open pcapgo reader for %s on %s: %w", containerPath, n.Name, err)
	}

	linkType := reader.LinkType()
	var packets []gopacket.Packet
	for {
		data, ci, err := reader.ReadPacketData()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read packet from %s on %s: %w", containerPath, n.Name, err)
		}

		// For LinkTypeRaw, determine IPv4 vs IPv6 from the first nibble
		decoder := gopacket.Decoder(linkType)
		if linkType == layers.LinkTypeRaw && len(data) > 0 {
			switch data[0] >> 4 {
			case 4:
				decoder = layers.LayerTypeIPv4
			case 6:
				decoder = layers.LayerTypeIPv6
			}
		}

		pkt := gopacket.NewPacket(data, decoder, gopacket.Default)
		pkt.Metadata().CaptureInfo = ci
		packets = append(packets, pkt)
	}

	return packets, nil
}

// FormatPacketsSummary formats a slice of gopacket.Packet into human-readable summary lines.
func FormatPacketsSummary(pkts []gopacket.Packet) string {
	lines := make([]string, 0, len(pkts))
	for _, pkt := range pkts {
		lines = append(lines, FormatPacketSummary(pkt))
	}
	return strings.Join(lines, "\n")
}

// FormatPacketSummary formats a single gopacket.Packet into a concise one-line summary.
func FormatPacketSummary(pkt gopacket.Packet) string {
	ts := pkt.Metadata().Timestamp.Format("15:04:05.000000")
	var srcIP, dstIP string
	if ip4, ok := pkt.Layer(layers.LayerTypeIPv4).(*layers.IPv4); ok {
		srcIP, dstIP = ip4.SrcIP.String(), ip4.DstIP.String()
	} else if ip6, ok := pkt.Layer(layers.LayerTypeIPv6).(*layers.IPv6); ok {
		srcIP, dstIP = ip6.SrcIP.String(), ip6.DstIP.String()
	}

	if udp, ok := pkt.Layer(layers.LayerTypeUDP).(*layers.UDP); ok {
		return fmt.Sprintf("%s IP %s:%d > %s:%d: UDP, payload=%dB",
			ts, srcIP, uint16(udp.SrcPort), dstIP, uint16(udp.DstPort), len(udp.Payload))
	}
	if tcp, ok := pkt.Layer(layers.LayerTypeTCP).(*layers.TCP); ok {
		return fmt.Sprintf("%s IP %s:%d > %s:%d: TCP, seq=%d, payload=%dB",
			ts, srcIP, uint16(tcp.SrcPort), dstIP, uint16(tcp.DstPort), tcp.Seq, len(tcp.Payload))
	}
	if icmp4, ok := pkt.Layer(layers.LayerTypeICMPv4).(*layers.ICMPv4); ok {
		return fmt.Sprintf("%s IP %s > %s: ICMPv4 %s, id=%d, seq=%d",
			ts, srcIP, dstIP, icmp4.TypeCode.String(), icmp4.Id, icmp4.Seq)
	}
	return fmt.Sprintf("%s %s -> %s (%d bytes)", ts, srcIP, dstIP, len(pkt.Data()))
}

// Bytes copies the raw .pcap binary content out of the container.
func (c *PacketCapture) Bytes(ctx context.Context) ([]byte, error) {
	rc, err := c.node.Container.CopyFileFromContainer(ctx, c.containerPath)
	if err != nil {
		return nil, fmt.Errorf("copy pcap %s from %s: %w", c.containerPath, c.node.Name, err)
	}
	defer func() { _ = rc.Close() }()

	data, err := io.ReadAll(rc)
	if err != nil {
		return nil, fmt.Errorf("read pcap stream from %s: %w", c.node.Name, err)
	}
	return data, nil
}

// SaveToFile stops the capture (if still running) and writes the .pcap file to hostPath.
func (c *PacketCapture) SaveToFile(ctx context.Context, hostPath string) error {
	_ = c.Stop(ctx)

	data, err := c.Bytes(ctx)
	if err != nil {
		return err
	}

	if dir := filepath.Dir(hostPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("create pcap output dir %s: %w", dir, err)
		}
	}

	if err := os.WriteFile(hostPath, data, 0o644); err != nil {
		return fmt.Errorf("write pcap file %s: %w", hostPath, err)
	}
	return nil
}

func sanitizeName(s string) string {
	r := strings.NewReplacer("/", "-", " ", "-", "_", "-", ":", "-")
	return strings.ToLower(r.Replace(s))
}
