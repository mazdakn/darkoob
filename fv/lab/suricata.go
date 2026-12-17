package lab

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

// SuricataOption configures a Suricata instance started on a Node.
type SuricataOption func(*suricataConfig)

type suricataConfig struct {
	interfaces []string
	rules      []string
}

// WithSuricataInterfaces specifies the network interfaces for Suricata to inspect (e.g. "eth0", "eth1").
// Defaults to ["eth0"] if not specified.
func WithSuricataInterfaces(ifaces ...string) SuricataOption {
	return func(c *suricataConfig) {
		c.interfaces = append(c.interfaces, ifaces...)
	}
}

// WithSuricataRule adds a Suricata signature rule to local.rules.
// May be called multiple times to add multiple rules.
func WithSuricataRule(rule string) SuricataOption {
	return func(c *suricataConfig) {
		c.rules = append(c.rules, rule)
	}
}

// SuricataAlertMetadata holds the alert-specific fields from a Suricata EVE JSON event.
type SuricataAlertMetadata struct {
	Action      string `json:"action"`
	GID         int    `json:"gid"`
	SignatureID uint64 `json:"signature_id"`
	Rev         int    `json:"rev"`
	Signature   string `json:"signature"`
	Category    string `json:"category"`
	Severity    int    `json:"severity"`
}

// SuricataEVEEvent represents a decoded JSON event from /var/log/suricata/eve.json.
type SuricataEVEEvent struct {
	Timestamp string                 `json:"timestamp"`
	FlowID    uint64                 `json:"flow_id"`
	InIface   string                 `json:"in_iface"`
	EventType string                 `json:"event_type"`
	SrcIP     string                 `json:"src_ip"`
	SrcPort   uint16                 `json:"src_port"`
	DestIP    string                 `json:"dest_ip"`
	DestPort  uint16                 `json:"dest_port"`
	Proto     string                 `json:"proto"`
	Alert     *SuricataAlertMetadata `json:"alert,omitempty"`
}

// Suricata represents a running or stopped Suricata IDS/IPS instance inside a Node.
type Suricata struct {
	node   *Node
	logDir string
	proc   managedProcess
}

// installSuricata installs the suricata package inside an Alpine-based Node if it is not already present.
// It uses --no-scripts to skip downloading external rule sets during apk post-install.
func (n *Node) installSuricata(ctx context.Context) error {
	if n.t != nil {
		n.t.Helper()
	}
	return n.ensureAlpinePackage(ctx, "suricata", "suricata")
}

// StartSuricata ensures Suricata is installed on the Node, writes any configured rules,
// starts Suricata in daemon mode, and waits until the packet processing engine is ready.
func (n *Node) StartSuricata(ctx context.Context, opts ...SuricataOption) (*Suricata, error) {
	if n.t != nil {
		n.t.Helper()
	}

	if err := n.installSuricata(ctx); err != nil {
		return nil, err
	}

	cfg := &suricataConfig{}
	for _, opt := range opts {
		opt(cfg)
	}
	if len(cfg.interfaces) == 0 {
		cfg.interfaces = []string{"eth0"}
	}

	logDir := "/var/log/suricata"
	pidFile := "/var/run/suricata.pid"
	rulesFile := "/etc/suricata/rules/local.rules"
	logFile := logDir + "/suricata.log"

	rulesContent := strings.Join(cfg.rules, "\n")
	if rulesContent != "" {
		rulesContent += "\n"
	}

	var args []string
	args = append(args,
		"suricata",
		"-c", "/etc/suricata/suricata.yaml",
		"-k", "none",
		"-l", logDir,
		"-D",
		"--pidfile", pidFile,
	)
	if len(cfg.rules) > 0 {
		args = append(args, "-S", rulesFile)
	}
	for _, iface := range cfg.interfaces {
		args = append(args, "-i", iface)
	}

	cmdStr := strings.Join(args, " ")
	if out, err := n.startDaemon(ctx, daemonSpec{
		mkdirs:     []string{logDir, "/etc/suricata/rules", "/var/run/suricata"},
		cleanPaths: []string{pidFile, logDir + "/fast.log", logDir + "/eve.json", logFile},
		configPath: rulesFile,
		configBody: rulesContent,
		cmdStr:     cmdStr,
		selfDaemon: true,
		logPath:    logFile,
		pidPath:    pidFile,
		readyCheck: fmt.Sprintf("grep -qi 'engine started' %s 2>/dev/null", logFile),
		pollSleep:  "0.05",
	}); err != nil {
		return nil, fmt.Errorf("start suricata (%s) on %s: %w (output: %s)", cmdStr, n.Name, err, out)
	}

	s := &Suricata{
		node:   n,
		logDir: logDir,
		proc:   n.newManagedProcess("suricata", pidFile, "TERM", "0.05"),
	}

	n.onCleanup(func(cleanupCtx context.Context) {
		_ = s.Stop(cleanupCtx)
	})

	return s, nil
}

// Stop gracefully stops the Suricata daemon inside the Node and waits for it to flush logs.
func (s *Suricata) Stop(ctx context.Context) error {
	return s.proc.stop(ctx)
}

// FastLog stops Suricata (if still running) to flush buffered output and returns the contents of fast.log.
func (s *Suricata) FastLog(ctx context.Context) (string, error) {
	if err := s.Stop(ctx); err != nil {
		return "", err
	}
	fastLogPath := s.logDir + "/fast.log"
	out, err := s.node.Exec(ctx, []string{"sh", "-c", fmt.Sprintf("cat %s 2>/dev/null || true", fastLogPath)})
	if err != nil {
		return "", fmt.Errorf("read %s on %s: %w", fastLogPath, s.node.Name, err)
	}
	return out, nil
}

// eveEvents stops Suricata (if still running) to flush buffered output and parses all JSON lines from eve.json.
func (s *Suricata) eveEvents(ctx context.Context) ([]SuricataEVEEvent, error) {
	if err := s.Stop(ctx); err != nil {
		return nil, err
	}
	evePath := s.logDir + "/eve.json"
	raw, err := s.node.Exec(ctx, []string{"sh", "-c", fmt.Sprintf("cat %s 2>/dev/null || true", evePath)})
	if err != nil {
		return nil, fmt.Errorf("read %s on %s: %w", evePath, s.node.Name, err)
	}

	var events []SuricataEVEEvent
	scanner := bufio.NewScanner(strings.NewReader(raw))
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var ev SuricataEVEEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			return nil, fmt.Errorf("unmarshal eve.json line on %s: %w (%s)", s.node.Name, err, line)
		}
		events = append(events, ev)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan eve.json on %s: %w", s.node.Name, err)
	}
	return events, nil
}

// Alerts stops Suricata (if still running) and returns all "alert" events from eve.json.
func (s *Suricata) Alerts(ctx context.Context) ([]SuricataEVEEvent, error) {
	events, err := s.eveEvents(ctx)
	if err != nil {
		return nil, err
	}
	var alerts []SuricataEVEEvent
	for _, ev := range events {
		if ev.EventType == "alert" && ev.Alert != nil {
			alerts = append(alerts, ev)
		}
	}
	return alerts, nil
}
