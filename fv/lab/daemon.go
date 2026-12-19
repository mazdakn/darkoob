package lab

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"sync"
)

const (
	defaultDaemonPollSleep = "0.02"
	defaultDaemonMaxPolls  = 100
	defaultDaemonStopPolls = 100
)

// Static POSIX shell scripts invoked with `sh -c <script> _ <args...>`.
// All dynamic values are passed as positional parameters so no caller input is
// ever interpolated into shell code.
const (
	// Args: $1=log $2=pid $3=selfDaemon(0|1) $4=removeCfg $5=fold(0|1) $6=pattern $7=polls $8=sleep; "$@"=cmd argv
	daemonStartScript = `
log=$1; pid=$2; self=$3; rmcfg=$4; fold=$5; pat=$6; polls=$7; psleep=$8
shift 8
cleanup() { [ -n "$rmcfg" ] && rm -f -- "$rmcfg"; }
trap cleanup EXIT
rm -f -- "$log" "$pid"
if [ "$self" = 1 ]; then
	"$@" || { [ -f "$log" ] && cat -- "$log" >&2; exit 1; }
else
	"$@" </dev/null >"$log" 2>&1 &
	echo "$!" >"$pid"
fi
if [ -n "$pat" ]; then
	i=0
	while [ "$i" -lt "$polls" ]; do
		if [ "$fold" = 1 ]; then
			grep -Fiq -- "$pat" "$log" >/dev/null 2>&1 && exit 0
		else
			grep -Fq -- "$pat" "$log" >/dev/null 2>&1 && exit 0
		fi
		if [ -f "$pid" ] && ! kill -0 "$(cat -- "$pid")" 2>/dev/null; then
			[ -f "$log" ] && cat -- "$log" >&2
			exit 1
		fi
		sleep "$psleep"
		i=$((i + 1))
	done
	if [ -f "$pid" ]; then
		kill -TERM "$(cat -- "$pid")" 2>/dev/null || true
	fi
	[ -f "$log" ] && cat -- "$log" >&2
	exit 1
fi
`

	// Args: $1=log $2=pid $3=socket $4=polls $5=sleep; "$@"=optional ready cmd argv
	daemonWaitScript = `
log=$1; pid=$2; sock=$3; polls=$4; psleep=$5
shift 5
i=0
while [ "$i" -lt "$polls" ]; do
	if [ -z "$sock" ] || [ -S "$sock" ]; then
		if [ "$#" -eq 0 ] || "$@" >/dev/null 2>&1; then
			exit 0
		fi
	fi
	if [ -f "$pid" ] && ! kill -0 "$(cat -- "$pid")" 2>/dev/null; then
		[ -f "$log" ] && cat -- "$log" >&2
		exit 1
	fi
	sleep "$psleep"
	i=$((i + 1))
done
if [ -f "$pid" ]; then
	kill -TERM "$(cat -- "$pid")" 2>/dev/null || true
fi
[ -f "$log" ] && cat -- "$log" >&2
exit 1
`

	// Args: $1=pidFile $2=signal $3=polls $4=sleep
	daemonStopScript = `
pidfile=$1; sig=$2; polls=$3; psleep=$4
[ -f "$pidfile" ] || exit 0
pid=$(cat -- "$pidfile")
[ -n "$pid" ] || exit 0
kill "-$sig" "$pid" 2>/dev/null || true
i=0
while [ "$i" -lt "$polls" ]; do
	kill -0 "$pid" 2>/dev/null || exit 0
	sleep "$psleep"
	i=$((i + 1))
done
kill -KILL "$pid" 2>/dev/null || true
echo "process $pid did not exit gracefully after SIG$sig; sent SIGKILL" >&2
exit 1
`

	// Args: $1=pkg; "$@"=required binaries
	ensurePkgScript = `
pkg=$1; shift
ok=1
for b in "$@"; do
	command -v -- "$b" >/dev/null 2>&1 || { ok=0; break; }
done
[ "$ok" -eq 1 ] || apk add --no-cache --no-scripts -- "$pkg"
`
)

// daemonConfig describes a background daemon launched inside a Node and polled
// until ready.
type daemonConfig struct {
	label        string
	mkdirs       []string
	cleanPaths   []string
	configPath   string
	configBody   string
	privateCfg   bool
	removeConfig bool
	cmd          []string
	selfDaemon   bool
	logPath      string
	pidPath      string
	readyPattern string
	readyFold    bool
	readySocket  string
	readyCmd     []string
	stopSignal   string
	pollSleep    string
	maxPolls     int
	stopPolls    int
}

func (c daemonConfig) withDefaults() daemonConfig {
	if c.label == "" && len(c.cmd) > 0 {
		c.label = c.cmd[0]
	}
	if c.stopSignal == "" {
		c.stopSignal = "TERM"
	}
	if c.pollSleep == "" {
		c.pollSleep = defaultDaemonPollSleep
	}
	if c.maxPolls <= 0 {
		c.maxPolls = defaultDaemonMaxPolls
	}
	if c.stopPolls <= 0 {
		c.stopPolls = defaultDaemonStopPolls
	}
	return c
}

func (c daemonConfig) validate() error {
	if len(c.cmd) == 0 {
		return fmt.Errorf("daemon %q: command must not be empty", c.label)
	}
	if c.logPath == "" || c.pidPath == "" {
		return fmt.Errorf("daemon %q: logPath and pidPath are required", c.label)
	}
	switch c.stopSignal {
	case "INT", "TERM", "KILL":
	default:
		return fmt.Errorf("daemon %q: unsupported stop signal %q", c.label, c.stopSignal)
	}
	return nil
}

// Daemon represents a running background process inside a Node with idempotent
// Stop and automatic Lab cleanup registration.
type Daemon struct {
	node      *Node
	label     string
	pidFile   string
	signal    string
	pollSleep string
	stopPolls int

	mu      sync.Mutex
	stopped bool
}

// Stop gracefully stops the daemon inside the Node. Safe to call multiple times.
func (d *Daemon) Stop(ctx context.Context) error {
	if d == nil {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.stopped {
		return nil
	}
	if _, err := d.node.Exec(ctx, buildDaemonStopArgs(d.pidFile, d.signal, d.stopPolls, d.pollSleep)); err != nil {
		return fmt.Errorf("stop %s on %s: %w", d.label, d.node.Name, err)
	}
	d.stopped = true
	return nil
}

func (n *Node) startDaemon(ctx context.Context, cfg daemonConfig) (*Daemon, error) {
	cfg = cfg.withDefaults()
	if err := cfg.validate(); err != nil {
		return nil, err
	}

	if len(cfg.mkdirs) > 0 {
		if out, err := n.Exec(ctx, append([]string{"mkdir", "-p", "--"}, cfg.mkdirs...)); err != nil {
			return nil, fmt.Errorf("prepare dirs for %s on %s: %w (output: %s)", cfg.label, n.Name, err, out)
		}
	}
	if len(cfg.cleanPaths) > 0 {
		if out, err := n.Exec(ctx, append([]string{"rm", "-f", "--"}, cfg.cleanPaths...)); err != nil {
			return nil, fmt.Errorf("clean paths for %s on %s: %w (output: %s)", cfg.label, n.Name, err, out)
		}
	}
	if cfg.configPath != "" {
		mode := int64(0o644)
		if cfg.privateCfg {
			mode = 0o600
		}
		if err := n.Container.CopyToContainer(ctx, []byte(cfg.configBody), cfg.configPath, mode); err != nil {
			return nil, fmt.Errorf("copy config %s for %s on %s: %w", cfg.configPath, cfg.label, n.Name, err)
		}
	}

	waitSeparately := cfg.readyPattern == "" && (cfg.readySocket != "" || len(cfg.readyCmd) > 0)
	if cfg.removeConfig && cfg.configPath != "" && waitSeparately {
		defer func() {
			_, _ = n.Exec(ctx, []string{"rm", "-f", "--", cfg.configPath})
		}()
	}

	startArgs := buildDaemonStartArgs(cfg, !waitSeparately)
	if out, err := n.Exec(ctx, startArgs); err != nil {
		return nil, fmt.Errorf("start %s on %s: %w (output: %s)", cfg.label, n.Name, err, out)
	}

	if waitSeparately {
		waitArgs := buildDaemonWaitArgs(cfg)
		if out, err := n.Exec(ctx, waitArgs); err != nil {
			return nil, fmt.Errorf("start %s on %s: %w (output: %s)", cfg.label, n.Name, err, out)
		}
	}

	d := &Daemon{
		node:      n,
		label:     cfg.label,
		pidFile:   cfg.pidPath,
		signal:    cfg.stopSignal,
		pollSleep: cfg.pollSleep,
		stopPolls: cfg.stopPolls,
	}
	n.onCleanup(func(cleanupCtx context.Context) {
		_ = d.Stop(cleanupCtx)
	})
	return d, nil
}

func buildDaemonStartArgs(cfg daemonConfig, removeInStart bool) []string {
	self := "0"
	if cfg.selfDaemon {
		self = "1"
	}
	rmcfg := ""
	if cfg.removeConfig && removeInStart {
		rmcfg = cfg.configPath
	}
	fold := "0"
	if cfg.readyFold {
		fold = "1"
	}
	args := make([]string, 0, 11+len(cfg.cmd))
	args = append(args,
		"sh", "-c", daemonStartScript, "_",
		cfg.logPath,
		cfg.pidPath,
		self,
		rmcfg,
		fold,
		cfg.readyPattern,
		strconv.Itoa(cfg.maxPolls),
		cfg.pollSleep,
	)
	return append(args, cfg.cmd...)
}

func buildDaemonWaitArgs(cfg daemonConfig) []string {
	args := make([]string, 0, 8+len(cfg.readyCmd))
	args = append(args,
		"sh", "-c", daemonWaitScript, "_",
		cfg.logPath,
		cfg.pidPath,
		cfg.readySocket,
		strconv.Itoa(cfg.maxPolls),
		cfg.pollSleep,
	)
	return append(args, cfg.readyCmd...)
}

func buildDaemonStopArgs(pidFile, sig string, maxPolls int, pollSleep string) []string {
	return []string{
		"sh", "-c", daemonStopScript, "_",
		pidFile,
		sig,
		strconv.Itoa(maxPolls),
		pollSleep,
	}
}

func buildEnsurePkgArgs(pkg string, checkBins ...string) []string {
	args := make([]string, 0, 4+len(checkBins))
	args = append(args, "sh", "-c", ensurePkgScript, "_", pkg)
	return append(args, checkBins...)
}

// sanitizeName converts s into a safe lowercase filename segment containing
// only [a-z0-9.-], stripping leading dots or hyphens.
func sanitizeName(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range strings.ToLower(s) {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '-':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	out := strings.TrimLeft(b.String(), ".-")
	if out == "" {
		return "item"
	}
	return out
}
