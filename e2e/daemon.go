package e2e

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"sync"
)

const (
	defaultDaemonStopSignal = "INT"
	defaultDaemonPollSleep  = "0.02"
	defaultDaemonMaxPolls   = 100
	defaultDaemonStopPolls  = 100
)

// Static POSIX shell scripts invoked with `sh -c <script> _ <args...>`.
// All dynamic values are passed as positional parameters so no caller input is
// ever interpolated into shell code.
const (
	// Args: $1=log $2=pid $3=pattern $4=polls $5=sleep; "$@"=cmd argv
	daemonStartScript = `
log=$1; pid=$2; pat=$3; polls=$4; psleep=$5
shift 5
rm -f -- "$log" "$pid"
"$@" </dev/null >"$log" 2>&1 &
p=$!
echo "$p" >"$pid"
if [ -n "$pat" ]; then
	i=0
	while [ "$i" -lt "$polls" ]; do
		grep -Fq -- "$pat" "$log" >/dev/null 2>&1 && exit 0
		alive=1
		if ! kill -0 "$p" 2>/dev/null; then
			alive=0
		elif [ -r "/proc/$p/stat" ]; then
			case "$(cat "/proc/$p/stat" 2>/dev/null)" in
				*") Z "*) alive=0 ;;
			esac
		fi
		if [ "$alive" -eq 0 ]; then
			grep -Fq -- "$pat" "$log" >/dev/null 2>&1 && exit 0
			[ -f "$log" ] && cat -- "$log" >&2
			exit 1
		fi
		sleep "$psleep"
		i=$((i + 1))
	done
	kill -TERM "$p" 2>/dev/null || true
	[ -f "$log" ] && cat -- "$log" >&2
	exit 1
fi
`

	// Args: $1=pidFile $2=signal $3=polls $4=sleep
	daemonStopScript = `
pidfile=$1; sig=$2; polls=$3; psleep=$4
[ -f "$pidfile" ] || exit 0
pid=$(cat -- "$pidfile")
[ -n "$pid" ] || { rm -f -- "$pidfile"; exit 0; }
kill "-$sig" "$pid" 2>/dev/null || true
i=0
while [ "$i" -lt "$polls" ]; do
	alive=1
	if ! kill -0 "$pid" 2>/dev/null; then
		alive=0
	elif [ -r "/proc/$pid/stat" ]; then
		case "$(cat "/proc/$pid/stat" 2>/dev/null)" in
			*") Z "*) alive=0 ;;
		esac
	fi
	if [ "$alive" -eq 0 ]; then
		rm -f -- "$pidfile"
		exit 0
	fi
	sleep "$psleep"
	i=$((i + 1))
done
kill -KILL "$pid" 2>/dev/null || true
rm -f -- "$pidfile"
echo "process $pid did not exit gracefully after SIG$sig; sent SIGKILL" >&2
exit 1
`
)

// Daemon represents a running background process inside a Node with idempotent
// Stop and automatic Lab cleanup registration.
type Daemon struct {
	node    *Node
	label   string
	pidFile string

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
	if out, err := d.node.Exec(ctx, buildDaemonStopArgs(d.pidFile, defaultDaemonStopSignal, defaultDaemonStopPolls, defaultDaemonPollSleep)); err != nil {
		if strings.Contains(out, "sent SIGKILL") {
			d.stopped = true
		}
		return fmt.Errorf("stop %s on %s: %w", d.label, d.node.Name, err)
	}
	d.stopped = true
	return nil
}

func (n *Node) startDaemon(ctx context.Context, label, logPath, pidPath, readyPattern string, cmd ...string) (*Daemon, error) {
	if _, err := n.Exec(ctx, buildDaemonStartArgs(logPath, pidPath, readyPattern, defaultDaemonMaxPolls, defaultDaemonPollSleep, cmd)); err != nil {
		return nil, fmt.Errorf("start %s on %s: %w", label, n.Name, err)
	}

	d := &Daemon{
		node:    n,
		label:   label,
		pidFile: pidPath,
	}
	n.onCleanup(func(cleanupCtx context.Context) {
		_ = d.Stop(cleanupCtx)
	})
	return d, nil
}

func buildDaemonStartArgs(logPath, pidPath, readyPattern string, maxPolls int, pollSleep string, cmd []string) []string {
	args := make([]string, 0, 8+len(cmd))
	args = append(args,
		"sh", "-c", daemonStartScript, "_",
		logPath,
		pidPath,
		readyPattern,
		strconv.Itoa(maxPolls),
		pollSleep,
	)
	return append(args, cmd...)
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
