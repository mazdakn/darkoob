package util

import (
	"fmt"
	"log/slog"
	"strings"
	"sync/atomic"
	"time"
)

var throttleEpoch = time.Now()

// LogThrottle rate-limits repetitive hot-path log events (such as capacity
// rejections under flood) and tracks how many events were suppressed between
// emitted log entries. Zero value uses a 5-second interval.
type LogThrottle struct {
	interval   int64
	lastLog    atomic.Int64 // monotonic ns since throttleEpoch + 1 (0 = never)
	suppressed atomic.Uint64
}

// NewLogThrottle constructs a LogThrottle that allows at most one log entry
// per interval.
func NewLogThrottle(interval time.Duration) LogThrottle {
	return LogThrottle{interval: int64(interval)}
}

// Allow reports whether a log entry should be emitted now. When true,
// suppressed returns the number of events dropped since the previous emitted
// log entry.
func (t *LogThrottle) Allow() (ok bool, suppressed uint64) {
	interval := t.interval
	if interval <= 0 {
		interval = int64(5 * time.Second)
	}
	now := int64(time.Since(throttleEpoch)) + 1
	last := t.lastLog.Load()
	if last != 0 && now-last < interval {
		t.suppressed.Add(1)
		return false, 0
	}
	if t.lastLog.CompareAndSwap(last, now) {
		return true, t.suppressed.Swap(0)
	}
	t.suppressed.Add(1)
	return false, 0
}

// ParseLogLevel parses a canonical log level name ("debug", "info", "warn",
// "error"). An empty string defaults to slog.LevelInfo.
func ParseLogLevel(level string) (slog.Level, error) {
	switch strings.ToLower(level) {
	case "", "info":
		return slog.LevelInfo, nil
	case "debug":
		return slog.LevelDebug, nil
	case "warn":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return 0, fmt.Errorf("invalid log level %q (supported: debug, info, warn, error)", level)
	}
}
