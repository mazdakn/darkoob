package util

import (
	"fmt"
	"log/slog"
	"strings"
)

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
