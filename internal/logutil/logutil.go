// Package logutil provides canonical log-level parsing and stderr logger
// construction shared by cmd/darkoob and config.
package logutil

import (
	"fmt"
	"log/slog"
	"os"
	"strings"
)

// ParseLevel parses a canonical log level name ("debug", "info", "warn",
// "error"). An empty string defaults to slog.LevelInfo.
func ParseLevel(level string) (slog.Level, error) {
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

// New constructs a structured text logger writing to stderr at the given level
// (empty defaults to "info").
func New(level string) (*slog.Logger, error) {
	lvl, err := ParseLevel(level)
	if err != nil {
		return nil, err
	}
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: lvl})), nil
}
