// Package file provides a file/stdio Output I/O module for darkoob.
//
// Each packet's Payload is written directly to an os.File, standard stream
// ("-" / "stdout" / "stderr"), or custom io.Writer, with optional per-packet
// delimiter, append mode, fsync, and packet count cap. When neither Path
// nor Writer is provided, Writer defaults to os.Stdout ("-").
package file

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"

	"github.com/mazdakn/darkoob/engine"
	"github.com/mazdakn/darkoob/internal/sink"
	"github.com/mazdakn/darkoob/net/packet"
)

const (
	// PathStdout selects os.Stdout as the output target.
	PathStdout = "-"
	// PathStdoutName is an alias selecting os.Stdout as the output target.
	PathStdoutName = "stdout"
	// PathStderrName selects os.Stderr as the output target.
	PathStderrName = "stderr"
)

// Config configures a file Writer. Zero values write raw payloads to os.Stdout.
type Config struct {
	Name       string
	Path       string
	Writer     io.Writer
	Append     bool
	Delimiter  []byte
	Sync       bool
	MaxPackets int
}

// Validate checks c for invalid field values without opening or creating files.
func (c Config) Validate() error {
	name := c.Name
	if name == "" {
		name = "file"
	}
	if c.MaxPackets < 0 {
		return fmt.Errorf("file max_packets must be non-negative, got %d", c.MaxPackets)
	}
	if c.Path != "" && c.Writer != nil {
		return fmt.Errorf("file %q: specify either Path or Writer, not both", name)
	}
	return nil
}

// Writer is an Output I/O module that writes packet payloads to a file,
// standard stream (stdout/stderr), or custom io.Writer.
type Writer struct {
	name      string
	path      string
	delimiter []byte
	sink      *sink.Sink
}

var (
	_ engine.Output         = (*Writer)(nil)
	_ engine.StatusReporter = (*Writer)(nil)
	_ io.Closer             = (*Writer)(nil)
)

// New creates a file Writer. When neither Path nor Writer is provided,
// output defaults to os.Stdout ("-").
func New(cfg Config) (*Writer, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if cfg.Name == "" {
		cfg.Name = "file"
	}

	var (
		dst       io.Writer
		ownedFile *os.File
		path      = cfg.Path
	)

	if cfg.Writer != nil {
		dst = cfg.Writer
	} else {
		if path == "" {
			path = PathStdout
		}
		switch path {
		case PathStdout, PathStdoutName:
			dst = os.Stdout
		case PathStderrName:
			dst = os.Stderr
		default:
			flags := os.O_CREATE | os.O_WRONLY
			if cfg.Append {
				flags |= os.O_APPEND
			} else {
				flags |= os.O_TRUNC
			}
			f, err := os.OpenFile(path, flags, 0o644)
			if err != nil {
				return nil, fmt.Errorf("file %q: open %q: %w", cfg.Name, path, err)
			}
			dst = f
			ownedFile = f
		}
	}

	return &Writer{
		name:      cfg.Name,
		path:      path,
		delimiter: bytes.Clone(cfg.Delimiter),
		sink:      sink.New(fmt.Sprintf("file %q", cfg.Name), dst, ownedFile, cfg.Sync, cfg.MaxPackets),
	}, nil
}

// Name returns the module name.
func (w *Writer) Name() string {
	return w.name
}

// Path returns the configured output path ("-", "stdout", "stderr", or a file
// path; empty when constructed with Writer).
func (w *Writer) Path() string {
	return w.path
}

// Status returns the writer's startup log message and attributes.
func (w *Writer) Status() (string, []slog.Attr) {
	return "file writer active", []slog.Attr{
		slog.String("path", w.path),
	}
}

// Write writes pkt.Payload (followed by the optional delimiter) to the target
// output. Write is safe for concurrent use.
func (w *Writer) Write(ctx context.Context, pkt *packet.Packet) error {
	if pkt == nil {
		return fmt.Errorf("file %q: nil packet", w.name)
	}
	return w.sink.Write(ctx, func(dst []byte) ([]byte, error) {
		switch {
		case len(w.delimiter) == 0:
			return pkt.Payload, nil
		case len(pkt.Payload) == 0:
			return w.delimiter, nil
		default:
			dst = append(dst, pkt.Payload...)
			dst = append(dst, w.delimiter...)
			return dst, nil
		}
	})
}

// Close flushes and closes the underlying file when opened via Path.
// Standard streams (stdout/stderr) and caller-supplied writers are not closed.
// Safe to call multiple times.
func (w *Writer) Close() error {
	return w.sink.Close()
}
