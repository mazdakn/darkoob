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
	"sync"
	"sync/atomic"

	"github.com/mazdakn/darkoob/module"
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

type syncer interface {
	Sync() error
}

// Writer is an Output I/O module that writes packet payloads to a file,
// standard stream (stdout/stderr), or custom io.Writer.
type Writer struct {
	name       string
	path       string
	delimiter  []byte
	syncWrites bool
	maxPackets uint64

	mu        sync.Mutex
	w         io.Writer
	syncFile  syncer
	ownedFile *os.File
	closed    atomic.Bool

	packetsWritten atomic.Uint64
	bytesWritten   atomic.Uint64
	closeOnce      sync.Once
}

var (
	_ module.Output = (*Writer)(nil)
	_ io.Closer     = (*Writer)(nil)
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
		sf        syncer
		path      = cfg.Path
	)

	if cfg.Writer != nil {
		dst = cfg.Writer
		sf = resolveSyncer(dst)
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
			sf = resolveSyncer(f)
		}
	}

	return &Writer{
		name:       cfg.Name,
		path:       path,
		delimiter:  bytes.Clone(cfg.Delimiter),
		syncWrites: cfg.Sync,
		maxPackets: uint64(cfg.MaxPackets),
		w:          dst,
		syncFile:   sf,
		ownedFile:  ownedFile,
	}, nil
}

func resolveSyncer(w io.Writer) syncer {
	if f, ok := w.(*os.File); ok {
		if info, err := f.Stat(); err == nil && info.Mode().IsRegular() {
			return f
		}
		return nil
	}
	if s, ok := w.(syncer); ok {
		return s
	}
	return nil
}

// Name returns the module name.
func (w *Writer) Name() string {
	return w.name
}

// Path returns the configured output path ("-", "stdout", "stderr", or a file
// path; empty when constructed with WithWriter).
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
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	if w.closed.Load() {
		return fmt.Errorf("file %q: writer is closed", w.name)
	}
	if w.maxPackets > 0 && w.packetsWritten.Load() >= w.maxPackets {
		return nil
	}

	var data []byte
	switch {
	case len(w.delimiter) == 0:
		data = pkt.Payload
	case len(pkt.Payload) == 0:
		data = w.delimiter
	default:
		data = make([]byte, len(pkt.Payload)+len(w.delimiter))
		copy(data, pkt.Payload)
		copy(data[len(pkt.Payload):], w.delimiter)
	}

	w.mu.Lock()
	defer w.mu.Unlock()

	if w.closed.Load() {
		return fmt.Errorf("file %q: writer is closed", w.name)
	}
	if w.maxPackets > 0 && w.packetsWritten.Load() >= w.maxPackets {
		return nil
	}

	if len(data) > 0 {
		if _, err := w.w.Write(data); err != nil {
			return fmt.Errorf("file %q: write payload: %w", w.name, err)
		}
	}
	if w.syncWrites && w.syncFile != nil {
		if err := w.syncFile.Sync(); err != nil {
			return fmt.Errorf("file %q: sync: %w", w.name, err)
		}
	}

	w.packetsWritten.Add(1)
	w.bytesWritten.Add(uint64(len(data)))
	return nil
}

// Close flushes and closes the underlying file when opened via WithPath.
// Standard streams (stdout/stderr) and caller-supplied writers are not closed.
// Safe to call multiple times.
func (w *Writer) Close() error {
	var closeErr error
	w.closeOnce.Do(func() {
		w.mu.Lock()
		defer w.mu.Unlock()
		w.closed.Store(true)
		if w.ownedFile != nil {
			if w.syncFile != nil {
				if err := w.syncFile.Sync(); err != nil {
					closeErr = err
				}
			}
			if err := w.ownedFile.Close(); err != nil && closeErr == nil {
				closeErr = err
			}
		}
	})
	return closeErr
}
