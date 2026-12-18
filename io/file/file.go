// Package file provides a file/stdio Output I/O module for darkoob.
//
// Each packet's Payload is written directly to an os.File, standard stream
// ("-" / "stdout" / "stderr"), or custom io.Writer, with optional per-packet
// delimiter, append mode, fsync, and packet count cap. When neither WithPath
// nor WithWriter is provided, Writer defaults to os.Stdout ("-").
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

// Option configures a Writer.
type Option func(*config) error

type config struct {
	name       string
	path       string
	writer     io.Writer
	appendMode bool
	delimiter  []byte
	syncWrites bool
	maxPackets int
}

// WithName sets the module name returned by Writer.Name.
func WithName(name string) Option {
	return func(c *config) error {
		if name == "" {
			return fmt.Errorf("file name must not be empty")
		}
		c.name = name
		return nil
	}
}

// WithPath sets the output destination path. The special values "-" and
// "stdout" write to os.Stdout, and "stderr" writes to os.Stderr (without
// closing them on Close). Any other path is opened as a file on disk.
func WithPath(path string) Option {
	return func(c *config) error {
		if path == "" {
			return fmt.Errorf("file path must not be empty")
		}
		c.path = path
		return nil
	}
}

// WithWriter directs output to an arbitrary io.Writer (for example a buffer,
// pipe, or caller-managed *os.File). Close will not close w.
func WithWriter(w io.Writer) Option {
	return func(c *config) error {
		if w == nil {
			return fmt.Errorf("file writer must not be nil")
		}
		c.writer = w
		return nil
	}
}

// WithAppend controls whether files opened via WithPath are opened in append
// mode (O_APPEND) instead of truncating existing contents (O_TRUNC). Ignored
// for stdout, stderr, and WithWriter. Defaults to false.
func WithAppend(enabled bool) Option {
	return func(c *config) error {
		c.appendMode = enabled
		return nil
	}
}

// WithDelimiter sets an optional byte sequence appended after each packet
// payload (for example []byte("\n")). Defaults to empty (raw payloads).
func WithDelimiter(delim []byte) Option {
	return func(c *config) error {
		c.delimiter = bytes.Clone(delim)
		return nil
	}
}

// WithSync controls whether the underlying file is fsynced after each packet
// write. Non-regular files (such as stdout, stderr, pipes, or /dev/null) do
// not invoke Sync. Defaults to false.
func WithSync(enabled bool) Option {
	return func(c *config) error {
		c.syncWrites = enabled
		return nil
	}
}

// WithMaxPackets caps the number of packets written (0 = unlimited).
// Additional packets written after reaching the limit are ignored cleanly.
func WithMaxPackets(n int) Option {
	return func(c *config) error {
		if n < 0 {
			return fmt.Errorf("file max_packets must be non-negative, got %d", n)
		}
		c.maxPackets = n
		return nil
	}
}

// WithLogger is accepted for option symmetry with other I/O modules.
func WithLogger(_ *slog.Logger) Option {
	return func(_ *config) error {
		return nil
	}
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

// New creates a file Writer. When neither WithPath nor WithWriter is provided,
// output defaults to os.Stdout ("-").
func New(opts ...Option) (*Writer, error) {
	cfg := config{
		name: "file",
	}
	for _, opt := range opts {
		if opt == nil {
			return nil, fmt.Errorf("file option must not be nil")
		}
		if err := opt(&cfg); err != nil {
			return nil, err
		}
	}

	if cfg.path != "" && cfg.writer != nil {
		return nil, fmt.Errorf("file %q: specify either WithPath or WithWriter, not both", cfg.name)
	}

	var (
		dst       io.Writer
		ownedFile *os.File
		sf        syncer
		path      = cfg.path
	)

	if cfg.writer != nil {
		dst = cfg.writer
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
			if cfg.appendMode {
				flags |= os.O_APPEND
			} else {
				flags |= os.O_TRUNC
			}
			f, err := os.OpenFile(path, flags, 0o644)
			if err != nil {
				return nil, fmt.Errorf("file %q: open %q: %w", cfg.name, path, err)
			}
			dst = f
			ownedFile = f
			sf = resolveSyncer(f)
		}
	}

	return &Writer{
		name:       cfg.name,
		path:       path,
		delimiter:  cfg.delimiter,
		syncWrites: cfg.syncWrites,
		maxPackets: uint64(cfg.maxPackets),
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
