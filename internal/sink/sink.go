// Package sink provides a thread-safe, syncable, packet-capped byte writer
// shared by file-backed Output I/O modules (io/file, io/pcap).
package sink

import (
	"context"
	"fmt"
	"io"
	"os"
	"sync"
	"sync/atomic"
)

type syncer interface {
	Sync() error
}

const defaultScratchCap = 4096

var scratchPool = sync.Pool{
	New: func() any {
		b := make([]byte, 0, defaultScratchCap)
		return &b
	},
}

// Sink wraps an io.Writer (optionally backed by an owned *os.File) with
// synchronized writes, optional fsync, packet caps, counters, and idempotent Close.
type Sink struct {
	label      string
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

// New constructs a Sink. If ownedFile is non-nil, Close flushes and closes it.
func New(label string, w io.Writer, ownedFile *os.File, syncWrites bool, maxPackets int) *Sink {
	return &Sink{
		label:      label,
		syncWrites: syncWrites,
		maxPackets: uint64(maxPackets),
		w:          w,
		syncFile:   resolveSyncer(w),
		ownedFile:  ownedFile,
	}
}

func resolveSyncer(w io.Writer) syncer {
	if f, ok := w.(*os.File); ok {
		if f == os.Stdout || f == os.Stderr {
			return nil
		}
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

// WriteHeader writes an initial header (e.g., pcap global header) and
// optionally syncs without incrementing packet/byte counters.
func (s *Sink) WriteHeader(data []byte) error {
	if _, err := s.w.Write(data); err != nil {
		return fmt.Errorf("%s: write header: %w", s.label, err)
	}
	if s.syncWrites && s.syncFile != nil {
		if err := s.syncFile.Sync(); err != nil {
			return fmt.Errorf("%s: sync header: %w", s.label, err)
		}
	}
	return nil
}

// Write checks ctx, closed state, and maxPackets, calls build outside the
// lock with a pooled scratch slice to produce the encoded bytes, then writes
// and optionally syncs under the lock.
func (s *Sink) Write(ctx context.Context, build func(dst []byte) ([]byte, error)) error {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	if s.closed.Load() {
		return fmt.Errorf("%s: writer is closed", s.label)
	}
	if s.maxPackets > 0 && s.packetsWritten.Load() >= s.maxPackets {
		return nil
	}

	bp := scratchPool.Get().(*[]byte)
	defer scratchPool.Put(bp)

	data, err := build((*bp)[:0])
	if err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed.Load() {
		return fmt.Errorf("%s: writer is closed", s.label)
	}
	if s.maxPackets > 0 && s.packetsWritten.Load() >= s.maxPackets {
		return nil
	}

	if len(data) > 0 {
		if _, err := s.w.Write(data); err != nil {
			return fmt.Errorf("%s: write: %w", s.label, err)
		}
	}
	if s.syncWrites && s.syncFile != nil {
		if err := s.syncFile.Sync(); err != nil {
			return fmt.Errorf("%s: sync: %w", s.label, err)
		}
	}

	s.packetsWritten.Add(1)
	s.bytesWritten.Add(uint64(len(data)))
	return nil
}

// PacketsWritten returns the number of successfully written packets.
func (s *Sink) PacketsWritten() uint64 { return s.packetsWritten.Load() }

// BytesWritten returns the total bytes written.
func (s *Sink) BytesWritten() uint64 { return s.bytesWritten.Load() }

// Writer returns the underlying io.Writer.
func (s *Sink) Writer() io.Writer { return s.w }

// CanSync reports whether the underlying writer supports fsync/Sync.
func (s *Sink) CanSync() bool { return s.syncFile != nil }

// OwnsFile reports whether the Sink owns an *os.File that Close will close.
func (s *Sink) OwnsFile() bool { return s.ownedFile != nil }

// Close flushes and closes the owned file (if any). Safe to call multiple times.
func (s *Sink) Close() error {
	var closeErr error
	s.closeOnce.Do(func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.closed.Store(true)
		if s.ownedFile != nil {
			if s.syncFile != nil {
				if err := s.syncFile.Sync(); err != nil {
					closeErr = err
				}
			}
			if err := s.ownedFile.Close(); err != nil && closeErr == nil {
				closeErr = err
			}
		}
	})
	return closeErr
}
