// Package pcap provides a libpcap (.pcap) Output I/O module for darkoob.
//
// Packets with Packet.Meta[packet.MetaCaptureRaw] (such as those emitted by
// io/afpacket) are written verbatim with their capture timestamp and original
// length. For L4 UDP packets without raw capture bytes (such as packets tapped
// from io/udpserver via a FanOut), Writer synthesizes a valid Raw IPv4/IPv6 +
// UDP frame when using LinkTypeRaw.
package pcap

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"math"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mazdakn/darkoob/internal/netutil"
	"github.com/mazdakn/darkoob/module"
	"github.com/mazdakn/darkoob/net/packet"
)

const (
	pcapMagicMicrosec uint32 = 0xa1b2c3d4
	pcapVersionMajor  uint16 = 2
	pcapVersionMinor  uint16 = 4
	globalHeaderSize         = 24
	packetHeaderSize         = 16
	defaultSnapLen    uint32 = 65535
)

// Standard libpcap LINKTYPE / DLT values.
const (
	LinkTypeEthernet uint32 = 1
	LinkTypeRaw             = netutil.LinkTypeRaw
)

// ParseLinkType parses a libpcap link type name ("raw", "ethernet") or numeric
// LINKTYPE/DLT identifier.
func ParseLinkType(s string) (uint32, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "raw":
		return LinkTypeRaw, nil
	case "ethernet", "eth":
		return LinkTypeEthernet, nil
	default:
		n, err := strconv.ParseUint(strings.TrimSpace(s), 10, 32)
		if err != nil {
			return 0, fmt.Errorf("unknown pcap link type %q (supported: raw, ethernet, or numeric DLT)", s)
		}
		return uint32(n), nil
	}
}

// Option configures a Writer.
type Option func(*config) error

type config struct {
	name       string
	path       string
	writer     io.Writer
	snapLen    uint32
	linkType   uint32
	syncWrites bool
	maxPackets int
}

// WithName sets the module name returned by Writer.Name.
func WithName(name string) Option {
	return func(c *config) error {
		if name == "" {
			return fmt.Errorf("pcap name must not be empty")
		}
		c.name = name
		return nil
	}
}

// WithPath sets the output .pcap file path to create and write to.
func WithPath(path string) Option {
	return func(c *config) error {
		if path == "" {
			return fmt.Errorf("pcap path must not be empty")
		}
		c.path = path
		return nil
	}
}

// WithSnapLen sets the maximum captured bytes per packet written to the pcap
// stream. Defaults to 65535.
func WithSnapLen(n uint32) Option {
	return func(c *config) error {
		if n == 0 {
			return fmt.Errorf("pcap snaplen must be positive")
		}
		c.snapLen = n
		return nil
	}
}

// WithLinkType sets the libpcap LINKTYPE/DLT header value. Defaults to
// LinkTypeRaw (101).
func WithLinkType(lt uint32) Option {
	return func(c *config) error {
		c.linkType = lt
		return nil
	}
}

// WithSync controls whether the underlying file is fsynced after writing the
// global header and each packet record. Defaults to false.
func WithSync(enabled bool) Option {
	return func(c *config) error {
		c.syncWrites = enabled
		return nil
	}
}

// WithMaxPackets caps the number of packets written to the pcap file
// (0 = unlimited). Additional packets written after reaching the limit are
// ignored cleanly.
func WithMaxPackets(n int) Option {
	return func(c *config) error {
		if n < 0 {
			return fmt.Errorf("pcap max_packets must be non-negative, got %d", n)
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

// Writer is a libpcap Output I/O module that writes darkoob Packets in standard
// .pcap format (microsecond resolution, little-endian).
type Writer struct {
	name       string
	path       string
	snapLen    uint32
	linkType   uint32
	syncWrites bool
	maxPackets uint64

	mu        sync.Mutex
	w         io.Writer
	syncFile  syncer
	ownedFile *os.File
	closed    atomic.Bool

	packetsWritten atomic.Uint64
	closeOnce      sync.Once
}

var (
	_ module.Output = (*Writer)(nil)
	_ io.Closer     = (*Writer)(nil)
)

// New creates a pcap Writer, opens the target file when WithPath is used, and
// immediately writes the 24-byte libpcap global header.
func New(opts ...Option) (*Writer, error) {
	cfg := config{
		name:     "pcap",
		snapLen:  defaultSnapLen,
		linkType: LinkTypeRaw,
	}
	for _, opt := range opts {
		if opt == nil {
			return nil, fmt.Errorf("pcap option must not be nil")
		}
		if err := opt(&cfg); err != nil {
			return nil, err
		}
	}

	if cfg.path != "" && cfg.writer != nil {
		return nil, fmt.Errorf("pcap %q: cannot specify both path and custom writer", cfg.name)
	}
	if cfg.path == "" && cfg.writer == nil {
		return nil, fmt.Errorf("pcap %q: requires WithPath", cfg.name)
	}

	var (
		dst       io.Writer
		ownedFile *os.File
	)
	if cfg.writer != nil {
		dst = cfg.writer
	} else {
		f, err := os.OpenFile(cfg.path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return nil, fmt.Errorf("pcap %q: create %q: %w", cfg.name, cfg.path, err)
		}
		dst = f
		ownedFile = f
	}

	sf := resolveSyncer(dst)

	var hdr [globalHeaderSize]byte
	binary.LittleEndian.PutUint32(hdr[0:4], pcapMagicMicrosec)
	binary.LittleEndian.PutUint16(hdr[4:6], pcapVersionMajor)
	binary.LittleEndian.PutUint16(hdr[6:8], pcapVersionMinor)
	// thiszone (8:12) and sigfigs (12:16) are zero.
	binary.LittleEndian.PutUint32(hdr[16:20], cfg.snapLen)
	binary.LittleEndian.PutUint32(hdr[20:24], cfg.linkType)

	if _, err := dst.Write(hdr[:]); err != nil {
		if ownedFile != nil {
			_ = ownedFile.Close()
		}
		return nil, fmt.Errorf("pcap %q: write global header: %w", cfg.name, err)
	}
	if cfg.syncWrites && sf != nil {
		if err := sf.Sync(); err != nil {
			if ownedFile != nil {
				_ = ownedFile.Close()
			}
			return nil, fmt.Errorf("pcap %q: sync global header: %w", cfg.name, err)
		}
	}

	return &Writer{
		name:       cfg.name,
		path:       cfg.path,
		snapLen:    cfg.snapLen,
		linkType:   cfg.linkType,
		syncWrites: cfg.syncWrites,
		maxPackets: uint64(cfg.maxPackets),
		w:          dst,
		syncFile:   sf,
		ownedFile:  ownedFile,
	}, nil
}

// Name returns the module name.
func (w *Writer) Name() string {
	return w.name
}

// Path returns the configured output file path.
func (w *Writer) Path() string {
	return w.path
}

// SnapLen returns the configured snapshot length.
func (w *Writer) SnapLen() uint32 {
	return w.snapLen
}

// LinkType returns the configured libpcap LINKTYPE/DLT identifier.
func (w *Writer) LinkType() uint32 {
	return w.linkType
}

// Status returns the writer's startup log message and attributes.
func (w *Writer) Status() (string, []slog.Attr) {
	return "pcap writer active", []slog.Attr{
		slog.String("path", w.path),
		slog.Uint64("link_type", uint64(w.linkType)),
	}
}

// Write encodes pkt as a libpcap packet record and writes it to the output.
// Write is safe for concurrent use.
func (w *Writer) Write(ctx context.Context, pkt *packet.Packet) error {
	if pkt == nil {
		return fmt.Errorf("pcap %q: nil packet", w.name)
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	if w.closed.Load() {
		return fmt.Errorf("pcap %q: writer is closed", w.name)
	}
	if w.maxPackets > 0 && w.packetsWritten.Load() >= w.maxPackets {
		return nil
	}

	raw, origLen, err := w.extractFrame(pkt)
	if err != nil {
		return fmt.Errorf("pcap %q: %w", w.name, err)
	}

	inclLen := len(raw)
	if uint64(inclLen) > uint64(w.snapLen) {
		inclLen = int(w.snapLen)
		raw = raw[:inclLen]
	}
	if uint64(origLen) < uint64(inclLen) {
		origLen = uint32(inclLen)
	}

	ts := extractTimestamp(pkt)
	var tsSec, tsUsec uint32
	if sec := ts.Unix(); sec > 0 {
		if uint64(sec) > math.MaxUint32 {
			tsSec = math.MaxUint32
		} else {
			tsSec = uint32(sec)
		}
		tsUsec = uint32(ts.Nanosecond() / 1000)
	}

	record := make([]byte, packetHeaderSize+inclLen)
	binary.LittleEndian.PutUint32(record[0:4], tsSec)
	binary.LittleEndian.PutUint32(record[4:8], tsUsec)
	binary.LittleEndian.PutUint32(record[8:12], uint32(inclLen))
	binary.LittleEndian.PutUint32(record[12:16], origLen)
	copy(record[packetHeaderSize:], raw)

	w.mu.Lock()
	defer w.mu.Unlock()

	if w.closed.Load() {
		return fmt.Errorf("pcap %q: writer is closed", w.name)
	}
	if w.maxPackets > 0 && w.packetsWritten.Load() >= w.maxPackets {
		return nil
	}

	if _, err := w.w.Write(record); err != nil {
		return fmt.Errorf("pcap %q: write packet: %w", w.name, err)
	}
	if w.syncWrites && w.syncFile != nil {
		if err := w.syncFile.Sync(); err != nil {
			return fmt.Errorf("pcap %q: sync packet: %w", w.name, err)
		}
	}
	w.packetsWritten.Add(1)
	return nil
}

// Close flushes and closes the underlying file (if opened via WithPath).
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

func (w *Writer) extractFrame(pkt *packet.Packet) ([]byte, uint32, error) {
	if rawVal, ok := pkt.GetMeta(packet.MetaCaptureRaw); ok {
		if raw, ok := rawVal.([]byte); ok && len(raw) > 0 {
			if ltVal, hasLT := pkt.GetMeta(packet.MetaCaptureLinkType); hasLT {
				if lt, ok := ltVal.(uint32); ok && lt != w.linkType {
					return nil, 0, fmt.Errorf("capture link_type %d does not match pcap link_type %d", lt, w.linkType)
				}
			}
			origLen := uint32(len(raw))
			if origVal, ok := pkt.GetMeta(packet.MetaCaptureOrigLen); ok {
				if n, ok := origVal.(uint32); ok && n > origLen {
					origLen = n
				}
			} else if pkt.Size > origLen {
				origLen = pkt.Size
			}
			return raw, origLen, nil
		}
	}

	if w.linkType == LinkTypeRaw {
		raw, err := netutil.ExtractRawIP(pkt)
		if err != nil {
			return nil, 0, err
		}
		origLen := uint32(len(raw))
		if pkt.Size > origLen {
			origLen = pkt.Size
		}
		return raw, origLen, nil
	}

	if len(pkt.Payload) > 0 {
		origLen := uint32(len(pkt.Payload))
		if pkt.Size > origLen {
			origLen = pkt.Size
		}
		return pkt.Payload, origLen, nil
	}

	return nil, 0, fmt.Errorf("packet has no raw capture bytes or payload")
}

func extractTimestamp(pkt *packet.Packet) time.Time {
	if tsVal, ok := pkt.GetMeta(packet.MetaCaptureTimestamp); ok {
		if ts, ok := tsVal.(time.Time); ok && !ts.IsZero() {
			return ts
		}
	}
	return time.Now()
}
