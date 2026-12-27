// Package pcap provides a libpcap (.pcap) Output I/O module for darkoob.
//
// Packets with Packet.Capture.Raw (such as those emitted by modules/io/afpacket)
// are written verbatim with their capture timestamp and original length. For L4
// UDP packets without raw capture bytes (such as packets tapped from
// modules/io/udp.Server via a FanOut), Writer synthesizes a valid Raw IPv4/IPv6
// + UDP frame when using LinkTypeRaw.
package pcap

import (
	"bufio"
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

	"github.com/mazdakn/darkoob/engine"
	"github.com/mazdakn/darkoob/internal/netutil"
	"github.com/mazdakn/darkoob/net/packet"
)

const (
	pcapMagicMicrosec uint32 = 0xa1b2c3d4
	pcapVersionMajor  uint16 = 2
	pcapVersionMinor  uint16 = 4
	globalHeaderSize         = 24
	packetHeaderSize         = 16
	defaultSnapLen    uint32 = 65535
	defaultScratchCap        = 4096
	defaultWriteBuf          = 64 * 1024
)

type syncer interface {
	Sync() error
}

var scratchPool = sync.Pool{
	New: func() any {
		b := make([]byte, 0, defaultScratchCap)
		return &b
	},
}

// Standard libpcap LINKTYPE / DLT values.
const (
	LinkTypeEthernet uint32 = 1
	LinkTypeRaw             = netutil.LinkTypeRaw
)

// ParseLinkType parses a libpcap link type name ("raw", "ethernet", "null")
// or numeric LINKTYPE/DLT identifier.
func ParseLinkType(s string) (uint32, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "raw":
		return LinkTypeRaw, nil
	case "ethernet", "eth":
		return LinkTypeEthernet, nil
	case "null", "loopback":
		return LinkTypeNull, nil
	default:
		n, err := strconv.ParseUint(strings.TrimSpace(s), 10, 32)
		if err != nil {
			return 0, fmt.Errorf("unknown pcap link type %q (supported: raw, ethernet, null, or numeric DLT)", s)
		}
		return uint32(n), nil
	}
}

// Config configures a libpcap Writer. Zero values apply safe defaults.
// Set HasLinkType to true when explicitly selecting LinkTypeNull (0).
type Config struct {
	Name        string
	Path        string
	Writer      io.Writer
	SnapLen     uint32
	LinkType    uint32
	HasLinkType bool
	Sync        bool
	MaxPackets  int
}

func validatePCAPConfig(label, defaultName, name, path string, hasCustom bool, customKind, customField string, maxPackets int) error {
	if name == "" {
		name = defaultName
	}
	if maxPackets < 0 {
		return fmt.Errorf("%s max_packets must be non-negative, got %d", label, maxPackets)
	}
	if path != "" && hasCustom {
		return fmt.Errorf("%s %q: cannot specify both path and custom %s", label, name, customKind)
	}
	if path == "" && !hasCustom {
		return fmt.Errorf("%s %q: requires Path or %s", label, name, customField)
	}
	return nil
}

// Validate checks c for invalid field values without creating files.
func (c Config) Validate() error {
	return validatePCAPConfig("pcap", "pcap", c.Name, c.Path, c.Writer != nil, "writer", "Writer", c.MaxPackets)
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
	buf       *bufio.Writer
	recHdr    [packetHeaderSize]byte
	syncFile  syncer
	ownedFile *os.File
	closed    atomic.Bool

	packetsWritten atomic.Uint64
	closeOnce      sync.Once
}

var (
	_ engine.Output         = (*Writer)(nil)
	_ engine.StatusReporter = (*Writer)(nil)
	_ io.Closer             = (*Writer)(nil)
)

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

// New creates a pcap Writer, opens the target file when Path is used, and
// immediately writes the 24-byte libpcap global header.
func New(cfg Config) (*Writer, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if cfg.Name == "" {
		cfg.Name = "pcap"
	}
	if cfg.SnapLen == 0 {
		cfg.SnapLen = defaultSnapLen
	}
	if !cfg.HasLinkType && cfg.LinkType == 0 {
		cfg.LinkType = LinkTypeRaw
	}

	var (
		dst       io.Writer
		buf       *bufio.Writer
		ownedFile *os.File
		syncFile  syncer
	)
	if cfg.Writer != nil {
		dst = cfg.Writer
		syncFile = resolveSyncer(dst)
	} else {
		f, err := openOutputFile(cfg.Path)
		if err != nil {
			return nil, fmt.Errorf("pcap %q: create %q: %w", cfg.Name, cfg.Path, err)
		}
		ownedFile = f
		syncFile = resolveSyncer(f)
		if !cfg.Sync {
			buf = bufio.NewWriterSize(f, defaultWriteBuf)
			dst = buf
		} else {
			dst = f
		}
	}

	ok := false
	defer func() {
		if !ok && ownedFile != nil {
			_ = ownedFile.Close()
		}
	}()

	var hdr [globalHeaderSize]byte
	binary.LittleEndian.PutUint32(hdr[0:4], pcapMagicMicrosec)
	binary.LittleEndian.PutUint16(hdr[4:6], pcapVersionMajor)
	binary.LittleEndian.PutUint16(hdr[6:8], pcapVersionMinor)
	// thiszone (8:12) and sigfigs (12:16) are zero.
	binary.LittleEndian.PutUint32(hdr[16:20], cfg.SnapLen)
	binary.LittleEndian.PutUint32(hdr[20:24], cfg.LinkType)

	if _, err := dst.Write(hdr[:]); err != nil {
		return nil, fmt.Errorf("pcap %q: write header: %w", cfg.Name, err)
	}
	if cfg.Sync && syncFile != nil {
		if err := syncFile.Sync(); err != nil {
			return nil, fmt.Errorf("pcap %q: sync header: %w", cfg.Name, err)
		}
	}

	ok = true
	return &Writer{
		name:       cfg.Name,
		path:       cfg.Path,
		snapLen:    cfg.SnapLen,
		linkType:   cfg.LinkType,
		syncWrites: cfg.Sync,
		maxPackets: uint64(cfg.MaxPackets),
		w:          dst,
		buf:        buf,
		syncFile:   syncFile,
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
	if sec := ts.Unix(); sec >= 0 {
		if uint64(sec) > math.MaxUint32 {
			tsSec = math.MaxUint32
		} else {
			tsSec = uint32(sec)
		}
		tsUsec = uint32(ts.Nanosecond() / 1000)
	}

	if w.buf != nil {
		w.mu.Lock()
		defer w.mu.Unlock()

		if w.closed.Load() {
			return fmt.Errorf("pcap %q: writer is closed", w.name)
		}
		if w.maxPackets > 0 && w.packetsWritten.Load() >= w.maxPackets {
			return nil
		}
		binary.LittleEndian.PutUint32(w.recHdr[0:4], tsSec)
		binary.LittleEndian.PutUint32(w.recHdr[4:8], tsUsec)
		binary.LittleEndian.PutUint32(w.recHdr[8:12], uint32(inclLen))
		binary.LittleEndian.PutUint32(w.recHdr[12:16], origLen)
		if _, err := w.buf.Write(w.recHdr[:]); err != nil {
			return fmt.Errorf("pcap %q: write: %w", w.name, err)
		}
		if _, err := w.buf.Write(raw); err != nil {
			return fmt.Errorf("pcap %q: write: %w", w.name, err)
		}
		w.packetsWritten.Add(1)
		return nil
	}

	bp := scratchPool.Get().(*[]byte)
	defer scratchPool.Put(bp)

	need := packetHeaderSize + inclLen
	dst := (*bp)[:0]
	if cap(dst) < need {
		dst = make([]byte, need)
		*bp = dst
	} else {
		dst = dst[:need]
	}
	binary.LittleEndian.PutUint32(dst[0:4], tsSec)
	binary.LittleEndian.PutUint32(dst[4:8], tsUsec)
	binary.LittleEndian.PutUint32(dst[8:12], uint32(inclLen))
	binary.LittleEndian.PutUint32(dst[12:16], origLen)
	copy(dst[packetHeaderSize:], raw)

	w.mu.Lock()
	defer w.mu.Unlock()

	if w.closed.Load() {
		return fmt.Errorf("pcap %q: writer is closed", w.name)
	}
	if w.maxPackets > 0 && w.packetsWritten.Load() >= w.maxPackets {
		return nil
	}

	if _, err := w.w.Write(dst); err != nil {
		return fmt.Errorf("pcap %q: write: %w", w.name, err)
	}
	if w.syncWrites && w.syncFile != nil {
		if err := w.syncFile.Sync(); err != nil {
			return fmt.Errorf("pcap %q: sync: %w", w.name, err)
		}
	}

	w.packetsWritten.Add(1)
	return nil
}

// Flush flushes any buffered PCAP data to the underlying output file.
func (w *Writer) Flush() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed.Load() {
		return fmt.Errorf("pcap %q: writer is closed", w.name)
	}
	if w.buf != nil {
		return w.buf.Flush()
	}
	return nil
}

// Close flushes and closes the underlying file (if opened via Path).
// Safe to call multiple times.
func (w *Writer) Close() error {
	var closeErr error
	w.closeOnce.Do(func() {
		w.mu.Lock()
		defer w.mu.Unlock()
		w.closed.Store(true)
		if w.buf != nil {
			if err := w.buf.Flush(); err != nil {
				closeErr = err
			}
		}
		if w.ownedFile != nil {
			if w.syncFile != nil {
				if err := w.syncFile.Sync(); err != nil && closeErr == nil {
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

func (w *Writer) extractFrame(pkt *packet.Packet) ([]byte, uint32, error) {
	if pkt.Capture != nil && len(pkt.Capture.Raw) > 0 {
		if pkt.Capture.HasLinkType && pkt.Capture.LinkType != w.linkType {
			return nil, 0, fmt.Errorf("capture link_type %d does not match pcap link_type %d", pkt.Capture.LinkType, w.linkType)
		}
		origLen := uint32(len(pkt.Capture.Raw))
		if pkt.Capture.OrigLen > origLen {
			origLen = pkt.Capture.OrigLen
		} else if pkt.Size > origLen {
			origLen = pkt.Size
		}
		return pkt.Capture.Raw, origLen, nil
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
	if pkt.Capture != nil && !pkt.Capture.Timestamp.IsZero() {
		return pkt.Capture.Timestamp
	}
	return time.Now()
}
