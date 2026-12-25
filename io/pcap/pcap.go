// Package pcap provides a libpcap (.pcap) Output I/O module for darkoob.
//
// Packets with Packet.Meta[packet.MetaCaptureRaw] (such as those emitted by
// io/afpacket) are written verbatim with their capture timestamp and original
// length. For L4 UDP packets without raw capture bytes (such as packets tapped
// from io/udp.Server via a FanOut), Writer synthesizes a valid Raw IPv4/IPv6 +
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
	"time"

	"github.com/mazdakn/darkoob/engine"
	"github.com/mazdakn/darkoob/internal/netutil"
	"github.com/mazdakn/darkoob/internal/sink"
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

// Config configures a libpcap Writer. Zero values apply safe defaults.
type Config struct {
	Name       string
	Path       string
	Writer     io.Writer
	SnapLen    uint32
	LinkType   uint32
	Sync       bool
	MaxPackets int
}

// Validate checks c for invalid field values without creating files.
func (c Config) Validate() error {
	name := c.Name
	if name == "" {
		name = "pcap"
	}
	if c.MaxPackets < 0 {
		return fmt.Errorf("pcap max_packets must be non-negative, got %d", c.MaxPackets)
	}
	if c.Path != "" && c.Writer != nil {
		return fmt.Errorf("pcap %q: cannot specify both path and custom writer", name)
	}
	if c.Path == "" && c.Writer == nil {
		return fmt.Errorf("pcap %q: requires Path or Writer", name)
	}
	return nil
}

// Writer is a libpcap Output I/O module that writes darkoob Packets in standard
// .pcap format (microsecond resolution, little-endian).
type Writer struct {
	name     string
	path     string
	snapLen  uint32
	linkType uint32
	sink     *sink.Sink
}

var (
	_ engine.Output         = (*Writer)(nil)
	_ engine.StatusReporter = (*Writer)(nil)
	_ io.Closer             = (*Writer)(nil)
)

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
	if cfg.LinkType == 0 {
		cfg.LinkType = LinkTypeRaw
	}

	var (
		dst       io.Writer
		ownedFile *os.File
	)
	if cfg.Writer != nil {
		dst = cfg.Writer
	} else {
		f, err := os.OpenFile(cfg.Path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return nil, fmt.Errorf("pcap %q: create %q: %w", cfg.Name, cfg.Path, err)
		}
		dst = f
		ownedFile = f
	}

	s := sink.New(fmt.Sprintf("pcap %q", cfg.Name), dst, ownedFile, cfg.Sync, cfg.MaxPackets)

	var hdr [globalHeaderSize]byte
	binary.LittleEndian.PutUint32(hdr[0:4], pcapMagicMicrosec)
	binary.LittleEndian.PutUint16(hdr[4:6], pcapVersionMajor)
	binary.LittleEndian.PutUint16(hdr[6:8], pcapVersionMinor)
	// thiszone (8:12) and sigfigs (12:16) are zero.
	binary.LittleEndian.PutUint32(hdr[16:20], cfg.SnapLen)
	binary.LittleEndian.PutUint32(hdr[20:24], cfg.LinkType)

	if err := s.WriteHeader(hdr[:]); err != nil {
		if ownedFile != nil {
			_ = ownedFile.Close()
		}
		return nil, err
	}

	return &Writer{
		name:     cfg.Name,
		path:     cfg.Path,
		snapLen:  cfg.SnapLen,
		linkType: cfg.LinkType,
		sink:     s,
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
	return w.sink.Write(ctx, func(dst []byte) ([]byte, error) {
		raw, origLen, err := w.extractFrame(pkt)
		if err != nil {
			return nil, fmt.Errorf("pcap %q: %w", w.name, err)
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

		need := packetHeaderSize + inclLen
		if cap(dst) < need {
			dst = make([]byte, need)
		} else {
			dst = dst[:need]
		}
		binary.LittleEndian.PutUint32(dst[0:4], tsSec)
		binary.LittleEndian.PutUint32(dst[4:8], tsUsec)
		binary.LittleEndian.PutUint32(dst[8:12], uint32(inclLen))
		binary.LittleEndian.PutUint32(dst[12:16], origLen)
		copy(dst[packetHeaderSize:], raw)
		return dst, nil
	})
}

// Close flushes and closes the underlying file (if opened via Path).
// Safe to call multiple times.
func (w *Writer) Close() error {
	return w.sink.Close()
}

func (w *Writer) extractFrame(pkt *packet.Packet) ([]byte, uint32, error) {
	if pkt.Meta == nil && pkt.Capture != nil && len(pkt.Capture.Raw) > 0 {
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
	if pkt.Meta == nil && pkt.Capture != nil && !pkt.Capture.Timestamp.IsZero() {
		return pkt.Capture.Timestamp
	}
	if tsVal, ok := pkt.GetMeta(packet.MetaCaptureTimestamp); ok {
		if ts, ok := tsVal.(time.Time); ok && !ts.IsZero() {
			return ts
		}
	}
	return time.Now()
}
