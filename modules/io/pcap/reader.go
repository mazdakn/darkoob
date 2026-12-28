package pcap

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"sync"
	"time"

	"github.com/mazdakn/darkoob/engine"
	"github.com/mazdakn/darkoob/internal/netutil"
	"github.com/mazdakn/darkoob/net/packet"
)

const (
	pcapMagicNanosec uint32 = 0xa1b23c4d
	maxRecordBytes   uint32 = 16 << 20 // 16 MiB safety cap per pcap record

	// LinkTypeNull is BSD loopback encapsulation (4-byte address family header).
	LinkTypeNull uint32 = 0
	// LinkTypeLinuxSLL is Linux "cooked" capture encapsulation (tcpdump -i any).
	LinkTypeLinuxSLL uint32 = 113

	ethHeaderLen      = 14
	linuxSLLHeaderLen = 16
	ethTypeIPv4       = 0x0800
	ethTypeIPv6       = 0x86dd
	ethTypeVLAN       = 0x8100
	ethTypeQinQ       = 0x88a8
)

// ReaderConfig configures a libpcap Input Reader. Zero values apply safe defaults.
type ReaderConfig struct {
	Name       string
	Path       string
	Reader     io.Reader
	MaxPackets int
	Realtime   bool
	Logger     *slog.Logger
}

// Validate checks c for invalid field values without opening files.
func (c ReaderConfig) Validate() error {
	return validatePCAPConfig("pcap reader", "pcap-reader", c.Name, c.Path, c.Reader != nil, "reader", "Reader", c.MaxPackets)
}

type readDeadliner interface {
	SetReadDeadline(time.Time) error
}

// Reader is a pure-Go libpcap (.pcap) engine.Input that decodes classic
// microsecond and nanosecond .pcap streams (little- or big-endian) into
// darkoob Packets for offline replay and pipeline testing.
type Reader struct {
	name       string
	path       string
	snapLen    uint32
	linkType   uint32
	byteOrder  binary.ByteOrder
	nanoSec    bool
	maxPackets int
	realtime   bool
	logger     *slog.Logger

	r         *bufio.Reader
	deadliner readDeadliner
	ownedFile *os.File
	closeOnce sync.Once
}

var (
	_ engine.Input          = (*Reader)(nil)
	_ engine.StatusReporter = (*Reader)(nil)
	_ io.Closer             = (*Reader)(nil)
)

// NewReader opens a .pcap file (or adopts cfg.Reader), validates its 24-byte
// libpcap global header, and returns a ready-to-run Reader.
func NewReader(cfg ReaderConfig) (*Reader, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if cfg.Name == "" {
		cfg.Name = "pcap-reader"
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}

	var (
		src       io.Reader
		ownedFile *os.File
	)
	if cfg.Reader != nil {
		src = cfg.Reader
	} else {
		f, err := os.Open(cfg.Path)
		if err != nil {
			return nil, fmt.Errorf("pcap reader %q: open %q: %w", cfg.Name, cfg.Path, err)
		}
		if info, statErr := f.Stat(); statErr == nil && info.IsDir() {
			_ = f.Close()
			return nil, fmt.Errorf("pcap reader %q: %q is a directory", cfg.Name, cfg.Path)
		}
		src = f
		ownedFile = f
	}

	ok := false
	defer func() {
		if !ok && ownedFile != nil {
			_ = ownedFile.Close()
		}
	}()

	br := bufio.NewReaderSize(src, defaultWriteBuf)
	var hdr [globalHeaderSize]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return nil, fmt.Errorf("pcap reader %q: read global header: %w", cfg.Name, err)
	}

	order, nano, err := parseMagic(hdr[0:4])
	if err != nil {
		return nil, fmt.Errorf("pcap reader %q: %w", cfg.Name, err)
	}

	snapLen := order.Uint32(hdr[16:20])
	linkType := order.Uint32(hdr[20:24])

	dl, _ := src.(readDeadliner)

	ok = true
	return &Reader{
		name:       cfg.Name,
		path:       cfg.Path,
		snapLen:    snapLen,
		linkType:   linkType,
		byteOrder:  order,
		nanoSec:    nano,
		maxPackets: cfg.MaxPackets,
		realtime:   cfg.Realtime,
		logger:     cfg.Logger,
		r:          br,
		deadliner:  dl,
		ownedFile:  ownedFile,
	}, nil
}

func parseMagic(b []byte) (binary.ByteOrder, bool, error) {
	switch binary.LittleEndian.Uint32(b) {
	case pcapMagicMicrosec:
		return binary.LittleEndian, false, nil
	case pcapMagicNanosec:
		return binary.LittleEndian, true, nil
	case 0xd4c3b2a1:
		return binary.BigEndian, false, nil
	case 0x4d3cb2a1:
		return binary.BigEndian, true, nil
	default:
		return nil, false, fmt.Errorf("unsupported pcap magic %x", b)
	}
}

// Name returns the module name.
func (r *Reader) Name() string { return r.name }

// Path returns the configured input file path (empty when constructed with Reader).
func (r *Reader) Path() string { return r.path }

// SnapLen returns the snapshot length declared in the pcap global header.
func (r *Reader) SnapLen() uint32 { return r.snapLen }

// LinkType returns the libpcap LINKTYPE/DLT declared in the pcap global header.
func (r *Reader) LinkType() uint32 { return r.linkType }

// Status returns the reader's startup log message and attributes.
func (r *Reader) Status() (string, []slog.Attr) {
	return "pcap reader active", []slog.Attr{
		slog.String("path", r.path),
		slog.Uint64("link_type", uint64(r.linkType)),
	}
}

// Run reads packet records from the .pcap stream and emits decoded darkoob
// Packets until EOF, MaxPackets is reached, or ctx is canceled.
func (r *Reader) Run(ctx context.Context, emit engine.EmitFunc) error {
	if emit == nil {
		return fmt.Errorf("pcap reader %q: emit function must not be nil", r.name)
	}

	if r.deadliner != nil {
		stopWake := netutil.WakeOnCancel(ctx,
			func() { _ = r.deadliner.SetReadDeadline(time.Time{}) },
			func() { _ = r.deadliner.SetReadDeadline(time.Now()) },
		)
		defer stopWake()
	}

	var (
		recHdr  [packetHeaderSize]byte
		buf     []byte
		emitted int
		hasPrev bool
		prevTS  time.Time
	)

	for {
		if ctx.Err() != nil {
			return nil
		}

		if err := r.readFull(ctx, recHdr[:]); err != nil {
			if errors.Is(err, io.EOF) || ctx.Err() != nil || errors.Is(err, os.ErrClosed) || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return fmt.Errorf("pcap reader %q: read packet header: %w", r.name, err)
		}

		tsSec := int64(r.byteOrder.Uint32(recHdr[0:4]))
		tsSub := int64(r.byteOrder.Uint32(recHdr[4:8]))
		inclLen := r.byteOrder.Uint32(recHdr[8:12])
		origLen := r.byteOrder.Uint32(recHdr[12:16])

		if inclLen > maxRecordBytes {
			return fmt.Errorf("pcap reader %q: packet length %d exceeds maximum %d", r.name, inclLen, maxRecordBytes)
		}

		if uint32(cap(buf)) < inclLen {
			buf = make([]byte, inclLen)
		} else {
			buf = buf[:inclLen]
		}
		if err := r.readFull(ctx, buf); err != nil {
			if ctx.Err() != nil || errors.Is(err, os.ErrClosed) || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return fmt.Errorf("pcap reader %q: read packet payload (%d bytes): %w", r.name, inclLen, err)
		}

		var ts time.Time
		if r.nanoSec {
			ts = time.Unix(tsSec, tsSub)
		} else {
			ts = time.Unix(tsSec, tsSub*1000)
		}

		if r.realtime {
			if hasPrev {
				if delta := ts.Sub(prevTS); delta > 0 {
					timer := time.NewTimer(delta)
					select {
					case <-ctx.Done():
						timer.Stop()
						return nil
					case <-timer.C:
					}
				}
			}
			if !hasPrev || ts.After(prevTS) {
				prevTS = ts
				hasPrev = true
			}
		}

		pkt := r.decodeFrame(buf, origLen, ts)
		if err := emit(ctx, pkt); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			r.logger.Error("pcap reader emit error", "module", r.name, "err", err)
		}

		emitted++
		if r.maxPackets > 0 && emitted >= r.maxPackets {
			return nil
		}
	}
}

func (r *Reader) decodeFrame(raw []byte, origLen uint32, ts time.Time) *packet.Packet {
	if origLen < uint32(len(raw)) {
		origLen = uint32(len(raw))
	}

	var l3 []byte
	switch r.linkType {
	case LinkTypeRaw:
		l3 = raw
	case LinkTypeEthernet:
		l3 = stripEthernet(raw)
	case LinkTypeLinuxSLL:
		l3 = stripLinuxSLL(raw)
	case LinkTypeNull:
		l3 = stripNullLoopback(raw)
	}

	if len(l3) > 0 {
		l3Off := len(raw) - len(l3)
		if pkt, ok := netutil.DecodeRawIPFrame(raw, l3Off, r.linkType, origLen, r.name, ts); ok {
			return pkt
		}
	}

	rawCopy := bytes.Clone(raw)
	var slab struct {
		pkt     packet.Packet
		capture packet.CaptureMeta
	}
	slab.capture = packet.CaptureMeta{
		Raw:         rawCopy,
		Timestamp:   ts,
		LinkType:    r.linkType,
		HasLinkType: true,
		OrigLen:     origLen,
	}
	slab.pkt = packet.Packet{
		Payload:      rawCopy,
		Size:         origLen,
		IngressIface: r.name,
		Capture:      &slab.capture,
	}
	return &slab.pkt
}

func stripEthernet(raw []byte) []byte {
	if len(raw) < ethHeaderLen {
		return nil
	}
	ethType := binary.BigEndian.Uint16(raw[12:14])
	off := ethHeaderLen
	for range 4 {
		if ethType != ethTypeVLAN && ethType != ethTypeQinQ {
			break
		}
		if off+4 > len(raw) {
			return nil
		}
		ethType = binary.BigEndian.Uint16(raw[off+2 : off+4])
		off += 4
	}
	if ethType == ethTypeIPv4 || ethType == ethTypeIPv6 {
		return raw[off:]
	}
	return nil
}

func stripLinuxSLL(raw []byte) []byte {
	if len(raw) < linuxSLLHeaderLen {
		return nil
	}
	protoType := binary.BigEndian.Uint16(raw[14:16])
	if protoType == ethTypeIPv4 || protoType == ethTypeIPv6 {
		return raw[linuxSLLHeaderLen:]
	}
	return nil
}

func stripNullLoopback(raw []byte) []byte {
	if len(raw) < 4 {
		return nil
	}
	// BSD loopback header holds AF_INET (2) or AF_INET6 (24/28/30) in host byte order.
	afLE := binary.LittleEndian.Uint32(raw[0:4])
	afBE := binary.BigEndian.Uint32(raw[0:4])
	if afLE == 2 || afLE == 24 || afLE == 28 || afLE == 30 ||
		afBE == 2 || afBE == 24 || afBE == 28 || afBE == 30 {
		return raw[4:]
	}
	return nil
}

// Close closes the underlying file when opened via Path. Safe to call multiple times.
func (r *Reader) Close() error {
	var closeErr error
	r.closeOnce.Do(func() {
		if r.ownedFile != nil {
			_ = r.ownedFile.SetReadDeadline(time.Now())
			closeErr = r.ownedFile.Close()
		}
	})
	return closeErr
}

func (r *Reader) readFull(ctx context.Context, dst []byte) error {
	off := 0
	for off < len(dst) {
		n, err := r.r.Read(dst[off:])
		off += n
		if err == nil {
			continue
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if isReadTimeout(err) && r.deadliner != nil {
			_ = r.deadliner.SetReadDeadline(time.Time{})
			continue
		}
		if errors.Is(err, io.EOF) && off > 0 {
			return io.ErrUnexpectedEOF
		}
		return err
	}
	return nil
}

func isReadTimeout(err error) bool {
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}
