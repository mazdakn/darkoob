package pcap

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/mazdakn/darkoob/internal/netutil"
	"github.com/mazdakn/darkoob/net/packet"
	"github.com/mazdakn/darkoob/net/proto"
)

type parsedRecord struct {
	tsSec   uint32
	tsUsec  uint32
	inclLen uint32
	origLen uint32
	data    []byte
}

func parsePcapStream(t *testing.T, data []byte) (snapLen uint32, linkType uint32, records []parsedRecord) {
	t.Helper()
	if len(data) < globalHeaderSize {
		t.Fatalf("pcap shorter than global header: %d bytes", len(data))
	}
	if magic := binary.LittleEndian.Uint32(data[0:4]); magic != pcapMagicMicrosec {
		t.Fatalf("magic = %#x; want %#x", magic, pcapMagicMicrosec)
	}
	if maj := binary.LittleEndian.Uint16(data[4:6]); maj != 2 {
		t.Fatalf("version_major = %d; want 2", maj)
	}
	if min := binary.LittleEndian.Uint16(data[6:8]); min != 4 {
		t.Fatalf("version_minor = %d; want 4", min)
	}
	snapLen = binary.LittleEndian.Uint32(data[16:20])
	linkType = binary.LittleEndian.Uint32(data[20:24])

	off := globalHeaderSize
	for off < len(data) {
		if off+packetHeaderSize > len(data) {
			t.Fatalf("truncated packet header at offset %d", off)
		}
		rec := parsedRecord{
			tsSec:   binary.LittleEndian.Uint32(data[off : off+4]),
			tsUsec:  binary.LittleEndian.Uint32(data[off+4 : off+8]),
			inclLen: binary.LittleEndian.Uint32(data[off+8 : off+12]),
			origLen: binary.LittleEndian.Uint32(data[off+12 : off+16]),
		}
		off += packetHeaderSize
		end := off + int(rec.inclLen)
		if end > len(data) {
			t.Fatalf("truncated packet body: need %d bytes, have %d", rec.inclLen, len(data)-off)
		}
		rec.data = bytes.Clone(data[off:end])
		records = append(records, rec)
		off = end
	}
	return snapLen, linkType, records
}

func TestParseLinkType(t *testing.T) {
	tests := []struct {
		in      string
		want    uint32
		wantErr bool
	}{
		{"raw", LinkTypeRaw, false},
		{"RAW", LinkTypeRaw, false},
		{"ethernet", LinkTypeEthernet, false},
		{"eth", LinkTypeEthernet, false},
		{"null", LinkTypeNull, false},
		{"loopback", LinkTypeNull, false},
		{"101", LinkTypeRaw, false},
		{"1", LinkTypeEthernet, false},
		{"0", LinkTypeNull, false},
		{"unknown", 0, true},
		{"-1", 0, true},
	}
	for _, tt := range tests {
		got, err := ParseLinkType(tt.in)
		if tt.wantErr {
			if err == nil {
				t.Errorf("ParseLinkType(%q): expected error", tt.in)
			}
			continue
		}
		if err != nil || got != tt.want {
			t.Errorf("ParseLinkType(%q) = (%d, %v); want (%d, nil)", tt.in, got, err, tt.want)
		}
	}
}

func TestWriterOptionsValidation(t *testing.T) {
	var buf bytes.Buffer

	if _, err := New(Config{MaxPackets: -1, Writer: &buf}); err == nil {
		t.Error("expected error for negative max_packets")
	}
	if _, err := New(Config{}); err == nil {
		t.Error("expected error when neither Path nor Writer is set")
	}
	if _, err := New(Config{Path: filepath.Join(t.TempDir(), "a.pcap"), Writer: &buf}); err == nil {
		t.Error("expected error when both Path and Writer are set")
	}
}

func TestWriterRawCaptureMetadataAndTruncation(t *testing.T) {
	var buf bytes.Buffer
	w, err := New(Config{
		Name:     "cap-out",
		Writer:   &buf,
		SnapLen:  16,
		LinkType: LinkTypeRaw,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = w.Close() }()

	if w.Name() != "cap-out" || w.SnapLen() != 16 || w.LinkType() != LinkTypeRaw {
		t.Fatalf("unexpected getters: name=%q snap=%d lt=%d", w.Name(), w.SnapLen(), w.LinkType())
	}

	ts := time.Unix(1700000123, 456789000)
	rawBytes := bytes.Repeat([]byte{0xab}, 32)
	pkt := &packet.Packet{
		Proto: proto.UDP,
		Size:  40,
		Capture: &packet.CaptureMeta{
			Raw:       rawBytes,
			Timestamp: ts,
			OrigLen:   48,
		},
	}

	if err := w.Write(context.Background(), pkt); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if w.packetsWritten.Load() != 1 {
		t.Fatalf("PacketsWritten = %d; want 1", w.packetsWritten.Load())
	}

	snap, lt, recs := parsePcapStream(t, buf.Bytes())
	if snap != 16 || lt != LinkTypeRaw {
		t.Fatalf("header snap=%d lt=%d; want 16, 101", snap, lt)
	}
	if len(recs) != 1 {
		t.Fatalf("got %d records; want 1", len(recs))
	}
	r := recs[0]
	if r.tsSec != 1700000123 || r.tsUsec != 456789 {
		t.Fatalf("timestamp = %d.%06d; want 1700000123.456789", r.tsSec, r.tsUsec)
	}
	if r.inclLen != 16 || r.origLen != 48 {
		t.Fatalf("inclLen=%d origLen=%d; want 16, 48", r.inclLen, r.origLen)
	}
	if !bytes.Equal(r.data, rawBytes[:16]) {
		t.Fatalf("captured bytes mismatch")
	}
}

func TestWriterSynthesizesRawUDP(t *testing.T) {
	var buf bytes.Buffer
	w, err := New(Config{Writer: &buf})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	pkt4 := &packet.Packet{
		Src:     netip.MustParseAddrPort("127.0.0.1:12345"),
		Dst:     netip.MustParseAddrPort("127.0.0.1:9000"),
		Proto:   proto.UDP,
		Payload: []byte("hello-v4"),
	}
	pkt6 := &packet.Packet{
		Src:     netip.MustParseAddrPort("[::1]:54321"),
		Dst:     netip.MustParseAddrPort("[::1]:9000"),
		Proto:   proto.UDP,
		Payload: []byte("hello-v6"),
	}

	if err := w.Write(context.Background(), pkt4); err != nil {
		t.Fatalf("Write v4: %v", err)
	}
	if err := w.Write(context.Background(), pkt6); err != nil {
		t.Fatalf("Write v6: %v", err)
	}

	_, lt, recs := parsePcapStream(t, buf.Bytes())
	if lt != LinkTypeRaw || len(recs) != 2 {
		t.Fatalf("lt=%d len=%d; want 101, 2", lt, len(recs))
	}

	// Verify synthesized IPv4 + UDP header and checksum.
	v4 := recs[0].data
	if v4[0] != 0x45 || v4[9] != byte(proto.UDP) {
		t.Fatalf("invalid IPv4 header: ver=%#x proto=%d", v4[0], v4[9])
	}
	if netutil.IPv4Checksum(v4[:20]) != 0 {
		t.Fatalf("IPv4 header checksum did not verify to 0")
	}
	if got := string(v4[28:]); got != "hello-v4" {
		t.Fatalf("v4 payload = %q; want hello-v4", got)
	}

	// Verify synthesized IPv6 + UDP header.
	v6 := recs[1].data
	if v6[0]>>4 != 6 || v6[6] != byte(proto.UDP) {
		t.Fatalf("invalid IPv6 header: ver=%d next=%d", v6[0]>>4, v6[6])
	}
	if binary.BigEndian.Uint16(v6[46:48]) == 0 {
		t.Fatalf("expected non-zero IPv6 UDP checksum")
	}
	if got := string(v6[48:]); got != "hello-v6" {
		t.Fatalf("v6 payload = %q; want hello-v6", got)
	}
}

func TestWriterFileMaxPacketsAndConcurrency(t *testing.T) {
	outPath := filepath.Join(t.TempDir(), "test.pcap")
	w, err := New(Config{
		Path:       outPath,
		Sync:       true,
		MaxPackets: 5,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if w.Path() != outPath {
		t.Fatalf("Path = %q; want %q", w.Path(), outPath)
	}

	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() {
			pkt := &packet.Packet{
				Src:     netip.MustParseAddrPort("10.0.0.1:1000"),
				Dst:     netip.MustParseAddrPort("10.0.0.2:2000"),
				Proto:   proto.UDP,
				Payload: []byte("concurrent"),
			}
			if err := w.Write(context.Background(), pkt); err != nil {
				t.Errorf("concurrent Write: %v", err)
			}
		})
	}
	wg.Wait()

	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}

	// Writing after close must fail.
	if err := w.Write(context.Background(), &packet.Packet{Payload: []byte("late")}); err == nil {
		t.Error("expected error writing to closed pcap writer")
	}
	if err := w.Write(context.Background(), nil); err == nil {
		t.Error("expected error for nil packet")
	}

	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	_, _, recs := parsePcapStream(t, data)
	if len(recs) != 5 {
		t.Fatalf("wrote %d packets; want 5 (max_packets cap)", len(recs))
	}
	if w.packetsWritten.Load() != 5 {
		t.Fatalf("PacketsWritten = %d; want 5", w.packetsWritten.Load())
	}
}

func TestWriterNonRegularFileSkipsSync(t *testing.T) {
	// /dev/null with sync=true must not fail Sync() on New, Write, or Close.
	wNull, err := New(Config{Path: os.DevNull, Sync: true})
	if err != nil {
		t.Fatalf("New(DevNull, sync): %v", err)
	}
	if wNull.syncFile != nil {
		t.Fatalf("expected non-regular file %q to have nil syncFile", os.DevNull)
	}
	pkt := &packet.Packet{
		Src:     netip.MustParseAddrPort("10.0.0.1:1000"),
		Dst:     netip.MustParseAddrPort("10.0.0.2:2000"),
		Proto:   proto.UDP,
		Payload: []byte("discard"),
	}
	if err := wNull.Write(context.Background(), pkt); err != nil {
		t.Fatalf("Write(DevNull): %v", err)
	}
	if err := wNull.Close(); err != nil {
		t.Fatalf("Close(DevNull): %v", err)
	}

	// Pipe writer with sync=true must also skip Sync() cleanly.
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	defer func() { _ = pr.Close() }()
	defer func() { _ = pw.Close() }()

	wPipe, err := New(Config{Writer: pw, Sync: true})
	if err != nil {
		t.Fatalf("New(pipe, sync): %v", err)
	}
	if wPipe.syncFile != nil {
		t.Fatal("expected pipe *os.File to have nil syncFile")
	}
	if err := wPipe.Write(context.Background(), pkt); err != nil {
		t.Fatalf("Write(pipe): %v", err)
	}
	if err := wPipe.Close(); err != nil {
		t.Fatalf("Close(pipe): %v", err)
	}
	_ = pw.Close()
	data, err := io.ReadAll(pr)
	if err != nil {
		t.Fatalf("ReadAll(pipe): %v", err)
	}
	_, _, recs := parsePcapStream(t, data)
	if len(recs) != 1 {
		t.Fatalf("pipe pcap records = %d; want 1", len(recs))
	}
}

func TestWriterFilePermissionsLinkTypeMismatchAndRawPayloadGuard(t *testing.T) {
	outPath := filepath.Join(t.TempDir(), "secret.pcap")
	w, err := New(Config{Path: outPath, LinkType: LinkTypeRaw})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = w.Close() }()

	info, err := os.Stat(outPath)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("pcap file mode = %#o; want 0600", perm)
	}

	// Mismatched Capture.LinkType must be rejected.
	mismatch := &packet.Packet{
		Capture: &packet.CaptureMeta{
			Raw:         []byte{0x45, 0, 0, 20},
			LinkType:    LinkTypeEthernet,
			HasLinkType: true,
		},
	}
	if err := w.Write(context.Background(), mismatch); err == nil {
		t.Fatal("expected error for mismatched Capture.LinkType")
	}

	// Plain non-IP, non-UDP payload must not be dumped raw into a LinkTypeRaw stream.
	nonIP := &packet.Packet{
		Proto:   proto.TCP,
		Payload: []byte("plain tcp payload"),
	}
	if err := w.Write(context.Background(), nonIP); err == nil {
		t.Fatal("expected error writing non-IP payload to LinkTypeRaw pcap")
	}

	// Canceled context fails fast.
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := w.Write(cctx, nonIP); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}

func TestWriterExplicitLinkTypeNull(t *testing.T) {
	var buf bytes.Buffer
	w, err := New(Config{
		Writer:      &buf,
		LinkType:    LinkTypeNull,
		HasLinkType: true,
	})
	if err != nil {
		t.Fatalf("New(LinkTypeNull): %v", err)
	}
	defer func() { _ = w.Close() }()

	if w.LinkType() != LinkTypeNull {
		t.Fatalf("LinkType() = %d; want %d", w.LinkType(), LinkTypeNull)
	}

	rawIP, err := netutil.SynthesizeRawUDP(
		netip.MustParseAddrPort("127.0.0.1:1000"),
		netip.MustParseAddrPort("127.0.0.1:2000"),
		[]byte("loop"),
	)
	if err != nil {
		t.Fatalf("SynthesizeRawUDP: %v", err)
	}
	nullFrame := make([]byte, 4+len(rawIP))
	binary.LittleEndian.PutUint32(nullFrame[0:4], 2) // AF_INET
	copy(nullFrame[4:], rawIP)

	pkt := &packet.Packet{
		Capture: &packet.CaptureMeta{
			Raw:         nullFrame,
			LinkType:    LinkTypeNull,
			HasLinkType: true,
		},
	}
	if err := w.Write(context.Background(), pkt); err != nil {
		t.Fatalf("Write LinkTypeNull frame: %v", err)
	}

	_, lt, recs := parsePcapStream(t, buf.Bytes())
	if lt != LinkTypeNull || len(recs) != 1 || !bytes.Equal(recs[0].data, nullFrame) {
		t.Fatalf("parsed LinkTypeNull stream: lt=%d recs=%d", lt, len(recs))
	}
}

func TestWriterRejectsSymlinkAndTightensPermissions(t *testing.T) {
	dir := t.TempDir()

	// Symlink target must never be overwritten.
	target := filepath.Join(dir, "victim.txt")
	if err := os.WriteFile(target, []byte("precious"), 0o600); err != nil {
		t.Fatalf("WriteFile target: %v", err)
	}
	link := filepath.Join(dir, "capture.pcap")
	if err := os.Symlink(target, link); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	if _, err := New(Config{Path: link}); err == nil {
		t.Fatal("expected pcap.New to reject symlink output path")
	}
	gotTarget, err := os.ReadFile(target)
	if err != nil || string(gotTarget) != "precious" {
		t.Fatalf("symlink target modified: got (%q, %v)", gotTarget, err)
	}

	// Pre-existing regular file with overly permissive mode must be tightened to 0600.
	pre := filepath.Join(dir, "preexisting.pcap")
	if err := os.WriteFile(pre, []byte("old"), 0o644); err != nil {
		t.Fatalf("WriteFile preexisting: %v", err)
	}
	if err := os.Chmod(pre, 0o644); err != nil {
		t.Fatalf("Chmod preexisting: %v", err)
	}
	w, err := New(Config{Path: pre})
	if err != nil {
		t.Fatalf("New preexisting: %v", err)
	}
	_ = w.Close()

	info, err := os.Stat(pre)
	if err != nil {
		t.Fatalf("Stat preexisting: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("preexisting file mode = %#o; want 0600", perm)
	}
}

func BenchmarkWriterRawCapture(b *testing.B) {
	w, err := New(Config{Writer: io.Discard, LinkType: LinkTypeRaw})
	if err != nil {
		b.Fatalf("New: %v", err)
	}
	raw := make([]byte, 128)
	raw[0] = 0x45
	pkt := &packet.Packet{
		Size: 128,
		Capture: &packet.CaptureMeta{
			Raw:         raw,
			Timestamp:   time.Unix(1700000000, 0),
			LinkType:    LinkTypeRaw,
			HasLinkType: true,
			OrigLen:     128,
		},
	}
	ctx := context.Background()

	b.ReportAllocs()
	for b.Loop() {
		if err := w.Write(ctx, pkt); err != nil {
			b.Fatal(err)
		}
	}
}

func TestWriterBufferedFileFlushAndClose(t *testing.T) {
	outPath := filepath.Join(t.TempDir(), "buffered.pcap")
	w, err := New(Config{Path: outPath, LinkType: LinkTypeRaw})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	pkt := &packet.Packet{
		Src:     netip.MustParseAddrPort("10.0.0.1:1000"),
		Dst:     netip.MustParseAddrPort("10.0.0.2:2000"),
		Proto:   proto.UDP,
		Payload: []byte("buffered-pkt"),
	}
	if err := w.Write(context.Background(), pkt); err != nil {
		t.Fatalf("Write 1: %v", err)
	}
	if err := w.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("ReadFile after Flush: %v", err)
	}
	if _, _, recs := parsePcapStream(t, data); len(recs) != 1 {
		t.Fatalf("records after Flush = %d; want 1", len(recs))
	}

	if err := w.Write(context.Background(), pkt); err != nil {
		t.Fatalf("Write 2: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := w.Flush(); err == nil {
		t.Fatal("expected Flush on closed writer to fail")
	}
	data, err = os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("ReadFile after Close: %v", err)
	}
	if _, _, recs := parsePcapStream(t, data); len(recs) != 2 {
		t.Fatalf("records after Close = %d; want 2", len(recs))
	}
}

func BenchmarkWriterFile(b *testing.B) {
	outPath := filepath.Join(b.TempDir(), "bench.pcap")
	w, err := New(Config{Path: outPath, LinkType: LinkTypeRaw})
	if err != nil {
		b.Fatalf("New: %v", err)
	}
	defer func() { _ = w.Close() }()

	raw := make([]byte, 128)
	raw[0] = 0x45
	pkt := &packet.Packet{
		Size: 128,
		Capture: &packet.CaptureMeta{
			Raw:         raw,
			Timestamp:   time.Unix(1700000000, 0),
			LinkType:    LinkTypeRaw,
			HasLinkType: true,
			OrigLen:     128,
		},
	}
	ctx := context.Background()

	b.ReportAllocs()
	for b.Loop() {
		if err := w.Write(ctx, pkt); err != nil {
			b.Fatal(err)
		}
	}
}
