package file

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/mazdakn/darkoob/net/packet"
)

type errWriter struct {
	writeErr error
	syncErr  error
	syncs    int
	buf      bytes.Buffer
}

func (e *errWriter) Write(p []byte) (int, error) {
	if e.writeErr != nil {
		return 0, e.writeErr
	}
	return e.buf.Write(p)
}

func (e *errWriter) Sync() error {
	e.syncs++
	return e.syncErr
}

func TestWriterOptionsValidation(t *testing.T) {
	var buf bytes.Buffer

	if _, err := New(Config{MaxPackets: -1}); err == nil {
		t.Error("expected error for negative max_packets")
	}
	if _, err := New(Config{Path: filepath.Join(t.TempDir(), "a.bin"), Writer: &buf}); err == nil {
		t.Error("expected error when both Path and Writer are set")
	}
	if _, err := New(Config{Path: filepath.Join(t.TempDir(), "missing", "sub", "out.bin")}); err == nil {
		t.Error("expected error when parent directory does not exist")
	}
}

func TestWriterDefaultAndStdioTargets(t *testing.T) {
	wDefault, err := New(Config{})
	if err != nil {
		t.Fatalf("New default: %v", err)
	}
	if wDefault.Name() != "file" || wDefault.Path() != PathStdout || wDefault.sink.Writer() != os.Stdout || wDefault.sink.OwnsFile() {
		t.Fatalf("unexpected default writer: name=%q path=%q owned=%v", wDefault.Name(), wDefault.Path(), wDefault.sink.OwnsFile())
	}
	if err := wDefault.Close(); err != nil {
		t.Fatalf("Close default stdout writer: %v", err)
	}

	wStdout, err := New(Config{Path: PathStdoutName, Sync: true})
	if err != nil {
		t.Fatalf("New stdout: %v", err)
	}
	if wStdout.Path() != PathStdoutName || wStdout.sink.Writer() != os.Stdout || wStdout.sink.CanSync() || wStdout.sink.OwnsFile() {
		t.Fatalf("unexpected stdout writer state")
	}
	if err := wStdout.Close(); err != nil {
		t.Fatalf("Close stdout writer: %v", err)
	}

	wStderr, err := New(Config{Path: PathStderrName, Sync: true})
	if err != nil {
		t.Fatalf("New stderr: %v", err)
	}
	if wStderr.Path() != PathStderrName || wStderr.sink.Writer() != os.Stderr || wStderr.sink.CanSync() || wStderr.sink.OwnsFile() {
		t.Fatalf("unexpected stderr writer state")
	}
	if err := wStderr.Close(); err != nil {
		t.Fatalf("Close stderr writer: %v", err)
	}
}

func TestWriterRawAndDelimiter(t *testing.T) {
	var rawBuf bytes.Buffer
	raw, err := New(Config{Name: "raw-out", Writer: &rawBuf})
	if err != nil {
		t.Fatalf("New raw: %v", err)
	}
	if raw.Name() != "raw-out" || raw.Path() != "" {
		t.Fatalf("unexpected getters: name=%q path=%q", raw.Name(), raw.Path())
	}

	if err := raw.Write(context.Background(), &packet.Packet{Payload: []byte("hello ")}); err != nil {
		t.Fatalf("Write 1: %v", err)
	}
	if err := raw.Write(context.Background(), &packet.Packet{Payload: nil}); err != nil {
		t.Fatalf("Write empty: %v", err)
	}
	if err := raw.Write(context.Background(), &packet.Packet{Payload: []byte("world")}); err != nil {
		t.Fatalf("Write 2: %v", err)
	}
	if got := rawBuf.String(); got != "hello world" {
		t.Fatalf("raw output = %q; want %q", got, "hello world")
	}
	if raw.sink.PacketsWritten() != 3 || raw.sink.BytesWritten() != 11 {
		t.Fatalf("stats = (%d pkts, %d bytes); want (3, 11)", raw.sink.PacketsWritten(), raw.sink.BytesWritten())
	}

	delim := []byte("\n")
	var lineBuf bytes.Buffer
	lined, err := New(Config{Writer: &lineBuf, Delimiter: delim})
	if err != nil {
		t.Fatalf("New lined: %v", err)
	}
	// Mutating caller slice must not affect delimiter.
	delim[0] = 'X'

	if err := lined.Write(context.Background(), &packet.Packet{Payload: []byte("one")}); err != nil {
		t.Fatalf("Write lined 1: %v", err)
	}
	if err := lined.Write(context.Background(), &packet.Packet{Payload: nil}); err != nil {
		t.Fatalf("Write lined empty: %v", err)
	}
	if err := lined.Write(context.Background(), &packet.Packet{Payload: []byte("two")}); err != nil {
		t.Fatalf("Write lined 2: %v", err)
	}
	if got := lineBuf.String(); got != "one\n\ntwo\n" {
		t.Fatalf("lined output = %q; want %q", got, "one\n\ntwo\n")
	}
}

func TestWriterFileTruncateAppendAndDevNull(t *testing.T) {
	outPath := filepath.Join(t.TempDir(), "payloads.bin")

	// First write creates/truncates file.
	w1, err := New(Config{Path: outPath, Sync: true})
	if err != nil {
		t.Fatalf("New w1: %v", err)
	}
	if w1.Path() != outPath {
		t.Fatalf("Path = %q; want %q", w1.Path(), outPath)
	}
	if err := w1.Write(context.Background(), &packet.Packet{Payload: []byte("first-")}); err != nil {
		t.Fatalf("w1 Write: %v", err)
	}
	if err := w1.Close(); err != nil {
		t.Fatalf("w1 Close: %v", err)
	}

	// Second writer with append=true preserves existing contents.
	w2, err := New(Config{Path: outPath, Append: true})
	if err != nil {
		t.Fatalf("New w2: %v", err)
	}
	if err := w2.Write(context.Background(), &packet.Packet{Payload: []byte("second")}); err != nil {
		t.Fatalf("w2 Write: %v", err)
	}
	if err := w2.Close(); err != nil {
		t.Fatalf("w2 Close: %v", err)
	}
	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("ReadFile after append: %v", err)
	}
	if string(data) != "first-second" {
		t.Fatalf("after append = %q; want %q", string(data), "first-second")
	}

	// Third writer with append=false truncates existing contents.
	w3, err := New(Config{Path: outPath})
	if err != nil {
		t.Fatalf("New w3: %v", err)
	}
	if err := w3.Write(context.Background(), &packet.Packet{Payload: []byte("fresh")}); err != nil {
		t.Fatalf("w3 Write: %v", err)
	}
	if err := w3.Close(); err != nil {
		t.Fatalf("w3 Close: %v", err)
	}
	data, err = os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("ReadFile after truncate: %v", err)
	}
	if string(data) != "fresh" {
		t.Fatalf("after truncate = %q; want %q", string(data), "fresh")
	}

	// Non-regular file (/dev/null) with sync=true must not fail Sync() on Write or Close.
	wNull, err := New(Config{Path: os.DevNull, Sync: true})
	if err != nil {
		t.Fatalf("New DevNull: %v", err)
	}
	if wNull.sink.CanSync() {
		t.Fatalf("expected non-regular file %q to have nil syncFile", os.DevNull)
	}
	if err := wNull.Write(context.Background(), &packet.Packet{Payload: []byte("discard")}); err != nil {
		t.Fatalf("Write DevNull: %v", err)
	}
	if err := wNull.Close(); err != nil {
		t.Fatalf("Close DevNull: %v", err)
	}
}

func TestWriterMaxPacketsConcurrencyAndErrors(t *testing.T) {
	outPath := filepath.Join(t.TempDir(), "concurrent.txt")
	w, err := New(Config{
		Path:       outPath,
		Delimiter:  []byte("\n"),
		Sync:       true,
		MaxPackets: 5,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() {
			if err := w.Write(context.Background(), &packet.Packet{Payload: []byte("line")}); err != nil {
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

	if err := w.Write(context.Background(), &packet.Packet{Payload: []byte("late")}); err == nil {
		t.Error("expected error writing to closed writer")
	}
	if err := w.Write(context.Background(), nil); err == nil {
		t.Error("expected error for nil packet")
	}

	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if want := "line\nline\nline\nline\nline\n"; string(data) != want {
		t.Fatalf("file contents = %q; want %q", string(data), want)
	}
	if w.sink.PacketsWritten() != 5 {
		t.Fatalf("packetsWritten = %d; want 5", w.sink.PacketsWritten())
	}

	// Custom writer write/sync error propagation.
	ew := &errWriter{writeErr: errors.New("disk full")}
	wErr, err := New(Config{Writer: ew, Sync: true})
	if err != nil {
		t.Fatalf("New errWriter: %v", err)
	}
	if err := wErr.Write(context.Background(), &packet.Packet{Payload: []byte("x")}); err == nil {
		t.Error("expected write error")
	}
	if wErr.sink.PacketsWritten() != 0 || wErr.sink.BytesWritten() != 0 {
		t.Fatalf("failed write incremented counters: pkts=%d bytes=%d", wErr.sink.PacketsWritten(), wErr.sink.BytesWritten())
	}

	es := &errWriter{syncErr: errors.New("io error")}
	wSyncErr, err := New(Config{Writer: es, Sync: true})
	if err != nil {
		t.Fatalf("New syncErr: %v", err)
	}
	if err := wSyncErr.Write(context.Background(), &packet.Packet{Payload: []byte("x")}); err == nil {
		t.Error("expected sync error")
	}
	if es.syncs != 1 {
		t.Fatalf("syncs = %d; want 1", es.syncs)
	}
	if wSyncErr.sink.PacketsWritten() != 0 || wSyncErr.sink.BytesWritten() != 0 {
		t.Fatalf("failed sync incremented counters: pkts=%d bytes=%d", wSyncErr.sink.PacketsWritten(), wSyncErr.sink.BytesWritten())
	}
}

func TestWriterPipeStreamingAndOwnership(t *testing.T) {
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	defer func() { _ = pr.Close() }()
	defer func() { _ = pw.Close() }()

	w, err := New(Config{Writer: pw, Sync: true, Delimiter: []byte("\n")})
	if err != nil {
		t.Fatalf("New pipe writer: %v", err)
	}
	if w.sink.CanSync() {
		t.Fatal("expected pipe *os.File to have nil syncFile")
	}

	if err := w.Write(context.Background(), &packet.Packet{Payload: []byte("ping")}); err != nil {
		t.Fatalf("Write to pipe: %v", err)
	}

	buf := make([]byte, 16)
	n, err := pr.Read(buf)
	if err != nil {
		t.Fatalf("Read from pipe: %v", err)
	}
	if got := string(buf[:n]); got != "ping\n" {
		t.Fatalf("pipe read = %q; want %q", got, "ping\n")
	}

	// Close must not close the caller-supplied pipe writer.
	if err := w.Close(); err != nil {
		t.Fatalf("Close pipe writer: %v", err)
	}
	if _, err := pw.Write([]byte("after-close")); err != nil {
		t.Fatalf("caller write to pipe after Writer.Close failed: %v", err)
	}
	_ = pw.Close()
	rest, err := io.ReadAll(pr)
	if err != nil {
		t.Fatalf("ReadAll pipe: %v", err)
	}
	if string(rest) != "after-close" {
		t.Fatalf("post-close pipe read = %q; want %q", string(rest), "after-close")
	}
}

func TestWriterBinaryPayloadAndMultiByteDelimiter(t *testing.T) {
	var buf bytes.Buffer
	delim := []byte{0x00, '\r', '\n'}
	w, err := New(Config{Writer: &buf, Delimiter: delim})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	p1 := []byte{0x00, 0x01, 0xfe, 0xff, 0x00}
	p2 := []byte{0x80, 0x7f}
	if err := w.Write(context.Background(), &packet.Packet{Payload: p1}); err != nil {
		t.Fatalf("Write p1: %v", err)
	}
	if err := w.Write(context.Background(), &packet.Packet{Payload: p2}); err != nil {
		t.Fatalf("Write p2: %v", err)
	}

	var want []byte
	want = append(want, p1...)
	want = append(want, delim...)
	want = append(want, p2...)
	want = append(want, delim...)
	if !bytes.Equal(buf.Bytes(), want) {
		t.Fatalf("binary output = %x; want %x", buf.Bytes(), want)
	}
}

func TestWriterLiteralStdoutAndStderrFiles(t *testing.T) {
	t.Chdir(t.TempDir())

	for _, rel := range []string{"./stdout", "./stderr"} {
		w, err := New(Config{Path: rel})
		if err != nil {
			t.Fatalf("New(%q): %v", rel, err)
		}
		if !w.sink.OwnsFile() {
			t.Fatalf("New(%q): expected real owned file, not standard stream", rel)
		}
		if err := w.Write(context.Background(), &packet.Packet{Payload: []byte(rel)}); err != nil {
			t.Fatalf("Write(%q): %v", rel, err)
		}
		if err := w.Close(); err != nil {
			t.Fatalf("Close(%q): %v", rel, err)
		}
		got, err := os.ReadFile(rel)
		if err != nil {
			t.Fatalf("ReadFile(%q): %v", rel, err)
		}
		if string(got) != rel {
			t.Fatalf("ReadFile(%q) = %q; want %q", rel, string(got), rel)
		}
	}
}

func TestWriterConcurrentWriteAndClose(t *testing.T) {
	outPath := filepath.Join(t.TempDir(), "race.bin")
	w, err := New(Config{Path: outPath, Sync: true})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 20 {
				_ = w.Write(context.Background(), &packet.Packet{Payload: []byte("pkt")})
			}
		})
	}
	wg.Go(func() {
		if err := w.Close(); err != nil {
			t.Errorf("concurrent Close: %v", err)
		}
	})
	wg.Wait()

	// Canceled context fails fast before writing.
	var buf bytes.Buffer
	w2, err := New(Config{Writer: &buf})
	if err != nil {
		t.Fatalf("New w2: %v", err)
	}
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := w2.Write(cctx, &packet.Packet{Payload: []byte("nope")}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if buf.Len() != 0 {
		t.Fatalf("expected 0 bytes written on canceled ctx, got %d", buf.Len())
	}
}

func BenchmarkWriterDelimiter(b *testing.B) {
	w, err := New(Config{
		Writer:    io.Discard,
		Delimiter: []byte("\n"),
	})
	if err != nil {
		b.Fatalf("New: %v", err)
	}
	ctx := context.Background()
	pkt := &packet.Packet{Payload: []byte("hello-benchmark-payload")}

	b.ReportAllocs()
	for b.Loop() {
		if err := w.Write(ctx, pkt); err != nil {
			b.Fatal(err)
		}
	}
}
