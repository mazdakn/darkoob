package afpacket

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/mazdakn/darkoob/net/packet"
	"github.com/mazdakn/darkoob/net/proto"
)

type mockPacket struct {
	data    []byte
	origLen uint32
	ifIndex int
	err     error
}

type mockSource struct {
	ch        chan mockPacket
	closed    chan struct{}
	closeOnce sync.Once
	wakeCh    chan struct{}
}

func newMockSource(pkts ...mockPacket) *mockSource {
	ch := make(chan mockPacket, len(pkts)+1)
	for _, p := range pkts {
		ch <- p
	}
	return &mockSource{
		ch:     ch,
		closed: make(chan struct{}),
		wakeCh: make(chan struct{}, 1),
	}
}

func (m *mockSource) readPacket(buf []byte) (int, uint32, int, error) {
	select {
	case <-m.closed:
		return 0, 0, 0, os.ErrClosed
	case <-m.wakeCh:
		return 0, 0, 0, os.ErrDeadlineExceeded
	case p, ok := <-m.ch:
		if !ok {
			return 0, 0, 0, io.EOF
		}
		if p.err != nil {
			return 0, 0, 0, p.err
		}
		n := copy(buf, p.data)
		orig := p.origLen
		if orig == 0 {
			orig = uint32(len(p.data))
		}
		return n, orig, p.ifIndex, nil
	}
}

func (m *mockSource) ResetDeadline() {}

func (m *mockSource) Wake() {
	select {
	case m.wakeCh <- struct{}{}:
	default:
	}
}

func (m *mockSource) Close() error {
	m.closeOnce.Do(func() {
		close(m.closed)
	})
	return nil
}

const (
	ipv4MinHeaderLen = 20
	udpHeaderLen     = 8
)

func buildIPv4UDP(srcIP, dstIP [4]byte, srcPort, dstPort uint16, payload []byte) []byte {
	udpLen := udpHeaderLen + len(payload)
	totLen := ipv4MinHeaderLen + udpLen
	pkt := make([]byte, totLen)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totLen))
	pkt[8] = 64
	pkt[9] = byte(proto.UDP)
	copy(pkt[12:16], srcIP[:])
	copy(pkt[16:20], dstIP[:])

	binary.BigEndian.PutUint16(pkt[20:22], srcPort)
	binary.BigEndian.PutUint16(pkt[22:24], dstPort)
	binary.BigEndian.PutUint16(pkt[24:26], uint16(udpLen))
	copy(pkt[28:], payload)
	return pkt
}

func TestCaptureOptionsValidation(t *testing.T) {
	if _, err := New(Config{SnapLen: -1}); err == nil {
		t.Error("expected error for negative snaplen")
	}
	if _, err := New(Config{MaxPackets: -1}); err == nil {
		t.Error("expected error for negative max_packets")
	}
}

func TestCaptureRunAndMaxPackets(t *testing.T) {
	p1 := buildIPv4UDP([4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 2}, 1000, 51820, []byte("one"))
	p2 := buildIPv4UDP([4]byte{10, 0, 0, 2}, [4]byte{10, 0, 0, 1}, 51820, 1000, []byte("two"))
	p3 := buildIPv4UDP([4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 2}, 1000, 51820, []byte("three"))

	src := newMockSource(
		mockPacket{data: []byte{0x00, 0x01}}, // non-IP, should be skipped
		mockPacket{data: p1},
		mockPacket{data: p2},
		mockPacket{data: p3},
	)

	capIn, err := New(Config{
		Name:       "wg-cap",
		Interface:  "wg0",
		SnapLen:    1500,
		MaxPackets: 2,
		src:        src,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = capIn.Close() }()

	if capIn.Name() != "wg-cap" || capIn.Interface() != "wg0" || capIn.SnapLen() != 1500 {
		t.Fatalf("unexpected getters: name=%q iface=%q snap=%d", capIn.Name(), capIn.Interface(), capIn.SnapLen())
	}

	if err := capIn.Run(context.Background(), nil); err == nil {
		t.Fatal("expected error for nil emit")
	}

	var got []*packet.Packet
	if err := capIn.Run(context.Background(), func(_ context.Context, pkt *packet.Packet) error {
		got = append(got, pkt)
		return nil
	}); err != nil {
		t.Fatalf("Run: %v", err)
	}

	if len(got) != 2 {
		t.Fatalf("captured %d packets; want 2", len(got))
	}
	if string(got[0].Payload) != "one" || string(got[1].Payload) != "two" {
		t.Fatalf("unexpected payloads: %q, %q", got[0].Payload, got[1].Payload)
	}
	if got[0].IngressIface != "wg0" {
		t.Fatalf("IngressIface = %q; want wg0", got[0].IngressIface)
	}
}

func TestCaptureRunCancellationAndFatalError(t *testing.T) {
	t.Run("cancel wakes blocked reader", func(t *testing.T) {
		src := newMockSource()
		capIn, err := New(Config{src: src})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer func() { _ = capIn.Close() }()

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			done <- capIn.Run(ctx, func(_ context.Context, _ *packet.Packet) error { return nil })
		}()

		time.Sleep(15 * time.Millisecond)
		cancel()

		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("Run returned error on cancel: %v", err)
			}
		case <-time.After(time.Second):
			t.Fatal("Run did not exit after cancel")
		}
	})

	t.Run("fatal socket error propagates", func(t *testing.T) {
		boom := errors.New("socket broken")
		src := newMockSource(mockPacket{err: boom})
		capIn, err := New(Config{src: src})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer func() { _ = capIn.Close() }()

		err = capIn.Run(context.Background(), func(_ context.Context, _ *packet.Packet) error { return nil })
		if !errors.Is(err, boom) {
			t.Fatalf("Run error = %v; want %v", err, boom)
		}
	})

	t.Run("close is idempotent", func(t *testing.T) {
		src := newMockSource()
		capIn, err := New(Config{src: src})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if err := capIn.Close(); err != nil {
			t.Fatalf("first Close: %v", err)
		}
		if err := capIn.Close(); err != nil {
			t.Fatalf("second Close: %v", err)
		}
	})
}

func TestCaptureIfaceCacheBoundsAndExpiry(t *testing.T) {
	capIn, err := New(Config{src: newMockSource()})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = capIn.Close() }()

	// Pre-populate beyond maxIfaceCacheEntries with expired entries; resolving
	// loopback (ifindex 1) must evict stale entries and stay within bounds.
	past := time.Now().Add(-time.Minute)
	capIn.ifaceCacheMu.Lock()
	for i := 1000; i < 1000+maxIfaceCacheEntries; i++ {
		capIn.ifaceCache[i] = ifaceCacheEntry{name: "stale", expiresAt: past}
	}
	capIn.ifaceCacheMu.Unlock()

	_ = capIn.resolveIfaceAt(1, time.Now())

	capIn.ifaceCacheMu.Lock()
	n := len(capIn.ifaceCache)
	capIn.ifaceCacheMu.Unlock()
	if n > maxIfaceCacheEntries {
		t.Fatalf("ifaceCache size = %d; exceeded max %d", n, maxIfaceCacheEntries)
	}
	if n > 1 {
		t.Fatalf("expected stale ifaceCache entries to be purged, got %d remaining", n)
	}
}
