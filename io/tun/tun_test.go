package tun

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net/netip"
	"sync"
	"testing"

	"github.com/mazdakn/darkoob/net/packet"
	"github.com/mazdakn/darkoob/net/proto"
)

func withDevice(dev tunDevice) Option {
	return func(c *config) error {
		if dev == nil {
			return fmt.Errorf("tun device must not be nil")
		}
		c.dev = dev
		return nil
	}
}

type fakeTUNDevice struct {
	mu      sync.Mutex
	in      chan []byte
	written [][]byte
	closed  chan struct{}
	once    sync.Once
}

func newFakeTUNDevice() *fakeTUNDevice {
	return &fakeTUNDevice{
		in:     make(chan []byte, 16),
		closed: make(chan struct{}),
	}
}

func (f *fakeTUNDevice) readPacket(buf []byte) (int, error) {
	select {
	case <-f.closed:
		return 0, io.EOF
	case pkt, ok := <-f.in:
		if !ok {
			return 0, io.EOF
		}
		return copy(buf, pkt), nil
	}
}

func (f *fakeTUNDevice) writePacket(buf []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.written = append(f.written, bytes.Clone(buf))
	return nil
}

func (f *fakeTUNDevice) resetDeadline() {}

func (f *fakeTUNDevice) wake() {
	f.once.Do(func() { close(f.closed) })
}

func (f *fakeTUNDevice) Close() error {
	f.wake()
	return nil
}

func buildRawIPv4UDP(src, dst netip.AddrPort, payload []byte) []byte {
	udpLen := 8 + len(payload)
	totLen := 20 + udpLen
	b := make([]byte, totLen)
	b[0] = 0x45
	binary.BigEndian.PutUint16(b[2:4], uint16(totLen))
	b[8] = 64
	b[9] = byte(proto.UDP)
	copy(b[12:16], src.Addr().AsSlice())
	copy(b[16:20], dst.Addr().AsSlice())
	binary.BigEndian.PutUint16(b[20:22], src.Port())
	binary.BigEndian.PutUint16(b[22:24], dst.Port())
	binary.BigEndian.PutUint16(b[24:26], uint16(udpLen))
	copy(b[28:], payload)
	return b
}

func TestDeviceReadAndReplyOutput(t *testing.T) {
	fake := newFakeTUNDevice()
	dev, err := New(
		WithName("wg0-tun"),
		WithInterface("wg0"),
		WithMTU(1420),
		withDevice(fake),
	)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	defer func() { _ = dev.Close() }()

	if dev.Name() != "wg0-tun" || dev.Interface() != "wg0" || dev.MTU() != 1420 {
		t.Fatalf("unexpected device metadata: name=%q iface=%q mtu=%d", dev.Name(), dev.Interface(), dev.MTU())
	}

	raw := buildRawIPv4UDP(
		netip.MustParseAddrPort("10.100.0.1:12345"),
		netip.MustParseAddrPort("10.100.0.2:53"),
		[]byte("hello-tun"),
	)
	fake.in <- raw
	close(fake.in)

	var got []*packet.Packet
	err = dev.Run(context.Background(), func(_ context.Context, pkt *packet.Packet) error {
		got = append(got, pkt)
		return nil
	})
	if err != nil {
		t.Fatalf("Run() error: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("expected 1 emitted packet, got %d", len(got))
	}
	if got[0].Src != netip.MustParseAddrPort("10.100.0.1:12345") ||
		got[0].Dst != netip.MustParseAddrPort("10.100.0.2:53") ||
		got[0].Proto != proto.UDP ||
		string(got[0].Payload) != "hello-tun" ||
		got[0].IngressIface != "wg0" {
		t.Fatalf("unexpected decoded packet: %+v", got[0])
	}

	reply, err := dev.OutputPort("reply")
	if err != nil {
		t.Fatalf("OutputPort(reply) error: %v", err)
	}
	if err := reply.Write(context.Background(), got[0]); err != nil {
		t.Fatalf("reply.Write() error: %v", err)
	}
	if len(fake.written) != 1 || !bytes.Equal(fake.written[0], raw) {
		t.Fatalf("expected reply to write raw IP bytes back to TUN")
	}

	if _, err := dev.OutputPort("unknown"); err == nil {
		t.Fatalf("expected error for unknown output port")
	}
}

func TestDeviceValidation(t *testing.T) {
	if _, err := New(WithName("")); err == nil {
		t.Fatal("expected error for empty name")
	}
	if _, err := New(WithInterface("")); err == nil {
		t.Fatal("expected error for empty interface")
	}
	if _, err := New(WithMTU(0)); err == nil {
		t.Fatal("expected error for non-positive MTU")
	}
	if _, err := New(WithMTU(67)); err == nil {
		t.Fatal("expected error for MTU below 68")
	}
	if _, err := New(WithMTU(70000)); err == nil {
		t.Fatal("expected error for MTU above 65535")
	}
	if _, err := New(WithAddress("not-a-cidr")); err == nil {
		t.Fatal("expected error for invalid CIDR address")
	}
	if _, err := New(WithAddress("fd00::1/64")); err == nil {
		t.Fatal("expected error for IPv6 CIDR address")
	}

	fake := newFakeTUNDevice()
	dev, err := New(WithAddress("10.100.0.1/24"), WithUp(true), withDevice(fake))
	if err != nil {
		t.Fatalf("New with address/up error: %v", err)
	}
	defer func() { _ = dev.Close() }()
	if dev.Address() != "10.100.0.1/24" {
		t.Fatalf("Address() = %q, want 10.100.0.1/24", dev.Address())
	}
}
