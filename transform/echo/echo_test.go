package echo_test

import (
	"context"
	"net/netip"
	"sync"
	"testing"

	"github.com/mazdakn/darkoob/engine"
	"github.com/mazdakn/darkoob/net/flow"
	"github.com/mazdakn/darkoob/net/packet"
	"github.com/mazdakn/darkoob/net/proto"
	"github.com/mazdakn/darkoob/transform/echo"
)

func TestEchoSwapsEndpointsAndIfaces(t *testing.T) {
	e := echo.New(echo.Config{})
	if e.Name() != "echo" {
		t.Fatalf("Name() = %q; want echo", e.Name())
	}

	pkt := &packet.Packet{
		Proto:        proto.UDP,
		Src:          netip.MustParseAddrPort("10.0.0.1:12345"),
		Dst:          netip.MustParseAddrPort("10.0.0.2:9000"),
		IngressIface: "eth0",
		EgressIface:  "eth1",
		Payload:      []byte("hello"),
		Size:         5,
	}

	out, act, err := e.Process(context.Background(), pkt)
	if err != nil {
		t.Fatalf("Process: %v", err)
	}
	if act != engine.Continue || out != pkt {
		t.Fatalf("Process = (%v, %v); want (pkt, Continue)", out, act)
	}
	if out.Src.String() != "10.0.0.2:9000" {
		t.Errorf("Src = %s; want 10.0.0.2:9000", out.Src)
	}
	if out.Dst.String() != "10.0.0.1:12345" {
		t.Errorf("Dst = %s; want 10.0.0.1:12345", out.Dst)
	}
	if out.IngressIface != "eth1" || out.EgressIface != "eth0" {
		t.Errorf("ifaces = (%q, %q); want (eth1, eth0)", out.IngressIface, out.EgressIface)
	}
	if string(out.Payload) != "hello" || out.Size != 5 {
		t.Errorf("payload=%q size=%d; want hello, 5", out.Payload, out.Size)
	}
}

func TestEchoInvalidatesStaleCaptureRaw(t *testing.T) {
	e := echo.New(echo.Config{})
	pkt := &packet.Packet{
		Proto:   proto.UDP,
		Src:     netip.MustParseAddrPort("10.0.0.1:12345"),
		Dst:     netip.MustParseAddrPort("10.0.0.2:9000"),
		Payload: []byte("hello"),
		Meta: map[string]any{
			packet.MetaCaptureRaw:     []byte{0x45, 0, 0, 20},
			packet.MetaCaptureOrigLen: uint32(33),
		},
	}

	out, act, err := e.Process(context.Background(), pkt)
	if err != nil || act != engine.Continue {
		t.Fatalf("Process = (%v, %v); want (Continue, nil)", act, err)
	}
	if _, ok := out.GetMeta(packet.MetaCaptureRaw); ok {
		t.Fatal("expected Echo.Process to invalidate stale MetaCaptureRaw")
	}
	if _, ok := out.GetMeta(packet.MetaCaptureOrigLen); ok {
		t.Fatal("expected Echo.Process to invalidate stale MetaCaptureOrigLen")
	}
}

func TestEchoWithPrefixAndName(t *testing.T) {
	prefix := []byte("echo:")
	e := echo.New(echo.Config{
		Name:   "udp-echo",
		Prefix: prefix,
	})
	// Mutating caller's prefix slice must not affect Echo.
	prefix[0] = 'X'

	if e.Name() != "udp-echo" {
		t.Fatalf("Name() = %q; want udp-echo", e.Name())
	}

	pkt := &packet.Packet{
		Src:     netip.MustParseAddrPort("127.0.0.1:4000"),
		Dst:     netip.MustParseAddrPort("127.0.0.1:9000"),
		Payload: []byte("ping"),
		Size:    4,
	}

	out, act, err := e.Process(context.Background(), pkt)
	if err != nil || act != engine.Continue {
		t.Fatalf("Process = (%v, %v); want (Continue, nil)", act, err)
	}
	if string(out.Payload) != "echo:ping" || out.Size != 9 {
		t.Errorf("payload=%q size=%d; want echo:ping, 9", out.Payload, out.Size)
	}
}

func TestEchoFlipsFlowDirection(t *testing.T) {
	e := echo.New(echo.Config{})
	tbl, err := flow.NewTable(flow.TableConfig{})
	if err != nil {
		t.Fatalf("flow.NewTable: %v", err)
	}
	defer func() { _ = tbl.Close() }()

	pkt := &packet.Packet{
		Proto:   proto.UDP,
		Src:     netip.MustParseAddrPort("10.0.0.1:4000"),
		Dst:     netip.MustParseAddrPort("10.0.0.2:9000"),
		Payload: []byte("hi"),
	}
	f, dir, _, err := tbl.Track(context.Background(), flow.Tuple{
		Proto: pkt.Proto,
		Src:   pkt.Src,
		Dst:   pkt.Dst,
	}, len(pkt.Payload), pkt.Payload)
	if err != nil {
		t.Fatalf("Track: %v", err)
	}
	pkt.Flow = f
	pkt.Direction = dir

	if _, act, err := e.Process(context.Background(), pkt); err != nil || act != engine.Continue {
		t.Fatalf("Process 1: act=%v err=%v", act, err)
	}
	if pkt.Direction != flow.DirReverse {
		t.Fatalf("after first echo: Direction = %v; want reverse", pkt.Direction)
	}

	if _, act, err := e.Process(context.Background(), pkt); err != nil || act != engine.Continue {
		t.Fatalf("Process 2: act=%v err=%v", act, err)
	}
	if pkt.Direction != flow.DirForward {
		t.Fatalf("after second echo: Direction = %v; want forward", pkt.Direction)
	}
}

func TestEchoNilPacket(t *testing.T) {
	e := echo.New(echo.Config{})
	if _, act, err := e.Process(context.Background(), nil); err == nil || act != engine.Drop {
		t.Fatalf("Process(nil) = (%v, %v); want (Drop, error)", act, err)
	}
}

func TestEchoConcurrent(t *testing.T) {
	e := echo.New(echo.Config{Prefix: []byte("re:")})
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 50 {
				pkt := &packet.Packet{
					Src:     netip.MustParseAddrPort("127.0.0.1:1000"),
					Dst:     netip.MustParseAddrPort("127.0.0.1:2000"),
					Payload: []byte("msg"),
				}
				out, act, err := e.Process(context.Background(), pkt)
				if err != nil || act != engine.Continue || string(out.Payload) != "re:msg" || out.Size != 6 {
					t.Errorf("unexpected concurrent result: out=%v act=%v err=%v", out, act, err)
				}
			}
		})
	}
	wg.Wait()
}
