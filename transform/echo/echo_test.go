package echo_test

import (
	"context"
	"sync"
	"testing"

	"github.com/mazdakn/darkoob/flow"
	"github.com/mazdakn/darkoob/module"
	"github.com/mazdakn/darkoob/net/packet"
	"github.com/mazdakn/darkoob/net/proto"
	"github.com/mazdakn/darkoob/transform/echo"
)

func mustNewEcho(t *testing.T, opts ...echo.Option) *echo.Echo {
	t.Helper()
	e, err := echo.New(opts...)
	if err != nil {
		t.Fatalf("echo.New: %v", err)
	}
	return e
}

func TestEchoSwapsEndpointsAndIfaces(t *testing.T) {
	e := mustNewEcho(t)
	if e.Name() != "echo" {
		t.Fatalf("Name() = %q; want echo", e.Name())
	}

	pkt, err := packet.New(
		packet.WithProto(proto.UDP),
		packet.WithSrcAddrPort("10.0.0.1:12345"),
		packet.WithDstAddrPort("10.0.0.2:9000"),
		packet.WithIngressIface("eth0"),
		packet.WithEgressIface("eth1"),
		packet.WithPayload([]byte("hello")),
		packet.WithSize(5),
	)
	if err != nil {
		t.Fatalf("packet.New: %v", err)
	}

	out, act, err := e.Process(context.Background(), pkt)
	if err != nil {
		t.Fatalf("Process: %v", err)
	}
	if act != module.Continue || out != pkt {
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
	e := mustNewEcho(t)
	pkt, _ := packet.New(
		packet.WithProto(proto.UDP),
		packet.WithSrcAddrPort("10.0.0.1:12345"),
		packet.WithDstAddrPort("10.0.0.2:9000"),
		packet.WithPayload([]byte("hello")),
		packet.WithMeta(packet.MetaCaptureRaw, []byte{0x45, 0, 0, 20}),
		packet.WithMeta(packet.MetaCaptureOrigLen, uint32(33)),
	)

	out, act, err := e.Process(context.Background(), pkt)
	if err != nil || act != module.Continue {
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
	e := mustNewEcho(t,
		echo.WithName("udp-echo"),
		echo.WithPrefix(prefix),
	)
	// Mutating caller's prefix slice must not affect Echo.
	prefix[0] = 'X'

	if e.Name() != "udp-echo" {
		t.Fatalf("Name() = %q; want udp-echo", e.Name())
	}

	pkt, _ := packet.New(
		packet.WithSrcAddrPort("127.0.0.1:4000"),
		packet.WithDstAddrPort("127.0.0.1:9000"),
		packet.WithPayload([]byte("ping")),
		packet.WithSize(4),
	)

	out, act, err := e.Process(context.Background(), pkt)
	if err != nil || act != module.Continue {
		t.Fatalf("Process = (%v, %v); want (Continue, nil)", act, err)
	}
	if string(out.Payload) != "echo:ping" || out.Size != 9 {
		t.Errorf("payload=%q size=%d; want echo:ping, 9", out.Payload, out.Size)
	}
}

func TestEchoFlipsFlowDirection(t *testing.T) {
	e := mustNewEcho(t)
	tbl, err := flow.NewTable()
	if err != nil {
		t.Fatalf("flow.NewTable: %v", err)
	}
	defer func() { _ = tbl.Close() }()

	pkt, _ := packet.New(
		packet.WithProto(proto.UDP),
		packet.WithSrcAddrPort("10.0.0.1:4000"),
		packet.WithDstAddrPort("10.0.0.2:9000"),
		packet.WithPayload([]byte("hi")),
	)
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

	if _, act, err := e.Process(context.Background(), pkt); err != nil || act != module.Continue {
		t.Fatalf("Process 1: act=%v err=%v", act, err)
	}
	if pkt.Direction != flow.DirReverse {
		t.Fatalf("after first echo: Direction = %v; want reverse", pkt.Direction)
	}

	if _, act, err := e.Process(context.Background(), pkt); err != nil || act != module.Continue {
		t.Fatalf("Process 2: act=%v err=%v", act, err)
	}
	if pkt.Direction != flow.DirForward {
		t.Fatalf("after second echo: Direction = %v; want forward", pkt.Direction)
	}
}

func TestEchoNilPacket(t *testing.T) {
	e := mustNewEcho(t)
	if _, act, err := e.Process(context.Background(), nil); err == nil || act != module.Drop {
		t.Fatalf("Process(nil) = (%v, %v); want (Drop, error)", act, err)
	}
}

func TestEchoOptionValidation(t *testing.T) {
	if _, err := echo.New(nil); err == nil {
		t.Fatal("echo.New(nil) expected error, got nil")
	}
	if _, err := echo.New(echo.WithName("")); err == nil {
		t.Fatal("echo.New(WithName(\"\")) expected error, got nil")
	}
}

func TestEchoConcurrent(t *testing.T) {
	e := mustNewEcho(t, echo.WithPrefix([]byte("re:")))
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 50 {
				pkt, _ := packet.New(
					packet.WithSrcAddrPort("127.0.0.1:1000"),
					packet.WithDstAddrPort("127.0.0.1:2000"),
					packet.WithPayload([]byte("msg")),
				)
				out, act, err := e.Process(context.Background(), pkt)
				if err != nil || act != module.Continue || string(out.Payload) != "re:msg" || out.Size != 6 {
					t.Errorf("unexpected concurrent result: out=%v act=%v err=%v", out, act, err)
				}
			}
		})
	}
	wg.Wait()
}
