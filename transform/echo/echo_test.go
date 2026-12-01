package echo_test

import (
	"context"
	"sync"
	"testing"

	"github.com/mazdakn/darkoob/module"
	"github.com/mazdakn/darkoob/net/packet"
	"github.com/mazdakn/darkoob/net/proto"
	"github.com/mazdakn/darkoob/transform/echo"
)

func TestEchoSwapsEndpointsAndIfaces(t *testing.T) {
	e := echo.New()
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

func TestEchoWithPrefixAndName(t *testing.T) {
	prefix := []byte("echo:")
	e := echo.New(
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

func TestEchoNilPacket(t *testing.T) {
	e := echo.New()
	if _, act, err := e.Process(context.Background(), nil); err == nil || act != module.Drop {
		t.Fatalf("Process(nil) = (%v, %v); want (Drop, error)", act, err)
	}
}

func TestEchoConcurrent(t *testing.T) {
	e := echo.New(echo.WithPrefix([]byte("re:")))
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
