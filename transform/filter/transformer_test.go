package filter_test

import (
	"context"
	"sync"
	"testing"

	"github.com/mazdakn/darkoob/module"
	"github.com/mazdakn/darkoob/net/packet"
	"github.com/mazdakn/darkoob/net/proto"
	"github.com/mazdakn/darkoob/transform/filter"
)

func TestFilterTransformerProcess(t *testing.T) {
	f, err := filter.New(
		filter.WithFilterName("udp-guard"),
		filter.WithDefaultAction(filter.Accept),
		filter.WithTrace(true),
	)
	if err != nil {
		t.Fatalf("filter.New: %v", err)
	}
	if f.Name() != "udp-guard" {
		t.Fatalf("Name() = %q; want udp-guard", f.Name())
	}

	dropBad, err := filter.NewRule(
		filter.WithName("drop-bad"),
		filter.WithOrder(10),
		filter.WithProto(proto.UDP),
		filter.WithPayload("forbidden"),
		filter.WithAction(filter.Drop),
	)
	if err != nil {
		t.Fatalf("NewRule: %v", err)
	}
	if err := f.AddRule(dropBad); err != nil {
		t.Fatalf("AddRule: %v", err)
	}

	allowedPkt, _ := packet.New(
		packet.WithProto(proto.UDP),
		packet.WithSrcAddrPort("10.0.0.1:1234"),
		packet.WithDstAddrPort("10.0.0.2:5000"),
		packet.WithPayload([]byte("hello")),
		packet.WithSize(5),
	)
	outPkt, act, err := f.Process(context.Background(), allowedPkt)
	if err != nil {
		t.Fatalf("Process allowed: %v", err)
	}
	if act != module.Continue || outPkt != allowedPkt {
		t.Fatalf("Process allowed = (%v, %v); want (pkt, Continue)", outPkt, act)
	}
	traceVal, ok := outPkt.GetMeta(filter.TraceMetaKey)
	if !ok {
		t.Fatal("expected trace metadata on allowed packet")
	}
	trace, ok := traceVal.([]*filter.Rule)
	if !ok || len(trace) != 1 || trace[0].Name != "drop-bad" {
		t.Fatalf("unexpected trace: %#v", traceVal)
	}

	blockedPkt, _ := packet.New(
		packet.WithProto(proto.UDP),
		packet.WithSrcAddrPort("10.0.0.1:1234"),
		packet.WithDstAddrPort("10.0.0.2:5000"),
		packet.WithPayload([]byte("this is forbidden")),
		packet.WithSize(17),
	)
	outPkt, act, err = f.Process(context.Background(), blockedPkt)
	if err != nil {
		t.Fatalf("Process blocked: %v", err)
	}
	if act != module.Drop || outPkt != nil {
		t.Fatalf("Process blocked = (%v, %v); want (nil, Drop)", outPkt, act)
	}
	if dropBad.PacketCount() != 1 || dropBad.ByteCount() != 17 {
		t.Errorf("rule counters = (%d pkts, %d bytes); want (1, 17)", dropBad.PacketCount(), dropBad.ByteCount())
	}
}

func TestFilterDefaultDrop(t *testing.T) {
	f, err := filter.New(filter.WithDefaultAction(filter.Drop))
	if err != nil {
		t.Fatalf("filter.New: %v", err)
	}
	allowPort, _ := filter.NewRule(
		filter.WithDstPort(53),
		filter.WithAction(filter.Accept),
	)
	_ = f.AddRule(allowPort)

	dnsPkt, _ := packet.New(packet.WithProto(proto.UDP), packet.WithDstPort(53))
	if _, act, err := f.Process(context.Background(), dnsPkt); err != nil || act != module.Continue {
		t.Fatalf("dns packet = (%v, %v); want (Continue, nil)", act, err)
	}

	otherPkt, _ := packet.New(packet.WithProto(proto.UDP), packet.WithDstPort(8080))
	if _, act, err := f.Process(context.Background(), otherPkt); err != nil || act != module.Drop {
		t.Fatalf("other packet = (%v, %v); want (Drop, nil)", act, err)
	}
}

func TestFilterConcurrentProcess(t *testing.T) {
	f, err := filter.New()
	if err != nil {
		t.Fatalf("filter.New: %v", err)
	}
	rule, _ := filter.NewRule(
		filter.WithProto(proto.UDP),
		filter.WithAction(filter.Accept),
	)
	_ = f.AddRule(rule)

	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 100 {
				pkt, _ := packet.New(
					packet.WithProto(proto.UDP),
					packet.WithSize(10),
				)
				if _, act, err := f.Process(context.Background(), pkt); err != nil || act != module.Continue {
					t.Errorf("concurrent Process failed: act=%v err=%v", act, err)
				}
			}
		})
	}
	wg.Wait()

	if rule.PacketCount() != 800 || rule.ByteCount() != 8000 {
		t.Errorf("counters = (%d, %d); want (800, 8000)", rule.PacketCount(), rule.ByteCount())
	}
}

func TestFilterProcessFastPathZeroAllocs(t *testing.T) {
	f, err := filter.New(filter.WithDefaultAction(filter.Accept))
	if err != nil {
		t.Fatalf("filter.New: %v", err)
	}
	r1, _ := filter.NewRule(
		filter.WithProto(proto.TCP),
		filter.WithDstPort(443),
		filter.WithAction(filter.Drop),
	)
	r2, _ := filter.NewRule(
		filter.WithProto(proto.UDP),
		filter.WithDstPort(53),
		filter.WithAction(filter.Accept),
	)
	_ = f.AddRule(r1)
	_ = f.AddRule(r2)

	if _, act, err := f.Process(context.Background(), nil); err == nil || act != module.Drop {
		t.Fatalf("nil packet = (%v, %v); want (Drop, error)", act, err)
	}

	pkt, _ := packet.New(
		packet.WithProto(proto.UDP),
		packet.WithSrcAddrPort("10.0.0.1:12345"),
		packet.WithDstAddrPort("10.0.0.2:53"),
		packet.WithSize(42),
	)

	ctx := context.Background()
	allocs := testing.AllocsPerRun(200, func() {
		out, act, procErr := f.Process(ctx, pkt)
		if procErr != nil || act != module.Continue || out != pkt {
			t.Fatalf("unexpected Process result: (%v, %v, %v)", out, act, procErr)
		}
	})
	if allocs != 0 {
		t.Fatalf("Process without tracing allocated %.1f times/op; want 0", allocs)
	}
	if _, hasTrace := pkt.GetMeta(filter.TraceMetaKey); hasTrace {
		t.Fatal("expected no trace metadata when tracing is disabled")
	}
}
