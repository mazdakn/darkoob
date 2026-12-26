package filter_test

import (
	"context"
	"net/netip"
	"sync"
	"testing"

	"github.com/mazdakn/darkoob/engine"
	"github.com/mazdakn/darkoob/io/pktgen"
	"github.com/mazdakn/darkoob/net/packet"
	"github.com/mazdakn/darkoob/net/proto"
	"github.com/mazdakn/darkoob/transform/filter"
)

func TestFilterTransformerProcess(t *testing.T) {
	dropBad, err := filter.NewRule(filter.RuleConfig{
		Name:    "drop-bad",
		Order:   10,
		Match:   filter.Criteria{Protos: []proto.Proto{proto.UDP}},
		Payload: "forbidden",
		Action:  filter.Drop,
	})
	if err != nil {
		t.Fatalf("NewRule: %v", err)
	}

	f, err := filter.New(filter.Config{
		Name:          "udp-guard",
		DefaultAction: filter.Accept,
		Trace:         true,
		Rules:         []*filter.Rule{dropBad},
	})
	if err != nil {
		t.Fatalf("filter.New: %v", err)
	}
	if f.Name() != "udp-guard" {
		t.Fatalf("Name() = %q; want udp-guard", f.Name())
	}

	allowedPkt := &packet.Packet{
		Proto:   proto.UDP,
		Src:     netip.MustParseAddrPort("10.0.0.1:1234"),
		Dst:     netip.MustParseAddrPort("10.0.0.2:5000"),
		Payload: []byte("hello"),
		Size:    5,
	}
	outPkt, act, err := f.Process(context.Background(), allowedPkt)
	if err != nil {
		t.Fatalf("Process allowed: %v", err)
	}
	if act != engine.Continue || outPkt != allowedPkt {
		t.Fatalf("Process allowed = (%v, %v); want (pkt, Continue)", outPkt, act)
	}
	traceVal, ok := outPkt.GetMeta(filter.TraceMetaKey)
	if !ok {
		t.Fatal("expected trace metadata on allowed packet")
	}
	trace, ok := traceVal.([]*filter.Rule)
	if !ok || len(trace) != 1 || trace[0].Name() != "drop-bad" {
		t.Fatalf("unexpected trace: %#v", traceVal)
	}

	blockedPkt := &packet.Packet{
		Proto:   proto.UDP,
		Src:     netip.MustParseAddrPort("10.0.0.1:1234"),
		Dst:     netip.MustParseAddrPort("10.0.0.2:5000"),
		Payload: []byte("this is forbidden"),
		Size:    17,
	}
	outPkt, act, err = f.Process(context.Background(), blockedPkt)
	if err != nil {
		t.Fatalf("Process blocked: %v", err)
	}
	if act != engine.Drop || outPkt != nil {
		t.Fatalf("Process blocked = (%v, %v); want (nil, Drop)", outPkt, act)
	}
	if dropBad.PacketCount() != 1 || dropBad.ByteCount() != 17 {
		t.Errorf("rule counters = (%d pkts, %d bytes); want (1, 17)", dropBad.PacketCount(), dropBad.ByteCount())
	}
}

func TestFilterDefaultDrop(t *testing.T) {
	allowPort, _ := filter.NewRule(filter.RuleConfig{
		Match:  filter.Criteria{DstPorts: []uint16{53}},
		Action: filter.Accept,
	})
	f, err := filter.New(filter.Config{
		DefaultAction: filter.Drop,
		Rules:         []*filter.Rule{allowPort},
	})
	if err != nil {
		t.Fatalf("filter.New: %v", err)
	}

	dnsPkt := &packet.Packet{Proto: proto.UDP, Dst: netip.AddrPortFrom(netip.Addr{}, 53)}
	if _, act, err := f.Process(context.Background(), dnsPkt); err != nil || act != engine.Continue {
		t.Fatalf("dns packet = (%v, %v); want (Continue, nil)", act, err)
	}

	otherPkt := &packet.Packet{Proto: proto.UDP, Dst: netip.AddrPortFrom(netip.Addr{}, 8080)}
	if _, act, err := f.Process(context.Background(), otherPkt); err != nil || act != engine.Drop {
		t.Fatalf("other packet = (%v, %v); want (Drop, nil)", act, err)
	}
}

func TestFilterConcurrentProcess(t *testing.T) {
	rule, _ := filter.NewRule(filter.RuleConfig{
		Match:  filter.Criteria{Protos: []proto.Proto{proto.UDP}},
		Action: filter.Accept,
	})
	f, err := filter.New(filter.Config{Rules: []*filter.Rule{rule}})
	if err != nil {
		t.Fatalf("filter.New: %v", err)
	}

	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 100 {
				pkt := &packet.Packet{Proto: proto.UDP, Size: 10}
				if _, act, err := f.Process(context.Background(), pkt); err != nil || act != engine.Continue {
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
	r1, _ := filter.NewRule(filter.RuleConfig{
		Match:  filter.Criteria{Protos: []proto.Proto{proto.TCP}, DstPorts: []uint16{443}},
		Action: filter.Drop,
	})
	r2, _ := filter.NewRule(filter.RuleConfig{
		Match:  filter.Criteria{Protos: []proto.Proto{proto.UDP}, DstPorts: []uint16{53}},
		Action: filter.Accept,
	})
	f, err := filter.New(filter.Config{
		DefaultAction: filter.Accept,
		Rules:         []*filter.Rule{r1, r2},
	})
	if err != nil {
		t.Fatalf("filter.New: %v", err)
	}

	if _, act, err := f.Process(context.Background(), nil); err == nil || act != engine.Drop {
		t.Fatalf("nil packet = (%v, %v); want (Drop, error)", act, err)
	}

	pkt := &packet.Packet{
		Proto: proto.UDP,
		Src:   netip.MustParseAddrPort("10.0.0.1:12345"),
		Dst:   netip.MustParseAddrPort("10.0.0.2:53"),
		Size:  42,
	}

	ctx := context.Background()
	allocs := testing.AllocsPerRun(200, func() {
		out, act, procErr := f.Process(ctx, pkt)
		if procErr != nil || act != engine.Continue || out != pkt {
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

func TestFilterWithPktGenTCPAndUDP(t *testing.T) {
	gen, err := pktgen.New(pktgen.Config{
		Protos:  []proto.Proto{proto.TCP, proto.UDP},
		SrcCIDR: "10.10.0.0/16",
		DstCIDR: "198.51.100.0/24",
		Seed:    7,
		HasSeed: true,
	})
	if err != nil {
		t.Fatalf("pktgen.New: %v", err)
	}

	allowTCP, err := filter.NewRule(filter.RuleConfig{
		Name:   "allow-tcp",
		Match:  filter.Criteria{Protos: []proto.Proto{proto.TCP}},
		Action: filter.Accept,
	})
	if err != nil {
		t.Fatalf("NewRule: %v", err)
	}
	f, err := filter.New(filter.Config{
		DefaultAction: filter.Drop,
		Rules:         []*filter.Rule{allowTCP},
	})
	if err != nil {
		t.Fatalf("filter.New: %v", err)
	}

	var accepted, dropped int
	for _, pkt := range gen.Generate(60) {
		_, act, err := f.Process(context.Background(), pkt)
		if err != nil {
			t.Fatalf("Process: %v", err)
		}
		switch pkt.Proto {
		case proto.TCP:
			if act != engine.Continue {
				t.Fatalf("expected TCP packet to continue, got %v", act)
			}
			accepted++
		case proto.UDP:
			if act != engine.Drop {
				t.Fatalf("expected UDP packet to drop, got %v", act)
			}
			dropped++
		}
	}
	if accepted == 0 || dropped == 0 || allowTCP.PacketCount() != uint64(accepted) {
		t.Fatalf("accepted=%d dropped=%d ruleCount=%d", accepted, dropped, allowTCP.PacketCount())
	}
}
