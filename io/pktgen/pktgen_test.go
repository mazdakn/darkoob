package pktgen_test

import (
	"bytes"
	"context"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/mazdakn/darkoob/io/pktgen"
	"github.com/mazdakn/darkoob/net/packet"
	"github.com/mazdakn/darkoob/net/proto"
)

func TestConfigValidation(t *testing.T) {
	bad := []pktgen.Config{
		{Protos: []proto.Proto{proto.ICMP}},
		{SrcCIDR: "not-a-cidr"},
		{DstCIDR: "999.0.0.1/24"},
		{SrcPortMin: 5000, SrcPortMax: 4000},
		{DstPortMin: 443, DstPortMax: 80},
		{MinPayload: -1},
		{MaxPayload: -1},
		{MinPayload: 100, MaxPayload: 50},
		{MinPayload: 70000},
		{MaxPayload: 70000},
		{MaxPackets: -1},
		{Interval: -time.Millisecond},
	}
	for _, cfg := range bad {
		if _, err := pktgen.New(cfg); err == nil {
			t.Errorf("expected Validate error for %+v", cfg)
		}
	}

	g, err := pktgen.New(pktgen.Config{})
	if err != nil {
		t.Fatalf("New(zero): %v", err)
	}
	if g.Name() != "pktgen" {
		t.Fatalf("Name() = %q; want pktgen", g.Name())
	}
	if msg, attrs := g.Status(); msg == "" || len(attrs) == 0 {
		t.Fatalf("unexpected Status: (%q, %v)", msg, attrs)
	}
}

func TestGenerateTCPAndUDPBoundsAndDeterminism(t *testing.T) {
	srcNet := netip.MustParsePrefix("192.0.2.0/24")
	dstNet := netip.MustParsePrefix("203.0.113.0/28")

	cfg := pktgen.Config{
		Name:         "test-gen",
		SrcCIDR:      srcNet.String(),
		DstCIDR:      dstNet.String(),
		SrcPortMin:   10000,
		SrcPortMax:   10050,
		DstPortMin:   80,
		DstPortMax:   443,
		MinPayload:   12,
		MaxPayload:   48,
		IngressIface: "eth0",
		Seed:         12345,
		HasSeed:      true,
	}

	g1, err := pktgen.New(cfg)
	if err != nil {
		t.Fatalf("New g1: %v", err)
	}
	g2, err := pktgen.New(cfg)
	if err != nil {
		t.Fatalf("New g2: %v", err)
	}

	pkts1 := g1.Generate(100)
	pkts2 := g2.Generate(100)
	if len(pkts1) != 100 || g1.Generated() != 100 {
		t.Fatalf("len=%d generated=%d; want 100", len(pkts1), g1.Generated())
	}

	var tcpCount, udpCount int
	for i := range pkts1 {
		p1, p2 := pkts1[i], pkts2[i]
		if p1.Proto != p2.Proto || p1.Src != p2.Src || p1.Dst != p2.Dst || !bytes.Equal(p1.Payload, p2.Payload) {
			t.Fatalf("packet %d diverged with same seed: %+v vs %+v", i, p1, p2)
		}
		switch p1.Proto {
		case proto.TCP:
			tcpCount++
		case proto.UDP:
			udpCount++
		default:
			t.Fatalf("unexpected proto %v", p1.Proto)
		}
		if !srcNet.Contains(p1.Src.Addr()) {
			t.Fatalf("Src %v outside %v", p1.Src.Addr(), srcNet)
		}
		if !dstNet.Contains(p1.Dst.Addr()) {
			t.Fatalf("Dst %v outside %v", p1.Dst.Addr(), dstNet)
		}
		if p1.Src.Port() < 10000 || p1.Src.Port() > 10050 {
			t.Fatalf("Src port %d out of [10000, 10050]", p1.Src.Port())
		}
		if p1.Dst.Port() < 80 || p1.Dst.Port() > 443 {
			t.Fatalf("Dst port %d out of [80, 443]", p1.Dst.Port())
		}
		if len(p1.Payload) < 12 || len(p1.Payload) > 48 || int(p1.Size) != len(p1.Payload) {
			t.Fatalf("invalid payload len=%d size=%d", len(p1.Payload), p1.Size)
		}
		if p1.IngressIface != "eth0" {
			t.Fatalf("IngressIface = %q; want eth0", p1.IngressIface)
		}
	}
	if tcpCount == 0 || udpCount == 0 {
		t.Fatalf("expected both TCP and UDP packets; got tcp=%d udp=%d", tcpCount, udpCount)
	}
}

func TestSingleProtocolAndIPv6AndPinnedBounds(t *testing.T) {
	v6Src := netip.MustParsePrefix("2001:db8:1::/48")
	v6Dst := netip.MustParsePrefix("2001:db8:2::/96")

	for _, wantProto := range []proto.Proto{proto.TCP, proto.UDP} {
		g, err := pktgen.New(pktgen.Config{
			Protos:     []proto.Proto{wantProto},
			SrcCIDR:    v6Src.String(),
			DstCIDR:    v6Dst.String(),
			SrcPortMin: 5555,
			SrcPortMax: 5555,
			DstPortMin: 443,
			DstPortMax: 443,
			MinPayload: 32,
			Seed:       9,
			HasSeed:    true,
		})
		if err != nil {
			t.Fatalf("New(%s): %v", wantProto, err)
		}
		for _, p := range g.Generate(20) {
			if p.Proto != wantProto {
				t.Fatalf("Proto = %v; want %v", p.Proto, wantProto)
			}
			if !v6Src.Contains(p.Src.Addr()) || !v6Dst.Contains(p.Dst.Addr()) {
				t.Fatalf("IPv6 addrs out of prefix: %v -> %v", p.Src, p.Dst)
			}
			if p.Src.Port() != 5555 || p.Dst.Port() != 443 {
				t.Fatalf("ports = %d -> %d; want 5555 -> 443", p.Src.Port(), p.Dst.Port())
			}
			if len(p.Payload) != 32 {
				t.Fatalf("payload len = %d; want fixed 32", len(p.Payload))
			}
		}
	}
}

func TestRunMaxPacketsAndIntervalCancellation(t *testing.T) {
	g, err := pktgen.New(pktgen.Config{
		MaxPackets: 15,
		Seed:       7,
		HasSeed:    true,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := g.Run(context.Background(), nil); err == nil {
		t.Fatal("expected error for nil emit func")
	}

	var count int
	if err := g.Run(context.Background(), func(_ context.Context, pkt *packet.Packet) error {
		if pkt == nil {
			t.Error("emitted nil packet")
		}
		count++
		return nil
	}); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if count != 15 {
		t.Fatalf("emitted = %d; want 15", count)
	}

	// Unlimited with interval stops cleanly on ctx cancel.
	paced, err := pktgen.New(pktgen.Config{
		Interval: 5 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("New paced: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	var pacedCount int
	if err := paced.Run(ctx, func(_ context.Context, _ *packet.Packet) error {
		pacedCount++
		return nil
	}); err != nil {
		t.Fatalf("paced Run: %v", err)
	}
	if pacedCount == 0 {
		t.Fatal("expected at least one packet emitted before timeout")
	}
}

func TestConcurrency(t *testing.T) {
	g, err := pktgen.New(pktgen.Config{Seed: 1, HasSeed: true})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 25 {
				p := g.Next()
				if p == nil || !p.Src.IsValid() || !p.Dst.IsValid() {
					t.Errorf("invalid packet: %+v", p)
				}
			}
		})
	}
	wg.Wait()
	if g.Generated() != 200 {
		t.Fatalf("Generated() = %d; want 200", g.Generated())
	}
}
