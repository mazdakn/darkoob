package ratelimit_test

import (
	"context"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/mazdakn/darkoob/flow"
	"github.com/mazdakn/darkoob/module"
	"github.com/mazdakn/darkoob/net/packet"
	"github.com/mazdakn/darkoob/net/proto"
	"github.com/mazdakn/darkoob/transform/ratelimit"
)

func TestConfigValidationAndScopeParsing(t *testing.T) {
	if _, err := ratelimit.New(ratelimit.Config{}); err == nil {
		t.Fatal("expected error when neither MaxPackets nor MaxBytes is set")
	}
	if _, err := ratelimit.New(ratelimit.Config{MaxPackets: 10, Window: -time.Second}); err == nil {
		t.Fatal("expected error for negative window")
	}
	if _, err := ratelimit.New(ratelimit.Config{MaxPackets: 10, MaxKeys: -2}); err == nil {
		t.Fatal("expected error for MaxKeys < UnlimitedKeys")
	}
	if _, err := ratelimit.ParseScope("bogus"); err == nil {
		t.Fatal("expected error for invalid scope")
	}
	for name, want := range map[string]ratelimit.Scope{
		"":       ratelimit.ScopeGlobal,
		"global": ratelimit.ScopeGlobal,
		"src_ip": ratelimit.ScopeSrcIP,
		"dst_ip": ratelimit.ScopeDstIP,
		"flow":   ratelimit.ScopeFlow,
	} {
		got, err := ratelimit.ParseScope(name)
		if err != nil || got != want {
			t.Errorf("ParseScope(%q) = (%v, %v); want (%v, nil)", name, got, err, want)
		}
	}
}

func TestSlidingWindowBoundarySmoothing(t *testing.T) {
	now := time.Unix(1700000000, 0)
	rl, err := ratelimit.New(ratelimit.Config{
		Name:       "smooth",
		Scope:      ratelimit.ScopeGlobal,
		Window:     time.Second,
		MaxPackets: 10,
		Now:        func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ctx := context.Background()
	pkt := &packet.Packet{Payload: []byte("x"), Size: 1}

	// Send 10 packets near the end of window 0 (t = 0.9s): all 10 allowed.
	now = now.Add(900 * time.Millisecond)
	for i := range 10 {
		if _, act, err := rl.Process(ctx, pkt); err != nil || act != module.Continue {
			t.Fatalf("pkt %d in window 0 = (%v, %v); want Continue", i, act, err)
		}
	}
	// 11th packet in window 0 must drop.
	if _, act, err := rl.Process(ctx, pkt); err != nil || act != module.Drop {
		t.Fatalf("11th pkt = (%v, %v); want Drop", act, err)
	}

	// Cross into window 1 at t = 1.05s (95% of window 0 still overlaps):
	// effective count = 10 * 0.95 = 9.5; +1 = 10.5 > 10 -> must DROP (no fixed-window burst!).
	now = now.Add(150 * time.Millisecond)
	if _, act, err := rl.Process(ctx, pkt); err != nil || act != module.Drop {
		t.Fatalf("boundary burst pkt = (%v, %v); want Drop", act, err)
	}

	// Advance to t = 1.5s (50% of window 0 overlaps):
	// effective count = 10 * 0.5 = 5.0 -> 5 more packets should be allowed, 6th dropped.
	now = now.Add(450 * time.Millisecond)
	for i := range 5 {
		if _, act, err := rl.Process(ctx, pkt); err != nil || act != module.Continue {
			t.Fatalf("mid-window pkt %d = (%v, %v); want Continue", i, act, err)
		}
	}
	if _, act, err := rl.Process(ctx, pkt); err != nil || act != module.Drop {
		t.Fatalf("6th mid-window pkt = (%v, %v); want Drop", act, err)
	}

	// Advance 2 full windows: previous state decays completely -> 10 allowed again.
	now = now.Add(2 * time.Second)
	for i := range 10 {
		if _, act, err := rl.Process(ctx, pkt); err != nil || act != module.Continue {
			t.Fatalf("fresh-window pkt %d = (%v, %v); want Continue", i, act, err)
		}
	}

	if rl.Allowed() != 25 || rl.Dropped() != 3 {
		t.Fatalf("counters = (allowed=%d, dropped=%d); want (25, 3)", rl.Allowed(), rl.Dropped())
	}
	if len(rl.Metrics()) != 3 {
		t.Fatalf("expected 3 metrics, got %d", len(rl.Metrics()))
	}
}

func TestByteAndDualLimitsAreAtomic(t *testing.T) {
	now := time.Unix(1700000000, 0)
	rl, err := ratelimit.New(ratelimit.Config{
		Window:     time.Second,
		MaxPackets: 2,
		MaxBytes:   100,
		Now:        func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ctx := context.Background()
	big := &packet.Packet{Size: 120}
	small := &packet.Packet{Size: 40}

	// Rejected by MaxBytes must NOT consume packet quota.
	if _, act, _ := rl.Process(ctx, big); act != module.Drop {
		t.Fatal("expected oversized packet to be dropped")
	}
	if _, act, _ := rl.Process(ctx, small); act != module.Continue {
		t.Fatal("expected 1st small packet to pass")
	}
	if _, act, _ := rl.Process(ctx, small); act != module.Continue {
		t.Fatal("expected 2nd small packet to pass")
	}
	// 3rd small packet exceeds MaxPackets=2 (even though 80+40>100 too).
	if _, act, _ := rl.Process(ctx, small); act != module.Drop {
		t.Fatal("expected 3rd small packet to be dropped")
	}
}

func TestKeyedScopesEvictionAndFlowSharing(t *testing.T) {
	now := time.Unix(1700000000, 0)
	ctx := context.Background()

	// Per-src-IP scope with MaxKeys=1 and stale eviction.
	rlSrc, err := ratelimit.New(ratelimit.Config{
		Scope:      ratelimit.ScopeSrcIP,
		Window:     time.Second,
		MaxPackets: 1,
		MaxKeys:    1,
		Now:        func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("New src_ip: %v", err)
	}
	pA := &packet.Packet{Src: netip.MustParseAddrPort("10.0.0.1:1000"), Size: 10}
	pB := &packet.Packet{Src: netip.MustParseAddrPort("10.0.0.2:1000"), Size: 10}

	if _, act, _ := rlSrc.Process(ctx, pA); act != module.Continue {
		t.Fatal("expected pA allowed")
	}
	// MaxKeys=1 is full with fresh pA -> pB rejected.
	if _, act, _ := rlSrc.Process(ctx, pB); act != module.Drop {
		t.Fatal("expected pB dropped when MaxKeys=1 is full")
	}
	// Advance 2 windows so pA becomes stale and gets evicted -> pB allowed.
	now = now.Add(2 * time.Second)
	if _, act, _ := rlSrc.Process(ctx, pB); act != module.Continue {
		t.Fatal("expected pB allowed after stale eviction of pA")
	}
	if rlSrc.ActiveKeys() != 1 {
		t.Fatalf("ActiveKeys = %d; want 1", rlSrc.ActiveKeys())
	}

	// Flow scope shares limit across forward and reverse packets of the same Flow.
	tbl, err := flow.NewTable(flow.TableConfig{})
	if err != nil {
		t.Fatalf("NewTable: %v", err)
	}
	defer func() { _ = tbl.Close() }()

	tup := flow.Tuple{
		Proto: proto.UDP,
		Src:   netip.MustParseAddrPort("10.0.0.1:1234"),
		Dst:   netip.MustParseAddrPort("10.0.0.2:53"),
	}
	f, dirF, _, _ := tbl.Track(ctx, tup, 10, nil)
	_, dirR, _, _ := tbl.Track(ctx, tup.Reverse(), 10, nil)

	rlFlow, err := ratelimit.New(ratelimit.Config{
		Scope:      ratelimit.ScopeFlow,
		Window:     time.Second,
		MaxPackets: 2,
		Now:        func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("New flow: %v", err)
	}

	fwd := &packet.Packet{Proto: proto.UDP, Src: tup.Src, Dst: tup.Dst, Flow: f, Direction: dirF, Size: 10}
	rev := &packet.Packet{Proto: proto.UDP, Src: tup.Dst, Dst: tup.Src, Flow: f, Direction: dirR, Size: 10}
	if _, act, _ := rlFlow.Process(ctx, fwd); act != module.Continue {
		t.Fatal("expected 1st flow packet allowed")
	}
	if _, act, _ := rlFlow.Process(ctx, rev); act != module.Continue {
		t.Fatal("expected 2nd (reverse) flow packet allowed")
	}
	if _, act, _ := rlFlow.Process(ctx, fwd); act != module.Drop {
		t.Fatal("expected 3rd packet on same flow dropped")
	}
}

func TestConcurrency(t *testing.T) {
	rl, err := ratelimit.New(ratelimit.Config{
		Scope:      ratelimit.ScopeSrcIP,
		Window:     time.Second,
		MaxPackets: 50,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	pkt := &packet.Packet{Src: netip.MustParseAddrPort("10.0.0.1:1234"), Size: 32}

	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 25 {
				_, _, _ = rl.Process(context.Background(), pkt)
			}
		})
	}
	wg.Wait()

	if rl.Allowed()+rl.Dropped() != 200 {
		t.Fatalf("total = %d; want 200", rl.Allowed()+rl.Dropped())
	}
	if rl.Allowed() > 50 {
		t.Fatalf("allowed = %d; exceeds limit 50", rl.Allowed())
	}
}

func BenchmarkRateLimitGlobal(b *testing.B) {
	rl, err := ratelimit.New(ratelimit.Config{
		Scope:      ratelimit.ScopeGlobal,
		Window:     time.Second,
		MaxPackets: 1_000_000_000,
	})
	if err != nil {
		b.Fatalf("New: %v", err)
	}
	ctx := context.Background()
	pkt := &packet.Packet{Src: netip.MustParseAddrPort("10.0.0.1:1234"), Size: 64}

	b.ReportAllocs()
	for b.Loop() {
		_, _, _ = rl.Process(ctx, pkt)
	}
}

func BenchmarkRateLimitSrcIP(b *testing.B) {
	rl, err := ratelimit.New(ratelimit.Config{
		Scope:      ratelimit.ScopeSrcIP,
		Window:     time.Second,
		MaxPackets: 1_000_000_000,
	})
	if err != nil {
		b.Fatalf("New: %v", err)
	}
	ctx := context.Background()
	pkt := &packet.Packet{Src: netip.MustParseAddrPort("10.0.0.1:1234"), Size: 64}

	b.ReportAllocs()
	for b.Loop() {
		_, _, _ = rl.Process(ctx, pkt)
	}
}
