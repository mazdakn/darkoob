package fault_test

import (
	"bytes"
	"context"
	"errors"
	"math"
	"sync"
	"testing"
	"time"

	"github.com/mazdakn/darkoob/module"
	"github.com/mazdakn/darkoob/net/packet"
	"github.com/mazdakn/darkoob/transform/fault"
)

func TestConfigValidation(t *testing.T) {
	bad := []fault.Config{
		{DropRate: -0.1},
		{DropRate: 1.1},
		{DropRate: math.NaN()},
		{CorruptRate: -0.01},
		{CorruptRate: 1.5},
		{CorruptRate: math.Inf(1)},
		{Delay: -time.Millisecond},
		{Jitter: -time.Millisecond},
	}
	for _, cfg := range bad {
		if _, err := fault.New(cfg); err == nil {
			t.Errorf("expected Validate error for %+v", cfg)
		}
	}
	// Zero config is a valid passthrough.
	fi, err := fault.New(fault.Config{})
	if err != nil {
		t.Fatalf("New(zero): %v", err)
	}
	if fi.Name() != "fault" {
		t.Fatalf("Name = %q; want fault", fi.Name())
	}
}

func TestDropRateDeterministicWithSeed(t *testing.T) {
	run := func() (passed, dropped uint64) {
		fi, err := fault.New(fault.Config{
			Name:     "drop50",
			DropRate: 0.5,
			Seed:     42,
			HasSeed:  true,
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		for range 200 {
			_, _, _ = fi.Process(context.Background(), &packet.Packet{Payload: []byte("hi")})
		}
		return fi.Passed(), fi.Dropped()
	}

	p1, d1 := run()
	p2, d2 := run()
	if p1 != p2 || d1 != d2 {
		t.Fatalf("seeded runs diverged: (%d,%d) vs (%d,%d)", p1, d1, p2, d2)
	}
	if p1+d1 != 200 || d1 < 70 || d1 > 130 {
		t.Fatalf("unexpected 50%% drop split: passed=%d dropped=%d", p1, d1)
	}
}

func TestCorruptFlipsSingleBitAndInvalidatesRaw(t *testing.T) {
	fi, err := fault.New(fault.Config{
		CorruptRate: 1.0,
		Seed:        7,
		HasSeed:     true,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	orig := []byte("hello-world")
	pkt := &packet.Packet{
		Payload: bytes.Clone(orig),
		Size:    uint32(len(orig)),
		Meta: map[string]any{
			packet.MetaCaptureRaw: []byte{0x45, 0x00},
		},
	}
	out, act, err := fi.Process(context.Background(), pkt)
	if err != nil || act != module.Continue {
		t.Fatalf("Process = (%v, %v, %v)", out, act, err)
	}
	if bytes.Equal(out.Payload, orig) {
		t.Fatal("expected payload to be corrupted")
	}
	// Verify exactly 1 bit was flipped.
	diffBits := 0
	for i := range orig {
		x := orig[i] ^ out.Payload[i]
		for x != 0 {
			diffBits += int(x & 1)
			x >>= 1
		}
	}
	if diffBits != 1 {
		t.Fatalf("flipped %d bits; want 1", diffBits)
	}
	if _, ok := out.GetMeta(packet.MetaCaptureRaw); ok {
		t.Fatal("expected MetaCaptureRaw to be invalidated after corruption")
	}
	if fi.Corrupted() != 1 || len(fi.Metrics()) != 4 {
		t.Fatalf("corrupted=%d metrics=%d", fi.Corrupted(), len(fi.Metrics()))
	}
}

func TestDelayJitterAndContextCancellation(t *testing.T) {
	fi, err := fault.New(fault.Config{
		Delay:   30 * time.Millisecond,
		Jitter:  5 * time.Millisecond,
		Seed:    1,
		HasSeed: true,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	start := time.Now()
	if _, act, err := fi.Process(context.Background(), &packet.Packet{Payload: []byte("ok")}); err != nil || act != module.Continue {
		t.Fatalf("Process: (%v, %v)", act, err)
	}
	if elapsed := time.Since(start); elapsed < 20*time.Millisecond {
		t.Fatalf("delay too short: %v", elapsed)
	}
	if fi.Delayed() != 1 {
		t.Fatalf("Delayed = %d; want 1", fi.Delayed())
	}

	// Context cancellation aborts a long delay immediately.
	slow, err := fault.New(fault.Config{Delay: 5 * time.Second})
	if err != nil {
		t.Fatalf("New slow: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, _, err := slow.Process(ctx, &packet.Packet{Payload: []byte("x")}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded, got %v", err)
	}
}

func TestConcurrency(t *testing.T) {
	fi, err := fault.New(fault.Config{
		DropRate:    0.25,
		CorruptRate: 0.25,
		Seed:        99,
		HasSeed:     true,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 25 {
				p := &packet.Packet{Payload: []byte("concurrent")}
				_, _, _ = fi.Process(context.Background(), p)
			}
		})
	}
	wg.Wait()

	if fi.Passed()+fi.Dropped() != 200 {
		t.Fatalf("total = %d; want 200", fi.Passed()+fi.Dropped())
	}
}

func BenchmarkFaultPassthrough(b *testing.B) {
	fi, err := fault.New(fault.Config{})
	if err != nil {
		b.Fatalf("New: %v", err)
	}
	ctx := context.Background()
	pkt := &packet.Packet{Payload: []byte("bench")}

	b.ReportAllocs()
	for b.Loop() {
		_, _, _ = fi.Process(ctx, pkt)
	}
}
