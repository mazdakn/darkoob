package impair_test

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
	"github.com/mazdakn/darkoob/transform/impair"
)

func TestConfigValidation(t *testing.T) {
	bad := []impair.Config{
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
		if _, err := impair.New(cfg); err == nil {
			t.Errorf("expected Validate error for %+v", cfg)
		}
	}
	// Zero config is a valid passthrough.
	im, err := impair.New(impair.Config{})
	if err != nil {
		t.Fatalf("New(zero): %v", err)
	}
	if im.Name() != "impair" {
		t.Fatalf("Name = %q; want impair", im.Name())
	}
}

func TestDropRateDeterministicWithSeed(t *testing.T) {
	run := func() (passed, dropped uint64) {
		im, err := impair.New(impair.Config{
			Name:     "drop50",
			DropRate: 0.5,
			Seed:     42,
			HasSeed:  true,
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		for range 200 {
			_, _, _ = im.Process(context.Background(), &packet.Packet{Payload: []byte("hi")})
		}
		return im.Passed(), im.Dropped()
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
	im, err := impair.New(impair.Config{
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
	out, act, err := im.Process(context.Background(), pkt)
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
	if im.Corrupted() != 1 || len(im.Metrics()) != 4 {
		t.Fatalf("corrupted=%d metrics=%d", im.Corrupted(), len(im.Metrics()))
	}
}

func TestDelayJitterAndContextCancellation(t *testing.T) {
	im, err := impair.New(impair.Config{
		Delay:   30 * time.Millisecond,
		Jitter:  5 * time.Millisecond,
		Seed:    1,
		HasSeed: true,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	start := time.Now()
	if _, act, err := im.Process(context.Background(), &packet.Packet{Payload: []byte("ok")}); err != nil || act != module.Continue {
		t.Fatalf("Process: (%v, %v)", act, err)
	}
	if elapsed := time.Since(start); elapsed < 20*time.Millisecond {
		t.Fatalf("delay too short: %v", elapsed)
	}
	if im.Delayed() != 1 {
		t.Fatalf("Delayed = %d; want 1", im.Delayed())
	}

	// Context cancellation aborts a long delay immediately.
	slow, err := impair.New(impair.Config{Delay: 5 * time.Second})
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
	im, err := impair.New(impair.Config{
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
				_, _, _ = im.Process(context.Background(), p)
			}
		})
	}
	wg.Wait()

	if im.Passed()+im.Dropped() != 200 {
		t.Fatalf("total = %d; want 200", im.Passed()+im.Dropped())
	}
}

func BenchmarkImpairPassthrough(b *testing.B) {
	im, err := impair.New(impair.Config{})
	if err != nil {
		b.Fatalf("New: %v", err)
	}
	ctx := context.Background()
	pkt := &packet.Packet{Payload: []byte("bench")}

	b.ReportAllocs()
	for b.Loop() {
		_, _, _ = im.Process(ctx, pkt)
	}
}
