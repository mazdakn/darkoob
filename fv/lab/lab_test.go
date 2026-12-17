package lab

import (
	"context"
	"sync/atomic"
	"testing"
)

func TestCleanupAllActiveLabsRunsEveryLabCleanup(t *testing.T) {
	var cleaned atomic.Int32
	newStubLab := func() *Lab {
		l := &Lab{
			networks: make(map[string]*Network),
			nodes:    make(map[string]*Node),
		}
		l.sigStop = func() { unregisterActiveLab(l) }
		l.onCleanup(func(context.Context) { cleaned.Add(1) })
		registerActiveLab(l)
		return l
	}

	l1 := newStubLab()
	l2 := newStubLab()
	l3 := newStubLab()

	// Unregistering l3 simulates a lab that already finished normally.
	if err := l3.Cleanup(context.Background()); err != nil {
		t.Fatalf("l3.Cleanup: %v", err)
	}
	if cleaned.Load() != 1 {
		t.Fatalf("cleaned after l3 = %d; want 1", cleaned.Load())
	}

	// Shared signal cleanup must clean all remaining active labs (l1 and l2).
	cleanupAllActiveLabs()
	if cleaned.Load() != 3 {
		t.Fatalf("cleaned after cleanupAllActiveLabs = %d; want 3", cleaned.Load())
	}

	// Idempotent subsequent cleanups.
	_ = l1.Cleanup(context.Background())
	_ = l2.Cleanup(context.Background())
	if cleaned.Load() != 3 {
		t.Fatalf("cleaned after redundant cleanups = %d; want 3", cleaned.Load())
	}
}

func TestShellQuoteAndHeredocDelimiter(t *testing.T) {
	if got := shellQuote("plain"); got != "'plain'" {
		t.Fatalf("shellQuote(plain) = %q", got)
	}
	if got := shellQuote("it's $(bad)"); got != `'it'\''s $(bad)'` {
		t.Fatalf("shellQuote(single-quote) = %q", got)
	}

	if d := uniqueHeredocDelimiter("hello\nworld"); d != "DARKOOB_EOF" {
		t.Fatalf("default delimiter = %q; want DARKOOB_EOF", d)
	}
	if d := uniqueHeredocDelimiter("DARKOOB_EOF\nDARKOOB_EOF_1\nbody"); d != "DARKOOB_EOF_2" {
		t.Fatalf("collision delimiter = %q; want DARKOOB_EOF_2", d)
	}
}
