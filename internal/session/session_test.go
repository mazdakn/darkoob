package session_test

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mazdakn/darkoob/internal/session"
	"github.com/mazdakn/darkoob/net/packet"
)

func TestTableMatchTargetReplacesAndClosesOldSession(t *testing.T) {
	tbl := session.New[*atomic.Bool](session.Options{
		Label:       "test",
		Name:        "t",
		Timeout:     time.Second,
		MatchTarget: true,
	})
	defer func() { _ = tbl.Close() }()

	key := netip.MustParseAddrPort("10.0.0.1:1000")
	t1 := netip.MustParseAddrPort("10.0.0.2:80")
	t2 := netip.MustParseAddrPort("10.0.0.3:80")

	dial := func() (*atomic.Bool, error) { return new(atomic.Bool), nil }
	onClose := func(b *atomic.Bool) { b.Store(true) }
	waitClosed := func(s *session.Session[*atomic.Bool]) { <-s.Closed() }

	s1, err := tbl.GetOrCreate(key, t1, dial, onClose, waitClosed)
	if err != nil {
		t.Fatalf("first GetOrCreate: %v", err)
	}
	s1Again, err := tbl.GetOrCreate(key, t1, dial, onClose, waitClosed)
	if err != nil || s1Again != s1 {
		t.Fatalf("expected existing session reuse, got (%v, %v)", s1Again, err)
	}

	s2, err := tbl.GetOrCreate(key, t2, dial, onClose, waitClosed)
	if err != nil {
		t.Fatalf("second GetOrCreate: %v", err)
	}
	if s2 == s1 {
		t.Fatal("expected new session when target changed")
	}
	if !s1.Value.Load() {
		t.Fatal("expected replaced session to be closed")
	}
	if tbl.Len() != 1 {
		t.Fatalf("Len() = %d; want 1", tbl.Len())
	}
}

func TestReplyInputComparabilityAndValidation(t *testing.T) {
	tbl := session.New[int](session.Options{
		Label:       "test",
		Name:        "mod",
		ReplyBuffer: 2,
	})
	defer func() { _ = tbl.Close() }()

	r1 := session.NewReplyInput("test", "mod", tbl, tbl, nil)
	r2 := session.NewReplyInput("test", "mod", tbl, tbl, nil)
	if r1 != r2 {
		t.Fatal("expected ReplyInput values for same table to compare equal")
	}
	if r1.Name() != "mod-replies" {
		t.Fatalf("Name() = %q; want mod-replies", r1.Name())
	}

	if err := r1.Run(context.Background(), nil); err == nil {
		t.Fatal("expected error for nil emit")
	}

	nilReply := session.NewReplyInput[int]("test", "mod", nil, tbl, nil)
	if err := nilReply.Run(context.Background(), func(context.Context, *packet.Packet) error { return nil }); err == nil {
		t.Fatal("expected error when table is nil")
	}
}
