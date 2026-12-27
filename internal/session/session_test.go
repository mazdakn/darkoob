package session_test

import (
	"context"
	"errors"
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

	// Nil logger must default safely and not panic when emit returns an error.
	sess, err := tbl.Add(netip.MustParseAddrPort("10.0.0.1:1000"), netip.MustParseAddrPort("10.0.0.2:80"), 1, nil)
	if err != nil {
		t.Fatalf("Add: %v", err)
	}
	if !tbl.EmitReply(sess, &packet.Packet{Payload: []byte("reply")}) {
		t.Fatal("expected EmitReply to succeed")
	}
	ctx, cancel := context.WithCancel(context.Background())
	if err := r1.Run(ctx, func(context.Context, *packet.Packet) error {
		cancel()
		return errors.New("emit boom")
	}); err != nil {
		t.Fatalf("ReplyInput.Run returned unexpected error: %v", err)
	}

	nilReply := session.NewReplyInput[int]("test", "mod", nil, tbl, nil)
	if err := nilReply.Run(context.Background(), func(context.Context, *packet.Packet) error { return nil }); err == nil {
		t.Fatal("expected error when table is nil")
	}

	noRepliesTbl := session.New[int](session.Options{
		Label:          "test",
		Name:           "mod",
		DisableReplies: true,
	})
	defer func() { _ = noRepliesTbl.Close() }()
	disabledReply := session.NewReplyInput("test", "mod", noRepliesTbl, noRepliesTbl, nil)
	if err := disabledReply.Run(context.Background(), func(context.Context, *packet.Packet) error { return nil }); err == nil {
		t.Fatal("expected error when replies are disabled")
	}
}

func TestTableAddGetCloseAllAndNilReadLoop(t *testing.T) {
	tbl := session.New[*atomic.Bool](session.Options{
		Label:          "test",
		Name:           "t",
		Timeout:        40 * time.Millisecond,
		MaxSessions:    1,
		DisableReplies: true,
	})
	defer func() { _ = tbl.Close() }()

	k1 := netip.MustParseAddrPort("10.0.0.1:1001")
	k2 := netip.MustParseAddrPort("10.0.0.2:1002")
	onClose := func(b *atomic.Bool) { b.Store(true) }

	v1 := new(atomic.Bool)
	s1, err := tbl.Add(k1, k1, v1, onClose)
	if err != nil {
		t.Fatalf("Add k1: %v", err)
	}
	if got, ok := tbl.Get(k1); !ok || got != s1 {
		t.Fatalf("Get(k1) = (%v, %v); want (%v, true)", got, ok, s1)
	}
	if tbl.EmitReply(s1, &packet.Packet{}) {
		t.Fatal("expected EmitReply to return false when DisableReplies is true")
	}

	// Capacity cap rejects k2 while k1 is active and invokes onClose on v2.
	v2 := new(atomic.Bool)
	if _, err := tbl.Add(k2, k2, v2, onClose); err == nil {
		t.Fatal("expected Add k2 to fail while k1 is active at MaxSessions=1")
	}
	if !v2.Load() {
		t.Fatal("expected rejected session value to be closed via onClose")
	}

	// Wait past timeout: Add evicts expired k1 and admits k2.
	time.Sleep(60 * time.Millisecond)
	v2Retry := new(atomic.Bool)
	s2, err := tbl.Add(k2, k2, v2Retry, onClose)
	if err != nil {
		t.Fatalf("Add k2 after k1 expiry: %v", err)
	}
	if !v1.Load() {
		t.Fatal("expected expired k1 to be closed")
	}

	// CloseAll closes active sessions while keeping the table usable.
	tbl.CloseAll()
	if !v2Retry.Load() || tbl.Len() != 0 {
		t.Fatalf("after CloseAll: closed=%v len=%d", v2Retry.Load(), tbl.Len())
	}
	_ = s2

	// GetOrCreate with nil readLoop (one-way mode) creates and reuses sessions.
	v3 := new(atomic.Bool)
	s3, err := tbl.GetOrCreate(k1, k1, func() (*atomic.Bool, error) { return v3, nil }, onClose, nil)
	if err != nil {
		t.Fatalf("GetOrCreate nil readLoop: %v", err)
	}
	s3Again, err := tbl.GetOrCreate(k1, k1, func() (*atomic.Bool, error) {
		t.Fatal("dial should not be called on reuse")
		return nil, nil
	}, onClose, nil)
	if err != nil || s3Again != s3 {
		t.Fatalf("expected reuse of s3, got (%v, %v)", s3Again, err)
	}
}
