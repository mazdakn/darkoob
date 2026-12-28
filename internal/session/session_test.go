package session_test

import (
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mazdakn/darkoob/internal/session"
	"github.com/mazdakn/darkoob/net/flow"
	"github.com/mazdakn/darkoob/net/packet"
	"github.com/mazdakn/darkoob/net/proto"
)

func TestTableMatchTargetReplacesAndClosesOldSession(t *testing.T) {
	tbl := session.New(session.Options[*atomic.Bool]{
		Label:       "test",
		Name:        "t",
		Timeout:     time.Second,
		MatchTarget: true,
		OnClose:     func(b *atomic.Bool) { b.Store(true) },
		ReadLoop:    func(s *session.Session[*atomic.Bool]) { <-s.Closed() },
	})
	defer func() { _ = tbl.Close() }()

	key := netip.MustParseAddrPort("10.0.0.1:1000")
	t1 := netip.MustParseAddrPort("10.0.0.2:80")
	t2 := netip.MustParseAddrPort("10.0.0.3:80")

	dial := func() (*atomic.Bool, error) { return new(atomic.Bool), nil }

	s1, err := tbl.GetOrCreate(context.Background(), key, t1, dial)
	if err != nil {
		t.Fatalf("first GetOrCreate: %v", err)
	}
	s1Again, err := tbl.GetOrCreate(context.Background(), key, t1, dial)
	if err != nil || s1Again != s1 {
		t.Fatalf("expected existing session reuse, got (%v, %v)", s1Again, err)
	}

	s2, err := tbl.GetOrCreate(context.Background(), key, t2, dial)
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
	tbl := session.New(session.Options[int]{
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
	sess, err := tbl.Add(netip.MustParseAddrPort("10.0.0.1:1000"), netip.MustParseAddrPort("10.0.0.2:80"), 1)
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

	noRepliesTbl := session.New(session.Options[int]{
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
	tbl := session.New(session.Options[*atomic.Bool]{
		Label:          "test",
		Name:           "t",
		Timeout:        40 * time.Millisecond,
		MaxSessions:    1,
		DisableReplies: true,
		OnClose:        func(b *atomic.Bool) { b.Store(true) },
	})
	defer func() { _ = tbl.Close() }()

	k1 := netip.MustParseAddrPort("10.0.0.1:1001")
	k2 := netip.MustParseAddrPort("10.0.0.2:1002")

	v1 := new(atomic.Bool)
	s1, err := tbl.Add(k1, k1, v1)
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
	if _, err := tbl.Add(k2, k2, v2); !errors.Is(err, session.ErrMaxSessions) {
		t.Fatalf("Add k2 err = %v; want ErrMaxSessions", err)
	}
	if !v2.Load() {
		t.Fatal("expected rejected session value to be closed via onClose")
	}

	// Wait past timeout: Add evicts expired k1 and admits k2.
	time.Sleep(60 * time.Millisecond)
	v2Retry := new(atomic.Bool)
	s2, err := tbl.Add(k2, k2, v2Retry)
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

	// GetOrCreate with nil ReadLoop (one-way mode) creates and reuses sessions.
	v3 := new(atomic.Bool)
	s3, err := tbl.GetOrCreate(context.Background(), k1, k1, func() (*atomic.Bool, error) { return v3, nil })
	if err != nil {
		t.Fatalf("GetOrCreate nil readLoop: %v", err)
	}
	s3Again, err := tbl.GetOrCreate(context.Background(), k1, k1, func() (*atomic.Bool, error) {
		t.Fatal("dial should not be called on reuse")
		return nil, nil
	})
	if err != nil || s3Again != s3 {
		t.Fatalf("expected reuse of s3, got (%v, %v)", s3Again, err)
	}
}

func TestTableKeepOnReadExitReapIdleAndClose(t *testing.T) {
	readDone := make(chan struct{})
	tbl := session.New(session.Options[*atomic.Bool]{
		Label:          "test",
		Name:           "keep",
		Timeout:        40 * time.Millisecond,
		KeepOnReadExit: true,
		OnClose:        func(b *atomic.Bool) { b.Store(true) },
		ReadLoop:       func(*session.Session[*atomic.Bool]) { close(readDone) },
	})
	defer func() { _ = tbl.Close() }()

	k := netip.MustParseAddrPort("10.0.0.1:2000")
	closed := new(atomic.Bool)
	sess, err := tbl.GetOrCreate(context.Background(), k, k, func() (*atomic.Bool, error) { return closed, nil })
	if err != nil {
		t.Fatalf("GetOrCreate: %v", err)
	}
	<-readDone

	// Session must remain active immediately after ReadLoop exits.
	if got, ok := tbl.Get(k); !ok || got != sess || closed.Load() {
		t.Fatalf("expected KeepOnReadExit session to remain active, got (%v, %v, closed=%v)", got, ok, closed.Load())
	}

	// Background reaper must evict and close the idle session automatically.
	deadline := time.Now().Add(2 * time.Second)
	for !closed.Load() && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if !closed.Load() || tbl.Len() != 0 {
		t.Fatalf("expected background reaper to close idle session, closed=%v len=%d", closed.Load(), tbl.Len())
	}

	// EmitReply on closed session must deterministically return false even when
	// the reply channel has ample free buffer space.
	for range 20 {
		if tbl.EmitReply(sess, &packet.Packet{}) {
			t.Fatal("expected EmitReply on closed session to return false")
		}
	}

	// ReplyInput.Run exits cleanly when Table.Close is called.
	ri := session.NewReplyInput("test", "keep", tbl, tbl, nil)
	done := make(chan error, 1)
	go func() {
		done <- ri.Run(context.Background(), func(context.Context, *packet.Packet) error { return nil })
	}()
	_ = tbl.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("ReplyInput.Run returned error after Close: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for ReplyInput.Run to exit on Table.Close")
	}
}

func TestClientHelpers(t *testing.T) {
	// ResolveRemoteAddr.
	if ap, err := session.ResolveRemoteAddr("tcp", ""); err != nil || ap.IsValid() {
		t.Fatalf("ResolveRemoteAddr empty = (%v, %v)", ap, err)
	}
	if ap, err := session.ResolveRemoteAddr("tcp", "127.0.0.1:8080"); err != nil || ap.String() != "127.0.0.1:8080" {
		t.Fatalf("ResolveRemoteAddr tcp = (%v, %v)", ap, err)
	}
	if ap, err := session.ResolveRemoteAddr("udp", "127.0.0.1:5353"); err != nil || ap.String() != "127.0.0.1:5353" {
		t.Fatalf("ResolveRemoteAddr udp = (%v, %v)", ap, err)
	}
	for _, tc := range []struct{ net, addr string }{
		{"sctp", "127.0.0.1:80"},
		{"tcp", "127.0.0.1:0"},
		{"udp", "127.0.0.1:0"},
		{"tcp", "bad:addr:port"},
	} {
		if _, err := session.ResolveRemoteAddr(tc.net, tc.addr); err == nil {
			t.Errorf("expected ResolveRemoteAddr(%q, %q) error", tc.net, tc.addr)
		}
	}

	// ValidateClientConfig.
	if err := session.ValidateClientConfig("c", "127.0.0.1:80", false, time.Second, 10, 1024, 64); err != nil {
		t.Fatalf("ValidateClientConfig valid: %v", err)
	}
	for _, err := range []error{
		session.ValidateClientConfig("c", "", false, 0, 0, 0, 0),
		session.ValidateClientConfig("c", "invalid", false, 0, 0, 0, 0),
		session.ValidateClientConfig("c", "127.0.0.1:80", false, -time.Second, 0, 0, 0),
		session.ValidateClientConfig("c", "127.0.0.1:80", false, 0, -1, 0, 0),
		session.ValidateClientConfig("c", "127.0.0.1:80", false, 0, 0, -1, 0),
		session.ValidateClientConfig("c", "127.0.0.1:80", false, 0, 0, 0, -1),
	} {
		if err == nil {
			t.Error("expected ValidateClientConfig error")
		}
	}

	// PrepareClientWrite.
	staticRemote := netip.MustParseAddrPort("10.0.0.2:9000")
	pktDst := netip.MustParseAddrPort("10.0.0.3:8080")
	if ap, err := session.PrepareClientWrite("c", "m", context.Background(), &packet.Packet{Dst: pktDst}, true, staticRemote); err != nil || ap != pktDst {
		t.Fatalf("PrepareClientWrite UsePacketDst = (%v, %v)", ap, err)
	}
	if ap, err := session.PrepareClientWrite("c", "m", context.Background(), &packet.Packet{}, false, staticRemote); err != nil || ap != staticRemote {
		t.Fatalf("PrepareClientWrite static = (%v, %v)", ap, err)
	}
	if _, err := session.PrepareClientWrite("c", "m", context.Background(), nil, false, staticRemote); err == nil {
		t.Error("expected error for nil packet")
	}
	if _, err := session.PrepareClientWrite("c", "m", context.Background(), &packet.Packet{}, true, netip.AddrPort{}); err == nil {
		t.Error("expected error for missing destination")
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := session.PrepareClientWrite("c", "m", canceled, &packet.Packet{}, false, staticRemote); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}

	// BindReplyFlow + ClientStatus.
	ftbl, err := flow.NewTable(flow.TableConfig{})
	if err != nil {
		t.Fatalf("flow.NewTable: %v", err)
	}
	defer func() { _ = ftbl.Close() }()
	clientAP := netip.MustParseAddrPort("10.0.0.1:40000")
	f, _, _, _ := ftbl.Track(context.Background(), flow.Tuple{Proto: proto.UDP, Src: clientAP, Dst: staticRemote}, 10, nil)
	session.BindReplyFlow(ftbl, &packet.Packet{Flow: f}, proto.UDP, pktDst, clientAP)
	if got, dir, ok := ftbl.Lookup(flow.Tuple{Proto: proto.UDP, Src: pktDst, Dst: clientAP}); !ok || got != f || dir != flow.DirReverse {
		t.Fatalf("BindReplyFlow lookup = (%v, %v, %v)", got, dir, ok)
	}

	if msg, attrs := session.ClientStatus("active", netip.AddrPort{}, true); msg != "active" || len(attrs) != 2 || attrs[0].Value.String() != "packet_dst" {
		t.Fatalf("ClientStatus dynamic = (%q, %v)", msg, attrs)
	}
	if msg, attrs := session.ClientStatus("active", staticRemote, false); msg != "active" || attrs[0].Value.String() != staticRemote.String() {
		t.Fatalf("ClientStatus static = (%q, %v)", msg, attrs)
	}

	// BufferPool Get/Put for fixed and non-default sizes.
	pool := session.NewBufferPool(1024)
	bp := pool.Get(1024)
	if len(*bp) != 1024 {
		t.Fatalf("BufferPool.Get(1024) len = %d; want 1024", len(*bp))
	}
	pool.Put(bp)
	custom := pool.Get(2048)
	if len(*custom) != 2048 {
		t.Fatalf("BufferPool.Get(2048) len = %d; want 2048", len(*custom))
	}
	pool.Put(custom)
	pool.Put(nil)
}

func TestShardedReplyInputPreservesPerSessionFIFO(t *testing.T) {
	tbl := session.New(session.Options[int]{
		Label:       "test",
		Name:        "sharded",
		ReplyBuffer: 256,
	})
	defer func() { _ = tbl.Close() }()

	const (
		numSessions = 16
		numMsgs     = 32
	)
	sessions := make([]*session.Session[int], numSessions)
	for i := range numSessions {
		key := netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, byte(i + 1)}), uint16(30000+i))
		s, err := tbl.Add(key, netip.MustParseAddrPort("10.1.0.1:80"), i)
		if err != nil {
			t.Fatalf("Add session %d: %v", i, err)
		}
		sessions[i] = s
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var (
		mu       sync.Mutex
		lastSeq  = make(map[netip.AddrPort]uint32, numSessions)
		received atomic.Int64
		orderErr atomic.Bool
	)
	total := int64(numSessions * numMsgs)
	ri := session.NewReplyInput("test", "sharded", tbl, tbl, nil)
	done := make(chan error, 1)
	go func() {
		done <- ri.Run(ctx, func(_ context.Context, pkt *packet.Packet) error {
			seq := binary.BigEndian.Uint32(pkt.Payload)
			mu.Lock()
			if seq != lastSeq[pkt.Dst]+1 {
				orderErr.Store(true)
			}
			lastSeq[pkt.Dst] = seq
			mu.Unlock()
			if received.Add(1) == total {
				cancel()
			}
			return nil
		})
	}()

	var prodWG sync.WaitGroup
	for _, s := range sessions {
		sess := s
		prodWG.Go(func() {
			for seq := uint32(1); seq <= numMsgs; seq++ {
				var buf [4]byte
				binary.BigEndian.PutUint32(buf[:], seq)
				if !tbl.EmitReply(sess, &packet.Packet{Dst: sess.Key, Payload: buf[:]}) {
					return
				}
			}
		})
	}
	prodWG.Wait()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("ReplyInput.Run error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for %d replies (got %d)", total, received.Load())
	}
	if orderErr.Load() {
		t.Fatal("per-session FIFO order violated across sharded ReplyInput")
	}
}

func TestGetOrCreateDeduplicatesConcurrentDialsAndBoundsCapacity(t *testing.T) {
	t.Run("same key deduplicates dial", func(t *testing.T) {
		tbl := session.New(session.Options[int]{
			Label:          "test",
			Name:           "dedup",
			Timeout:        time.Second,
			DisableReplies: true,
		})
		defer func() { _ = tbl.Close() }()

		var dials atomic.Int32
		gate := make(chan struct{})
		dialStarted := make(chan struct{}, 1)
		key := netip.MustParseAddrPort("10.0.0.1:4000")
		target := netip.MustParseAddrPort("10.0.0.2:80")

		const callers = 8
		results := make([]*session.Session[int], callers)
		errs := make([]error, callers)
		var wg sync.WaitGroup
		for i := range callers {
			wg.Go(func() {
				results[i], errs[i] = tbl.GetOrCreate(context.Background(), key, target, func() (int, error) {
					dials.Add(1)
					select {
					case dialStarted <- struct{}{}:
					default:
					}
					<-gate
					return 42, nil
				})
			})
		}

		<-dialStarted
		time.Sleep(15 * time.Millisecond)
		close(gate)
		wg.Wait()

		if dials.Load() != 1 {
			t.Fatalf("dial count = %d; want 1", dials.Load())
		}
		for i := range callers {
			if errs[i] != nil {
				t.Fatalf("caller %d err: %v", i, errs[i])
			}
			if results[i] != results[0] {
				t.Fatalf("caller %d got different session", i)
			}
		}
	})

	t.Run("in-flight dials respect MaxSessions", func(t *testing.T) {
		tbl := session.New(session.Options[int]{
			Label:          "test",
			Name:           "cap",
			Timeout:        time.Second,
			MaxSessions:    2,
			DisableReplies: true,
		})
		defer func() { _ = tbl.Close() }()

		var dials atomic.Int32
		gate := make(chan struct{})
		target := netip.MustParseAddrPort("10.0.0.2:80")

		const callers = 8
		errs := make([]error, callers)
		var wg sync.WaitGroup
		for i := range callers {
			key := netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, byte(i + 1)}), uint16(5000+i))
			wg.Go(func() {
				_, errs[i] = tbl.GetOrCreate(context.Background(), key, target, func() (int, error) {
					dials.Add(1)
					<-gate
					return i, nil
				})
			})
		}

		deadline := time.Now().Add(time.Second)
		for dials.Load() < 2 && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		time.Sleep(15 * time.Millisecond)
		close(gate)
		wg.Wait()

		if dials.Load() != 2 {
			t.Fatalf("dial count = %d; want 2 (MaxSessions)", dials.Load())
		}
		var okCount, errCount int
		for _, err := range errs {
			if err == nil {
				okCount++
			} else {
				errCount++
			}
		}
		if okCount != 2 || errCount != callers-2 {
			t.Fatalf("ok=%d err=%d; want 2/%d", okCount, errCount, callers-2)
		}
	})

	t.Run("waiter honors caller ctx cancellation", func(t *testing.T) {
		tbl := session.New(session.Options[int]{
			Label:          "test",
			Name:           "cancel",
			Timeout:        time.Second,
			DisableReplies: true,
		})
		defer func() { _ = tbl.Close() }()

		started := make(chan struct{})
		release := make(chan struct{})
		key := netip.MustParseAddrPort("10.0.0.1:4100")
		target := netip.MustParseAddrPort("10.0.0.2:80")

		done := make(chan struct{})
		go func() {
			defer close(done)
			_, _ = tbl.GetOrCreate(context.Background(), key, target, func() (int, error) {
				close(started)
				<-release
				return 1, nil
			})
		}()
		<-started

		waitCtx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		defer cancel()
		if _, err := tbl.GetOrCreate(waitCtx, key, target, func() (int, error) {
			t.Error("waiter should not dial")
			return 0, nil
		}); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("waiter err = %v; want context.DeadlineExceeded", err)
		}

		close(release)
		<-done
	})
}
