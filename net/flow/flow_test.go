package flow_test

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mazdakn/darkoob/net/flow"
	"github.com/mazdakn/darkoob/net/proto"
)

func mustTuple(p proto.Proto, src, dst string) flow.Tuple {
	return flow.Tuple{
		Proto: p,
		Src:   netip.MustParseAddrPort(src),
		Dst:   netip.MustParseAddrPort(dst),
	}
}

func TestDirectionAndStateParsing(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want flow.Direction
		str  string
	}{
		{"forward", flow.DirForward, "forward"},
		{"FWD", flow.DirForward, "forward"},
		{"reverse", flow.DirReverse, "reverse"},
		{"rev", flow.DirReverse, "reverse"},
	} {
		got, err := flow.ParseDirection(tc.in)
		if err != nil || got != tc.want || got.String() != tc.str {
			t.Errorf("ParseDirection(%q) = (%v, %v), str=%q", tc.in, got, err, got.String())
		}
	}
	if _, err := flow.ParseDirection("sideways"); err == nil {
		t.Error("expected error for invalid direction")
	}

	for _, tc := range []struct {
		in   string
		want flow.State
		str  string
	}{
		{"new", flow.StateNew, "new"},
		{"ESTABLISHED", flow.StateEstablished, "established"},
		{"closing", flow.StateClosing, "closing"},
		{"closed", flow.StateClosed, "closed"},
	} {
		got, err := flow.ParseState(tc.in)
		if err != nil || got != tc.want || got.String() != tc.str {
			t.Errorf("ParseState(%q) = (%v, %v), str=%q", tc.in, got, err, got.String())
		}
	}
	if _, err := flow.ParseState("bogus"); err == nil {
		t.Error("expected error for invalid state")
	}
}

func TestTableSymmetricBidirectionalTracking(t *testing.T) {
	tbl, err := flow.NewTable(flow.TableConfig{})
	if err != nil {
		t.Fatalf("NewTable: %v", err)
	}
	defer func() { _ = tbl.Close() }()

	ctx := context.Background()
	fwd := mustTuple(proto.UDP, "[::ffff:10.0.0.1]:50000", "10.0.0.2:53")
	rev := mustTuple(proto.UDP, "10.0.0.2:53", "10.0.0.1:50000")

	f1, dir1, allowed, err := tbl.Track(ctx, fwd, 64, []byte("query"))
	if err != nil || !allowed || f1 == nil {
		t.Fatalf("Track(fwd) = (%v, %v, %v, %v)", f1, dir1, allowed, err)
	}
	if dir1 != flow.DirForward || f1.State() != flow.StateNew {
		t.Fatalf("dir=%v state=%v; want forward/new", dir1, f1.State())
	}
	if f1.FwdPackets() != 1 || f1.FwdBytes() != 64 || f1.RevPackets() != 0 {
		t.Fatalf("unexpected forward counters: fwd=%d/%d rev=%d", f1.FwdPackets(), f1.FwdBytes(), f1.RevPackets())
	}

	// Flow metadata written on forward direction must be visible on reverse.
	f1.SetMeta("tags", []string{"dns"})

	f2, dir2, allowed, err := tbl.Track(ctx, rev, 128, []byte("answer"))
	if err != nil || !allowed || f2 != f1 {
		t.Fatalf("Track(rev) = (%p, %v, %v, %v); want same flow %p", f2, dir2, allowed, err, f1)
	}
	if dir2 != flow.DirReverse || f2.State() != flow.StateEstablished {
		t.Fatalf("dir=%v state=%v; want reverse/established", dir2, f2.State())
	}
	if f2.RevPackets() != 1 || f2.RevBytes() != 128 {
		t.Fatalf("unexpected reverse counters: %d/%d", f2.RevPackets(), f2.RevBytes())
	}
	if v, ok := f2.GetMeta("tags"); !ok {
		t.Fatal("GetMeta(tags) missing on reverse flow")
	} else if tags, ok := v.([]string); !ok || len(tags) != 1 || tags[0] != "dns" {
		t.Fatalf("GetMeta(tags) = %#v; want []string{\"dns\"}", v)
	}

	// Lookup should find both directions without mutating counters.
	got, dir, ok := tbl.Lookup(rev)
	if !ok || got != f1 || dir != flow.DirReverse || f1.RevPackets() != 1 {
		t.Fatalf("Lookup(rev) = (%p, %v, %v), revPkts=%d", got, dir, ok, f1.RevPackets())
	}
	if tbl.Stats().Active != 1 {
		t.Fatalf("Active = %d; want 1", tbl.Stats().Active)
	}
}

func TestTableAsymmetricNATReplyTuple(t *testing.T) {
	tbl, err := flow.NewTable(flow.TableConfig{})
	if err != nil {
		t.Fatalf("NewTable: %v", err)
	}
	defer func() { _ = tbl.Close() }()

	ctx := context.Background()
	// Client sends to gateway :9000; gateway forwards to upstream :9001.
	clientToGW := mustTuple(proto.UDP, "192.168.1.10:40000", "192.168.1.1:9000")
	upstreamToClient := mustTuple(proto.UDP, "10.0.0.50:9001", "192.168.1.10:40000")

	f, dir, allowed, err := tbl.Track(ctx, clientToGW, 32, []byte("hi"))
	if err != nil || !allowed || dir != flow.DirForward {
		t.Fatalf("Track(clientToGW) failed: f=%v dir=%v allowed=%v err=%v", f, dir, allowed, err)
	}
	f.SetMeta("client_tier", "gold")

	tbl.BindReplyTuple(f, upstreamToClient)
	if f.ReplyTuple() != upstreamToClient {
		t.Fatalf("ReplyTuple() = %v; want %v", f.ReplyTuple(), upstreamToClient)
	}

	fRev, dirRev, allowed, err := tbl.Track(ctx, upstreamToClient, 48, []byte("ack"))
	if err != nil || !allowed || fRev != f || dirRev != flow.DirReverse {
		t.Fatalf("Track(upstreamToClient) = (%p, %v, %v, %v); want (%p, reverse)", fRev, dirRev, allowed, err, f)
	}
	if fRev.State() != flow.StateEstablished {
		t.Fatalf("state = %v; want established", fRev.State())
	}
	if tier, ok := fRev.GetMeta("client_tier"); !ok || tier != "gold" {
		t.Fatalf("GetMeta(client_tier) = (%v, %v); want gold", tier, ok)
	}

	// Reaping cleans up both primary and alias entries.
	reaped := tbl.ReapExpired(ctx, time.Now().Add(2*time.Minute))
	if reaped != 1 || tbl.Stats().Active != 0 {
		t.Fatalf("ReapExpired = %d, Active = %d; want 1, 0", reaped, tbl.Stats().Active)
	}
	if _, _, ok := tbl.Lookup(upstreamToClient); ok {
		t.Fatal("alias tuple should be removed after ReapExpired")
	}
}

func TestTableLifecycleHooks(t *testing.T) {
	var (
		estCount   atomic.Int32
		expCount   atomic.Int32
		lastExpFwd atomic.Uint64
		lastExpRev atomic.Uint64
		lastExpTag atomic.Value
	)

	tbl, err := flow.NewTable(flow.TableConfig{
		UDPTimeout: 50 * time.Millisecond,
		OnCreate: []flow.CreateHook{func(_ context.Context, ev *flow.CreateEvent) (bool, error) {
			if ev.Tuple.Src.Addr().String() == "10.0.0.99" {
				return false, nil
			}
			ev.SetMeta("tier", "vip")
			return true, nil
		}},
		OnEstablished: []flow.EstablishedHook{func(_ context.Context, f *flow.Flow) error {
			estCount.Add(1)
			f.SetMeta("seen_reply", true)
			return nil
		}},
		OnExpire: []flow.ExpireHook{func(_ context.Context, ev flow.ExpireEvent) error {
			expCount.Add(1)
			lastExpFwd.Store(ev.Flow.FwdPackets())
			lastExpRev.Store(ev.Flow.RevPackets())
			if v, ok := ev.Flow.GetMeta("tier"); ok {
				lastExpTag.Store(v)
			}
			return nil
		}},
	})
	if err != nil {
		t.Fatalf("NewTable: %v", err)
	}

	ctx := context.Background()

	// Denied client creates no flow.
	deniedTuple := mustTuple(proto.UDP, "10.0.0.99:1000", "10.0.0.2:80")
	f, _, allowed, err := tbl.Track(ctx, deniedTuple, 10, []byte("no"))
	if err != nil || allowed || f != nil {
		t.Fatalf("expected denied flow, got (%v, %v, %v)", f, allowed, err)
	}
	if stats := tbl.Stats(); stats.Denied != 1 || stats.Active != 0 {
		t.Fatalf("unexpected stats after deny: %+v", stats)
	}

	// Admitted flow: create -> established -> expire.
	fwd := mustTuple(proto.UDP, "10.0.0.1:2000", "10.0.0.2:80")
	rev := fwd.Reverse()
	f, _, allowed, err = tbl.Track(ctx, fwd, 20, []byte("hello"))
	if err != nil || !allowed || f == nil {
		t.Fatalf("Track(fwd) failed: %v %v %v", f, allowed, err)
	}
	if v, ok := f.GetMeta("tier"); !ok || v != "vip" {
		t.Fatalf("expected tier=vip from flow_create hook, got (%v, %v)", v, ok)
	}

	// Two reverse packets should fire flow_established only once.
	_, _, _, _ = tbl.Track(ctx, rev, 30, []byte("r1"))
	_, _, _, _ = tbl.Track(ctx, rev, 40, []byte("r2"))
	if estCount.Load() != 1 {
		t.Fatalf("flow_established count = %d; want 1", estCount.Load())
	}
	if v, ok := f.GetMeta("seen_reply"); !ok || v != true {
		t.Fatalf("expected seen_reply=true, got (%v, %v)", v, ok)
	}

	// Reap expired flows using a future timestamp.
	reaped := tbl.ReapExpired(ctx, time.Now().Add(time.Second))
	if reaped != 1 || tbl.Stats().Active != 0 {
		t.Fatalf("ReapExpired = %d, Active = %d; want 1, 0", reaped, tbl.Stats().Active)
	}
	if expCount.Load() != 1 || lastExpFwd.Load() != 1 || lastExpRev.Load() != 2 || lastExpTag.Load() != "vip" {
		t.Fatalf("unexpected expire hook data: count=%d fwd=%d rev=%d tag=%v",
			expCount.Load(), lastExpFwd.Load(), lastExpRev.Load(), lastExpTag.Load())
	}

	if err := tbl.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func TestTableMaxFlowsAndTimeouts(t *testing.T) {
	tbl, err := flow.NewTable(flow.TableConfig{
		MaxFlows:       2,
		UDPTimeout:     200 * time.Millisecond,
		ClosingTimeout: 40 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewTable: %v", err)
	}
	defer func() { _ = tbl.Close() }()

	ctx := context.Background()
	f1, _, ok, err := tbl.Track(ctx, mustTuple(proto.UDP, "10.0.0.1:1001", "10.0.0.2:53"), 10, nil)
	if err != nil || !ok {
		t.Fatalf("track f1: %v", err)
	}
	_, _, ok, err = tbl.Track(ctx, mustTuple(proto.UDP, "10.0.0.1:1002", "10.0.0.2:53"), 10, nil)
	if err != nil || !ok {
		t.Fatalf("track f2: %v", err)
	}
	// Third flow hits maxFlows.
	if _, _, _, err := tbl.Track(ctx, mustTuple(proto.UDP, "10.0.0.1:1003", "10.0.0.2:53"), 10, nil); !errors.Is(err, flow.ErrMaxFlows) {
		t.Fatalf("expected ErrMaxFlows, got %v", err)
	}
	if tbl.Stats().Rejected != 1 {
		t.Fatalf("Rejected = %d; want 1", tbl.Stats().Rejected)
	}

	// Fast-path rejection when full must not allocate.
	fullTup := mustTuple(proto.UDP, "10.0.0.1:1004", "10.0.0.2:53")
	if allocs := testing.AllocsPerRun(50, func() {
		_, _, _, _ = tbl.Track(ctx, fullTup, 10, nil)
	}); allocs != 0 {
		t.Fatalf("full-table Track allocs = %v; want 0", allocs)
	}

	// Marking f1 as Closing gives it the shorter closing timeout.
	f1.SetState(flow.StateClosing)
	reaped := tbl.ReapExpired(ctx, time.Now().Add(80*time.Millisecond))
	if reaped != 1 || tbl.Stats().Active != 1 {
		t.Fatalf("reaped=%d active=%d; want 1, 1", reaped, tbl.Stats().Active)
	}
}

func TestTableConcurrentAccess(t *testing.T) {
	tbl, err := flow.NewTable(flow.TableConfig{
		UDPTimeout:   100 * time.Millisecond,
		ReapInterval: 20 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewTable: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	var reaperWG sync.WaitGroup
	reaperWG.Go(func() { tbl.RunReaper(ctx) })

	var wg sync.WaitGroup
	for g := range 8 {
		wg.Go(func() {
			for i := range 100 {
				src := fmt.Sprintf("10.0.%d.%d:%d", g, (i%50)+1, 10000+i)
				dst := "10.1.0.1:9000"
				tup := mustTuple(proto.UDP, src, dst)
				f, _, allowed, err := tbl.Track(ctx, tup, 64, []byte("x"))
				if err != nil || !allowed || f == nil {
					t.Errorf("Track failed: %v %v %v", f, allowed, err)
					return
				}
				f.SetMeta("g", g)
				_, _ = f.GetMeta("g")
				alias := mustTuple(proto.UDP, "10.2.0.1:9001", src)
				tbl.BindReplyTuple(f, alias)
				_, _, _, _ = tbl.Track(ctx, alias, 32, []byte("y"))
			}
		})
	}
	wg.Wait()
	cancel()
	reaperWG.Wait()
	if err := tbl.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if tbl.Stats().Active != 0 {
		t.Fatalf("Active after Close = %d; want 0", tbl.Stats().Active)
	}
}

func TestFlowSetStateRejectsClosedAndInvalid(t *testing.T) {
	tbl, err := flow.NewTable(flow.TableConfig{MaxFlows: 1})
	if err != nil {
		t.Fatalf("NewTable: %v", err)
	}
	defer func() { _ = tbl.Close() }()

	tup := mustTuple(proto.UDP, "10.0.0.1:1000", "10.0.0.2:2000")
	f, _, allowed, err := tbl.Track(context.Background(), tup, 64, nil)
	if err != nil || !allowed || f == nil {
		t.Fatalf("Track: (%v, %v, %v)", f, allowed, err)
	}

	// Setting StateClosed directly must be ignored so Table.Close can still
	// evict the flow and decrement active count.
	f.SetState(flow.StateClosed)
	f.SetState(flow.State(99))
	if f.State() != flow.StateNew {
		t.Fatalf("State after invalid SetState = %v; want StateNew", f.State())
	}

	if err := tbl.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if f.State() != flow.StateClosed {
		t.Fatalf("State after Close = %v; want StateClosed", f.State())
	}
	if stats := tbl.Stats(); stats.Active != 0 || stats.Expired != 1 {
		t.Fatalf("after Close: stats=%+v; want active=0 expired=1", stats)
	}
}

func TestEstablishedHookPreservesConcurrentFlowMeta(t *testing.T) {
	entered := make(chan struct{})
	proceed := make(chan struct{})

	estHook := func(_ context.Context, f *flow.Flow) error {
		close(entered)
		<-proceed
		f.SetMeta("est_key", "from-est")
		return nil
	}
	tbl, err := flow.NewTable(flow.TableConfig{OnEstablished: []flow.EstablishedHook{estHook}})
	if err != nil {
		t.Fatalf("NewTable: %v", err)
	}
	defer func() { _ = tbl.Close() }()

	fwd := mustTuple(proto.UDP, "10.0.0.1:1000", "10.0.0.2:2000")
	f, _, allowed, err := tbl.Track(context.Background(), fwd, 64, nil)
	if err != nil || !allowed {
		t.Fatalf("Track fwd: %v %v", allowed, err)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _, _, _ = tbl.Track(context.Background(), fwd.Reverse(), 64, nil)
	}()

	<-entered
	// Concurrent writer updates an unrelated key while established hook is running.
	f.SetMeta("concurrent_key", "from-worker")
	close(proceed)
	<-done

	if v, ok := f.GetMeta("est_key"); !ok || v != "from-est" {
		t.Fatalf("est_key = (%v, %v); want (from-est, true)", v, ok)
	}
	if v, ok := f.GetMeta("concurrent_key"); !ok || v != "from-worker" {
		t.Fatalf("concurrent_key = (%v, %v); want (from-worker, true) (clobbered!)", v, ok)
	}
}

func TestTableProtectsOwnedTuplesAndCapsAliases(t *testing.T) {
	tbl, err := flow.NewTable(flow.TableConfig{})
	if err != nil {
		t.Fatalf("NewTable: %v", err)
	}
	defer func() { _ = tbl.Close() }()

	t1 := mustTuple(proto.UDP, "10.0.0.1:1000", "10.0.0.2:2000")
	f1, _, allowed, err := tbl.Track(context.Background(), t1, 64, nil)
	if err != nil || !allowed {
		t.Fatalf("Track t1: %v %v", allowed, err)
	}

	// Bind an alias on f1, then verify a second flow cannot hijack f1's alias
	// via either BindReplyTuple or Track's reverse-tuple insertion.
	alias := mustTuple(proto.UDP, "10.0.0.3:3000", "10.0.0.4:4000")
	tbl.BindReplyTuple(f1, alias)

	t2 := mustTuple(proto.UDP, "10.0.0.4:4000", "10.0.0.3:3000") // reverse == alias
	f2, _, allowed, err := tbl.Track(context.Background(), t2, 64, nil)
	if err != nil || !allowed {
		t.Fatalf("Track t2: %v %v", allowed, err)
	}
	if got, dir, _, _ := tbl.Track(context.Background(), alias, 32, nil); got != f1 || dir != flow.DirReverse {
		t.Fatalf("Track(alias) hijacked: got flow=%v dir=%v; want f1 (%d) reverse", got.ID(), dir, f1.ID())
	}

	// f2 must not be able to hijack f1's primary tuple via BindReplyTuple either.
	tbl.BindReplyTuple(f2, t1)
	if got, dir, _, _ := tbl.Track(context.Background(), t1, 32, nil); got != f1 || dir != flow.DirForward {
		t.Fatalf("Track(t1) hijacked: got flow=%v dir=%v; want f1 forward", got.ID(), dir)
	}

	// Alias growth is bounded per flow (max 16 aliases).
	for i := range 30 {
		a := mustTuple(proto.UDP, fmt.Sprintf("10.9.0.1:%d", 20000+i), "10.9.0.2:9000")
		tbl.BindReplyTuple(f2, a)
	}
	// The 25th alias (beyond cap) must not have been bound to f2.
	overCap := mustTuple(proto.UDP, "10.9.0.1:20025", "10.9.0.2:9000")
	if got, _, _, _ := tbl.Track(context.Background(), overCap, 16, nil); got == f2 {
		t.Fatalf("expected alias beyond cap not to be bound to f2")
	}

	// Flow metadata key growth is bounded per flow, while existing keys remain updatable.
	for i := range 300 {
		f2.SetMeta(fmt.Sprintf("k%d", i), i)
	}
	if got := len(f2.Meta()); got != 256 {
		t.Fatalf("flow meta key count = %d; want 256", got)
	}
	f2.SetMeta("k0", "updated")
	if v, ok := f2.GetMeta("k0"); !ok || v != "updated" {
		t.Fatalf("existing key update failed: (%v, %v)", v, ok)
	}
}

func TestTableMaxFlowsStrictUnderConcurrency(t *testing.T) {
	const limit = 16
	tbl, err := flow.NewTable(flow.TableConfig{MaxFlows: limit})
	if err != nil {
		t.Fatalf("NewTable: %v", err)
	}
	defer func() { _ = tbl.Close() }()

	var wg sync.WaitGroup
	for g := range 8 {
		wg.Go(func() {
			for i := range 50 {
				tup := mustTuple(proto.UDP, fmt.Sprintf("10.%d.0.%d:%d", g, i+1, 1000+i), "10.99.0.1:9000")
				_, _, _, _ = tbl.Track(context.Background(), tup, 64, nil)
			}
		})
	}
	wg.Wait()

	stats := tbl.Stats()
	if stats.Created != limit || stats.Active != limit {
		t.Fatalf("unexpected stats: %+v; want created=%d active=%d", stats, limit, limit)
	}
}

func TestFlowLastSeenMonotonicAndNonDecreasing(t *testing.T) {
	tbl, err := flow.NewTable(flow.TableConfig{})
	if err != nil {
		t.Fatalf("NewTable: %v", err)
	}
	defer func() { _ = tbl.Close() }()

	tup := mustTuple(proto.UDP, "10.0.0.1:4000", "10.0.0.2:5000")
	f, _, allowed, err := tbl.Track(context.Background(), tup, 32, nil)
	if err != nil || !allowed {
		t.Fatalf("Track: %v %v", allowed, err)
	}
	t0 := f.LastSeen()
	if t0.Before(f.CreatedAt()) {
		t.Fatalf("initial LastSeen %v before CreatedAt %v", t0, f.CreatedAt())
	}

	time.Sleep(2 * time.Millisecond)
	_, _, _, _ = tbl.Track(context.Background(), tup, 32, nil)
	t1 := f.LastSeen()
	if !t1.After(t0) {
		t.Fatalf("expected LastSeen to advance: t0=%v t1=%v", t0, t1)
	}
	// Verify monotonic clock reading is preserved across LastSeen().
	if d := time.Since(t1); d < 0 || d > 5*time.Second {
		t.Fatalf("unexpected time.Since(LastSeen): %v", d)
	}
}

func TestTableConfigValidationAndUnlimited(t *testing.T) {
	if _, err := flow.NewTable(flow.TableConfig{MaxFlows: -1}); err == nil {
		t.Error("expected error for negative MaxFlows")
	}
	if _, err := flow.NewTable(flow.TableConfig{UDPTimeout: -time.Second}); err == nil {
		t.Error("expected error for negative UDPTimeout")
	}
	if _, err := flow.NewTable(flow.TableConfig{ReapInterval: -time.Second}); err == nil {
		t.Error("expected error for negative ReapInterval")
	}
	if _, err := flow.NewTable(flow.TableConfig{OnCreate: []flow.CreateHook{nil}}); err == nil {
		t.Error("expected error for nil OnCreate hook")
	}
	tbl, err := flow.NewTable(flow.TableConfig{MaxFlows: 0})
	if err != nil {
		t.Fatalf("NewTable(MaxFlows: 0): %v", err)
	}
	defer func() { _ = tbl.Close() }()
	if _, _, ok, err := tbl.Track(context.Background(), mustTuple(proto.UDP, "10.0.0.1:1000", "10.0.0.2:53"), 10, nil); err != nil || !ok {
		t.Fatalf("Track on unlimited table: ok=%v err=%v", ok, err)
	}
}

func TestForeignFlowIgnoredByOtherTable(t *testing.T) {
	t1, err := flow.NewTable(flow.TableConfig{Name: "t1"})
	if err != nil {
		t.Fatalf("NewTable t1: %v", err)
	}
	defer func() { _ = t1.Close() }()

	t2, err := flow.NewTable(flow.TableConfig{Name: "t2"})
	if err != nil {
		t.Fatalf("NewTable t2: %v", err)
	}
	defer func() { _ = t2.Close() }()

	ctx := context.Background()
	tup := mustTuple(proto.UDP, "10.0.0.1:4000", "10.0.0.2:53")
	f, _, ok, err := t1.Track(ctx, tup, 32, nil)
	if err != nil || !ok {
		t.Fatalf("t1.Track: ok=%v err=%v", ok, err)
	}

	alias := mustTuple(proto.UDP, "10.9.9.9:53", "10.0.0.1:4000")
	t2.BindReplyTuple(f, alias)
	if _, _, ok := t2.Lookup(alias); ok {
		t.Fatalf("t2.BindReplyTuple registered foreign flow alias")
	}
	if stats := t2.Stats(); stats.Active != 0 || stats.Expired != 0 {
		t.Fatalf("t2 stats mutated for foreign flow: %+v", stats)
	}
	if got, _, ok := t1.Lookup(tup); !ok || got != f {
		t.Fatalf("t2 affected flow in owning table t1")
	}
	if f.State() == flow.StateClosed {
		t.Fatalf("foreign flow unexpectedly closed")
	}
}

func TestTableConcurrentCreateRunsOnCreateOnce(t *testing.T) {
	var createCalls atomic.Int32
	entered := make(chan struct{}, 1)
	release := make(chan struct{})

	tbl, err := flow.NewTable(flow.TableConfig{
		OnCreate: []flow.CreateHook{func(_ context.Context, ev *flow.CreateEvent) (bool, error) {
			createCalls.Add(1)
			select {
			case entered <- struct{}{}:
			default:
			}
			<-release
			ev.SetMeta("admitted_by", "singleflight")
			return true, nil
		}},
	})
	if err != nil {
		t.Fatalf("NewTable: %v", err)
	}
	defer func() { _ = tbl.Close() }()

	fwd := mustTuple(proto.UDP, "10.0.0.1:40000", "10.0.0.2:53")
	rev := fwd.Reverse()

	// Start the first goroutine and wait until it enters OnCreate.
	const numFwd = 8
	flows := make([]*flow.Flow, numFwd)
	var wg sync.WaitGroup
	wg.Go(func() {
		f, dir, allowed, err := tbl.Track(context.Background(), fwd, 10, []byte("p0"))
		if err != nil || !allowed || dir != flow.DirForward {
			t.Errorf("first Track = (%v, %v, %v, %v)", f, dir, allowed, err)
		}
		flows[0] = f
	})
	<-entered

	// Launch concurrent forward goroutines, a concurrent reverse goroutine, and
	// a waiter whose context cancels before OnCreate completes.
	for i := 1; i < numFwd; i++ {
		idx := i
		wg.Go(func() {
			f, dir, allowed, err := tbl.Track(context.Background(), fwd, 10, []byte("p"))
			if err != nil || !allowed || dir != flow.DirForward {
				t.Errorf("concurrent fwd Track[%d] = (%v, %v, %v, %v)", idx, f, dir, allowed, err)
			}
			flows[idx] = f
		})
	}

	var revFlow *flow.Flow
	var revDir flow.Direction
	wg.Go(func() {
		f, dir, allowed, err := tbl.Track(context.Background(), rev, 20, []byte("reply"))
		if err != nil || !allowed {
			t.Errorf("concurrent rev Track = (%v, %v, %v, %v)", f, dir, allowed, err)
		}
		revFlow = f
		revDir = dir
	})

	cancelCtx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, _, _, err := tbl.Track(cancelCtx, fwd, 10, []byte("canceled")); err == nil {
		t.Fatal("expected canceled waiter to return context error")
	}

	close(release)
	wg.Wait()

	if got := createCalls.Load(); got != 1 {
		t.Fatalf("OnCreate called %d times; want 1", got)
	}
	if stats := tbl.Stats(); stats.Created != 1 || stats.Active != 1 {
		t.Fatalf("stats=%+v; want created=1 active=1", stats)
	}
	base := flows[0]
	if base == nil {
		t.Fatal("expected non-nil Flow")
	}
	for i, f := range flows {
		if f != base {
			t.Fatalf("flows[%d] = %p; want %p", i, f, base)
		}
	}
	if revFlow != base || revDir != flow.DirReverse {
		t.Fatalf("rev = (%p, %v); want (%p, reverse)", revFlow, revDir, base)
	}
	if base.State() != flow.StateEstablished {
		t.Fatalf("flow state = %v; want established", base.State())
	}
	if base.FwdPackets() != numFwd || base.RevPackets() != 1 {
		t.Fatalf("counters fwd=%d rev=%d; want %d, 1", base.FwdPackets(), base.RevPackets(), numFwd)
	}
	if v, ok := base.GetMeta("admitted_by"); !ok || v != "singleflight" {
		t.Fatalf("GetMeta(admitted_by) = (%v, %v); want singleflight", v, ok)
	}
}

func TestTableMaxFlowsCountsInFlightCreateHooks(t *testing.T) {
	hookStarted := make(chan struct{}, 2)
	releaseHook := make(chan struct{})
	var hookCalls atomic.Int32

	tbl, err := flow.NewTable(flow.TableConfig{
		MaxFlows: 2,
		OnCreate: []flow.CreateHook{func(_ context.Context, _ *flow.CreateEvent) (bool, error) {
			hookCalls.Add(1)
			hookStarted <- struct{}{}
			<-releaseHook
			return true, nil
		}},
	})
	if err != nil {
		t.Fatalf("NewTable: %v", err)
	}
	defer func() { _ = tbl.Close() }()

	ctx := context.Background()
	var wg sync.WaitGroup
	for i := range 2 {
		tup := mustTuple(proto.UDP, fmt.Sprintf("10.0.0.1:%d", 20000+i), "10.0.0.2:53")
		wg.Go(func() {
			if _, _, allowed, err := tbl.Track(ctx, tup, 16, nil); err != nil || !allowed {
				t.Errorf("in-flight flow %d failed: allowed=%v err=%v", i, allowed, err)
			}
		})
	}

	// Wait until both slots are occupied in-flight inside OnCreate.
	<-hookStarted
	<-hookStarted

	// A 3rd distinct tuple must be rejected immediately without invoking OnCreate.
	_, _, _, err = tbl.Track(ctx, mustTuple(proto.UDP, "10.0.0.1:20099", "10.0.0.2:53"), 16, nil)
	if !errors.Is(err, flow.ErrMaxFlows) {
		t.Fatalf("expected ErrMaxFlows while 2 creates are in flight, got %v", err)
	}
	if got := hookCalls.Load(); got != 2 {
		t.Fatalf("OnCreate called %d times; want 2", got)
	}

	close(releaseHook)
	wg.Wait()

	if stats := tbl.Stats(); stats.Active != 2 || stats.Rejected != 1 {
		t.Fatalf("stats=%+v; want active=2 rejected=1", stats)
	}
}

func BenchmarkTableTrackHit(b *testing.B) {
	tbl, err := flow.NewTable(flow.TableConfig{})
	if err != nil {
		b.Fatalf("NewTable: %v", err)
	}
	defer func() { _ = tbl.Close() }()

	ctx := context.Background()
	tup := mustTuple(proto.UDP, "10.0.0.1:12345", "10.0.0.2:53")
	if _, _, _, err := tbl.Track(ctx, tup, 64, nil); err != nil {
		b.Fatalf("seed Track: %v", err)
	}

	b.ReportAllocs()
	for b.Loop() {
		_, _, _, _ = tbl.Track(ctx, tup, 64, nil)
	}
}

func TestTableInlineEvictionAndTopKSnapshot(t *testing.T) {
	ctx := context.Background()

	// 1. Inline eviction reclaims expired flows at MaxFlows without RunReaper.
	tbl, err := flow.NewTable(flow.TableConfig{
		MaxFlows:   2,
		UDPTimeout: 20 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewTable: %v", err)
	}
	defer func() { _ = tbl.Close() }()

	for i := range 2 {
		tup := mustTuple(proto.UDP, "10.0.0.1:100"+string(rune('0'+i)), "10.0.0.2:53")
		if _, _, ok, err := tbl.Track(ctx, tup, 10, nil); err != nil || !ok {
			t.Fatalf("Track %d: ok=%v err=%v", i, ok, err)
		}
	}
	time.Sleep(35 * time.Millisecond)
	if _, _, ok, err := tbl.Track(ctx, mustTuple(proto.UDP, "10.0.0.1:2000", "10.0.0.2:53"), 10, nil); err != nil || !ok {
		t.Fatalf("expected inline eviction to admit new flow after idle expiry, got ok=%v err=%v", ok, err)
	}

	// 2. Snapshot(limit) returns exact smallest-ID flows in ascending order.
	tbl2, err := flow.NewTable(flow.TableConfig{})
	if err != nil {
		t.Fatalf("NewTable tbl2: %v", err)
	}
	defer func() { _ = tbl2.Close() }()

	const total = 100
	for i := range total {
		tup := flow.Tuple{
			Proto: proto.UDP,
			Src:   netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 1, 0, byte(i)}), uint16(20000+i)),
			Dst:   netip.MustParseAddrPort("10.2.0.1:53"),
		}
		if _, _, _, err := tbl2.Track(ctx, tup, 10, nil); err != nil {
			t.Fatalf("Track %d: %v", i, err)
		}
	}
	snaps := tbl2.Snapshot(7)
	if len(snaps) != 7 {
		t.Fatalf("Snapshot(7) len = %d; want 7", len(snaps))
	}
	for i, s := range snaps {
		if want := flow.ID(i + 1); s.ID != want {
			t.Fatalf("snaps[%d].ID = %d; want %d", i, s.ID, want)
		}
	}
}

func TestTableShardedOnCreateAndMapShrink(t *testing.T) {
	ctx := context.Background()
	var calls atomic.Int32
	tbl, err := flow.NewTable(flow.TableConfig{
		MaxFlows: 512,
		OnCreate: []flow.CreateHook{
			func(_ context.Context, _ *flow.CreateEvent) (bool, error) {
				calls.Add(1)
				return true, nil
			},
		},
	})
	if err != nil {
		t.Fatalf("NewTable: %v", err)
	}
	defer func() { _ = tbl.Close() }()

	const n = 300
	var wg sync.WaitGroup
	for i := range n {
		idx := i
		wg.Go(func() {
			tup := flow.Tuple{
				Proto: proto.UDP,
				Src:   netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 2, byte(idx >> 8), byte(idx)}), uint16(30000+idx)),
				Dst:   netip.MustParseAddrPort("10.3.0.1:53"),
			}
			if _, _, ok, err := tbl.Track(ctx, tup, 10, nil); err != nil || !ok {
				t.Errorf("Track %d: ok=%v err=%v", idx, ok, err)
			}
		})
	}
	wg.Wait()
	if got := calls.Load(); got != n {
		t.Fatalf("on_create calls = %d; want %d", got, n)
	}
	// Expire all flows and confirm table reclaims and remains usable.
	if reaped := tbl.ReapExpired(ctx, time.Now().Add(time.Hour)); reaped != n {
		t.Fatalf("ReapExpired = %d; want %d", reaped, n)
	}
	if _, _, ok, err := tbl.Track(ctx, mustTuple(proto.UDP, "10.9.0.1:1234", "10.9.0.2:53"), 10, nil); err != nil || !ok {
		t.Fatalf("post-shrink Track: ok=%v err=%v", ok, err)
	}
}

func BenchmarkTableTrackParallel(b *testing.B) {
	tbl, err := flow.NewTable(flow.TableConfig{})
	if err != nil {
		b.Fatalf("NewTable: %v", err)
	}
	defer func() { _ = tbl.Close() }()

	ctx := context.Background()
	const numFlows = 256
	tuples := make([]flow.Tuple, numFlows)
	for i := range numFlows {
		tuples[i] = flow.Tuple{
			Proto: proto.UDP,
			Src:   netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)}), uint16(10000+i)),
			Dst:   netip.MustParseAddrPort("10.1.0.1:53"),
		}
		_, _, _, _ = tbl.Track(ctx, tuples[i], 64, nil)
	}

	var seq atomic.Uint64
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		i := seq.Add(1)
		for pb.Next() {
			i++
			_, _, _, _ = tbl.Track(ctx, tuples[i%numFlows], 64, nil)
		}
	})
}
