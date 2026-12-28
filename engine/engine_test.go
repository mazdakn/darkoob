package engine_test

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mazdakn/darkoob/engine"
	"github.com/mazdakn/darkoob/modules/transform/filter"
	"github.com/mazdakn/darkoob/net/flow"
	"github.com/mazdakn/darkoob/net/packet"
	"github.com/mazdakn/darkoob/net/proto"
)

type funcTransformer struct {
	name string
	fn   func(context.Context, *packet.Packet) (*packet.Packet, engine.Action, error)
}

func (f *funcTransformer) Name() string { return f.name }
func (f *funcTransformer) Process(ctx context.Context, pkt *packet.Packet) (*packet.Packet, engine.Action, error) {
	return f.fn(ctx, pkt)
}

type funcOutput struct {
	name string
	fn   func(context.Context, *packet.Packet) error
}

func (f *funcOutput) Name() string { return f.name }
func (f *funcOutput) Write(ctx context.Context, pkt *packet.Packet) error {
	return f.fn(ctx, pkt)
}

type countingErrHandler struct {
	count *atomic.Int32
}

func (h *countingErrHandler) Enabled(_ context.Context, level slog.Level) bool {
	return level >= slog.LevelError
}
func (h *countingErrHandler) Handle(_ context.Context, r slog.Record) error {
	if r.Level >= slog.LevelError {
		h.count.Add(1)
	}
	return nil
}
func (h *countingErrHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *countingErrHandler) WithGroup(string) slog.Handler      { return h }

type sliceInput struct {
	name   string
	pkts   []*packet.Packet
	err    error
	closed atomic.Int32
}

func (s *sliceInput) Name() string { return s.name }

func (s *sliceInput) Run(ctx context.Context, emit engine.EmitFunc) error {
	for _, p := range s.pkts {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err := emit(ctx, p); err != nil {
			return err
		}
	}
	return s.err
}

func (s *sliceInput) Close() error {
	s.closed.Add(1)
	return nil
}

type captureOutput struct {
	name   string
	mu     sync.Mutex
	pkts   []*packet.Packet
	onPkt  func(*packet.Packet) error
	closed atomic.Int32
}

func (c *captureOutput) Name() string { return c.name }

func (c *captureOutput) Write(_ context.Context, pkt *packet.Packet) error {
	if c.onPkt != nil {
		if err := c.onPkt(pkt); err != nil {
			return err
		}
	}
	c.mu.Lock()
	c.pkts = append(c.pkts, pkt)
	c.mu.Unlock()
	return nil
}

func (c *captureOutput) Close() error {
	c.closed.Add(1)
	return nil
}

func (c *captureOutput) packets() []*packet.Packet {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.pkts)
}

func makeUDP(payload string) *packet.Packet {
	return &packet.Packet{
		Proto:   proto.UDP,
		Src:     netip.MustParseAddrPort("127.0.0.1:1000"),
		Dst:     netip.MustParseAddrPort("127.0.0.1:2000"),
		Payload: []byte(payload),
		Size:    uint32(len(payload)),
	}
}

func TestChainSequentialAndDrop(t *testing.T) {
	var order []string

	t1 := &funcTransformer{name: "tag", fn: func(_ context.Context, pkt *packet.Packet) (*packet.Packet, engine.Action, error) {
		order = append(order, "t1:"+string(pkt.Payload))
		pkt.Payload = append(pkt.Payload, []byte("-t1")...)
		return pkt, engine.Continue, nil
	}}
	t2 := &funcTransformer{name: "drop-bad", fn: func(_ context.Context, pkt *packet.Packet) (*packet.Packet, engine.Action, error) {
		order = append(order, "t2:"+string(pkt.Payload))
		if string(pkt.Payload) == "bad-t1" {
			return nil, engine.Drop, nil
		}
		pkt.Payload = append(pkt.Payload, []byte("-t2")...)
		return pkt, engine.Continue, nil
	}}

	out := &captureOutput{name: "sink"}
	ch, err := engine.NewChain(engine.ChainConfig{
		Name:         "main",
		Transformers: []engine.Transformer{t1, t2},
		Output:       out,
	})
	if err != nil {
		t.Fatalf("NewChain: %v", err)
	}

	in := &sliceInput{
		name: "src",
		pkts: []*packet.Packet{makeUDP("good"), makeUDP("bad"), makeUDP("ok")},
	}

	eng := engine.New(engine.Config{})
	if err := eng.AddChain(ch); err != nil {
		t.Fatalf("AddChain: %v", err)
	}
	if err := eng.Bind("main", in); err != nil {
		t.Fatalf("Bind: %v", err)
	}

	if err := eng.Run(context.Background()); err != nil {
		t.Fatalf("Engine.Run: %v", err)
	}

	got := out.packets()
	if len(got) != 2 {
		t.Fatalf("received %d packets; want 2", len(got))
	}
	if string(got[0].Payload) != "good-t1-t2" || string(got[1].Payload) != "ok-t1-t2" {
		t.Errorf("unexpected payloads: %q, %q", got[0].Payload, got[1].Payload)
	}

	wantOrder := []string{"t1:good", "t2:good-t1", "t1:bad", "t2:bad-t1", "t1:ok", "t2:ok-t1"}
	if !slices.Equal(order, wantOrder) {
		t.Errorf("evaluation order = %v; want %v", order, wantOrder)
	}

	stats := eng.Stats().Chains["main"]
	if stats.PacketsIn != 3 || stats.PacketsOut != 2 || stats.PacketsDropped != 1 || stats.Errors != 0 {
		t.Errorf("unexpected chain stats: %+v", stats)
	}
	if in.closed.Load() != 1 || out.closed.Load() != 1 {
		t.Errorf("expected Closer modules closed once: in=%d out=%d", in.closed.Load(), out.closed.Load())
	}
}

func TestFanOutBroadcastClonesAndIsolates(t *testing.T) {
	// Each branch mutates the received payload concurrently to verify Clone()
	// prevents data races under -race.
	branchA := &captureOutput{
		name: "branch-a",
		onPkt: func(p *packet.Packet) error {
			p.Payload[0] = 'A'
			p.SetMeta("branch", "a")
			return nil
		},
	}
	branchB := &captureOutput{
		name: "branch-b",
		onPkt: func(p *packet.Packet) error {
			p.Payload[0] = 'B'
			p.SetMeta("branch", "b")
			return nil
		},
	}

	fo, err := engine.NewFanOut(engine.FanOutConfig{
		Name:       "tee",
		Branches:   []engine.Output{branchA, branchB},
		BufferSize: 8,
	})
	if err != nil {
		t.Fatalf("NewFanOut: %v", err)
	}

	ch, err := engine.NewChain(engine.ChainConfig{Name: "ingress", Output: fo})
	if err != nil {
		t.Fatalf("NewChain: %v", err)
	}

	pkts := make([]*packet.Packet, 20)
	for i := range pkts {
		pkts[i] = makeUDP(fmt.Sprintf("pkt-%02d", i))
	}

	eng := engine.New(engine.Config{})
	if err := eng.AddChain(ch); err != nil {
		t.Fatalf("AddChain: %v", err)
	}
	if err := eng.Bind("ingress", &sliceInput{name: "in", pkts: pkts}); err != nil {
		t.Fatalf("Bind: %v", err)
	}

	if err := eng.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}

	gotA := branchA.packets()
	gotB := branchB.packets()
	if len(gotA) != 20 || len(gotB) != 20 {
		t.Fatalf("branch counts A=%d B=%d; want 20 each", len(gotA), len(gotB))
	}
	for i := range 20 {
		if gotA[i].Payload[0] != 'A' {
			t.Errorf("branchA[%d] payload = %q; want prefix 'A'", i, gotA[i].Payload)
		}
		if gotB[i].Payload[0] != 'B' {
			t.Errorf("branchB[%d] payload = %q; want prefix 'B'", i, gotB[i].Payload)
		}
	}

	foStats := eng.Stats().FanOuts["tee"]
	if foStats.PacketsIn != 20 || foStats.Dispatched != 40 || foStats.Dropped != 0 {
		t.Errorf("unexpected fanout stats: %+v", foStats)
	}
}

func TestRouterDispatchAndDrop(t *testing.T) {
	even := &captureOutput{name: "even"}
	odd := &captureOutput{name: "odd"}

	rt, err := engine.NewRouter(engine.RouterConfig{
		Name:     "router",
		Branches: []engine.Output{even, odd},
		Route: func(p *packet.Packet) int {
			switch string(p.Payload) {
			case "drop":
				return -1
			case "0", "2":
				return 0
			default:
				return 1
			}
		},
	})
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}

	ch, err := engine.NewChain(engine.ChainConfig{Name: "route-chain", Output: rt})
	if err != nil {
		t.Fatalf("NewChain: %v", err)
	}

	eng := engine.New(engine.Config{})
	_ = eng.AddChain(ch)
	_ = eng.Bind("route-chain", &sliceInput{
		name: "in",
		pkts: []*packet.Packet{makeUDP("0"), makeUDP("1"), makeUDP("2"), makeUDP("drop")},
	})

	if err := eng.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}

	if len(even.packets()) != 2 || len(odd.packets()) != 1 {
		t.Errorf("routed counts even=%d odd=%d; want 2, 1", len(even.packets()), len(odd.packets()))
	}
	if rt.Stats().Dropped != 1 || rt.Stats().Dispatched != 3 || rt.Stats().PacketsIn != 4 {
		t.Errorf("unexpected router stats: %+v", rt.Stats())
	}
	if rs, ok := eng.Stats().Routers["router"]; !ok || rs.Dropped != 1 || rs.Dispatched != 3 || rs.PacketsIn != 4 {
		t.Errorf("Engine.Stats().Routers[router] = (%+v, %v); want in=4 dispatched=3 dropped=1", rs, ok)
	}
	if even.closed.Load() != 1 || odd.closed.Load() != 1 {
		t.Errorf("expected router branch closers closed once: even=%d odd=%d", even.closed.Load(), odd.closed.Load())
	}
	var foundMetric bool
	for _, m := range eng.Metrics() {
		if m.Name == "darkoob_router_dispatched_total" && m.Labels["router"] == "router" && m.Value == 3 {
			foundMetric = true
		}
	}
	if !foundMetric {
		t.Errorf("expected darkoob_router_dispatched_total metric in Engine.Metrics()")
	}
}

func TestFanInMultipleInputs(t *testing.T) {
	out := &captureOutput{name: "merged"}
	ch, err := engine.NewChain(engine.ChainConfig{Name: "merge", BufferSize: 16, Output: out})
	if err != nil {
		t.Fatalf("NewChain: %v", err)
	}

	in1 := &sliceInput{name: "in1", pkts: []*packet.Packet{makeUDP("a1"), makeUDP("a2")}}
	in2 := &sliceInput{name: "in2", pkts: []*packet.Packet{makeUDP("b1"), makeUDP("b2"), makeUDP("b3")}}

	eng := engine.New(engine.Config{})
	if err := eng.AddChain(ch); err != nil {
		t.Fatalf("AddChain: %v", err)
	}
	if err := eng.Bind("merge", in1, in2); err != nil {
		t.Fatalf("Bind: %v", err)
	}

	if err := eng.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}

	if got := len(out.packets()); got != 5 {
		t.Fatalf("merged output count = %d; want 5", got)
	}
}

func TestEngineFatalInputErrorAndErrorHandler(t *testing.T) {
	boom := errors.New("socket exploded")
	var handledErrs atomic.Int32

	badTx := &funcTransformer{name: "fail-tx", fn: func(_ context.Context, _ *packet.Packet) (*packet.Packet, engine.Action, error) {
		return nil, engine.Continue, errors.New("bad packet")
	}}

	ch, _ := engine.NewChain(engine.ChainConfig{Name: "c", Transformers: []engine.Transformer{badTx}})
	eng := engine.New(engine.Config{Logger: slog.New(&countingErrHandler{count: &handledErrs})})
	_ = eng.AddChain(ch)
	_ = eng.Bind("c", &sliceInput{
		name: "failing-in",
		pkts: []*packet.Packet{makeUDP("x")},
		err:  boom,
	})

	err := eng.Run(context.Background())
	if !errors.Is(err, boom) {
		t.Fatalf("Engine.Run err = %v; want %v", err, boom)
	}
	if handledErrs.Load() != 1 {
		t.Errorf("error handler called %d times; want 1", handledErrs.Load())
	}
}

func TestEngineRunStopAndValidation(t *testing.T) {
	eng := engine.New(engine.Config{})
	if err := eng.AddChain(nil); err == nil {
		t.Error("AddChain(nil) expected error")
	}
	if err := eng.Run(context.Background()); err == nil {
		t.Error("Run with no inputs expected error")
	}

	ch, _ := engine.NewChain(engine.ChainConfig{Name: "c1"})
	if err := eng.AddChain(ch); err != nil {
		t.Fatalf("AddChain: %v", err)
	}
	if err := eng.AddChain(ch); err == nil {
		t.Error("duplicate AddChain expected error")
	}
	if err := eng.Bind("missing", &sliceInput{name: "x"}); err == nil {
		t.Error("Bind missing chain expected error")
	}

	// Blocking input to exercise Run + Stop cancellation.
	blockingIn := &blockingInput{name: "blocker", started: make(chan struct{})}
	if err := eng.Bind("c1", blockingIn); err != nil {
		t.Fatalf("Bind: %v", err)
	}

	runDone := make(chan error, 1)
	go func() {
		runDone <- eng.Run(context.Background())
	}()
	<-blockingIn.started

	if err := eng.Run(context.Background()); err == nil {
		t.Error("second Run while running expected error")
	}

	stopCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := eng.Stop(stopCtx); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if err := <-runDone; err != nil {
		t.Fatalf("Run: %v", err)
	}
	// Stop must be idempotent.
	if err := eng.Stop(stopCtx); err != nil {
		t.Fatalf("second Stop: %v", err)
	}
}

type blockingInput struct {
	name    string
	started chan struct{}
}

func (b *blockingInput) Name() string { return b.name }

func (b *blockingInput) Run(ctx context.Context, _ engine.EmitFunc) error {
	close(b.started)
	<-ctx.Done()
	return nil
}

type nilCtxInput struct {
	name string
	pkt  *packet.Packet
}

func (n *nilCtxInput) Name() string { return n.name }

func (n *nilCtxInput) Run(_ context.Context, emit engine.EmitFunc) error {
	// Intentionally pass nil emitCtx to verify Engine guards it.
	return emit(nil, n.pkt) //nolint:staticcheck // testing nil emitCtx guard
}

func TestFanInNilEmitCtxDoesNotPanic(t *testing.T) {
	out := &captureOutput{name: "sink"}
	ch, err := engine.NewChain(engine.ChainConfig{Name: "c", FanIn: true, BufferSize: 4, Output: out})
	if err != nil {
		t.Fatalf("NewChain: %v", err)
	}
	eng := engine.New(engine.Config{})
	_ = eng.AddChain(ch)
	if err := eng.Bind("c", &nilCtxInput{name: "nil-ctx", pkt: makeUDP("ok")}); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	if err := eng.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if got := len(out.packets()); got != 1 {
		t.Fatalf("received %d packets; want 1", got)
	}
}

func TestFanOutSuppressesContextCanceledError(t *testing.T) {
	var handled atomic.Int32
	cancelBranch := &funcOutput{name: "cancel-branch", fn: func(_ context.Context, _ *packet.Packet) error {
		return context.Canceled
	}}
	fo, err := engine.NewFanOut(engine.FanOutConfig{Name: "fo", Branches: []engine.Output{cancelBranch}})
	if err != nil {
		t.Fatalf("NewFanOut: %v", err)
	}
	ch, err := engine.NewChain(engine.ChainConfig{Name: "c", Output: fo})
	if err != nil {
		t.Fatalf("NewChain: %v", err)
	}
	eng := engine.New(engine.Config{Logger: slog.New(&countingErrHandler{count: &handled})})
	_ = eng.AddChain(ch)
	_ = eng.Bind("c", &sliceInput{name: "in", pkts: []*packet.Packet{makeUDP("x")}})

	if err := eng.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if handled.Load() != 0 {
		t.Errorf("error handler called %d times for context.Canceled; want 0", handled.Load())
	}
	if errs := eng.Stats().FanOuts["fo"].Errors; errs != 0 {
		t.Errorf("fanout Errors = %d for context.Canceled; want 0", errs)
	}
}

func TestEngineRestartAndConcurrentStop(t *testing.T) {
	ch, _ := engine.NewChain(engine.ChainConfig{Name: "c"})
	in := &reusableBlockingInput{name: "in", started: make(chan struct{}, 1)}
	eng := engine.New(engine.Config{})
	_ = eng.AddChain(ch)
	_ = eng.Bind("c", in)

	for range 5 {
		runDone := make(chan error, 1)
		go func() {
			runDone <- eng.Run(context.Background())
		}()
		<-in.started
		var wg sync.WaitGroup
		for range 4 {
			wg.Go(func() {
				_ = eng.Stop(context.Background())
			})
		}
		wg.Wait()
		if err := <-runDone; err != nil {
			t.Fatalf("Run: %v", err)
		}
	}
}

type reusableBlockingInput struct {
	name    string
	started chan struct{}
}

func (r *reusableBlockingInput) Name() string { return r.name }
func (r *reusableBlockingInput) Run(ctx context.Context, _ engine.EmitFunc) error {
	r.started <- struct{}{}
	<-ctx.Done()
	return nil
}

func TestEngineFlowTableTrackingAndOptOut(t *testing.T) {
	var expired atomic.Int32
	tbl, err := flow.NewTable(flow.TableConfig{
		OnCreate: []flow.CreateHook{func(_ context.Context, ev *flow.CreateEvent) (bool, error) {
			if ev.Tuple.Src.Addr().String() == "10.0.0.9" {
				return false, nil
			}
			ev.SetMeta("admitted", true)
			return true, nil
		}},
		OnExpire: []flow.ExpireHook{func(_ context.Context, _ flow.ExpireEvent) error {
			expired.Add(1)
			return nil
		}},
	})
	if err != nil {
		t.Fatalf("flow.NewTable: %v", err)
	}

	fwdPkt := &packet.Packet{
		Proto:   proto.UDP,
		Src:     netip.MustParseAddrPort("10.0.0.1:4000"),
		Dst:     netip.MustParseAddrPort("10.0.0.2:8000"),
		Payload: []byte("req"),
	}
	revPkt := &packet.Packet{
		Proto:   proto.UDP,
		Src:     netip.MustParseAddrPort("10.0.0.2:8000"),
		Dst:     netip.MustParseAddrPort("10.0.0.1:4000"),
		Payload: []byte("resp"),
	}
	deniedPkt := &packet.Packet{
		Proto:   proto.UDP,
		Src:     netip.MustParseAddrPort("10.0.0.9:4000"),
		Dst:     netip.MustParseAddrPort("10.0.0.2:8000"),
		Payload: []byte("bad"),
	}
	untrackedPkt := &packet.Packet{
		Proto:   proto.UDP,
		Src:     netip.MustParseAddrPort("10.0.0.9:4000"),
		Dst:     netip.MustParseAddrPort("10.0.0.2:8000"),
		Payload: []byte("raw"),
	}

	trackedOut := &captureOutput{name: "tracked-out"}
	untrackedOut := &captureOutput{name: "untracked-out"}

	trackedChain, _ := engine.NewChain(engine.ChainConfig{Name: "tracked", Output: trackedOut})
	untrackedChain, _ := engine.NewChain(engine.ChainConfig{
		Name:                "untracked",
		DisableFlowTracking: true,
		Output:              untrackedOut,
	})

	eng := engine.New(engine.Config{Flows: tbl})
	_ = eng.AddChain(trackedChain)
	_ = eng.AddChain(untrackedChain)
	_ = eng.Bind("tracked", &sliceInput{name: "in-tracked", pkts: []*packet.Packet{fwdPkt, revPkt, deniedPkt}})
	_ = eng.Bind("untracked", &sliceInput{name: "in-untracked", pkts: []*packet.Packet{untrackedPkt}})

	if err := eng.Run(context.Background()); err != nil {
		t.Fatalf("Engine.Run: %v", err)
	}

	gotTracked := trackedOut.packets()
	if len(gotTracked) != 2 {
		t.Fatalf("tracked packets = %d; want 2", len(gotTracked))
	}
	if gotTracked[0].Flow == nil || gotTracked[1].Flow != gotTracked[0].Flow {
		t.Fatalf("expected both tracked packets to share the same Flow")
	}
	if gotTracked[0].Direction != flow.DirForward || gotTracked[1].Direction != flow.DirReverse {
		t.Fatalf("unexpected directions: %v, %v", gotTracked[0].Direction, gotTracked[1].Direction)
	}

	gotUntracked := untrackedOut.packets()
	if len(gotUntracked) != 1 || gotUntracked[0].Flow != nil {
		t.Fatalf("expected 1 untracked packet with nil Flow, got %+v", gotUntracked)
	}

	stats := eng.Stats()
	if stats.Flows == nil || stats.Flows.Created != 1 || stats.Flows.Denied != 1 || stats.Flows.Expired != 1 {
		t.Fatalf("unexpected flow stats: %+v", stats.Flows)
	}
	if expired.Load() != 1 {
		t.Fatalf("expired hook count = %d; want 1", expired.Load())
	}

	// Restarting an Engine whose flow table was closed during shutdown must fail cleanly.
	if err := eng.Run(context.Background()); err == nil {
		t.Fatal("expected error restarting Engine with closed flow table")
	}
}

func TestChainDoesNotCountContextCancellationOrDeadlineAsErrors(t *testing.T) {
	cancelOut := &errOutput{name: "cancel-out", err: context.Canceled}
	deadlineOut := &errOutput{name: "deadline-out", err: context.DeadlineExceeded}

	c1, _ := engine.NewChain(engine.ChainConfig{Name: "c1", Output: cancelOut})
	c2, _ := engine.NewChain(engine.ChainConfig{Name: "c2", Output: deadlineOut})

	if err := c1.Write(context.Background(), &packet.Packet{}); err == nil {
		t.Fatal("expected error from cancelOut")
	}
	if err := c2.Write(context.Background(), &packet.Packet{}); err == nil {
		t.Fatal("expected error from deadlineOut")
	}
	if c1.Stats().Errors != 0 || c2.Stats().Errors != 0 {
		t.Fatalf("expected 0 chain errors on ctx done, got c1=%d c2=%d", c1.Stats().Errors, c2.Stats().Errors)
	}
}

type errOutput struct {
	name string
	err  error
}

func (e *errOutput) Name() string                                    { return e.name }
func (e *errOutput) Write(_ context.Context, _ *packet.Packet) error { return e.err }

func TestEngineDiamondFanOutAndDeduplicatedClosers(t *testing.T) {
	// Diamond DAG: root -> foTop -> [branchChain -> foBottom, foBottom] -> sharedSink.
	// foBottom must be stopped after foTop, and sharedSink must be closed exactly once.
	sharedSink := &captureOutput{name: "shared-sink"}
	foBottom, err := engine.NewFanOut(engine.FanOutConfig{Name: "fo-bottom", Branches: []engine.Output{sharedSink}})
	if err != nil {
		t.Fatalf("NewFanOut bottom: %v", err)
	}
	midChain, err := engine.NewChain(engine.ChainConfig{Name: "mid", Output: foBottom})
	if err != nil {
		t.Fatalf("NewChain mid: %v", err)
	}
	foTop, err := engine.NewFanOut(engine.FanOutConfig{Name: "fo-top", Branches: []engine.Output{midChain, foBottom}})
	if err != nil {
		t.Fatalf("NewFanOut top: %v", err)
	}
	root, err := engine.NewChain(engine.ChainConfig{Name: "root", Output: foTop})
	if err != nil {
		t.Fatalf("NewChain root: %v", err)
	}

	in := &sliceInput{name: "in", pkts: []*packet.Packet{makeUDP("hello")}}
	eng := engine.New(engine.Config{})
	_ = eng.AddChain(root)
	_ = eng.AddChain(midChain)
	_ = eng.Bind("root", in)

	if err := eng.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if got := len(sharedSink.packets()); got != 2 {
		t.Fatalf("sharedSink received %d packets; want 2", got)
	}
	if sharedSink.closed.Load() != 1 {
		t.Fatalf("sharedSink closed %d times; want 1", sharedSink.closed.Load())
	}
}

func TestFanOutConcurrentWriteAndStopNoPanic(t *testing.T) {
	slowOut := &blockingOutput{name: "slow", release: make(chan struct{})}
	fo, err := engine.NewFanOut(engine.FanOutConfig{Name: "fo", Branches: []engine.Output{slowOut}, BufferSize: 1})
	if err != nil {
		t.Fatalf("NewFanOut: %v", err)
	}
	ch, _ := engine.NewChain(engine.ChainConfig{Name: "c", Output: fo})

	in := &blockingInput{name: "in", started: make(chan struct{})}
	eng := engine.New(engine.Config{})
	_ = eng.AddChain(ch)
	_ = eng.Bind("c", in)
	runDone := make(chan error, 1)
	go func() { runDone <- eng.Run(context.Background()) }()
	<-in.started

	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 10 {
				_ = fo.Write(context.Background(), &packet.Packet{Payload: []byte("x")})
			}
		})
	}
	time.Sleep(10 * time.Millisecond)
	close(slowOut.release)
	if err := eng.Stop(context.Background()); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if err := <-runDone; err != nil {
		t.Fatalf("Run: %v", err)
	}
	wg.Wait()
}

type blockingOutput struct {
	name    string
	release chan struct{}
}

func (b *blockingOutput) Name() string { return b.name }
func (b *blockingOutput) Write(ctx context.Context, _ *packet.Packet) error {
	select {
	case <-b.release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func TestEngineRejectsDuplicateBindings(t *testing.T) {
	ch, _ := engine.NewChain(engine.ChainConfig{Name: "c1", BufferSize: 8})
	eng := engine.New(engine.Config{})
	_ = eng.AddChain(ch)

	in1 := &sliceInput{name: "in1"}
	in2 := &sliceInput{name: "in2"}
	if err := eng.Bind("c1"); err == nil {
		t.Fatal("expected error binding zero inputs")
	}
	if err := eng.Bind("c1", in1); err != nil {
		t.Fatalf("Bind(in1): %v", err)
	}
	if err := eng.Bind("c1", in1); err == nil {
		t.Fatal("expected error binding duplicate input")
	}
	if err := eng.Bind("c1", in2, in1); err == nil {
		t.Fatal("expected error binding already-bound input in multi-input Bind")
	}
	if err := eng.Bind("c1", in2, in2); err == nil {
		t.Fatal("expected error for duplicate input within Bind")
	}
	if err := eng.Bind("c1", in2, &sliceInput{name: "in3"}); err != nil {
		t.Fatalf("Bind(in2, in3): %v", err)
	}
}

func TestFanOutBroadcastCancelCountsRemainingDrops(t *testing.T) {
	// Branch 0 blocks forever once its buffer of 1 is full; branch 1 and 2 are never reached
	// on the canceled write and must be counted as dropped.
	slow0 := &blockingOutput{name: "slow0", release: make(chan struct{})}
	b1 := &captureOutput{name: "b1"}
	b2 := &captureOutput{name: "b2"}
	fo, err := engine.NewFanOut(engine.FanOutConfig{Name: "fo", Branches: []engine.Output{slow0, b1, b2}, BufferSize: 1})
	if err != nil {
		t.Fatalf("NewFanOut: %v", err)
	}
	ch, _ := engine.NewChain(engine.ChainConfig{Name: "c", Output: fo})
	in := &blockingInput{name: "in", started: make(chan struct{})}
	eng := engine.New(engine.Config{})
	_ = eng.AddChain(ch)
	_ = eng.Bind("c", in)
	runDone := make(chan error, 1)
	go func() { runDone <- eng.Run(context.Background()) }()
	<-in.started
	defer func() {
		close(slow0.release)
		_ = eng.Stop(context.Background())
		if err := <-runDone; err != nil {
			t.Errorf("Run: %v", err)
		}
	}()

	// First two writes fill slow0's worker + channel buffer of 1.
	for range 2 {
		if err := fo.Write(context.Background(), makeUDP("fill")); err != nil {
			t.Fatalf("fill Write: %v", err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := fo.Write(ctx, makeUDP("blocked")); err == nil {
		t.Fatal("expected blocked Write to time out")
	}
	stats := fo.Stats()
	if stats.Dropped != 3 {
		t.Fatalf("Dropped = %d; want 3 (all 3 branches)", stats.Dropped)
	}
}

func TestEngineCloseWithoutStartClosesModulesAndFlows(t *testing.T) {
	in := &sliceInput{name: "in"}
	out := &captureOutput{name: "out"}
	tbl, err := flow.NewTable(flow.TableConfig{})
	if err != nil {
		t.Fatalf("NewTable: %v", err)
	}

	ch, err := engine.NewChain(engine.ChainConfig{Name: "c", Output: out})
	if err != nil {
		t.Fatalf("NewChain: %v", err)
	}
	eng := engine.New(engine.Config{Flows: tbl})
	if err := eng.AddChain(ch); err != nil {
		t.Fatalf("AddChain: %v", err)
	}
	if err := eng.Bind("c", in); err != nil {
		t.Fatalf("Bind: %v", err)
	}

	if err := eng.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if out.closed.Load() != 1 {
		t.Fatalf("out.closed = %d; want 1", out.closed.Load())
	}
	if !tbl.IsClosed() {
		t.Fatal("expected flow table to be closed by Engine.Close")
	}
	// Idempotent second Close must not re-close modules.
	if err := eng.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if in.closed.Load() != 1 || out.closed.Load() != 1 {
		t.Fatalf("expected modules closed once after second Close: in=%d out=%d", in.closed.Load(), out.closed.Load())
	}
}

func TestEngineCloseAfterRunDoesNotDoubleCloseModules(t *testing.T) {
	in := &sliceInput{name: "in", pkts: []*packet.Packet{makeUDP("ok")}}
	out := &captureOutput{name: "out"}

	ch, err := engine.NewChain(engine.ChainConfig{Name: "c", Output: out})
	if err != nil {
		t.Fatalf("NewChain: %v", err)
	}
	eng := engine.New(engine.Config{})
	_ = eng.AddChain(ch)
	_ = eng.Bind("c", in)

	if err := eng.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if err := eng.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if in.closed.Load() != 1 || out.closed.Load() != 1 {
		t.Fatalf("expected modules closed once across Run+Close: in=%d out=%d", in.closed.Load(), out.closed.Load())
	}
}

func TestEngineTCPFinRstTransitionsFlowToClosing(t *testing.T) {
	tbl, err := flow.NewTable(flow.TableConfig{})
	if err != nil {
		t.Fatalf("NewTable: %v", err)
	}

	cli := netip.MustParseAddrPort("10.0.0.1:40000")
	srv := netip.MustParseAddrPort("10.0.0.2:443")

	mkTCP := func(src, dst netip.AddrPort, flags packet.TCPFlags) *packet.Packet {
		return &packet.Packet{
			Proto: proto.TCP,
			Src:   src,
			Dst:   dst,
			TCP:   &packet.TCPHeader{Flags: flags},
		}
	}

	var states []flow.State
	record := &funcTransformer{
		name: "rec",
		fn: func(_ context.Context, pkt *packet.Packet) (*packet.Packet, engine.Action, error) {
			states = append(states, pkt.Flow.State())
			return pkt, engine.Continue, nil
		},
	}

	ch, err := engine.NewChain(engine.ChainConfig{
		Name:         "tcp",
		Transformers: []engine.Transformer{record},
	})
	if err != nil {
		t.Fatalf("NewChain: %v", err)
	}

	in := &sliceInput{
		name: "in",
		pkts: []*packet.Packet{
			mkTCP(cli, srv, packet.TCPFlagSYN),
			mkTCP(srv, cli, packet.TCPFlagSYN|packet.TCPFlagACK),
			mkTCP(cli, srv, packet.TCPFlagFIN|packet.TCPFlagACK),
			mkTCP(srv, cli, packet.TCPFlagACK),
			// Separate flow closed immediately via RST.
			mkTCP(netip.MustParseAddrPort("10.0.0.3:50000"), srv, packet.TCPFlagRST),
		},
	}

	eng := engine.New(engine.Config{Flows: tbl})
	_ = eng.AddChain(ch)
	_ = eng.Bind("tcp", in)

	if err := eng.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}

	want := []flow.State{
		flow.StateNew,
		flow.StateEstablished,
		flow.StateClosing,
		flow.StateClosing,
		flow.StateClosing,
	}
	if len(states) != len(want) {
		t.Fatalf("observed %d states (%v); want %v", len(states), states, want)
	}
	for i := range want {
		if states[i] != want[i] {
			t.Fatalf("packet[%d] flow state = %s; want %s (all=%v)", i, states[i], want[i], states)
		}
	}
}

type unhashableOutput struct {
	fn func(*packet.Packet)
}

func (unhashableOutput) Name() string { return "unhashable" }
func (o unhashableOutput) Write(_ context.Context, pkt *packet.Packet) error {
	if o.fn != nil {
		o.fn(pkt)
	}
	return nil
}

func TestEngineNonComparableLeafOutputDoesNotPanic(t *testing.T) {
	var seen atomic.Int32
	out := unhashableOutput{fn: func(*packet.Packet) { seen.Add(1) }}
	ch, err := engine.NewChain(engine.ChainConfig{Name: "c", Output: out})
	if err != nil {
		t.Fatalf("NewChain: %v", err)
	}
	eng := engine.New(engine.Config{})
	if err := eng.AddChain(ch); err != nil {
		t.Fatalf("AddChain: %v", err)
	}
	if err := eng.Bind("c", &sliceInput{name: "in", pkts: []*packet.Packet{makeUDP("hi")}}); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	if err := eng.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if err := eng.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if seen.Load() != 1 {
		t.Fatalf("seen = %d; want 1", seen.Load())
	}
}

type controlCaptureOutput struct {
	name     string
	mu       sync.Mutex
	data     []*packet.Packet
	controls []*packet.Packet
}

func (c *controlCaptureOutput) Name() string { return c.name }
func (c *controlCaptureOutput) Write(_ context.Context, pkt *packet.Packet) error {
	c.mu.Lock()
	c.data = append(c.data, pkt)
	c.mu.Unlock()
	return nil
}
func (c *controlCaptureOutput) WriteControl(_ context.Context, pkt *packet.Packet) error {
	c.mu.Lock()
	c.controls = append(c.controls, pkt)
	c.mu.Unlock()
	return nil
}

func TestControlEOFPropagationAndCounters(t *testing.T) {
	tbl, err := flow.NewTable(flow.TableConfig{})
	if err != nil {
		t.Fatalf("NewTable: %v", err)
	}

	var txCalls atomic.Int32
	dataOnlyTx := &funcTransformer{
		name: "data-only",
		fn: func(_ context.Context, pkt *packet.Packet) (*packet.Packet, engine.Action, error) {
			txCalls.Add(1)
			return pkt, engine.Continue, nil
		},
	}

	ctrlA := &controlCaptureOutput{name: "ctrl-a"}
	ctrlB := &controlCaptureOutput{name: "ctrl-b"}
	nonCtrl := &captureOutput{name: "non-ctrl"}

	rt, _ := engine.NewRouter(engine.RouterConfig{
		Name:     "r",
		Branches: []engine.Output{ctrlA, ctrlB, nonCtrl},
		Route:    func(*packet.Packet) int { return 0 },
	})
	fo, _ := engine.NewFanOut(engine.FanOutConfig{
		Name:     "fo",
		Branches: []engine.Output{rt, nonCtrl},
	})
	ch, _ := engine.NewChain(engine.ChainConfig{
		Name:         "main",
		Transformers: []engine.Transformer{dataOnlyTx},
		Output:       fo,
	})

	dataPkt := &packet.Packet{
		Proto:   proto.TCP,
		Src:     netip.MustParseAddrPort("10.0.0.1:4000"),
		Dst:     netip.MustParseAddrPort("10.0.0.2:80"),
		Payload: []byte("hi"),
		Size:    2,
	}
	eofKnown := &packet.Packet{
		Proto: proto.TCP,
		Src:   dataPkt.Src,
		Dst:   dataPkt.Dst,
		EOF:   true,
	}
	eofUnknown := &packet.Packet{
		Proto: proto.TCP,
		Src:   netip.MustParseAddrPort("10.0.0.9:5000"),
		Dst:   dataPkt.Dst,
		EOF:   true,
	}

	eng := engine.New(engine.Config{Flows: tbl})
	_ = eng.AddChain(ch)
	_ = eng.Bind("main", &sliceInput{name: "in", pkts: []*packet.Packet{dataPkt, eofKnown, eofUnknown}})

	if err := eng.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}

	if txCalls.Load() != 1 {
		t.Errorf("dataOnlyTx called %d times; want 1", txCalls.Load())
	}
	if len(nonCtrl.packets()) != 1 {
		t.Errorf("nonCtrl received %d packets; want 1", len(nonCtrl.packets()))
	}
	if len(ctrlA.data) != 1 || len(ctrlA.controls) != 2 {
		t.Errorf("ctrlA data=%d controls=%d; want 1, 2", len(ctrlA.data), len(ctrlA.controls))
	}
	if len(ctrlB.data) != 0 || len(ctrlB.controls) != 2 {
		t.Errorf("ctrlB data=%d controls=%d; want 0, 2", len(ctrlB.data), len(ctrlB.controls))
	}
	if ctrlA.controls[0].Flow == nil {
		t.Errorf("expected known EOF packet to attach existing Flow via Lookup")
	}
	if ctrlA.controls[1].Flow != nil {
		t.Errorf("expected unknown EOF packet not to create a Flow")
	}

	stats := eng.Stats()
	if stats.Flows.Created != 1 {
		t.Errorf("flows Created = %d; want 1", stats.Flows.Created)
	}
	if stats.Chains["main"].PacketsIn != 1 || stats.Chains["main"].PacketsOut != 1 {
		t.Errorf("chain stats = %+v; want in=1 out=1", stats.Chains["main"])
	}
	if stats.FanOuts["fo"].PacketsIn != 1 || stats.FanOuts["fo"].Dispatched != 2 {
		t.Errorf("fanout stats = %+v; want in=1 dispatched=2", stats.FanOuts["fo"])
	}
	if rt.Stats().PacketsIn != 1 || rt.Stats().Dispatched != 1 {
		t.Errorf("router stats = %+v; want in=1 dispatched=1", rt.Stats())
	}
}

func TestFanOutWriteHonorsPreCanceledContextDeterministically(t *testing.T) {
	out := &controlCaptureOutput{name: "ctrl"}
	fo, err := engine.NewFanOut(engine.FanOutConfig{
		Name:       "fo",
		Branches:   []engine.Output{out},
		BufferSize: 32,
	})
	if err != nil {
		t.Fatalf("NewFanOut: %v", err)
	}
	ch, _ := engine.NewChain(engine.ChainConfig{Name: "c", Output: fo})
	in := &blockingInput{name: "in", started: make(chan struct{})}
	eng := engine.New(engine.Config{})
	_ = eng.AddChain(ch)
	_ = eng.Bind("c", in)
	runDone := make(chan error, 1)
	go func() { runDone <- eng.Run(context.Background()) }()
	<-in.started
	defer func() {
		_ = eng.Stop(context.Background())
		if err := <-runDone; err != nil {
			t.Errorf("Run: %v", err)
		}
	}()

	canceled, cancel := context.WithCancel(context.Background())
	cancel()

	for range 20 {
		if err := fo.Write(canceled, makeUDP("x")); !errors.Is(err, context.Canceled) {
			t.Fatalf("FanOut.Write(canceled) = %v; want context.Canceled", err)
		}
		if err := fo.WriteControl(canceled, &packet.Packet{EOF: true}); !errors.Is(err, context.Canceled) {
			t.Fatalf("FanOut.WriteControl(canceled) = %v; want context.Canceled", err)
		}
	}
	if stats := fo.Stats(); stats.Dispatched != 0 || stats.Dropped != 20 {
		t.Fatalf("fanout stats = %+v; want dispatched=0 dropped=20", stats)
	}
}

func TestTCPEOFTransitionsFlowToClosingAndDropNewestDeliversControl(t *testing.T) {
	var expiredPrevState atomic.Uint32
	tbl, err := flow.NewTable(flow.TableConfig{
		OnExpire: []flow.ExpireHook{
			func(_ context.Context, ev flow.ExpireEvent) error {
				expiredPrevState.Store(uint32(ev.PrevState))
				return nil
			},
		},
	})
	if err != nil {
		t.Fatalf("NewTable: %v", err)
	}
	defer func() { _ = tbl.Close() }()

	src := netip.MustParseAddrPort("10.0.0.1:42000")
	dst := netip.MustParseAddrPort("10.0.0.2:443")
	dataPkt := &packet.Packet{Proto: proto.TCP, Src: src, Dst: dst, Payload: []byte("hi"), Size: 2}
	eofPkt := &packet.Packet{Proto: proto.TCP, Src: src, Dst: dst, EOF: true}

	ctrlOut := &controlCaptureOutput{name: "ctrl"}
	fo, err := engine.NewFanOut(engine.FanOutConfig{
		Name:         "fo",
		Branches:     []engine.Output{ctrlOut},
		BufferSize:   1,
		Backpressure: engine.BackpressureDropNewest,
	})
	if err != nil {
		t.Fatalf("NewFanOut: %v", err)
	}
	ch, err := engine.NewChain(engine.ChainConfig{Name: "tcp", Output: fo})
	if err != nil {
		t.Fatalf("NewChain: %v", err)
	}

	eng := engine.New(engine.Config{Flows: tbl})
	_ = eng.AddChain(ch)
	_ = eng.Bind("tcp", &sliceInput{name: "in1", pkts: []*packet.Packet{dataPkt, eofPkt}})
	_ = eng.Bind("tcp", &sliceInput{name: "in2"}) // merges into Fan-In binding
	if err := eng.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}

	ctrlOut.mu.Lock()
	gotCtrl := len(ctrlOut.controls)
	ctrlOut.mu.Unlock()
	if gotCtrl != 1 {
		t.Fatalf("control packets delivered = %d; want 1", gotCtrl)
	}
	if dataPkt.Flow == nil || eofPkt.Flow != dataPkt.Flow {
		t.Fatal("expected eofPkt.Flow to match dataPkt.Flow")
	}
	if got := flow.State(expiredPrevState.Load()); got != flow.StateClosing {
		t.Fatalf("flow prev state before expire = %v; want %v", got, flow.StateClosing)
	}
}

type discardOutput struct{}

func (discardOutput) Name() string                                    { return "discard" }
func (discardOutput) Write(_ context.Context, _ *packet.Packet) error { return nil }

func BenchmarkChainWrite(b *testing.B) {
	r, err := filter.NewRule(filter.RuleConfig{
		Name:   "drop-bad",
		Match:  filter.Criteria{Protos: []proto.Proto{proto.TCP}},
		Action: filter.Drop,
	})
	if err != nil {
		b.Fatalf("NewRule: %v", err)
	}
	flt, err := filter.New(filter.Config{
		Name:          "flt",
		DefaultAction: filter.Accept,
		Rules:         []*filter.Rule{r},
	})
	if err != nil {
		b.Fatalf("filter.New: %v", err)
	}
	ch, err := engine.NewChain(engine.ChainConfig{
		Name:         "bench",
		Transformers: []engine.Transformer{flt},
		Output:       discardOutput{},
	})
	if err != nil {
		b.Fatalf("NewChain: %v", err)
	}

	ctx := context.Background()
	pkt := makeUDP("benchmark-payload")

	b.ReportAllocs()
	for b.Loop() {
		_ = ch.Write(ctx, pkt)
	}
}
