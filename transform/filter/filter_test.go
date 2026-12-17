package filter

import (
	"context"
	"fmt"
	"net/netip"
	"testing"

	"github.com/mazdakn/darkoob/flow"
	"github.com/mazdakn/darkoob/net/packet"
	"github.com/mazdakn/darkoob/net/proto"
)

func expectMatchResult(t *testing.T, result *Result, expectedVerdict Action, expectedRule string) {
	t.Helper()
	if result.Verdict != expectedVerdict {
		t.Errorf("expected verdict %v, got %v", expectedVerdict, result.Verdict)
	}
	if len(result.Trace) == 0 {
		t.Fatal("expected non-empty trace")
	}
	if last := result.Trace[len(result.Trace)-1].Name; last != expectedRule {
		t.Errorf("expected last trace rule %q, got %q", expectedRule, last)
	}
}

func newRule(opts ...RuleOption) *Rule {
	r, err := NewRule(opts...)
	if err != nil {
		panic(fmt.Sprintf("NewRule: %v", err))
	}
	return r
}

func mustNewFilter(t *testing.T, opts ...Option) *Filter {
	t.Helper()
	f, err := New(opts...)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return f
}

func TestNew(t *testing.T) {
	engine := mustNewFilter(t)
	if engine == nil {
		t.Fatal("New() returned nil engine")
	}
	if rules := engine.Rules(); rules != nil {
		t.Errorf("engine.Rules() = %v; want nil", rules)
	}
}

func TestNewOptionValidation(t *testing.T) {
	if _, err := New(nil); err == nil {
		t.Fatal("New(nil) expected error, got nil")
	}
	if _, err := New(WithFilterName("")); err == nil {
		t.Fatal("New(WithFilterName(\"\")) expected error, got nil")
	}
	if _, err := New(WithDefaultAction(Undecided)); err == nil {
		t.Fatal("New(WithDefaultAction(Undecided)) expected error, got nil")
	}
}

func TestAddRuleSortAscending(t *testing.T) {
	engine := mustNewFilter(t)

	rule1 := newRule(WithName("rule1"), WithOrder(10), WithAction(Accept))
	rule2 := newRule(WithName("rule2"), WithOrder(30), WithAction(Accept))
	rule3 := newRule(WithName("rule3"), WithOrder(20), WithAction(Accept))

	if err := engine.AddRule(rule1); err != nil {
		t.Fatalf("AddRule(rule1) unexpected error: %v", err)
	}
	if err := engine.AddRule(rule2); err != nil {
		t.Fatalf("AddRule(rule2) unexpected error: %v", err)
	}
	if err := engine.AddRule(rule3); err != nil {
		t.Fatalf("AddRule(rule3) unexpected error: %v", err)
	}

	rules := engine.Rules()
	if len(rules) != 3 {
		t.Fatalf("len(engine.Rules()) = %d; want 3", len(rules))
	}
	if rules[0].Order != 10 {
		t.Errorf("rules[0].Order = %d; want 10", rules[0].Order)
	}
	if rules[1].Order != 20 {
		t.Errorf("rules[1].Order = %d; want 20", rules[1].Order)
	}
	if rules[2].Order != 30 {
		t.Errorf("rules[2].Order = %d; want 30", rules[2].Order)
	}

	// Mutating the returned snapshot must not affect the filter.
	rules[0] = nil
	if engine.Rules()[0] == nil {
		t.Error("mutating Rules() snapshot affected Filter internal slice")
	}
}

func TestAddRuleSortStableForEqualOrders(t *testing.T) {
	engine := mustNewFilter(t)

	rule1 := newRule(WithName("rule1"), WithAction(Accept))
	rule2 := newRule(WithName("rule2"), WithAction(Drop))
	rule3 := newRule(WithName("rule3"), WithAction(Accept))

	if err := engine.AddRule(rule1); err != nil {
		t.Fatalf("AddRule(rule1) unexpected error: %v", err)
	}
	if err := engine.AddRule(rule2); err != nil {
		t.Fatalf("AddRule(rule2) unexpected error: %v", err)
	}
	if err := engine.AddRule(rule3); err != nil {
		t.Fatalf("AddRule(rule3) unexpected error: %v", err)
	}

	rules := engine.Rules()
	if len(rules) != 3 {
		t.Fatalf("len(engine.Rules()) = %d; want 3", len(rules))
	}
	if rules[0].Name != "rule1" {
		t.Errorf("rules[0].Name = %q; want rule1", rules[0].Name)
	}
	if rules[1].Name != "rule2" {
		t.Errorf("rules[1].Name = %q; want rule2", rules[1].Name)
	}
	if rules[2].Name != "rule3" {
		t.Errorf("rules[2].Name = %q; want rule3", rules[2].Name)
	}
}

func TestAddRuleNilFails(t *testing.T) {
	engine := mustNewFilter(t)
	if err := engine.AddRule(nil); err == nil {
		t.Fatal("AddRule(nil) expected error, got nil")
	}
}

func TestAddRuleUndecidedActionFails(t *testing.T) {
	engine := mustNewFilter(t)
	r := newRule(WithName("no-action"), WithProto(proto.UDP))
	if err := engine.AddRule(r); err == nil {
		t.Fatal("AddRule with Undecided action expected error, got nil")
	}
}

func TestAddRuleDuplicateNameFails(t *testing.T) {
	engine := mustNewFilter(t)
	rule1 := newRule(WithName("dup"), WithAction(Accept))
	rule2 := newRule(WithName("dup"), WithAction(Drop))

	if err := engine.AddRule(rule1); err != nil {
		t.Fatalf("AddRule(rule1) unexpected error: %v", err)
	}
	if err := engine.AddRule(rule2); err == nil {
		t.Fatal("AddRule(rule2) expected error for duplicate name, got nil")
	}
	if len(engine.Rules()) != 1 {
		t.Errorf("len(engine.Rules()) = %d; want 1", len(engine.Rules()))
	}
}

func TestAddRuleAllowsRepeatedAnonymousRules(t *testing.T) {
	engine := mustNewFilter(t)
	rule1 := newRule(WithAction(Accept))
	rule2 := newRule(WithAction(Drop))

	if err := engine.AddRule(rule1); err != nil {
		t.Fatalf("AddRule(rule1) unexpected error: %v", err)
	}
	if err := engine.AddRule(rule2); err != nil {
		t.Fatalf("AddRule(rule2) unexpected error: %v", err)
	}
	if len(engine.Rules()) != 2 {
		t.Errorf("len(engine.Rules()) = %d; want 2", len(engine.Rules()))
	}
}

func TestEvaluateNilPacketFails(t *testing.T) {
	engine := mustNewFilter(t)
	result, err := engine.Evaluate(nil)
	if err == nil {
		t.Fatal("Evaluate(nil) expected error, got nil")
	}
	if result != nil {
		t.Errorf("Evaluate(nil) expected nil result, got %v", result)
	}
}

func TestEvaluateUsesAscendingRuleOrder(t *testing.T) {
	engine := mustNewFilter(t)

	highOrderDrop := newRule(WithName("high-drop"), WithOrder(100), WithAction(Drop),
		WithProto(proto.TCP), WithDstPort(80))
	lowOrderAccept := newRule(WithName("low-accept"), WithOrder(1), WithAction(Accept),
		WithProto(proto.TCP), WithDstPort(80))

	if err := engine.AddRule(highOrderDrop); err != nil {
		t.Fatalf("AddRule(highOrderDrop) unexpected error: %v", err)
	}
	if err := engine.AddRule(lowOrderAccept); err != nil {
		t.Fatalf("AddRule(lowOrderAccept) unexpected error: %v", err)
	}

	pkt := mustNewPacket(t,
		packet.WithSrcAddr("10.0.0.1"),
		packet.WithDstAddr("1.1.1.1"),
		packet.WithProto(proto.TCP),
		packet.WithSrcPort(12345),
		packet.WithDstPort(80),
	)
	result, err := engine.Evaluate(pkt)
	if err != nil {
		t.Fatalf("engine.Evaluate unexpected error: %v", err)
	}
	expectMatchResult(t, result, Accept, "low-accept")
	if len(result.Trace) != 1 {
		t.Fatalf("len(result.Trace) = %d; want 1", len(result.Trace))
	}
}

func TestEvaluateUndecidedWhenNoRuleMatches(t *testing.T) {
	engine := mustNewFilter(t)
	if err := engine.AddRule(newRule(
		WithName("allow-https"),
		WithProto(proto.TCP),
		WithDstPort(443),
		WithAction(Accept),
	)); err != nil {
		t.Fatalf("AddRule unexpected error: %v", err)
	}

	pkt := mustNewPacket(t,
		packet.WithSrcAddr("10.0.0.1"),
		packet.WithDstAddr("1.1.1.1"),
		packet.WithProto(proto.TCP),
		packet.WithDstPort(80),
	)
	result, err := engine.Evaluate(pkt)
	if err != nil {
		t.Fatalf("Evaluate unexpected error: %v", err)
	}
	if result.Verdict != Undecided {
		t.Errorf("result.Verdict = %v; want %v", result.Verdict, Undecided)
	}
	if len(result.Trace) != 1 || result.Trace[0].Name != "allow-https" {
		t.Errorf("result.Trace = %v; want [allow-https]", result.Trace)
	}
}

func TestEvaluateEmptyEngineReturnsUndecided(t *testing.T) {
	engine := mustNewFilter(t)
	pkt := mustNewPacket(t, packet.WithSrcAddr("10.0.0.1"), packet.WithDstAddr("1.1.1.1"))
	result, err := engine.Evaluate(pkt)
	if err != nil {
		t.Fatalf("Evaluate unexpected error: %v", err)
	}
	if result.Verdict != Undecided {
		t.Errorf("result.Verdict = %v; want %v", result.Verdict, Undecided)
	}
	if len(result.Trace) != 0 {
		t.Errorf("len(result.Trace) = %d; want 0", len(result.Trace))
	}
}

func TestStatefulFilterFlowStateAndDirection(t *testing.T) {
	tbl, err := flow.NewTable()
	if err != nil {
		t.Fatalf("flow.NewTable: %v", err)
	}
	defer func() { _ = tbl.Close() }()

	flt := mustNewFilter(t, WithDefaultAction(Drop))
	allowEst, err := NewRule(
		WithName("allow-est-rev"),
		WithOrder(1),
		WithState(flow.StateEstablished),
		WithDirection(flow.DirReverse),
		WithAction(Accept),
	)
	if err != nil {
		t.Fatalf("NewRule allowEst: %v", err)
	}
	allowNewDNS, err := NewRule(
		WithName("allow-new-dns"),
		WithOrder(2),
		WithProto(proto.UDP),
		WithDstPort(53),
		WithState(flow.StateNew),
		WithNotDirection(flow.DirReverse),
		WithAction(Accept),
	)
	if err != nil {
		t.Fatalf("NewRule allowNewDNS: %v", err)
	}
	_ = flt.AddRule(allowEst)
	_ = flt.AddRule(allowNewDNS)

	ctx := context.Background()
	fwdTup := flow.Tuple{
		Proto: proto.UDP,
		Src:   netip.MustParseAddrPort("10.0.0.1:50000"),
		Dst:   netip.MustParseAddrPort("10.0.0.2:53"),
	}
	f, dir, _, err := tbl.Track(ctx, fwdTup, 20, nil)
	if err != nil {
		t.Fatalf("Track fwd: %v", err)
	}

	// Untracked packet does not match stateful rules -> Undecided.
	untracked := mustNewPacket(t, packet.WithProto(proto.UDP), packet.WithSrcAddrPort("10.0.0.1:50000"), packet.WithDstAddrPort("10.0.0.2:53"))
	if res, err := flt.Evaluate(untracked); err != nil || res.Verdict != Undecided {
		t.Fatalf("untracked verdict = (%v, %v); want (Undecided, nil)", res.Verdict, err)
	}

	// Tracked new forward DNS query matches allow-new-dns.
	fwdPkt := mustNewPacket(t,
		packet.WithProto(proto.UDP),
		packet.WithSrcAddrPort("10.0.0.1:50000"),
		packet.WithDstAddrPort("10.0.0.2:53"),
		packet.WithFlow(f, dir),
	)
	if res, err := flt.Evaluate(fwdPkt); err != nil || res.Verdict != Accept {
		t.Fatalf("fwd new verdict = (%v, %v); want (Accept, nil)", res.Verdict, err)
	}

	// Reverse packet transitions flow to StateEstablished and matches allow-est-rev.
	fRev, dirRev, _, err := tbl.Track(ctx, fwdTup.Reverse(), 40, nil)
	if err != nil {
		t.Fatalf("Track rev: %v", err)
	}
	revPkt := mustNewPacket(t,
		packet.WithProto(proto.UDP),
		packet.WithSrcAddrPort("10.0.0.2:53"),
		packet.WithDstAddrPort("10.0.0.1:50000"),
		packet.WithFlow(fRev, dirRev),
	)
	if res, err := flt.Evaluate(revPkt); err != nil || res.Verdict != Accept {
		t.Fatalf("rev established verdict = (%v, %v); want (Accept, nil)", res.Verdict, err)
	}
}

func TestFilterSnapshotsRuleMetadataOnAdd(t *testing.T) {
	flt := mustNewFilter(t)
	r1, _ := NewRule(WithName("r1"), WithOrder(10), WithAction(Drop))
	r2, _ := NewRule(WithName("r2"), WithOrder(20), WithAction(Accept))
	if err := flt.AddRule(r1); err != nil {
		t.Fatalf("AddRule r1: %v", err)
	}
	if err := flt.AddRule(r2); err != nil {
		t.Fatalf("AddRule r2: %v", err)
	}

	// Mutating exported fields on r1 after AddRule must not alter evaluation
	// verdict, ordering, or duplicate-name enforcement.
	r1.Order = 100
	r1.Action = Accept
	r1.Name = "mutated"

	pkt := mustNewPacket(t, packet.WithProto(proto.UDP))
	res, err := flt.Evaluate(pkt)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if res.Verdict != Drop {
		t.Fatalf("Verdict = %v; want Drop (snapshotted at AddRule)", res.Verdict)
	}
	dup, _ := NewRule(WithName("r1"), WithOrder(15), WithAction(Accept))
	if err := flt.AddRule(dup); err == nil {
		t.Fatal("expected duplicate rule name error for snapshotted r1")
	}
}
