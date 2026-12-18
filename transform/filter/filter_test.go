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

func newRule(cfg RuleConfig) *Rule {
	r, err := NewRule(cfg)
	if err != nil {
		panic(fmt.Sprintf("NewRule: %v", err))
	}
	return r
}

func mustNewFilter(t *testing.T, cfg Config) *Filter {
	t.Helper()
	f, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return f
}

func TestNew(t *testing.T) {
	engine := mustNewFilter(t, Config{})
	if engine == nil {
		t.Fatal("New() returned nil engine")
	}
	if rules := engine.Rules(); rules != nil {
		t.Errorf("engine.Rules() = %v; want nil", rules)
	}
}

func TestNewOptionValidation(t *testing.T) {
	if _, err := New(Config{DefaultAction: Action(99)}); err == nil {
		t.Fatal("New(invalid DefaultAction) expected error, got nil")
	}
}

func TestAddRuleSortAscending(t *testing.T) {
	engine := mustNewFilter(t, Config{})

	rule1 := newRule(RuleConfig{Name: "rule1", Order: 10, Action: Accept})
	rule2 := newRule(RuleConfig{Name: "rule2", Order: 30, Action: Accept})
	rule3 := newRule(RuleConfig{Name: "rule3", Order: 20, Action: Accept})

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
	engine := mustNewFilter(t, Config{})

	rule1 := newRule(RuleConfig{Name: "rule1", Action: Accept})
	rule2 := newRule(RuleConfig{Name: "rule2", Action: Drop})
	rule3 := newRule(RuleConfig{Name: "rule3", Action: Accept})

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
	engine := mustNewFilter(t, Config{})
	if err := engine.AddRule(nil); err == nil {
		t.Fatal("AddRule(nil) expected error, got nil")
	}
}

func TestAddRuleUndecidedActionFails(t *testing.T) {
	engine := mustNewFilter(t, Config{})
	r := newRule(RuleConfig{Name: "no-action", Protos: []proto.Proto{proto.UDP}})
	if err := engine.AddRule(r); err == nil {
		t.Fatal("AddRule with Undecided action expected error, got nil")
	}
}

func TestAddRuleDuplicateNameFails(t *testing.T) {
	engine := mustNewFilter(t, Config{})
	rule1 := newRule(RuleConfig{Name: "dup", Action: Accept})
	rule2 := newRule(RuleConfig{Name: "dup", Action: Drop})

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
	engine := mustNewFilter(t, Config{})
	rule1 := newRule(RuleConfig{Action: Accept})
	rule2 := newRule(RuleConfig{Action: Drop})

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
	engine := mustNewFilter(t, Config{})
	result, err := engine.Evaluate(nil)
	if err == nil {
		t.Fatal("Evaluate(nil) expected error, got nil")
	}
	if result != nil {
		t.Errorf("Evaluate(nil) expected nil result, got %v", result)
	}
}

func TestEvaluateUsesAscendingRuleOrder(t *testing.T) {
	engine := mustNewFilter(t, Config{})

	highOrderDrop := newRule(RuleConfig{
		Name:     "high-drop",
		Order:    100,
		Action:   Drop,
		Protos:   []proto.Proto{proto.TCP},
		DstPorts: []uint16{80},
	})
	lowOrderAccept := newRule(RuleConfig{
		Name:     "low-accept",
		Order:    1,
		Action:   Accept,
		Protos:   []proto.Proto{proto.TCP},
		DstPorts: []uint16{80},
	})

	if err := engine.AddRule(highOrderDrop); err != nil {
		t.Fatalf("AddRule(highOrderDrop) unexpected error: %v", err)
	}
	if err := engine.AddRule(lowOrderAccept); err != nil {
		t.Fatalf("AddRule(lowOrderAccept) unexpected error: %v", err)
	}

	pkt := &packet.Packet{
		Src:   netip.MustParseAddrPort("10.0.0.1:12345"),
		Dst:   netip.MustParseAddrPort("1.1.1.1:80"),
		Proto: proto.TCP,
	}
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
	engine := mustNewFilter(t, Config{})
	if err := engine.AddRule(newRule(RuleConfig{
		Name:     "allow-https",
		Protos:   []proto.Proto{proto.TCP},
		DstPorts: []uint16{443},
		Action:   Accept,
	})); err != nil {
		t.Fatalf("AddRule unexpected error: %v", err)
	}

	pkt := &packet.Packet{
		Src:   netip.AddrPortFrom(netip.MustParseAddr("10.0.0.1"), 0),
		Dst:   netip.MustParseAddrPort("1.1.1.1:80"),
		Proto: proto.TCP,
	}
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
	engine := mustNewFilter(t, Config{})
	pkt := &packet.Packet{
		Src: netip.AddrPortFrom(netip.MustParseAddr("10.0.0.1"), 0),
		Dst: netip.AddrPortFrom(netip.MustParseAddr("1.1.1.1"), 0),
	}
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
	tbl, err := flow.NewTable(flow.TableConfig{})
	if err != nil {
		t.Fatalf("flow.NewTable: %v", err)
	}
	defer func() { _ = tbl.Close() }()

	flt := mustNewFilter(t, Config{DefaultAction: Drop})
	allowEst, err := NewRule(RuleConfig{
		Name:       "allow-est-rev",
		Order:      1,
		States:     []flow.State{flow.StateEstablished},
		Directions: []flow.Direction{flow.DirReverse},
		Action:     Accept,
	})
	if err != nil {
		t.Fatalf("NewRule allowEst: %v", err)
	}
	allowNewDNS, err := NewRule(RuleConfig{
		Name:          "allow-new-dns",
		Order:         2,
		Protos:        []proto.Proto{proto.UDP},
		DstPorts:      []uint16{53},
		States:        []flow.State{flow.StateNew},
		NotDirections: []flow.Direction{flow.DirReverse},
		Action:        Accept,
	})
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
	untracked := &packet.Packet{
		Proto: proto.UDP,
		Src:   netip.MustParseAddrPort("10.0.0.1:50000"),
		Dst:   netip.MustParseAddrPort("10.0.0.2:53"),
	}
	if res, err := flt.Evaluate(untracked); err != nil || res.Verdict != Undecided {
		t.Fatalf("untracked verdict = (%v, %v); want (Undecided, nil)", res.Verdict, err)
	}

	// Tracked new forward DNS query matches allow-new-dns.
	fwdPkt := &packet.Packet{
		Proto:     proto.UDP,
		Src:       netip.MustParseAddrPort("10.0.0.1:50000"),
		Dst:       netip.MustParseAddrPort("10.0.0.2:53"),
		Flow:      f,
		Direction: dir,
	}
	if res, err := flt.Evaluate(fwdPkt); err != nil || res.Verdict != Accept {
		t.Fatalf("fwd new verdict = (%v, %v); want (Accept, nil)", res.Verdict, err)
	}

	// Reverse packet transitions flow to StateEstablished and matches allow-est-rev.
	fRev, dirRev, _, err := tbl.Track(ctx, fwdTup.Reverse(), 40, nil)
	if err != nil {
		t.Fatalf("Track rev: %v", err)
	}
	revPkt := &packet.Packet{
		Proto:     proto.UDP,
		Src:       netip.MustParseAddrPort("10.0.0.2:53"),
		Dst:       netip.MustParseAddrPort("10.0.0.1:50000"),
		Flow:      fRev,
		Direction: dirRev,
	}
	if res, err := flt.Evaluate(revPkt); err != nil || res.Verdict != Accept {
		t.Fatalf("rev established verdict = (%v, %v); want (Accept, nil)", res.Verdict, err)
	}
}

func TestFilterSnapshotsRuleMetadataOnAdd(t *testing.T) {
	flt := mustNewFilter(t, Config{})
	r1, _ := NewRule(RuleConfig{Name: "r1", Order: 10, Action: Drop})
	r2, _ := NewRule(RuleConfig{Name: "r2", Order: 20, Action: Accept})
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

	pkt := &packet.Packet{Proto: proto.UDP}
	res, err := flt.Evaluate(pkt)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if res.Verdict != Drop {
		t.Fatalf("Verdict = %v; want Drop (snapshotted at AddRule)", res.Verdict)
	}
	dup, _ := NewRule(RuleConfig{Name: "r1", Order: 15, Action: Accept})
	if err := flt.AddRule(dup); err == nil {
		t.Fatal("expected duplicate rule name error for snapshotted r1")
	}
}
