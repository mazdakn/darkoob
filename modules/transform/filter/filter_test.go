package filter

import (
	"context"
	"fmt"
	"net/netip"
	"testing"

	"github.com/mazdakn/darkoob/engine"
	"github.com/mazdakn/darkoob/net/flow"
	"github.com/mazdakn/darkoob/net/packet"
	"github.com/mazdakn/darkoob/net/proto"
)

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
	flt := mustNewFilter(t, Config{})
	if flt == nil {
		t.Fatal("New() returned nil filter")
	}
	if len(flt.rules) != 0 {
		t.Errorf("flt.rules = %v; want empty", flt.rules)
	}
}

func TestNewOptionValidation(t *testing.T) {
	if _, err := New(Config{DefaultAction: Action(99)}); err == nil {
		t.Fatal("New(invalid DefaultAction) expected error, got nil")
	}
}

func TestNewRulesSortAscending(t *testing.T) {
	rule1 := newRule(RuleConfig{Name: "rule1", Order: 10, Action: Accept})
	rule2 := newRule(RuleConfig{Name: "rule2", Order: 30, Action: Accept})
	rule3 := newRule(RuleConfig{Name: "rule3", Order: 20, Action: Accept})

	input := []*Rule{rule1, rule2, rule3}
	flt := mustNewFilter(t, Config{Rules: input})

	if len(flt.rules) != 3 {
		t.Fatalf("len(flt.rules) = %d; want 3", len(flt.rules))
	}
	if flt.rules[0].order != 10 {
		t.Errorf("rules[0].order = %d; want 10", flt.rules[0].order)
	}
	if flt.rules[1].order != 20 {
		t.Errorf("rules[1].order = %d; want 20", flt.rules[1].order)
	}
	if flt.rules[2].order != 30 {
		t.Errorf("rules[2].order = %d; want 30", flt.rules[2].order)
	}

	// Mutating the caller's slice must not affect the filter.
	input[0] = nil
	if flt.rules[0] == nil {
		t.Error("mutating caller Rules slice affected Filter internal slice")
	}
}

func TestNewRulesSortStableForEqualOrders(t *testing.T) {
	rule1 := newRule(RuleConfig{Name: "rule1", Action: Accept})
	rule2 := newRule(RuleConfig{Name: "rule2", Action: Drop})
	rule3 := newRule(RuleConfig{Name: "rule3", Action: Accept})

	flt := mustNewFilter(t, Config{Rules: []*Rule{rule1, rule2, rule3}})

	if len(flt.rules) != 3 {
		t.Fatalf("len(flt.rules) = %d; want 3", len(flt.rules))
	}
	if flt.rules[0].Name() != "rule1" {
		t.Errorf("rules[0].Name() = %q; want rule1", flt.rules[0].Name())
	}
	if flt.rules[1].Name() != "rule2" {
		t.Errorf("rules[1].Name() = %q; want rule2", flt.rules[1].Name())
	}
	if flt.rules[2].Name() != "rule3" {
		t.Errorf("rules[2].Name() = %q; want rule3", flt.rules[2].Name())
	}
}

func TestNewNilRuleFails(t *testing.T) {
	if _, err := New(Config{Rules: []*Rule{nil}}); err == nil {
		t.Fatal("New(nil rule) expected error, got nil")
	}
}

func TestNewUndecidedActionRuleFails(t *testing.T) {
	r := newRule(RuleConfig{Name: "no-action", Match: Criteria{Protos: []proto.Proto{proto.UDP}}})
	if _, err := New(Config{Rules: []*Rule{r}}); err == nil {
		t.Fatal("New with Undecided action rule expected error, got nil")
	}
}

func TestNewDuplicateRuleNameFails(t *testing.T) {
	rule1 := newRule(RuleConfig{Name: "dup", Action: Accept})
	rule2 := newRule(RuleConfig{Name: "dup", Action: Drop})

	if _, err := New(Config{Rules: []*Rule{rule1, rule2}}); err == nil {
		t.Fatal("New expected error for duplicate rule name, got nil")
	}
}

func TestNewAllowsRepeatedAnonymousRules(t *testing.T) {
	rule1 := newRule(RuleConfig{Action: Accept})
	rule2 := newRule(RuleConfig{Action: Drop})

	flt := mustNewFilter(t, Config{Rules: []*Rule{rule1, rule2}})
	if len(flt.rules) != 2 {
		t.Errorf("len(flt.rules) = %d; want 2", len(flt.rules))
	}
}

func TestProcessUsesAscendingRuleOrder(t *testing.T) {
	highOrderDrop := newRule(RuleConfig{
		Name:   "high-drop",
		Order:  100,
		Action: Drop,
		Match:  Criteria{Protos: []proto.Proto{proto.TCP}, DstPorts: []uint16{80}},
	})
	lowOrderAccept := newRule(RuleConfig{
		Name:   "low-accept",
		Order:  1,
		Action: Accept,
		Match:  Criteria{Protos: []proto.Proto{proto.TCP}, DstPorts: []uint16{80}},
	})

	flt := mustNewFilter(t, Config{Trace: true, Rules: []*Rule{highOrderDrop, lowOrderAccept}})

	pkt := &packet.Packet{
		Src:   netip.MustParseAddrPort("10.0.0.1:12345"),
		Dst:   netip.MustParseAddrPort("1.1.1.1:80"),
		Proto: proto.TCP,
	}
	out, act, err := flt.Process(context.Background(), pkt)
	if err != nil || act != engine.Continue || out != pkt {
		t.Fatalf("Process = (%v, %v, %v); want (pkt, Continue, nil)", out, act, err)
	}
	trace, _ := pkt.GetMeta(TraceMetaKey)
	rules := trace.([]*Rule)
	if len(rules) != 1 || rules[0].Name() != "low-accept" {
		t.Fatalf("trace = %v; want [low-accept]", rules)
	}
}

func TestEvaluateUndecidedWhenNoRuleMatches(t *testing.T) {
	flt := mustNewFilter(t, Config{
		Rules: []*Rule{newRule(RuleConfig{
			Name:   "allow-https",
			Match:  Criteria{Protos: []proto.Proto{proto.TCP}, DstPorts: []uint16{443}},
			Action: Accept,
		})},
	})

	pkt := &packet.Packet{
		Src:   netip.AddrPortFrom(netip.MustParseAddr("10.0.0.1"), 0),
		Dst:   netip.MustParseAddrPort("1.1.1.1:80"),
		Proto: proto.TCP,
	}
	verdict, trace := flt.evaluate(pkt, true)
	if verdict != Undecided {
		t.Errorf("verdict = %v; want %v", verdict, Undecided)
	}
	if len(trace) != 1 || trace[0].Name() != "allow-https" {
		t.Errorf("trace = %v; want [allow-https]", trace)
	}
}

func TestEvaluateEmptyFilterReturnsUndecided(t *testing.T) {
	flt := mustNewFilter(t, Config{})
	pkt := &packet.Packet{
		Src: netip.AddrPortFrom(netip.MustParseAddr("10.0.0.1"), 0),
		Dst: netip.AddrPortFrom(netip.MustParseAddr("1.1.1.1"), 0),
	}
	verdict, trace := flt.evaluate(pkt, true)
	if verdict != Undecided {
		t.Errorf("verdict = %v; want %v", verdict, Undecided)
	}
	if len(trace) != 0 {
		t.Errorf("len(trace) = %d; want 0", len(trace))
	}
}

func TestStatefulFilterFlowStateAndDirection(t *testing.T) {
	tbl, err := flow.NewTable(flow.TableConfig{})
	if err != nil {
		t.Fatalf("flow.NewTable: %v", err)
	}
	defer func() { _ = tbl.Close() }()

	allowEst, err := NewRule(RuleConfig{
		Name:  "allow-est-rev",
		Order: 1,
		Match: Criteria{
			States:     []flow.State{flow.StateEstablished},
			Directions: []flow.Direction{flow.DirReverse},
		},
		Action: Accept,
	})
	if err != nil {
		t.Fatalf("NewRule allowEst: %v", err)
	}
	allowNewDNS, err := NewRule(RuleConfig{
		Name:  "allow-new-dns",
		Order: 2,
		Match: Criteria{
			Protos:   []proto.Proto{proto.UDP},
			DstPorts: []uint16{53},
			States:   []flow.State{flow.StateNew},
		},
		Not: Criteria{
			Directions: []flow.Direction{flow.DirReverse},
		},
		Action: Accept,
	})
	if err != nil {
		t.Fatalf("NewRule allowNewDNS: %v", err)
	}
	flt := mustNewFilter(t, Config{
		DefaultAction: Drop,
		Rules:         []*Rule{allowEst, allowNewDNS},
	})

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

	// Untracked packet does not match stateful rules -> falls through to DefaultAction (Drop).
	untracked := &packet.Packet{
		Proto: proto.UDP,
		Src:   netip.MustParseAddrPort("10.0.0.1:50000"),
		Dst:   netip.MustParseAddrPort("10.0.0.2:53"),
	}
	if _, act, err := flt.Process(ctx, untracked); err != nil || act != engine.Drop {
		t.Fatalf("untracked action = (%v, %v); want (Drop, nil)", act, err)
	}

	// Tracked new forward DNS query matches allow-new-dns.
	fwdPkt := &packet.Packet{
		Proto:     proto.UDP,
		Src:       netip.MustParseAddrPort("10.0.0.1:50000"),
		Dst:       netip.MustParseAddrPort("10.0.0.2:53"),
		Flow:      f,
		Direction: dir,
	}
	if _, act, err := flt.Process(ctx, fwdPkt); err != nil || act != engine.Continue {
		t.Fatalf("fwd new action = (%v, %v); want (Continue, nil)", act, err)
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
	if _, act, err := flt.Process(ctx, revPkt); err != nil || act != engine.Continue {
		t.Fatalf("rev established action = (%v, %v); want (Continue, nil)", act, err)
	}
}
