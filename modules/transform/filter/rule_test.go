package filter

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"testing"

	"github.com/mazdakn/darkoob/net/flow"
	"github.com/mazdakn/darkoob/net/packet"
	"github.com/mazdakn/darkoob/net/proto"
)

func mustNew(cfg RuleConfig) *Rule {
	r, err := NewRule(cfg)
	if err != nil {
		panic(fmt.Sprintf("NewRule: %v", err))
	}
	return r
}

func makePkt(p proto.Proto, src, dst string) *packet.Packet {
	pkt := &packet.Packet{Proto: p}
	if src != "" {
		pkt.Src = netip.MustParseAddrPort(src)
	}
	if dst != "" {
		pkt.Dst = netip.MustParseAddrPort(dst)
	}
	return pkt
}

func srcAddrPkt(addr string) *packet.Packet {
	return &packet.Packet{Src: netip.AddrPortFrom(netip.MustParseAddr(addr), 0)}
}

func dstAddrPkt(addr string) *packet.Packet {
	return &packet.Packet{Dst: netip.AddrPortFrom(netip.MustParseAddr(addr), 0)}
}

func TestRuleMatchNilPacketReturnsFalse(t *testing.T) {
	r := mustNew(RuleConfig{Match: Criteria{Protos: []proto.Proto{proto.TCP}, DstPorts: []uint16{80}}, Action: Accept})
	if r.Match(nil) {
		t.Error("r.Match(nil) = true; want false")
	}

	// A nil packet must not satisfy a negated-only condition either
	// (fail closed, not fail open).
	rNegated := mustNew(RuleConfig{Not: Criteria{Protos: []proto.Proto{proto.TCP}}})
	if rNegated.Match(nil) {
		t.Error("rNegated.Match(nil) = true; want false")
	}
}

func TestEmptyRule(t *testing.T) {
	rule := mustNew(RuleConfig{})
	pkts := []*packet.Packet{
		makePkt(proto.UDP, "10.10.10.1:55555", "1.1.1.1:53"),
		makePkt(proto.Proto(8), "172.16.0.1:50000", "2.2.2.2:9999"),
		makePkt(proto.TCP, "[dead:beef::1]:44444", "[cafe::1]:80"),
		makePkt(proto.Proto(64), "[dead:cafe::1]:30000", "[ffff::1]:8080"),
	}
	for _, pkt := range pkts {
		t.Run(pkt.String(), func(t *testing.T) {
			if !rule.Match(pkt) {
				t.Errorf("rule.Match(%s) = false; want true", pkt)
			}
		})
	}
}

func TestRuleIPFamilyMismatch(t *testing.T) {
	pktV6 := makePkt(proto.TCP, "[dead:beef::1]:44444", "[cafe::1]:80")

	ipv4Rules := []*Rule{
		mustNew(RuleConfig{Match: Criteria{SrcNets: []string{"10.10.10.0/24"}}}),
		mustNew(RuleConfig{Match: Criteria{DstNets: []string{"1.1.1.1/32"}}}),
		mustNew(RuleConfig{Match: Criteria{SrcNets: []string{"10.10.10.0/24"}, DstNets: []string{"1.1.1.1/32"}}}),
		mustNew(RuleConfig{Match: Criteria{Protos: []proto.Proto{proto.UDP}, SrcNets: []string{"10.10.10.0/24"}, DstNets: []string{"1.1.1.1/32"}}}),
	}
	for i, r := range ipv4Rules {
		t.Run(fmt.Sprintf("IPv4 rule %d should not match IPv6 packet", i), func(t *testing.T) {
			if r.Match(pktV6) {
				t.Errorf("IPv4 rule %d matched IPv6 packet", i)
			}
		})
	}

	pktV4 := makePkt(proto.UDP, "10.10.10.1:55555", "1.1.1.1:53")

	ipv6Rules := []*Rule{
		mustNew(RuleConfig{Match: Criteria{SrcNets: []string{"dead:beef::/64"}}}),
		mustNew(RuleConfig{Match: Criteria{DstNets: []string{"cafe::/112"}}}),
		mustNew(RuleConfig{Match: Criteria{SrcNets: []string{"dead:beef::/64"}, DstNets: []string{"cafe::/112"}}}),
		mustNew(RuleConfig{Match: Criteria{Protos: []proto.Proto{proto.TCP}, SrcNets: []string{"dead:beef::/64"}, DstNets: []string{"cafe::/112"}}}),
	}
	for i, r := range ipv6Rules {
		t.Run(fmt.Sprintf("IPv6 rule %d should not match IPv4 packet", i), func(t *testing.T) {
			if r.Match(pktV4) {
				t.Errorf("IPv6 rule %d matched IPv4 packet", i)
			}
		})
	}
}

func TestRuleMatch(t *testing.T) {
	pktShouldMatch := makePkt(proto.UDP, "10.10.10.1:55555", "1.1.1.1:53")
	pktShouldNotMatch := makePkt(proto.Proto(8), "172.16.0.1:50000", "2.2.2.2:9999")
	for i, r := range makeCommonRules("10.10.10.0/24", "1.1.1.1/32", proto.UDP, 55555, 53) {
		t.Run(fmt.Sprintf("rule %d should match", i), func(t *testing.T) {
			if !r.Match(pktShouldMatch) {
				t.Errorf("rule %d should match, but returned false", i)
			}
		})
		t.Run(fmt.Sprintf("rule %d should not match", i), func(t *testing.T) {
			if r.Match(pktShouldNotMatch) {
				t.Errorf("rule %d should not match, but returned true", i)
			}
		})
	}
}

func TestRuleMatchV6(t *testing.T) {
	pktShouldMatch := makePkt(proto.TCP, "[dead:beef::1]:44444", "[cafe::1]:80")
	pktShouldNotMatch := makePkt(proto.Proto(64), "[dead:cafe::1]:30000", "[ffff::1]:8080")
	for i, r := range makeCommonRules("dead:beef::/64", "cafe::/112", proto.TCP, 44444, 80) {
		t.Run(fmt.Sprintf("rule %d should match", i), func(t *testing.T) {
			if !r.Match(pktShouldMatch) {
				t.Errorf("rule %d should match, but returned false", i)
			}
		})
		t.Run(fmt.Sprintf("rule %d should not match", i), func(t *testing.T) {
			if r.Match(pktShouldNotMatch) {
				t.Errorf("rule %d should not match, but returned true", i)
			}
		})
	}
}

func TestRulePayloadMatch(t *testing.T) {
	r := mustNew(RuleConfig{Payload: `GET /admin`})

	pktMatch := &packet.Packet{Payload: []byte("GET /admin HTTP/1.1")}
	pktNoMatch := &packet.Packet{Payload: []byte("GET /public HTTP/1.1")}

	if !r.Match(pktMatch) {
		t.Error("r.Match(pktMatch) = false; want true")
	}
	if r.Match(pktNoMatch) {
		t.Error("r.Match(pktNoMatch) = true; want false")
	}
}

func TestNewReturnsErrorOnInvalidPayloadPattern(t *testing.T) {
	if _, err := NewRule(RuleConfig{Payload: `[`}); err == nil {
		t.Fatal("NewRule(Payload: [) expected error, got nil")
	}
}

func TestActionString(t *testing.T) {
	tests := []struct {
		action   Action
		expected string
	}{
		{Undecided, "Undecided"},
		{Accept, "Accept"},
		{Drop, "Drop"},
		{Action(999), "Undefined(999)"},
	}

	for _, tt := range tests {
		t.Run(tt.expected, func(t *testing.T) {
			if got := tt.action.String(); got != tt.expected {
				t.Errorf("action.String() = %q; want %q", got, tt.expected)
			}
		})
	}
}

func TestActionValidate(t *testing.T) {
	tests := []struct {
		name      string
		action    Action
		shouldErr bool
	}{
		{"Undecided is invalid as rule action", Undecided, true},
		{"Accept is valid", Accept, false},
		{"Drop is valid", Drop, false},
		{"Undefined action is invalid", Action(999), true},
		{"Another undefined action is invalid", Action(-1), true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.action.Validate()
			if tt.shouldErr {
				if err == nil {
					t.Errorf("action.Validate() expected error, got nil")
				}
			} else {
				if err != nil {
					t.Errorf("action.Validate() unexpected error: %v", err)
				}
			}
		})
	}
}

func TestNewReturnsErrorOnInvalidCIDR(t *testing.T) {
	tests := []string{
		"invalid-cidr",
		"256.256.256.256/32",
		"not-an-ip/24",
	}

	for _, cidr := range tests {
		t.Run(fmt.Sprintf("should error on %s (src)", cidr), func(t *testing.T) {
			if _, err := NewRule(RuleConfig{Match: Criteria{SrcNets: []string{cidr}}}); err == nil {
				t.Errorf("NewRule(SrcNets: %q) expected error, got nil", cidr)
			}
		})
		t.Run(fmt.Sprintf("should error on %s (dst)", cidr), func(t *testing.T) {
			if _, err := NewRule(RuleConfig{Match: Criteria{DstNets: []string{cidr}}}); err == nil {
				t.Errorf("NewRule(DstNets: %q) expected error, got nil", cidr)
			}
		})
	}
}

func TestNewRuleSupportsSingleIPAddress(t *testing.T) {
	r, err := NewRule(RuleConfig{Match: Criteria{SrcNets: []string{"10.10.10.1"}}, Action: Accept})
	if err != nil {
		t.Fatalf("NewRule unexpected error: %v", err)
	}

	if !r.Match(srcAddrPkt("10.10.10.1")) {
		t.Error("r.Match(pktMatch) = false; want true")
	}
	if r.Match(srcAddrPkt("10.10.10.2")) {
		t.Error("r.Match(pktNoMatch) = true; want false")
	}
}

func makeCommonRules(srcNet, dstNet string, p proto.Proto, srcPort, dstPort uint16) []*Rule {
	return []*Rule{
		mustNew(RuleConfig{Match: Criteria{Protos: []proto.Proto{p}}}),
		mustNew(RuleConfig{Match: Criteria{SrcPorts: []uint16{srcPort}}}),
		mustNew(RuleConfig{Match: Criteria{DstPorts: []uint16{dstPort}}}),
		mustNew(RuleConfig{Match: Criteria{SrcNets: []string{srcNet}}}),
		mustNew(RuleConfig{Match: Criteria{DstNets: []string{dstNet}}}),

		mustNew(RuleConfig{Match: Criteria{Protos: []proto.Proto{p}, SrcPorts: []uint16{srcPort}}}),
		mustNew(RuleConfig{Match: Criteria{Protos: []proto.Proto{p}, DstPorts: []uint16{dstPort}}}),
		mustNew(RuleConfig{Match: Criteria{Protos: []proto.Proto{p}, SrcNets: []string{srcNet}}}),
		mustNew(RuleConfig{Match: Criteria{Protos: []proto.Proto{p}, DstNets: []string{dstNet}}}),

		mustNew(RuleConfig{Match: Criteria{SrcPorts: []uint16{srcPort}, DstPorts: []uint16{dstPort}}}),
		mustNew(RuleConfig{Match: Criteria{SrcPorts: []uint16{srcPort}, SrcNets: []string{srcNet}}}),
		mustNew(RuleConfig{Match: Criteria{SrcPorts: []uint16{srcPort}, DstNets: []string{dstNet}}}),

		mustNew(RuleConfig{Match: Criteria{DstPorts: []uint16{dstPort}, SrcNets: []string{srcNet}}}),
		mustNew(RuleConfig{Match: Criteria{DstPorts: []uint16{dstPort}, DstNets: []string{dstNet}}}),

		mustNew(RuleConfig{Match: Criteria{SrcNets: []string{srcNet}, DstNets: []string{dstNet}}}),

		mustNew(RuleConfig{Match: Criteria{Protos: []proto.Proto{p}, DstPorts: []uint16{dstPort}, DstNets: []string{dstNet}}}),
		mustNew(RuleConfig{Match: Criteria{SrcPorts: []uint16{srcPort}, DstPorts: []uint16{dstPort}, SrcNets: []string{srcNet}}}),
		mustNew(RuleConfig{Match: Criteria{DstPorts: []uint16{dstPort}, SrcNets: []string{srcNet}, DstNets: []string{dstNet}}}),

		mustNew(RuleConfig{Match: Criteria{Protos: []proto.Proto{p}, SrcPorts: []uint16{srcPort}, DstPorts: []uint16{dstPort}, DstNets: []string{dstNet}}}),
		mustNew(RuleConfig{Match: Criteria{Protos: []proto.Proto{p}, DstPorts: []uint16{dstPort}, SrcNets: []string{srcNet}, DstNets: []string{dstNet}}}),

		mustNew(RuleConfig{Match: Criteria{Protos: []proto.Proto{p}, SrcPorts: []uint16{srcPort}, DstPorts: []uint16{dstPort}, SrcNets: []string{srcNet}, DstNets: []string{dstNet}}}),
	}
}

func TestParseAction(t *testing.T) {
	tests := []struct {
		input     string
		expected  Action
		shouldErr bool
	}{
		{"accept", Accept, false},
		{"Accept", Accept, false},
		{"ACCEPT", Accept, false},
		{"drop", Drop, false},
		{"Drop", Drop, false},
		{"DROP", Drop, false},
		{"pass", Undecided, true},
		{"jump", Undecided, true},
		{"return", Undecided, true},
		{"invalid", Undecided, true},
		{"", Undecided, true},
		{"deny", Undecided, true},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			action, err := ParseAction(tt.input)
			if tt.shouldErr {
				if err == nil {
					t.Errorf("ParseAction(%q) expected error, got nil", tt.input)
				}
				if action != Undecided {
					t.Errorf("ParseAction(%q) = %v; want %v", tt.input, action, Undecided)
				}
			} else {
				if err != nil {
					t.Errorf("ParseAction(%q) unexpected error: %v", tt.input, err)
				}
				if action != tt.expected {
					t.Errorf("ParseAction(%q) = %v; want %v", tt.input, action, tt.expected)
				}
			}
		})
	}
}

func TestRulePacketCounter(t *testing.T) {
	rule := mustNew(RuleConfig{Match: Criteria{Protos: []proto.Proto{proto.UDP}, DstPorts: []uint16{53}}})
	pktMatch := makePkt(proto.UDP, "10.10.10.1:55555", "1.1.1.1:53")
	pktNoMatch := makePkt(proto.TCP, "10.10.10.1:55555", "1.1.1.1:80")

	if got := rule.PacketCount(); got != 0 {
		t.Errorf("rule.PacketCount() = %d; want 0", got)
	}
	if !rule.Match(pktMatch) {
		t.Error("expected match")
	}
	if got := rule.PacketCount(); got != 1 {
		t.Errorf("rule.PacketCount() = %d; want 1", got)
	}
	if !rule.Match(pktMatch) {
		t.Error("expected match")
	}
	if got := rule.PacketCount(); got != 2 {
		t.Errorf("rule.PacketCount() = %d; want 2", got)
	}
	if rule.Match(pktNoMatch) {
		t.Error("expected no match")
	}
	if got := rule.PacketCount(); got != 2 {
		t.Errorf("rule.PacketCount() = %d; want 2", got)
	}
}

func TestRulePacketCounterConcurrency(t *testing.T) {
	rule := mustNew(RuleConfig{Match: Criteria{Protos: []proto.Proto{proto.UDP}, DstPorts: []uint16{53}}})
	pktMatch := makePkt(proto.UDP, "10.10.10.1:55555", "1.1.1.1:53")

	const numGoroutines = 100
	const matchesPerGoroutine = 100
	expectedCount := uint64(numGoroutines * matchesPerGoroutine)

	var wg sync.WaitGroup
	for range numGoroutines {
		wg.Go(func() {
			for range matchesPerGoroutine {
				rule.Match(pktMatch)
			}
		})
	}
	wg.Wait()

	if got := rule.PacketCount(); got != expectedCount {
		t.Errorf("rule.PacketCount() = %d; want %d", got, expectedCount)
	}
}

func TestRuleByteCounter(t *testing.T) {
	rule := mustNew(RuleConfig{Match: Criteria{Protos: []proto.Proto{proto.UDP}, DstPorts: []uint16{53}}})
	pktMatch := makePkt(proto.UDP, "10.10.10.1:55555", "1.1.1.1:53")
	pktMatch.Payload = []byte("hi")
	pktMatch.Size = 74

	pktNoMatch := makePkt(proto.TCP, "10.10.10.1:55555", "1.1.1.1:80")
	pktNoMatch.Payload = []byte("nope")
	pktNoMatch.Size = 100

	if got := rule.ByteCount(); got != 0 {
		t.Errorf("rule.ByteCount() = %d; want 0", got)
	}
	if !rule.Match(pktMatch) {
		t.Error("expected match")
	}
	if got := rule.ByteCount(); got != 74 {
		t.Errorf("rule.ByteCount() = %d; want 74", got)
	}
	if !rule.Match(pktMatch) {
		t.Error("expected match")
	}
	if got := rule.ByteCount(); got != 148 {
		t.Errorf("rule.ByteCount() = %d; want 148", got)
	}
	if rule.Match(pktNoMatch) {
		t.Error("expected no match")
	}
	if got := rule.ByteCount(); got != 148 {
		t.Errorf("rule.ByteCount() = %d; want 148", got)
	}

	// Packets with unset Size fall back to len(Payload).
	pktNoSize := makePkt(proto.UDP, "10.10.10.1:55555", "1.1.1.1:53")
	pktNoSize.Payload = []byte("hello")
	if !rule.Match(pktNoSize) {
		t.Error("expected match for pktNoSize")
	}
	if got := rule.ByteCount(); got != 153 {
		t.Errorf("rule.ByteCount() = %d; want 153", got)
	}

	// Matches evaluates without incrementing packet/byte counters.
	if rule.Matches(nil) {
		t.Error("Matches(nil) should be false")
	}
	if !rule.Matches(pktMatch) {
		t.Error("expected Matches(pktMatch) to succeed")
	}
	if rule.PacketCount() != 3 || rule.ByteCount() != 153 {
		t.Errorf("Matches mutated counters: pkts=%d bytes=%d; want 3, 153", rule.PacketCount(), rule.ByteCount())
	}
}

func TestRuleAccessors(t *testing.T) {
	ruleNoName := mustNew(RuleConfig{Action: Accept, Match: Criteria{Protos: []proto.Proto{proto.TCP}, DstPorts: []uint16{80}}})
	if ruleNoName.Name() != "" || ruleNoName.order != 0 || ruleNoName.action != Accept {
		t.Errorf("got (%q, %d, %v); want (\"\", 0, Accept)", ruleNoName.Name(), ruleNoName.order, ruleNoName.action)
	}

	ruleWithName := mustNew(RuleConfig{Action: Drop, Order: 42, Match: Criteria{Protos: []proto.Proto{proto.TCP}, DstPorts: []uint16{80}}, Name: "block-http"})
	if ruleWithName.Name() != "block-http" || ruleWithName.order != 42 || ruleWithName.action != Drop {
		t.Errorf("got (%q, %d, %v); want (block-http, 42, Drop)", ruleWithName.Name(), ruleWithName.order, ruleWithName.action)
	}
}

func TestNegatedRuleMatch(t *testing.T) {
	pkt := makePkt(proto.UDP, "10.10.10.1:55555", "1.1.1.1:53")

	if mustNew(RuleConfig{Not: Criteria{Protos: []proto.Proto{proto.UDP}}}).Match(pkt) {
		t.Error("Not.Protos(UDP) matched UDP")
	}
	if !mustNew(RuleConfig{Not: Criteria{Protos: []proto.Proto{proto.TCP}}}).Match(pkt) {
		t.Error("Not.Protos(TCP) did not match UDP")
	}
	if mustNew(RuleConfig{Not: Criteria{SrcPorts: []uint16{55555}}}).Match(pkt) {
		t.Error("Not.SrcPorts(55555) matched 55555")
	}
	if !mustNew(RuleConfig{Not: Criteria{SrcPorts: []uint16{12345}}}).Match(pkt) {
		t.Error("Not.SrcPorts(12345) did not match 55555")
	}
	if mustNew(RuleConfig{Not: Criteria{DstPorts: []uint16{53}}}).Match(pkt) {
		t.Error("Not.DstPorts(53) matched 53")
	}
	if !mustNew(RuleConfig{Not: Criteria{DstPorts: []uint16{80}}}).Match(pkt) {
		t.Error("Not.DstPorts(80) did not match 53")
	}
	if mustNew(RuleConfig{Not: Criteria{SrcNets: []string{"10.10.10.0/24"}}}).Match(pkt) {
		t.Error("Not.SrcNets matched 10.10.10.1")
	}
	if !mustNew(RuleConfig{Not: Criteria{SrcNets: []string{"192.168.0.0/16"}}}).Match(pkt) {
		t.Error("Not.SrcNets(192.168) did not match 10.10.10.1")
	}
	if mustNew(RuleConfig{Not: Criteria{DstNets: []string{"1.1.1.1/32"}}}).Match(pkt) {
		t.Error("Not.DstNets matched 1.1.1.1")
	}
	if !mustNew(RuleConfig{Not: Criteria{DstNets: []string{"2.2.2.2/32"}}}).Match(pkt) {
		t.Error("Not.DstNets(2.2.2.2) did not match 1.1.1.1")
	}
}

func TestNegatedRuleConfig(t *testing.T) {
	rule := mustNew(RuleConfig{
		Action: Accept,
		Not: Criteria{
			Protos:   []proto.Proto{proto.TCP},
			SrcPorts: []uint16{80},
			DstPorts: []uint16{443},
			SrcNets:  []string{"10.0.0.0/8"},
			DstNets:  []string{"192.168.0.0/16"},
		},
	})
	if rule.neg.protos == nil || rule.neg.src == nil || rule.neg.src.ports == nil || rule.neg.src.ips == nil ||
		rule.neg.dst == nil || rule.neg.dst.ports == nil || rule.neg.dst.ips == nil {
		t.Error("expected negated filter sets to be populated")
	}
	if rule.pos.protos != nil || rule.pos.src != nil || rule.pos.dst != nil {
		t.Error("expected no positive filters when only negated criteria specified")
	}

	ruleCombined := mustNew(RuleConfig{
		Action: Accept,
		Match: Criteria{
			Protos:   []proto.Proto{proto.UDP},
			SrcPorts: []uint16{12345},
			DstPorts: []uint16{53},
			SrcNets:  []string{"10.0.0.0/8"},
			DstNets:  []string{"1.1.1.0/24"},
		},
		Not: Criteria{
			Protos:   []proto.Proto{proto.TCP},
			SrcPorts: []uint16{80},
			DstPorts: []uint16{443},
			SrcNets:  []string{"10.10.0.0/16"},
			DstNets:  []string{"1.1.1.100/32"},
		},
	})
	if ruleCombined.pos.protos == nil || ruleCombined.neg.protos == nil ||
		ruleCombined.pos.src == nil || ruleCombined.pos.src.ports == nil || ruleCombined.pos.src.ips == nil ||
		ruleCombined.neg.src == nil || ruleCombined.neg.src.ports == nil || ruleCombined.neg.src.ips == nil ||
		ruleCombined.pos.dst == nil || ruleCombined.pos.dst.ports == nil || ruleCombined.pos.dst.ips == nil ||
		ruleCombined.neg.dst == nil || ruleCombined.neg.dst.ports == nil || ruleCombined.neg.dst.ips == nil {
		t.Error("expected both positive and negated filters to be populated")
	}
}

func TestCombinedPositiveAndNegativeRuleMatch(t *testing.T) {
	rule := mustNew(RuleConfig{
		Match: Criteria{SrcNets: []string{"10.0.0.0/8"}},
		Not:   Criteria{SrcNets: []string{"10.10.0.0/16"}},
	})

	if !rule.Match(srcAddrPkt("10.1.2.3")) {
		t.Error("rule.Match(10.1.2.3) = false; want true")
	}
	if rule.Match(srcAddrPkt("10.10.0.5")) {
		t.Error("rule.Match(10.10.0.5) = true; want false")
	}
	if rule.Match(srcAddrPkt("172.16.0.1")) {
		t.Error("rule.Match(172.16.0.1) = true; want false")
	}

	ruleProto := mustNew(RuleConfig{
		Match: Criteria{Protos: []proto.Proto{proto.UDP}},
		Not:   Criteria{Protos: []proto.Proto{proto.TCP}},
	})
	if !ruleProto.Match(&packet.Packet{Proto: proto.UDP}) {
		t.Error("ruleProto.Match(UDP) = false; want true")
	}
	if ruleProto.Match(&packet.Packet{Proto: proto.TCP}) {
		t.Error("ruleProto.Match(TCP) = true; want false")
	}
	if ruleProto.Match(&packet.Packet{Proto: proto.ICMP}) {
		t.Error("ruleProto.Match(ICMP) = true; want false")
	}
}

func TestPortZeroRejectsUnsetEndpoint(t *testing.T) {
	rSrc := mustNew(RuleConfig{Match: Criteria{SrcPorts: []uint16{0}}})
	rDst := mustNew(RuleConfig{Match: Criteria{DstPorts: []uint16{0}}})

	pktUnset := &packet.Packet{}
	if rSrc.Match(pktUnset) {
		t.Error("SrcPorts{0} matched packet with unset Src")
	}
	if rDst.Match(pktUnset) {
		t.Error("DstPorts{0} matched packet with unset Dst")
	}

	pktExplicitZero := makePkt(0, "10.0.0.1:0", "10.0.0.2:0")
	if !rSrc.Match(pktExplicitZero) {
		t.Error("SrcPorts{0} did not match packet with explicit 10.0.0.1:0")
	}
	if !rDst.Match(pktExplicitZero) {
		t.Error("DstPorts{0} did not match packet with explicit 10.0.0.2:0")
	}
}

func TestSrcAndDstAddrPortRuleMatch(t *testing.T) {
	r := mustNew(RuleConfig{
		Match: Criteria{
			SrcAddrPorts: []string{"10.1.2.3:1234"},
			DstAddrPorts: []string{"1.1.1.1:443"},
		},
		Not: Criteria{
			SrcAddrPorts: []string{"10.1.2.3:9999"},
			DstAddrPorts: []string{"1.1.1.1:80"},
		},
	})

	if !r.Match(makePkt(0, "10.1.2.3:1234", "1.1.1.1:443")) {
		t.Error("r.Match(pktMatch) = false; want true")
	}
	if r.Match(makePkt(0, "10.1.2.3:1234", "1.1.1.1:80")) {
		t.Error("r.Match(pktNoMatch) = true; want false")
	}

	if _, err := NewRule(RuleConfig{Match: Criteria{SrcAddrPorts: []string{"invalid"}}}); err == nil {
		t.Error("SrcAddrPorts(invalid) expected error, got nil")
	}
	if _, err := NewRule(RuleConfig{Match: Criteria{DstAddrPorts: []string{"invalid"}}}); err == nil {
		t.Error("DstAddrPorts(invalid) expected error, got nil")
	}
}

func TestIngressIfaceMatch(t *testing.T) {
	pktEth0 := &packet.Packet{Src: netip.AddrPortFrom(netip.MustParseAddr("10.0.0.1"), 0), IngressIface: "eth0"}
	pktEth1 := &packet.Packet{Src: netip.AddrPortFrom(netip.MustParseAddr("10.0.0.2"), 0), IngressIface: "eth1"}
	pktNoIface := srcAddrPkt("10.0.0.3")

	r := mustNew(RuleConfig{Match: Criteria{SrcIfaces: []string{"eth0"}}})
	if !r.Match(pktEth0) || r.Match(pktEth1) || r.Match(pktNoIface) {
		t.Error("SrcIfaces(eth0) mismatch")
	}

	rMulti := mustNew(RuleConfig{Match: Criteria{SrcIfaces: []string{"eth0", "eth1"}}})
	if !rMulti.Match(pktEth0) || !rMulti.Match(pktEth1) || rMulti.Match(pktNoIface) {
		t.Error("SrcIfaces(eth0, eth1) mismatch")
	}

	rAny := mustNew(RuleConfig{})
	if !rAny.Match(pktEth0) || !rAny.Match(pktNoIface) {
		t.Error("empty rule should match all ifaces")
	}
}

func TestNotIngressIfaceMatch(t *testing.T) {
	pktEth0 := &packet.Packet{Src: netip.AddrPortFrom(netip.MustParseAddr("10.0.0.1"), 0), IngressIface: "eth0"}
	pktEth1 := &packet.Packet{Src: netip.AddrPortFrom(netip.MustParseAddr("10.0.0.2"), 0), IngressIface: "eth1"}
	pktNoIface := srcAddrPkt("10.0.0.3")

	r := mustNew(RuleConfig{Not: Criteria{SrcIfaces: []string{"eth0"}}})
	if r.Match(pktEth0) || !r.Match(pktEth1) || !r.Match(pktNoIface) {
		t.Error("Not.SrcIfaces(eth0) mismatch")
	}

	pktEth2 := &packet.Packet{Src: netip.AddrPortFrom(netip.MustParseAddr("10.0.0.3"), 0), IngressIface: "eth2"}
	rComb := mustNew(RuleConfig{
		Match: Criteria{SrcIfaces: []string{"eth0", "eth1"}},
		Not:   Criteria{SrcIfaces: []string{"eth1"}},
	})
	if !rComb.Match(pktEth0) || rComb.Match(pktEth1) || rComb.Match(pktEth2) {
		t.Error("SrcIfaces + Not.SrcIfaces mismatch")
	}
}

func TestEgressIfaceMatch(t *testing.T) {
	pktEth0 := &packet.Packet{Dst: netip.AddrPortFrom(netip.MustParseAddr("10.0.0.1"), 0), EgressIface: "eth0"}
	pktEth1 := &packet.Packet{Dst: netip.AddrPortFrom(netip.MustParseAddr("10.0.0.2"), 0), EgressIface: "eth1"}
	pktNoIface := dstAddrPkt("10.0.0.3")

	r := mustNew(RuleConfig{Match: Criteria{DstIfaces: []string{"eth0"}}})
	if !r.Match(pktEth0) || r.Match(pktEth1) || r.Match(pktNoIface) {
		t.Error("DstIfaces(eth0) mismatch")
	}

	rMulti := mustNew(RuleConfig{Match: Criteria{DstIfaces: []string{"eth0", "eth1"}}})
	if !rMulti.Match(pktEth0) || !rMulti.Match(pktEth1) || rMulti.Match(pktNoIface) {
		t.Error("DstIfaces(eth0, eth1) mismatch")
	}

	rAny := mustNew(RuleConfig{})
	if !rAny.Match(pktEth0) || !rAny.Match(pktNoIface) {
		t.Error("empty rule should match all egress ifaces")
	}
}

func TestNotEgressIfaceMatch(t *testing.T) {
	pktEth0 := &packet.Packet{Dst: netip.AddrPortFrom(netip.MustParseAddr("10.0.0.1"), 0), EgressIface: "eth0"}
	pktEth1 := &packet.Packet{Dst: netip.AddrPortFrom(netip.MustParseAddr("10.0.0.2"), 0), EgressIface: "eth1"}
	pktNoIface := dstAddrPkt("10.0.0.3")

	r := mustNew(RuleConfig{Not: Criteria{DstIfaces: []string{"eth0"}}})
	if r.Match(pktEth0) || !r.Match(pktEth1) || !r.Match(pktNoIface) {
		t.Error("Not.DstIfaces(eth0) mismatch")
	}

	pktEth2 := &packet.Packet{Dst: netip.AddrPortFrom(netip.MustParseAddr("10.0.0.3"), 0), EgressIface: "eth2"}
	rComb := mustNew(RuleConfig{
		Match: Criteria{DstIfaces: []string{"eth0", "eth1"}},
		Not:   Criteria{DstIfaces: []string{"eth1"}},
	})
	if !rComb.Match(pktEth0) || rComb.Match(pktEth1) || rComb.Match(pktEth2) {
		t.Error("DstIfaces + Not.DstIfaces mismatch")
	}
}

func BenchmarkRuleMatchInline(b *testing.B) {
	r := mustNew(RuleConfig{
		Match: Criteria{
			Protos:   []proto.Proto{proto.TCP},
			SrcNets:  []string{"10.0.0.0/8"},
			DstPorts: []uint16{80, 443},
		},
		Not: Criteria{
			SrcPorts: []uint16{22},
		},
	})
	pkt := makePkt(proto.TCP, "10.1.2.3:54321", "1.1.1.1:443")

	b.ReportAllocs()
	for b.Loop() {
		_ = r.Match(pkt)
	}
}

func TestMetaAndFlowMetaMatch(t *testing.T) {
	if _, err := NewRule(RuleConfig{Match: Criteria{Meta: map[string]any{"": "v"}}}); err == nil {
		t.Fatal("expected error for empty Meta key")
	}
	if _, err := NewRule(RuleConfig{Match: Criteria{FlowMeta: map[string]any{"": "v"}}}); err == nil {
		t.Fatal("expected error for empty FlowMeta key")
	}

	// Rule clones input Meta map values so later caller mutation cannot affect it.
	rawTag := []byte("sig")
	rMeta := mustNew(RuleConfig{
		Match: Criteria{
			Meta: map[string]any{
				"env":   "prod",
				"score": int64(10),
				"flag":  true,
				"sig":   rawTag,
			},
		},
		Not: Criteria{
			Meta: map[string]any{
				"blocked": true,
			},
		},
	})
	rawTag[0] = 'X'

	pktOK := &packet.Packet{
		Meta: map[string]any{
			"env":   "prod",
			"score": 10, // int matches int64
			"flag":  true,
			"sig":   []byte("sig"),
		},
	}
	if !rMeta.Match(pktOK) {
		t.Fatal("expected pktOK to match Meta rule")
	}

	pktBlocked := pktOK.Clone()
	pktBlocked.SetMeta("blocked", true)
	if rMeta.Match(pktBlocked) {
		t.Fatal("expected pktBlocked to be rejected by Not.Meta")
	}

	pktMissing := &packet.Packet{Meta: map[string]any{"env": "prod"}}
	if rMeta.Match(pktMissing) {
		t.Fatal("expected pktMissing to fail Meta rule")
	}

	// FlowMeta / Not.FlowMeta tests.
	tbl, err := flow.NewTable(flow.TableConfig{})
	if err != nil {
		t.Fatalf("NewTable: %v", err)
	}
	defer func() { _ = tbl.Close() }()

	tup := flow.Tuple{
		Proto: proto.UDP,
		Src:   netip.MustParseAddrPort("10.0.0.1:1000"),
		Dst:   netip.MustParseAddrPort("10.0.0.2:53"),
	}
	f, dir, _, err := tbl.Track(context.Background(), tup, 16, nil)
	if err != nil {
		t.Fatalf("Track: %v", err)
	}
	f.SetMeta("tier", "vip")
	f.SetMeta("priority", uint32(1))

	rFlow := mustNew(RuleConfig{
		Match: Criteria{FlowMeta: map[string]any{"tier": "vip", "priority": 1}},
		Not:   Criteria{FlowMeta: map[string]any{"suspect": true}},
	})

	untracked := makePkt(proto.UDP, "10.0.0.1:1000", "10.0.0.2:53")
	if rFlow.Match(untracked) {
		t.Fatal("expected untracked packet to fail FlowMeta rule")
	}
	rNotFlowOnly := mustNew(RuleConfig{Not: Criteria{FlowMeta: map[string]any{"suspect": true}}})
	if !rNotFlowOnly.Match(untracked) {
		t.Fatal("expected untracked packet to satisfy Not.FlowMeta-only rule")
	}

	tracked := makePkt(proto.UDP, "10.0.0.1:1000", "10.0.0.2:53")
	tracked.Flow = f
	tracked.Direction = dir
	if !rFlow.Match(tracked) {
		t.Fatal("expected tracked VIP packet to match FlowMeta rule")
	}

	f.SetMeta("suspect", true)
	if rFlow.Match(tracked) {
		t.Fatal("expected suspect flow to be rejected by Not.FlowMeta")
	}
}

func TestRuleMatchDecodedHeaders(t *testing.T) {
	// TCP flags: SYN-only (syn and not ack), XMAS, NULL scan, OR list, nil TCP.
	synOnly := mustNew(RuleConfig{
		Match: Criteria{
			Protos:   []proto.Proto{proto.TCP},
			TCPFlags: []packet.TCPFlags{packet.TCPFlagSYN},
		},
		Not: Criteria{
			TCPFlags: []packet.TCPFlags{packet.TCPFlagACK},
		},
	})
	nullScan := mustNew(RuleConfig{
		Match: Criteria{
			Protos:   []proto.Proto{proto.TCP},
			TCPFlags: []packet.TCPFlags{0},
		},
	})
	finOrRst := mustNew(RuleConfig{
		Match: Criteria{
			TCPFlags: []packet.TCPFlags{packet.TCPFlagFIN, packet.TCPFlagRST},
		},
	})
	notSyn := mustNew(RuleConfig{
		Not: Criteria{
			TCPFlags: []packet.TCPFlags{packet.TCPFlagSYN},
		},
	})

	tcpSyn := makePkt(proto.TCP, "10.0.0.1:1234", "10.0.0.2:443")
	tcpSyn.TCP = &packet.TCPHeader{Flags: packet.TCPFlagSYN}
	tcpSynAck := makePkt(proto.TCP, "10.0.0.2:443", "10.0.0.1:1234")
	tcpSynAck.TCP = &packet.TCPHeader{Flags: packet.TCPFlagSYN | packet.TCPFlagACK}
	tcpNull := makePkt(proto.TCP, "10.0.0.1:1234", "10.0.0.2:443")
	tcpNull.TCP = &packet.TCPHeader{Flags: 0}
	tcpRst := makePkt(proto.TCP, "10.0.0.1:1234", "10.0.0.2:443")
	tcpRst.TCP = &packet.TCPHeader{Flags: packet.TCPFlagRST}
	tcpSocket := makePkt(proto.TCP, "10.0.0.1:1234", "10.0.0.2:443") // TCP == nil

	if !synOnly.Match(tcpSyn) || synOnly.Match(tcpSynAck) || synOnly.Match(tcpSocket) {
		t.Fatal("synOnly match mismatch")
	}
	if !nullScan.Match(tcpNull) || nullScan.Match(tcpSyn) || nullScan.Match(tcpSocket) {
		t.Fatal("nullScan match mismatch")
	}
	if !finOrRst.Match(tcpRst) || finOrRst.Match(tcpSyn) {
		t.Fatal("finOrRst match mismatch")
	}
	if notSyn.Match(tcpSyn) || !notSyn.Match(tcpRst) || !notSyn.Match(tcpSocket) {
		t.Fatal("notSyn match mismatch")
	}

	// IP flags & IPFragment.
	isFrag := true
	notFrag := false
	rFrag := mustNew(RuleConfig{IPFragment: &isFrag})
	rNotFrag := mustNew(RuleConfig{IPFragment: &notFrag})
	rEvil := mustNew(RuleConfig{Match: Criteria{IPFlags: []packet.IPFlags{packet.IPFlagEvil}}})
	rNoDF := mustNew(RuleConfig{Not: Criteria{IPFlags: []packet.IPFlags{packet.IPFlagDF}}})

	pDF := makePkt(proto.UDP, "10.0.0.1:1000", "10.0.0.2:53")
	pDF.IP = &packet.IPHeader{Version: 4, Flags: packet.IPFlagDF}
	pFrag := makePkt(proto.UDP, "10.0.0.1:1000", "10.0.0.2:53")
	pFrag.IP = &packet.IPHeader{Version: 4, FragOffset: 10, Flags: packet.IPFlagEvil}
	pNoIP := makePkt(proto.UDP, "10.0.0.1:1000", "10.0.0.2:53")

	if !rFrag.Match(pFrag) || rFrag.Match(pDF) || rFrag.Match(pNoIP) {
		t.Fatal("rFrag match mismatch")
	}
	if rNotFrag.Match(pFrag) || !rNotFrag.Match(pDF) || !rNotFrag.Match(pNoIP) {
		t.Fatal("rNotFrag match mismatch")
	}
	if !rEvil.Match(pFrag) || rEvil.Match(pDF) || rEvil.Match(pNoIP) {
		t.Fatal("rEvil match mismatch")
	}
	if rNoDF.Match(pDF) || !rNoDF.Match(pFrag) || !rNoDF.Match(pNoIP) {
		t.Fatal("rNoDF match mismatch")
	}

	// ICMP type & code.
	rPing := mustNew(RuleConfig{
		Match: Criteria{
			Protos:    []proto.Proto{proto.ICMP},
			ICMPTypes: []uint8{8, 0},
			ICMPCodes: []uint8{0},
		},
	})
	rNotUnreachCode1 := mustNew(RuleConfig{
		Not: Criteria{
			ICMPTypes: []uint8{3},
			ICMPCodes: []uint8{1},
		},
	})
	pEcho := makePkt(proto.ICMP, "10.0.0.1:0", "10.0.0.2:0")
	pEcho.ICMP = &packet.ICMPHeader{Type: 8, Code: 0}
	pUnreach := makePkt(proto.ICMP, "10.0.0.1:0", "10.0.0.2:0")
	pUnreach.ICMP = &packet.ICMPHeader{Type: 3, Code: 1}
	pNoICMP := makePkt(proto.ICMP, "10.0.0.1:0", "10.0.0.2:0")

	if !rPing.Match(pEcho) || rPing.Match(pUnreach) || rPing.Match(pNoICMP) {
		t.Fatal("rPing match mismatch")
	}
	if !rNotUnreachCode1.Match(pEcho) || rNotUnreachCode1.Match(pUnreach) || !rNotUnreachCode1.Match(pNoICMP) {
		t.Fatal("rNotUnreachCode1 match mismatch")
	}
}

func BenchmarkRuleMatchFlowMeta(b *testing.B) {
	tbl, err := flow.NewTable(flow.TableConfig{})
	if err != nil {
		b.Fatalf("NewTable: %v", err)
	}
	defer func() { _ = tbl.Close() }()

	tup := flow.Tuple{
		Proto: proto.UDP,
		Src:   netip.MustParseAddrPort("10.0.0.1:1000"),
		Dst:   netip.MustParseAddrPort("10.0.0.2:53"),
	}
	f, dir, _, err := tbl.Track(context.Background(), tup, 16, nil)
	if err != nil {
		b.Fatalf("Track: %v", err)
	}
	f.SetMeta("tier", "vip")

	r := mustNew(RuleConfig{
		Match: Criteria{
			Protos:   []proto.Proto{proto.UDP},
			FlowMeta: map[string]any{"tier": "vip"},
		},
		Not: Criteria{
			FlowMeta: map[string]any{"blocked": true},
		},
	})
	pkt := makePkt(proto.UDP, "10.0.0.1:1000", "10.0.0.2:53")
	pkt.Flow = f
	pkt.Direction = dir

	b.ReportAllocs()
	for b.Loop() {
		_ = r.Match(pkt)
	}
}

func TestNewRuleRejectsOversizedPayloadRegex(t *testing.T) {
	if _, err := NewRule(RuleConfig{
		Action:  Drop,
		Payload: strings.Repeat("a", 4097),
	}); err == nil {
		t.Fatal("expected NewRule to reject payload regex exceeding 4096 bytes")
	}
}
