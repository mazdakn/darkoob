package filter

import (
	"fmt"
	"sync"
	"testing"

	"github.com/mazdakn/darkoob/net/packet"
	"github.com/mazdakn/darkoob/net/proto"
)

func mustNew(opts ...RuleOption) *Rule {
	r, err := NewRule(opts...)
	if err != nil {
		panic(fmt.Sprintf("NewRule: %v", err))
	}
	return r
}

func mustNewPacket(t testing.TB, opts ...packet.Option) *packet.Packet {
	t.Helper()
	pkt, err := packet.New(opts...)
	if err != nil {
		t.Fatalf("packet.New: %v", err)
	}
	return pkt
}

func TestWithNameEmptyFails(t *testing.T) {
	r, err := NewRule(WithName(""))
	if err == nil {
		t.Fatal("NewRule(WithName(\"\")) expected error, got nil")
	}
	if r != nil {
		t.Errorf("NewRule(WithName(\"\")) expected nil rule, got %v", r)
	}
}

func TestNewRuleNilOptionFails(t *testing.T) {
	r, err := NewRule(WithAction(Accept), nil)
	if err == nil {
		t.Fatal("NewRule with nil option expected error, got nil")
	}
	if r != nil {
		t.Errorf("NewRule with nil option expected nil rule, got %v", r)
	}
}

func TestRuleMatchNilPacketReturnsFalse(t *testing.T) {
	r := mustNew(WithProto(proto.TCP), WithDstPort(80), WithAction(Accept))
	if r.Match(nil) {
		t.Error("r.Match(nil) = true; want false")
	}

	// A nil packet must not satisfy a negated-only condition either
	// (fail closed, not fail open).
	rNegated := mustNew(WithNotProto(proto.TCP))
	if rNegated.Match(nil) {
		t.Error("rNegated.Match(nil) = true; want false")
	}
}

func TestEmptyRule(t *testing.T) {
	rule := mustNew()
	pkt1 := mustNewPacket(t,
		packet.WithSrcAddr("10.10.10.1"), packet.WithSrcPort(55555), packet.WithProto(proto.UDP),
		packet.WithDstAddr("1.1.1.1"), packet.WithDstPort(53),
	)
	pkt2 := mustNewPacket(t,
		packet.WithSrcAddr("172.16.0.1"), packet.WithSrcPort(50000), packet.WithProto(proto.Proto(8)),
		packet.WithDstAddr("2.2.2.2"), packet.WithDstPort(9999),
	)
	pkt3 := mustNewPacket(t,
		packet.WithSrcAddr("dead:beef::1"), packet.WithSrcPort(44444), packet.WithProto(proto.TCP),
		packet.WithDstAddr("cafe::1"), packet.WithDstPort(80),
	)
	pkt4 := mustNewPacket(t,
		packet.WithSrcAddr("dead:cafe::1"), packet.WithSrcPort(30000), packet.WithProto(proto.Proto(64)),
		packet.WithDstAddr("ffff::1"), packet.WithDstPort(8080),
	)
	pkts := []*packet.Packet{pkt1, pkt2, pkt3, pkt4}
	for _, pkt := range pkts {
		t.Run(pkt.String(), func(t *testing.T) {
			if !rule.Match(pkt) {
				t.Errorf("rule.Match(%s) = false; want true", pkt)
			}
		})
	}
}

func TestRuleIPFamilyMismatch(t *testing.T) {
	// IPv6 packet
	pktV6 := mustNewPacket(t,
		packet.WithSrcAddr("dead:beef::1"), packet.WithSrcPort(44444), packet.WithProto(proto.TCP),
		packet.WithDstAddr("cafe::1"), packet.WithDstPort(80),
	)

	// Rules with IPv4 networks should not match IPv6 packets
	ipv4Rules := []*Rule{
		mustNew(WithSrcNet("10.10.10.0/24")),
		mustNew(WithDstNet("1.1.1.1/32")),
		mustNew(WithSrcNet("10.10.10.0/24"), WithDstNet("1.1.1.1/32")),
		mustNew(WithProto(proto.UDP), WithSrcNet("10.10.10.0/24"), WithDstNet("1.1.1.1/32")),
	}
	for i, r := range ipv4Rules {
		t.Run(fmt.Sprintf("IPv4 rule %d should not match IPv6 packet", i), func(t *testing.T) {
			if r.Match(pktV6) {
				t.Errorf("IPv4 rule %d matched IPv6 packet", i)
			}
		})
	}

	// IPv4 packet
	pktV4 := mustNewPacket(t,
		packet.WithSrcAddr("10.10.10.1"), packet.WithSrcPort(55555), packet.WithProto(proto.UDP),
		packet.WithDstAddr("1.1.1.1"), packet.WithDstPort(53),
	)

	// Rules with IPv6 networks should not match IPv4 packets
	ipv6Rules := []*Rule{
		mustNew(WithSrcNet("dead:beef::/64")),
		mustNew(WithDstNet("cafe::/112")),
		mustNew(WithSrcNet("dead:beef::/64"), WithDstNet("cafe::/112")),
		mustNew(WithProto(proto.TCP), WithSrcNet("dead:beef::/64"), WithDstNet("cafe::/112")),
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
	pktShouldMatch := mustNewPacket(t,
		packet.WithSrcAddr("10.10.10.1"), packet.WithSrcPort(55555), packet.WithProto(proto.UDP),
		packet.WithDstAddr("1.1.1.1"), packet.WithDstPort(53),
	)
	pktShouldNotMatch := mustNewPacket(t,
		packet.WithSrcAddr("172.16.0.1"), packet.WithSrcPort(50000), packet.WithProto(proto.Proto(8)),
		packet.WithDstAddr("2.2.2.2"), packet.WithDstPort(9999),
	)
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
	pktShouldMatch := mustNewPacket(t,
		packet.WithSrcAddr("dead:beef::1"), packet.WithSrcPort(44444), packet.WithProto(proto.TCP),
		packet.WithDstAddr("cafe::1"), packet.WithDstPort(80),
	)
	pktShouldNotMatch := mustNewPacket(t,
		packet.WithSrcAddr("dead:cafe::1"), packet.WithSrcPort(30000), packet.WithProto(proto.Proto(64)),
		packet.WithDstAddr("ffff::1"), packet.WithDstPort(8080),
	)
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
	r := mustNew(WithPayload(`GET /admin`))

	pktMatch := mustNewPacket(t, packet.WithPayload([]byte("GET /admin HTTP/1.1")))
	pktNoMatch := mustNewPacket(t, packet.WithPayload([]byte("GET /public HTTP/1.1")))

	if !r.Match(pktMatch) {
		t.Error("r.Match(pktMatch) = false; want true")
	}
	if r.Match(pktNoMatch) {
		t.Error("r.Match(pktNoMatch) = true; want false")
	}
}

func TestNewReturnsErrorOnInvalidPayloadPattern(t *testing.T) {
	_, err := NewRule(WithPayload(`[`))
	if err == nil {
		t.Fatal("NewRule(WithPayload([)) expected error, got nil")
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
		"256.256.256.256/32", // Invalid IP
		"not-an-ip/24",
	}

	for _, cidr := range tests {
		t.Run(fmt.Sprintf("should error on %s (src)", cidr), func(t *testing.T) {
			_, err := NewRule(WithSrcNet(cidr))
			if err == nil {
				t.Errorf("NewRule(WithSrcNet(%q)) expected error, got nil", cidr)
			}
		})
		t.Run(fmt.Sprintf("should error on %s (dst)", cidr), func(t *testing.T) {
			_, err := NewRule(WithDstNet(cidr))
			if err == nil {
				t.Errorf("NewRule(WithDstNet(%q)) expected error, got nil", cidr)
			}
		})
	}
}

func TestNewRuleSupportsSingleIPAddress(t *testing.T) {
	r, err := NewRule(WithSrcNet("10.10.10.1"), WithAction(Accept))
	if err != nil {
		t.Fatalf("NewRule unexpected error: %v", err)
	}

	pktMatch := mustNewPacket(t, packet.WithSrcAddr("10.10.10.1"))
	pktNoMatch := mustNewPacket(t, packet.WithSrcAddr("10.10.10.2"))

	if !r.Match(pktMatch) {
		t.Error("r.Match(pktMatch) = false; want true")
	}
	if r.Match(pktNoMatch) {
		t.Error("r.Match(pktNoMatch) = true; want false")
	}
}

func makeCommonRules(srcNet, dstNet string, p proto.Proto, srcPort, dstPort uint16) []*Rule {
	return []*Rule{
		mustNew(WithProto(p)),
		mustNew(WithSrcPort(srcPort)),
		mustNew(WithDstPort(dstPort)),
		mustNew(WithSrcNet(srcNet)),
		mustNew(WithDstNet(dstNet)),

		mustNew(WithProto(p), WithSrcPort(srcPort)),
		mustNew(WithProto(p), WithDstPort(dstPort)),
		mustNew(WithProto(p), WithSrcNet(srcNet)),
		mustNew(WithProto(p), WithDstNet(dstNet)),

		mustNew(WithSrcPort(srcPort), WithDstPort(dstPort)),
		mustNew(WithSrcPort(srcPort), WithSrcNet(srcNet)),
		mustNew(WithSrcPort(srcPort), WithDstNet(dstNet)),

		mustNew(WithDstPort(dstPort), WithSrcNet(srcNet)),
		mustNew(WithDstPort(dstPort), WithDstNet(dstNet)),

		mustNew(WithSrcNet(srcNet), WithDstNet(dstNet)),

		mustNew(WithProto(p), WithDstPort(dstPort), WithDstNet(dstNet)),
		mustNew(WithSrcPort(srcPort), WithDstPort(dstPort), WithSrcNet(srcNet)),
		mustNew(WithDstPort(dstPort), WithSrcNet(srcNet), WithDstNet(dstNet)),

		mustNew(WithProto(p), WithSrcPort(srcPort), WithDstPort(dstPort), WithDstNet(dstNet)),
		mustNew(WithProto(p), WithDstPort(dstPort), WithSrcNet(srcNet), WithDstNet(dstNet)),

		mustNew(WithProto(p), WithSrcPort(srcPort), WithDstPort(dstPort), WithSrcNet(srcNet), WithDstNet(dstNet)),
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
	rule := mustNew(WithProto(proto.UDP), WithDstPort(53))
	pktMatch := mustNewPacket(t,
		packet.WithSrcAddr("10.10.10.1"), packet.WithSrcPort(55555), packet.WithProto(proto.UDP),
		packet.WithDstAddr("1.1.1.1"), packet.WithDstPort(53),
	)
	pktNoMatch := mustNewPacket(t,
		packet.WithSrcAddr("10.10.10.1"), packet.WithSrcPort(55555), packet.WithProto(proto.TCP),
		packet.WithDstAddr("1.1.1.1"), packet.WithDstPort(80),
	)

	// Initially, packet count should be 0
	if got := rule.PacketCount(); got != 0 {
		t.Errorf("rule.PacketCount() = %d; want 0", got)
	}

	// Match a packet, count should increment to 1
	if !rule.Match(pktMatch) {
		t.Error("expected match")
	}
	if got := rule.PacketCount(); got != 1 {
		t.Errorf("rule.PacketCount() = %d; want 1", got)
	}

	// Match another packet, count should increment to 2
	if !rule.Match(pktMatch) {
		t.Error("expected match")
	}
	if got := rule.PacketCount(); got != 2 {
		t.Errorf("rule.PacketCount() = %d; want 2", got)
	}

	// Non-matching packet should not increment counter
	if rule.Match(pktNoMatch) {
		t.Error("expected no match")
	}
	if got := rule.PacketCount(); got != 2 {
		t.Errorf("rule.PacketCount() = %d; want 2", got)
	}
}

func TestRulePacketCounterConcurrency(t *testing.T) {
	rule := mustNew(WithProto(proto.UDP), WithDstPort(53))
	pktMatch := mustNewPacket(t,
		packet.WithSrcAddr("10.10.10.1"), packet.WithSrcPort(55555), packet.WithProto(proto.UDP),
		packet.WithDstAddr("1.1.1.1"), packet.WithDstPort(53),
	)

	// Concurrently match packets to test thread-safety
	numGoroutines := 100
	matchesPerGoroutine := 100
	expectedCount := uint64(numGoroutines * matchesPerGoroutine)

	var wg sync.WaitGroup
	for range numGoroutines {
		wg.Go(func() {
			for range matchesPerGoroutine {
				rule.Match(pktMatch)
			}
		})
	}

	// Wait for all goroutines to finish
	wg.Wait()

	// Verify the counter is correct
	if got := rule.PacketCount(); got != expectedCount {
		t.Errorf("rule.PacketCount() = %d; want %d", got, expectedCount)
	}
}

func TestRuleByteCounter(t *testing.T) {
	rule := mustNew(WithProto(proto.UDP), WithDstPort(53))
	pktMatch := mustNewPacket(t,
		packet.WithSrcAddr("10.10.10.1"), packet.WithSrcPort(55555), packet.WithProto(proto.UDP),
		packet.WithDstAddr("1.1.1.1"), packet.WithDstPort(53),
		packet.WithPayload([]byte("hi")), packet.WithSize(74),
	)
	pktNoMatch := mustNewPacket(t,
		packet.WithSrcAddr("10.10.10.1"), packet.WithSrcPort(55555), packet.WithProto(proto.TCP),
		packet.WithDstAddr("1.1.1.1"), packet.WithDstPort(80),
		packet.WithPayload([]byte("nope")), packet.WithSize(100),
	)

	// Initially, byte count should be 0
	if got := rule.ByteCount(); got != 0 {
		t.Errorf("rule.ByteCount() = %d; want 0", got)
	}

	// Match a packet, byte count should increase by its full size, not its
	// (shorter, or possibly absent) payload length
	if !rule.Match(pktMatch) {
		t.Error("expected match")
	}
	if got := rule.ByteCount(); got != 74 {
		t.Errorf("rule.ByteCount() = %d; want 74", got)
	}

	// Match another packet, byte count should accumulate
	if !rule.Match(pktMatch) {
		t.Error("expected match")
	}
	if got := rule.ByteCount(); got != 148 {
		t.Errorf("rule.ByteCount() = %d; want 148", got)
	}

	// Non-matching packet should not add to the byte count
	if rule.Match(pktNoMatch) {
		t.Error("expected no match")
	}
	if got := rule.ByteCount(); got != 148 {
		t.Errorf("rule.ByteCount() = %d; want 148", got)
	}
}

func TestRuleWithName(t *testing.T) {
	// Rule without name has an empty Name
	ruleNoName := mustNew(WithAction(Accept), WithProto(proto.TCP), WithDstPort(80))
	if ruleNoName.Name != "" {
		t.Errorf("ruleNoName.Name = %q; want empty string", ruleNoName.Name)
	}

	// Rule with name should keep it
	ruleWithName := mustNew(WithAction(Accept), WithProto(proto.TCP), WithDstPort(80), WithName("allow-http"))
	if ruleWithName.Name != "allow-http" {
		t.Errorf("ruleWithName.Name = %q; want allow-http", ruleWithName.Name)
	}

	// Setting Name directly should also work
	ruleDirectName := mustNew(WithAction(Drop))
	ruleDirectName.Name = "block-all"
	if ruleDirectName.Name != "block-all" {
		t.Errorf("ruleDirectName.Name = %q; want block-all", ruleDirectName.Name)
	}
}

func TestNegatedRuleMatch(t *testing.T) {
	// Packet that will be matched against negated rules
	pkt := mustNewPacket(t,
		packet.WithSrcAddr("10.10.10.1"), packet.WithSrcPort(55555), packet.WithProto(proto.UDP),
		packet.WithDstAddr("1.1.1.1"), packet.WithDstPort(53),
	)

	// Negated protocol: should NOT match proto 17, but SHOULD match everything else
	ruleNotProto := mustNew(WithNotProto(proto.UDP))
	if ruleNotProto.Match(pkt) {
		t.Error("ruleNotProto.Match(pkt) = true; want false")
	}

	ruleNotProtoOther := mustNew(WithNotProto(proto.TCP))
	if !ruleNotProtoOther.Match(pkt) {
		t.Error("ruleNotProtoOther.Match(pkt) = false; want true")
	}

	// Negated source port: should NOT match src port 55555
	ruleNotSrcPort := mustNew(WithNotSrcPort(55555))
	if ruleNotSrcPort.Match(pkt) {
		t.Error("ruleNotSrcPort.Match(pkt) = true; want false")
	}

	ruleNotSrcPortOther := mustNew(WithNotSrcPort(12345))
	if !ruleNotSrcPortOther.Match(pkt) {
		t.Error("ruleNotSrcPortOther.Match(pkt) = false; want true")
	}

	// Negated destination port: should NOT match dst port 53
	ruleNotDstPort := mustNew(WithNotDstPort(53))
	if ruleNotDstPort.Match(pkt) {
		t.Error("ruleNotDstPort.Match(pkt) = true; want false")
	}

	ruleNotDstPortOther := mustNew(WithNotDstPort(80))
	if !ruleNotDstPortOther.Match(pkt) {
		t.Error("ruleNotDstPortOther.Match(pkt) = false; want true")
	}

	// Negated source network: should NOT match 10.10.10.0/24
	ruleNotSrcNet := mustNew(WithNotSrcNet("10.10.10.0/24"))
	if ruleNotSrcNet.Match(pkt) {
		t.Error("ruleNotSrcNet.Match(pkt) = true; want false")
	}

	ruleNotSrcNetOther := mustNew(WithNotSrcNet("192.168.0.0/16"))
	if !ruleNotSrcNetOther.Match(pkt) {
		t.Error("ruleNotSrcNetOther.Match(pkt) = false; want true")
	}

	// Negated destination network: should NOT match 1.1.1.1/32
	ruleNotDstNet := mustNew(WithNotDstNet("1.1.1.1/32"))
	if ruleNotDstNet.Match(pkt) {
		t.Error("ruleNotDstNet.Match(pkt) = true; want false")
	}

	ruleNotDstNetOther := mustNew(WithNotDstNet("2.2.2.2/32"))
	if !ruleNotDstNetOther.Match(pkt) {
		t.Error("ruleNotDstNetOther.Match(pkt) = false; want true")
	}
}

func TestNegatedRuleConfig(t *testing.T) {
	rule := mustNew(
		WithAction(Accept),
		WithNotProto(proto.TCP),
		WithNotSrcPort(80),
		WithNotDstPort(443),
		WithNotSrcNet("10.0.0.0/8"),
		WithNotDstNet("192.168.0.0/16"),
	)
	if rule.notProtos == nil {
		t.Error("expected negated protos set")
	}
	if rule.notSrc == nil || rule.notSrc.ports == nil {
		t.Error("expected negated src ports set")
	}
	if rule.notDst == nil || rule.notDst.ports == nil {
		t.Error("expected negated dst ports set")
	}
	if rule.notSrc == nil || rule.notSrc.ips == nil {
		t.Error("expected negated src IPs set")
	}
	if rule.notDst == nil || rule.notDst.ips == nil {
		t.Error("expected negated dst IPs set")
	}
	// Positive (non-negated) filters should be absent when only negated
	// values are specified.
	if rule.protos != nil {
		t.Error("expected no positive protos set")
	}
	if rule.src != nil {
		t.Error("expected no positive src filter")
	}
	if rule.dst != nil {
		t.Error("expected no positive dst filter")
	}

	// Positive and negated filters can be combined on the same rule.
	ruleCombined := mustNew(
		WithAction(Accept),
		WithProto(proto.UDP),
		WithNotProto(proto.TCP),
		WithSrcPort(12345),
		WithNotSrcPort(80),
		WithDstPort(53),
		WithNotDstPort(443),
		WithSrcNet("10.0.0.0/8"),
		WithNotSrcNet("10.10.0.0/16"),
		WithDstNet("1.1.1.0/24"),
		WithNotDstNet("1.1.1.100/32"),
	)
	if ruleCombined.protos == nil {
		t.Error("expected positive protos set")
	}
	if ruleCombined.notProtos == nil {
		t.Error("expected negated protos set")
	}
	if ruleCombined.src == nil || ruleCombined.src.ports == nil || ruleCombined.src.ips == nil {
		t.Error("expected positive src port and IP sets")
	}
	if ruleCombined.notSrc == nil || ruleCombined.notSrc.ports == nil || ruleCombined.notSrc.ips == nil {
		t.Error("expected negated src port and IP sets")
	}
	if ruleCombined.dst == nil || ruleCombined.dst.ports == nil || ruleCombined.dst.ips == nil {
		t.Error("expected positive dst port and IP sets")
	}
	if ruleCombined.notDst == nil || ruleCombined.notDst.ports == nil || ruleCombined.notDst.ips == nil {
		t.Error("expected negated dst port and IP sets")
	}
}

func TestCombinedPositiveAndNegativeRuleMatch(t *testing.T) {
	// Rule matches src in 10.0.0.0/8 but NOT in 10.10.0.0/16
	rule := mustNew(WithSrcNet("10.0.0.0/8"), WithNotSrcNet("10.10.0.0/16"))

	// In 10.0.0.0/8, not in 10.10.0.0/16 → should match
	pktMatch := mustNewPacket(t, packet.WithSrcAddr("10.1.2.3"))
	if !rule.Match(pktMatch) {
		t.Error("rule.Match(pktMatch) = false; want true")
	}

	// In 10.0.0.0/8 AND in 10.10.0.0/16 → should not match (excluded by neg)
	pktNotHit := mustNewPacket(t, packet.WithSrcAddr("10.10.0.5"))
	if rule.Match(pktNotHit) {
		t.Error("rule.Match(pktNotHit) = true; want false")
	}

	// Not in 10.0.0.0/8 at all → should not match (excluded by positive)
	pktOutside := mustNewPacket(t, packet.WithSrcAddr("172.16.0.1"))
	if rule.Match(pktOutside) {
		t.Error("rule.Match(pktOutside) = true; want false")
	}

	// Rule matches proto 17 AND NOT proto 6 (proto 6 is excluded, proto 17 is required)
	ruleProto := mustNew(WithProto(proto.UDP), WithNotProto(proto.TCP))
	pktProto17 := mustNewPacket(t, packet.WithProto(proto.UDP))
	pktProto6 := mustNewPacket(t, packet.WithProto(proto.TCP))
	pktProto1 := mustNewPacket(t, packet.WithProto(proto.ICMP))
	if !ruleProto.Match(pktProto17) {
		t.Error("ruleProto.Match(pktProto17) = false; want true")
	}
	if ruleProto.Match(pktProto6) {
		t.Error("ruleProto.Match(pktProto6) = true; want false")
	}
	if ruleProto.Match(pktProto1) {
		t.Error("ruleProto.Match(pktProto1) = true; want false")
	}
}

func TestPortZeroRejectsUnsetEndpoint(t *testing.T) {
	rSrc := mustNew(WithSrcPort(0))
	rDst := mustNew(WithDstPort(0))

	pktUnset := mustNewPacket(t)
	if rSrc.Match(pktUnset) {
		t.Error("WithSrcPort(0) matched packet with unset Src")
	}
	if rDst.Match(pktUnset) {
		t.Error("WithDstPort(0) matched packet with unset Dst")
	}

	pktExplicitZero := mustNewPacket(t,
		packet.WithSrcAddrPort("10.0.0.1:0"),
		packet.WithDstAddrPort("10.0.0.2:0"),
	)
	if !rSrc.Match(pktExplicitZero) {
		t.Error("WithSrcPort(0) did not match packet with explicit 10.0.0.1:0")
	}
	if !rDst.Match(pktExplicitZero) {
		t.Error("WithDstPort(0) did not match packet with explicit 10.0.0.2:0")
	}
}

func TestWithSrcAndDstAddrPortRuleMatch(t *testing.T) {
	r := mustNew(
		WithSrcAddrPort("10.1.2.3:1234"),
		WithDstAddrPort("1.1.1.1:443"),
		WithNotSrcAddrPort("10.1.2.3:9999"),
		WithNotDstAddrPort("1.1.1.1:80"),
	)

	pktMatch := mustNewPacket(t,
		packet.WithSrcAddrPort("10.1.2.3:1234"),
		packet.WithDstAddrPort("1.1.1.1:443"),
	)
	if !r.Match(pktMatch) {
		t.Error("r.Match(pktMatch) = false; want true")
	}

	pktNoMatch := mustNewPacket(t,
		packet.WithSrcAddrPort("10.1.2.3:1234"),
		packet.WithDstAddrPort("1.1.1.1:80"),
	)
	if r.Match(pktNoMatch) {
		t.Error("r.Match(pktNoMatch) = true; want false")
	}

	if _, err := NewRule(WithSrcAddrPort("invalid")); err == nil {
		t.Error("WithSrcAddrPort(invalid) expected error, got nil")
	}
	if _, err := NewRule(WithDstAddrPort("invalid")); err == nil {
		t.Error("WithDstAddrPort(invalid) expected error, got nil")
	}
}

func TestIngressIfaceMatch(t *testing.T) {
	pktEth0 := mustNewPacket(t, packet.WithSrcAddr("10.0.0.1"), packet.WithIngressIface("eth0"))
	pktEth1 := mustNewPacket(t, packet.WithSrcAddr("10.0.0.2"), packet.WithIngressIface("eth1"))
	pktNoIface := mustNewPacket(t, packet.WithSrcAddr("10.0.0.3"))

	// Rule matches only eth0
	r := mustNew(WithSrcIface("eth0"))
	if !r.Match(pktEth0) {
		t.Error("r.Match(pktEth0) = false; want true")
	}
	if r.Match(pktEth1) {
		t.Error("r.Match(pktEth1) = true; want false")
	}
	if r.Match(pktNoIface) {
		t.Error("r.Match(pktNoIface) = true; want false")
	}

	// Rule matches eth0 or eth1
	rMulti := mustNew(WithSrcIface("eth0"), WithSrcIface("eth1"))
	if !rMulti.Match(pktEth0) {
		t.Error("rMulti.Match(pktEth0) = false; want true")
	}
	if !rMulti.Match(pktEth1) {
		t.Error("rMulti.Match(pktEth1) = false; want true")
	}
	if rMulti.Match(pktNoIface) {
		t.Error("rMulti.Match(pktNoIface) = true; want false")
	}

	// Rule with no interface constraint matches all
	rAny := mustNew()
	if !rAny.Match(pktEth0) {
		t.Error("rAny.Match(pktEth0) = false; want true")
	}
	if !rAny.Match(pktNoIface) {
		t.Error("rAny.Match(pktNoIface) = false; want true")
	}
}

func TestNotIngressIfaceMatch(t *testing.T) {
	pktEth0 := mustNewPacket(t, packet.WithSrcAddr("10.0.0.1"), packet.WithIngressIface("eth0"))
	pktEth1 := mustNewPacket(t, packet.WithSrcAddr("10.0.0.2"), packet.WithIngressIface("eth1"))
	pktNoIface := mustNewPacket(t, packet.WithSrcAddr("10.0.0.3"))

	// Rule excludes eth0
	r := mustNew(WithNotSrcIface("eth0"))
	if r.Match(pktEth0) {
		t.Error("r.Match(pktEth0) = true; want false")
	}
	if !r.Match(pktEth1) {
		t.Error("r.Match(pktEth1) = false; want true")
	}
	if !r.Match(pktNoIface) {
		t.Error("r.Match(pktNoIface) = false; want true")
	}
}

func TestIngressIfaceAndNotIngressIfaceMatch(t *testing.T) {
	pktEth0 := mustNewPacket(t, packet.WithSrcAddr("10.0.0.1"), packet.WithIngressIface("eth0"))
	pktEth1 := mustNewPacket(t, packet.WithSrcAddr("10.0.0.2"), packet.WithIngressIface("eth1"))
	pktEth2 := mustNewPacket(t, packet.WithSrcAddr("10.0.0.3"), packet.WithIngressIface("eth2"))

	// Allow eth0 and eth1, but not eth1 (net effect: only eth0)
	r := mustNew(WithSrcIface("eth0"), WithSrcIface("eth1"), WithNotSrcIface("eth1"))
	if !r.Match(pktEth0) {
		t.Error("r.Match(pktEth0) = false; want true")
	}
	if r.Match(pktEth1) {
		t.Error("r.Match(pktEth1) = true; want false")
	}
	if r.Match(pktEth2) {
		t.Error("r.Match(pktEth2) = true; want false")
	}
}

func TestEgressIfaceMatch(t *testing.T) {
	pktEth0 := mustNewPacket(t, packet.WithDstAddr("10.0.0.1"), packet.WithEgressIface("eth0"))
	pktEth1 := mustNewPacket(t, packet.WithDstAddr("10.0.0.2"), packet.WithEgressIface("eth1"))
	pktNoIface := mustNewPacket(t, packet.WithDstAddr("10.0.0.3"))

	// Rule matches only eth0
	r := mustNew(WithDstIface("eth0"))
	if !r.Match(pktEth0) {
		t.Error("r.Match(pktEth0) = false; want true")
	}
	if r.Match(pktEth1) {
		t.Error("r.Match(pktEth1) = true; want false")
	}
	if r.Match(pktNoIface) {
		t.Error("r.Match(pktNoIface) = true; want false")
	}

	// Rule matches eth0 or eth1
	rMulti := mustNew(WithDstIface("eth0"), WithDstIface("eth1"))
	if !rMulti.Match(pktEth0) {
		t.Error("rMulti.Match(pktEth0) = false; want true")
	}
	if !rMulti.Match(pktEth1) {
		t.Error("rMulti.Match(pktEth1) = false; want true")
	}
	if rMulti.Match(pktNoIface) {
		t.Error("rMulti.Match(pktNoIface) = true; want false")
	}

	// Rule with no interface constraint matches all
	rAny := mustNew()
	if !rAny.Match(pktEth0) {
		t.Error("rAny.Match(pktEth0) = false; want true")
	}
	if !rAny.Match(pktNoIface) {
		t.Error("rAny.Match(pktNoIface) = false; want true")
	}
}

func TestNotEgressIfaceMatch(t *testing.T) {
	pktEth0 := mustNewPacket(t, packet.WithDstAddr("10.0.0.1"), packet.WithEgressIface("eth0"))
	pktEth1 := mustNewPacket(t, packet.WithDstAddr("10.0.0.2"), packet.WithEgressIface("eth1"))
	pktNoIface := mustNewPacket(t, packet.WithDstAddr("10.0.0.3"))

	// Rule excludes eth0
	r := mustNew(WithNotDstIface("eth0"))
	if r.Match(pktEth0) {
		t.Error("r.Match(pktEth0) = true; want false")
	}
	if !r.Match(pktEth1) {
		t.Error("r.Match(pktEth1) = false; want true")
	}
	if !r.Match(pktNoIface) {
		t.Error("r.Match(pktNoIface) = false; want true")
	}
}

func TestEgressIfaceAndNotEgressIfaceMatch(t *testing.T) {
	pktEth0 := mustNewPacket(t, packet.WithDstAddr("10.0.0.1"), packet.WithEgressIface("eth0"))
	pktEth1 := mustNewPacket(t, packet.WithDstAddr("10.0.0.2"), packet.WithEgressIface("eth1"))
	pktEth2 := mustNewPacket(t, packet.WithDstAddr("10.0.0.3"), packet.WithEgressIface("eth2"))

	// Allow eth0 and eth1, but not eth1 (net effect: only eth0)
	r := mustNew(WithDstIface("eth0"), WithDstIface("eth1"), WithNotDstIface("eth1"))
	if !r.Match(pktEth0) {
		t.Error("r.Match(pktEth0) = false; want true")
	}
	if r.Match(pktEth1) {
		t.Error("r.Match(pktEth1) = true; want false")
	}
	if r.Match(pktEth2) {
		t.Error("r.Match(pktEth2) = true; want false")
	}
}

func BenchmarkRuleMatchInline(b *testing.B) {
	r := mustNew(
		WithProto(proto.TCP),
		WithSrcNet("10.0.0.0/8"),
		WithDstPort(80),
		WithDstPort(443),
		WithNotSrcPort(22),
	)
	pkt := mustNewPacket(b,
		packet.WithProto(proto.TCP),
		packet.WithSrcAddr("10.1.2.3"),
		packet.WithSrcPort(54321),
		packet.WithDstAddr("1.1.1.1"),
		packet.WithDstPort(443),
	)

	b.ReportAllocs()
	for b.Loop() {
		_ = r.Match(pkt)
	}
}
