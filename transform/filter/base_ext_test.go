package filter_test

import (
	"net/netip"
	"testing"

	"github.com/mazdakn/darkoob/net/packet"
	"github.com/mazdakn/darkoob/net/port"
	"github.com/mazdakn/darkoob/net/proto"
	"github.com/mazdakn/darkoob/transform/filter"
)

func expectMatchResult(t *testing.T, result *filter.Result, expectedVerdict filter.Action, expectedRule string) {
	t.Helper()
	if result.Verdict != expectedVerdict {
		t.Errorf("expected verdict %v, got %v", expectedVerdict, result.Verdict)
	}
	if len(result.Trace) == 0 {
		t.Fatal("expected non-empty trace")
	}
	if last := result.Trace[len(result.Trace)-1].Name(); last != expectedRule {
		t.Errorf("expected last trace rule %q, got %q", expectedRule, last)
	}
}

func mustParseAction(t *testing.T, raw string) filter.Action {
	t.Helper()
	action, err := filter.ParseAction(raw)
	if err != nil {
		t.Fatalf("parse action %q: %v", raw, err)
	}
	return action
}

func mustParseProto(t *testing.T, raw string) proto.Proto {
	t.Helper()
	p, err := proto.Parse(raw)
	if err != nil {
		t.Fatalf("parse proto %q: %v", raw, err)
	}
	return p
}

func mustParsePort(t *testing.T, raw string) port.Port {
	t.Helper()
	p, err := port.Parse(raw)
	if err != nil {
		t.Fatalf("parse port %q: %v", raw, err)
	}
	return p
}

func TestPolicyAcrossPublicPackages(t *testing.T) {
	accept := mustParseAction(t, "accept")
	drop := mustParseAction(t, "drop")
	tcp := mustParseProto(t, "tcp")
	udp := mustParseProto(t, "udp")
	httpPort := mustParsePort(t, "http")
	https := mustParsePort(t, "https")

	allowAdminWeb, err := filter.NewRule(filter.RuleConfig{
		Name:      "allow-admin-web",
		SrcNets:   []string{"10.0.0.0/8"},
		SrcIfaces: []string{"mgmt0"},
		DstPorts:  []uint16{httpPort.Resolve(), https.Resolve()},
		Protos:    []proto.Proto{tcp},
		Action:    accept,
	})
	if err != nil {
		t.Fatalf("NewRule unexpected error: %v", err)
	}

	allowDNS, err := filter.NewRule(filter.RuleConfig{
		Name:         "allow-public-dns",
		DstAddrPorts: []string{"8.8.8.8:53"},
		Protos:       []proto.Proto{udp},
		Action:       accept,
	})
	if err != nil {
		t.Fatalf("NewRule unexpected error: %v", err)
	}

	dropAll, err := filter.NewRule(filter.RuleConfig{
		Name:   "drop-all",
		Action: drop,
	})
	if err != nil {
		t.Fatalf("NewRule unexpected error: %v", err)
	}

	engine, err := filter.New(filter.Config{
		Rules: []*filter.Rule{allowAdminWeb, allowDNS, dropAll},
	})
	if err != nil {
		t.Fatalf("filter.New unexpected error: %v", err)
	}

	request := &packet.Packet{
		Name:         "admin-request",
		Src:          netip.MustParseAddrPort("10.1.2.3:42424"),
		Dst:          netip.AddrPortFrom(netip.MustParseAddr("172.16.0.10"), https.Resolve()),
		IngressIface: "mgmt0",
		Proto:        tcp,
	}
	dnsQuery := &packet.Packet{
		Name:  "dns-query",
		Src:   netip.MustParseAddrPort("192.0.2.10:53000"),
		Dst:   netip.MustParseAddrPort("8.8.8.8:53"),
		Proto: udp,
	}
	outsider := &packet.Packet{
		Name:         "outsider",
		Src:          netip.MustParseAddrPort("192.0.2.11:41000"),
		Dst:          netip.MustParseAddrPort("172.16.0.10:443"),
		IngressIface: "eth0",
		Proto:        tcp,
	}

	requestResult, err := engine.Evaluate(request)
	if err != nil {
		t.Fatalf("Evaluate(request) unexpected error: %v", err)
	}
	dnsQueryResult, err := engine.Evaluate(dnsQuery)
	if err != nil {
		t.Fatalf("Evaluate(dnsQuery) unexpected error: %v", err)
	}
	outsiderResult, err := engine.Evaluate(outsider)
	if err != nil {
		t.Fatalf("Evaluate(outsider) unexpected error: %v", err)
	}

	expectMatchResult(t, requestResult, accept, "allow-admin-web")
	if len(requestResult.Trace) != 1 {
		t.Fatalf("len(requestResult.Trace) = %d; want 1", len(requestResult.Trace))
	}

	expectMatchResult(t, dnsQueryResult, accept, "allow-public-dns")
	if len(dnsQueryResult.Trace) != 2 {
		t.Fatalf("len(dnsQueryResult.Trace) = %d; want 2", len(dnsQueryResult.Trace))
	}

	expectMatchResult(t, outsiderResult, drop, "drop-all")
	if len(outsiderResult.Trace) != 3 {
		t.Fatalf("len(outsiderResult.Trace) = %d; want 3", len(outsiderResult.Trace))
	}

	if got := allowAdminWeb.PacketCount(); got != 1 {
		t.Errorf("allowAdminWeb.PacketCount() = %d; want 1", got)
	}
	if got := allowDNS.PacketCount(); got != 1 {
		t.Errorf("allowDNS.PacketCount() = %d; want 1", got)
	}
	if got := dropAll.PacketCount(); got != 1 {
		t.Errorf("dropAll.PacketCount() = %d; want 1", got)
	}
}

func TestOrderedRulesAndUndecidedVerdict(t *testing.T) {
	accept := mustParseAction(t, "accept")
	drop := mustParseAction(t, "drop")
	tcp := mustParseProto(t, "tcp")
	appPort := mustParsePort(t, "8080")

	dropApp, err := filter.NewRule(filter.RuleConfig{
		Name:     "drop-app",
		Order:    20,
		DstPorts: []uint16{appPort.Resolve()},
		Protos:   []proto.Proto{tcp},
		Action:   drop,
	})
	if err != nil {
		t.Fatalf("NewRule unexpected error: %v", err)
	}

	allowTrustedApp, err := filter.NewRule(filter.RuleConfig{
		Name:     "allow-trusted-app",
		Order:    10,
		SrcNets:  []string{"192.0.2.0/24"},
		DstPorts: []uint16{appPort.Resolve()},
		Protos:   []proto.Proto{tcp},
		Action:   accept,
	})
	if err != nil {
		t.Fatalf("NewRule unexpected error: %v", err)
	}

	engine, err := filter.New(filter.Config{
		Rules: []*filter.Rule{dropApp, allowTrustedApp},
	})
	if err != nil {
		t.Fatalf("filter.New unexpected error: %v", err)
	}

	trustedPkt := &packet.Packet{
		Src:   netip.MustParseAddrPort("192.0.2.25:45000"),
		Dst:   netip.AddrPortFrom(netip.MustParseAddr("198.51.100.10"), appPort.Resolve()),
		Proto: tcp,
	}
	unmatchedPkt := &packet.Packet{
		Src:   netip.MustParseAddrPort("198.51.100.5:45001"),
		Dst:   netip.MustParseAddrPort("198.51.100.10:9090"),
		Proto: tcp,
	}

	trustedResult, err := engine.Evaluate(trustedPkt)
	if err != nil {
		t.Fatalf("Evaluate(trustedPkt) unexpected error: %v", err)
	}
	expectMatchResult(t, trustedResult, accept, "allow-trusted-app")
	if len(trustedResult.Trace) != 1 {
		t.Fatalf("len(trustedResult.Trace) = %d; want 1", len(trustedResult.Trace))
	}

	unmatchedResult, err := engine.Evaluate(unmatchedPkt)
	if err != nil {
		t.Fatalf("Evaluate(unmatchedPkt) unexpected error: %v", err)
	}
	if unmatchedResult.Verdict != filter.Undecided {
		t.Errorf("unmatchedResult.Verdict = %v; want %v", unmatchedResult.Verdict, filter.Undecided)
	}
	if len(unmatchedResult.Trace) != 2 {
		t.Fatalf("len(unmatchedResult.Trace) = %d; want 2", len(unmatchedResult.Trace))
	}

	if got := allowTrustedApp.PacketCount(); got != 1 {
		t.Errorf("allowTrustedApp.PacketCount() = %d; want 1", got)
	}
	if got := dropApp.PacketCount(); got != 0 {
		t.Errorf("dropApp.PacketCount() = %d; want 0", got)
	}
}
