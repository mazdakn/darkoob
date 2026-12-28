package filter_test

import (
	"context"
	"net/netip"
	"testing"

	"github.com/mazdakn/darkoob/engine"
	"github.com/mazdakn/darkoob/modules/transform/filter"
	"github.com/mazdakn/darkoob/net/packet"
	"github.com/mazdakn/darkoob/net/proto"
)

func expectProcessResult(t *testing.T, flt *filter.Filter, pkt *packet.Packet, wantAction engine.Action, wantRule string, wantTraceLen int) {
	t.Helper()
	out, act, err := flt.Process(context.Background(), pkt)
	if err != nil {
		t.Fatalf("Process(%s) unexpected error: %v", pkt.Name, err)
	}
	if act != wantAction {
		t.Errorf("Process(%s) action = %v; want %v", pkt.Name, act, wantAction)
	}
	if wantAction == engine.Continue && out != pkt {
		t.Errorf("Process(%s) returned %p; want %p", pkt.Name, out, pkt)
	}
	if wantAction == engine.Drop && out != nil {
		t.Errorf("Process(%s) returned non-nil packet on Drop", pkt.Name)
	}
	rawTrace, ok := pkt.GetMeta(filter.TraceMetaKey)
	if !ok {
		t.Fatalf("Process(%s): missing trace metadata", pkt.Name)
	}
	trace := rawTrace.([]*filter.Rule)
	if len(trace) != wantTraceLen {
		t.Fatalf("Process(%s): len(trace) = %d; want %d", pkt.Name, len(trace), wantTraceLen)
	}
	if wantRule != "" {
		if last := trace[len(trace)-1].Name(); last != wantRule {
			t.Errorf("Process(%s): last trace rule = %q; want %q", pkt.Name, last, wantRule)
		}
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

func TestPolicyAcrossPublicPackages(t *testing.T) {
	accept := mustParseAction(t, "accept")
	drop := mustParseAction(t, "drop")
	tcp := mustParseProto(t, "tcp")
	udp := mustParseProto(t, "udp")

	allowAdminWeb, err := filter.NewRule(filter.RuleConfig{
		Name: "allow-admin-web",
		Match: filter.Criteria{
			SrcNets:   []string{"10.0.0.0/8"},
			SrcIfaces: []string{"mgmt0"},
			DstPorts:  []uint16{80, 443},
			Protos:    []proto.Proto{tcp},
		},
		Action: accept,
	})
	if err != nil {
		t.Fatalf("NewRule unexpected error: %v", err)
	}

	allowDNS, err := filter.NewRule(filter.RuleConfig{
		Name: "allow-public-dns",
		Match: filter.Criteria{
			DstAddrPorts: []string{"8.8.8.8:53"},
			Protos:       []proto.Proto{udp},
		},
		Action: accept,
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

	flt, err := filter.New(filter.Config{
		Trace: true,
		Rules: []*filter.Rule{allowAdminWeb, allowDNS, dropAll},
	})
	if err != nil {
		t.Fatalf("filter.New unexpected error: %v", err)
	}

	request := &packet.Packet{
		Name:         "admin-request",
		Src:          netip.MustParseAddrPort("10.1.2.3:42424"),
		Dst:          netip.MustParseAddrPort("172.16.0.10:443"),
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

	expectProcessResult(t, flt, request, engine.Continue, "allow-admin-web", 1)
	expectProcessResult(t, flt, dnsQuery, engine.Continue, "allow-public-dns", 2)
	expectProcessResult(t, flt, outsider, engine.Drop, "drop-all", 3)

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

	dropApp, err := filter.NewRule(filter.RuleConfig{
		Name:  "drop-app",
		Order: 20,
		Match: filter.Criteria{
			DstPorts: []uint16{8080},
			Protos:   []proto.Proto{tcp},
		},
		Action: drop,
	})
	if err != nil {
		t.Fatalf("NewRule unexpected error: %v", err)
	}

	allowTrustedApp, err := filter.NewRule(filter.RuleConfig{
		Name:  "allow-trusted-app",
		Order: 10,
		Match: filter.Criteria{
			SrcNets:  []string{"192.0.2.0/24"},
			DstPorts: []uint16{8080},
			Protos:   []proto.Proto{tcp},
		},
		Action: accept,
	})
	if err != nil {
		t.Fatalf("NewRule unexpected error: %v", err)
	}

	flt, err := filter.New(filter.Config{
		DefaultAction: drop,
		Trace:         true,
		Rules:         []*filter.Rule{dropApp, allowTrustedApp},
	})
	if err != nil {
		t.Fatalf("filter.New unexpected error: %v", err)
	}

	trustedPkt := &packet.Packet{
		Name:  "trusted",
		Src:   netip.MustParseAddrPort("192.0.2.25:45000"),
		Dst:   netip.MustParseAddrPort("198.51.100.10:8080"),
		Proto: tcp,
	}
	unmatchedPkt := &packet.Packet{
		Name:  "unmatched",
		Src:   netip.MustParseAddrPort("198.51.100.5:45001"),
		Dst:   netip.MustParseAddrPort("198.51.100.10:9090"),
		Proto: tcp,
	}

	expectProcessResult(t, flt, trustedPkt, engine.Continue, "allow-trusted-app", 1)
	expectProcessResult(t, flt, unmatchedPkt, engine.Drop, "", 2)

	if got := allowTrustedApp.PacketCount(); got != 1 {
		t.Errorf("allowTrustedApp.PacketCount() = %d; want 1", got)
	}
	if got := dropApp.PacketCount(); got != 0 {
		t.Errorf("dropApp.PacketCount() = %d; want 0", got)
	}
}
