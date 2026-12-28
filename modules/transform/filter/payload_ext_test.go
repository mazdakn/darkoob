package filter_test

import (
	"net/netip"
	"testing"

	"github.com/mazdakn/darkoob/engine"
	"github.com/mazdakn/darkoob/modules/transform/filter"
	"github.com/mazdakn/darkoob/net/packet"
	"github.com/mazdakn/darkoob/net/proto"
)

func TestPayloadRegexPolicy(t *testing.T) {
	accept := mustParseAction(t, "accept")
	tcp := mustParseProto(t, "tcp")

	allowAPIKey, err := filter.NewRule(filter.RuleConfig{
		Name: "allow-api-key",
		Match: filter.Criteria{
			Protos:   []proto.Proto{tcp},
			DstPorts: []uint16{8443},
		},
		Payload: `(?i)api_key=[A-Za-z0-9_-]+`,
		Action:  accept,
	})
	if err != nil {
		t.Fatalf("NewRule unexpected error: %v", err)
	}

	dropAll, err := filter.NewRule(filter.RuleConfig{
		Name:   "drop-all",
		Action: filter.Drop,
	})
	if err != nil {
		t.Fatalf("NewRule unexpected error: %v", err)
	}

	flt, err := filter.New(filter.Config{
		Trace: true,
		Rules: []*filter.Rule{allowAPIKey, dropAll},
	})
	if err != nil {
		t.Fatalf("filter.New unexpected error: %v", err)
	}

	allowed := &packet.Packet{
		Name:    "allowed-api-request",
		Src:     netip.MustParseAddrPort("192.0.2.10:54000"),
		Dst:     netip.MustParseAddrPort("198.51.100.25:8443"),
		Proto:   proto.TCP,
		Payload: []byte("GET /v1/data?api_key=test-123 HTTP/1.1"),
	}

	blocked := &packet.Packet{
		Name:    "blocked-api-request",
		Src:     netip.MustParseAddrPort("192.0.2.11:54001"),
		Dst:     netip.MustParseAddrPort("198.51.100.25:8443"),
		Proto:   proto.TCP,
		Payload: []byte("GET /v1/data HTTP/1.1"),
	}

	expectProcessResult(t, flt, allowed, engine.Continue, "allow-api-key", 1)
	expectProcessResult(t, flt, blocked, engine.Drop, "drop-all", 2)

	if got := allowAPIKey.PacketCount(); got != 1 {
		t.Errorf("allowAPIKey.PacketCount() = %d; want 1", got)
	}
	if got := dropAll.PacketCount(); got != 1 {
		t.Errorf("dropAll.PacketCount() = %d; want 1", got)
	}
}
