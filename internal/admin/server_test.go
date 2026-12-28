package admin_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"testing"

	"github.com/mazdakn/darkoob/engine"
	"github.com/mazdakn/darkoob/internal/admin"
	"github.com/mazdakn/darkoob/modules/transform/filter"
	"github.com/mazdakn/darkoob/net/flow"
	"github.com/mazdakn/darkoob/net/packet"
	"github.com/mazdakn/darkoob/net/proto"
)

func TestAdminServerMetricsFlowsAndHealthz(t *testing.T) {
	tbl, err := flow.NewTable(flow.TableConfig{})
	if err != nil {
		t.Fatalf("NewTable: %v", err)
	}
	defer func() { _ = tbl.Close() }()

	tup := flow.Tuple{
		Proto: proto.UDP,
		Src:   netip.MustParseAddrPort("10.0.0.1:40000"),
		Dst:   netip.MustParseAddrPort("10.0.0.2:53"),
	}
	f, _, _, err := tbl.Track(context.Background(), tup, 42, []byte("dns"))
	if err != nil {
		t.Fatalf("Track: %v", err)
	}
	f.SetMeta("tier", "gold")

	dropRule, err := filter.NewRule(filter.RuleConfig{
		Name:    "drop-bad",
		Match:   filter.Criteria{Protos: []proto.Proto{proto.UDP}},
		Payload: "bad",
		Action:  filter.Drop,
	})
	if err != nil {
		t.Fatalf("NewRule: %v", err)
	}
	flt, err := filter.New(filter.Config{
		Name:          "ingress",
		DefaultAction: filter.Accept,
		Rules:         []*filter.Rule{dropRule},
	})
	if err != nil {
		t.Fatalf("filter.New: %v", err)
	}

	ch, err := engine.NewChain(engine.ChainConfig{
		Name:         "main",
		Transformers: []engine.Transformer{flt},
	})
	if err != nil {
		t.Fatalf("NewChain: %v", err)
	}
	_ = ch.Write(context.Background(), &packet.Packet{Proto: proto.UDP, Payload: []byte("bad"), Size: 3})
	_ = ch.Write(context.Background(), &packet.Packet{Proto: proto.UDP, Payload: []byte("ok"), Size: 2})

	eng := engine.New(engine.Config{Flows: tbl})
	if err := eng.AddChain(ch); err != nil {
		t.Fatalf("AddChain: %v", err)
	}

	srv, err := admin.Start("127.0.0.1:0", eng, nil)
	if err != nil {
		t.Fatalf("admin.Start: %v", err)
	}
	defer func() { _ = srv.Close() }()

	base := "http://" + srv.Addr()

	// /healthz
	resp, err := http.Get(base + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || strings.TrimSpace(string(body)) != "ok" {
		t.Fatalf("/healthz = (%d, %q); want (200, ok)", resp.StatusCode, body)
	}

	// /metrics
	resp, err = http.Get(base + "/metrics")
	if err != nil {
		t.Fatalf("GET /metrics: %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/metrics status = %d; want 200", resp.StatusCode)
	}
	metricsText := string(body)
	for _, want := range []string{
		`darkoob_chain_packets_in_total{chain="main"} 2`,
		`darkoob_chain_packets_dropped_total{chain="main"} 1`,
		`darkoob_chain_packets_out_total{chain="main"} 1`,
		`darkoob_flows_active 1`,
		`darkoob_filter_rule_packets_total{action="drop",filter="ingress",rule="drop-bad"} 1`,
		`darkoob_filter_rule_bytes_total{action="drop",filter="ingress",rule="drop-bad"} 3`,
	} {
		if !strings.Contains(metricsText, want) {
			t.Errorf("metrics missing %q:\n%s", want, metricsText)
		}
	}

	// /debug/flows
	resp, err = http.Get(base + "/debug/flows?limit=10")
	if err != nil {
		t.Fatalf("GET /debug/flows: %v", err)
	}
	var snaps []flow.Snapshot
	if err := json.NewDecoder(resp.Body).Decode(&snaps); err != nil {
		_ = resp.Body.Close()
		t.Fatalf("decode /debug/flows: %v", err)
	}
	_ = resp.Body.Close()
	if len(snaps) != 1 || snaps[0].Proto != "udp" || snaps[0].Meta["tier"] != "gold" {
		t.Fatalf("unexpected flows snapshot: %+v", snaps)
	}

	// /debug/flows with meta=false omits flow metadata.
	resp, err = http.Get(base + "/debug/flows?limit=10&meta=false")
	if err != nil {
		t.Fatalf("GET /debug/flows?meta=false: %v", err)
	}
	snaps = nil
	if err := json.NewDecoder(resp.Body).Decode(&snaps); err != nil {
		_ = resp.Body.Close()
		t.Fatalf("decode /debug/flows?meta=false: %v", err)
	}
	_ = resp.Body.Close()
	if len(snaps) != 1 || len(snaps[0].Meta) != 0 {
		t.Fatalf("expected empty meta with meta=false, got: %+v", snaps)
	}

	// Invalid meta parameter returns 400.
	resp, err = http.Get(base + "/debug/flows?meta=bogus")
	if err != nil {
		t.Fatalf("GET /debug/flows?meta=bogus: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("meta=bogus status = %d; want 400", resp.StatusCode)
	}

	// Invalid or non-positive limits return 400.
	for _, q := range []string{"nope", "0", "-5"} {
		resp, err = http.Get(base + "/debug/flows?limit=" + q)
		if err != nil {
			t.Fatalf("GET /debug/flows?limit=%s: %v", q, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("limit=%s status = %d; want 400", q, resp.StatusCode)
		}
	}

	// Oversized request headers are rejected with 431.
	req, err := http.NewRequest(http.MethodGet, base+"/healthz", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("X-Pad", strings.Repeat("a", 80<<10))
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("oversized header request: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusRequestHeaderFieldsTooLarge {
		t.Fatalf("oversized header status = %d; want 431", resp.StatusCode)
	}
}

func TestAdminServerWarnsOnNonLoopbackBind(t *testing.T) {
	eng := engine.New(engine.Config{})

	var loopbackLogs bytes.Buffer
	loopbackLogger := slog.New(slog.NewTextHandler(&loopbackLogs, &slog.HandlerOptions{Level: slog.LevelWarn}))
	loopSrv, err := admin.Start("127.0.0.1:0", eng, loopbackLogger)
	if err != nil {
		t.Fatalf("admin.Start loopback: %v", err)
	}
	_ = loopSrv.Close()
	if loopbackLogs.Len() != 0 {
		t.Fatalf("expected no warning on loopback bind, got: %q", loopbackLogs.String())
	}

	var wildLogs bytes.Buffer
	wildLogger := slog.New(slog.NewTextHandler(&wildLogs, &slog.HandlerOptions{Level: slog.LevelWarn}))
	wildSrv, err := admin.Start("0.0.0.0:0", eng, wildLogger)
	if err != nil {
		t.Fatalf("admin.Start wildcard: %v", err)
	}
	_ = wildSrv.Close()
	if !strings.Contains(wildLogs.String(), "non-loopback") {
		t.Fatalf("expected non-loopback warning, got: %q", wildLogs.String())
	}
}
