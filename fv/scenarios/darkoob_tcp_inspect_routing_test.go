package scenarios

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/mazdakn/darkoob/fv/lab"
)

// TestDarkoobTCPInspectRoutingAndAdmin verifies an end-to-end L4 TCP L7-aware
// gateway across Docker containers combining:
//   - io.tcp_server and bidirectional io.tcp_client
//   - transform.inspect (HTTP Host extraction persisted to flow metadata)
//   - transform.filter dropping flows matched by flow_meta
//   - routed fanout dispatching by flow_meta with a fan_in reverse chain
//   - engine(metrics_addr = ...) serving /healthz, /metrics, and /debug/flows
func TestDarkoobTCPInspectRoutingAndAdmin(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	topo := lab.New(t)

	netTCP, err := topo.CreateNetwork(ctx, "net-tcp-l7", "172.30.50.0/24", "172.30.50.1")
	if err != nil {
		t.Fatalf("create net-tcp-l7: %v", err)
	}

	client, err := topo.CreateNode(ctx, "dk-tcp-client", lab.NodeConfig{
		Networks: []lab.NetworkAttachment{{Network: netTCP, IPv4: "172.30.50.10"}},
	})
	if err != nil {
		t.Fatalf("create client: %v", err)
	}
	gateway, err := topo.CreateNode(ctx, "dk-tcp-gateway", lab.NodeConfig{
		Networks: []lab.NetworkAttachment{{Network: netTCP, IPv4: "172.30.50.254"}},
	})
	if err != nil {
		t.Fatalf("create gateway: %v", err)
	}
	apiNode, err := topo.CreateNode(ctx, "dk-tcp-api", lab.NodeConfig{
		Networks: []lab.NetworkAttachment{{Network: netTCP, IPv4: "172.30.50.21"}},
	})
	if err != nil {
		t.Fatalf("create api node: %v", err)
	}
	webNode, err := topo.CreateNode(ctx, "dk-tcp-web", lab.NodeConfig{
		Networks: []lab.NetworkAttachment{{Network: netTCP, IPv4: "172.30.50.22"}},
	})
	if err != nil {
		t.Fatalf("create web node: %v", err)
	}

	// Start pure-darkoob TCP echo backends on api and web nodes.
	apiBackendCfg := `
srv = io.tcp_server("srv", listen = "172.30.50.21:9100")
ec  = transform.echo("ec", prefix = "API:")
chain("echo", input = srv, transforms = [ec], output = srv.reply)
`
	if _, err := apiNode.StartDarkoob(ctx, "api-echo", apiBackendCfg, "tcp listener active"); err != nil {
		t.Fatalf("start api tcp echo: %v", err)
	}
	webBackendCfg := `
srv = io.tcp_server("srv", listen = "172.30.50.22:9200")
ec  = transform.echo("ec", prefix = "WEB:")
chain("echo", input = srv, transforms = [ec], output = srv.reply)
`
	if _, err := webNode.StartDarkoob(ctx, "web-echo", webBackendCfg, "tcp listener active"); err != nil {
		t.Fatalf("start web tcp echo: %v", err)
	}

	gatewayCfg := `
engine(metrics_addr = "172.30.50.254:9100")
flows(tcp_timeout = "60s")

edge   = io.tcp_server("edge", listen = "172.30.50.254:8080")
api_up = io.tcp_client("api_up", remote = "172.30.50.21:9100", bidirectional = True)
web_up = io.tcp_client("web_up", remote = "172.30.50.22:9200", bidirectional = True)

l7  = transform.inspect("l7", protocols = ["http"], tag_flow = True)
flt = transform.filter(
    "block_hosts",
    default_action = "accept",
    rules = [
        rule(name = "drop-blocked", flow_meta = {"http.host": "blocked.local"}, action = "drop"),
    ],
)

dispatch = fanout(
    "http_router",
    routes = [
        route(to = api_up, name = "api", flow_meta = {"http.host": "api.local"}),
    ],
    default = web_up,
)

chain("forward", input = edge, transforms = [l7, flt], output = dispatch)
chain("reverse", input = [api_up.reply, web_up.reply], fan_in = True, output = edge.reply)
`
	if _, err := gateway.StartDarkoob(ctx, "tcp-gateway", gatewayCfg, "tcp listener active"); err != nil {
		t.Fatalf("start tcp gateway: %v", err)
	}

	// 1. Host: api.local routes to API backend.
	apiOut, err := client.Exec(ctx, []string{
		"sh", "-c", "printf 'GET /v1 HTTP/1.1\\r\\nHost: api.local\\r\\n\\r\\n' | nc -w 1 172.30.50.254 8080",
	})
	if err != nil {
		t.Fatalf("api.local TCP request failed: %v\n%s", err, apiOut)
	}
	if !strings.HasPrefix(apiOut, "API:GET /v1 HTTP/1.1") {
		t.Fatalf("api.local reply = %q; want API: prefix", apiOut)
	}

	// 2. Host: www.local falls through to default WEB backend.
	webOut, err := client.Exec(ctx, []string{
		"sh", "-c", "printf 'GET / HTTP/1.1\\r\\nHost: www.local\\r\\n\\r\\n' | nc -w 1 172.30.50.254 8080",
	})
	if err != nil {
		t.Fatalf("www.local TCP request failed: %v\n%s", err, webOut)
	}
	if !strings.HasPrefix(webOut, "WEB:GET / HTTP/1.1") {
		t.Fatalf("www.local reply = %q; want WEB: prefix", webOut)
	}

	// 3. Host: blocked.local is dropped by flow_meta filter rule.
	blockedOut, _ := client.Exec(ctx, []string{
		"sh", "-c", "printf 'GET /secret HTTP/1.1\\r\\nHost: blocked.local\\r\\n\\r\\n' | nc -w 1 172.30.50.254 8080",
	})
	if blockedOut != "" {
		t.Fatalf("expected blocked.local to be dropped, got %q", blockedOut)
	}

	// 4. Verify live /healthz, /metrics, and /debug/flows from the admin server.
	health, err := client.Exec(ctx, []string{"wget", "-qO-", "http://172.30.50.254:9100/healthz"})
	if err != nil || health != "ok" {
		t.Fatalf("/healthz = (%q, %v); want (ok, nil)", health, err)
	}

	metrics, err := client.Exec(ctx, []string{"wget", "-qO-", "http://172.30.50.254:9100/metrics"})
	if err != nil {
		t.Fatalf("GET /metrics: %v", err)
	}
	for _, want := range []string{
		`darkoob_inspect_packets_total{inspect="l7",proto="http"} 3`,
		`darkoob_filter_rule_packets_total{action="drop",filter="block_hosts",rule="drop-blocked"} 1`,
		`darkoob_flows_active 3`,
	} {
		if !strings.Contains(metrics, want) {
			t.Errorf("/metrics missing %q:\n%s", want, metrics)
		}
	}

	flowsJSON, err := client.Exec(ctx, []string{"wget", "-qO-", "http://172.30.50.254:9100/debug/flows"})
	if err != nil {
		t.Fatalf("GET /debug/flows: %v", err)
	}
	var snaps []struct {
		Proto string         `json:"proto"`
		State string         `json:"state"`
		Meta  map[string]any `json:"meta"`
	}
	if err := json.Unmarshal([]byte(flowsJSON), &snaps); err != nil {
		t.Fatalf("unmarshal /debug/flows: %v\n%s", err, flowsJSON)
	}
	foundAPI := false
	for _, s := range snaps {
		if s.Proto == "tcp" && s.State == "established" && s.Meta["http.host"] == "api.local" {
			foundAPI = true
			break
		}
	}
	if !foundAPI {
		t.Fatalf("expected established TCP flow with http.host=api.local in /debug/flows:\n%s", flowsJSON)
	}
}
