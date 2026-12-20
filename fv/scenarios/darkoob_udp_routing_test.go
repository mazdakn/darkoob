package scenarios

import (
	"context"
	"testing"
	"time"

	"github.com/mazdakn/darkoob/fv/lab"
)

// TestDarkoobUDPRoutedFanOut verifies darkoob's routed fanout (mode="route")
// dispatching packets to distinct backend containers based on payload matching,
// with a multi-input fan_in reverse chain merging replies back to the client.
func TestDarkoobUDPRoutedFanOut(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	topo := lab.New(t)

	netRoute, err := topo.CreateNetwork(ctx, "net-udp-route", "172.30.30.0/24", "172.30.30.1")
	if err != nil {
		t.Fatalf("create net-udp-route: %v", err)
	}

	client, err := topo.CreateNode(ctx, "dk-route-client", lab.NodeConfig{
		Networks: []lab.NetworkAttachment{{Network: netRoute, IPv4: "172.30.30.10"}},
	})
	if err != nil {
		t.Fatalf("create client node: %v", err)
	}
	router, err := topo.CreateNode(ctx, "dk-route-router", lab.NodeConfig{
		Networks: []lab.NetworkAttachment{{Network: netRoute, IPv4: "172.30.30.254"}},
	})
	if err != nil {
		t.Fatalf("create router node: %v", err)
	}
	backendA, err := topo.CreateNode(ctx, "dk-route-backend-a", lab.NodeConfig{
		Networks: []lab.NetworkAttachment{{Network: netRoute, IPv4: "172.30.30.21"}},
	})
	if err != nil {
		t.Fatalf("create backend-a node: %v", err)
	}
	backendB, err := topo.CreateNode(ctx, "dk-route-backend-b", lab.NodeConfig{
		Networks: []lab.NetworkAttachment{{Network: netRoute, IPv4: "172.30.30.22"}},
	})
	if err != nil {
		t.Fatalf("create backend-b node: %v", err)
	}

	if _, err := backendA.StartDarkoobEcho(ctx, "backend-a", "172.30.30.21:9100", "backendA:"); err != nil {
		t.Fatalf("start backend-a echo: %v", err)
	}
	if _, err := backendB.StartDarkoobEcho(ctx, "backend-b", "172.30.30.22:9200", "backendB:"); err != nil {
		t.Fatalf("start backend-b echo: %v", err)
	}

	routerCfg := `
edge = io.udp_server("edge", listen = "172.30.30.254:9000")
up_a = io.udp_client("up_a", remote = "172.30.30.21:9100", bidirectional = True)
up_b = io.udp_client("up_b", remote = "172.30.30.22:9200", bidirectional = True)

dispatch = fanout(
    "dispatch",
    mode = "route",
    routes = [
        route(to = up_a, name = "alpha", payload = "^alpha:"),
    ],
    default = up_b,
)

chain("forward", input = edge, output = dispatch)
chain("reverse", inputs = [up_a.reply, up_b.reply], fan_in = True, output = edge.reply)
`
	if _, err := router.StartDarkoob(ctx, "router", routerCfg, "udp listener active"); err != nil {
		t.Fatalf("start darkoob router: %v", err)
	}

	// Matching payload routes to backend-a.
	outA, err := client.Exec(ctx, []string{"sh", "-c", "printf 'alpha:123' | nc -u -w 1 172.30.30.254 9000"})
	if err != nil {
		t.Fatalf("alpha UDP send failed: %v\n%s", err, outA)
	}
	if outA != "backendA:alpha:123" {
		t.Fatalf("alpha reply = %q, want %q", outA, "backendA:alpha:123")
	}

	// Non-matching payload hits default route -> backend-b.
	outB, err := client.Exec(ctx, []string{"sh", "-c", "printf 'beta:456' | nc -u -w 1 172.30.30.254 9000"})
	if err != nil {
		t.Fatalf("beta UDP send failed: %v\n%s", err, outB)
	}
	if outB != "backendB:beta:456" {
		t.Fatalf("beta reply = %q, want %q", outB, "backendB:beta:456")
	}
}
