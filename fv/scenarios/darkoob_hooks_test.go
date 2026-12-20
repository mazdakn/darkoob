package scenarios

import (
	"context"
	"testing"
	"time"

	"github.com/mazdakn/darkoob/fv/lab"
)

// TestDarkoobStarlarkHooks verifies end-to-end Starlark flow admission and
// packet transformation across containers:
//   - flows(on_create = ...) rejecting a denied client IP and attaching flow
//     metadata ("tier" = "gold") for admitted flows;
//   - transform.starlark reading that flow metadata, dropping payloads
//     containing "DROP", and rewriting allowed payloads.
func TestDarkoobStarlarkHooks(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	topo := lab.New(t)

	netHooks, err := topo.CreateNetwork(ctx, "net-udp-hooks", "172.30.40.0/24", "172.30.40.1")
	if err != nil {
		t.Fatalf("create net-udp-hooks: %v", err)
	}

	clientAllowed, err := topo.CreateNode(ctx, "dk-hook-allowed", lab.NodeConfig{
		Networks: []lab.NetworkAttachment{{Network: netHooks, IPv4: "172.30.40.10"}},
	})
	if err != nil {
		t.Fatalf("create allowed client: %v", err)
	}
	clientDenied, err := topo.CreateNode(ctx, "dk-hook-denied", lab.NodeConfig{
		Networks: []lab.NetworkAttachment{{Network: netHooks, IPv4: "172.30.40.20"}},
	})
	if err != nil {
		t.Fatalf("create denied client: %v", err)
	}
	gateway, err := topo.CreateNode(ctx, "dk-hook-gateway", lab.NodeConfig{
		Networks: []lab.NetworkAttachment{{Network: netHooks, IPv4: "172.30.40.254"}},
	})
	if err != nil {
		t.Fatalf("create gateway: %v", err)
	}
	upstream, err := topo.CreateNode(ctx, "dk-hook-upstream", lab.NodeConfig{
		Networks: []lab.NetworkAttachment{{Network: netHooks, IPv4: "172.30.40.30"}},
	})
	if err != nil {
		t.Fatalf("create upstream: %v", err)
	}

	if _, err := upstream.StartDarkoobEcho(ctx, "upstream", "172.30.40.30:9001", "up:"); err != nil {
		t.Fatalf("start upstream echo: %v", err)
	}

	gatewayCfg := `
flows(
    on_create = """
def on_create(ev):
    if ev.src_ip == "172.30.40.20":
        return DENY
    ev.set_meta("tier", "gold")
    return ALLOW
""",
)

edge = io.udp_server("edge", listen = "172.30.40.254:9000")
rewrite = transform.starlark("inspect", code = """
def transform(pkt):
    if "DROP" in pkt.payload:
        return DROP
    tier = pkt.flow.get_meta("tier", "none") if pkt.flow else "none"
    pkt.payload = tier + ":" + pkt.payload
    return CONTINUE
""")
up = io.udp_client("up", remote = "172.30.40.30:9001", bidirectional = True)

chain("forward", input = edge, transforms = [rewrite], output = up)
chain("reverse", input = up.reply, output = edge.reply)
`
	if _, err := gateway.StartDarkoob(ctx, "gateway", gatewayCfg, "udp listener active"); err != nil {
		t.Fatalf("start darkoob gateway: %v", err)
	}

	// 1. Allowed client is admitted, tagged with tier=gold, rewritten, and echoed.
	out, err := clientAllowed.Exec(ctx, []string{"sh", "-c", "printf 'hi' | nc -u -w 1 172.30.40.254 9000"})
	if err != nil {
		t.Fatalf("allowed client UDP send failed: %v\n%s", err, out)
	}
	if out != "up:gold:hi" {
		t.Fatalf("allowed client reply = %q, want %q", out, "up:gold:hi")
	}

	// 2. Allowed client sending a payload containing "DROP" is dropped by transform.starlark.
	droppedOut, _ := clientAllowed.Exec(ctx, []string{"sh", "-c", "printf 'please DROP me' | nc -u -w 1 172.30.40.254 9000"})
	if droppedOut != "" {
		t.Fatalf("expected DROP payload to be dropped by transform.starlark, got %q", droppedOut)
	}

	// 3. Denied client is rejected at admission by flows on_create hook.
	deniedOut, _ := clientDenied.Exec(ctx, []string{"sh", "-c", "printf 'hi' | nc -u -w 1 172.30.40.254 9000"})
	if deniedOut != "" {
		t.Fatalf("expected denied client to be rejected by flows on_create hook, got %q", deniedOut)
	}
}
