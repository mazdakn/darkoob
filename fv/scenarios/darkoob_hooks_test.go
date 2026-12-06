package scenarios

import (
	"context"
	"testing"
	"time"

	"github.com/mazdakn/darkoob/fv/lab"
)

// TestDarkoobStarlarkHooks verifies end-to-end Starlark hook execution across
// containers:
//   - io.udp_server "client_accept" hook rejecting a denied client IP and
//     attaching session metadata ("tier" = "gold") for admitted clients;
//   - transform.passthrough "packet" hook reading that session metadata,
//     dropping payloads containing "DROP", and rewriting allowed payloads.
func TestDarkoobStarlarkHooks(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	topo := lab.New(t)

	netHooks, err := topo.CreateNetwork(ctx, "net-udp-hooks", "172.30.40.0/24", "172.30.40.1")
	if err != nil {
		t.Fatalf("create net-udp-hooks: %v", err)
	}

	clientAllowed, err := topo.CreateNode(ctx, "dk-hook-allowed", lab.WithNetwork(netHooks, "172.30.40.10"))
	if err != nil {
		t.Fatalf("create allowed client: %v", err)
	}
	clientDenied, err := topo.CreateNode(ctx, "dk-hook-denied", lab.WithNetwork(netHooks, "172.30.40.20"))
	if err != nil {
		t.Fatalf("create denied client: %v", err)
	}
	gateway, err := topo.CreateNode(ctx, "dk-hook-gateway", lab.WithNetwork(netHooks, "172.30.40.254"))
	if err != nil {
		t.Fatalf("create gateway: %v", err)
	}
	upstream, err := topo.CreateNode(ctx, "dk-hook-upstream", lab.WithNetwork(netHooks, "172.30.40.30"))
	if err != nil {
		t.Fatalf("create upstream: %v", err)
	}

	if _, err := upstream.StartDarkoobEcho(ctx, "upstream", "172.30.40.30:9001", "up:"); err != nil {
		t.Fatalf("start upstream echo: %v", err)
	}

	gatewayCfg := `
admit = hook.starlark("admit", code = """
def hook(ctx):
    if ctx.client_ip == "172.30.40.20":
        return DENY
    ctx.set_meta("tier", "gold")
    return ALLOW
""")

rewrite = hook.starlark("rewrite", code = """
def hook(ctx):
    if "DROP" in ctx.payload:
        return DENY
    tier = ctx.get_meta("tier", "none")
    ctx.payload = tier + ":" + ctx.payload
    return ALLOW
""")

edge = io.udp_server(
    "edge",
    listen = "172.30.40.254:9000",
    hooks = {"client_accept": [admit]},
)
pt = transform.passthrough(
    "inspect",
    hooks = {"packet": [rewrite]},
)
up = io.udp_client("up", remote = "172.30.40.30:9001", bidirectional = True)

chain("forward", input = edge, transforms = [pt], output = up)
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

	// 2. Allowed client sending a payload containing "DROP" is dropped by passthrough hook.
	droppedOut, _ := clientAllowed.Exec(ctx, []string{"sh", "-c", "printf 'please DROP me' | nc -u -w 1 172.30.40.254 9000"})
	if droppedOut != "" {
		t.Fatalf("expected DROP payload to be dropped by passthrough hook, got %q", droppedOut)
	}

	// 3. Denied client is rejected at admission by client_accept hook.
	deniedOut, _ := clientDenied.Exec(ctx, []string{"sh", "-c", "printf 'hi' | nc -u -w 1 172.30.40.254 9000"})
	if deniedOut != "" {
		t.Fatalf("expected denied client to be rejected by client_accept hook, got %q", deniedOut)
	}
}
