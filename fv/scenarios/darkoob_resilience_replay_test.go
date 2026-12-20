package scenarios

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/gopacket/gopacket/layers"
	"github.com/mazdakn/darkoob/fv/lab"
)

// TestDarkoobRateLimitImpairAndPCAPReplay verifies end-to-end across Docker
// containers:
//   - transform.ratelimit (sliding window per src_ip dropping excess traffic)
//   - transform.impair (deterministic single-bit corruption + latency injection)
//   - live Prometheus /metrics counters for ratelimit and impair
//   - io.pcap tap followed by offline io.pcap_reader -> transform.filter -> io.pcap replay
func TestDarkoobRateLimitImpairAndPCAPReplay(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	topo := lab.New(t)

	netRes, err := topo.CreateNetwork(ctx, "net-resilience", "172.30.60.0/24", "172.30.60.1")
	if err != nil {
		t.Fatalf("create net-resilience: %v", err)
	}

	client, err := topo.CreateNode(ctx, "dk-res-client", lab.NodeConfig{
		Networks: []lab.NetworkAttachment{{Network: netRes, IPv4: "172.30.60.10"}},
	})
	if err != nil {
		t.Fatalf("create client: %v", err)
	}
	gateway, err := topo.CreateNode(ctx, "dk-res-gateway", lab.NodeConfig{
		Networks: []lab.NetworkAttachment{{Network: netRes, IPv4: "172.30.60.254"}},
	})
	if err != nil {
		t.Fatalf("create gateway: %v", err)
	}
	upstream, err := topo.CreateNode(ctx, "dk-res-upstream", lab.NodeConfig{
		Networks: []lab.NetworkAttachment{{Network: netRes, IPv4: "172.30.60.20"}},
	})
	if err != nil {
		t.Fatalf("create upstream: %v", err)
	}

	if _, err := upstream.StartDarkoobEcho(ctx, "upstream", "172.30.60.20:9001", "up:"); err != nil {
		t.Fatalf("start upstream echo: %v", err)
	}

	capturedPath := "/tmp/live-captured.pcap"
	gatewayCfg := fmt.Sprintf(`
engine(metrics_addr = "172.30.60.254:9100")

# Port 9000: sliding-window rate limiter (max 2 packets / 5s per src_ip) + pcap tap.
edge_rl = io.udp_server("edge_rl", listen = "172.30.60.254:9000")
up_rl   = io.udp_client("up_rl", remote = "172.30.60.20:9001", bidirectional = True)
rl      = transform.ratelimit("lim", scope = "src_ip", window = "5s", max_packets = 2)
tap     = io.pcap("tap", path = %q, link_type = "raw", sync = True)
fwd_rl  = fanout("fwd_rl", branches = [up_rl, tap])

chain("rl_fwd", input = edge_rl, transforms = [rl], output = fwd_rl)
chain("rl_rev", input = up_rl.reply, output = edge_rl.reply)

# Port 9001: fault injector (100%% single-bit corruption + 15ms delay).
edge_im = io.udp_server("edge_im", listen = "172.30.60.254:9001")
up_im   = io.udp_client("up_im", remote = "172.30.60.20:9001", bidirectional = True)
chaos   = transform.impair("chaos", corrupt_rate = 1.0, delay = "15ms", seed = 42)

chain("im_fwd", input = edge_im, transforms = [chaos], output = up_im)
chain("im_rev", input = up_im.reply, output = edge_im.reply)
`, capturedPath)

	gwProc, err := gateway.StartDarkoob(ctx, "res-gateway", gatewayCfg, "darkoob started")
	if err != nil {
		t.Fatalf("start resilience gateway: %v", err)
	}

	// 1. Sliding-window rate limiter admits first 2 packets and drops the 3rd.
	for i, msg := range []string{"ok-1", "ok-2"} {
		out, err := client.Exec(ctx, []string{
			"sh", "-c", fmt.Sprintf("printf '%s' | nc -u -w 1 172.30.60.254 9000", msg),
		})
		if err != nil {
			t.Fatalf("rl packet %d failed: %v\n%s", i+1, err, out)
		}
		if want := "up:" + msg; out != want {
			t.Fatalf("rl packet %d reply = %q; want %q", i+1, out, want)
		}
	}
	droppedOut, _ := client.Exec(ctx, []string{
		"sh", "-c", "printf 'ok-3' | nc -u -w 1 172.30.60.254 9000",
	})
	if droppedOut != "" {
		t.Fatalf("expected 3rd packet to be dropped by ratelimit, got %q", droppedOut)
	}

	// 2. Fault injector delays and corrupts the payload.
	impairOut, err := client.Exec(ctx, []string{
		"sh", "-c", "printf 'clean-payload' | nc -u -w 1 172.30.60.254 9001",
	})
	if err != nil {
		t.Fatalf("impair UDP request failed: %v\n%s", err, impairOut)
	}
	if !strings.HasPrefix(impairOut, "up:") || impairOut == "up:clean-payload" {
		t.Fatalf("expected corrupted echoed payload with up: prefix, got %q", impairOut)
	}

	// 3. Check Prometheus metrics for both ratelimit and impair.
	metrics, err := client.Exec(ctx, []string{"wget", "-qO-", "http://172.30.60.254:9100/metrics"})
	if err != nil {
		t.Fatalf("GET /metrics: %v", err)
	}
	for _, want := range []string{
		`darkoob_ratelimit_packets_allowed_total{ratelimit="lim",scope="src_ip"} 2`,
		`darkoob_ratelimit_packets_dropped_total{ratelimit="lim",scope="src_ip"} 1`,
		`darkoob_impair_packets_delayed_total{impair="chaos"} 1`,
		`darkoob_impair_packets_corrupted_total{impair="chaos"} 1`,
	} {
		if !strings.Contains(metrics, want) {
			t.Errorf("/metrics missing %q:\n%s", want, metrics)
		}
	}

	// 4. Stop gateway, then run offline io.pcap_reader -> filter -> io.pcap replay inside container.
	if err := gwProc.Stop(ctx); err != nil {
		t.Fatalf("stop gateway: %v", err)
	}

	replayedPath := "/tmp/replayed.pcap"
	replayCfg := fmt.Sprintf(`
src = io.pcap_reader("src", path = %q)
flt = transform.filter(
    "keep_ok1",
    default_action = "accept",
    rules = [rule(name = "drop-ok2", payload = "ok-2", action = "drop")],
)
out = io.pcap("out", path = %q, link_type = "raw", sync = True)
chain("replay", input = src, transforms = [flt], output = out)
`, capturedPath, replayedPath)

	if err := gateway.Container.CopyToContainer(ctx, []byte(replayCfg), "/tmp/replay.star", 0o600); err != nil {
		t.Fatalf("copy replay.star: %v", err)
	}
	if out, err := gateway.Exec(ctx, []string{"/tmp/darkoob", "run", "-c", "/tmp/replay.star"}); err != nil {
		t.Fatalf("offline pcap replay failed: %v\n%s", err, out)
	}

	pkts, err := gateway.ReadPCAPFile(ctx, replayedPath)
	if err != nil {
		t.Fatalf("ReadPCAPFile(%s): %v", replayedPath, err)
	}
	var payloads []string
	for _, pkt := range pkts {
		if udp, ok := pkt.Layer(layers.LayerTypeUDP).(*layers.UDP); ok {
			payloads = append(payloads, string(udp.Payload))
		}
	}
	if len(payloads) != 1 || payloads[0] != "ok-1" {
		t.Fatalf("replayed pcap payloads = %v; want [ok-1]", payloads)
	}
}
