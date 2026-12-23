package scenarios

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/gopacket/gopacket/layers"
	"github.com/mazdakn/darkoob/fv/lab"
)

// TestDarkoobPCAPReplay verifies end-to-end across Docker containers:
//   - live UDP proxy forwarding with an io.pcap tap
//   - offline io.pcap_reader -> transform.filter -> io.pcap replay
func TestDarkoobPCAPReplay(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	topo := lab.New(t)

	netReplay, err := topo.CreateNetwork(ctx, "net-pcap-replay", "172.30.60.0/24", "172.30.60.1")
	if err != nil {
		t.Fatalf("create net-pcap-replay: %v", err)
	}

	client, err := topo.CreateNode(ctx, "dk-replay-client", lab.NodeConfig{
		Networks: []lab.NetworkAttachment{{Network: netReplay, IPv4: "172.30.60.10"}},
	})
	if err != nil {
		t.Fatalf("create client: %v", err)
	}
	gateway, err := topo.CreateNode(ctx, "dk-replay-gateway", lab.NodeConfig{
		Networks: []lab.NetworkAttachment{{Network: netReplay, IPv4: "172.30.60.254"}},
	})
	if err != nil {
		t.Fatalf("create gateway: %v", err)
	}
	upstream, err := topo.CreateNode(ctx, "dk-replay-upstream", lab.NodeConfig{
		Networks: []lab.NetworkAttachment{{Network: netReplay, IPv4: "172.30.60.20"}},
	})
	if err != nil {
		t.Fatalf("create upstream: %v", err)
	}

	if _, err := upstream.StartDarkoobEcho(ctx, "upstream", "172.30.60.20:9001", "up:"); err != nil {
		t.Fatalf("start upstream echo: %v", err)
	}

	capturedPath := "/tmp/live-captured.pcap"
	gatewayCfg := fmt.Sprintf(`
edge = io.udp_server("edge", listen = "172.30.60.254:9000")
up   = io.udp_client("up", remote = "172.30.60.20:9001", bidirectional = True)
tap  = io.pcap("tap", path = %q, link_type = "raw", sync = True)
fwd  = fanout("fwd_tap", branches = [up, tap])

chain("forward", input = edge, output = fwd)
chain("reverse", input = up.reply, output = edge.reply)
`, capturedPath)

	gwProc, err := gateway.StartDarkoob(ctx, "replay-gateway", gatewayCfg, "darkoob started")
	if err != nil {
		t.Fatalf("start gateway: %v", err)
	}

	// 1. Send two UDP messages through the gateway so both are captured in the tap pcap.
	for i, msg := range []string{"ok-1", "ok-2"} {
		out, err := client.Exec(ctx, []string{
			"sh", "-c", fmt.Sprintf("printf '%s' | nc -u -w 1 172.30.60.254 9000", msg),
		})
		if err != nil {
			t.Fatalf("packet %d failed: %v\n%s", i+1, err, out)
		}
		if want := "up:" + msg; out != want {
			t.Fatalf("packet %d reply = %q; want %q", i+1, out, want)
		}
	}

	// 2. Stop gateway, then run offline io.pcap_reader -> filter -> io.pcap replay inside container.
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
