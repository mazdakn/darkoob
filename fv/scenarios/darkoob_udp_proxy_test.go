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

// TestDarkoobUDPProxyAndFilter verifies darkoob acting as a multi-homed
// bidirectional UDP proxy across two isolated subnets with transform.filter
// (source IP + payload regex rules) and a broadcast fanout tapping forwarded
// packets into io.pcap:
//
//	+--------------+          +--------------------------+          +----------------+
//	|  client-a    |          |          proxy           |          |    upstream    |
//	| 172.30.10.10 +--+ net-f | eth0: 172.30.10.254:9000 |  net-b   |  darkoob echo  |
//	+--------------+  +-------+ eth1: 172.30.20.254      +----------+ 172.30.20.10   |
//	+--------------+  |       | (filter + fanout -> pcap)|          |     :9001      |
//	|  client-b    +--+       +--------------------------+          +----------------+
//	| 172.30.10.20 |
//	+--------------+
func TestDarkoobUDPProxyAndFilter(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	topo := lab.New(t)

	netFront, err := topo.CreateNetwork(ctx, "net-udp-front", "172.30.10.0/24", "172.30.10.1")
	if err != nil {
		t.Fatalf("create net-udp-front: %v", err)
	}
	netBack, err := topo.CreateNetwork(ctx, "net-udp-back", "172.30.20.0/24", "172.30.20.1")
	if err != nil {
		t.Fatalf("create net-udp-back: %v", err)
	}

	proxy, err := topo.CreateNode(ctx, "dk-udp-proxy", lab.NodeConfig{
		Networks: []lab.NetworkAttachment{
			{Network: netFront, IPv4: "172.30.10.254"},
			{Network: netBack, IPv4: "172.30.20.254"},
		},
	})
	if err != nil {
		t.Fatalf("create proxy node: %v", err)
	}
	upstream, err := topo.CreateNode(ctx, "dk-udp-upstream", lab.NodeConfig{
		Networks: []lab.NetworkAttachment{{Network: netBack, IPv4: "172.30.20.10"}},
	})
	if err != nil {
		t.Fatalf("create upstream node: %v", err)
	}
	clientA, err := topo.CreateNode(ctx, "dk-udp-client-a", lab.NodeConfig{
		Networks: []lab.NetworkAttachment{{Network: netFront, IPv4: "172.30.10.10"}},
	})
	if err != nil {
		t.Fatalf("create client-a node: %v", err)
	}
	clientB, err := topo.CreateNode(ctx, "dk-udp-client-b", lab.NodeConfig{
		Networks: []lab.NetworkAttachment{{Network: netFront, IPv4: "172.30.10.20"}},
	})
	if err != nil {
		t.Fatalf("create client-b node: %v", err)
	}

	if _, err := upstream.StartDarkoobEcho(ctx, "upstream", "172.30.20.10:9001", "up:"); err != nil {
		t.Fatalf("start upstream echo: %v", err)
	}

	tapPath := "/tmp/proxy-tap.pcap"
	proxyCfg := fmt.Sprintf(`
edge = io.udp_server("edge", listen = "172.30.10.254:9000")
up   = io.udp_client("up", remote = "172.30.20.10:9001", bidirectional = True)
tap  = io.pcap("tap", path = %q, link_type = "raw", sync = True)

flt = transform.filter(
    "ingress",
    default_action = "accept",
    rules = [
        rule(name = "block-client-b", src_net = "172.30.10.20/32", action = "drop"),
        rule(name = "block-forbidden", payload = "forbidden", action = "drop"),
    ],
)

fwd = fanout("fwd_tap", mode = "broadcast", branches = [up, tap])

chain("forward", input = edge, transforms = [flt], output = fwd)
chain("reverse", input = up.reply, output = edge.reply)
`, tapPath)

	proxyProc, err := proxy.StartDarkoob(ctx, "proxy", proxyCfg, "udp listener active")
	if err != nil {
		t.Fatalf("start darkoob proxy: %v", err)
	}

	// 1. Allowed client-a with clean payload gets echoed back through the proxy.
	out, err := clientA.Exec(ctx, []string{"sh", "-c", "printf 'hello-proxy' | nc -u -w 1 172.30.10.254 9000"})
	if err != nil {
		t.Fatalf("client-a UDP send failed: %v\n%s", err, out)
	}
	if out != "up:hello-proxy" {
		t.Fatalf("client-a reply = %q, want %q", out, "up:hello-proxy")
	}

	// 2. Allowed client-a with forbidden payload is dropped by payload regex rule.
	droppedPayloadOut, _ := clientA.Exec(ctx, []string{"sh", "-c", "printf 'this is forbidden' | nc -u -w 1 172.30.10.254 9000"})
	if droppedPayloadOut != "" {
		t.Fatalf("expected forbidden payload to be dropped, got reply %q", droppedPayloadOut)
	}

	// 3. Blocked client-b is dropped by src_net rule.
	droppedSrcOut, _ := clientB.Exec(ctx, []string{"sh", "-c", "printf 'hello-from-b' | nc -u -w 1 172.30.10.254 9000"})
	if droppedSrcOut != "" {
		t.Fatalf("expected client-b packet to be dropped by src_net rule, got reply %q", droppedSrcOut)
	}

	// 4. Stop proxy and verify synthesized UDP pcap tap contains only allowed traffic.
	if err := proxyProc.Stop(ctx); err != nil {
		t.Fatalf("stop proxy: %v", err)
	}
	pkts, err := proxy.ReadPCAPFile(ctx, tapPath)
	if err != nil {
		t.Fatalf("read proxy tap pcap: %v", err)
	}

	var allowedCount int
	for _, pkt := range pkts {
		ip4, ok := pkt.Layer(layers.LayerTypeIPv4).(*layers.IPv4)
		if !ok {
			continue
		}
		udp, ok := pkt.Layer(layers.LayerTypeUDP).(*layers.UDP)
		if !ok {
			continue
		}
		payload := string(udp.Payload)
		if ip4.SrcIP.String() == "172.30.10.20" || strings.Contains(payload, "forbidden") {
			t.Fatalf("unexpected dropped packet in tap pcap: src=%s payload=%q", ip4.SrcIP, payload)
		}
		if ip4.SrcIP.String() == "172.30.10.10" && payload == "hello-proxy" {
			allowedCount++
		}
	}
	if allowedCount != 1 {
		t.Fatalf("expected 1 allowed packet in tap pcap, got %d (total=%d)", allowedCount, len(pkts))
	}
}
