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

// TestDarkoobWireGuardInlineFilter verifies a full darkoob Starlark pipeline
// combining io.tun (with built-in address/up), io.wireguard, an inline
// transform.filter on decrypted overlay ingress (dropping ICMP while allowing
// UDP), a broadcast fanout tapping decrypted packets to io.pcap, and darkoob echo.
func TestDarkoobWireGuardInlineFilter(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	topo := lab.New(t)

	netWG, err := topo.CreateNetwork(ctx, "net-wg-filter", "172.29.10.0/24", "172.29.10.1")
	if err != nil {
		t.Fatalf("create net-wg-filter: %v", err)
	}

	peerA, err := topo.CreateNode(ctx, "dk-wg-peer-a", lab.NodeConfig{
		Networks: []lab.NetworkAttachment{{Network: netWG, IPv4: "172.29.10.10"}},
	})
	if err != nil {
		t.Fatalf("create dk-wg-peer-a: %v", err)
	}
	peerB, err := topo.CreateNode(ctx, "dk-wg-peer-b", lab.NodeConfig{
		Networks: []lab.NetworkAttachment{{Network: netWG, IPv4: "172.29.10.20"}},
	})
	if err != nil {
		t.Fatalf("create dk-wg-peer-b: %v", err)
	}

	keyA, err := lab.GenerateWGKeyPair()
	if err != nil {
		t.Fatalf("generate key pair A: %v", err)
	}
	keyB, err := lab.GenerateWGKeyPair()
	if err != nil {
		t.Fatalf("generate key pair B: %v", err)
	}

	// Start standard darkoob WireGuard tunnel on peer-a (io.tun address+up <-> io.wireguard).
	err = peerA.SetupWireGuard(ctx, lab.WGInterfaceConfig{
		Interface:  "wg0",
		Address:    "10.100.0.1/24",
		PrivateKey: keyA.PrivateKey,
		ListenPort: 51820,
		Peers: []lab.WGPeerConfig{
			{
				PublicKey:  keyB.PublicKey,
				Endpoint:   "172.29.10.20:51820",
				AllowedIPs: []string{"10.100.0.2/32"},
			},
		},
	})
	if err != nil {
		t.Fatalf("setup wireguard on peer-a: %v", err)
	}

	// Start a custom darkoob pipeline on peer-b that drops decrypted ICMP on
	// ingress while allowing UDP and tapping surviving packets to io.pcap.
	peerBPcapPath := "/tmp/wg-ingress.pcap"
	peerBConfig := fmt.Sprintf(`
t = io.tun("tun", iface = "wg0", mtu = 1420, address = "10.100.0.2/24", up = True)
wg = io.wireguard(
    "wg",
    private_key = %q,
    listen_port = 51820,
    mtu = 1420,
    uapi = "wg0",
    peers = [
        peer(
            public_key = %q,
            endpoint = "172.29.10.10:51820",
            allowed_ips = ["10.100.0.1/32"],
        ),
    ],
)
flt = transform.filter(
    "drop_icmp",
    default_action = "accept",
    rules = [
        rule(name = "block-icmp", proto = "icmp", action = "drop"),
    ],
)
dump = io.pcap("dump", path = %q, link_type = "raw", sync = True)
tap  = fanout("tap", mode = "broadcast", branches = [t.reply, dump])

chain("egress",  input = t,        output = wg)
chain("ingress", input = wg.reply, transforms = [flt], output = tap)
`, keyB.PrivateKey, keyA.PublicKey, peerBPcapPath)

	if _, err := peerB.StartDarkoob(ctx, "peer-b", peerBConfig, "wireguard tunnel active"); err != nil {
		t.Fatalf("start darkoob pipeline on peer-b: %v", err)
	}
	if _, err := peerB.StartDarkoobEcho(ctx, "wg-echo", "10.100.0.2:8000", "wg:"); err != nil {
		t.Fatalf("start darkoob echo on peer-b: %v", err)
	}

	// 1. Allowed UDP traffic over the WireGuard tunnel should succeed and echo back.
	echoOut, err := peerA.Exec(ctx, []string{"sh", "-c", "printf 'hello-darkoob' | nc -u -w 1 10.100.0.2 8000"})
	if err != nil {
		t.Fatalf("UDP echo over WireGuard failed: %v\n%s", err, echoOut)
	}
	if echoOut != "wg:hello-darkoob" {
		t.Fatalf("UDP echo reply = %q, want %q", echoOut, "wg:hello-darkoob")
	}

	// 2. Blocked ICMP traffic should be dropped by peer-b's inline transform.filter.
	if out, err := peerA.Exec(ctx, []string{"ping", "-c", "1", "-W", "1", "10.100.0.2"}); err == nil {
		t.Fatalf("expected ICMP ping to be dropped by inline filter, but it succeeded:\n%s", out)
	}

	// 3. Verify peer-b's tapped ingress pcap captured the allowed UDP packet and 0 ICMP packets.
	pkts, err := peerB.ReadPCAPFile(ctx, peerBPcapPath)
	if err != nil {
		t.Fatalf("read peer-b ingress pcap: %v", err)
	}

	var udpMatches, icmpMatches int
	for _, pkt := range pkts {
		if pkt.Layer(layers.LayerTypeICMPv4) != nil {
			icmpMatches++
		}
		if udp, ok := pkt.Layer(layers.LayerTypeUDP).(*layers.UDP); ok {
			if ip4, ok := pkt.Layer(layers.LayerTypeIPv4).(*layers.IPv4); ok &&
				ip4.SrcIP.String() == "10.100.0.1" &&
				ip4.DstIP.String() == "10.100.0.2" &&
				uint16(udp.DstPort) == 8000 &&
				strings.Contains(string(udp.Payload), "hello-darkoob") {
				udpMatches++
			}
		}
	}

	if udpMatches == 0 {
		t.Fatalf("expected tapped ingress pcap on peer-b to contain allowed UDP:8000 packet")
	}
	if icmpMatches != 0 {
		t.Fatalf("expected tapped ingress pcap on peer-b to contain 0 ICMP packets (dropped by filter), got %d", icmpMatches)
	}
}
