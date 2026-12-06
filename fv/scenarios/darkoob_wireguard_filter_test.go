package scenarios

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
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

	peerA, err := topo.CreateNode(ctx, "dk-wg-peer-a", lab.WithNetwork(netWG, "172.29.10.10"))
	if err != nil {
		t.Fatalf("create dk-wg-peer-a: %v", err)
	}
	peerB, err := topo.CreateNode(ctx, "dk-wg-peer-b", lab.WithNetwork(netWG, "172.29.10.20"))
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
	darkoobPath, err := peerB.EnsureDarkoob(ctx)
	if err != nil {
		t.Fatalf("ensure darkoob on peer-b: %v", err)
	}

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

	startPeerB := fmt.Sprintf(
		"umask 077 && cat <<'EOF' > /tmp/peer-b.star\n%sEOF\n"+
			"%s run -c /tmp/peer-b.star > /tmp/peer-b.log 2>&1 & echo $! > /tmp/peer-b.pid; "+
			"for i in $(seq 1 100); do "+
			"  if grep -q 'wireguard tunnel active' /tmp/peer-b.log 2>/dev/null; then exit 0; fi; "+
			"  if ! kill -0 $(cat /tmp/peer-b.pid) 2>/dev/null; then cat /tmp/peer-b.log >&2; exit 1; fi; "+
			"  sleep 0.02; "+
			"done; cat /tmp/peer-b.log >&2; exit 1",
		peerBConfig, darkoobPath,
	)
	if out, err := peerB.Exec(ctx, []string{"sh", "-c", startPeerB}); err != nil {
		t.Fatalf("start darkoob pipeline on peer-b: %v\n%s", err, out)
	}

	// Start darkoob echo on peer-b's WireGuard overlay IP (10.100.0.2:8000).
	startEcho := fmt.Sprintf(
		"%s echo --listen 10.100.0.2:8000 --prefix wg: > /tmp/echo.log 2>&1 & echo $! > /tmp/echo.pid; "+
			"for i in $(seq 1 100); do "+
			"  if grep -q 'darkoob echo started' /tmp/echo.log 2>/dev/null; then exit 0; fi; "+
			"  if ! kill -0 $(cat /tmp/echo.pid) 2>/dev/null; then cat /tmp/echo.log >&2; exit 1; fi; "+
			"  sleep 0.02; "+
			"done; cat /tmp/echo.log >&2; exit 1",
		darkoobPath,
	)
	if out, err := peerB.Exec(ctx, []string{"sh", "-c", startEcho}); err != nil {
		t.Fatalf("start darkoob echo on peer-b: %v\n%s", err, out)
	}

	// 1. Allowed UDP traffic over the WireGuard tunnel should succeed and echo back.
	echoOut, err := peerA.Exec(ctx, []string{"sh", "-c", "printf 'hello-darkoob' | nc -u -w 2 10.100.0.2 8000"})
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
	rc, err := peerB.Container.CopyFileFromContainer(ctx, peerBPcapPath)
	if err != nil {
		t.Fatalf("copy pcap from peer-b: %v", err)
	}
	rawPcap, readErr := io.ReadAll(rc)
	_ = rc.Close()
	if readErr != nil {
		t.Fatalf("read pcap bytes from peer-b: %v", readErr)
	}

	reader, err := pcapgo.NewReader(bytes.NewReader(rawPcap))
	if err != nil {
		t.Fatalf("open pcap reader: %v", err)
	}

	var udpMatches, icmpMatches int
	for {
		data, _, err := reader.ReadPacketData()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("read pcap record: %v", err)
		}
		if len(data) == 0 || data[0]>>4 != 4 {
			continue
		}
		pkt := gopacket.NewPacket(data, layers.LayerTypeIPv4, gopacket.Default)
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
