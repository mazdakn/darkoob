package wireguard

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mazdakn/darkoob/engine"
	"github.com/mazdakn/darkoob/internal/netutil"
	"github.com/mazdakn/darkoob/net/packet"
	"github.com/mazdakn/darkoob/net/proto"
)

type chanOutput struct {
	name string
	ch   chan<- *packet.Packet
}

func (c *chanOutput) Name() string { return c.name }
func (c *chanOutput) Write(_ context.Context, pkt *packet.Packet) error {
	c.ch <- pkt
	return nil
}

func buildIPv4UDP(src, dst netip.AddrPort, payload []byte) []byte {
	udpLen := 8 + len(payload)
	totLen := 20 + udpLen
	b := make([]byte, totLen)
	b[0] = 0x45
	binary.BigEndian.PutUint16(b[2:4], uint16(totLen))
	b[8] = 64
	b[9] = byte(proto.UDP)
	copy(b[12:16], src.Addr().AsSlice())
	copy(b[16:20], dst.Addr().AsSlice())
	binary.BigEndian.PutUint16(b[20:22], src.Port())
	binary.BigEndian.PutUint16(b[22:24], dst.Port())
	binary.BigEndian.PutUint16(b[24:26], uint16(udpLen))
	copy(b[28:], payload)
	return b
}

func TestTunnelEndToEndLoopback(t *testing.T) {
	privA, pubA, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair A: %v", err)
	}
	privB, pubB, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair B: %v", err)
	}

	// Start peer B first on an ephemeral loopback port so we know its UDP port.
	wgB, err := New(Config{
		Name:       "wg-b",
		PrivateKey: privB,
		Peers: []PeerConfig{{
			PublicKey:  pubA,
			AllowedIPs: []string{"10.200.0.1/32"},
		}},
	})
	if err != nil {
		t.Fatalf("New(wgB): %v", err)
	}
	defer func() { _ = wgB.Close() }()

	if wgB.ListenPort() <= 0 {
		t.Fatalf("expected non-zero ephemeral listen port for wgB, got %d", wgB.ListenPort())
	}

	wgA, err := New(Config{
		Name:       "wg-a",
		PrivateKey: privA,
		Peers: []PeerConfig{{
			PublicKey:  pubB,
			Endpoint:   fmt.Sprintf("127.0.0.1:%d", wgB.ListenPort()),
			AllowedIPs: []string{"10.200.0.2/32"},
		}},
	})
	if err != nil {
		t.Fatalf("New(wgA): %v", err)
	}
	defer func() { _ = wgA.Close() }()

	// Wire wgB.ReplyInput() into an engine that collects decrypted packets.
	received := make(chan *packet.Packet, 4)
	sink := &chanOutput{name: "sink", ch: received}

	replyIn := wgB.ReplyInput()
	ch, err := engine.NewChain(engine.ChainConfig{Name: "ingress", Output: sink})
	if err != nil {
		t.Fatalf("NewChain: %v", err)
	}
	eng := engine.New(engine.Config{})
	if err := eng.AddChain(ch); err != nil {
		t.Fatalf("AddChain: %v", err)
	}
	if err := eng.Bind("ingress", replyIn); err != nil {
		t.Fatalf("Bind: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	runDone := make(chan error, 1)
	go func() { runDone <- eng.Run(ctx) }()
	defer func() {
		cancel()
		if err := <-runDone; err != nil {
			t.Errorf("eng.Run: %v", err)
		}
	}()

	// Send an L3 IPv4/UDP packet into wgA -> encrypted over UDP -> decrypted by wgB.
	raw := buildIPv4UDP(
		netip.MustParseAddrPort("10.200.0.1:40000"),
		netip.MustParseAddrPort("10.200.0.2:8080"),
		[]byte("secret-wireguard-payload"),
	)
	pkt, ok := netutil.DecodeRawIP(raw, uint32(len(raw)), "tun0", time.Now())
	if !ok {
		t.Fatalf("DecodeRawIP failed")
	}

	if err := wgA.Write(ctx, pkt); err != nil {
		t.Fatalf("wgA.Write: %v", err)
	}

	select {
	case got := <-received:
		if got.Src != netip.MustParseAddrPort("10.200.0.1:40000") ||
			got.Dst != netip.MustParseAddrPort("10.200.0.2:8080") ||
			got.Proto != proto.UDP ||
			string(got.Payload) != "secret-wireguard-payload" {
			t.Fatalf("unexpected decrypted packet: %+v", got)
		}
	case <-ctx.Done():
		t.Fatalf("timed out waiting for decrypted packet on wgB")
	}

	status, err := wgA.dev.IpcGet()
	if err != nil {
		t.Fatalf("wgA IpcGet: %v", err)
	}
	if !strings.Contains(status, "last_handshake_time_sec=") || strings.Contains(status, "last_handshake_time_sec=0\n") {
		t.Fatalf("expected non-zero handshake timestamp in status:\n%s", status)
	}
}

func TestTunnelValidation(t *testing.T) {
	if _, err := New(Config{}); err == nil {
		t.Fatal("expected error when private_key is missing")
	}
	if _, err := New(Config{PrivateKey: "not-a-key"}); err == nil {
		t.Fatal("expected error for invalid private_key")
	}
	priv, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	if _, err := New(Config{PrivateKey: priv, ListenPort: 70000}); err == nil {
		t.Fatal("expected error for invalid listen_port")
	}
	if _, err := New(Config{PrivateKey: priv, MTU: -1}); err == nil {
		t.Fatal("expected error for negative MTU")
	}
}

func TestBuildUAPIConfigAndDroppedReplies(t *testing.T) {
	privHex := strings.Repeat("ab", 32)
	pubHex := strings.Repeat("cd", 32)
	pskHex := strings.Repeat("ef", 32)
	if _, err := hex.DecodeString(privHex); err != nil {
		t.Fatalf("invalid test hex: %v", err)
	}

	uapi, err := buildUAPIConfig(Config{
		PrivateKey: privHex,
		ListenPort: 51820,
		Peers: []PeerConfig{
			{
				PublicKey:           pubHex,
				PresharedKey:        pskHex,
				Endpoint:            "127.0.0.1:51821",
				AllowedIPs:          []string{"10.0.0.2/32"},
				PersistentKeepalive: 25,
			},
		},
	})
	if err != nil {
		t.Fatalf("buildUAPIConfig: %v", err)
	}
	for _, want := range []string{
		"private_key=" + privHex,
		"listen_port=51820",
		"public_key=" + pubHex,
		"preshared_key=" + pskHex,
		"endpoint=127.0.0.1:51821",
		"allowed_ip=10.0.0.2/32",
		"persistent_keepalive_interval=25",
	} {
		if !strings.Contains(uapi, want) {
			t.Errorf("expected UAPI config to contain %q, got:\n%s", want, uapi)
		}
	}

	// Verify virtualTUN counts dropped replies when inbound buffer is full.
	vtun := newVirtualTUN("test-wg", 1420, 4, 1)
	defer func() { _ = vtun.Close() }()

	pkt := []byte{0x45, 0, 0, 20}
	if _, err := vtun.Write([][]byte{pkt, pkt, pkt}, 0); err != nil {
		t.Fatalf("vtun.Write: %v", err)
	}
	if got := vtun.droppedReplies.Load(); got != 2 {
		t.Fatalf("droppedReplies = %d, want 2", got)
	}

	// Verify virtualTUN.Read batches queued outbound packets in a single call.
	vtun.outbound <- outboundMsg{data: []byte{0x45, 1}}
	vtun.outbound <- outboundMsg{data: []byte{0x45, 2}}
	vtun.outbound <- outboundMsg{data: []byte{0x45, 3}}
	bufs := [][]byte{make([]byte, 16), make([]byte, 16), make([]byte, 16), make([]byte, 16)}
	sizes := make([]int, 4)
	n, err := vtun.Read(bufs, sizes, 4)
	if err != nil || n != 3 {
		t.Fatalf("batched vtun.Read = (%d, %v); want (3, nil)", n, err)
	}
	for i := range 3 {
		if sizes[i] != 2 || bufs[i][5] != byte(i+1) {
			t.Fatalf("batch[%d] size=%d byte=%d", i, sizes[i], bufs[i][5])
		}
	}
}

func TestQueryUAPISocket(t *testing.T) {
	priv, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	wg, err := New(Config{Name: "wg-uapi", PrivateKey: priv})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = wg.Close() }()

	sockPath := filepath.Join(t.TempDir(), "wg.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("net.Listen unix: %v", err)
	}
	defer func() { _ = ln.Close() }()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go wg.dev.IpcHandle(c)
		}
	}()

	status, err := QueryUAPISocket(sockPath)
	if err != nil {
		t.Fatalf("QueryUAPISocket: %v", err)
	}
	if !strings.Contains(status, fmt.Sprintf("listen_port=%d", wg.ListenPort())) || !strings.Contains(status, "errno=0") {
		t.Fatalf("unexpected UAPI socket response:\n%s", status)
	}
}

func TestBuildUAPIConfigRejectsInjectionAndInvalidPeerFields(t *testing.T) {
	privHex := strings.Repeat("ab", 32)
	pubHex := strings.Repeat("cd", 32)

	t.Run("valid ipv6 endpoint and cidr accepted", func(t *testing.T) {
		uapi, err := buildUAPIConfig(Config{
			PrivateKey: privHex,
			Peers: []PeerConfig{
				{
					PublicKey:  pubHex,
					Endpoint:   "[::1]:51820",
					AllowedIPs: []string{"fd00::/64"},
				},
			},
		})
		if err != nil {
			t.Fatalf("unexpected error for valid IPv6 config: %v", err)
		}
		if !strings.Contains(uapi, "endpoint=[::1]:51820\n") || !strings.Contains(uapi, "allowed_ip=fd00::/64\n") {
			t.Fatalf("unexpected UAPI config:\n%s", uapi)
		}
	})

	badPeers := []struct {
		name string
		peer PeerConfig
	}{
		{
			name: "endpoint newline injection",
			peer: PeerConfig{
				PublicKey: pubHex,
				Endpoint:  "127.0.0.1:51820\nreplace_peers=true\npublic_key=" + privHex,
			},
		},
		{
			name: "endpoint carriage return",
			peer: PeerConfig{
				PublicKey: pubHex,
				Endpoint:  "127.0.0.1:51820\r\nfwmark=1",
			},
		},
		{
			name: "endpoint hostname rejected",
			peer: PeerConfig{
				PublicKey: pubHex,
				Endpoint:  "example.com:51820",
			},
		},
		{
			name: "endpoint zero port rejected",
			peer: PeerConfig{
				PublicKey: pubHex,
				Endpoint:  "127.0.0.1:0",
			},
		},
		{
			name: "endpoint ipv6 zone rejected",
			peer: PeerConfig{
				PublicKey: pubHex,
				Endpoint:  "[fe80::1%eth0]:51820",
			},
		},
		{
			name: "allowed_ip newline injection",
			peer: PeerConfig{
				PublicKey:  pubHex,
				AllowedIPs: []string{"10.0.0.2/32\nfwmark=42"},
			},
		},
		{
			name: "allowed_ip invalid cidr",
			peer: PeerConfig{
				PublicKey:  pubHex,
				AllowedIPs: []string{"10.0.0.2"},
			},
		},
		{
			name: "negative persistent keepalive",
			peer: PeerConfig{
				PublicKey:           pubHex,
				PersistentKeepalive: -1,
			},
		},
		{
			name: "overflow persistent keepalive",
			peer: PeerConfig{
				PublicKey:           pubHex,
				PersistentKeepalive: 65536,
			},
		},
	}

	for _, tc := range badPeers {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := buildUAPIConfig(Config{
				PrivateKey: privHex,
				Peers:      []PeerConfig{tc.peer},
			}); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestUAPIInterfaceValidation(t *testing.T) {
	for _, valid := range []string{"wg0", "wg-test_1", "abcdefghijklmno"} {
		if err := netutil.ValidateIfaceName(valid); err != nil {
			t.Errorf("ValidateIfaceName(%q) unexpected error: %v", valid, err)
		}
	}

	badIfaces := []string{
		"../evil",
		"../../tmp/sock",
		"a/b",
		`a\b`,
		".",
		"..",
		"wg 0",
		"wg0\n",
		"wg0\x00",
		"sixteen-char-if0",
	}

	priv, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}

	for _, bad := range badIfaces {
		if _, err := New(Config{PrivateKey: priv, UAPI: bad}); err == nil {
			t.Errorf("UAPI(%q): expected error, got nil", bad)
		}
		if _, err := QueryUAPI(bad); err == nil {
			t.Errorf("QueryUAPI(%q): expected error, got nil", bad)
		}
	}
}

func TestWireGuardRejectsZeroKeysAndOversizedPackets(t *testing.T) {
	zeroB64 := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	zeroHex := strings.Repeat("00", 32)
	priv, pub, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}

	if _, err := New(Config{PrivateKey: zeroB64}); err == nil {
		t.Error("expected error for all-zero base64 private_key")
	}
	if _, err := New(Config{PrivateKey: zeroHex}); err == nil {
		t.Error("expected error for all-zero hex private_key")
	}
	if _, err := New(Config{PrivateKey: priv, Peers: []PeerConfig{{PublicKey: zeroB64}}}); err == nil {
		t.Error("expected error for all-zero peer public_key")
	}

	tun, err := New(Config{
		PrivateKey: priv,
		MTU:        100,
		Peers: []PeerConfig{{
			PublicKey:  pub,
			AllowedIPs: []string{"10.100.0.0/24"},
		}},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = tun.Close() }()

	// Construct a valid 128-byte IPv4+UDP packet (> MTU 100).
	oversized := &packet.Packet{
		Src:     netip.MustParseAddrPort("10.100.0.1:1000"),
		Dst:     netip.MustParseAddrPort("10.100.0.2:2000"),
		Proto:   proto.UDP,
		Payload: make([]byte, 100), // 28-byte header + 100 = 128 > 100
	}
	if err := tun.Write(context.Background(), oversized); err == nil || !strings.Contains(err.Error(), "exceeds MTU") {
		t.Fatalf("expected exceeds MTU error, got %v", err)
	}
}

func TestConfigLogValueRedactsSecrets(t *testing.T) {
	cfg := Config{
		Name:       "wg-secret",
		PrivateKey: "SUPER_SECRET_PRIVATE_KEY",
		Peers: []PeerConfig{{
			PublicKey:    "PUBLIC_KEY_OK",
			PresharedKey: "SUPER_SECRET_PSK",
		}},
	}
	if got := cfg.LogValue().String(); strings.Contains(got, "SUPER_SECRET_PRIVATE_KEY") {
		t.Fatalf("Config.LogValue leaked PrivateKey: %s", got)
	}
	if got := cfg.Peers[0].LogValue().String(); strings.Contains(got, "SUPER_SECRET_PSK") {
		t.Fatalf("PeerConfig.LogValue leaked PresharedKey: %s", got)
	}
}

func TestTunnelMetricsReporter(t *testing.T) {
	priv, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	tun, err := New(Config{
		Name:            "wg-m",
		PrivateKey:      priv,
		ReplyBufferSize: 1,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = tun.Close() }()

	// Fill inbound buffer and trigger one drop via virtualTUN.Write.
	_, _ = tun.vtun.Write([][]byte{[]byte("p1"), []byte("p2")}, 0)

	metrics := tun.Metrics()
	if len(metrics) != 1 {
		t.Fatalf("Metrics() len = %d; want 1", len(metrics))
	}
	m := metrics[0]
	if m.Name != "darkoob_wireguard_dropped_replies_total" || m.Type != "counter" || m.Labels["wireguard"] != "wg-m" || m.Value != 1 {
		t.Fatalf("unexpected wireguard metric: %+v", m)
	}
}
