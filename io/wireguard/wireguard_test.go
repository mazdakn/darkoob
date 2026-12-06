package wireguard

import (
	"context"
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/mazdakn/darkoob/engine"
	"github.com/mazdakn/darkoob/internal/netutil"
	"github.com/mazdakn/darkoob/module"
	"github.com/mazdakn/darkoob/net/packet"
	"github.com/mazdakn/darkoob/net/proto"
)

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
	wgB, err := New(
		WithName("wg-b"),
		WithPrivateKey(privB),
		WithPeer(PeerConfig{
			PublicKey:  pubA,
			AllowedIPs: []string{"10.200.0.1/32"},
		}),
	)
	if err != nil {
		t.Fatalf("New(wgB): %v", err)
	}
	defer func() { _ = wgB.Close() }()

	if wgB.ListenPort() <= 0 {
		t.Fatalf("expected non-zero ephemeral listen port for wgB, got %d", wgB.ListenPort())
	}

	wgA, err := New(
		WithName("wg-a"),
		WithPrivateKey(privA),
		WithPeer(PeerConfig{
			PublicKey:  pubB,
			Endpoint:   fmt.Sprintf("127.0.0.1:%d", wgB.ListenPort()),
			AllowedIPs: []string{"10.200.0.2/32"},
		}),
	)
	if err != nil {
		t.Fatalf("New(wgA): %v", err)
	}
	defer func() { _ = wgA.Close() }()

	// Wire wgB.ReplyInput() into an engine that collects decrypted packets.
	received := make(chan *packet.Packet, 4)
	sink := module.NewOutputFunc("sink", func(_ context.Context, pkt *packet.Packet) error {
		received <- pkt
		return nil
	})

	replyIn, err := wgB.InputPort("reply")
	if err != nil {
		t.Fatalf("InputPort(reply): %v", err)
	}
	ch, err := engine.NewChain("ingress", engine.WithOutput(sink))
	if err != nil {
		t.Fatalf("NewChain: %v", err)
	}
	eng := engine.New()
	if err := eng.AddChain(ch); err != nil {
		t.Fatalf("AddChain: %v", err)
	}
	if err := eng.Bind(replyIn, "ingress"); err != nil {
		t.Fatalf("Bind: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := eng.Start(ctx); err != nil {
		t.Fatalf("eng.Start: %v", err)
	}
	defer func() { _ = eng.Stop(context.Background()) }()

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

	status, err := wgA.Status()
	if err != nil {
		t.Fatalf("wgA.Status: %v", err)
	}
	if !strings.Contains(status, "last_handshake_time_sec=") || strings.Contains(status, "last_handshake_time_sec=0\n") {
		t.Fatalf("expected non-zero handshake timestamp in status:\n%s", status)
	}
}

func TestTunnelValidation(t *testing.T) {
	if _, err := New(); err == nil {
		t.Fatal("expected error when private_key is missing")
	}
	if _, err := New(WithPrivateKey("not-a-key")); err == nil {
		t.Fatal("expected error for invalid private_key")
	}
	if _, err := New(WithListenPort(70000)); err == nil {
		t.Fatal("expected error for invalid listen_port")
	}
	if _, err := New(WithMTU(0)); err == nil {
		t.Fatal("expected error for non-positive MTU")
	}
}
