package lab

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestGenerateWGKeyPair(t *testing.T) {
	kp1, err := GenerateWGKeyPair()
	if err != nil {
		t.Fatalf("GenerateWGKeyPair() unexpected error: %v", err)
	}
	kp2, err := GenerateWGKeyPair()
	if err != nil {
		t.Fatalf("GenerateWGKeyPair() unexpected error: %v", err)
	}

	if kp1.PrivateKey == kp2.PrivateKey || kp1.PublicKey == kp2.PublicKey {
		t.Fatalf("expected distinct key pairs, got identical keys")
	}

	privBytes, err := base64.StdEncoding.DecodeString(kp1.PrivateKey)
	if err != nil || len(privBytes) != 32 {
		t.Fatalf("expected 32-byte base64 private key, got len=%d err=%v", len(privBytes), err)
	}

	pubBytes, err := base64.StdEncoding.DecodeString(kp1.PublicKey)
	if err != nil || len(pubBytes) != 32 {
		t.Fatalf("expected 32-byte base64 public key, got len=%d err=%v", len(pubBytes), err)
	}
}

func TestBuildWireGuardStarlarkConfig(t *testing.T) {
	kp1, err := GenerateWGKeyPair()
	if err != nil {
		t.Fatalf("GenerateWGKeyPair() error: %v", err)
	}
	kp2, err := GenerateWGKeyPair()
	if err != nil {
		t.Fatalf("GenerateWGKeyPair() error: %v", err)
	}

	got, err := buildWireGuardStarlarkConfig(WGInterfaceConfig{
		Interface:  "wg0",
		Address:    "10.100.0.1/24",
		PrivateKey: kp1.PrivateKey,
		ListenPort: 51820,
		MTU:        1400,
		Peers: []WGPeerConfig{
			{
				PublicKey:           kp2.PublicKey,
				Endpoint:            "172.28.20.10:51820",
				AllowedIPs:          []string{"10.100.0.2/32"},
				PersistentKeepalive: 25,
			},
		},
	}, "wg0")
	if err != nil {
		t.Fatalf("buildWireGuardStarlarkConfig() error: %v", err)
	}

	for _, want := range []string{
		`io.tun("tun", iface = "wg0", mtu = 1400, address = "10.100.0.1/24", up = True)`,
		`private_key = "` + kp1.PrivateKey + `"`,
		`listen_port = 51820`,
		`uapi = "wg0"`,
		`peer(public_key = "` + kp2.PublicKey + `", endpoint = "172.28.20.10:51820", allowed_ips = ["10.100.0.2/32"], persistent_keepalive = 25)`,
		`chain("egress", input = t, output = wg)`,
		`chain("ingress", input = wg.reply, output = t.reply)`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("expected config to contain %q, got:\n%s", want, got)
		}
	}
}
