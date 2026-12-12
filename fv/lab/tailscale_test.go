package lab

import (
	"slices"
	"strings"
	"testing"
)

func TestBuildHeadscaleConfig(t *testing.T) {
	yaml := buildHeadscaleConfig("172.28.10.254", "/var/run/headscale/headscale.sock")

	expectedSnippets := []string{
		"server_url: http://172.28.10.254:8080",
		"listen_addr: 0.0.0.0:8080",
		"v4: 100.64.0.0/10",
		"ipv4: 172.28.10.254",
		"base_domain: tailnet.local",
		"unix_socket: /var/run/headscale/headscale.sock",
	}
	for _, snippet := range expectedSnippets {
		if !strings.Contains(yaml, snippet) {
			t.Fatalf("expected headscale config to contain %q, got:\n%s", snippet, yaml)
		}
	}
}

func TestBuildTailscaleUpArgs(t *testing.T) {
	cfg := &tailscaleConfig{
		hostname: "node-a",
		port:     DefaultTailscalePort,
		iface:    "tailscale0",
	}
	for _, opt := range []TailscaleOption{
		WithLoginServer("http://172.28.10.254:8080"),
		WithAuthKey("secret-preauth-key"),
		WithHostname("ts-node-a"),
	} {
		opt(cfg)
	}

	args := buildTailscaleUpArgs("/var/run/tailscale/tailscaled.sock", cfg)

	expected := []string{
		"tailscale",
		"--socket=/var/run/tailscale/tailscaled.sock",
		"up",
		"--netfilter-mode=off",
		"--accept-dns=false",
		"--timeout=30s",
		"--login-server=http://172.28.10.254:8080",
		"--auth-key=secret-preauth-key",
		"--hostname=ts-node-a",
	}
	if !slices.Equal(args, expected) {
		t.Fatalf("buildTailscaleUpArgs() = %v, want %v", args, expected)
	}
}
