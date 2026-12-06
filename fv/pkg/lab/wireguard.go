package lab

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"
)

// WGKeyPair holds a WireGuard X25519 private and public key pair.
type WGKeyPair struct {
	PrivateKey string // Base64-encoded 32-byte key
	PublicKey  string // Base64-encoded 32-byte key
}

// GenerateWGKeyPair generates a Curve25519 key pair compatible with WireGuard.
func GenerateWGKeyPair() (WGKeyPair, error) {
	var priv [32]byte
	if _, err := rand.Read(priv[:]); err != nil {
		return WGKeyPair{}, fmt.Errorf("read random bytes: %w", err)
	}
	// Standard RFC 7748 clamping
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64

	key, err := ecdh.X25519().NewPrivateKey(priv[:])
	if err != nil {
		return WGKeyPair{}, fmt.Errorf("derive x25519 key: %w", err)
	}

	return WGKeyPair{
		PrivateKey: base64.StdEncoding.EncodeToString(priv[:]),
		PublicKey:  base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()),
	}, nil
}

// WGPeerConfig describes a remote WireGuard peer configuration.
type WGPeerConfig struct {
	PublicKey           string
	Endpoint            string   // e.g. "172.28.20.10:51820"
	AllowedIPs          []string // e.g. []string{"10.100.0.2/32"}
	PersistentKeepalive int      // optional seconds (0 to disable)
}

// WGInterfaceConfig describes a WireGuard tunnel configured inside a Node via darkoob (io.tun + io.wireguard).
type WGInterfaceConfig struct {
	Interface  string // defaults to "wg0" if empty
	Address    string // CIDR, e.g. "10.100.0.1/24"
	PrivateKey string
	ListenPort int // optional UDP port, e.g. 51820
	MTU        int // optional MTU (defaults to 1420)
	Peers      []WGPeerConfig
}

// SetupWireGuard starts a darkoob pipeline (io.tun <-> io.wireguard) inside the Node,
// assigns its overlay IP, and brings the TUN link up.
func (n *Node) SetupWireGuard(ctx context.Context, cfg WGInterfaceConfig) error {
	if n.t != nil {
		n.t.Helper()
	}

	iface := cfg.Interface
	if iface == "" {
		iface = "wg0"
	}

	darkoobPath, err := n.EnsureDarkoob(ctx)
	if err != nil {
		return err
	}

	starlarkCfg, err := buildWireGuardStarlarkConfig(cfg, iface)
	if err != nil {
		return fmt.Errorf("build wireguard config for %s on %s: %w", iface, n.Name, err)
	}

	configPath := fmt.Sprintf("/tmp/%s.star", iface)
	logPath := fmt.Sprintf("/tmp/%s.log", iface)
	pidPath := fmt.Sprintf("/tmp/%s.pid", iface)

	cmdStr := fmt.Sprintf("%s run -c %s", darkoobPath, configPath)
	startScript := fmt.Sprintf(
		"umask 077 && cat <<'EOF' > %s\n%sEOF\n"+
			"%s > %s 2>&1 & echo $! > %s; "+
			"for i in $(seq 1 100); do "+
			"  if grep -q 'wireguard tunnel active' %s 2>/dev/null; then rm -f %s; exit 0; fi; "+
			"  if ! kill -0 $(cat %s) 2>/dev/null; then cat %s >&2; exit 1; fi; "+
			"  sleep 0.02; "+
			"done; "+
			"cat %s >&2; exit 1",
		configPath, starlarkCfg,
		cmdStr, logPath, pidPath,
		logPath, configPath,
		pidPath, logPath,
		logPath,
	)

	if out, err := n.Exec(ctx, []string{"sh", "-c", startScript}); err != nil {
		return fmt.Errorf("start darkoob wireguard (%s) on %s: %w (output: %s)", iface, n.Name, err, out)
	}

	n.onCleanup(func(cleanupCtx context.Context) {
		_ = n.stopPIDFile(cleanupCtx, pidPath, "INT", 50, "0.02")
	})

	if _, err := n.Exec(ctx, []string{"ip", "addr", "add", cfg.Address, "dev", iface}); err != nil {
		return fmt.Errorf("assign address %s to %s on %s: %w", cfg.Address, iface, n.Name, err)
	}

	if _, err := n.Exec(ctx, []string{"ip", "link", "set", "up", "dev", iface}); err != nil {
		return fmt.Errorf("bring up %s on %s: %w", iface, n.Name, err)
	}

	return nil
}

// WireGuardStatus queries the UAPI socket of the running darkoob WireGuard tunnel inside the Node.
func (n *Node) WireGuardStatus(ctx context.Context, iface string) (string, error) {
	if iface == "" {
		iface = "wg0"
	}
	darkoobPath, err := n.EnsureDarkoob(ctx)
	if err != nil {
		return "", err
	}
	return n.Exec(ctx, []string{darkoobPath, "wg", "status", iface})
}

func buildWireGuardStarlarkConfig(cfg WGInterfaceConfig, iface string) (string, error) {
	if strings.TrimSpace(cfg.PrivateKey) == "" {
		return "", fmt.Errorf("private key must not be empty")
	}

	mtu := cfg.MTU
	if mtu <= 0 {
		mtu = 1420
	}

	var b strings.Builder
	fmt.Fprintf(&b, "t = io.tun(\"tun\", iface = %s, mtu = %d)\n", strconv.Quote(iface), mtu)
	b.WriteString("wg = io.wireguard(\n")
	b.WriteString("    \"wg\",\n")
	fmt.Fprintf(&b, "    private_key = %s,\n", strconv.Quote(cfg.PrivateKey))
	if cfg.ListenPort > 0 {
		fmt.Fprintf(&b, "    listen_port = %d,\n", cfg.ListenPort)
	}
	fmt.Fprintf(&b, "    mtu = %d,\n", mtu)
	fmt.Fprintf(&b, "    uapi = %s,\n", strconv.Quote(iface))
	if len(cfg.Peers) > 0 {
		b.WriteString("    peers = [\n")
		for _, p := range cfg.Peers {
			if strings.TrimSpace(p.PublicKey) == "" {
				return "", fmt.Errorf("peer public key must not be empty")
			}
			var fields []string
			fields = append(fields, fmt.Sprintf("public_key = %s", strconv.Quote(p.PublicKey)))
			if p.Endpoint != "" {
				fields = append(fields, fmt.Sprintf("endpoint = %s", strconv.Quote(p.Endpoint)))
			}
			if len(p.AllowedIPs) > 0 {
				quoted := make([]string, len(p.AllowedIPs))
				for i, cidr := range p.AllowedIPs {
					quoted[i] = strconv.Quote(cidr)
				}
				fields = append(fields, fmt.Sprintf("allowed_ips = [%s]", strings.Join(quoted, ", ")))
			}
			if p.PersistentKeepalive > 0 {
				fields = append(fields, fmt.Sprintf("persistent_keepalive = %d", p.PersistentKeepalive))
			}
			fmt.Fprintf(&b, "        peer(%s),\n", strings.Join(fields, ", "))
		}
		b.WriteString("    ],\n")
	}
	b.WriteString(")\n")
	b.WriteString("chain(\"egress\", input = t, output = wg)\n")
	b.WriteString("chain(\"ingress\", input = wg.reply, output = t.reply)\n")
	return b.String(), nil
}
