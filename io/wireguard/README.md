# io/wireguard

Package `wireguard` provides a pure-Go (`CGO_ENABLED=0`) userspace WireGuard `module.Output` backed by [`wireguard-go`](https://pkg.go.dev/golang.zx2c4.com/wireguard) and an in-memory virtual `tun.Device`, with a paired `ReplyInput()` / `InputPort("reply")` for decrypted inbound packets. Because the TUN side is in-memory, `io/wireguard` requires **no kernel WireGuard module, no `/dev/net/tun`, and no `CAP_NET_ADMIN`**.

## How It Works

```text
   Egress Chain (raw L3 IP)                Ingress Chain (decrypted L3 IP)
              |                                           ^
              v  Tunnel.Write(ctx, pkt)                   |  wg.reply.Run(ctx, emit)
  +-------------------------------------------------------------------+
  |                           io/wireguard                            |
  |                                                                   |
  |   outbound chan []byte                   inbound chan []byte      |
  |           |                                       ^               |
  |           v                                       |               |
  |   +-----------------------------------------------------------+   |
  |   |               virtualTUN (in-memory tun.Device)           |   |
  |   +-----------------------------+-----------------------------+   |
  |                                 |                                 |
  |                                 v                                 |
  |   +-----------------------------------------------------------+   |
  |   |         wireguard-go device.Device + Noise IK             |   |
  |   |         (optional UAPI socket: /var/run/wireguard/*.sock) |   |
  |   +-----------------------------+-----------------------------+   |
  |                                 |                                 |
  +---------------------------------+---------------------------------+
                                    |  Encrypted UDP (conn.NewDefaultBind)
                                    v
                             Remote WireGuard Peer(s)
```

## Behavior

- **Pure-Go & unprivileged**: Uses an in-memory channel-backed `tun.Device` so WireGuard tunnels run completely in userspace without OS TUN privileges. Pair with `io/tun` when OS-level routing into a kernel interface (`wg0`) is desired.
- **Bidirectional ports**: Implements `module.Output`, `module.InputPorts` (exposing `"reply"`), and `io.Closer`. If no reverse chain is attached to `.reply` (or the reply buffer is full), inbound decrypted packets are dropped newest (counted by `Tunnel.DroppedReplies()`) so `wireguard-go` receive goroutines never stall.
- **Key formats**: Accepts 32-byte X25519 keys (`private_key`, `public_key`, `preshared_key`) in either standard base64 or 64-character hex encoding.
- **Optional UAPI control socket**: Setting `uapi = "<iface>"` opens `/var/run/wireguard/<iface>.sock` (Unix platforms), allowing live inspection via `Tunnel.Status()`, `wireguard.QueryUAPI(iface)`, `darkoob wg status <iface>`, or `wg show`.
- **Hooks**: Not supported.

## Configuration

| Go Option | Starlark Key | Default | Description |
| --- | --- | --- | --- |
| `wireguard.WithName(name)` | 1st argument | `"wireguard"` | Module name |
| `wireguard.WithPrivateKey(k)` | `private_key` (string, required) | — | 32-byte WireGuard private key (base64 or hex) |
| `wireguard.WithListenPort(p)` | `listen_port` (int) | `0` (ephemeral) | Local UDP listen port (`0..65535`) |
| `wireguard.WithMTU(mtu)` | `mtu` (int) | `1420` | Virtual TUN MTU in bytes |
| `wireguard.WithPeers(...)` | `peers` (list of `peer(...)` / dict) | none | Remote WireGuard peers (see below) |
| `wireguard.WithUAPI(iface)` | `uapi` (string) | disabled | Enable UAPI socket at `/var/run/wireguard/<iface>.sock` |
| `wireguard.WithOutboundBufferSize(n)` | `outbound_buffer_size` (int) | `256` | Outbound packet queue capacity |
| `wireguard.WithReplyBufferSize(n)` | `reply_buffer_size` (int) | `256` | Inbound decrypted reply queue capacity |
| `wireguard.WithLogger(l)` | — | `slog.Default()` | Structured logger |

### Peer Fields (`PeerConfig` / `peer(...)`)

| Go Field | Starlark Key | Required | Description |
| --- | --- | --- | --- |
| `PublicKey` | `public_key` (string) | yes | Remote peer's 32-byte public key (base64 or hex) |
| `PresharedKey` | `preshared_key` (string) | no | Optional 32-byte preshared key (base64 or hex) |
| `Endpoint` | `endpoint` (string) | no | Remote peer `host:port` (e.g. `"172.28.20.10:51820"`) |
| `AllowedIPs` | `allowed_ips` (string / list) | no | Routable CIDRs for this peer (e.g. `["10.100.0.2/32"]`) |
| `PersistentKeepalive` | `persistent_keepalive` (int) | no | Keepalive interval in seconds (`0` to disable) |

## Usage

### Go

```go
wg, err := wireguard.New(
	wireguard.WithName("wg"),
	wireguard.WithPrivateKey(privKey),
	wireguard.WithListenPort(51820),
	wireguard.WithUAPI("wg0"),
	wireguard.WithPeer(wireguard.PeerConfig{
		PublicKey:  peerPubKey,
		Endpoint:   "172.28.20.10:51820",
		AllowedIPs: []string{"10.100.0.2/32"},
	}),
)
if err != nil {
	log.Fatal(err)
}
defer wg.Close()

replyIn := wg.ReplyInput()
```

### Starlark

```python
t = io.tun("tun", iface = "wg0", mtu = 1420)
wg = io.wireguard(
    "wg",
    private_key = var("private_key"),
    listen_port = 51820,
    mtu = 1420,
    uapi = "wg0",
    peers = [
        peer(
            public_key = var("peer_public_key"),
            endpoint = "172.28.20.10:51820",
            allowed_ips = ["10.100.0.2/32"],
            persistent_keepalive = 25,
        ),
    ],
)

chain("egress",  input = t,        output = wg)
chain("ingress", input = wg.reply, output = t.reply)
```

### CLI Helpers

```sh
darkoob wg genkey
darkoob wg status wg0
```
