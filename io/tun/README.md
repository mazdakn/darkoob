# io/tun

Package `tun` provides a Linux L3 TUN interface `module.Input` with a paired `ReplyOutput()` / `OutputPort("reply")` sink. Outbound IPv4/IPv6 packets routed into the TUN device by the kernel are decoded into standard `darkoob` packets (with raw IP bytes preserved in `Packet.Meta[capture.raw]`), while packets written to `.reply` are injected back into the TUN device.

## How It Works

```text
                Linux Kernel Routing Table (e.g. wg0 / tun0)
                    |                                 ^
   Outbound L3 IP   |                                 |  Return L3 IP
   (IFF_TUN|NO_PI)  v                                 |  (ExtractRawIP)
  +-------------------------------+   +-------------------------------+
  |         io/tun (Input)        |   |    io/tun .reply (Output)     |
  |                               |   |                               |
  |  Read raw IPv4/IPv6 packet    |   |  Extract Meta[capture.raw]    |
  |  DecodeRawIP -> Packet        |   |  (or raw IP Payload)          |
  |  emit(ctx, pkt)               |   |  Write raw IP bytes to TUN    |
  +---------------+---------------+   +---------------+---------------+
                  |                                   ^
                  v                                   |
            Egress Chain                        Ingress Chain
        (transforms -> output)               (input -> transforms)
```

## Behavior

- **Platform & privileges**: Linux-only (`openTUN` returns an error on non-Linux platforms). Creating a TUN interface requires `CAP_NET_ADMIN` (or root) and `/dev/net/tun` (which `io/tun` creates via `mknod` if absent and permitted).
- **Interface lifecycle**: Opens `/dev/net/tun` with `IFF_TUN | IFF_NO_PI` and sets the configured MTU via `SIOCSIFMTU`. Optionally assigns an IPv4 CIDR address (`SIOCSIFADDR`/`SIOCSIFNETMASK`) when `address` is set and brings the link UP (`SIOCSIFFLAGS` `IFF_UP | IFF_RUNNING`) when `up = true`.
- **Ports**: Implements `module.Input`, `module.OutputPorts` (exposing `"reply"`), and `io.Closer`.
- **Packet format**: Emitted packets populate `Src`, `Dst`, `Proto`, `Payload`, `Size`, `IngressIface`, and `Meta[capture.raw]`. Return packets written to `.reply` must contain raw IPv4/IPv6 bytes in `Meta[capture.raw]` or `Payload`.
- **Hooks**: Not supported.

## Configuration

| Go Option | Starlark Key | Default | Description |
| --- | --- | --- | --- |
| `tun.WithName(name)` | 1st argument | `"tun"` | Module name |
| `tun.WithInterface(iface)` | `iface` (string) | `"tun0"` | Kernel TUN interface name (e.g. `"wg0"`) |
| `tun.WithMTU(mtu)` | `mtu` (int) | `1420` | Interface MTU in bytes |
| `tun.WithAddress(cidr)` | `address` (string) | none | Optional IPv4 CIDR to assign (e.g. `"10.100.0.1/24"`) |
| `tun.WithUp(b)` | `up` (bool) | `false` | Bring the TUN interface UP upon creation |
| `tun.WithLogger(l)` | — | `slog.Default()` | Structured logger |

## Usage

### Go

```go
dev, err := tun.New(
	tun.WithName("wg0-tun"),
	tun.WithInterface("wg0"),
	tun.WithMTU(1420),
)
if err != nil {
	log.Fatal(err)
}
defer dev.Close()

replyOut := dev.ReplyOutput()
```

### Starlark

```python
t  = io.tun("tun", iface = "wg0", mtu = 1420, address = "10.100.0.1/24", up = True)
wg = io.wireguard("wg", private_key = var("privkey"), listen_port = 51820, peers = [
    peer(public_key = var("peer_pub"), endpoint = var("peer_ep"), allowed_ips = ["10.100.0.2/32"]),
])

chain("egress",  input = t,        output = wg)
chain("ingress", input = wg.reply, output = t.reply)
```
