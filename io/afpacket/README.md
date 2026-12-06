# io/afpacket

Package `afpacket` provides a Linux Raw IP L3 (`AF_PACKET`, `SOCK_DGRAM`) `module.Input` for capturing live network traffic without `libpcap` or `tcpdump`. Captured IPv4 and IPv6 packets are decoded into standard `darkoob` packets so downstream transformers (such as `transform/filter`) work out of the box, while preserving the raw wire bytes and capture metadata in `Packet.Meta` for sinks such as `io/pcap`.

## How It Works

```text
  Linux Kernel Network Stack (iface or "any")
                     |
                     v  AF_PACKET / SOCK_DGRAM (ETH_P_ALL)
  +----------------------------------------------------+
  |                    io/afpacket                     |
  |                                                    |
  |  1. recvfrom(MSG_TRUNC) -> capLen, origLen, ifidx  |
  |  2. Decode IPv4/IPv6 + L4 (UDP/TCP/ICMP/ICMPv6)    |
  |  3. Populate Packet fields (Src, Dst, Proto,       |
  |     Payload, Size, IngressIface)                   |
  |  4. Attach Meta:                                   |
  |       capture.raw       = raw IP bytes             |
  |       capture.timestamp = time.Now()               |
  |       capture.link_type = 101 (LINKTYPE_RAW)       |
  |       capture.orig_len  = origLen                  |
  +--------------------------+-------------------------+
                             |
                             v  emit(ctx, pkt)
                     Engine Chain / FanOut
```

## Behavior

- **Platform & privileges**: Linux-only (`openSocket` returns an error on non-Linux platforms). Opening an `AF_PACKET` socket requires `CAP_NET_RAW` (or root).
- **Raw IP L3 decoding**: Works uniformly across Ethernet interfaces (`eth0`), tunnel interfaces (`wg0`, `tailscale0`), loopback (`lo`), and `"any"`. Non-IP frames (e.g. ARP) are silently skipped.
- **Metadata preservation**: Attaches `packet.MetaCaptureRaw`, `packet.MetaCaptureTimestamp`, `packet.MetaCaptureLinkType` (`101` / `LinkTypeRaw`), and `packet.MetaCaptureOrigLen` so `io/pcap` writes verbatim capture records.
- **Packet limit**: Setting `max_packets > 0` causes `Run` to exit cleanly after emitting `n` decoded packets.
- **Lifecycle**: Implements `module.Input` and `io.Closer`. Canceling `ctx` wakes any blocked socket read via a read deadline so shutdown is immediate.
- **Hooks**: Not supported.

## Configuration

| Go Option | Starlark Key | Default | Description |
| --- | --- | --- | --- |
| `afpacket.WithName(name)` | 1st argument | `"afpacket"` | Input module name |
| `afpacket.WithInterface(iface)` | `iface` (string) | `"any"` | Network interface name or `"any"` |
| `afpacket.WithSnapLen(n)` | `snaplen` (int) | `65535` | Maximum captured bytes per packet |
| `afpacket.WithMaxPackets(n)` | `max_packets` (int) | `0` (unlimited) | Stop cleanly after emitting `n` packets |
| `afpacket.WithLogger(l)` | — | `slog.Default()` | Structured logger |

## Usage

### Go

```go
capIn, err := afpacket.New(
	afpacket.WithName("capture"),
	afpacket.WithInterface("any"),
	afpacket.WithSnapLen(65535),
)
if err != nil {
	log.Fatal(err)
}
defer capIn.Close()
```

### Starlark

```python
src = io.afpacket("src", iface = "any", snaplen = 65535)
flt = transform.filter(
    "only_wg",
    default_action = "drop",
    rules = [
        rule(proto = "udp", src_port = 51820, action = "accept"),
        rule(proto = "udp", dst_port = 51820, action = "accept"),
    ],
)
out = io.pcap("dump", path = "/tmp/wg.pcap", link_type = "raw", sync = True)

chain("capture", input = src, transforms = [flt], output = out)
```
