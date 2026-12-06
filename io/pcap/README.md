# io/pcap

Package `pcap` provides a pure-Go libpcap (`.pcap`) `module.Output` that writes microsecond-resolution, little-endian `.pcap` files without `libpcap` or CGO. Packets carrying raw capture bytes in `Packet.Meta` (such as those from `io/afpacket` or `io/tun`) are written verbatim; L4 UDP packets without raw capture bytes (such as packets tapped from `io/udpserver` via a `FanOut`) are automatically synthesized into valid Raw IPv4/IPv6 + UDP frames when using `LinkTypeRaw`.

## How It Works

```text
  Incoming Packet (pkt)
           |
           v
  +----------------------------------------------------------+
  |                         io/pcap                          |
  |                                                          |
  |  1. Has Meta[capture.raw]?                               |
  |       yes -> use raw bytes + capture.orig_len            |
  |       no  -> LinkTypeRaw + UDP + valid Src/Dst?          |
  |                yes -> synthesize Raw IPv4/IPv6 + UDP     |
  |                no  -> fall back to pkt.Payload           |
  |  2. Truncate to snaplen if needed                        |
  |  3. Encode 16-byte pcap packet header + frame bytes      |
  |  4. Write under mutex (optional fsync if sync=true)      |
  +----------------------------+-----------------------------+
                               |
                               v
                     Standard .pcap File / io.Writer
                     (24-byte global header + records)
```

## Behavior

- **Global header**: Written immediately when `pcap.New(...)` succeeds (and fsynced when `sync = true`), guaranteeing a valid `.pcap` file even if zero packets are recorded.
- **Link types**: Supports `"raw"` (`101`, default), `"ethernet"` / `"eth"` (`1`), or any numeric DLT identifier.
- **Packet cap**: When `max_packets > 0`, additional packets written after reaching the limit are ignored cleanly.
- **Concurrency & lifecycle**: Implements `module.Output` and `io.Closer`. `Write` is safe for concurrent use; `Close` fsyncs and closes the owned file cleanly and is idempotent.
- **Hooks**: Not supported.

## Configuration

| Go Option | Starlark Key | Default | Description |
| --- | --- | --- | --- |
| `pcap.WithName(name)` | 1st argument | `"pcap"` | Output module name |
| `pcap.WithPath(path)` | `path` (string, required) | — | Output `.pcap` file path to create |
| `pcap.WithWriter(w)` | — | — | Write to an existing `io.Writer` instead of a file |
| `pcap.WithSnapLen(n)` | `snaplen` (int) | `65535` | Maximum bytes recorded per packet |
| `pcap.WithLinkType(lt)` | `link_type` (string/int) | `"raw"` (`101`) | Libpcap LINKTYPE/DLT (`"raw"`, `"ethernet"`, or DLT number) |
| `pcap.WithSync(b)` | `sync` (bool) | `false` | Fsync file after writing global header and each packet |
| `pcap.WithMaxPackets(n)` | `max_packets` (int) | `0` (unlimited) | Cap total packet records written |
| `pcap.WithLogger(l)` | — | `slog.Default()` | Structured logger |

## Usage

### Go

```go
out, err := pcap.New(
	pcap.WithName("dump"),
	pcap.WithPath("/tmp/capture.pcap"),
	pcap.WithLinkType(pcap.LinkTypeRaw),
	pcap.WithSync(true),
)
if err != nil {
	log.Fatal(err)
}
defer out.Close()
```

### Starlark

```python
src = io.afpacket("src", iface = "eth0")
out = io.pcap("dump", path = "/tmp/capture.pcap", link_type = "raw", sync = True)

chain("capture", input = src, output = out)
```
