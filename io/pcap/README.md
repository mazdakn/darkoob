# io/pcap

Package `pcap` provides pure-Go libpcap (`.pcap`) I/O modules without `libpcap` or CGO:

- **`Writer` (`module.Output`, Starlark `io.pcap`)**: writes microsecond-resolution, little-endian `.pcap` files. Packets carrying raw capture bytes in `Packet.Meta` (such as those from `io/afpacket`, `io/tun`, or `io/pcap.Reader`) are written verbatim; L4 UDP packets without raw capture bytes (such as packets tapped from `io/udp.Server` via a `FanOut`) are automatically synthesized into valid Raw IPv4/IPv6 + UDP frames when using `LinkTypeRaw`.
- **`Reader` (`module.Input`, Starlark `io.pcap_reader`)**: reads classic microsecond and nanosecond `.pcap` files (little- or big-endian; Raw IP, Ethernet + 802.1Q VLAN, Linux SLL, and BSD loopback) into decoded `*packet.Packet` values for offline replay and pipeline testing, exiting cleanly at EOF.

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

| Go Field (`pcap.Config`) | Starlark Key | Default | Description |
| --- | --- | --- | --- |
| `Name` | 1st argument | `"pcap"` | Output module name |
| `Path` | `path` (string, required) | — | Output `.pcap` file path to create |
| `Writer` | — | — | Custom `io.Writer` target (mutually exclusive with `Path`) |
| `SnapLen` | `snaplen` (int) | `65535` | Maximum bytes recorded per packet |
| `LinkType` | `link_type` (string/int) | `"raw"` (`101`) | Libpcap LINKTYPE/DLT (`"raw"`, `"ethernet"`, or DLT number) |
| `Sync` | `sync` (bool) | `false` | Fsync file after writing global header and each packet |
| `MaxPackets` | `max_packets` (int) | `0` (unlimited) | Cap total packet records written |

### Reader Config (`pcap.ReaderConfig`, Starlark `io.pcap_reader`)

| Go Field (`pcap.ReaderConfig`) | Starlark Key | Default | Description |
| --- | --- | --- | --- |
| `Name` | 1st argument | `"pcap-reader"` | Input module name |
| `Path` | `path` (string, required) | — | Input `.pcap` file path to read |
| `Reader` | — | — | Custom `io.Reader` source (mutually exclusive with `Path`) |
| `MaxPackets` | `max_packets` (int) | `0` (unlimited) | Stop cleanly after emitting at most N packets |
| `Realtime` | `realtime` (bool) | `false` | Pace emission using inter-packet capture timestamps |

## Usage

### Go

```go
out, err := pcap.New(pcap.Config{
	Name:     "dump",
	Path:     "/tmp/capture.pcap",
	LinkType: pcap.LinkTypeRaw,
	Sync:     true,
})
if err != nil {
	log.Fatal(err)
}
defer out.Close()
```

### Starlark

```python
src = io.pcap_reader("src", path = "/tmp/input.pcap")
out = io.pcap("dump", path = "/tmp/filtered.pcap", link_type = "raw", sync = True)

chain("replay", input = src, output = out)
```
