# io/pktgen

Package `pktgen` provides a synthetic random TCP/UDP packet generator implementing `module.Input` (`io.pktgen`) for pipeline testing, benchmarking, and unit tests of other modules.

Because `io/pktgen` only depends on `module`, `net/packet`, and `net/proto`, any other package (`engine`, `flow`, `transform/*`, `io/*`) can import it directly in unit tests without import cycles.

## Configuration

| Go Field (`pktgen.Config`) | Starlark Key (`io.pktgen`) | Default | Description |
| --- | --- | --- | --- |
| `Name` | 1st argument | `"pktgen"` | Input module name |
| `Protos` | `protos` (string or list) | `["tcp", "udp"]` | Protocols to generate (`"tcp"`, `"udp"`, or both) |
| `SrcCIDR` | `src_cidr` (string) | `"10.0.0.0/8"` | IPv4 or IPv6 CIDR for generated `pkt.Src` IPs |
| `DstCIDR` | `dst_cidr` (string) | `"198.51.100.0/24"` | IPv4 or IPv6 CIDR for generated `pkt.Dst` IPs |
| `SrcPortMin` / `SrcPortMax` | `src_port_min` / `src_port_max` (int) | `1024`–`65535` | Inclusive source port range |
| `DstPortMin` / `DstPortMax` | `dst_port_min` / `dst_port_max` (int) | `1`–`65535` | Inclusive destination port range |
| `MinPayload` / `MaxPayload` | `min_payload` / `max_payload` (int) | `16`–`256` | Random payload byte length bounds (max `65535`) |
| `IngressIface` | `ingress_iface` (string) | `""` | Optional `pkt.IngressIface` tag |
| `MaxPackets` | `max_packets` (int) | `0` (unlimited) | Stop `Run` cleanly after emitting N packets |
| `Interval` | `interval` (duration/sec) | `0s` (unthrottled) | Delay between emitted packets in `Run` |
| `Seed` / `HasSeed` | `seed` (int) | random | Deterministic PRNG seed for reproducible tests |
| `Logger` | — | `slog.Default()` | Structured logger |

## Usage

### Go (as `module.Input` or direct unit-test helper)

```go
gen, err := pktgen.New(pktgen.Config{
	Protos:     []proto.Proto{proto.TCP, proto.UDP},
	SrcCIDR:    "10.0.0.0/24",
	DstCIDR:    "198.51.100.0/24",
	MaxPackets: 100,
	Seed:       42,
	HasSeed:    true,
})
if err != nil {
	t.Fatal(err)
}

// Direct unit-test usage:
pkt := gen.Next()
batch := gen.Generate(50)

// Or bind directly as an Engine Input:
_ = eng.Bind(gen, "forward")
```

### Starlark

```python
src = io.pktgen(
    "gen",
    protos = ["tcp", "udp"],
    src_cidr = "10.0.0.0/24",
    dst_cidr = "198.51.100.0/24",
    max_packets = 100,
    interval = "1ms",
    seed = 42,
)
out = io.file("sink", path = "-")

chain("main", input = src, output = out)
```
