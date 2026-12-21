# darkoob

**darkoob** is a modular networking pipeline written in Go. Packets enter through **Input I/O** modules, flow sequentially through **Transformers** inside a **Chain** (or branch/merge across goroutines via **FanOut** / **FanIn**), and exit through **Output I/O** modules—all orchestrated by an `engine.Engine`.

## Architecture

- **Input I/O** (`module.Input`): produces `*packet.Packet` values (`io/udp` server, `io/tcp` server, `io/afpacket`, `io/tun`, `io/wireguard`, `io/pcap` reader, `io/pktgen`, `io/udp` & `io/tcp` client reply ports).
- **Transformers** (`module.Transformer`): inspects, filters, rate-limits, injects faults, or mutates packets synchronously inside a `Chain` (`transform/filter`, `transform/inspect`, `transform/ratelimit`, `transform/fault`, `transform/echo`, `transform/starlark`).
- **Output I/O** (`module.Output`): consumes packets at the end of a `Chain` or `FanOut` branch (`io/udp` client, `io/tcp` client, `io/udp` & `io/tcp` server reply ports, `io/pcap`, `io/file`, `io/tun` reply port, `io/wireguard`).
- **Chain** (`engine.Chain`): evaluates transformers strictly sequentially in a single goroutine and forwards surviving packets to a terminal `Output`.
- **FanOut / FanIn** (`engine.FanOut`, `engine.Engine.BindFanIn`): connects chains/branches across goroutines and bounded channels.
- **Engine** (`engine.Engine`): encapsulates chains, input bindings, goroutine supervision, graceful shutdown, and atomic statistics.

## Quick Start (Library)

```go
package main

import (
	"context"
	"log"

	"github.com/mazdakn/darkoob/engine"
	"github.com/mazdakn/darkoob/io/udp"
	"github.com/mazdakn/darkoob/module"
	"github.com/mazdakn/darkoob/net/proto"
	"github.com/mazdakn/darkoob/transform/filter"
)

func main() {
	srv, err := udp.NewServer(udp.ServerConfig{ListenAddr: "127.0.0.1:9000"})
	if err != nil {
		log.Fatal(err)
	}
	cli, err := udp.NewClient(udp.ClientConfig{
		RemoteAddr:    "127.0.0.1:9001",
		Bidirectional: true,
	})
	if err != nil {
		log.Fatal(err)
	}

	dropRule, _ := filter.NewRule(filter.RuleConfig{
		Name:    "drop-bad",
		Protos:  []proto.Proto{proto.UDP},
		Payload: "forbidden",
		Action:  filter.Drop,
	})
	pktFilter, err := filter.New(filter.Config{Rules: []*filter.Rule{dropRule}})
	if err != nil {
		log.Fatal(err)
	}

	fwdChain, _ := engine.NewChain(engine.ChainConfig{
		Name:         "forward",
		Transformers: []module.Transformer{pktFilter},
		Output:       cli,
	})
	revChain, _ := engine.NewChain(engine.ChainConfig{
		Name:   "reverse",
		Output: srv.ReplyOutput(),
	})

	eng := engine.New(engine.Config{})
	_ = eng.AddChain(fwdChain)
	_ = eng.AddChain(revChain)
	_ = eng.Bind(srv, "forward")
	_ = eng.Bind(cli.ReplyInput(), "reverse")

	if err := eng.Run(context.Background()); err != nil {
		log.Fatal(err)
	}
}
```

## Starlark Pipeline Configuration

Topologies can be expressed in sandboxed Starlark scripts that build directly into an `engine.Engine`:

```python
edge = io.udp_server("edge", listen = var("listen", "127.0.0.1:9000"))
up   = io.udp_client("up", remote = var("remote", "127.0.0.1:9001"), bidirectional = True)

flt = transform.filter(
    "ingress",
    default_action = "accept",
    rules = [
        rule(name = "drop-bad", proto = "udp", payload = "forbidden", action = "drop"),
    ],
)

chain("forward", input = edge, transforms = [flt], output = up)
chain("reverse", input = up.reply, output = edge.reply)
```

Run a Starlark pipeline with optional `--var` overrides (see [`examples/`](examples/README.md) for ready-to-use recipes):

```sh
./bin/darkoob validate examples/udp_proxy_tap.star
./bin/darkoob run examples/udp_proxy_tap.star --var remote=127.0.0.1:9001
```

## Container Image

Build a minimal static (`CGO_ENABLED=0`) container image:

```sh
docker build -t darkoob .
docker run --rm -v "$PWD/examples:/examples:ro" darkoob validate /examples/udp_proxy_tap.star
```

## CLI

```sh
make build
./bin/darkoob run --config pipeline.star
./bin/darkoob proxy --listen 127.0.0.1:9000 --remote 127.0.0.1:9001 --bidirectional
```

Commands:
- `darkoob run` — run a pipeline from a Starlark configuration script (`-c/--config` or positional path, `--var`, `--metrics-addr`; supports `SIGHUP` config reload)
- `darkoob validate` — statically validate a Starlark configuration script without opening sockets or files (`-c/--config` or positional path, `--var`)
- `darkoob graph` — render a Starlark pipeline topology as a Mermaid (`--format mermaid`) or Graphviz DOT (`--format dot`) diagram
- `darkoob proxy` — run a quick UDP forwarding proxy with optional packet filtering
- `darkoob echo` — run a TCP (or UDP with `-u/--udp`) server that echoes packets back to senders (`--listen`, `--udp`, `--prefix`)
- `darkoob cat` — listen for TCP (or UDP with `-u/--udp`) packets and write payloads to stdout or a file (`--listen`, `--udp`, `--output`, `--append`, `--delimiter`, `--sync`, `--max-packets`)
- `darkoob wg status [iface]` — query WireGuard UAPI status for a running `io/wireguard` tunnel (`--socket`)
- `darkoob wg genkey` — generate a base64-encoded WireGuard X25519 private/public key pair
- `darkoob version` — print the build version

Flags (`darkoob run`, `darkoob validate`, `darkoob graph`):
- `-c, --config` — path to a Starlark pipeline configuration script (or pass as positional arg)
- `--var` — config script variable in `key=value` form (repeatable)
- `--metrics-addr` (`run` only) — HTTP address serving Prometheus `/metrics`, JSON `/debug/flows`, and `/healthz` (also configurable via `engine(metrics_addr = "127.0.0.1:9100")`)
- `-f, --format` (`graph` only) — diagram output format (`mermaid` or `dot`, default `mermaid`)

Flags (`darkoob proxy`):
- `-l, --listen` — local UDP listen address (default `127.0.0.1:9000`)
- `-r, --remote` — remote UDP destination address (required)
- `-b, --bidirectional` — enable session-backed reverse chain for upstream replies (default `true`)
- `--session-timeout` — idle timeout for bidirectional UDP sessions (default `60s`)
- `--drop-src` — source IPs/CIDRs to drop (repeatable or comma-separated)
- `--drop-payload` — regex patterns of payloads to drop (repeatable)
- `--default-action` — default filter action (`accept` or `drop`, default `accept`)
- `--log-level` — `debug`, `info`, `warn`, or `error` (persistent flag)

## Packages

| Package | Purpose |
|---|---|
| `config` | Sandboxed Starlark pipeline loader (`Load`, `LoadFile`, `Validate`, `ValidateFile`) wiring directly into `engine.Engine` |
| `engine` | `Engine`, sequential `Chain`, goroutine-backed `FanOut` & `FanIn`, lifecycle and stats |
| `flow` | Sharded dual-tuple pipeline flow/session table (`Table`, `Flow`, `Tuple`, conntrack reply binding, typed lifecycle callbacks) |
| `flow/starlark` | Sandboxed Starlark lifecycle hooks (`on_create`, `on_established`, `on_expire`) for `flow.Table` |
| `module` | Core `Input`, `Transformer`, `TransformFunc`, `Output`, `InputPorts`, `OutputPorts`, `Action`, and `EmitFunc` interfaces |
| `net/packet` | `Packet` metadata, payload, extensible `Meta`, and `Clone()` |
| `net/proto` | IP protocol numbers and name/number parsing |
| [`transform/filter`](transform/filter/README.md) | Immutable firewall-style packet filter (`Filter`, `Rule`, stateless & flow-stateful rules, counters, trace) |
| [`transform/inspect`](transform/inspect/README.md) | Pure-Go L7 traffic inspector (TLS SNI/ALPN, DNS, HTTP/1.x, SSH) tagging `pkt.Meta` & `pkt.Flow` |
| [`transform/ratelimit`](transform/ratelimit/README.md) | Sliding-window packet/byte rate limiter (`global`, `src_ip`, `dst_ip`, `flow` scopes, Prometheus metrics) |
| [`transform/fault`](transform/fault/README.md) | Netem-style fault injector (probabilistic drops, delay + jitter, bit corruption, deterministic seed) |
| [`transform/echo`](transform/echo/README.md) | Echo-back transformer (swaps source/destination endpoints and optional payload prefix) |
| [`transform/starlark`](transform/starlark/README.md) | Sandboxed Starlark packet transformer operating directly on `*packet.Packet` and `*flow.Flow` |
| [`io/afpacket`](io/afpacket/README.md) | Linux Raw IP L3 (`AF_PACKET` `SOCK_DGRAM`) packet capture `Input` |
| [`io/file`](io/file/README.md) | File and stdio (`stdout`/`stderr`) packet payload sink `Output` |
| [`io/pcap`](io/pcap/README.md) | Standard `.pcap` reader `Input` (`io.pcap_reader`) and writer `Output` (`io.pcap`) |
| [`io/pktgen`](io/pktgen/README.md) | Synthetic random TCP/UDP packet generator `Input` (`io.pktgen`) and deterministic unit-test packet source |
| [`io/tun`](io/tun/README.md) | Linux L3 TUN interface `Input` and `ReplyOutput()` / `OutputPort("reply")` |
| [`io/tcp`](io/tcp/README.md) | TCP `Server` `Input` (`io.tcp_server`, `ReplyOutput()`) and `Client` `Output` (`io.tcp_client`, `ReplyInput()`) |
| [`io/udp`](io/udp/README.md) | UDP `Server` `Input` (`io.udp_server`, `ReplyOutput()`) and `Client` `Output` (`io.udp_client`, `ReplyInput()`) |
| [`io/wireguard`](io/wireguard/README.md) | Pure-Go userspace WireGuard `Output` and `ReplyInput()` / `InputPort("reply")` (in-memory virtual TUN + optional UAPI socket) |
| `cmd/darkoob` | CLI binary (`run`, `proxy`, `echo`, `cat`, `wg`, `version`) |
| [`fv`](fv/README.md) | Docker-based functional verification lab (`fv/lab`, `fv/scenarios`) |

## Testing & Verification

```sh
make all
make fv
```

`make all` runs `go vet`, `golangci-lint`, unit tests (`-vet=all -race -cover`) across root and `fv/lab`, and builds `bin/darkoob`. `make fv` runs the Docker-based container networking scenarios in `fv/scenarios`.

## License

Apache 2.0 (see [LICENSE](LICENSE)).
