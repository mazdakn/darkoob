# darkoob

**darkoob** is a modular networking pipeline written in Go. Packets enter through **Input I/O** modules, flow sequentially through **Transformers** inside a **Chain** (or branch/merge across goroutines via **FanOut** / **FanIn**), and exit through **Output I/O** modules—all orchestrated by an `engine.Engine`.

## Architecture

- **Input I/O** (`engine.Input`): produces `*packet.Packet` values (`modules/io/udp` server, `modules/io/tcp` server, `modules/io/afpacket`, `modules/io/tun`, `modules/io/wireguard`, `modules/io/pcap` reader, `modules/io/udp` & `modules/io/tcp` client reply ports).
- **Transformers** (`engine.Transformer`): inspects, filters, or mutates packets synchronously inside a `Chain` (`modules/transform/filter`, `modules/transform/inspect`, `modules/transform/echo`, `starlark`).
- **Output I/O** (`engine.Output`): consumes packets at the end of a `Chain` or `FanOut` branch (`modules/io/udp` client, `modules/io/tcp` client, `modules/io/udp` & `modules/io/tcp` server reply ports, `modules/io/pcap`, `modules/io/tun` reply port, `modules/io/wireguard`).
- **Chain** (`engine.Chain`): evaluates transformers strictly sequentially on the caller's goroutine and forwards surviving packets to a terminal `Output` (multi-goroutine inputs such as `io.tcp_server` or multi-worker `io.udp_server` invoke it concurrently unless `fan_in` is enabled).
- **FanOut / Router / FanIn** (`engine.FanOut`, `engine.Router`, `engine.Engine.Bind`): broadcasts cloned packets across goroutines/channels (`FanOut`), synchronously routes packets to a single branch (`Router`), or multiplexes multiple inputs into a chain (`Bind`).
- **Engine** (`engine.Engine`): encapsulates chains, input bindings, goroutine supervision, graceful shutdown, and atomic statistics.

## Quick Start (Library)

```go
package main

import (
	"context"
	"log"

	"github.com/mazdakn/darkoob/engine"
	"github.com/mazdakn/darkoob/modules/io/udp"
	"github.com/mazdakn/darkoob/modules/transform/filter"
	"github.com/mazdakn/darkoob/net/proto"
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
		Match:   filter.Criteria{Protos: []proto.Proto{proto.UDP}},
		Payload: "forbidden",
		Action:  filter.Drop,
	})
	pktFilter, err := filter.New(filter.Config{Rules: []*filter.Rule{dropRule}})
	if err != nil {
		log.Fatal(err)
	}

	fwdChain, _ := engine.NewChain(engine.ChainConfig{
		Name:         "forward",
		Transformers: []engine.Transformer{pktFilter},
		Output:       cli,
	})
	revChain, _ := engine.NewChain(engine.ChainConfig{
		Name:   "reverse",
		Output: srv.ReplyOutput(),
	})

	eng := engine.New(engine.Config{})
	_ = eng.AddChain(fwdChain)
	_ = eng.AddChain(revChain)
	_ = eng.Bind("forward", srv)
	_ = eng.Bind("reverse", cli.ReplyInput())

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

chain("proxy", input = edge, transforms = [flt], output = up, reverse = True)
```

Run a Starlark pipeline with optional `--var` overrides (see [`docs/reference.md`](docs/reference.md) for the full DSL/module reference and [`samples/`](samples/README.md) for ready-to-use recipes):

```sh
./bin/darkoob validate samples/udp_proxy_tap.star
./bin/darkoob run samples/udp_proxy_tap.star --var remote=127.0.0.1:9001
```

## Container Image

Build a minimal static (`CGO_ENABLED=0`) container image:

```sh
docker build -t darkoob .
docker run --rm -v "$PWD/samples:/samples:ro" darkoob validate /samples/udp_proxy_tap.star
```

## CLI

```sh
make build
./bin/darkoob run --config pipeline.star
./bin/darkoob run samples/udp_proxy.star --var listen=127.0.0.1:9000 --var remote=127.0.0.1:9001
```

Commands:
- `darkoob run` — run a pipeline from a Starlark configuration script (`-c/--config` or positional path, `--var`, `--metrics-addr`; supports `SIGHUP` config reload)
- `darkoob validate` — statically validate a Starlark configuration script without opening sockets or files (`-c/--config` or positional path, `--var`)
- `darkoob graph` — render a Starlark pipeline topology as a Mermaid (`--format mermaid`) or Graphviz DOT (`--format dot`) diagram
- `darkoob wg status [iface]` — query WireGuard UAPI status for a running `modules/io/wireguard` tunnel (`--socket`; redacts `private_key` and `preshared_key` by default, pass `--show-keys` to display raw keys)
- `darkoob wg genkey` — generate a base64-encoded WireGuard X25519 private/public key pair
- `darkoob version` — print the build version

Flags (`darkoob run`, `darkoob validate`, `darkoob graph`):
- `-c, --config` — path to a Starlark pipeline configuration script (or pass as positional arg)
- `--var` — config script variable in `key=value` form (repeatable)
- `--var-file` — path to a `key=value` variables file (repeatable; overrides applied in order before `--var`, avoiding secret exposure in process arguments)
- `--metrics-addr` (`run` only) — HTTP address serving Prometheus `/metrics`, JSON `/debug/flows`, and `/healthz` (also configurable via `engine(metrics_addr = "127.0.0.1:9100")`)
- `-f, --format` (`graph` only) — diagram output format (`mermaid` or `dot`, default `mermaid`)
- `--log-level` — `debug`, `info`, `warn`, or `error` (persistent flag)

## Packages

| Package | Purpose |
|---|---|
| `engine` | Core pipeline interfaces (`Input`, `Transformer`, `TransformFunc`, `Output`, `Action`, `EmitFunc`), `Engine`, sequential `Chain`, synchronous `Router`, goroutine-backed `FanOut` & Fan-In, lifecycle and stats |
| `net/flow` | Dual-tuple pipeline flow/session table (`Table`, `Flow`, `Tuple`, conntrack reply binding, typed lifecycle callbacks) |
| `net/packet` | `Packet` metadata, payload, extensible `Meta`, and `Clone()` |
| `net/proto` | IP protocol numbers and name/number parsing |
| [`starlark`](docs/reference.md#starlark-transformstarlark) | Sandboxed Starlark runtime, packet transformer (`NewTransformer`), flow lifecycle hooks (`OnCreate`, `OnEstablished`, `OnExpire`), and Starlark/Go conversion helpers |
| `starlark/config` | Sandboxed Starlark pipeline loader (`Load`, `LoadFile`, `Validate`, `ValidateFile`, `RenderGraph`) wiring directly into `engine.Engine` |
| [`modules/transform/filter`](docs/reference.md#modulestransformfilter) | Immutable firewall-style packet filter (`Filter`, `Rule`, stateless & flow-stateful rules, counters, trace) |
| [`modules/transform/inspect`](docs/reference.md#modulestransforminspect) | Pure-Go L7 traffic inspector (TLS SNI/ALPN, DNS, HTTP/1.x, SSH) tagging `pkt.Meta` & `pkt.Flow` |
| [`modules/transform/echo`](docs/reference.md#modulestransformecho) | Echo-back transformer (swaps source/destination endpoints and optional payload prefix) |
| [`modules/io/afpacket`](docs/reference.md#modulesioafpacket) | Linux Raw IP L3 (`AF_PACKET` `SOCK_DGRAM`) packet capture `Input` |
| [`modules/io/pcap`](docs/reference.md#modulesiopcap) | Standard `.pcap` reader `Input` (`io.pcap_reader`) and writer `Output` (`io.pcap`) |
| [`modules/io/tun`](docs/reference.md#modulesiotun) | Linux L3 TUN interface `Input` and `ReplyOutput()` |
| [`modules/io/tcp`](docs/reference.md#modulesiotcp) | TCP `Server` `Input` (`io.tcp_server`, `ReplyOutput()`) and `Client` `Output` (`io.tcp_client`, `ReplyInput()`) |
| [`modules/io/udp`](docs/reference.md#modulesioudp) | UDP `Server` `Input` (`io.udp_server`, `ReplyOutput()`) and `Client` `Output` (`io.udp_client`, `ReplyInput()`) |
| [`modules/io/wireguard`](docs/reference.md#modulesiowireguard) | Pure-Go userspace WireGuard `Output` and `ReplyInput()` (in-memory virtual TUN + optional UAPI socket) |
| `cmd/darkoob` | CLI binary (`run`, `validate`, `graph`, `wg`, `version`) |
| [`fv`](fv/README.md) | Docker-based functional verification lab (`fv/lab`, `fv/scenarios`) |

## Testing & Verification

```sh
make all
make fv
```

`make all` runs `go vet`, `golangci-lint`, unit tests (`-vet=all -race -cover`) across root and `fv/lab`, and builds `bin/darkoob`. `make fv` runs the Docker-based container networking scenarios in `fv/scenarios`.

## License

Apache 2.0 (see [LICENSE](LICENSE)).
