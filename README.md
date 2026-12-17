# darkoob

**darkoob** is a modular networking pipeline written in Go. Packets enter through **Input I/O** modules, flow sequentially through **Transformers** inside a **Chain** (or branch/merge across goroutines via **FanOut** / **FanIn**), and exit through **Output I/O** modules—all orchestrated by an `engine.Engine`.

## Architecture

- **Input I/O** (`module.Input`): produces `*packet.Packet` values (`io/udpserver`, `io/afpacket`, `io/tun`, `io/wireguard`, `io/udpclient` reply port).
- **Transformers** (`module.Transformer`): inspects, filters, or mutates packets synchronously inside a `Chain` (`transform/filter`, `transform/echo`, `transform/passthrough`).
- **Output I/O** (`module.Output`): consumes packets at the end of a `Chain` or `FanOut` branch (`io/udpclient`, `io/udpserver` reply port, `io/pcap`, `io/file`, `io/tun` reply port, `io/wireguard`).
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
	"github.com/mazdakn/darkoob/io/udpclient"
	"github.com/mazdakn/darkoob/io/udpserver"
	"github.com/mazdakn/darkoob/net/proto"
	"github.com/mazdakn/darkoob/transform/filter"
)

func main() {
	srv, err := udpserver.New(udpserver.WithListenAddr("127.0.0.1:9000"))
	if err != nil {
		log.Fatal(err)
	}
	cli, err := udpclient.New(
		udpclient.WithRemoteAddr("127.0.0.1:9001"),
		udpclient.WithBidirectional(true),
	)
	if err != nil {
		log.Fatal(err)
	}

	pktFilter, err := filter.New()
	if err != nil {
		log.Fatal(err)
	}
	dropRule, _ := filter.NewRule(
		filter.WithName("drop-bad"),
		filter.WithProto(proto.UDP),
		filter.WithPayload("forbidden"),
		filter.WithAction(filter.Drop),
	)
	_ = pktFilter.AddRule(dropRule)

	fwdChain, _ := engine.NewChain("forward",
		engine.WithTransformers(pktFilter),
		engine.WithOutput(cli),
	)
	revChain, _ := engine.NewChain("reverse",
		engine.WithOutput(srv.ReplyOutput()),
	)

	eng := engine.New()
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

Topologies can be expressed in sandboxed Starlark scripts that compile into darkoob's format-agnostic pipeline Graph IR (`config.Spec`) and then build an `engine.Engine`:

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

Validate and inspect the resolved graph (JSON or Graphviz DOT) without binding sockets:

```sh
./bin/darkoob inspect --config pipeline.star --format dot
./bin/darkoob run --config pipeline.star --var remote=127.0.0.1:9001
```

## CLI

```sh
make build
./bin/darkoob run --config pipeline.star
./bin/darkoob proxy --listen 127.0.0.1:9000 --remote 127.0.0.1:9001 --bidirectional
```

Commands:
- `darkoob run` — run a pipeline from a Starlark configuration script (`-c/--config` or positional path, `--var`)
- `darkoob proxy` — run a quick UDP forwarding proxy with optional packet filtering
- `darkoob inspect` — evaluate and validate a Starlark config and print its Graph IR (`--format json|dot`)
- `darkoob echo` — run a UDP server that echoes packets back to senders (`--listen`, `--prefix`)
- `darkoob cat` — listen for UDP packets and write payloads to stdout or a file (`--listen`, `--output`, `--append`, `--delimiter`, `--sync`, `--max-packets`)
- `darkoob wg status [iface]` — query WireGuard UAPI status for a running `io/wireguard` tunnel
- `darkoob wg genkey` — generate a base64-encoded WireGuard X25519 private/public key pair
- `darkoob version` — print the build version

Flags (`darkoob run`):
- `-c, --config` — path to a Starlark pipeline configuration script (or pass as positional arg)
- `--var` — config script variable in `key=value` form (repeatable)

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
| `config` | Format-agnostic pipeline Graph IR (`Spec`), static DAG validator, `Registry`, DOT exporter, and `Engine` builder |
| `config/starlark` | Sandboxed Starlark frontend compiling pipeline scripts into `config.Spec` |
| `engine` | `Engine`, sequential `Chain`, goroutine-backed `FanOut` & `FanIn`, lifecycle and stats |
| `flow` | Sharded dual-tuple pipeline flow/session table (`Table`, `Flow`, `Tuple`, conntrack reply binding, lifecycle hooks) |
| `hook` | Capability-based module hook abstraction (`Capability`, `EventSpec`, `Event`, `Context`, `Hook`, `Runner`) |
| `hook/starlark` | Sandboxed Starlark hook runtime for any module event context |
| `module` | Core `Input`, `Transformer`, `Output`, `InputPorts`, `OutputPorts`, `Action`, and `EmitFunc` interfaces |
| `net/packet` | `Packet` metadata, payload, extensible `Meta`, and `Clone()` |
| `net/proto`, `net/port`, `net/set` | Protocol numbers, port ranges, and reusable IP/Port/IPPort/Iface/Proto sets |
| [`transform/filter`](transform/filter/README.md) | Stateless firewall-style packet filter (`Filter`, `Rule`, counters, trace) |
| [`transform/echo`](transform/echo/README.md) | Echo-back transformer (swaps source/destination endpoints and optional payload prefix) |
| [`transform/passthrough`](transform/passthrough/README.md) | No-op passthrough transformer supporting per-packet hooks (Starlark or Go) |
| [`io/afpacket`](io/afpacket/README.md) | Linux Raw IP L3 (`AF_PACKET` `SOCK_DGRAM`) packet capture `Input` |
| [`io/file`](io/file/README.md) | File and stdio (`stdout`/`stderr`) packet payload sink `Output` |
| [`io/pcap`](io/pcap/README.md) | Standard `.pcap` file writer `Output` (verbatim capture records or synthesized Raw IP UDP) |
| [`io/tun`](io/tun/README.md) | Linux L3 TUN interface `Input` and `ReplyOutput()` / `OutputPort("reply")` |
| [`io/udpserver`](io/udpserver/README.md) | UDP server `Input` and optional `ReplyOutput()` / `OutputPort("reply")` |
| [`io/udpclient`](io/udpclient/README.md) | Stateless and session-aware UDP client `Output` and optional `ReplyInput()` / `InputPort("reply")` |
| [`io/wireguard`](io/wireguard/README.md) | Pure-Go userspace WireGuard `Output` and `ReplyInput()` / `InputPort("reply")` (in-memory virtual TUN + optional UAPI socket) |
| `cmd/darkoob` | CLI binary (`run`, `proxy`, `inspect`, `echo`, `cat`, `wg`, `version`) |
| [`fv`](fv/README.md) | Docker-based functional verification lab (`fv/lab`, `fv/scenarios`) |

## Testing & Verification

```sh
make all
make fv
```

`make all` runs `go vet`, `golangci-lint`, unit tests (`-vet=all -race -cover`) across root and `fv/lab`, and builds `bin/darkoob`. `make fv` runs the Docker-based container networking scenarios in `fv/scenarios`.

## License

Apache 2.0 (see [LICENSE](LICENSE)).
