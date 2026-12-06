# transform/echo

Package `echo` provides a `module.Transformer` that turns incoming packets around by swapping source and destination endpoints (and interfaces), and optionally prepending a byte prefix to the payload. It is typically paired with a server reply output (such as `io/udpserver`'s `reply` port) to echo packets back to their sender.

## How It Works

```text
  Incoming Packet
  +----------------------------------------+
  | Src:          10.0.0.1:5000            |
  | Dst:          10.0.0.2:9000            |
  | IngressIface: "eth0"                   |
  | EgressIface:  "eth1"                   |
  | Payload:      "hello"   (Size: 5)      |
  +-------------------+--------------------+
                      |
                      v
  +----------------------------------------+
  |            transform/echo              |
  |                                        |
  |  1. pkt == nil? ---> Drop (error)      |
  |  2. Swap Src <-> Dst                   |
  |  3. Swap IngressIface <-> EgressIface  |
  |  4. If prefix configured:              |
  |       Payload = prefix + Payload       |
  |       Size    = updated length         |
  +-------------------+--------------------+
                      |
                      v  module.Continue
  Outgoing Packet
  +----------------------------------------+
  | Src:          10.0.0.2:9000            |
  | Dst:          10.0.0.1:5000            |
  | IngressIface: "eth1"                   |
  | EgressIface:  "eth0"                   |
  | Payload:      "echo:hello" (Size: 10)  |
  +----------------------------------------+
```

## Behavior

- **Endpoint & interface swap**: Mutates the packet in place, swapping `pkt.Src` with `pkt.Dst` and `pkt.IngressIface` with `pkt.EgressIface`.
- **Optional payload prefix**: When a non-empty prefix is configured, allocates a new slice containing `prefix` followed by the original `pkt.Payload`. If `pkt.Size == 0`, `pkt.Size` is set to `len(out)`; otherwise `pkt.Size` is incremented by `len(prefix)`.
- **Nil packet**: Returns `(nil, module.Drop, err)`.
- **Hooks**: Not supported.

## Configuration

| Go Option | Starlark Key | Default | Description |
| --- | --- | --- | --- |
| `echo.WithName(name)` | 1st argument | `"echo"` | Transformer module name |
| `echo.WithPrefix(b)` | `prefix` (string) | none | Byte prefix prepended to each echoed payload |

## Usage

### Go

```go
tx, err := echo.New(
	echo.WithName("echo"),
	echo.WithPrefix([]byte("echo:")),
)
```

### Starlark

```python
srv = io.udp_server("edge", listen = "127.0.0.1:9000")
tx  = transform.echo("echo", prefix = "echo:")

chain("echo_chain", input = srv, transforms = [tx], output = srv.reply)
```
