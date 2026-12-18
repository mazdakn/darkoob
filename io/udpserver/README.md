# io/udpserver

Package `udpserver` provides a UDP listener `module.Input` for `darkoob`, plus an optional `ReplyOutput()` / `OutputPort("reply")` sharing the listener socket for bidirectional flows (such as reverse proxy chains or echo servers). It supports multi-worker `SO_REUSEPORT` scaling on Unix.

## How It Works

```text
  Remote UDP Clients
      |        ^
      v        |  ReplyOutput() / srv.reply (WriteToUDPAddrPort -> pkt.Dst)
  +----------------------------------------------------------+
  |                       io/udpserver                       |
  |                                                          |
  |  Worker 1..N (SO_REUSEPORT on Unix when workers > 1)     |
  |    1. ReadFromUDPAddrPort                                |
  |    2. Build Packet (Src, Dst, Proto=UDP, Payload, Size)  |
  +----------------------------+-----------------------------+
                               |
                               v  emit(ctx, pkt)
                     Engine Chain / FanOut
```

## Behavior

- **Multi-worker scaling**: When `Workers > 1` on Unix, each worker binds its own `SO_REUSEPORT` socket to `ListenAddr` so the kernel hashes flows across worker goroutines.
- **Reply port**: Implements `module.OutputPorts` exposing `"reply"` (`srv.ReplyOutput()`), which sends `pkt.Payload` back to `pkt.Dst` from the listener socket.
- **Lifecycle**: Implements `module.Input`, `module.OutputPorts`, and `io.Closer`. For per-client admission and session metadata, enable pipeline `flows(on_create = ...)` alongside `transform.starlark`.

## Configuration

| Go Field (`udpserver.Config`) | Starlark Key | Default | Description |
| --- | --- | --- | --- |
| `Name` | 1st argument | `"udp-server"` | Input module name |
| `ListenAddr` | `listen` (string, required) | — | Local UDP bind address (e.g. `"0.0.0.0:9000"`) |
| `ReadBufferSize` | `read_buffer_size` (int) | `65536` | Per-read datagram buffer size in bytes |
| `Workers` | `workers` (int) | `1` | Number of concurrent UDP reader workers |
| `Logger` | — | `slog.Default()` | Structured logger |

## Usage

### Go

```go
srv, err := udpserver.New(udpserver.Config{
	Name:       "edge",
	ListenAddr: "127.0.0.1:9000",
	Workers:    4,
})
if err != nil {
	log.Fatal(err)
}
defer srv.Close()

replyOut := srv.ReplyOutput()
```

### Starlark

```python
edge = io.udp_server("edge", listen = "127.0.0.1:9000", workers = 4)
tx   = transform.echo("echo", prefix = "re:")

chain("echo", input = edge, transforms = [tx], output = edge.reply)
```
