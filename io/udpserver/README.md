# io/udpserver

Package `udpserver` provides a UDP listener `module.Input` for `darkoob`, plus an optional `ReplyOutput()` / `OutputPort("reply")` sharing the listener socket for bidirectional flows (such as reverse proxy chains or echo servers). It supports multi-worker `SO_REUSEPORT` scaling on Unix and per-client admission hooks (`client_accept`).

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
  |    2. First packet from client (or expired)?             |
  |         -> run "client_accept" hooks (Read/Meta/Verdict) |
  |         -> Deny: drop datagram                           |
  |         -> Allow: cache session + metadata               |
  |    3. Build Packet (Src, Dst, Proto=UDP, Payload, Meta)  |
  +----------------------------+-----------------------------+
                               |
                               v  emit(ctx, pkt)
                     Engine Chain / FanOut
```

## Behavior

- **Multi-worker scaling**: When `workers > 1` on Unix with `WithListenAddr`, each worker binds its own `SO_REUSEPORT` socket to the same address so the kernel hashes flows across worker goroutines.
- **Reply port**: Implements `module.OutputPorts` exposing `"reply"` (`srv.ReplyOutput()`), which sends `pkt.Payload` back to `pkt.Dst` from the listener socket.
- **Client admission hooks (`EventClientAccept = "client_accept"`)**: Invoked when a datagram arrives from a previously unseen or expired client address. Granted `ClientAcceptSpec` (`CapRead | CapMeta | CapVerdict`): hooks can inspect client/datagram fields, attach session metadata copied onto emitted packets from that client, or return `Deny` to reject the client.
- **Lifecycle**: Implements `module.Input`, `module.OutputPorts`, `hook.Hookable`, and `io.Closer`.

## Hook Context Fields (`client_accept`)

| Field | Type | Description |
| --- | --- | --- |
| `client_addr` | `string` | Client `"ip:port"` |
| `client_ip` | `string` | Client IP address |
| `client_port` | `int` | Client UDP port |
| `local_addr` | `string` | Listener `"ip:port"` |
| `local_ip` | `string` | Listener IP address |
| `local_port` | `int` | Listener UDP port |
| `proto` | `string` | `"udp"` |
| `payload` | `[]byte` | Initial datagram payload |
| `size` | `int` | Initial datagram length in bytes |

## Configuration

| Go Option | Starlark Key | Default | Description |
| --- | --- | --- | --- |
| `udpserver.WithName(name)` | 1st argument | `"udp-server"` | Input module name |
| `udpserver.WithListenAddr(addr)` | `listen` (string, required) | — | Local UDP bind address (e.g. `"0.0.0.0:9000"`) |
| `udpserver.WithConn(c)` | — | — | Adopt an already-bound `*net.UDPConn` |
| `udpserver.WithReadBufferSize(n)` | `read_buffer_size` (int) | `65536` | Per-read datagram buffer size in bytes |
| `udpserver.WithWorkers(n)` | `workers` (int) | `1` | Number of concurrent UDP reader workers |
| `udpserver.WithClientTimeout(d)` | `client_timeout` (duration/sec) | `"60s"` | Idle timeout before `client_accept` re-runs for a client |
| `udpserver.WithOnClientAccept(h)` / `WithHook` | `hooks = {"client_accept": [...]}` | none | Admission hook(s) for new clients |
| `udpserver.WithLogger(l)` | — | `slog.Default()` | Structured logger |

## Usage

### Go

```go
srv, err := udpserver.New(
	udpserver.WithName("edge"),
	udpserver.WithListenAddr("127.0.0.1:9000"),
	udpserver.WithWorkers(4),
)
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
