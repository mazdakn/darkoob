# io/tcpclient

Package `tcpclient` provides a TCP `module.Output` (`io.tcp_client`) supporting one-way forwarding and session-aware bidirectional proxying via `ReplyInput()` / `InputPort("reply")` (`up.reply`), with automatic `flow.Table.BindReplyTuple` correlation.

## Configuration

| Go Field (`tcpclient.Config`) | Starlark Key | Default | Description |
| --- | --- | --- | --- |
| `Name` | 1st argument | `"tcp-client"` | Output module name |
| `RemoteAddr` | `remote` (string) | — | Static upstream `host:port` (required unless `use_packet_dst = True`) |
| `UsePacketDst` | `use_packet_dst` (bool) | `false` | Dial each packet's `pkt.Dst` dynamically |
| `Bidirectional` | `bidirectional` (bool) | `false` | Enable per-client upstream TCP sessions and `reply` input port |
| `DialTimeout` | `dial_timeout` (duration/sec) | `5s` | TCP dial timeout |
| `SessionTimeout` | `session_timeout` (duration/sec) | `60s` | Idle timeout for upstream TCP sessions |
| `MaxSessions` | `max_sessions` (int) | `512` (`0` in Starlark = unlimited) | Concurrent bidirectional session cap |
| `ReadBufferSize` | `read_buffer_size` (int) | `32768` | Upstream read chunk size in bytes |
| `ReplyBufferSize` | `reply_buffer_size` (int) | `256` | Buffered reply channel size |
| `Flows` | — | `nil` | Attached `*flow.Table` for NAT/proxy reply tuple binding |
| `Logger` | — | `slog.Default()` | Structured logger |

## Usage

```python
edge = io.tcp_server("edge", listen = "127.0.0.1:9000")
up   = io.tcp_client("up", remote = "127.0.0.1:9001", bidirectional = True)

chain("forward", input = edge, output = up)
chain("reverse", input = up.reply, output = edge.reply)
```
