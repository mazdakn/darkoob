# io/tcpserver

Package `tcpserver` provides a TCP listener `module.Input` (`io.tcp_server`) and a paired `ReplyOutput()` / `OutputPort("reply")` (`edge.reply`) that writes reverse-chain packets back over each client's established TCP connection.

## Configuration

| Go Field (`tcpserver.Config`) | Starlark Key | Default | Description |
| --- | --- | --- | --- |
| `Name` | 1st argument | `"tcp-server"` | Input module name |
| `ListenAddr` | `listen` (string, required) | — | Local TCP `host:port` to bind |
| `ReadBufferSize` | `read_buffer_size` (int) | `32768` | Per-connection read chunk size in bytes |
| `MaxConnections` | `max_connections` (int) | `1024` (`0` in Starlark = unlimited) | Cap on simultaneous active client connections |
| `IdleTimeout` | `idle_timeout` (duration/sec) | `60s` | Idle timeout after which inactive connections are closed |
| `Logger` | — | `slog.Default()` | Structured logger |

## Usage

```python
edge = io.tcp_server("edge", listen = "127.0.0.1:9000")
up   = io.tcp_client("up", remote = "127.0.0.1:9001", bidirectional = True)

chain("forward", input = edge, output = up)
chain("reverse", input = up.reply, output = edge.reply)
```
