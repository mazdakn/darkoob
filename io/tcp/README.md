# io/tcp

Package `tcp` provides both TCP I/O modules for `darkoob`:

- **`Server` (`module.Input`, Starlark `io.tcp_server`)**: accepts TCP connections, emits stream chunks as `Packet` values, and exposes a paired `ReplyOutput()` / `OutputPort("reply")` (`edge.reply`) that writes reverse-chain packets back over each client's established TCP connection.
- **`Client` (`module.Output`, Starlark `io.tcp_client`)**: forwards payloads over TCP in one-way mode or session-aware bidirectional mode via `ReplyInput()` / `InputPort("reply")` (`up.reply`), with automatic `flow.Table.BindReplyTuple` correlation.

## Server Configuration

| Go Field (`tcp.ServerConfig`) | Starlark Key (`io.tcp_server`) | Default | Description |
| --- | --- | --- | --- |
| `Name` | 1st argument | `"tcp-server"` | Input module name |
| `ListenAddr` | `listen` (string, required) | — | Local TCP `host:port` to bind |
| `ReadBufferSize` | `read_buffer_size` (int) | `32768` | Per-connection read chunk size in bytes |
| `MaxConnections` | `max_connections` (int) | `1024` (`UnlimitedConnections` / `0` in Starlark = unlimited) | Cap on simultaneous active client connections |
| `IdleTimeout` | `idle_timeout` (duration/sec) | `60s` | Idle timeout after which inactive connections are closed |
| `Logger` | — | `slog.Default()` | Structured logger |

## Client Configuration

| Go Field (`tcp.ClientConfig`) | Starlark Key (`io.tcp_client`) | Default | Description |
| --- | --- | --- | --- |
| `Name` | 1st argument | `"tcp-client"` | Output module name |
| `RemoteAddr` | `remote` (string) | — | Static upstream `host:port` (required unless `use_packet_dst = True`) |
| `UsePacketDst` | `use_packet_dst` (bool) | `false` | Dial each packet's `pkt.Dst` dynamically |
| `Bidirectional` | `bidirectional` (bool) | `false` | Enable per-client upstream TCP sessions and `reply` input port |
| `DialTimeout` | `dial_timeout` (duration/sec) | `5s` | TCP dial timeout |
| `SessionTimeout` | `session_timeout` (duration/sec) | `60s` | Idle timeout for upstream TCP sessions |
| `MaxSessions` | `max_sessions` (int) | `512` (`UnlimitedSessions` / `0` in Starlark = unlimited) | Concurrent bidirectional session cap |
| `ReadBufferSize` | `read_buffer_size` (int) | `32768` | Upstream read chunk size in bytes |
| `ReplyBufferSize` | `reply_buffer_size` (int) | `256` | Buffered reply channel size |
| `Flows` | *(automatic)* | `nil` | Attached `*flow.Table` for NAT/proxy reply tuple binding |
| `Logger` | — | `slog.Default()` | Structured logger |

## Usage

### Go

```go
srv, err := tcp.NewServer(tcp.ServerConfig{
	Name:       "edge",
	ListenAddr: "127.0.0.1:9000",
})
if err != nil {
	log.Fatal(err)
}
defer srv.Close()

cli, err := tcp.NewClient(tcp.ClientConfig{
	Name:          "up",
	RemoteAddr:    "127.0.0.1:9001",
	Bidirectional: true,
})
if err != nil {
	log.Fatal(err)
}
defer cli.Close()
```

### Starlark

```python
edge = io.tcp_server("edge", listen = "127.0.0.1:9000")
up   = io.tcp_client("up", remote = "127.0.0.1:9001", bidirectional = True)

chain("forward", input = edge, output = up)
chain("reverse", input = up.reply, output = edge.reply)
```
