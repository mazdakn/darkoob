# io/udp

Package `udp` provides both UDP I/O modules for `darkoob`:

- **`Server` (`module.Input`, Starlark `io.udp_server`)**: listens for UDP datagrams, supports multi-worker `SO_REUSEPORT` scaling on Unix, and exposes `ReplyOutput()` / `OutputPort("reply")` sharing the listener socket(s) for reverse-chain traffic.
- **`Client` (`module.Output`, Starlark `io.udp_client`)**: forwards packets over UDP in either stateless one-way mode or session-aware bidirectional mode with `ReplyInput()` / `InputPort("reply")` emitting upstream responses and automatic `flow.Table.BindReplyTuple` correlation.

## How It Works

```text
  Remote Clients                                           Upstream Target
      |    ^                                                    ^    |
      v    |  srv.ReplyOutput() (edge.reply)                    |    v  UDP Datagrams
  +--------------------+     Forward Chain      +------------------------+
  |     udp.Server     | ---------------------> |       udp.Client       |
  | (SO_REUSEPORT 1..N)|                        | stateless or per-Src   |
  |                    | <--------------------- | session table + reaper |
  +--------------------+     Reverse Chain      +------------------------+
                                 cli.ReplyInput() (up.reply)
```

## Server Configuration

| Go Field (`udp.ServerConfig`) | Starlark Key (`io.udp_server`) | Default | Description |
| --- | --- | --- | --- |
| `Name` | 1st argument | `"udp-server"` | Input module name |
| `ListenAddr` | `listen` (string, required) | — | Local UDP bind address (e.g. `"0.0.0.0:9000"`) |
| `ReadBufferSize` | `read_buffer_size` (int) | `65536` | Per-read datagram buffer size in bytes |
| `Workers` | `workers` (int) | `1` | Number of concurrent UDP reader workers (`SO_REUSEPORT` on Unix) |
| `Logger` | — | `slog.Default()` | Structured logger |

## Client Configuration

| Go Field (`udp.ClientConfig`) | Starlark Key (`io.udp_client`) | Default | Description |
| --- | --- | --- | --- |
| `Name` | 1st argument | `"udp-client"` | Output module name |
| `RemoteAddr` | `remote` (string) | — | Default upstream UDP destination (e.g. `"127.0.0.1:9001"`) |
| `UsePacketDst` | `use_packet_dst` (bool) | `false` | Route each packet to `pkt.Dst` when valid |
| `Bidirectional` | `bidirectional` (bool) | `false` | Enable per-client upstream sockets and `.reply` input port |
| `SessionTimeout` | `session_timeout` (duration/sec) | `"60s"` | Idle timeout before closing bidirectional sessions |
| `MaxSessions` | `max_sessions` (int) | `512` (`UnlimitedSessions` / `0` in Starlark = unlimited) | Max concurrent bidirectional UDP sessions |
| `ReadBufferSize` | `read_buffer_size` (int) | `65536` | Per-read datagram buffer size for upstream replies |
| `ReplyBufferSize` | `reply_buffer_size` (int) | `256` | Buffered channel capacity for `ReplyInput` |
| `Flows` | *(automatic)* | `nil` | Pipeline `*flow.Table` for asymmetric reply tuple binding |
| `Logger` | — | `slog.Default()` | Structured logger |

## Usage

### Go

```go
srv, err := udp.NewServer(udp.ServerConfig{
	Name:       "edge",
	ListenAddr: "127.0.0.1:9000",
	Workers:    4,
})
if err != nil {
	log.Fatal(err)
}
defer srv.Close()

cli, err := udp.NewClient(udp.ClientConfig{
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
edge = io.udp_server("edge", listen = "127.0.0.1:9000", workers = 4)
up   = io.udp_client("up", remote = "127.0.0.1:9001", bidirectional = True)

chain("forward", input = edge,     output = up)
chain("reverse", input = up.reply, output = edge.reply)
```
