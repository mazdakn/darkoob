# io/udpclient

Package `udpclient` provides a UDP `module.Output` supporting both stateless one-way forwarding and session-aware bidirectional proxying via `ReplyInput()` / `InputPort("reply")`.

## How It Works

```text
  Forward Chain                                  Reverse Chain
        |                                              ^
        v  Client.Write(ctx, pkt)                      |  cli.reply.Run(ctx, emit)
  +-------------------------------------------------------------------+
  |                           io/udpclient                            |
  |                                                                   |
  |  Stateless (bidirectional = false):                               |
  |    Send pkt.Payload via shared UDP socket -> target               |
  |                                                                   |
  |  Bidirectional (bidirectional = true):                            |
  |    Look up or open per-client upstream UDP socket (keyed by Src)  |
  |    Send pkt.Payload -> target                                     |
  |    Reader goroutine receives replies -> replies chan -> cli.reply |
  |    Idle reaper closes expired sessions after session_timeout      |
  +----------------------------------+--------------------------------+
                                     |  ^
                                     v  |  UDP Datagrams
                              Upstream Target
```

## Behavior

- **Target resolution**: Sends to `pkt.Dst` when `use_packet_dst = true` and `pkt.Dst` is valid; otherwise uses the configured `remote` address. At least one of `remote` or `use_packet_dst = true` is required.
- **Bidirectional mode**: When `bidirectional = true`, maintains one upstream UDP socket per unique `pkt.Src`, captures replies with `Src = upstream` and `Dst = original client`, and reaps idle sessions after `session_timeout`.
- **Ports**: Implements `module.Output`, `module.InputPorts` (exposing `"reply"` when `bidirectional = true`), and `io.Closer`.
- **Hooks**: Not supported.

## Configuration

| Go Field (`udpclient.Config`) | Starlark Key | Default | Description |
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
cli, err := udpclient.New(udpclient.Config{
	Name:          "up",
	RemoteAddr:    "127.0.0.1:9001",
	Bidirectional: true,
})
if err != nil {
	log.Fatal(err)
}
defer cli.Close()

replyIn := cli.ReplyInput()
```

### Starlark

```python
edge = io.udp_server("edge", listen = "127.0.0.1:9000")
up   = io.udp_client("up", remote = "127.0.0.1:9001", bidirectional = True)

chain("forward", input = edge,     output = up)
chain("reverse", input = up.reply, output = edge.reply)
```
