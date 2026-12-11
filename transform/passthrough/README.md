# transform/passthrough

Package `passthrough` provides a no-op `module.Transformer` that forwards packets unchanged by default, while supporting per-packet `"packet"` hooks (Starlark scripts, WebAssembly modules, or Go functions) to inspect, mutate, tag, or drop packets.

## How It Works

```text
  Incoming Packet (pkt)
           |
           v
  +----------------------------------------------------------+
  |                  transform/passthrough                   |
  |                                                          |
  |   Any "packet" hooks registered?                         |
  |     |                                                    |
  |     +-- no (fast path) ----------------------------+     |
  |     |                                              |     |
  |     +-- yes                                        |     |
  |          |                                         |     |
  |          v                                         |     |
  |   Build hook.Context (fields + cloned Meta)        |     |
  |          |                                         |     |
  |          v                                         |     |
  |   +----------+  Allow  +----------+                |     |
  |   |  Hook 1  | ------> |  Hook 2  | ---> ...       |     |
  |   +----+-----+         +----+-----+       |        |     |
  |        | Deny/err           | Deny/err    | Allow  |     |
  |        +---------+----------+             v        |     |
  |                  |               Apply changed     |     |
  |                  |               fields & Meta     |     |
  |                  |                        |        |     |
  |                  |                        +---+----+     |
  |                  |                            |          |
  +------------------+----------------------------+----------+
                     |                            |
                     v                            v
               module.Drop                 module.Continue
            (packet discarded)       (unchanged or mutated pkt)
```

## Behavior

- **Fast path**: If no `"packet"` hooks are registered, `Process` returns `(pkt, module.Continue, nil)` immediately without allocating a hook context.
- **Hook execution (`EventPacket = "packet"`)**: Registered hooks run sequentially in registration order against a capability-scoped `*hook.Context` configured with `PacketSpec` (`hook.CapAll` and a `WritableFields` allowlist covering the 12 packet fields below).
  - Returning `hook.Deny` (or an error) stops hook evaluation immediately and drops the packet (`module.Drop`).
  - Writing to an unlisted field fails immediately with `hook.ErrCapabilityDenied`.
  - When all hooks return `hook.Allow`, any fields modified via `Context.SetField` are validated and applied back onto `pkt` in write order, and metadata is synced back to `pkt.Meta`.
- **Payload & size updates**: Updating `"payload"` automatically adjusts `pkt.Size` by the payload length delta (or sets it to `len(newPayload)` if `pkt.Size == 0`). Setting `"size"` explicitly overrides `pkt.Size`.
- **Lifecycle & concurrency**: Implements `module.Transformer`, `hook.Hookable`, and `io.Closer` (closing any closable hooks such as Wasm runtimes). Safe for concurrent use.

## Hook Context Fields

| Field | Type | Description |
| --- | --- | --- |
| `src` | `string` | Source `"ip:port"` (empty if unset) |
| `src_ip` | `string` | Source IP address (empty if unset) |
| `src_port` | `int` | Source port (`0..65535`) |
| `dst` | `string` | Destination `"ip:port"` (empty if unset) |
| `dst_ip` | `string` | Destination IP address (empty if unset) |
| `dst_port` | `int` | Destination port (`0..65535`) |
| `proto` | `string` | Protocol name or number (e.g. `"udp"`, `"tcp"`) |
| `payload` | `[]byte` | Packet payload bytes |
| `size` | `int` | Packet size in bytes |
| `ingress_iface` | `string` | Ingress interface name |
| `egress_iface` | `string` | Egress interface name |
| `name` | `string` | Packet name |

`pkt.Meta` is also copied into `Context.Meta` before hooks run and synced back when allowed.

## Configuration

| Go Option | Starlark Key | Default | Description |
| --- | --- | --- | --- |
| `passthrough.WithName(name)` | 1st argument | `"passthrough"` | Transformer module name |
| `passthrough.WithHook(passthrough.EventPacket, h)` | `hooks = {"packet": [...]}` | none | Hook(s) invoked on every packet |

## Usage

### Go

```go
tx, err := passthrough.New(
	passthrough.WithName("bridge"),
	passthrough.WithHook(passthrough.EventPacket, myHook),
)
defer tx.Close()
```

### Starlark

```python
tagger = hook.starlark("tagger", code = """
def hook(ctx):
    if ctx.payload.startswith("DROP"):
        return DENY
    ctx.payload = "ok:" + ctx.payload
    return ALLOW
""")

pt = transform.passthrough(
    "bridge",
    hooks = {
        "packet": [tagger],
    },
)

chain("forward", input = edge, transforms = [pt], output = up)
```
