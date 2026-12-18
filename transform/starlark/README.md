# transform/starlark

Package `starlark` provides a `module.Transformer` that runs a pre-compiled, sandboxed Starlark function directly against each `*packet.Packet` (and its attached `*flow.Flow`, when pipeline flow tracking is enabled).

## Script API

The entry function (default `transform`) receives a `pkt` proxy:

- **Packet fields (read/write)**: `src`, `src_ip`, `src_port`, `dst`, `dst_ip`, `dst_port`, `proto`, `payload`, `size`, `ingress_iface`, `egress_iface`, `name`
- **Packet metadata**: `meta` (frozen dict), `get_meta(key, default=None)`, `set_meta(key, value)`, `del_meta(key)`
- **Flow (when tracked, else `None`)**: `pkt.flow.id`, `state`, `direction`, `fwd_packets`, `fwd_bytes`, `rev_packets`, `rev_bytes`, `meta`, `get_meta(key, default=None)`, `set_meta(key, value)`, `del_meta(key)`
- **Predeclared constants & builtins**: `CONTINUE` (`ALLOW`), `DROP` (`DENY`), `hex_encode`, `hex_decode`, `byte_at`, `bytes`
- **Return value**: `CONTINUE`, `ALLOW`, `True`, or `None` forwards the packet; `DROP`, `DENY`, or `False` drops it.

## Configuration

| Go Option | Starlark Key | Default | Description |
| --- | --- | --- | --- |
| `starlark.WithName(name)` | 1st argument | `"starlark"` | Transformer module name |
| `starlark.WithCode(src)` | `code` (string) | — | Inline Starlark source code |
| `starlark.WithFile(path)` | `file` (string) | — | Path to a Starlark script (sandboxed to config directory) |
| `starlark.WithEntry(fn)` | `entry` (string) | `"transform"` | Entry function name |
| `starlark.WithMaxSteps(n)` | `max_steps` (int) | `100000` | Per-packet execution step budget |
| `starlark.WithLogger(l)` | — | `slog.Default()` | Logger for `print(...)` calls |

## Usage

```python
rewrite = transform.starlark("rewrite", code = """
def transform(pkt):
    if "DROP" in pkt.payload:
        return DROP
    tier = pkt.flow.get_meta("tier", "none") if pkt.flow else "none"
    pkt.payload = tier + ":" + pkt.payload
    return CONTINUE
""")

chain("forward", input = edge, transforms = [rewrite], output = up)
```
