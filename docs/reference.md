# darkoob Reference

Complete reference for darkoob's sandboxed Starlark pipeline DSL (`darkoob run`, `darkoob validate`, `darkoob graph`). For Go library types and constructors, use `go doc` on each package (e.g. `go doc github.com/mazdakn/darkoob/io/udp`). For runnable recipes, see [`examples/`](../examples/README.md).

## Table of Contents

- [Core Builtins](#core-builtins) (`var`, `vars`, `engine`, `flows`, `chain`, `fanout`, `router`, `route`, `rule`, `peer`)
- [I/O Modules (`io.*`)](#io-modules)
  - [`io.udp_server` / `io.udp_client`](#ioudp)
  - [`io.tcp_server` / `io.tcp_client`](#iotcp)
  - [`io.afpacket`](#ioafpacket)
  - [`io.tun`](#iotun)
  - [`io.wireguard`](#iowireguard)
  - [`io.pcap` / `io.pcap_reader`](#iopcap)
  - [`io.file`](#iofile)
  - [`io.pktgen`](#iopktgen)
- [Transform Modules (`transform.*`)](#transform-modules)
  - [`transform.filter`](#transformfilter)
  - [`transform.inspect`](#transforminspect)
  - [`transform.echo`](#transformecho)
  - [`transform.starlark`](#transformstarlark)

---

## Core Builtins

### Variables: `var(name, default=...)` and `vars`

Injected via `--var key=value` (CLI) or `config.LoadConfig.Vars` (Go). `var(name)` raises an error if unset and no default is provided. `vars` is a frozen dict of all supplied string variables.

### `engine(...)`

Global engine and observability settings.

| Argument | Type | Default | Description |
| --- | --- | --- | --- |
| `default_buffer_size` | `int` | `256` | Default channel buffer size for `fanout` / `fan_in` |
| `log_level` | `string` | `"info"` | `debug`, `info`, `warn`, or `error` |
| `metrics_addr` | `string` | `""` | HTTP listen address serving `/metrics`, `/debug/flows`, and `/healthz` |

### `flows(...)`

Enables and configures the pipeline's dual-tuple flow/session table (all keyword arguments).

| Argument | Type | Default | Description |
| --- | --- | --- | --- |
| `enabled` | `bool` | `True` | Set `False` to disable flow tracking |
| `max_flows` | `int` | `65536` | Active flow cap (`0` = unlimited) |
| `default_timeout` | `duration` | `"60s"` | Fallback idle timeout |
| `udp_timeout` | `duration` | `"60s"` | Idle timeout for UDP flows |
| `tcp_timeout` | `duration` | `"5m"` | Idle timeout for TCP flows |
| `icmp_timeout` | `duration` | `"30s"` | Idle timeout for ICMP flows |
| `closing_timeout` | `duration` | `"15s"` | Timeout for closing flows (TCP `FIN`/`RST` transitions tracked flows to `closing`) |
| `on_create` | `hook` or `list` | — | Starlark hook(s) run on new flow (`ALLOW`/`True`/`None` admits; `DENY`/`False` drops) |
| `on_established` | `hook` or `list` | — | Starlark hook(s) run when reverse traffic establishes a flow |
| `on_expire` | `hook` or `list` | — | Starlark hook(s) run on flow expiration |

Each hook entry accepts either an inline code string or a dict `{"code": ..., "file": ..., "entry": ..., "max_steps": ...}` (paths are sandboxed to the config directory). Example: [`examples/flow_hooks_rewrite.star`](../examples/flow_hooks_rewrite.star).

### `chain(name, ...)`

Evaluates transforms strictly sequentially on a single goroutine and writes surviving packets to `output`. Chains are themselves valid `output` endpoints (for composition or `fanout` branches).

| Argument | Type | Default | Description |
| --- | --- | --- | --- |
| `name` | `string` (required) | — | Unique chain identifier |
| `input` | `endpoint` or `list` | — | Source `io.*` input(s) (multiple inputs enable fan-in) |
| `transforms` | `transform` or `list` | `[]` | Ordered transforms applied synchronously |
| `output` | `endpoint` | — | Terminal `io.*`, `fanout`, or `chain` output |
| `fan_in` | `bool` | `False` | Force a buffered fan-in goroutine boundary even for 1 input |
| `buffer_size` | `int` | `engine.default_buffer_size` | Fan-in channel capacity |
| `enabled` | `bool` | `True` | Disabled chains and unreachable modules are not instantiated |
| `track_flows` | `bool` | `True` | Opt out of `flows(...)` tracking for this chain when `False` |
| `reverse` | `bool`, `transform`, `list`, or `dict` | `False` | Auto-wire a companion reverse chain (`<name>-reverse`) from downstream `.reply` input(s) back to `input.reply` (see below) |

`reverse` accepts:
- `True` — infer `.reply` input(s) from `output` (walking through `fanout` branches/routes/default and ignoring one-way taps like `io.pcap`) and wire them back to `input.reply` (auto-enabling fan-in when multiple reply inputs are collected).
- `transform` or `[transform, ...]` — same as `True`, applying the given transform(s) on the reverse path.
- `dict` — full customization with optional keys `name`, `input`, `transforms`, `output`, `fan_in`, `buffer_size`, `enabled`, and `track_flows` (omitted `input`/`output` are inferred; `enabled`, `track_flows`, and `buffer_size` inherit from the forward chain).

### `fanout(name, ...)`

Broadcasts cloned packets across multiple downstream endpoints via goroutines and bounded channels. (Also accepts `routes`/`default` as a backwards-compatible alias for [`router(...)`](#routername-).)

| Argument | Type | Default | Description |
| --- | --- | --- | --- |
| `name` | `string` (required) | — | Unique fanout identifier |
| `branches` | `endpoint` or `list` | — | Broadcast mode: clones packet to every branch |
| `buffer_size` | `int` | `engine.default_buffer_size` | Per-branch channel capacity |
| `backpressure` | `string` | `"block"` | `"block"` or `"drop_newest"` |

### `router(name, ...)`

Synchronously dispatches each packet to the first matching `route(...)` (or `default` when none match; otherwise drops), without spawning extra goroutines or channels.

| Argument | Type | Default | Description |
| --- | --- | --- | --- |
| `name` | `string` (required) | — | Unique router identifier |
| `routes` | `list` of `route(...)` | — | Ordered routes evaluated per packet |
| `default` | `endpoint` | — | Fallback output when no `route` matches (otherwise drops) |

### `route(to, name=..., <matchers...>)`

Matches packets inside a `router` using the same matcher kwargs as [`rule(...)`](#rule-criteria). `to` may be passed positionally or as a keyword argument. Examples: [`examples/udp_router.star`](../examples/udp_router.star), [`examples/tls_sni_router.star`](../examples/tls_sni_router.star).

### Ports

Bidirectional I/O modules expose their reply endpoint via `.reply` (`edge.reply`, `up.reply`).

---

## I/O Modules

### `io/udp`

- **`io.udp_server(name, ...)`** — `Input` with output port `.reply` (`edge.reply`). Supports multi-worker `SO_REUSEPORT` on Unix.
- **`io.udp_client(name, ...)`** — `Output`; with `bidirectional = True`, tracks per-client upstream sockets, drops spoofed sources (unless `use_packet_dst = True`), binds flow reply tuples, and exposes input port `.reply` (`up.reply`).

Example: [`examples/udp_proxy_tap.star`](../examples/udp_proxy_tap.star).

**`io.udp_server`**

| Argument | Type | Default | Description |
| --- | --- | --- | --- |
| `name` | `string` (required) | — | Module name |
| `listen` | `string` (required) | — | Local UDP `host:port` |
| `read_buffer_size` | `int` | `65536` | Per-read datagram buffer bytes |
| `workers` | `int` | `1` | Concurrent UDP reader workers (`SO_REUSEPORT` on Unix) |

**`io.udp_client`**

| Argument | Type | Default | Description |
| --- | --- | --- | --- |
| `name` | `string` (required) | — | Module name |
| `remote` | `string` | — | Upstream `host:port` (required unless `use_packet_dst = True`) |
| `use_packet_dst` | `bool` | `False` | Route each packet to `pkt.Dst` when valid |
| `bidirectional` | `bool` | `False` | Enable per-client sessions and `.reply` input port |
| `session_timeout` | `duration` | `"60s"` | Idle timeout before closing bidirectional sessions |
| `max_sessions` | `int` | `512` | Max concurrent sessions (`0` = unlimited) |
| `read_buffer_size` | `int` | `65536` | Upstream reply read buffer bytes |
| `reply_buffer_size` | `int` | `256` | Reply channel capacity |

### `io/tcp`

- **`io.tcp_server(name, ...)`** — `Input` emitting stream chunks as packets, with output port `.reply` writing back over each client's TCP connection.
- **`io.tcp_client(name, ...)`** — `Output`; with `bidirectional = True`, maintains per-client upstream TCP connections, binds flow reply tuples, and exposes input port `.reply`.

Example: [`examples/tcp_proxy_filter.star`](../examples/tcp_proxy_filter.star).

**`io.tcp_server`**

| Argument | Type | Default | Description |
| --- | --- | --- | --- |
| `name` | `string` (required) | — | Module name |
| `listen` | `string` (required) | — | Local TCP `host:port` |
| `read_buffer_size` | `int` | `32768` | Per-connection read chunk size in bytes |
| `max_connections` | `int` | `1024` | Max simultaneous client connections (`0` = unlimited) |
| `idle_timeout` | `duration` | `"60s"` | Idle timeout before closing inactive connections |

**`io.tcp_client`**

| Argument | Type | Default | Description |
| --- | --- | --- | --- |
| `name` | `string` (required) | — | Module name |
| `remote` | `string` | — | Upstream `host:port` (required unless `use_packet_dst = True`) |
| `use_packet_dst` | `bool` | `False` | Dial `pkt.Dst` dynamically |
| `bidirectional` | `bool` | `False` | Enable per-client upstream TCP sessions and `.reply` input port |
| `dial_timeout` | `duration` | `"5s"` | TCP dial timeout |
| `session_timeout` | `duration` | `"60s"` | Idle timeout for upstream sessions |
| `max_sessions` | `int` | `512` | Max concurrent sessions (`0` = unlimited) |
| `read_buffer_size` | `int` | `32768` | Upstream read chunk size in bytes |
| `reply_buffer_size` | `int` | `256` | Reply channel capacity |

### `io/afpacket`

Linux-only Raw IP L3 (`AF_PACKET` `SOCK_DGRAM`) packet capture `Input` requiring `CAP_NET_RAW` (no `libpcap`/`tcpdump`). Decodes IPv4/IPv6 + L4 headers and attaches `Packet.Capture` metadata (raw bytes, timestamp, link type `101`, and original length) for `io.pcap`. Example: [`examples/packet_capture.star`](../examples/packet_capture.star).

| Argument | Type | Default | Description |
| --- | --- | --- | --- |
| `name` | `string` (required) | — | Module name |
| `iface` | `string` | `"any"` | Interface name or `"any"` |
| `snaplen` | `int` | `65535` | Maximum captured bytes per packet |
| `max_packets` | `int` | `0` | Stop cleanly after emitting `n` packets (`0` = unlimited) |

### `io/tun`

Linux-only L3 TUN `Input` with output port `.reply` requiring `CAP_NET_ADMIN` and `/dev/net/tun`. Emits decoded IPv4/IPv6 packets with raw bytes in `Packet.Capture.Raw`; `.reply` injects raw IP bytes back into the interface. Example: [`examples/wireguard_firewall.star`](../examples/wireguard_firewall.star).

| Argument | Type | Default | Description |
| --- | --- | --- | --- |
| `name` | `string` (required) | — | Module name |
| `iface` | `string` | `"tun0"` | Kernel TUN interface name |
| `mtu` | `int` | `1420` | Interface MTU in bytes |
| `address` | `string` | `""` | Optional IPv4 CIDR to assign (e.g. `"10.100.0.1/24"`) |
| `up` | `bool` | `False` | Bring the interface UP on creation |

### `io/wireguard`

Pure-Go (`CGO_ENABLED=0`) userspace WireGuard `Output` backed by `wireguard-go` and an in-memory virtual TUN, with input port `.reply` for decrypted inbound packets (requires no kernel WireGuard, `/dev/net/tun`, or `CAP_NET_ADMIN`). Keys accept 32-byte base64 or 64-char hex. Example: [`examples/wireguard_firewall.star`](../examples/wireguard_firewall.star).

| Argument | Type | Default | Description |
| --- | --- | --- | --- |
| `name` | `string` (required) | — | Module name |
| `private_key` | `string` (required) | — | 32-byte X25519 private key |
| `listen_port` | `int` | `0` | Local UDP port (`0` = ephemeral) |
| `mtu` | `int` | `1420` | Virtual TUN MTU |
| `peers` | `list` of `peer(...)` | `[]` | Peer definitions |
| `uapi` | `string` | `""` | Optional Unix UAPI socket name (`/var/run/wireguard/<uapi>.sock`; inspect via `darkoob wg status`) |
| `outbound_buffer_size` | `int` | `256` | Outbound queue capacity |
| `reply_buffer_size` | `int` | `256` | Inbound decrypted reply queue capacity (drops newest when full) |

**`peer(...)`** (keyword arguments only): `public_key` (required), `preshared_key`, `endpoint` (`ip:port`), `allowed_ips` (string or list of CIDRs), `persistent_keepalive` (seconds).

### `io/pcap`

Pure-Go `.pcap` writer (`io.pcap`, `Output`) and reader (`io.pcap_reader`, `Input`) with no `libpcap` or CGO. `io.pcap` writes `Packet.Capture.Raw` verbatim when present and synthesizes Raw IPv4/IPv6 + UDP frames when tapping L4 UDP packets under `link_type = "raw"`. `io.pcap_reader` decodes Raw IP, Ethernet (+ 802.1Q VLAN), Linux SLL, and BSD loopback captures and exits cleanly at EOF. Example: [`examples/pcap_replay_filter.star`](../examples/pcap_replay_filter.star).

**`io.pcap`**

| Argument | Type | Default | Description |
| --- | --- | --- | --- |
| `name` | `string` (required) | — | Module name |
| `path` | `string` (required) | — | Output `.pcap` file path |
| `snaplen` | `int` | `65535` | Maximum bytes recorded per packet |
| `link_type` | `string` or `int` | `"raw"` (`101`) | `"raw"` (`101`), `"ethernet"`/`"eth"` (`1`), or DLT number |
| `sync` | `bool` | `False` | Fsync header and every written record |
| `max_packets` | `int` | `0` | Cap total recorded packets (`0` = unlimited) |

**`io.pcap_reader`**

| Argument | Type | Default | Description |
| --- | --- | --- | --- |
| `name` | `string` (required) | — | Module name |
| `path` | `string` (required) | — | Input `.pcap` file path |
| `max_packets` | `int` | `0` | Stop after emitting `n` packets (`0` = unlimited) |
| `realtime` | `bool` | `False` | Pace replay using inter-packet capture timestamps |

### `io/file`

File and stdio `Output` sink writing raw `pkt.Payload` bytes (optionally delimited). Paths `"-"` and `"stdout"` write to stdout; `"stderr"` writes to stderr (use `"./stdout"` for a literal file). Example: [`examples/cat.star`](../examples/cat.star).

| Argument | Type | Default | Description |
| --- | --- | --- | --- |
| `name` | `string` (required) | — | Module name |
| `path` | `string` | `"-"` | `"-"`, `"stdout"`, `"stderr"`, or file path |
| `append` | `bool` | `False` | Append instead of truncating |
| `delimiter` | `string` | `""` | Byte sequence appended after each payload |
| `sync` | `bool` | `False` | Fsync regular files after each packet write |
| `max_packets` | `int` | `0` | Cap total packets written (`0` = unlimited) |

### `io/pktgen`

Synthetic random TCP/UDP packet generator `Input` (also usable directly in Go tests via `Next()` / `Generate(n)`).

| Argument | Type | Default | Description |
| --- | --- | --- | --- |
| `name` | `string` (required) | — | Module name |
| `protos` | `string` or `list` | `["tcp", "udp"]` | Protocols (`"tcp"`, `"udp"`, or both) |
| `src_cidr` / `dst_cidr` | `string` | `"10.0.0.0/8"` / `"198.51.100.0/24"` | IPv4 or IPv6 CIDR for generated `Src`/`Dst` IPs |
| `src_port_min` / `src_port_max` | `int` | `1024` / `65535` | Inclusive source port range |
| `dst_port_min` / `dst_port_max` | `int` | `1` / `65535` | Inclusive destination port range |
| `min_payload` / `max_payload` | `int` | `16` / `256` | Payload byte length bounds (max `65535`) |
| `ingress_iface` | `string` | `""` | Optional `pkt.IngressIface` tag |
| `max_packets` | `int` | `0` | Stop cleanly after emitting `n` packets (`0` = unlimited) |
| `interval` | `duration` | `"0s"` | Delay between emitted packets |
| `seed` | `int` | random | Deterministic PRNG seed |

---

## Transform Modules

### `transform/filter`

Immutable, lock-free firewall-style packet filter. Rules are sorted by ascending `order` (first match wins); unmatched packets take `default_action`. Exposes per-rule Prometheus counters (`darkoob_filter_rule_packets_total`, `darkoob_filter_rule_bytes_total`). When `trace = True`, records inspected rules under `pkt.Meta["filter.trace"]`.

| Argument | Type | Default | Description |
| --- | --- | --- | --- |
| `name` | `string` (required) | — | Module name |
| `default_action` | `string` | `"accept"` | `"accept"` or `"drop"` when no rule matches |
| `trace` | `bool` | `False` | Record inspected rules in `pkt.Meta["filter.trace"]` |
| `rules` | `list` of `rule(...)` | `[]` | Ordered rules evaluated per packet |

#### Rule Criteria

All criteria on a `rule(...)` (and `route(...)`) are ANDed; multiple values in a single field are ORed.

| Starlark Key(s) | Matches |
| --- | --- |
| `action` (required on `rule`) | Verdict: `"accept"` or `"drop"` |
| `name`, `order` | Rule name and ascending evaluation order (default `0`) |
| `proto` / `not_proto` | Protocol name or number (e.g. `"udp"`, `"tcp"`, `"icmp"`) |
| `src_net` / `not_src_net`, `dst_net` / `not_dst_net` | Source or destination IP / CIDR |
| `src_port` / `not_src_port`, `dst_port` / `not_dst_port` | Source or destination port (`0..65535`) |
| `src_addr_port` / `not_src_addr_port`, `dst_addr_port` / `not_dst_addr_port` | Exact `ip:port` |
| `src_iface` / `not_src_iface`, `dst_iface` / `not_dst_iface` | Ingress or egress interface name |
| `state` / `not_state` | Flow state (`"new"`, `"established"`, `"closing"`, `"closed"`) |
| `direction` / `not_direction` | Flow direction (`"forward"`, `"reverse"`) |
| `meta` / `not_meta` | Packet metadata dict (`pkt.Meta`) |
| `flow_meta` / `not_flow_meta` | Tracked flow metadata dict (`pkt.Flow`) |
| `ip_flags` / `not_ip_flags` | Decoded IP flags (`"df"`, `"mf"`, `"evil"`, `"none"`, or comma-separated combo) |
| `ip_fragment` | Boolean matching fragmented IPv4/IPv6 packets (`True` or `False`) |
| `tcp_flags` / `not_tcp_flags` | Decoded TCP flags (`"fin"`, `"syn"`, `"rst"`, `"psh"`, `"ack"`, `"urg"`, `"ece"`, `"cwr"`, `"none"`, or comma-separated combo like `"syn,ack"`) |
| `icmp_type` / `not_icmp_type` | Decoded ICMP/ICMPv6 message type (`0..255`) |
| `icmp_code` / `not_icmp_code` | Decoded ICMP/ICMPv6 message code (`0..255`) |
| `payload` | RE2 regular expression matched against `pkt.Payload` |

### `transform/inspect`

Pure-Go L7 traffic inspector tagging `pkt.Meta` (and optionally `pkt.Flow`) and exposing `darkoob_inspect_packets_total{inspect,proto}`. Example: [`examples/tls_sni_router.star`](../examples/tls_sni_router.star).

| Argument | Type | Default | Description |
| --- | --- | --- | --- |
| `name` | `string` (required) | — | Module name |
| `protocols` | `string` or `list` | `["tls", "dns", "http", "ssh"]` | Subset of parsers to run |
| `tag_flow` | `bool` | `True` (Starlark) / `False` (Go) | Persist extracted tags onto `pkt.Flow` for `flow_meta` matching |

| Protocol | `app.proto` | Extracted Metadata Keys |
| --- | --- | --- |
| TLS ClientHello | `"tls"` | `tls.sni` (lowercase), `tls.alpn` (first protocol) |
| DNS (UDP & TCP) | `"dns"` | `dns.query` (lowercase), `dns.qtype`, `dns.is_response` (`bool`) |
| HTTP/1.x | `"http"` | `http.method`, `http.path`, `http.host` (lowercase) |
| SSH | `"ssh"` | `ssh.banner` |

### `transform/echo`

Swaps `pkt.Src` ↔ `pkt.Dst` and `pkt.IngressIface` ↔ `pkt.EgressIface` in place, optionally prepending `prefix` to `pkt.Payload`. Example: [`examples/echo.star`](../examples/echo.star).

| Argument | Type | Default | Description |
| --- | --- | --- | --- |
| `name` | `string` (required) | — | Module name |
| `prefix` | `string` | `""` | Optional byte prefix prepended to echoed payloads |

### `starlark` (`transform.starlark`)

Runs a pre-compiled, sandboxed Starlark function against each `*packet.Packet` (and its `*flow.Flow` when tracked). Example: [`examples/flow_hooks_rewrite.star`](../examples/flow_hooks_rewrite.star).

| Argument | Type | Default | Description |
| --- | --- | --- | --- |
| `name` | `string` (required) | — | Module name |
| `code` | `string` | — | Inline Starlark source (mutually exclusive with `file`) |
| `file` | `string` | — | Script path sandboxed to config directory |
| `entry` | `string` | `"transform"` | Entry function name |
| `max_steps` | `int` | `100000` | Per-packet execution step budget |

**Script API** (`def transform(pkt):`):
- **Read/write fields**: `src`, `src_ip`, `src_port`, `dst`, `dst_ip`, `dst_port`, `proto`, `payload`, `size`, `ingress_iface`, `egress_iface`, `name`
- **Decoded L3/L4 headers (read-only, or `None` when absent)**:
  - `pkt.ip`: `version`, `ttl`, `dscp`, `ecn`, `flags`, `flags_str`, `frag_offset`, `is_fragment`, `header_len`, `id`, `flow_label`, `has_flag(expr)`
  - `pkt.tcp`: `seq`, `ack`, `window`, `checksum`, `urgent`, `mss`, `data_offset`, `flags`, `flags_str`, `has_flag(expr)`
  - `pkt.icmp`: `type`, `code`, `checksum`, `id`, `seq`
- **Metadata**: `meta` (frozen dict), `get_meta(key, default=None)`, `set_meta(key, value)`, `del_meta(key)`
- **Flow (`pkt.flow`, or `None`)**: `id`, `state`, `direction`, `fwd_packets`, `fwd_bytes`, `rev_packets`, `rev_bytes`, `meta`, `get_meta`, `set_meta`, `del_meta`
- **Predeclared**: `CONTINUE`, `DROP`, `hex_encode`, `hex_decode`, `byte_at`, `bytes`
- **Return**: `CONTINUE`/`True`/`None` forwards; `DROP`/`False` drops
