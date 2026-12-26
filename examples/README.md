# darkoob Starlark Examples

Ready-to-use pipeline configurations demonstrating darkoob's core modules and topology primitives. Every `.star` file in this directory is validated automatically by `go test ./starlark/config/...`.

| Example | Demonstrates |
| --- | --- |
| [`udp_proxy.star`](udp_proxy.star) | UDP forwarding proxy (`io.udp_server` ↔ `io.udp_client`) with optional bidirectional replies and `transform.filter` |
| [`echo.star`](echo.star) | TCP or UDP echo server (`io.tcp_server` / `io.udp_server` + `transform.echo`) with optional payload prefix |
| [`cat.star`](cat.star) | TCP or UDP packet listener writing payloads to stdout, stderr, or a file (`io.file`) |
| [`udp_proxy_tap.star`](udp_proxy_tap.star) | Bidirectional UDP proxy (`io.udp_server` ↔ `io.udp_client`), `transform.filter`, and broadcast `fanout` to `io.pcap` |
| [`tcp_proxy_filter.star`](tcp_proxy_filter.star) | Bidirectional L4 TCP proxy (`io.tcp_server` ↔ `io.tcp_client`) with flow tracking and `transform.filter` |
| [`tls_sni_router.star`](tls_sni_router.star) | L4 TCP TLS-SNI passthrough router (`transform.inspect` + `flow_meta` routing, no TLS termination) |
| [`udp_router.star`](udp_router.star) | Payload-routed `router` (`routes` + `default`) across two backends with auto fan-in `reverse = True` |
| [`flow_hooks_rewrite.star`](flow_hooks_rewrite.star) | `flows(on_create=..., on_established=...)` admission/metadata hooks + `transform.starlark` packet rewriting |
| [`wireguard_firewall.star`](wireguard_firewall.star) | Pure-Go userspace WireGuard tunnel (`io.tun` ↔ `io.wireguard`) with inline ICMP drop filter and `.pcap` tap |
| [`packet_capture.star`](packet_capture.star) | Linux L3 `io.afpacket` → `transform.filter` → `io.pcap` capture pipeline (no `tcpdump` or `libpcap`) |
| [`pcap_replay_filter.star`](pcap_replay_filter.star) | Offline `.pcap` replay (`io.pcap_reader` → `transform.filter` → `io.pcap`) with zero sockets or root |

## Usage

Validate any script statically without opening sockets or creating files:

```sh
./bin/darkoob validate examples/udp_proxy_tap.star
```

Run a pipeline with `--var` overrides:

```sh
./bin/darkoob run examples/udp_proxy_tap.star \
  --var listen=127.0.0.1:9000 \
  --var remote=127.0.0.1:9001 \
  --var pcap=/tmp/proxy-tap.pcap
```
