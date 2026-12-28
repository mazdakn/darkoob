# darkoob/e2e

End-to-end (E2E) test lab for **darkoob**—an automated Docker-based networking test harness in Go using `go test` and [`testcontainers-go`](https://github.com/testcontainers/testcontainers-go), kept in its own Go module (`github.com/mazdakn/darkoob/e2e`) so container/test dependencies stay isolated from `darkoob`'s root `go.mod`.

## Architecture

- **[`lab.go`](lab.go)**: Declarative test topology builder (`Lab`, `Network`, `Node`) with automatic `t.Cleanup()` lifecycle management, static IPAM subnet allocation, multi-homed gateway support, and command/UDP/TCP helpers.
- **[`daemon.go`](daemon.go)**: `Daemon` lifecycle handle and argv-safe process start/readiness/stop scripts for background `darkoob` processes.
- **[`agent.go`](agent.go)**: Once-per-process Linux binary builder and cache for copying `darkoob` into lab containers.
- **[`darkoob.go`](darkoob.go)**: Helpers for launching and managing `darkoob run` Starlark pipelines (`StartDarkoob`, `RunDarkoob`, `StartDarkoobEcho`) inside lab nodes.
- **[`pcap.go`](pcap.go)**: Helper (`ReadPCAPFile`) that copies `.pcap` files produced by `darkoob` out of containers and decodes them on the host via [`github.com/gopacket/gopacket`](https://github.com/gopacket/gopacket) into typed `[]gopacket.Packet` layers (`layers.IPv4`, `layers.UDP`, `layers.ICMPv4`).
- **[`wireguard.go`](wireguard.go)**: Pure-Go X25519 key generation (`GenerateWGKeyPair`) for userspace WireGuard pipelines (`modules/io/tun` ↔ `modules/io/wireguard`), eliminating any dependency on kernel WireGuard or `wireguard-tools` (`wg`).
- **[`tests/wireguard_filter_test.go`](tests/wireguard_filter_test.go)**: End-to-end test (`TestWireGuardInlineFilter`) verifying a full `darkoob` Starlark pipeline (`io.tun` with built-in `address`/`up`, `io.wireguard`, inline `transform.filter` dropping ICMP while allowing UDP, `fanout` → `io.pcap`, and a UDP echo pipeline).
- **[`tests/udp_proxy_test.go`](tests/udp_proxy_test.go)**: End-to-end test (`TestUDPProxyAndFilter`) verifying a multi-homed bidirectional UDP proxy (`io.udp_server` + `io.udp_client`) with `transform.filter` (`src_net` and `payload` rules) and broadcast `fanout` → `io.pcap`.
- **[`tests/udp_routing_test.go`](tests/udp_routing_test.go)**: End-to-end test (`TestUDPRouting`) verifying `router` (`routes`/`default`) dispatching UDP traffic across backend containers with a `fan_in` reverse chain.
- **[`tests/hooks_test.go`](tests/hooks_test.go)**: End-to-end test (`TestStarlarkHooks`) verifying `flows(on_create = ...)` admission/metadata hooks paired with `transform.starlark` packet drop/rewrite transformations.
- **[`tests/tcp_inspect_routing_test.go`](tests/tcp_inspect_routing_test.go)**: End-to-end test (`TestTCPInspectRoutingAndAdmin`) verifying `io.tcp_server`, bidirectional `io.tcp_client`, `transform.inspect` (HTTP Host flow tagging), `flow_meta` filtering & `router` dispatch, and live `/healthz`, `/metrics`, and `/debug/flows`.
- **[`tests/pcap_replay_test.go`](tests/pcap_replay_test.go)**: End-to-end test (`TestPCAPReplay`) verifying live `io.pcap` tap capture followed by offline `io.pcap_reader` → `transform.filter` → `io.pcap` replay.

## Running Tests

```bash
cd e2e

# Run unit tests (no Docker required)
go test -v .

# Run container networking tests (requires Docker daemon running)
go test -v ./tests/...
```
