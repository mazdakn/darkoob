# darkoob/fv

Functional verification (FV) lab for **darkoob**—an automated Docker-based networking test lab in Go using `go test` and [`testcontainers-go`](https://github.com/testcontainers/testcontainers-go), kept in its own Go module (`github.com/mazdakn/darkoob/fv`) so container/test dependencies stay isolated from `darkoob`'s root `go.mod`.

## Architecture

- **[`lab/lab.go`](lab/lab.go)**: Declarative test topology builder (`Lab`, `Network`, `Node`) with automatic `t.Cleanup()` lifecycle management, static IPAM subnet allocation, multi-homed gateway support, sysctl configuration (`net.ipv4.ip_forward=1`), and command execution helpers.
- **[`lab/daemon.go`](lab/daemon.go)**: Unified `Daemon` lifecycle handle and argv-safe process start/readiness/stop scripts shared by all background lab services.
- **[`lab/agent.go`](lab/agent.go)**: Once-per-process Linux binary builder and cache for copying `darkoob` into lab containers.
- **[`lab/darkoob.go`](lab/darkoob.go)**: Helpers for launching and managing `darkoob run` Starlark pipelines (`StartDarkoob`) and `darkoob echo` servers (`StartDarkoobEcho`) inside lab nodes.
- **[`lab/pcap.go`](lab/pcap.go)**: Packet capture powered by `darkoob` itself (`io/afpacket` -> `transform/filter` -> `io/pcap` via Starlark config) with zero dependency on `tcpdump` or `libpcap`, decoded on the host via [`github.com/gopacket/gopacket`](https://github.com/gopacket/gopacket) into typed `[]gopacket.Packet` layers (`layers.IPv4`, `layers.UDP`, `layers.ICMPv4`).
- **[`lab/wireguard.go`](lab/wireguard.go)**: Pure-Go userspace WireGuard tunnel setup powered by `darkoob` itself (`io/tun` ↔ `io/wireguard` via Starlark config) and `darkoob wg status` (`SetupWireGuard`, `WireGuardStatus`), eliminating any dependency on kernel WireGuard or `wireguard-tools` (`wg`).
- **[`lab/suricata.go`](lab/suricata.go)**: On-demand Suricata daemon lifecycle management (`StartSuricata`, `Stop`) and structured `eve.json` / `fast.log` alert inspection (`Alerts`, `FastLog`).
- **[`lab/tailscale.go`](lab/tailscale.go)**: Self-contained Headscale control plane and embedded DERP/STUN setup (`InstallHeadscale`, `StartHeadscale`, `CreateAuthKey`) paired with Tailscale node lifecycle and status helpers (`InstallTailscale`, `StartTailscale`, `WaitForPeer`, `Status`, `Ping`).
- **[`scenarios/wireguard_gateway_test.go`](scenarios/wireguard_gateway_test.go)**: End-to-end test (`TestWireGuardPeersViaSuricata`) where two WireGuard peers on separate subnets (`172.28.10.0/24` and `172.28.20.0/24`) establish an encrypted tunnel (`10.100.0.0/24`) routed and inspected through an intermediate Suricata gateway container.
- **[`scenarios/tailscale_gateway_test.go`](scenarios/tailscale_gateway_test.go)**: End-to-end test (`TestTailscaleTailnetViaGateway`) where two Tailscale nodes on separate subnets (`172.28.10.0/24` and `172.28.20.0/24`) register with a local Headscale coordination server on the gateway (`172.28.10.254:8080`) and establish direct encrypted peer-to-peer connectivity (`100.64.0.1` <-> `100.64.0.2`) over `tailscale0`.
- **[`scenarios/darkoob_wireguard_filter_test.go`](scenarios/darkoob_wireguard_filter_test.go)**: End-to-end test (`TestDarkoobWireGuardInlineFilter`) verifying a full `darkoob` Starlark pipeline (`io.tun` with built-in `address`/`up`, `io.wireguard`, inline `transform.filter` dropping ICMP while allowing UDP, `fanout` → `io.pcap`, and `darkoob echo`).
- **[`scenarios/darkoob_udp_proxy_test.go`](scenarios/darkoob_udp_proxy_test.go)**: End-to-end test (`TestDarkoobUDPProxyAndFilter`) verifying a multi-homed bidirectional UDP proxy (`io.udp_server` + `io.udp_client`) with `transform.filter` (`src_net` and `payload` rules) and broadcast `fanout` → `io.pcap`.
- **[`scenarios/darkoob_udp_routing_test.go`](scenarios/darkoob_udp_routing_test.go)**: End-to-end test (`TestDarkoobUDPRoutedFanOut`) verifying routed `fanout` (`mode = "route"`) dispatching UDP traffic across backend containers with a `fan_in` reverse chain.
- **[`scenarios/darkoob_hooks_test.go`](scenarios/darkoob_hooks_test.go)**: End-to-end test (`TestDarkoobStarlarkHooks`) verifying `flows(on_create = ...)` admission/metadata hooks paired with `transform.starlark` packet drop/rewrite transformations.

## Running Tests

```bash
cd fv

# Run unit tests (no Docker required)
go test -v ./lab/...

# Run container networking scenarios (requires Docker daemon running)
go test -v ./scenarios/...
```
