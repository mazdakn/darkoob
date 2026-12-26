# Pure-Go userspace WireGuard tunnel (io.tun <-> io.wireguard) with an inline
# firewall filter dropping decrypted ICMP while allowing UDP, plus a pcap tap.
#
# Generate real keys first with `darkoob wg genkey` and pass them via --var.
#
# Validate:
#   darkoob validate examples/wireguard_firewall.star
#
# Run (requires CAP_NET_ADMIN / root for TUN):
#   darkoob run examples/wireguard_firewall.star \
#     --var private_key=<LOCAL_PRIVKEY> \
#     --var peer_public_key=<PEER_PUBKEY> \
#     --var peer_endpoint=198.51.100.10:51820

tun_dev = io.tun(
    "tun",
    iface = var("iface", "wg0"),
    mtu = 1420,
    address = var("address", "10.100.0.1/24"),
    up = True,
)

wg = io.wireguard(
    "wg",
    # Placeholder 32-byte base64 keys for static validation; override with --var.
    private_key = var("private_key", "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="),
    listen_port = 51820,
    mtu = 1420,
    uapi = var("iface", "wg0"),
    peers = [
        peer(
            public_key = var("peer_public_key", "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="),
            endpoint = var("peer_endpoint", "198.51.100.10:51820"),
            allowed_ips = [var("peer_allowed_ip", "10.100.0.2/32")],
            persistent_keepalive = 25,
        ),
    ],
)

ingress_filter = transform.filter(
    "ingress_filter",
    default_action = "accept",
    rules = [
        rule(name = "drop-icmp", proto = ["icmp", "icmpv6"], action = "drop"),
    ],
)

tap = io.pcap("tap", path = var("pcap", "/tmp/wg-ingress.pcap"), link_type = "raw", sync = True)
ingress_out = fanout("ingress_tap", backpressure = "drop_newest", branches = [tun_dev.reply, tap])

chain(
    "tunnel",
    input = tun_dev,
    output = wg,
    reverse = {
        "transforms": [ingress_filter],
        "output": ingress_out,
    },
)
