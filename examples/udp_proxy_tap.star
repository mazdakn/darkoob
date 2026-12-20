# Bidirectional UDP proxy with inline packet filtering and a live .pcap tap.
#
# Validate:
#   darkoob validate examples/udp_proxy_tap.star
#
# Run:
#   darkoob run examples/udp_proxy_tap.star \
#     --var listen=127.0.0.1:9000 \
#     --var remote=127.0.0.1:9001 \
#     --var pcap=/tmp/proxy-tap.pcap

engine(log_level = var("log_level", "info"))

edge = io.udp_server("edge", listen = var("listen", "127.0.0.1:9000"))
up   = io.udp_client(
    "up",
    remote = var("remote", "127.0.0.1:9001"),
    bidirectional = True,
    session_timeout = var("session_timeout", "60s"),
)
tap  = io.pcap("tap", path = var("pcap", "/tmp/proxy-tap.pcap"), link_type = "raw", sync = True)

flt = transform.filter(
    "ingress",
    default_action = "accept",
    rules = [
        rule(name = "drop-blocked-net", src_net = var("block_cidr", "192.0.2.0/24"), action = "drop"),
        rule(name = "drop-forbidden", proto = "udp", payload = "forbidden", action = "drop"),
    ],
)

# Drop newest on congestion so slow pcap writes never stall forwarded traffic.
fwd = fanout("fwd_tap", backpressure = "drop_newest", branches = [up, tap])

chain("forward", input = edge, transforms = [flt], output = fwd)
chain("reverse", input = up.reply, output = edge.reply)
