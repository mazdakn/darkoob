# Bidirectional L4 TCP proxy with flow tracking and inline payload filtering.
#
# Validate:
#   darkoob validate examples/tcp_proxy_filter.star
#
# Run:
#   darkoob run examples/tcp_proxy_filter.star \
#     --var listen=127.0.0.1:9000 \
#     --var remote=127.0.0.1:9001

flows(tcp_timeout = "5m")

edge = io.tcp_server(
    "edge",
    listen = var("listen", "127.0.0.1:9000"),
    idle_timeout = "60s",
)

up = io.tcp_client(
    "up",
    remote = var("remote", "127.0.0.1:9001"),
    bidirectional = True,
    dial_timeout = "5s",
    session_timeout = "60s",
)

flt = transform.filter(
    "ingress",
    default_action = "accept",
    rules = [
        rule(name = "drop-blocked-net", src_net = var("block_cidr", "192.0.2.0/24"), action = "drop"),
        rule(name = "drop-forbidden", proto = "tcp", payload = "forbidden", action = "drop"),
    ],
)

chain("forward", input = edge, transforms = [flt], output = up)
chain("reverse", input = up.reply, output = edge.reply)
