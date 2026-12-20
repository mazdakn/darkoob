# Payload-routed UDP fan-out across two backends with a fan-in reverse chain.
#
# Validate:
#   darkoob validate examples/udp_router.star
#
# Run:
#   darkoob run examples/udp_router.star \
#     --var listen=127.0.0.1:9000 \
#     --var backend_a=127.0.0.1:9100 \
#     --var backend_b=127.0.0.1:9200

edge = io.udp_server("edge", listen = var("listen", "127.0.0.1:9000"))
up_a = io.udp_client("up_a", remote = var("backend_a", "127.0.0.1:9100"), bidirectional = True)
up_b = io.udp_client("up_b", remote = var("backend_b", "127.0.0.1:9200"), bidirectional = True)

dispatch = fanout(
    "dispatch",
    routes = [
        route(to = up_a, name = "alpha", payload = "^alpha:"),
    ],
    default = up_b,
)

chain("forward", input = edge, output = dispatch)
chain("reverse", input = [up_a.reply, up_b.reply], fan_in = True, output = edge.reply)
