# UDP forwarding proxy with optional bidirectional reply routing and packet
# filtering.
#
# Validate:
#   darkoob validate examples/udp_proxy.star
#
# Run:
#   darkoob run examples/udp_proxy.star \
#     --var listen=127.0.0.1:9000 \
#     --var remote=127.0.0.1:9001 \
#     --var drop_src=192.0.2.0/24 \
#     --var drop_payload=forbidden

bidirectional = var("bidirectional", "true").lower() != "false"
drop_src      = var("drop_src", "")
drop_payload  = var("drop_payload", "")

rules = []
src_nets = [s.strip() for s in drop_src.split(",") if s.strip()]
if src_nets:
    rules.append(rule(name = "drop-src", order = 10, src_net = src_nets, action = "drop"))
if drop_payload:
    rules.append(rule(name = "drop-payload", order = 20, payload = drop_payload, action = "drop"))

edge = io.udp_server("edge", listen = var("listen", "127.0.0.1:9000"))
up   = io.udp_client(
    "up",
    remote = var("remote", "127.0.0.1:9001"),
    bidirectional = bidirectional,
    session_timeout = var("session_timeout", "60s"),
)

flt = transform.filter(
    "forward-filter",
    default_action = var("default_action", "accept"),
    rules = rules,
)

chain("forward", input = edge, transforms = [flt], output = up)
if bidirectional:
    chain("reverse", input = up.reply, output = edge.reply)
