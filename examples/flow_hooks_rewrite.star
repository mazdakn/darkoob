# Stateful flow admission/tagging paired with a Starlark packet rewriter.
#
# - flows(on_create=...) rejects traffic from a blocked source IP and attaches
#   per-flow metadata ("tier") to admitted flows.
# - transform.starlark reads pkt.flow metadata, drops payloads containing
#   "DROP", and prefixes surviving payloads with the flow tier.
#
# Validate:
#   darkoob validate examples/flow_hooks_rewrite.star
#
# Run:
#   darkoob run examples/flow_hooks_rewrite.star \
#     --var listen=127.0.0.1:9000 \
#     --var remote=127.0.0.1:9001

flows(
    max_flows = 16384,
    udp_timeout = "60s",
    on_create = """
def on_create(ev):
    if ev.src_ip == "192.0.2.99":
        return DENY
    ev.set_meta("tier", "gold")
    return ALLOW
""",
    on_established = """
def on_established(f):
    f.set_meta("established", True)
""",
)

edge = io.udp_server("edge", listen = var("listen", "127.0.0.1:9000"))
up   = io.udp_client("up", remote = var("remote", "127.0.0.1:9001"), bidirectional = True)

rewrite = transform.starlark(
    "rewrite",
    code = """
def transform(pkt):
    if "DROP" in pkt.payload:
        return DROP
    tier = pkt.flow.get_meta("tier", "none") if pkt.flow else "none"
    pkt.payload = tier + ":" + pkt.payload
    return CONTINUE
""",
)

chain("forward", input = edge, transforms = [rewrite], output = up)
chain("reverse", input = up.reply, output = edge.reply)
