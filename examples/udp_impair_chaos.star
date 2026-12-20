# Netem-style fault-injecting UDP proxy (drops, latency + jitter, corruption).
#
# Validate:
#   darkoob validate examples/udp_impair_chaos.star
#
# Run:
#   darkoob run examples/udp_impair_chaos.star \
#     --var listen=127.0.0.1:9000 \
#     --var remote=127.0.0.1:9001

engine(metrics_addr = var("metrics_addr", "127.0.0.1:9100"))

edge = io.udp_server("edge", listen = var("listen", "127.0.0.1:9000"))
up   = io.udp_client("up", remote = var("remote", "127.0.0.1:9001"), bidirectional = True)

chaos = transform.impair(
    "chaos",
    drop_rate = 0.05,
    corrupt_rate = 0.01,
    delay = var("delay", "40ms"),
    jitter = var("jitter", "10ms"),
    seed = 42,
)

chain("forward", input = edge, transforms = [chaos], output = up)
chain("reverse", input = up.reply, output = edge.reply)
