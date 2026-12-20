# Sliding-window per-source-IP rate-limited UDP proxy with Prometheus metrics.
#
# Validate:
#   darkoob validate examples/udp_ratelimit.star
#
# Run:
#   darkoob run examples/udp_ratelimit.star \
#     --var listen=127.0.0.1:9000 \
#     --var remote=127.0.0.1:9001

engine(metrics_addr = var("metrics_addr", "127.0.0.1:9100"))

edge = io.udp_server("edge", listen = var("listen", "127.0.0.1:9000"))
up   = io.udp_client("up", remote = var("remote", "127.0.0.1:9001"), bidirectional = True)

rl = transform.ratelimit(
    "per_src_limit",
    scope = "src_ip",
    window = var("window", "1s"),
    max_packets = 100,
    max_bytes = 1048576,
)

chain("forward", input = edge, transforms = [rl], output = up)
chain("reverse", input = up.reply, output = edge.reply)
