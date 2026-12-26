# TCP (default) or UDP packet listener writing payloads to stdout, stderr, or a
# file.
#
# Validate:
#   darkoob validate examples/cat.star
#
# Run (TCP -> stdout):
#   darkoob run examples/cat.star \
#     --var listen=127.0.0.1:9000 \
#     --var delimiter=$'\n'
#
# Run (UDP -> file):
#   darkoob run examples/cat.star \
#     --var proto=udp \
#     --var listen=127.0.0.1:9000 \
#     --var output=/tmp/packets.out \
#     --var append=true \
#     --var sync=true \
#     --var max_packets=100

proto  = var("proto", "tcp").lower()
listen = var("listen", "127.0.0.1:9000")

srv = io.udp_server("cat-in", listen = listen) if proto == "udp" else io.tcp_server("cat-in", listen = listen)
out = io.file(
    "file-out",
    path = var("output", "-"),
    append = var("append", "false").lower() == "true",
    delimiter = var("delimiter", ""),
    sync = var("sync", "false").lower() == "true",
    max_packets = int(var("max_packets", "0")),
)

chain("cat", input = srv, output = out)
