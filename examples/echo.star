# TCP (default) or UDP echo server with an optional payload prefix.
#
# Validate:
#   darkoob validate examples/echo.star
#
# Run (TCP):
#   darkoob run examples/echo.star \
#     --var listen=127.0.0.1:9000 \
#     --var prefix="re: "
#
# Run (UDP):
#   darkoob run examples/echo.star \
#     --var proto=udp \
#     --var listen=127.0.0.1:9000 \
#     --var prefix="re: "

proto  = var("proto", "tcp").lower()
listen = var("listen", "127.0.0.1:9000")

srv = io.udp_server("echo-in", listen = listen) if proto == "udp" else io.tcp_server("echo-in", listen = listen)
tx  = transform.echo("echo", prefix = var("prefix", ""))

chain("echo", input = srv, transforms = [tx], output = srv.reply)
