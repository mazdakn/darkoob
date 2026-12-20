# L4 TCP TLS-SNI router using transform.inspect + flow_meta routing.
#
# Packet 1 (TLS ClientHello) is inspected by transform.inspect, which tags
# tls.sni onto both pkt.Meta and pkt.Flow. Subsequent encrypted packets on the
# same TCP flow inherit flow_meta["tls.sni"] and route directly to the matched
# upstream without terminating TLS.
#
# Validate:
#   darkoob validate examples/tls_sni_router.star
#
# Run:
#   darkoob run examples/tls_sni_router.star \
#     --var listen=127.0.0.1:8443 \
#     --var api_remote=127.0.0.1:9443 \
#     --var web_remote=127.0.0.1:9444

engine(metrics_addr = var("metrics_addr", "127.0.0.1:9100"))
flows(tcp_timeout = "5m")

edge   = io.tcp_server("edge", listen = var("listen", "127.0.0.1:8443"))
api_up = io.tcp_client("api_up", remote = var("api_remote", "127.0.0.1:9443"), bidirectional = True)
web_up = io.tcp_client("web_up", remote = var("web_remote", "127.0.0.1:9444"), bidirectional = True)

l7 = transform.inspect("l7", protocols = ["tls"], tag_flow = True)

dispatch = fanout(
    "sni_router",
    routes = [
        route(to = api_up, name = "api", flow_meta = {"tls.sni": var("api_sni", "api.example.com")}),
    ],
    default = web_up,
)

chain("forward", input = edge, transforms = [l7], output = dispatch)
chain("reverse", input = [api_up.reply, web_up.reply], fan_in = True, output = edge.reply)
