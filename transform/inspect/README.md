# transform/inspect

Package `inspect` provides a pure-Go L7 traffic inspection `module.Transformer` (`transform.inspect`) that parses application-layer headers from `pkt.Payload` and attaches extracted metadata to `pkt.Meta` (and optionally `pkt.Flow`) for downstream `transform.filter` rules, `fanout` routing, or `transform.starlark` scripts.

## Supported Protocols & Metadata Keys

| Protocol | `app.proto` | Extracted Metadata Keys |
| --- | --- | --- |
| TLS ClientHello | `"tls"` | `tls.sni` (lowercase hostname), `tls.alpn` (first protocol) |
| DNS (UDP & TCP) | `"dns"` | `dns.query` (lowercase name), `dns.qtype` (`"A"`, `"AAAA"`, …), `dns.is_response` (`bool`) |
| HTTP/1.x | `"http"` | `http.method`, `http.path`, `http.host` (lowercase) |
| SSH | `"ssh"` | `ssh.banner` |

## Configuration

| Go Field (`inspect.Config`) | Starlark Key | Default | Description |
| --- | --- | --- | --- |
| `Name` | 1st argument | `"inspect"` | Transformer module name |
| `Protocols` | `protocols` (string or list) | all (`["tls", "dns", "http", "ssh"]`) | Subset of protocol parsers to run |
| `TagFlow` | `tag_flow` (bool) | `false` in Go / `True` in Starlark | Also persist extracted tags onto `pkt.Flow` so subsequent packets in the same flow can match `flow_meta` |

## Metrics

Implements `module.MetricsReporter`, exposing `darkoob_inspect_packets_total{inspect,proto}` (`tls`, `dns`, `http`, `ssh`, `unknown`).

## Usage

```python
flows(tcp_timeout = "5m")

edge    = io.tcp_server("edge", listen = "127.0.0.1:8443")
api_up  = io.tcp_client("api_up", remote = "127.0.0.1:9443", bidirectional = True)
web_up  = io.tcp_client("web_up", remote = "127.0.0.1:9444", bidirectional = True)
l7      = transform.inspect("l7", protocols = ["tls"], tag_flow = True)

dispatch = fanout(
    "sni_router",
    routes = [
        route(to = api_up, name = "api", flow_meta = {"tls.sni": "api.example.com"}),
    ],
    default = web_up,
)

chain("forward", input = edge, transforms = [l7], output = dispatch)
chain("reverse", input = [api_up.reply, web_up.reply], fan_in = True, output = edge.reply)
```
