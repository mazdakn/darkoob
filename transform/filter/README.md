# transform/filter

Package `filter` provides a firewall-style `module.Transformer` (supporting both stateless and flow-stateful rules) that evaluates each incoming packet against an ordered list of `Rule`s and decides whether the packet continues down the chain (`module.Continue`) or is discarded (`module.Drop`).

## How It Works

```text
  Incoming Packet (pkt)
           |
           v
  +--------------------------------------------------+
  |                 transform/filter                 |
  |                                                  |
  |   Rules sorted by ascending Rule.Order           |
  |                                                  |
  |   +------------------------------------------+   |
  |   | Rule 1: match proto, src/dst, payload?   |   |
  |   +-----+------------------------------+-----+   |
  |     no  |                              | yes     |
  |         v                              | (count) |
  |   +----------------------------------+ |         |
  |   | Rule 2: match ...?               | |         |
  |   +-----+----------------------+-----+ |         |
  |     no  |                      | yes   |         |
  |         v                      v       v         |
  |   +-------------+      +---------------------+   |
  |   | No match    |      | First Accept/Drop   |   |
  |   | (Undecided) |      | rule wins           |   |
  |   +------+------+      +----------+----------+   |
  |          |                        |              |
  |          v                        |              |
  |   Apply defaultAction             |              |
  |   (default: Accept)               |              |
  |          |                        |              |
  |          +-----------+------------+              |
  |                      v                           |
  |        If trace enabled: set                     |
  |        pkt.Meta["filter.trace"] = inspected      |
  |                      |                           |
  |          +-----------+---------------+           |
  |          |                           |           |
  +----------+---------------------------+-----------+
             |                           |
      Accept |                           | Drop
             v                           v
      module.Continue               module.Drop
    (packet forwarded)           (packet discarded)
```

## Behavior

- **Ordered first-match evaluation**: Rules are inserted in ascending `Rule.Order` (preserving insertion order for equal `Order` values). Evaluation stops at the first matching rule whose action is `Accept` or `Drop`.
- **Default action**: If no rule matches (`Undecided`), `defaultAction` is applied (`Accept` by default; configurable to `Drop`).
- **Rule matching semantics**:
  - All configured criteria on a rule are **ANDed** together (protocol, source endpoint, destination endpoint, payload regex).
  - Repeated inline options of the same type (e.g., multiple ports or CIDRs) coalesce into a set (**OR** within that set).
  - Both positive (`With*`) and negated (`WithNot*`) variants are supported for protocol, IP/CIDR, port, `ip:port`, interface, flow state/direction, and named `set.EndpointSet` matchers.
  - Payload matching uses Go's RE2 regular expressions (`regexp`).
- **Counters**: Each matching rule atomically increments `Rule.PacketCount()` (by `1`) and `Rule.ByteCount()` (by `pkt.Size`).
- **Tracing**: When `WithTrace(true)` (`trace = True`) is enabled, `Process` records every rule inspected during evaluation (`[]*Rule`) under `pkt.Meta[filter.TraceMetaKey]` (`"filter.trace"`).
- **Concurrency & Hooks**: Safe for concurrent packet evaluation (`sync.RWMutex`). Hooks are not supported.

## Configuration

### Filter Options

| Go Option | Starlark Key | Default | Description |
| --- | --- | --- | --- |
| `filter.WithFilterName(name)` | 1st argument | `"filter"` | Transformer module name |
| `filter.WithDefaultAction(act)` | `default_action` (`"accept"` \| `"drop"`) | `Accept` | Verdict when no rule matches |
| `filter.WithTrace(enabled)` | `trace` (bool) | `false` | Attach inspected `[]*Rule` slice to `pkt.Meta["filter.trace"]` |
| `f.AddRule(rule)` | `rules` (list of `rule(...)`) | empty | Ordered rules evaluated per packet |

### Rule Criteria

| Go Option(s) | Starlark Key(s) | Matches |
| --- | --- | --- |
| `WithName`, `WithOrder`, `WithAction` | `name`, `order`, `action` | Rule metadata, evaluation order, verdict (`"accept"` / `"drop"`) |
| `WithProto` / `WithNotProto` | `proto` / `not_proto` | Protocol name or number (e.g. `"udp"`, `"tcp"`) |
| `WithSrcNet` / `WithNotSrcNet` | `src_net` / `not_src_net` | Source IP or CIDR |
| `WithDstNet` / `WithNotDstNet` | `dst_net` / `not_dst_net` | Destination IP or CIDR |
| `WithSrcPort` / `WithNotSrcPort` | `src_port` / `not_src_port` | Source port (`0..65535`) |
| `WithDstPort` / `WithNotDstPort` | `dst_port` / `not_dst_port` | Destination port (`0..65535`) |
| `WithSrcAddrPort` / `WithNotSrcAddrPort` | `src_addr_port` / `not_src_addr_port` | Source `ip:port` |
| `WithDstAddrPort` / `WithNotDstAddrPort` | `dst_addr_port` / `not_dst_addr_port` | Destination `ip:port` |
| `WithSrcIface` / `WithNotSrcIface` | `src_iface` / `not_src_iface` | Ingress interface name |
| `WithDstIface` / `WithNotDstIface` | `dst_iface` / `not_dst_iface` | Egress interface name |
| `WithSrcSet` / `WithNotSrcSet` / `WithDstSet` / `WithNotDstSet` | *(Go API only)* | Reusable `set.EndpointSet` |
| `WithState` / `WithNotState` | `state` / `not_state` | Tracked flow lifecycle state (`"new"`, `"established"`, `"closing"`, `"closed"`) |
| `WithDirection` / `WithNotDirection` | `direction` / `not_direction` | Tracked flow direction (`"forward"`, `"reverse"`) |
| `WithPayload` | `payload` | Regular expression matched against `pkt.Payload` |

## Usage

### Go

```go
flt, err := filter.New(
	filter.WithFilterName("ingress"),
	filter.WithDefaultAction(filter.Accept),
)
dropBad, _ := filter.NewRule(
	filter.WithName("drop-bad"),
	filter.WithOrder(10),
	filter.WithProto(proto.UDP),
	filter.WithPayload("forbidden"),
	filter.WithAction(filter.Drop),
)
_ = flt.AddRule(dropBad)
```

### Starlark

```python
flt = transform.filter(
    "ingress",
    default_action = "accept",
    trace = False,
    rules = [
        rule(name = "drop-bad", order = 10, proto = "udp", payload = "forbidden", action = "drop"),
    ],
)

chain("forward", input = edge, transforms = [flt], output = up)
```
