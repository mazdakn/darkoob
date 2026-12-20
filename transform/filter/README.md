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
  |   Rules sorted by ascending Rule.Order()         |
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

- **Ordered first-match evaluation**: Rules are inserted in ascending `Rule.Order()` (preserving insertion order for equal `Order` values). Evaluation stops at the first matching rule whose action is `Accept` or `Drop`.
- **Default action**: If no rule matches (`Undecided`), `defaultAction` is applied (`Accept` by default; configurable to `Drop`).
- **Rule matching semantics**:
  - All configured criteria on a rule are **ANDed** together (protocol, source endpoint, destination endpoint, payload regex).
  - Multiple values within a slice field (e.g., `DstPorts`, `SrcNets`) are **ORed** within that set.
  - Both positive and negated (`Not*`) variants are supported for protocol, IP/CIDR, port, `ip:port`, interface, and flow state/direction matchers.
  - Payload matching uses Go's RE2 regular expressions (`regexp`).
- **Counters**: Each matching rule atomically increments `Rule.PacketCount()` (by `1`) and `Rule.ByteCount()` (by `pkt.Size`).
- **Tracing**: When `Trace: true` (`trace = True`) is enabled, `Process` records every rule inspected during evaluation (`[]*Rule`) under `pkt.Meta[filter.TraceMetaKey]` (`"filter.trace"`).
- **Concurrency**: Immutable and lock-free after construction; safe for concurrent packet evaluation.

## Configuration

### Filter Config (`filter.Config`)

| Go Field | Starlark Key | Default | Description |
| --- | --- | --- | --- |
| `Name` | 1st argument | `"filter"` | Transformer module name |
| `DefaultAction` | `default_action` (`"accept"` \| `"drop"`) | `Accept` | Verdict when no rule matches |
| `Trace` | `trace` (bool) | `false` | Attach inspected `[]*Rule` slice to `pkt.Meta["filter.trace"]` |
| `Rules` | `rules` (list of `rule(...)`) | empty | Ordered rules evaluated per packet |

### Rule Criteria (`filter.RuleConfig`)

| Go Field(s) | Starlark Key(s) | Matches |
| --- | --- | --- |
| `Name`, `Order`, `Action` | `name`, `order`, `action` | Rule metadata, evaluation order, verdict (`"accept"` / `"drop"`) |
| `Protos` / `NotProtos` | `proto` / `not_proto` | Protocol name or number (e.g. `"udp"`, `"tcp"`) |
| `SrcNets` / `NotSrcNets` | `src_net` / `not_src_net` | Source IP or CIDR |
| `DstNets` / `NotDstNets` | `dst_net` / `not_dst_net` | Destination IP or CIDR |
| `SrcPorts` / `NotSrcPorts` | `src_port` / `not_src_port` | Source port (`0..65535`) |
| `DstPorts` / `NotDstPorts` | `dst_port` / `not_dst_port` | Destination port (`0..65535`) |
| `SrcAddrPorts` / `NotSrcAddrPorts` | `src_addr_port` / `not_src_addr_port` | Source `ip:port` |
| `DstAddrPorts` / `NotDstAddrPorts` | `dst_addr_port` / `not_dst_addr_port` | Destination `ip:port` |
| `SrcIfaces` / `NotSrcIfaces` | `src_iface` / `not_src_iface` | Ingress interface name |
| `DstIfaces` / `NotDstIfaces` | `dst_iface` / `not_dst_iface` | Egress interface name |
| `States` / `NotStates` | `state` / `not_state` | Tracked flow lifecycle state (`"new"`, `"established"`, `"closing"`, `"closed"`) |
| `Directions` / `NotDirections` | `direction` / `not_direction` | Tracked flow direction (`"forward"`, `"reverse"`) |
| `Meta` / `NotMeta` | `meta` / `not_meta` | Packet metadata key/value map (`pkt.Meta`) |
| `FlowMeta` / `NotFlowMeta` | `flow_meta` / `not_flow_meta` | Tracked flow metadata key/value map (`pkt.Flow`) |
| `Payload` | `payload` | Regular expression matched against `pkt.Payload` |

## Usage

### Go

```go
dropBad, _ := filter.NewRule(filter.RuleConfig{
	Name:    "drop-bad",
	Order:   10,
	Protos:  []proto.Proto{proto.UDP},
	Payload: "forbidden",
	Action:  filter.Drop,
})
flt, err := filter.New(filter.Config{
	Name:          "ingress",
	DefaultAction: filter.Accept,
	Rules:         []*filter.Rule{dropBad},
})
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
