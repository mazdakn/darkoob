# transform/ratelimit

Package `ratelimit` provides a sliding-window rate-limiting `module.Transformer` (`transform.ratelimit`). It uses a fixed-memory weighted two-bucket sliding-window counter (`O(1)` time and `O(1)` space per key, zero allocations on the hot path) to smooth boundary bursts across windows.

## Configuration

| Go Field (`ratelimit.Config`) | Starlark Key | Default | Description |
| --- | --- | --- | --- |
| `Name` | 1st argument | `"ratelimit"` | Transformer module name |
| `Scope` | `scope` (string) | `"global"` | Bucket grouping: `"global"`, `"src_ip"`, `"dst_ip"`, or `"flow"` |
| `Window` | `window` (duration/sec) | `"1s"` | Sliding window duration |
| `MaxPackets` | `max_packets` (int) | `0` (disabled) | Maximum packets per window (at least one of `max_packets` or `max_bytes` is required) |
| `MaxBytes` | `max_bytes` (int) | `0` (disabled) | Maximum bytes per window |
| `MaxKeys` | `max_keys` (int) | `65536` (`0` in Starlark = unlimited) | Maximum tracked keys for non-global scopes (stale keys are evicted automatically at capacity) |

## Metrics

Implements `module.MetricsReporter`, exposing:
- `darkoob_ratelimit_packets_allowed_total{ratelimit,scope}`
- `darkoob_ratelimit_packets_dropped_total{ratelimit,scope}`
- `darkoob_ratelimit_active_keys{ratelimit,scope}`

## Usage

```python
rl = transform.ratelimit(
    "edge_limit",
    scope = "src_ip",
    window = "1s",
    max_packets = 100,
    max_bytes = 1048576,
)

chain("forward", input = edge, transforms = [rl], output = up)
```
