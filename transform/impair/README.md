# transform/impair

Package `impair` provides a `netem`-style fault-injection `module.Transformer` (`transform.impair`) supporting probabilistic packet drops, latency + uniform jitter, and single-bit payload corruption—without requiring Linux `tc netem` or root privileges.

## Configuration

| Go Field (`impair.Config`) | Starlark Key | Default | Description |
| --- | --- | --- | --- |
| `Name` | 1st argument | `"impair"` | Transformer module name |
| `DropRate` | `drop_rate` (float/int) | `0.0` | Probability in `[0.0, 1.0]` to drop each packet |
| `CorruptRate` | `corrupt_rate` (float/int) | `0.0` | Probability in `[0.0, 1.0]` to flip 1 random bit in `pkt.Payload` |
| `Delay` | `delay` (duration/sec) | `0s` | Base latency added to each surviving packet |
| `Jitter` | `jitter` (duration/sec) | `0s` | Uniform `±jitter` variation around `delay` (clamped at `>= 0`) |
| `Seed` / `HasSeed` | `seed` (int) | random | Optional PRNG seed for deterministic fault sequences |

## Metrics

Implements `module.MetricsReporter`, exposing:
- `darkoob_impair_packets_passed_total{impair}`
- `darkoob_impair_packets_dropped_total{impair}`
- `darkoob_impair_packets_delayed_total{impair}`
- `darkoob_impair_packets_corrupted_total{impair}`

## Usage

```python
chaos = transform.impair(
    "chaos",
    drop_rate = 0.05,
    corrupt_rate = 0.01,
    delay = "40ms",
    jitter = "10ms",
    seed = 42,
)

chain("forward", input = edge, transforms = [chaos], output = up)
```
