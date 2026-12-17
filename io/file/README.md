# io/file

Package `file` provides a file and stdio `module.Output` sink for `darkoob`. Each incoming packet's `Payload` is written directly to `os.Stdout`, `os.Stderr`, a file on disk, or a custom `io.Writer`—similar to `nc -ul`—with optional per-packet delimiter, append mode, fsync, and packet count cap.

## How It Works

```text
  Incoming Packet (pkt)
           |
           v
  +----------------------------------------------------------+
  |                         io/file                          |
  |                                                          |
  |  1. Take pkt.Payload (+ optional delimiter)              |
  |  2. Enforce max_packets cap if configured                |
  |  3. Write atomically under mutex (optional fsync)        |
  +----------------------------+-----------------------------+
                               |
                               v
             stdout / stderr / File / io.Writer
```

## Behavior

- **Default destination**: When neither `WithPath` nor `WithWriter` is specified, output defaults to `os.Stdout` (`"-"`).
- **Special paths**: `"-"` and `"stdout"` write to `os.Stdout`; `"stderr"` writes to `os.Stderr`. Standard streams and caller-supplied `io.Writer`s are never closed by `Close`. To write to a literal file named `stdout` in the current directory, pass `"./stdout"`.
- **Raw vs. delimited**: By default (`delimiter = ""`), raw `pkt.Payload` bytes are written verbatim like netcat. Setting `delimiter` (for example `"\n"`) appends that byte sequence after every packet payload in a single write call.
- **Sync safety**: When `sync = true`, regular files are fsynced after each packet write. Non-regular files (such as `stdout`, `stderr`, pipes, or `/dev/null`) skip `Sync()` cleanly.
- **Packet cap**: When `max_packets > 0`, additional packets written after reaching the limit are ignored cleanly.
- **Concurrency & lifecycle**: Implements `module.Output` and `io.Closer`. `Write` is safe for concurrent use; `Close` fsyncs and closes the owned file cleanly and is idempotent.
- **Hooks**: Not supported.

## Configuration

| Go Option | Starlark Key | Default | Description |
| --- | --- | --- | --- |
| `file.WithName(name)` | 1st argument | `"file"` | Output module name |
| `file.WithPath(path)` | `path` (string) | `"-"` (`stdout`) | Output path (`"-"`, `"stdout"`, `"stderr"`, or file path) |
| `file.WithWriter(w)` | — | — | Custom `io.Writer` target (mutually exclusive with `WithPath`) |
| `file.WithAppend(b)` | `append` (bool) | `false` | Open file in append mode instead of truncating |
| `file.WithDelimiter(d)` | `delimiter` (string) | `""` | Optional byte sequence appended after each packet payload |
| `file.WithSync(b)` | `sync` (bool) | `false` | Fsync regular output file after each packet write |
| `file.WithMaxPackets(n)` | `max_packets` (int) | `0` (unlimited) | Cap total packets written |
| `file.WithLogger(l)` | — | `slog.Default()` | Structured logger |

## Usage

### Go

```go
out, err := file.New(
	file.WithName("sink"),
	file.WithPath("-"),
	file.WithDelimiter([]byte("\n")),
)
if err != nil {
	log.Fatal(err)
}
defer out.Close()
```

### Starlark

```python
srv = io.udp_server("edge", listen = var("listen", "127.0.0.1:9000"))
out = io.file("sink", path = var("out", "-"), delimiter = "\n")

chain("cat", input = srv, output = out)
```
