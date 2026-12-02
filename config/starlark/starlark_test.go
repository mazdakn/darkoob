package starlark_test

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mazdakn/darkoob/config"
	darkoobstarlark "github.com/mazdakn/darkoob/config/starlark"
	"github.com/mazdakn/darkoob/io/udpserver"
)

func TestStarlarkBidirectionalProxyEndToEnd(t *testing.T) {
	// Upstream UDP echo server.
	upstream, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP upstream: %v", err)
	}
	defer func() { _ = upstream.Close() }()

	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := upstream.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			_, _ = upstream.WriteToUDPAddrPort(append([]byte("ok:"), buf[:n]...), from)
		}
	}()

	script := `
engine(default_buffer_size = 128)

edge = io.udp_server("edge", listen = var("listen", "127.0.0.1:0"))
up   = io.udp_client("up", remote = var("remote"), bidirectional = True, session_timeout = "5s")

flt = transform.filter(
    "ingress",
    default_action = "accept",
    rules = [
        rule(name = "drop-secret", proto = "udp", payload = "BLOCK", action = "drop"),
    ],
)

chain("forward", input = edge, transforms = [flt], output = up)
chain("reverse", input = up.reply, output = edge.reply)
`

	spec, err := darkoobstarlark.Load("proxy.star", script, darkoobstarlark.WithVars(map[string]string{
		"remote": upstream.LocalAddr().String(),
	}))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	if spec.Engine.DefaultBufferSize != 128 {
		t.Fatalf("DefaultBufferSize = %d; want 128", spec.Engine.DefaultBufferSize)
	}

	res, err := config.Build(spec)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if err := res.Engine.Start(context.Background()); err != nil {
		_ = res.Close()
		t.Fatalf("Start: %v", err)
	}
	defer func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := res.Engine.Stop(stopCtx); err != nil {
			t.Errorf("Stop: %v", err)
		}
	}()

	srv := res.IO["edge"].(*udpserver.Server)

	client, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP client: %v", err)
	}
	defer func() { _ = client.Close() }()

	_, _ = client.WriteToUDPAddrPort([]byte("BLOCK-me"), srv.Addr())
	_, _ = client.WriteToUDPAddrPort([]byte("hello"), srv.Addr())

	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 128)
	n, _, err := client.ReadFromUDPAddrPort(buf)
	if err != nil {
		t.Fatalf("client read: %v", err)
	}
	if string(buf[:n]) != "ok:hello" {
		t.Fatalf("reply = %q; want ok:hello", buf[:n])
	}

	stats := res.Engine.Stats().Chains["forward"]
	if stats.PacketsIn != 2 || stats.PacketsDropped != 1 || stats.PacketsOut != 1 {
		t.Fatalf("unexpected forward stats: %+v", stats)
	}
}

func TestStarlarkComposableTopologies(t *testing.T) {
	script := `
def make_echo(name, port):
    srv = io.udp_server(name + "_in", listen = "127.0.0.1:%d" % port)
    chain(
        name + "_chain",
        input = srv,
        transforms = [transform.inline("echo", prefix = name + ":")],
        output = srv.port("reply"),
    )

for i in range(2):
    make_echo("svc%d" % i, 9100 + i)

# Broadcast + routed fanout + sub-chain + disabled chain
edge = io.udp_server("edge", listen = "127.0.0.1:9200")
up_a = io.udp_client("up_a", remote = "127.0.0.1:9301")
up_b = io.udp_client("up_b", remote = "127.0.0.1:9302")
tap  = io.udp_client("tap", remote = "127.0.0.1:9303")

sub_tap = chain("sub_tap", transforms = [{"type": "echo", "prefix": "tap:"}], output = tap)

router = fanout(
    "router",
    routes = [
        route(to = up_a, name = "dns", proto = "udp", dst_port = 53),
    ],
    default = up_b,
    buffer_size = 64,
    backpressure = "drop_newest",
)

tee = fanout("tee", mode = "broadcast", branches = [router, sub_tap])
chain("edge_fwd", input = edge, output = tee)
chain("disabled_chain", input = edge, output = up_a, enabled = False)
`

	spec, err := darkoobstarlark.Load("compose.star", script)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	if len(spec.Chains) != 5 {
		t.Fatalf("len(Chains) = %d; want 5", len(spec.Chains))
	}
	if spec.Chains["disabled_chain"].IsEnabled() {
		t.Fatal("disabled_chain should be disabled")
	}
	if spec.FanOuts["router"].EffectiveMode() != config.FanOutModeRoute {
		t.Fatalf("router mode = %q; want route", spec.FanOuts["router"].EffectiveMode())
	}
	if spec.FanOuts["tee"].EffectiveMode() != config.FanOutModeBroadcast {
		t.Fatalf("tee mode = %q; want broadcast", spec.FanOuts["tee"].EffectiveMode())
	}
}

func TestStarlarkLoadFileAndSandboxing(t *testing.T) {
	dir := t.TempDir()
	helperPath := filepath.Join(dir, "helpers.star")
	mainPath := filepath.Join(dir, "pipeline.star")

	helperSrc := `
def echo_service(name, listen):
    srv = io.udp_server(name, listen = listen)
    tx  = transform.echo(name + "_tx", prefix = "hi:")
    chain(name + "_chain", input = srv, transforms = [tx], output = srv.reply)
`
	mainSrc := `
load("helpers.star", "echo_service")
echo_service("local", var("listen", "127.0.0.1:0"))
`
	if err := os.WriteFile(helperPath, []byte(helperSrc), 0o600); err != nil {
		t.Fatalf("write helper: %v", err)
	}
	if err := os.WriteFile(mainPath, []byte(mainSrc), 0o600); err != nil {
		t.Fatalf("write main: %v", err)
	}

	spec, err := darkoobstarlark.LoadFile(mainPath)
	if err != nil {
		t.Fatalf("LoadFile: %v", err)
	}
	if _, ok := spec.Chains["local_chain"]; !ok {
		t.Fatalf("expected local_chain in spec, got %+v", spec.Chains)
	}

	// Path traversal must be rejected.
	escapePath := filepath.Join(dir, "escape.star")
	if err := os.WriteFile(escapePath, []byte(`load("../outside.star", "x")`), 0o600); err != nil {
		t.Fatalf("write escape: %v", err)
	}
	if _, err := darkoobstarlark.LoadFile(escapePath); err == nil || !strings.Contains(err.Error(), "escapes config directory") {
		t.Fatalf("expected path escape error, got %v", err)
	}

	// Load without LoadDir must fail.
	if _, err := darkoobstarlark.Load("inline.star", `load("helpers.star", "x")`); err == nil {
		t.Fatal("expected load to be disabled when loadDir is empty")
	}
}

func TestStarlarkStepLimitAndErrors(t *testing.T) {
	t.Run("step limit stops expensive loop", func(t *testing.T) {
		script := `
total = 0
for i in range(10000):
    for j in range(100):
        total = total + 1
`
		_, err := darkoobstarlark.Load("slow.star", script, darkoobstarlark.WithMaxSteps(500))
		if err == nil || !strings.Contains(err.Error(), "too many steps") {
			t.Fatalf("expected step limit error, got %v", err)
		}
	})

	t.Run("duplicate io rejected", func(t *testing.T) {
		script := `
io.udp_server("dup", listen = "127.0.0.1:0")
io.udp_server("dup", listen = "127.0.0.1:0")
`
		_, err := darkoobstarlark.Load("dup.star", script)
		if err == nil || !strings.Contains(err.Error(), "already defined") {
			t.Fatalf("expected duplicate error, got %v", err)
		}
	})

	t.Run("both input and inputs rejected", func(t *testing.T) {
		script := `
a = io.udp_server("a", listen = "127.0.0.1:0")
chain("c", input = a, inputs = [a])
`
		_, err := darkoobstarlark.Load("both.star", script)
		if err == nil || !strings.Contains(err.Error(), "not both") {
			t.Fatalf("expected input/inputs error, got %v", err)
		}
	})

	t.Run("missing var without default rejected", func(t *testing.T) {
		script := `x = var("required_key")`
		_, err := darkoobstarlark.Load("var.star", script)
		if err == nil || !strings.Contains(err.Error(), "not set") {
			t.Fatalf("expected missing var error, got %v", err)
		}
	})

	t.Run("port access on chain rejected", func(t *testing.T) {
		script := `
a = io.udp_server("a", listen = "127.0.0.1:0")
c = chain("c", input = a)
bad = c.reply
`
		_, err := darkoobstarlark.Load("port.star", script)
		if err == nil || !strings.Contains(err.Error(), "only supported on io modules") {
			t.Fatalf("expected port attr error, got %v", err)
		}
	})
}

func TestStarlarkPacketTransformerEndToEnd(t *testing.T) {
	dir := t.TempDir()
	rewritePath := filepath.Join(dir, "rewrite.star")
	pipelinePath := filepath.Join(dir, "pipeline.star")

	rewriteSrc := `
def process(pkt):
    if pkt.payload.startswith("DROP"):
        return DROP
    pkt.payload = "rewritten:" + pkt.payload
    pkt.swap_endpoints()
    return CONTINUE
`
	pipelineSrc := `
edge = io.udp_server("edge", listen = "127.0.0.1:0")
rw   = transform.starlark("rewrite", file = "rewrite.star", max_steps = 50000)
chain("echo_rw", input = edge, transforms = [rw], output = edge.reply)
`
	if err := os.WriteFile(rewritePath, []byte(rewriteSrc), 0o600); err != nil {
		t.Fatalf("write rewrite.star: %v", err)
	}
	if err := os.WriteFile(pipelinePath, []byte(pipelineSrc), 0o600); err != nil {
		t.Fatalf("write pipeline.star: %v", err)
	}

	spec, err := darkoobstarlark.LoadFile(pipelinePath)
	if err != nil {
		t.Fatalf("LoadFile: %v", err)
	}
	res, err := config.Build(spec)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if err := res.Engine.Start(context.Background()); err != nil {
		_ = res.Close()
		t.Fatalf("Start: %v", err)
	}
	defer func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := res.Engine.Stop(stopCtx); err != nil {
			t.Errorf("Stop: %v", err)
		}
	}()

	srv := res.IO["edge"].(*udpserver.Server)
	client, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP client: %v", err)
	}
	defer func() { _ = client.Close() }()

	_, _ = client.WriteToUDPAddrPort([]byte("DROP-this"), srv.Addr())
	_, _ = client.WriteToUDPAddrPort([]byte("ping"), srv.Addr())

	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 128)
	n, _, err := client.ReadFromUDPAddrPort(buf)
	if err != nil {
		t.Fatalf("client read: %v", err)
	}
	if string(buf[:n]) != "rewritten:ping" {
		t.Fatalf("reply = %q; want rewritten:ping", buf[:n])
	}

	// Path traversal in transform.starlark(file = "../...") must be rejected.
	badPath := filepath.Join(dir, "bad.star")
	badSrc := `
edge = io.udp_server("edge", listen = "127.0.0.1:0")
rw   = transform.starlark("rewrite", file = "../outside.star")
chain("c", input = edge, transforms = [rw], output = edge.reply)
`
	if err := os.WriteFile(badPath, []byte(badSrc), 0o600); err != nil {
		t.Fatalf("write bad.star: %v", err)
	}
	if _, err := darkoobstarlark.LoadFile(badPath); err == nil || !strings.Contains(err.Error(), "escapes config directory") {
		t.Fatalf("expected path escape error, got %v", err)
	}
}

func TestWasmTransformerInStarlarkPipelineEndToEnd(t *testing.T) {
	dir := t.TempDir()
	wasmPath := filepath.Join(dir, "upper.wasm")
	pipelinePath := filepath.Join(dir, "pipeline.star")

	// Minimal valid Wasm module: exports memory (1 page) + process(ptr,len,cap)->len
	// that XORs every byte with 0x20 (toggles ASCII case).
	funcBody := []byte{
		0x01, 0x01, 0x7f, // 1 local i32 (local 3 = i)
		0x02, 0x40, // block
		0x03, 0x40, // loop
		0x20, 0x03, 0x20, 0x01, 0x4e, 0x0d, 0x01, // if i >= len: break
		0x20, 0x00, 0x20, 0x03, 0x6a, // ptr + i
		0x20, 0x00, 0x20, 0x03, 0x6a, 0x2d, 0x00, 0x00, // mem[ptr+i]
		0x41, 0x20, 0x73, // ^ 0x20
		0x3a, 0x00, 0x00, // store8
		0x20, 0x03, 0x41, 0x01, 0x6a, 0x21, 0x03, // i++
		0x0c, 0x00, // continue
		0x0b, 0x0b, // end loop, end block
		0x20, 0x01, // return len
		0x0b, // end func
	}
	codeSection := append([]byte{0x01, byte(len(funcBody))}, funcBody...)
	wasmBytes := []byte{
		0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, // magic + version
		0x01, 0x08, 0x01, 0x60, 0x03, 0x7f, 0x7f, 0x7f, 0x01, 0x7f, // type 0
		0x03, 0x02, 0x01, 0x00, // func 0 -> type 0
		0x05, 0x03, 0x01, 0x00, 0x01, // memory min=1
		0x07, 0x14, 0x02, // exports
		0x06, 'm', 'e', 'm', 'o', 'r', 'y', 0x02, 0x00,
		0x07, 'p', 'r', 'o', 'c', 'e', 's', 's', 0x00, 0x00,
		0x0a, byte(len(codeSection)),
	}
	wasmBytes = append(wasmBytes, codeSection...)

	pipelineSrc := `
edge = io.udp_server("edge", listen = "127.0.0.1:0")
up   = transform.wasm("upper", file = "upper.wasm", timeout = "100ms")
ec   = transform.echo("echo")
chain("wasm_echo", input = edge, transforms = [up, ec], output = edge.reply)
`
	if err := os.WriteFile(wasmPath, wasmBytes, 0o600); err != nil {
		t.Fatalf("write upper.wasm: %v", err)
	}
	if err := os.WriteFile(pipelinePath, []byte(pipelineSrc), 0o600); err != nil {
		t.Fatalf("write pipeline.star: %v", err)
	}

	spec, err := darkoobstarlark.LoadFile(pipelinePath)
	if err != nil {
		t.Fatalf("LoadFile: %v", err)
	}
	res, err := config.Build(spec)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if err := res.Engine.Start(context.Background()); err != nil {
		_ = res.Close()
		t.Fatalf("Start: %v", err)
	}
	defer func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := res.Engine.Stop(stopCtx); err != nil {
			t.Errorf("Stop: %v", err)
		}
	}()

	srv := res.IO["edge"].(*udpserver.Server)
	client, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP client: %v", err)
	}
	defer func() { _ = client.Close() }()

	if _, err := client.WriteToUDPAddrPort([]byte("hello"), srv.Addr()); err != nil {
		t.Fatalf("write: %v", err)
	}

	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 64)
	n, _, err := client.ReadFromUDPAddrPort(buf)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(buf[:n]) != "HELLO" {
		t.Fatalf("reply = %q; want HELLO", buf[:n])
	}
}
