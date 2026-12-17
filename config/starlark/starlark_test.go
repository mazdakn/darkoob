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
		_, err := darkoobstarlark.Load("slow.star", script)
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

func TestUDPServerStarlarkHooksEndToEnd(t *testing.T) {
	dir := t.TempDir()
	starHookPath := filepath.Join(dir, "accept.star")
	gateHookPath := filepath.Join(dir, "gate.star")
	pipelinePath := filepath.Join(dir, "pipeline.star")

	// Starlark hook 1: requires payload starting with "HELLO" and attaches client_tier="gold".
	starHookSrc := `
def hook(ctx):
    if ctx.event != "client_accept" or ctx.module != "edge":
        return DENY
    if not ctx.payload.startswith("HELLO"):
        return DENY
    ctx.set_meta("client_tier", "gold")
    return ALLOW
`
	if err := os.WriteFile(starHookPath, []byte(starHookSrc), 0o600); err != nil {
		t.Fatalf("write accept.star: %v", err)
	}

	// Starlark hook 2: denies if payload == "HELLO!", otherwise sets meta "gate_ok"="1".
	gateHookSrc := `
def hook(ctx):
    if ctx.payload == "HELLO!":
        return DENY
    ctx.set_meta("gate_ok", "1")
    return ALLOW
`
	if err := os.WriteFile(gateHookPath, []byte(gateHookSrc), 0o600); err != nil {
		t.Fatalf("write gate.star: %v", err)
	}

	pipelineSrc := `
auth = hook.starlark("auth", file = "accept.star", max_steps = 50000)
gate = hook.starlark("gate", file = "gate.star")

edge = io.udp_server(
    "edge",
    listen = "127.0.0.1:0",
    client_timeout = "30s",
    hooks = {
        "client_accept": [
            auth,
            gate,
            hook.inline("starlark", code = """
def hook(ctx):
    ctx.set_meta("inline", "yes")
    return ALLOW
"""),
        ],
    },
)

fmt = transform.passthrough(
    "fmt",
    hooks = {
        "packet": hook.inline("starlark", code = """
def hook(ctx):
    tier = ctx.get_meta("client_tier", "none")
    g = ctx.get_meta("gate_ok", "0")
    inl = ctx.get_meta("inline", "no")
    ctx.payload = str(tier) + ":" + str(g) + ":" + str(inl) + ":" + ctx.payload
    return ALLOW
"""),
    },
)
ec = transform.echo("ec")
chain("hooked_echo", input = edge, transforms = [fmt, ec], output = edge.reply)
`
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

	// Client 1: rejected by Starlark hook (doesn't start with HELLO).
	c1, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	defer func() { _ = c1.Close() }()
	_, _ = c1.WriteToUDPAddrPort([]byte("BAD"), srv.Addr())

	// Client 2: passes first hook, rejected by second hook ("HELLO!").
	c2, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	defer func() { _ = c2.Close() }()
	_, _ = c2.WriteToUDPAddrPort([]byte("HELLO!"), srv.Addr())

	// Client 3: passes all hooks ("HELLO-ok"), then sends a second datagram ("next").
	c3, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	defer func() { _ = c3.Close() }()
	_, _ = c3.WriteToUDPAddrPort([]byte("HELLO-ok"), srv.Addr())
	_, _ = c3.WriteToUDPAddrPort([]byte("next"), srv.Addr())

	buf := make([]byte, 128)
	_ = c3.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := c3.ReadFromUDPAddrPort(buf)
	if err != nil {
		t.Fatalf("c3 read 1: %v", err)
	}
	if string(buf[:n]) != "gold:1:yes:HELLO-ok" {
		t.Fatalf("c3 reply 1 = %q; want gold:1:yes:HELLO-ok", buf[:n])
	}

	_ = c3.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err = c3.ReadFromUDPAddrPort(buf)
	if err != nil {
		t.Fatalf("c3 read 2: %v", err)
	}
	if string(buf[:n]) != "gold:1:yes:next" {
		t.Fatalf("c3 reply 2 = %q; want gold:1:yes:next", buf[:n])
	}

	// Ensure c1 and c2 did not receive any replies.
	_ = c1.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
	if n, _, err := c1.ReadFromUDPAddrPort(buf); err == nil {
		t.Fatalf("c1 unexpectedly received reply %q", buf[:n])
	}
	_ = c2.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
	if n, _, err := c2.ReadFromUDPAddrPort(buf); err == nil {
		t.Fatalf("c2 unexpectedly received reply %q", buf[:n])
	}

	// Path traversal in hook.starlark / hook.inline must be rejected.
	badPath := filepath.Join(dir, "bad_hook.star")
	badSrc := `
h = hook.starlark("bad", file = "../escape.star")
edge = io.udp_server("edge", listen = "127.0.0.1:0", hooks = {"client_accept": h})
chain("c", input = edge, output = edge.reply)
`
	if err := os.WriteFile(badPath, []byte(badSrc), 0o600); err != nil {
		t.Fatalf("write bad_hook.star: %v", err)
	}
	if _, err := darkoobstarlark.LoadFile(badPath); err == nil || !strings.Contains(err.Error(), "escapes config directory") {
		t.Fatalf("expected path escape error, got %v", err)
	}
}

func TestPassthroughStarlarkHooksEndToEnd(t *testing.T) {
	dir := t.TempDir()
	starHookPath := filepath.Join(dir, "pkt.star")
	suffixHookPath := filepath.Join(dir, "suffix.star")
	pipelinePath := filepath.Join(dir, "pipeline.star")

	starHookSrc := `
def hook(ctx):
    if ctx.payload.startswith("DROP"):
        return DENY
    ctx.payload = "star:" + ctx.payload
    src, dst = ctx.src, ctx.dst
    ctx.src = dst
    ctx.dst = src
    return ALLOW
`
	suffixHookSrc := `
def hook(ctx):
    ctx.payload = ctx.payload + "!"
    return ALLOW
`
	if err := os.WriteFile(starHookPath, []byte(starHookSrc), 0o600); err != nil {
		t.Fatalf("write pkt.star: %v", err)
	}
	if err := os.WriteFile(suffixHookPath, []byte(suffixHookSrc), 0o600); err != nil {
		t.Fatalf("write suffix.star: %v", err)
	}

	pipelineSrc := `
edge = io.udp_server("edge", listen = "127.0.0.1:0", workers = 4)

star_pkt = hook.starlark("star_pkt", file = "pkt.star")
suffix_pkt = hook.starlark("suffix_pkt", file = "suffix.star")

pt = transform.passthrough(
    "bridge",
    hooks = {
        "packet": [star_pkt, suffix_pkt],
    },
)

chain("hooked_passthrough", input = edge, transforms = [pt], output = edge.reply)
`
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
		t.Fatalf("ListenUDP: %v", err)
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
	if string(buf[:n]) != "star:ping!" {
		t.Fatalf("reply = %q; want star:ping!", buf[:n])
	}
}

func TestStarlarkHookCapsAttenuationAndValidation(t *testing.T) {
	// Unknown capability name must be rejected statically by Validate.
	badCaps := `
edge = io.udp_server("edge", listen = "127.0.0.1:0")
h = hook.starlark("bad", code = "def hook(ctx): return ALLOW", caps = ["bogus"])
pt = transform.passthrough("pt", hooks = {"packet": h})
chain("c", input = edge, transforms = [pt], output = edge.reply)
`
	if _, err := darkoobstarlark.Load("bad_caps.star", badCaps); err == nil || !strings.Contains(err.Error(), "unknown capability") {
		t.Fatalf("expected unknown capability validation error, got %v", err)
	}

	// A hook restricted to caps=["read"] on passthrough's "packet" event
	// cannot mutate payload even though the event itself grants CapAll.
	script := `
edge = io.udp_server("edge", listen = "127.0.0.1:0")
audit = hook.starlark(
    "audit",
    caps = ["read"],
    code = """
def hook(ctx):
    if ctx.payload == "MUTATE":
        ctx.payload = "hacked"
    return ALLOW
""",
)
swap = hook.starlark(
    "swap",
    caps = ["read", "write"],
    code = """
def hook(ctx):
    src, dst = ctx.src, ctx.dst
    ctx.src = dst
    ctx.dst = src
    return ALLOW
""",
)
pt = transform.passthrough("pt", hooks = {"packet": [audit, swap]})
chain("c", input = edge, transforms = [pt], output = edge.reply)
`
	spec, err := darkoobstarlark.Load("caps.star", script)
	if err != nil {
		t.Fatalf("Load: %v", err)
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
		_ = res.Engine.Stop(stopCtx)
	}()

	srv := res.IO["edge"].(*udpserver.Server)
	client, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP client: %v", err)
	}
	defer func() { _ = client.Close() }()

	// "MUTATE" triggers audit's unauthorized write -> errored/dropped.
	_, _ = client.WriteToUDPAddrPort([]byte("MUTATE"), srv.Addr())
	// "ok" passes read-only audit + read/write swap -> echoed back.
	_, _ = client.WriteToUDPAddrPort([]byte("ok"), srv.Addr())

	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 64)
	n, _, err := client.ReadFromUDPAddrPort(buf)
	if err != nil {
		t.Fatalf("client read: %v", err)
	}
	if string(buf[:n]) != "ok" {
		t.Fatalf("reply = %q; want ok", buf[:n])
	}
	stats := res.Engine.Stats().Chains["c"]
	if stats.Errors != 1 || stats.PacketsOut != 1 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
}

func TestLoadAFPacketAndPCAPBuiltins(t *testing.T) {
	script := `
cap = io.afpacket("wg_cap", iface = "wg0", snaplen = 65535, max_packets = 10)
flt = transform.filter(
    "only_wg",
    default_action = "drop",
    rules = [
        rule(proto = "udp", src_port = 51820, action = "accept"),
        rule(proto = "udp", dst_port = 51820, action = "accept"),
        rule(proto = "icmpv6", action = "accept"),
    ],
)
out = io.pcap("dump", path = var("out", "/tmp/capture.pcap"), link_type = "raw", sync = True)

chain("capture", input = cap, transforms = [flt], output = out)
`

	spec, err := darkoobstarlark.Load("capture.star", script, darkoobstarlark.WithVars(map[string]string{
		"out": "/tmp/custom.pcap",
	}))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	capSpec, ok := spec.IO["wg_cap"]
	if !ok || capSpec.Type != "afpacket" {
		t.Fatalf("unexpected wg_cap spec: %+v", capSpec)
	}
	if capSpec.Config["iface"] != "wg0" {
		t.Fatalf("wg_cap iface = %v; want wg0", capSpec.Config["iface"])
	}

	outSpec, ok := spec.IO["dump"]
	if !ok || outSpec.Type != "pcap" {
		t.Fatalf("unexpected dump spec: %+v", outSpec)
	}
	if outSpec.Config["path"] != "/tmp/custom.pcap" {
		t.Fatalf("dump path = %v; want /tmp/custom.pcap", outSpec.Config["path"])
	}
}

func TestLoadTUNAndWireGuardBuiltins(t *testing.T) {
	script := `
t = io.tun("wg0", iface = "wg0", mtu = 1420)
wg = io.wireguard(
    "wg",
    private_key = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
    listen_port = 51820,
    mtu = 1420,
    uapi = "wg0",
    peers = [
        peer(
            public_key = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
            endpoint = "172.28.20.10:51820",
            allowed_ips = ["10.100.0.2/32"],
            persistent_keepalive = 25,
        ),
    ],
)

chain("egress", input = t, output = wg)
chain("ingress", input = wg.reply, output = t.reply)
`

	spec, err := darkoobstarlark.Load("wireguard.star", script)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	tunSpec, ok := spec.IO["wg0"]
	if !ok || tunSpec.Type != "tun" {
		t.Fatalf("unexpected wg0 spec: %+v", tunSpec)
	}
	if tunSpec.Config["iface"] != "wg0" || tunSpec.Config["mtu"] != 1420 {
		t.Fatalf("unexpected wg0 config: %+v", tunSpec.Config)
	}

	wgSpec, ok := spec.IO["wg"]
	if !ok || wgSpec.Type != "wireguard" {
		t.Fatalf("unexpected wg spec: %+v", wgSpec)
	}
	if wgSpec.Config["listen_port"] != 51820 || wgSpec.Config["uapi"] != "wg0" {
		t.Fatalf("unexpected wg config: %+v", wgSpec.Config)
	}
}


func TestBuildWireGuardPipelineFromStarlark(t *testing.T) {
	script := `
wg = io.wireguard(
    "wg",
    private_key = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
    listen_port = 0,
    mtu = 1420,
    peers = [
        peer(
            public_key = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
            allowed_ips = ["10.100.0.2/32"],
        ),
    ],
)
out = io.pcap("dump", path = var("out"), link_type = "raw")

chain("ingress", input = wg.reply, output = out)
`

	pcapPath := filepath.Join(t.TempDir(), "wg.pcap")
	spec, err := darkoobstarlark.Load("wg_build.star", script, darkoobstarlark.WithVars(map[string]string{
		"out": pcapPath,
	}))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	res, err := config.Build(spec)
	if err != nil {
		t.Fatalf("config.Build: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := res.Engine.Start(ctx); err != nil {
		t.Fatalf("Engine.Start: %v", err)
	}
	if err := res.Engine.Stop(context.Background()); err != nil {
		t.Fatalf("Engine.Stop: %v", err)
	}

	if _, ok := res.IO["wg"]; !ok {
		t.Fatalf("expected built io module %q", "wg")
	}
}

func TestStarlarkSandboxHardening(t *testing.T) {
	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "secret.star")
	if err := os.WriteFile(outsideFile, []byte("def hook(ctx): return ALLOW\n"), 0o600); err != nil {
		t.Fatalf("write outside secret: %v", err)
	}

	cfgDir := t.TempDir()
	insideHelper := filepath.Join(cfgDir, "real_hook.star")
	if err := os.WriteFile(insideHelper, []byte("def hook(ctx): return ALLOW\n"), 0o600); err != nil {
		t.Fatalf("write real_hook.star: %v", err)
	}
	insideLink := filepath.Join(cfgDir, "alias_hook.star")
	if err := os.Symlink(insideHelper, insideLink); err != nil {
		t.Fatalf("symlink inside: %v", err)
	}
	escapeFileLink := filepath.Join(cfgDir, "evil_link.star")
	if err := os.Symlink(outsideFile, escapeFileLink); err != nil {
		t.Fatalf("symlink outside file: %v", err)
	}
	escapeDirLink := filepath.Join(cfgDir, "evil_dir")
	if err := os.Symlink(outsideDir, escapeDirLink); err != nil {
		t.Fatalf("symlink outside dir: %v", err)
	}
	danglingLink := filepath.Join(cfgDir, "dangling.star")
	if err := os.Symlink(filepath.Join(outsideDir, "does_not_exist.star"), danglingLink); err != nil {
		t.Fatalf("symlink dangling: %v", err)
	}

	t.Run("hook.module enforces sandboxed file paths", func(t *testing.T) {
		for _, script := range []string{
			`h = hook.module("h", "starlark", file = "../escape.star")`,
			`h = hook.module("h", "starlark", file = "/etc/passwd")`,
			`h = hook.module("h", "starlark", file = "evil_link.star")`,
		} {
			p := filepath.Join(cfgDir, "mod_bad.star")
			full := script + "\nedge = io.udp_server(\"edge\", listen = \"127.0.0.1:0\", hooks = {\"client_accept\": h})\nchain(\"c\", input = edge)\n"
			if err := os.WriteFile(p, []byte(full), 0o600); err != nil {
				t.Fatalf("write mod_bad.star: %v", err)
			}
			if _, err := darkoobstarlark.LoadFile(p); err == nil {
				t.Errorf("expected error for %s, got nil", script)
			}
		}
	})

	t.Run("Load without WithLoadDir rejects file paths across all hook forms", func(t *testing.T) {
		cases := []string{
			`h = hook.starlark("h", file = "/etc/passwd")`,
			`h = hook.module("h", "starlark", file = "/etc/passwd")`,
			`h = hook.inline("starlark", file = "/etc/passwd")`,
			`h = {"type": "starlark", "file": "/etc/passwd"}`,
			`h = {"type": "starlark", "config": {"file": "relative.star"}}`,
		}
		for _, decl := range cases {
			src := decl + "\nedge = io.udp_server(\"edge\", listen = \"127.0.0.1:0\", hooks = {\"client_accept\": h})\nchain(\"c\", input = edge)\n"
			if _, err := darkoobstarlark.Load("inline.star", src); err == nil {
				t.Errorf("expected error without loadDir for %s, got nil", decl)
			}
		}
	})

	t.Run("symlinks escaping config dir are rejected", func(t *testing.T) {
		cases := []struct {
			name string
			src  string
		}{
			{
				name: "load file symlink escape",
				src:  `load("evil_link.star", "hook")`,
			},
			{
				name: "load dir symlink escape",
				src:  `load("evil_dir/secret.star", "hook")`,
			},
			{
				name: "hook file symlink escape",
				src:  `h = hook.starlark("h", file = "evil_link.star")`,
			},
			{
				name: "hook dir symlink escape existing",
				src:  `h = hook.starlark("h", file = "evil_dir/secret.star")`,
			},
			{
				name: "hook dir symlink escape missing child",
				src:  `h = hook.starlark("h", file = "evil_dir/new_child.star")`,
			},
			{
				name: "hook dangling symlink",
				src:  `h = hook.starlark("h", file = "dangling.star")`,
			},
			{
				name: "hook empty file path",
				src:  `h = hook.starlark("h", file = "")`,
			},
			{
				name: "hook dot directory path",
				src:  `h = hook.starlark("h", file = ".")`,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				p := filepath.Join(cfgDir, "sym_bad.star")
				full := tc.src + "\nedge = io.udp_server(\"edge\", listen = \"127.0.0.1:0\")\nchain(\"c\", input = edge)\n"
				if err := os.WriteFile(p, []byte(full), 0o600); err != nil {
					t.Fatalf("write sym_bad.star: %v", err)
				}
				if _, err := darkoobstarlark.LoadFile(p); err == nil {
					t.Fatalf("expected sandbox error for %s, got nil", tc.name)
				}
			})
		}
	})

	t.Run("symlink strictly inside config dir is allowed", func(t *testing.T) {
		p := filepath.Join(cfgDir, "sym_ok.star")
		src := `
h = hook.module("h", "starlark", file = "alias_hook.star")
edge = io.udp_server("edge", listen = "127.0.0.1:0", hooks = {"client_accept": h})
chain("c", input = edge)
`
		if err := os.WriteFile(p, []byte(src), 0o600); err != nil {
			t.Fatalf("write sym_ok.star: %v", err)
		}
		spec, err := darkoobstarlark.LoadFile(p)
		if err != nil {
			t.Fatalf("expected internal symlink to succeed, got %v", err)
		}
		gotFile, _ := spec.Hooks["h"].Config["file"].(string)
		realInside, err := filepath.EvalSymlinks(insideHelper)
		if err != nil {
			t.Fatalf("EvalSymlinks: %v", err)
		}
		if gotFile != realInside {
			t.Fatalf("resolved file = %q; want %q", gotFile, realInside)
		}
	})
}

func TestStarlarkEngineOptions(t *testing.T) {
	script := `
engine(default_buffer_size = 128)
engine(log_level = "debug")
srv = io.udp_server("edge", listen = "127.0.0.1:0")
chain("c", input = srv)
`
	spec, err := darkoobstarlark.Load("engine.star", script)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if spec.Engine.DefaultBufferSize != 128 {
		t.Fatalf("DefaultBufferSize = %d; want 128", spec.Engine.DefaultBufferSize)
	}
	if spec.Engine.LogLevel != "debug" {
		t.Fatalf("LogLevel = %q; want debug", spec.Engine.LogLevel)
	}

	bad := `
engine(log_level = "trace")
srv = io.udp_server("edge", listen = "127.0.0.1:0")
chain("c", input = srv)
`
	if _, err := darkoobstarlark.Load("bad_engine.star", bad); err == nil {
		t.Fatal("expected error for invalid engine log_level")
	}
}

func TestStarlarkFlowsConfig(t *testing.T) {
	script := `
admit = hook.starlark("admit", code = """
def hook(ctx):
    ctx.set_meta("tier", "gold")
    return ALLOW
""")

flows(
    max_flows = 2048,
    udp_timeout = "45s",
    tcp_timeout = 300,
    hooks = {"flow_create": [admit]},
)

srv = io.udp_server("edge", listen = "127.0.0.1:0")
raw_srv = io.udp_server("raw_edge", listen = "127.0.0.1:0")
fw = transform.filter(
    "fw",
    default_action = "drop",
    rules = [
        rule(name = "allow-new", state = "new", direction = "forward", action = "accept"),
    ],
)

chain("main", input = srv, transforms = [fw])
chain("raw", input = raw_srv, track_flows = False)
`
	spec, err := darkoobstarlark.Load("flows.star", script)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if spec.Flows == nil || !spec.Flows.IsEnabled() {
		t.Fatalf("expected enabled Flows spec, got %+v", spec.Flows)
	}
	if spec.Flows.MaxFlows != 2048 || spec.Flows.UDPTimeout != "45s" || spec.Flows.TCPTimeout != "5m0s" {
		t.Fatalf("unexpected Flows spec: %+v", spec.Flows)
	}
	if spec.Chains["raw"].TracksFlows() {
		t.Fatal("expected raw chain TrackFlows == false")
	}
	if !spec.Chains["main"].TracksFlows() {
		t.Fatal("expected main chain TrackFlows == true")
	}

	res, err := config.Build(spec)
	if err != nil {
		t.Fatalf("config.Build: %v", err)
	}
	defer func() { _ = res.Close() }()
	if res.Flows == nil {
		t.Fatal("expected BuildResult.Flows != nil")
	}
}

func TestLoadFileSinkBuiltin(t *testing.T) {
	outPath := filepath.Join(t.TempDir(), "sink.txt")
	script := `
srv = io.udp_server("edge", listen = "127.0.0.1:0")
out = io.file(
    "sink",
    path = var("out", "-"),
    append = True,
    delimiter = "\n",
    sync = True,
    max_packets = 100,
)
chain("cat", input = srv, output = out)
`
	spec, err := darkoobstarlark.Load("cat.star", script, darkoobstarlark.WithVars(map[string]string{
		"out": outPath,
	}))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	sinkSpec, ok := spec.IO["sink"]
	if !ok || sinkSpec.Type != "file" {
		t.Fatalf("unexpected sink spec: %+v", sinkSpec)
	}
	if sinkSpec.Config["path"] != outPath || sinkSpec.Config["delimiter"] != "\n" {
		t.Fatalf("unexpected sink config: %+v", sinkSpec.Config)
	}

	res, err := config.Build(spec)
	if err != nil {
		t.Fatalf("config.Build: %v", err)
	}
	defer func() { _ = res.Close() }()
	if _, err := os.Stat(outPath); err != nil {
		t.Fatalf("expected sink output file to be created: %v", err)
	}
}

func TestFlowsDurationGuards(t *testing.T) {
	badScripts := []string{
		`flows(udp_timeout = float("nan"))`,
		`flows(udp_timeout = float("inf"))`,
		`flows(udp_timeout = 10000000000000)`,
		`flows(udp_timeout = 1e-12)`,
	}
	for _, s := range badScripts {
		full := s + "\nsrv = io.udp_server(\"edge\", listen = \"127.0.0.1:0\")\nchain(\"c\", input = srv)\n"
		if _, err := darkoobstarlark.Load("bad_dur.star", full); err == nil {
			t.Errorf("expected Load error for %s", s)
		}
	}
}

func TestLoaderSelfLoadCycleAndStrictRouteDicts(t *testing.T) {
	// Self-load of entry script must fail with a cycle error on the first load.
	dir := t.TempDir()
	mainPath := filepath.Join(dir, "main.star")
	selfLoad := `
load("main.star", "x")
srv = io.udp_server("edge", listen = "127.0.0.1:0")
chain("c", input = srv)
`
	if err := os.WriteFile(mainPath, []byte(selfLoad), 0o600); err != nil {
		t.Fatalf("write main.star: %v", err)
	}
	if _, err := darkoobstarlark.LoadFile(mainPath); err == nil || !strings.Contains(err.Error(), "cycle in load graph") {
		t.Fatalf("expected cycle in load graph error, got %v", err)
	}

	// Route dict with non-dict "match", non-string "name", or mixed keys must fail.
	badRoutes := []struct {
		name  string
		route string
	}{
		{"bad match type", `{"to": out, "match": "not-a-dict"}`},
		{"bad name type", `{"to": out, "name": 123, "proto": "udp"}`},
		{"mixed match and top-level", `{"to": out, "match": {"proto": "udp"}, "dst_port": 53}`},
	}
	for _, tc := range badRoutes {
		t.Run(tc.name, func(t *testing.T) {
			script := `
srv = io.udp_server("edge", listen = "127.0.0.1:0")
out = io.file("out")
r = fanout("router", routes = [` + tc.route + `])
chain("c", input = srv, output = r)
`
			if _, err := darkoobstarlark.Load("bad_route.star", script); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}

func TestEndpointHandleEqualityAttrsAndPortValidation(t *testing.T) {
	script := `
srv = io.udp_server("edge", listen = "127.0.0.1:0")
out = io.file("out")
fo = fanout("tee", branches = [out])
ch = chain("c", input = srv, output = fo)

if srv.reply != srv.reply:
    fail("expected srv.reply == srv.reply")
if srv.reply != srv.port("reply"):
    fail("expected srv.reply == srv.port('reply')")
if srv == srv.reply:
    fail("expected srv != srv.reply")
if "port" in dir(fo):
    fail("fanout should not expose 'port' in dir()")
if "port" in dir(ch):
    fail("chain should not expose 'port' in dir()")
d = {srv.reply: "ok"}
if d[srv.port("reply")] != "ok":
    fail("expected endpoint dict lookup to match by value")
`
	if _, err := darkoobstarlark.Load("ep_sem.star", script); err != nil {
		t.Fatalf("Load: %v", err)
	}

	// Port name containing '.' must be rejected.
	badPort := `
srv = io.udp_server("edge", listen = "127.0.0.1:0")
chain("c", input = srv.port("bad.port"))
`
	if _, err := darkoobstarlark.Load("bad_port.star", badPort); err == nil {
		t.Fatal("expected error for port name containing '.'")
	}
}

func TestLoaderWithMaxSteps(t *testing.T) {
	loopScript := `
def spin():
    total = 0
    for i in range(1000):
        total += i
    return total
spin()
srv = io.udp_server("edge", listen = "127.0.0.1:0")
chain("c", input = srv)
`
	if _, err := darkoobstarlark.Load("spin.star", loopScript, darkoobstarlark.WithMaxSteps(100)); err == nil || !strings.Contains(err.Error(), "too many steps") {
		t.Fatalf("expected too many steps error, got %v", err)
	}
	if _, err := darkoobstarlark.Load("zero.star", loopScript, darkoobstarlark.WithMaxSteps(0)); err == nil {
		t.Fatal("expected error for WithMaxSteps(0)")
	}
}
