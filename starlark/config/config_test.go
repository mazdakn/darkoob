package config_test

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mazdakn/darkoob/engine"
	"github.com/mazdakn/darkoob/modules/io/pcap"
	"github.com/mazdakn/darkoob/modules/io/tcp"
	"github.com/mazdakn/darkoob/modules/io/udp"
	"github.com/mazdakn/darkoob/modules/io/wireguard"
	"github.com/mazdakn/darkoob/net/flow"
	"github.com/mazdakn/darkoob/net/packet"
	"github.com/mazdakn/darkoob/net/proto"
	"github.com/mazdakn/darkoob/starlark/config"
)

func startTestEngine(t *testing.T, eng *engine.Engine) func() {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- eng.Run(ctx)
	}()
	var once sync.Once
	stop := func() {
		once.Do(func() {
			cancel()
			select {
			case err := <-done:
				if err != nil {
					t.Errorf("Engine.Run: %v", err)
				}
			case <-time.After(3 * time.Second):
				t.Errorf("timed out waiting for Engine.Run to stop")
			}
		})
	}
	t.Cleanup(stop)
	return stop
}

func TestLoadBidirectionalProxyFilterAndBroadcastTap(t *testing.T) {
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
			_, _ = upstream.WriteToUDPAddrPort(append([]byte("up:"), buf[:n]...), from)
		}
	}()

	pcapPath := filepath.Join(t.TempDir(), "tap.pcap")
	script := `
engine(default_buffer_size = 64, log_level = "error")

edge = io.udp_server("edge", listen = var("listen", "127.0.0.1:0"))
up   = io.udp_client("up", remote = var("remote"), bidirectional = True, session_timeout = "30s")
tap  = io.pcap("tap", path = var("pcap"), link_type = "raw", sync = True)

flt = transform.filter(
    "ingress",
    default_action = "accept",
    rules = [
        rule(name = "drop-bad", proto = "udp", payload = "FORBIDDEN", action = "drop"),
    ],
)

fwd = fanout("fwd_tap", backpressure = "drop_newest", branches = [up, tap])

chain("forward", input = edge, transforms = [flt], output = fwd)
chain("reverse", input = up.reply, output = edge.reply)
`
	var printed []string
	res, err := config.Load("proxy.star", script, config.LoadConfig{
		Vars: map[string]string{
			"remote": upstream.LocalAddr().String(),
			"pcap":   pcapPath,
		},
		Print: func(msg string) { printed = append(printed, msg) },
	})
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	defer func() { _ = res.Close() }()
	_ = printed

	startTestEngine(t, res.Engine)

	srv := res.IO["edge"].(*udp.Server)
	client, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP client: %v", err)
	}
	defer func() { _ = client.Close() }()

	_, _ = client.WriteToUDPAddrPort([]byte("FORBIDDEN"), srv.Addr())
	_, _ = client.WriteToUDPAddrPort([]byte("hello"), srv.Addr())

	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 128)
	n, _, err := client.ReadFromUDPAddrPort(buf)
	if err != nil {
		t.Fatalf("client read: %v", err)
	}
	if string(buf[:n]) != "up:hello" {
		t.Fatalf("reply = %q; want up:hello", buf[:n])
	}
}

func TestLoadRoutedFanOutAndFanIn(t *testing.T) {
	startEcho := func(prefix string) (*net.UDPConn, string) {
		conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatalf("ListenUDP: %v", err)
		}
		go func() {
			buf := make([]byte, 2048)
			for {
				n, from, err := conn.ReadFromUDPAddrPort(buf)
				if err != nil {
					return
				}
				_, _ = conn.WriteToUDPAddrPort(append([]byte(prefix), buf[:n]...), from)
			}
		}()
		return conn, conn.LocalAddr().String()
	}

	upA, addrA := startEcho("A:")
	defer func() { _ = upA.Close() }()
	upB, addrB := startEcho("B:")
	defer func() { _ = upB.Close() }()

	script := fmt.Sprintf(`
edge = io.udp_server("edge", listen = "127.0.0.1:0")
up_a = io.udp_client("up_a", remote = %q, bidirectional = True)
up_b = io.udp_client("up_b", remote = %q, bidirectional = True)

dispatch = router(
    "dispatch",
    routes = [
        route(to = up_a, name = "alpha", payload = "^alpha:"),
    ],
    default = up_b,
)

chain("forward", input = edge, output = dispatch)
chain("reverse", input = [up_a.reply, up_b.reply], fan_in = True, output = edge.reply)
`, addrA, addrB)

	res, err := config.Load("route.star", script, config.LoadConfig{})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	defer func() { _ = res.Close() }()

	startTestEngine(t, res.Engine)

	srv := res.IO["edge"].(*udp.Server)
	client, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	defer func() { _ = client.Close() }()

	check := func(send, want string) {
		t.Helper()
		_, _ = client.WriteToUDPAddrPort([]byte(send), srv.Addr())
		_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 128)
		n, _, err := client.ReadFromUDPAddrPort(buf)
		if err != nil {
			t.Fatalf("read %q: %v", send, err)
		}
		if string(buf[:n]) != want {
			t.Fatalf("reply for %q = %q; want %q", send, buf[:n], want)
		}
	}
	check("alpha:1", "A:alpha:1")
	check("beta:2", "B:beta:2")
}

func TestLoadFileFlowsAndStarlarkTransformEndToEnd(t *testing.T) {
	dir := t.TempDir()
	acceptPath := filepath.Join(dir, "accept.star")
	pktPath := filepath.Join(dir, "pkt.star")
	helperPath := filepath.Join(dir, "helper.star")
	pipelinePath := filepath.Join(dir, "pipeline.star")

	if err := os.WriteFile(helperPath, []byte(`PREFIX = "ok:"`+"\n"), 0o600); err != nil {
		t.Fatalf("write helper.star: %v", err)
	}
	if err := os.WriteFile(acceptPath, []byte(`
def on_create(ev):
    if ev.payload == "DENY":
        return DENY
    ev.set_meta("tier", "gold")
    return ALLOW
`), 0o600); err != nil {
		t.Fatalf("write accept.star: %v", err)
	}
	if err := os.WriteFile(pktPath, []byte(`
def transform(pkt):
    tier = pkt.flow.get_meta("tier", "none") if pkt.flow else "none"
    pkt.payload = tier + ":" + pkt.payload
    return CONTINUE
`), 0o600); err != nil {
		t.Fatalf("write pkt.star: %v", err)
	}

	pipelineSrc := `
load("helper.star", "PREFIX")

flows(
    max_flows = 1024,
    udp_timeout = "30s",
    tcp_timeout = 300,
    on_create = {"file": "accept.star", "max_steps": 50000},
)

edge = io.udp_server("edge", listen = "127.0.0.1:0", workers = 2)
tx1  = transform.starlark("tx1", file = "pkt.star")
tx2  = transform.echo("ec", prefix = PREFIX)

# Disabled chain and unreachable pcap sink must never be instantiated.
unused_sink = io.pcap("unused", path = var("unused_path"))
chain("disabled", input = edge, output = unused_sink, enabled = False)

chain("main", input = edge, transforms = [tx1, tx2], output = edge.reply)
`
	if err := os.WriteFile(pipelinePath, []byte(pipelineSrc), 0o600); err != nil {
		t.Fatalf("write pipeline.star: %v", err)
	}

	unusedFile := filepath.Join(dir, "must-not-exist.bin")
	snap, err := config.ReadFile(pipelinePath, config.LoadConfig{
		Vars: map[string]string{
			"unused_path": unusedFile,
		},
	})
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	res, err := config.Load(snap.Path, snap.Source, snap.Config)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	defer func() { _ = res.Close() }()

	if _, err := os.Stat(unusedFile); !os.IsNotExist(err) {
		t.Fatalf("unreachable io.pcap should not have created %q", unusedFile)
	}

	startTestEngine(t, res.Engine)

	srv := res.IO["edge"].(*udp.Server)
	c1, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	defer func() { _ = c1.Close() }()
	_, _ = c1.WriteToUDPAddrPort([]byte("DENY"), srv.Addr())

	c2, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	defer func() { _ = c2.Close() }()
	_, _ = c2.WriteToUDPAddrPort([]byte("hi"), srv.Addr())

	buf := make([]byte, 128)
	_ = c2.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := c2.ReadFromUDPAddrPort(buf)
	if err != nil {
		t.Fatalf("c2 read: %v", err)
	}
	if string(buf[:n]) != "ok:gold:hi" {
		t.Fatalf("reply = %q; want ok:gold:hi", buf[:n])
	}

	_ = c1.SetReadDeadline(time.Now().Add(60 * time.Millisecond))
	if n, _, err := c1.ReadFromUDPAddrPort(buf); err == nil {
		t.Fatalf("denied client unexpectedly received %q", buf[:n])
	}
}

func TestValidateDryRunAndWireGuardBuild(t *testing.T) {
	// Validate checks TUN/AFPacket/WireGuard/PCAP configs without opening sockets or files.
	nonExistent := filepath.Join(t.TempDir(), "should-not-be-created.pcap")
	script := fmt.Sprintf(`
t   = io.tun("wg0", iface = "wg0", mtu = 1420, address = "10.100.0.1/24", up = True)
cap = io.afpacket("cap", iface = "wg0", snaplen = 65535, max_packets = 10)
wg  = io.wireguard(
    "wg",
    private_key = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
    listen_port = 0,
    mtu = 1420,
    peers = [
        peer(
            public_key = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
            endpoint = "172.28.20.10:51820",
            allowed_ips = ["10.100.0.2/32"],
            persistent_keepalive = 25,
        ),
    ],
)
out = io.pcap("dump", path = %q, link_type = "raw", sync = True)
chain("egress", input = t, output = wg)
chain("ingress", input = wg.reply, output = t.reply)
chain("capture", input = cap, output = out)
`, nonExistent)

	if err := config.Validate("wg_dry.star", script, config.LoadConfig{}); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if _, err := os.Stat(nonExistent); !os.IsNotExist(err) {
		t.Fatalf("Validate should not create %q", nonExistent)
	}

	// Build a real WireGuard -> PCAP pipeline.
	pcapPath := filepath.Join(t.TempDir(), "wg.pcap")
	wgScript := fmt.Sprintf(`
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
out = io.pcap("dump", path = %q, link_type = 101)
chain("ingress", input = wg.reply, output = out)
`, pcapPath)

	res, err := config.Load("wg_build.star", wgScript, config.LoadConfig{})
	if err != nil {
		t.Fatalf("Load wg: %v", err)
	}
	runCtx, cancelRun := context.WithCancel(context.Background())
	runDone := make(chan error, 1)
	go func() { runDone <- res.Engine.Run(runCtx) }()
	cancelRun()
	if err := <-runDone; err != nil {
		t.Fatalf("Run: %v", err)
	}

	// Verify port-only WireGuard tunnel was closed by Engine.Stop without
	// requiring a separate res.Close() call.
	wg := res.IO["wg"].(*wireguard.Tunnel)
	rawIPv4 := make([]byte, 20)
	rawIPv4[0] = 0x45
	rawIPv4[3] = 20
	if err := wg.Write(context.Background(), &packet.Packet{Payload: rawIPv4}); err == nil {
		t.Fatal("expected Write on stopped port-only wireguard tunnel to fail")
	}

	// Verify value-type ReplyInput adapters compare equal and are rejected on duplicate Bind.
	cli, err := udp.NewClient(udp.ClientConfig{Name: "c", RemoteAddr: "127.0.0.1:9000", Bidirectional: true})
	if err != nil {
		t.Fatalf("udp.NewClient: %v", err)
	}
	defer func() { _ = cli.Close() }()
	eng := engine.New(engine.Config{})
	ch, _ := engine.NewChain(engine.ChainConfig{Name: "rev"})
	_ = eng.AddChain(ch)
	if err := eng.Bind("rev", cli.ReplyInput()); err != nil {
		t.Fatalf("first Bind(ReplyInput): %v", err)
	}
	if err := eng.Bind("rev", cli.ReplyInput()); err == nil {
		t.Fatal("expected duplicate Bind(cli.ReplyInput()) to fail")
	}
}

func TestValidationErrorsAndSandboxing(t *testing.T) {
	badScripts := []struct {
		name    string
		script  string
		wantErr string
	}{
		{
			name:    "no bound chains",
			script:  `srv = io.udp_server("edge", listen = "127.0.0.1:0")`,
			wantErr: "no enabled chains",
		},
		{
			name: "duplicate input binding across chains",
			script: `
srv = io.udp_server("edge", listen = "127.0.0.1:0")
chain("c1", input = srv)
chain("c2", input = srv)
`,
			wantErr: "already bound",
		},
		{
			name: "disabled chain referenced by chain output",
			script: `
srv = io.udp_server("edge", listen = "127.0.0.1:0")
up  = io.udp_client("up", remote = "127.0.0.1:9000")
off = chain("off", output = up, enabled = False)
chain("main", input = srv, output = off)
`,
			wantErr: "references disabled chain",
		},
		{
			name: "disabled chain referenced by fanout branch",
			script: `
srv = io.udp_server("edge", listen = "127.0.0.1:0")
up  = io.udp_client("up", remote = "127.0.0.1:9000")
off = chain("off", output = up, enabled = False)
fo  = fanout("fo", branches = [up, off])
chain("main", input = srv, output = fo)
`,
			wantErr: "references disabled chain",
		},
		{
			name: "output-only io module used as chain input",
			script: `
up = io.udp_client("up", remote = "127.0.0.1:9000")
chain("c", input = up)
`,
			wantErr: "is not an Input",
		},
		{
			name: "input-only io module used as chain output",
			script: `
srv = io.udp_server("edge", listen = "127.0.0.1:0")
chain("c", input = srv, output = srv)
`,
			wantErr: "is not an Output",
		},
		{
			name: "input-only io module used in fanout branch",
			script: `
srv = io.udp_server("edge", listen = "127.0.0.1:0")
fo  = fanout("fo", branches = [srv])
chain("c", input = srv, output = fo)
`,
			wantErr: "is not an Output",
		},
		{
			name: "non-bidirectional udp_client reply port rejected",
			script: `
up = io.udp_client("up", remote = "127.0.0.1:9000", bidirectional = False)
chain("c", input = up.reply)
`,
			wantErr: "does not expose a reply input",
		},
		{
			name: "unknown endpoint attribute rejected eagerly",
			script: `
srv = io.udp_server("edge", listen = "127.0.0.1:0")
chain("c", input = srv, output = srv.bogus)
`,
			wantErr: "has no attribute",
		},
		{
			name: "output-only reply used as input rejected statically",
			script: `
srv = io.udp_server("edge", listen = "127.0.0.1:0")
chain("c", input = srv.reply)
`,
			wantErr: "does not expose a reply input",
		},
		{
			name: "invalid udp_server listen address",
			script: `
srv = io.udp_server("edge", listen = "not-an-address")
chain("c", input = srv)
`,
			wantErr: "invalid address",
		},
		{
			name: "invalid udp_client remote port zero",
			script: `
srv = io.udp_server("edge", listen = "127.0.0.1:0")
up  = io.udp_client("up", remote = "127.0.0.1:0")
chain("c", input = srv, output = up)
`,
			wantErr: "out of range",
		},
		{
			name: "invalid udp_client remote empty host",
			script: `
srv = io.udp_server("edge", listen = "127.0.0.1:0")
up  = io.udp_client("up", remote = ":9000")
chain("c", input = srv, output = up)
`,
			wantErr: "host must not be empty",
		},
		{
			name: "invalid tun mtu below minimum",
			script: `
t = io.tun("t0", mtu = 32)
chain("c", input = t)
`,
			wantErr: "tun mtu must be in",
		},
		{
			name: "invalid tun non-ipv4 address",
			script: `
t = io.tun("t0", address = "fd00::1/64")
chain("c", input = t)
`,
			wantErr: "only IPv4 CIDRs are supported",
		},
		{
			name: "invalid wireguard private_key",
			script: `
wg = io.wireguard("wg", private_key = "not-a-valid-key")
chain("c", input = wg.reply)
`,
			wantErr: "invalid 32-byte WireGuard key",
		},
		{
			name: "invalid wireguard peer endpoint hostname",
			script: `
p = peer(
    public_key = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
    endpoint = "example.com:51820",
)
`,
			wantErr: "invalid ip:port",
		},
		{
			name: "invalid wireguard peer allowed_ips",
			script: `
p = peer(
    public_key = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
    allowed_ips = ["not-a-cidr"],
)
`,
			wantErr: "allowed_ips[0]",
		},
		{
			name: "invalid wireguard peer keepalive overflow",
			script: `
p = peer(
    public_key = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
    persistent_keepalive = 70000,
)
`,
			wantErr: "out of range",
		},
		{
			name: "invalid wireguard uapi interface",
			script: `
wg = io.wireguard(
    "wg",
    private_key = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
    uapi = "../escape",
)
chain("c", input = wg.reply)
`,
			wantErr: "uapi interface",
		},
		{
			name: "duplicate filter rule names rejected statically",
			script: `
srv = io.udp_server("edge", listen = "127.0.0.1:0")
flt = transform.filter("f", rules = [
    rule(name = "dup", action = "accept"),
    rule(name = "dup", action = "drop"),
])
chain("c", input = srv, transforms = [flt])
`,
			wantErr: "already exists",
		},
		{
			name: "transform.starlark empty code rejected statically",
			script: `
srv = io.udp_server("edge", listen = "127.0.0.1:0")
tx  = transform.starlark("tx", code = "")
chain("c", input = srv, transforms = [tx])
`,
			wantErr: "code must not be empty",
		},
		{
			name: "transform.starlark missing entry rejected statically",
			script: `
srv = io.udp_server("edge", listen = "127.0.0.1:0")
tx  = transform.starlark("tx", code = "def other(pkt): return CONTINUE")
chain("c", input = srv, transforms = [tx])
`,
			wantErr: "not defined",
		},
		{
			name: "transform.starlark max_steps above limit rejected statically",
			script: `
srv = io.udp_server("edge", listen = "127.0.0.1:0")
tx  = transform.starlark("tx", code = "def transform(pkt): return CONTINUE", max_steps = 10000001)
chain("c", input = srv, transforms = [tx])
`,
			wantErr: "max_steps must be in",
		},
		{
			name: "flows hook missing entry rejected statically",
			script: `
flows(on_create = "def wrong(ev): return ALLOW")
srv = io.udp_server("edge", listen = "127.0.0.1:0")
chain("c", input = srv)
`,
			wantErr: "not defined",
		},
		{
			name: "flows hook max_steps above limit rejected statically",
			script: `
flows(on_create = {"code": "def on_create(ev): return ALLOW", "max_steps": 10000001})
srv = io.udp_server("edge", listen = "127.0.0.1:0")
chain("c", input = srv)
`,
			wantErr: "max_steps must be in",
		},
		{
			name: "flows hook empty dict code rejected statically",
			script: `
flows(on_create = {"code": ""})
srv = io.udp_server("edge", listen = "127.0.0.1:0")
chain("c", input = srv)
`,
			wantErr: "code must not be empty",
		},
		{
			name: "unknown kwarg caught eagerly",
			script: `
srv = io.udp_server("edge", listenn = "127.0.0.1:0")
chain("c", input = srv)
`,
			wantErr: "unexpected keyword argument",
		},
		{
			name: "reply on chain rejected",
			script: `
srv = io.udp_server("edge", listen = "127.0.0.1:0")
c = chain("c", input = srv)
bad = c.reply
`,
			wantErr: "only supported on io modules",
		},
		{
			name: "chained reply attribute rejected",
			script: `
srv = io.udp_server("edge", listen = "127.0.0.1:0")
bad = srv.reply.reply
`,
			wantErr: "already selects reply",
		},
		{
			name: "invalid log level",
			script: `
engine(log_level = "trace")
srv = io.udp_server("edge", listen = "127.0.0.1:0")
chain("c", input = srv)
`,
			wantErr: "invalid log level",
		},
		{
			name: "file path without loadDir rejected",
			script: `
tx = transform.starlark("tx", file = "/etc/passwd")
srv = io.udp_server("edge", listen = "127.0.0.1:0")
chain("c", input = srv, transforms = [tx])
`,
			wantErr: "requires a config directory",
		},
	}

	for _, tc := range badScripts {
		t.Run(tc.name, func(t *testing.T) {
			err := config.Validate(tc.name+".star", tc.script, config.LoadConfig{})
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v; want substring %q", err, tc.wantErr)
			}
		})
	}

	// Sandboxed symlinks: escaping symlinks and dangling symlinks are rejected,
	// while an internal symlink inside the config directory is allowed.
	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "secret.star")
	_ = os.WriteFile(outsideFile, []byte("def transform(pkt): return CONTINUE\n"), 0o600)

	cfgDir := t.TempDir()
	insideFile := filepath.Join(cfgDir, "real.star")
	_ = os.WriteFile(insideFile, []byte("def transform(pkt): return CONTINUE\n"), 0o600)
	_ = os.Symlink("real.star", filepath.Join(cfgDir, "alias.star"))
	_ = os.Symlink(outsideFile, filepath.Join(cfgDir, "evil_link.star"))
	_ = os.Symlink(filepath.Join(outsideDir, "missing.star"), filepath.Join(cfgDir, "dangling.star"))

	for _, badFile := range []string{"../escape.star", "/etc/passwd", "evil_link.star", "dangling.star", "", "."} {
		p := filepath.Join(cfgDir, "bad.star")
		src := fmt.Sprintf(`
tx = transform.starlark("tx", file = %q)
srv = io.udp_server("edge", listen = "127.0.0.1:0")
chain("c", input = srv, transforms = [tx])
`, badFile)
		_ = os.WriteFile(p, []byte(src), 0o600)
		if err := config.ValidateFile(p, config.LoadConfig{}); err == nil {
			t.Errorf("expected sandbox error for file=%q", badFile)
		}
	}

	okPath := filepath.Join(cfgDir, "ok.star")
	_ = os.WriteFile(okPath, []byte(`
tx = transform.starlark("tx", file = "alias.star")
srv = io.udp_server("edge", listen = "127.0.0.1:0")
chain("c", input = srv, transforms = [tx])
`), 0o600)
	if err := config.ValidateFile(okPath, config.LoadConfig{}); err != nil {
		t.Fatalf("internal symlink should succeed, got: %v", err)
	}

	// MaxSteps upper bound.
	if err := config.Validate("steps.star", `
srv = io.udp_server("edge", listen = "127.0.0.1:0")
chain("c", input = srv)
`, config.LoadConfig{MaxSteps: 10_000_001}); err == nil {
		t.Fatal("expected error for MaxSteps exceeding upper limit")
	}

	// Missing script file inside config dir is rejected statically by ValidateFile.
	missingRef := filepath.Join(cfgDir, "missing_ref.star")
	_ = os.WriteFile(missingRef, []byte(`
tx = transform.starlark("tx", file = "does_not_exist.star")
srv = io.udp_server("edge", listen = "127.0.0.1:0")
chain("c", input = srv, transforms = [tx])
`), 0o600)
	if err := config.ValidateFile(missingRef, config.LoadConfig{}); err == nil {
		t.Fatal("expected error for missing transform.starlark file during ValidateFile")
	}

	// Positional code + keyword file conflict is rejected statically.
	conflictRef := filepath.Join(cfgDir, "conflict.star")
	_ = os.WriteFile(conflictRef, []byte(`
tx = transform.starlark("tx", "def transform(pkt): return CONTINUE", file = "real.star")
srv = io.udp_server("edge", listen = "127.0.0.1:0")
chain("c", input = srv, transforms = [tx])
`), 0o600)
	if err := config.ValidateFile(conflictRef, config.LoadConfig{}); err == nil || !strings.Contains(err.Error(), "either code or file") {
		t.Fatalf("expected code/file conflict error, got: %v", err)
	}

	// Positional code, None defaults, router with route(name=None), and
	// hasattr(chain, "reply") == False all succeed.
	if err := config.Validate("ergonomics.star", `
srv = io.udp_server("edge", listen = "127.0.0.1:0")
up  = io.udp_client("up", remote = "127.0.0.1:9000", bidirectional = True)
tx  = transform.starlark("tx", "def transform(pkt): return CONTINUE")
fo1 = fanout("fo1", branches = [up], buffer_size = None)
rt1 = router("rt1", routes = [route(up, name = None, proto = "udp")])
c   = chain("main", input = srv, transforms = [tx], output = fo1, buffer_size = None)
if hasattr(c, "reply") or getattr(c, "reply", None) != None:
    fail("non-io endpoint should not report reply attribute")
if not hasattr(srv, "reply"):
    fail("io endpoint should report reply attribute")
chain("rev", input = up.reply, output = srv.reply)
`, config.LoadConfig{}); err != nil {
		t.Fatalf("expected ergonomic script to validate, got: %v", err)
	}
}

func TestValidateAllSamples(t *testing.T) {
	paths, err := filepath.Glob(filepath.Join("..", "..", "samples", "*.star"))
	if err != nil {
		t.Fatalf("glob samples: %v", err)
	}
	if len(paths) == 0 {
		t.Fatal("expected at least one sample script in samples/*.star")
	}
	for _, p := range paths {
		t.Run(filepath.Base(p), func(t *testing.T) {
			if err := config.ValidateFile(p, config.LoadConfig{}); err != nil {
				t.Fatalf("ValidateFile(%s): %v", p, err)
			}
		})
	}

	varCases := []struct {
		name string
		file string
		vars map[string]string
	}{
		{
			name: "udp_proxy_filtered_oneway",
			file: "udp_proxy.star",
			vars: map[string]string{
				"bidirectional": "false",
				"drop_src":      "192.0.2.0/24, 198.51.100.1",
				"drop_payload":  "forbidden",
			},
		},
		{
			name: "echo_udp",
			file: "echo.star",
			vars: map[string]string{"proto": "udp", "prefix": "re:"},
		},
	}
	for _, tc := range varCases {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join("..", "..", "samples", tc.file)
			if err := config.ValidateFile(p, config.LoadConfig{Vars: tc.vars}); err != nil {
				t.Fatalf("ValidateFile(%s, %v): %v", tc.file, tc.vars, err)
			}
		})
	}
}

func TestFlowMetaRoutingAndFiltering(t *testing.T) {
	startEcho := func(prefix string) (*net.UDPConn, string) {
		conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatalf("ListenUDP: %v", err)
		}
		go func() {
			buf := make([]byte, 2048)
			for {
				n, from, err := conn.ReadFromUDPAddrPort(buf)
				if err != nil {
					return
				}
				_, _ = conn.WriteToUDPAddrPort(append([]byte(prefix), buf[:n]...), from)
			}
		}()
		return conn, conn.LocalAddr().String()
	}

	vipUp, vipAddr := startEcho("VIP:")
	defer func() { _ = vipUp.Close() }()
	stdUp, stdAddr := startEcho("STD:")
	defer func() { _ = stdUp.Close() }()

	script := fmt.Sprintf(`
flows(
    on_create = """
def on_create(ev):
    if ev.payload.startswith("vip:"):
        ev.set_meta("tier", "vip")
    elif ev.payload.startswith("ban:"):
        ev.set_meta("tier", "banned")
    else:
        ev.set_meta("tier", "std")
    return ALLOW
""",
)

edge = io.udp_server("edge", listen = "127.0.0.1:0")
vip  = io.udp_client("vip", remote = %q, bidirectional = True)
std  = io.udp_client("std", remote = %q, bidirectional = True)

flt = transform.filter(
    "drop_banned",
    default_action = "accept",
    rules = [
        rule(name = "block-banned", flow_meta = {"tier": "banned"}, action = "drop"),
    ],
)

dispatch = router(
    "dispatch",
    routes = [
        route(to = vip, name = "vip", flow_meta = {"tier": "vip"}),
    ],
    default = std,
)

chain("forward", input = edge, transforms = [flt], output = dispatch)
chain("reverse", input = [vip.reply, std.reply], fan_in = True, output = edge.reply)
`, vipAddr, stdAddr)

	res, err := config.Load("flow_meta.star", script, config.LoadConfig{})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	defer func() { _ = res.Close() }()

	startTestEngine(t, res.Engine)

	srv := res.IO["edge"].(*udp.Server)

	sendAndRecv := func(msg string) (string, error) {
		c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			return "", err
		}
		defer func() { _ = c.Close() }()
		_, _ = c.WriteToUDPAddrPort([]byte(msg), srv.Addr())
		_ = c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		buf := make([]byte, 128)
		n, _, err := c.ReadFromUDPAddrPort(buf)
		if err != nil {
			return "", err
		}
		return string(buf[:n]), nil
	}

	if got, err := sendAndRecv("vip:hi"); err != nil || got != "VIP:vip:hi" {
		t.Fatalf("vip reply = (%q, %v); want (VIP:vip:hi, nil)", got, err)
	}
	if got, err := sendAndRecv("hello"); err != nil || got != "STD:hello" {
		t.Fatalf("std reply = (%q, %v); want (STD:hello, nil)", got, err)
	}
	if got, err := sendAndRecv("ban:nope"); err == nil {
		t.Fatalf("expected banned flow to be dropped, got %q", got)
	}

	// Static validation rejects non-dict flow_meta and empty keys.
	if err := config.Validate("bad_meta.star", `
srv = io.udp_server("edge", listen = "127.0.0.1:0")
flt = transform.filter("f", rules = [rule(flow_meta = "vip", action = "drop")])
chain("c", input = srv, transforms = [flt])
`, config.LoadConfig{}); err == nil || !strings.Contains(err.Error(), "expected dict") {
		t.Fatalf("expected dict error for flow_meta, got %v", err)
	}
}

func TestPCAPReplayOfflinePipeline(t *testing.T) {
	dir := t.TempDir()
	inPath := filepath.Join(dir, "in.pcap")
	outPath := filepath.Join(dir, "out.pcap")

	w, err := pcap.New(pcap.Config{Path: inPath, LinkType: pcap.LinkTypeRaw})
	if err != nil {
		t.Fatalf("pcap.New: %v", err)
	}
	for _, msg := range []string{"allow-1", "secret-drop", "allow-2"} {
		if err := w.Write(context.Background(), &packet.Packet{
			Proto:   proto.UDP,
			Src:     netip.MustParseAddrPort("10.0.0.1:5000"),
			Dst:     netip.MustParseAddrPort("10.0.0.2:8000"),
			Payload: []byte(msg),
		}); err != nil {
			t.Fatalf("Write: %v", err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	script := `
src = io.pcap_reader("src", path = var("in"))
flt = transform.filter(
    "drop_secret",
    default_action = "accept",
    rules = [rule(name = "drop-secret", payload = "secret", action = "drop")],
)
out = io.pcap("out", path = var("out"), link_type = "raw", sync = True)
chain("replay", input = src, transforms = [flt], output = out)
`
	res, err := config.Load("replay.star", script, config.LoadConfig{
		Vars: map[string]string{"in": inPath, "out": outPath},
	})
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	defer func() { _ = res.Close() }()

	// Engine.Run finishes naturally when io.pcap_reader hits EOF.
	if err := res.Engine.Run(context.Background()); err != nil {
		t.Fatalf("Engine.Run: %v", err)
	}

	// Verify filtered output .pcap contains only the 2 surviving packets.
	r, err := pcap.NewReader(pcap.ReaderConfig{Path: outPath})
	if err != nil {
		t.Fatalf("NewReader out: %v", err)
	}
	defer func() { _ = r.Close() }()

	var payloads []string
	if err := r.Run(context.Background(), func(_ context.Context, pkt *packet.Packet) error {
		payloads = append(payloads, string(pkt.Payload))
		return nil
	}); err != nil {
		t.Fatalf("Reader.Run out: %v", err)
	}
	if len(payloads) != 2 || payloads[0] != "allow-1" || payloads[1] != "allow-2" {
		t.Fatalf("replayed payloads = %v; want [allow-1 allow-2]", payloads)
	}
}

func TestRenderGraphAndMetricsAddrValidation(t *testing.T) {
	script := `
engine(metrics_addr = "127.0.0.1:9100")
edge = io.udp_server("edge", listen = "127.0.0.1:0")
up_a = io.udp_client("up_a", remote = "127.0.0.1:9101", bidirectional = True)
up_b = io.udp_client("up_b", remote = "127.0.0.1:9102", bidirectional = True)
flt  = transform.filter("ingress", rules = [rule(name = "ok", proto = "udp", action = "accept")])
disp = router("disp", routes = [route(up_a, name = "alpha", payload = "^a")], default = up_b)

chain("forward", input = edge, transforms = [flt], output = disp)
chain("reverse", input = [up_a.reply, up_b.reply], fan_in = True, output = edge.reply)
`
	mmd, err := config.RenderGraph("g.star", script, config.LoadConfig{}, "mermaid")
	if err != nil {
		t.Fatalf("RenderGraph(mermaid): %v", err)
	}
	for _, want := range []string{"flowchart LR", "io: edge", "chain: forward [ingress]", "router: disp", "alpha", "default", "fan-in"} {
		if !strings.Contains(mmd, want) {
			t.Errorf("mermaid graph missing %q:\n%s", want, mmd)
		}
	}

	dot, err := config.RenderGraph("g.star", script, config.LoadConfig{}, "dot")
	if err != nil {
		t.Fatalf("RenderGraph(dot): %v", err)
	}
	for _, want := range []string{"digraph darkoob", "rankdir=LR", "chain: forward [ingress]", "router: disp"} {
		if !strings.Contains(dot, want) {
			t.Errorf("dot graph missing %q:\n%s", want, dot)
		}
	}

	if err := config.Validate("empty_router.star", `
edge = io.udp_server("edge", listen = "127.0.0.1:0")
r = router("empty")
chain("c", input = edge, output = r)
`, config.LoadConfig{}); err == nil {
		t.Fatal("expected error for router without routes or default")
	}

	if _, err := config.RenderGraph("g.star", script, config.LoadConfig{}, "svg"); err == nil {
		t.Fatal("expected error for unsupported graph format")
	}

	// Invalid metrics_addr is rejected statically.
	if err := config.Validate("bad_metrics.star", `
engine(metrics_addr = "not-a-host-port")
srv = io.udp_server("edge", listen = "127.0.0.1:0")
chain("c", input = srv)
`, config.LoadConfig{}); err == nil {
		t.Fatal("expected error for invalid metrics_addr")
	}
}

func TestLoadBidirectionalTCPProxy(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen upstream: %v", err)
	}
	defer func() { _ = ln.Close() }()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				buf := make([]byte, 2048)
				for {
					n, err := conn.Read(buf)
					if n > 0 {
						_, _ = conn.Write(append([]byte("tcp:"), buf[:n]...))
					}
					if err != nil {
						return
					}
				}
			}(c)
		}
	}()

	script := `
flows(tcp_timeout = "60s")
edge = io.tcp_server("edge", listen = "127.0.0.1:0", idle_timeout = "10s")
up   = io.tcp_client("up", remote = var("remote"), bidirectional = True, dial_timeout = "2s", session_timeout = "10s")
flt  = transform.filter("flt", default_action = "accept", rules = [
    rule(name = "drop-bad", proto = "tcp", payload = "FORBIDDEN", action = "drop"),
])
chain("forward", input = edge, transforms = [flt], output = up)
chain("reverse", input = up.reply, output = edge.reply)
`
	res, err := config.Load("tcp_proxy.star", script, config.LoadConfig{
		Vars: map[string]string{"remote": ln.Addr().String()},
	})
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	defer func() { _ = res.Close() }()

	startTestEngine(t, res.Engine)

	srv := res.IO["edge"].(*tcp.Server)
	conn, err := net.DialTimeout("tcp", srv.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer func() { _ = conn.Close() }()

	_, _ = conn.Write([]byte("FORBIDDEN"))
	time.Sleep(20 * time.Millisecond)
	_, _ = conn.Write([]byte("hello"))

	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if string(buf[:n]) != "tcp:hello" {
		t.Fatalf("reply = %q; want tcp:hello", buf[:n])
	}
}

func TestLoadInspectHTTPFlowMetaRouting(t *testing.T) {
	startBackend := func(tag string) (string, func()) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("Listen: %v", err)
		}
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func(conn net.Conn) {
					defer func() { _ = conn.Close() }()
					buf := make([]byte, 2048)
					n, err := conn.Read(buf)
					if n > 0 {
						_, _ = conn.Write([]byte(tag))
					}
					_ = err
				}(c)
			}
		}()
		return ln.Addr().String(), func() { _ = ln.Close() }
	}

	apiAddr, stopAPI := startBackend("API_BACKEND")
	defer stopAPI()
	webAddr, stopWeb := startBackend("WEB_BACKEND")
	defer stopWeb()

	script := fmt.Sprintf(`
flows(tcp_timeout = "30s")
edge = io.tcp_server("edge", listen = "127.0.0.1:0")
api  = io.tcp_client("api", remote = %q, bidirectional = True)
web  = io.tcp_client("web", remote = %q, bidirectional = True)
l7   = transform.inspect("l7", protocols = ["http"], tag_flow = True)

dispatch = router(
    "http_router",
    routes = [
        route(to = api, name = "api", flow_meta = {"http.host": "api.local"}),
    ],
    default = web,
)

chain("forward", input = edge, transforms = [l7], output = dispatch)
chain("reverse", input = [api.reply, web.reply], fan_in = True, output = edge.reply)
`, apiAddr, webAddr)

	res, err := config.Load("l7_route.star", script, config.LoadConfig{})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	defer func() { _ = res.Close() }()

	startTestEngine(t, res.Engine)

	srv := res.IO["edge"].(*tcp.Server)
	probe := func(host string) string {
		t.Helper()
		c, err := net.DialTimeout("tcp", srv.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatalf("Dial: %v", err)
		}
		defer func() { _ = c.Close() }()
		req := fmt.Sprintf("GET / HTTP/1.1\r\nHost: %s\r\n\r\n", host)
		_, _ = c.Write([]byte(req))
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		got, err := io.ReadAll(c)
		if err != nil {
			t.Fatalf("ReadAll(%s): %v", host, err)
		}
		return string(got)
	}

	if got := probe("api.local"); got != "API_BACKEND" {
		t.Fatalf("api.local routed to %q; want API_BACKEND", got)
	}
	if got := probe("www.local"); got != "WEB_BACKEND" {
		t.Fatalf("www.local routed to %q; want WEB_BACKEND", got)
	}

	// Unknown inspect protocol rejected statically.
	if err := config.Validate("bad_inspect.star", `
edge = io.tcp_server("edge", listen = "127.0.0.1:0")
l7 = transform.inspect("l7", protocols = ["unknown"])
chain("c", input = edge, transforms = [l7])
`, config.LoadConfig{}); err == nil {
		t.Fatal("expected error for unknown inspect protocol")
	}
}

func TestDecodedHeaderRuleAndRouteDSL(t *testing.T) {
	valid := `
src = io.afpacket("cap", max_packets = 1)
out1 = io.pcap("o1", path = "/tmp/o1.pcap")
out2 = io.pcap("o2", path = "/tmp/o2.pcap")

flt = transform.filter(
    "hdr_filter",
    default_action = "accept",
    rules = [
        rule(name = "drop-frags", ip_fragment = True, action = "drop"),
        rule(name = "drop-evil", ip_flags = "evil", action = "drop"),
        rule(name = "drop-syn-flood", proto = "tcp", tcp_flags = "syn", not_tcp_flags = "ack", action = "drop"),
        rule(name = "drop-null-scan", proto = "tcp", tcp_flags = "none", action = "drop"),
        rule(name = "allow-ping", proto = "icmp", icmp_type = [8, 0], icmp_code = 0, not_icmp_code = 1, action = "accept"),
    ],
)

disp = router(
    "r",
    routes = [
        route(to = out1, name = "synack", proto = "tcp", tcp_flags = "syn,ack", not_ip_flags = "mf"),
    ],
    default = out2,
)

chain("main", input = src, transforms = [flt], output = disp)
`
	if err := config.Validate("headers.star", valid, config.LoadConfig{}); err != nil {
		t.Fatalf("Validate(headers.star): %v", err)
	}

	invalidCases := []struct {
		name   string
		script string
	}{
		{"bad_tcp_flag", `src = io.afpacket("g"); f = transform.filter("f", rules=[rule(tcp_flags="bogus", action="drop")]); chain("c", input=src, transforms=[f])`},
		{"bad_ip_flag", `src = io.afpacket("g"); f = transform.filter("f", rules=[rule(ip_flags="bogus", action="drop")]); chain("c", input=src, transforms=[f])`},
		{"bad_ip_fragment", `src = io.afpacket("g"); f = transform.filter("f", rules=[rule(ip_fragment="yes", action="drop")]); chain("c", input=src, transforms=[f])`},
		{"bad_icmp_type", `src = io.afpacket("g"); f = transform.filter("f", rules=[rule(icmp_type=256, action="drop")]); chain("c", input=src, transforms=[f])`},
		{"bad_icmp_code", `src = io.afpacket("g"); f = transform.filter("f", rules=[rule(icmp_code=-1, action="drop")]); chain("c", input=src, transforms=[f])`},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			if err := config.Validate(tc.name+".star", tc.script, config.LoadConfig{}); err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
		})
	}
}

func TestChainReverseSugar(t *testing.T) {
	// Live end-to-end UDP proxy using reverse = transform (applies a Starlark
	// rewrite on the reverse path) and verifies both directions work.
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
			_, _ = upstream.WriteToUDPAddrPort(append([]byte("up:"), buf[:n]...), from)
		}
	}()

	script := `
edge = io.udp_server("edge", listen = "127.0.0.1:0")
up   = io.udp_client("up", remote = var("remote"), bidirectional = True)
rev_tx = transform.starlark("rev_tag", code = """
def transform(pkt):
    pkt.payload = "rev:" + pkt.payload
    return CONTINUE
""")
chain("proxy", input = edge, output = up, reverse = rev_tx)
`
	res, err := config.Load("reverse.star", script, config.LoadConfig{
		Vars: map[string]string{"remote": upstream.LocalAddr().String()},
	})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	defer func() { _ = res.Close() }()

	if res.Chains != 2 {
		t.Fatalf("res.Chains = %d; want 2 (proxy + proxy-reverse)", res.Chains)
	}

	stop := startTestEngine(t, res.Engine)

	srv := res.IO["edge"].(*udp.Server)
	cliConn, err := net.Dial("udp", srv.Addr().String())
	if err != nil {
		t.Fatalf("Dial edge: %v", err)
	}
	defer func() { _ = cliConn.Close() }()

	if _, err := cliConn.Write([]byte("ping")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	_ = cliConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 128)
	n, err := cliConn.Read(buf)
	if err != nil {
		t.Fatalf("Read reply: %v", err)
	}
	if got := string(buf[:n]); got != "rev:up:ping" {
		t.Fatalf("reply = %q; want rev:up:ping", got)
	}

	stop()

	stats := res.Engine.Stats()
	if stats.Chains["proxy"].PacketsOut != 1 || stats.Chains["proxy-reverse"].PacketsOut != 1 {
		t.Fatalf("unexpected chain stats: %+v", stats.Chains)
	}
}

func TestChainReverseVariantsAndErrors(t *testing.T) {
	// Routed fanout + reverse = True auto-deduplicates reply inputs and wires fan-in.
	routedScript := `
edge = io.udp_server("edge", listen = "127.0.0.1:0")
up_a = io.udp_client("up_a", remote = "127.0.0.1:9001", bidirectional = True)
up_b = io.udp_client("up_b", remote = "127.0.0.1:9002", bidirectional = True)
tap  = io.pcap("tap", path = "/tmp/tap.pcap")
fwd  = router(
    "dispatch",
    routes = [
        route(to = up_a, name = "r1", payload = "^a"),
        route(to = up_a, name = "r2", payload = "^b"),
        route(to = tap,  name = "tap_only", payload = "^t"),
    ],
    default = up_b,
)
chain("router", input = edge, output = fwd, reverse = True)
`
	graph, err := config.RenderGraph("routed.star", routedScript, config.LoadConfig{}, "mermaid")
	if err != nil {
		t.Fatalf("RenderGraph(routed): %v", err)
	}
	for _, want := range []string{
		"chain: router",
		"chain: router-reverse",
		"io: up_a.reply",
		"io: up_b.reply",
		"io: edge.reply",
		`-->|"fan-in"|`,
	} {
		if !strings.Contains(graph, want) {
			t.Errorf("routed graph missing %q:\n%s", want, graph)
		}
	}

	// Valid reverse variants: False, None, empty list, dict with custom name/output/transforms, disabled chain.
	validCases := []struct {
		name   string
		script string
	}{
		{
			name: "reverse_false_unidirectional",
			script: `
edge = io.udp_server("edge", listen = "127.0.0.1:0")
up   = io.udp_client("up", remote = "127.0.0.1:9001", bidirectional = False)
chain("fwd", input = edge, output = up, reverse = False)
`,
		},
		{
			name: "reverse_empty_list",
			script: `
edge = io.udp_server("edge", listen = "127.0.0.1:0")
up   = io.udp_client("up", remote = "127.0.0.1:9001", bidirectional = True)
chain("fwd", input = edge, output = up, reverse = [])
`,
		},
		{
			name: "reverse_broadcast_fanout_skips_tap",
			script: `
edge = io.udp_server("edge", listen = "127.0.0.1:0")
up   = io.udp_client("up", remote = "127.0.0.1:9001", bidirectional = True)
tap  = io.pcap("tap", path = "/tmp/tap.pcap")
fwd  = fanout("fwd_tap", branches = [up, tap])
chain("proxy", input = edge, output = fwd, reverse = True)
`,
		},
		{
			name: "reverse_dict_custom",
			script: `
edge = io.udp_server("edge", listen = "127.0.0.1:0")
up   = io.udp_client("up", remote = "127.0.0.1:9001", bidirectional = True)
tap  = io.pcap("tap", path = "/tmp/tap.pcap")
flt  = transform.filter("rf", rules = [])
out  = fanout("rev_tap", branches = [edge.reply, tap])
chain("proxy", input = edge, output = up, reverse = {
    "name": "custom_rev",
    "transforms": [flt],
    "output": out,
    "fan_in": True,
    "buffer_size": 64,
    "track_flows": False,
})
`,
		},
		{
			name: "reverse_subchain_output",
			script: `
edge = io.udp_server("edge", listen = "127.0.0.1:0")
up   = io.udp_client("up", remote = "127.0.0.1:9001", bidirectional = True)
sub  = chain("sub", output = up)
chain("proxy", input = edge, output = sub, reverse = True)
`,
		},
		{
			name: "disabled_chain_skips_reverse_inference",
			script: `
edge  = io.udp_server("edge", listen = "127.0.0.1:0")
edge2 = io.udp_server("edge2", listen = "127.0.0.1:0")
up    = io.udp_client("up", remote = "127.0.0.1:9001", bidirectional = False)
chain("disabled", input = edge, output = up, enabled = False, reverse = True)
chain("active", input = edge2, output = up)
`,
		},
	}
	for _, tc := range validCases {
		t.Run(tc.name, func(t *testing.T) {
			if err := config.Validate(tc.name+".star", tc.script, config.LoadConfig{}); err != nil {
				t.Fatalf("Validate(%s): %v", tc.name, err)
			}
		})
	}

	// Error cases.
	invalidCases := []struct {
		name   string
		script string
	}{
		{
			name: "non_bidirectional_output",
			script: `
edge = io.udp_server("edge", listen = "127.0.0.1:0")
up   = io.udp_client("up", remote = "127.0.0.1:9001", bidirectional = False)
chain("p", input = edge, output = up, reverse = True)
`,
		},
		{
			name: "missing_output",
			script: `
edge = io.udp_server("edge", listen = "127.0.0.1:0")
chain("p", input = edge, reverse = True)
`,
		},
		{
			name: "missing_input",
			script: `
up = io.udp_client("up", remote = "127.0.0.1:9001", bidirectional = True)
chain("p", output = up, reverse = True)
`,
		},
		{
			name: "multi_input_ambiguous_output",
			script: `
e1 = io.udp_server("e1", listen = "127.0.0.1:0")
e2 = io.udp_server("e2", listen = "127.0.0.1:0")
up = io.udp_client("up", remote = "127.0.0.1:9001", bidirectional = True)
chain("p", input = [e1, e2], output = up, reverse = True)
`,
		},
		{
			name: "input_without_reply_port",
			script: `
src = io.afpacket("src")
up  = io.udp_client("up", remote = "127.0.0.1:9001", bidirectional = True)
chain("p", input = src, output = up, reverse = True)
`,
		},
		{
			name: "unknown_dict_key",
			script: `
edge = io.udp_server("edge", listen = "127.0.0.1:0")
up   = io.udp_client("up", remote = "127.0.0.1:9001", bidirectional = True)
chain("p", input = edge, output = up, reverse = {"bogus": 1})
`,
		},
		{
			name: "unknown_dict_key_none",
			script: `
edge = io.udp_server("edge", listen = "127.0.0.1:0")
up   = io.udp_client("up", remote = "127.0.0.1:9001", bidirectional = True)
chain("p", input = edge, output = up, reverse = {"bogus": None})
`,
		},
		{
			name: "invalid_reverse_type",
			script: `
edge = io.udp_server("edge", listen = "127.0.0.1:0")
up   = io.udp_client("up", remote = "127.0.0.1:9001", bidirectional = True)
chain("p", input = edge, output = up, reverse = 123)
`,
		},
		{
			name: "duplicate_reverse_name",
			script: `
edge = io.udp_server("edge", listen = "127.0.0.1:0")
up   = io.udp_client("up", remote = "127.0.0.1:9001", bidirectional = True)
chain("p", input = edge, output = up, reverse = {"name": "p"})
`,
		},
		{
			name: "empty_explicit_reverse_input",
			script: `
edge = io.udp_server("edge", listen = "127.0.0.1:0")
up   = io.udp_client("up", remote = "127.0.0.1:9001", bidirectional = True)
chain("p", input = edge, output = up, reverse = {"input": []})
`,
		},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			if err := config.Validate(tc.name+".star", tc.script, config.LoadConfig{}); err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
		})
	}
}

func TestLoadPCAPLinkTypeNull(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct {
		name string
		expr string
	}{
		{"numeric_zero", "0"},
		{"string_null", `"null"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			outPath := filepath.Join(dir, tc.name+".pcap")
			script := fmt.Sprintf(`
srv = io.udp_server("edge", listen = "127.0.0.1:0")
out = io.pcap("cap", path = %q, link_type = %s)
chain("c", input = srv, output = out)
`, outPath, tc.expr)
			res, err := config.Load(tc.name+".star", script, config.LoadConfig{})
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			defer func() { _ = res.Close() }()

			w := res.IO["cap"].(*pcap.Writer)
			if w.LinkType() != pcap.LinkTypeNull {
				t.Fatalf("LinkType() = %d; want %d", w.LinkType(), pcap.LinkTypeNull)
			}
		})
	}
}

func TestFlowsCallsMerge(t *testing.T) {
	script := `
flows(
    max_flows = 1,
    on_create = """
def on_create(ev):
    ev.set_meta("tier", "gold")
    return ALLOW
""",
)
flows(udp_timeout = "50ms")

srv = io.udp_server("edge", listen = "127.0.0.1:0")
chain("c", input = srv)
`
	res, err := config.Load("flows_merge.star", script, config.LoadConfig{})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	defer func() { _ = res.Close() }()

	if res.Flows == nil {
		t.Fatal("expected non-nil flow table")
	}

	ctx := context.Background()
	f1, _, allowed, err := res.Flows.Track(ctx, flow.Tuple{
		Proto: proto.UDP,
		Src:   netip.MustParseAddrPort("10.0.0.1:1001"),
		Dst:   netip.MustParseAddrPort("10.0.0.2:53"),
	}, 10, nil)
	if err != nil || !allowed || f1 == nil {
		t.Fatalf("Track f1 = (%v, %v, %v)", f1, allowed, err)
	}
	// First flows(...) call's on_create hook must be preserved.
	if v, ok := f1.GetMeta("tier"); !ok || v != "gold" {
		t.Fatalf("GetMeta(tier) = (%v, %v); want (gold, true)", v, ok)
	}
	// First flows(...) call's max_flows = 1 must be preserved.
	if _, _, _, err := res.Flows.Track(ctx, flow.Tuple{
		Proto: proto.UDP,
		Src:   netip.MustParseAddrPort("10.0.0.1:1002"),
		Dst:   netip.MustParseAddrPort("10.0.0.2:53"),
	}, 10, nil); err == nil {
		t.Fatal("expected max_flows = 1 from first flows() call to be preserved")
	}
	// Second flows(...) call's udp_timeout = 50ms must take effect.
	if reaped := res.Flows.ReapExpired(ctx, time.Now().Add(100*time.Millisecond)); reaped != 1 {
		t.Fatalf("ReapExpired(+100ms) = %d; want 1 (udp_timeout=50ms)", reaped)
	}

	// flows(enabled = False) still disables flow tracking even after earlier calls.
	disabledScript := `
flows(max_flows = 10)
flows(enabled = False)
srv = io.udp_server("edge", listen = "127.0.0.1:0")
chain("c", input = srv)
`
	res2, err := config.Load("flows_disable.star", disabledScript, config.LoadConfig{})
	if err != nil {
		t.Fatalf("Load disabled: %v", err)
	}
	defer func() { _ = res2.Close() }()
	if res2.Flows != nil {
		t.Fatal("expected nil flow table after flows(enabled = False)")
	}
}

func TestStrictOptionalBoolUnpackingAndPreValidatedTransformNames(t *testing.T) {
	cases := []struct {
		name    string
		script  string
		wantErr string
	}{
		{
			name: "flows_enabled_string_rejected",
			script: `
flows(enabled = "false")
srv = io.udp_server("edge", listen = "127.0.0.1:0")
chain("c", input = srv)
`,
			wantErr: "must be a bool",
		},
		{
			name: "udp_client_bidirectional_string_rejected",
			script: `
up = io.udp_client("up", remote = "127.0.0.1:9001", bidirectional = "false")
`,
			wantErr: "must be a bool",
		},
		{
			name: "filter_trace_string_rejected",
			script: `
f = transform.filter("f", trace = "false")
`,
			wantErr: "must be a bool",
		},
		{
			name: "inspect_tag_flow_string_rejected",
			script: `
i = transform.inspect("i", tag_flow = "false")
`,
			wantErr: "must be a bool",
		},
		{
			name: "duplicate_transform_rejected_before_compile",
			script: `
t1 = transform.echo("dup")
t2 = transform.starlark("dup", code = "this is not valid python %%%")
`,
			wantErr: `transform "dup" is already defined`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := config.Validate(tc.name+".star", tc.script, config.LoadConfig{})
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %q; want substring %q", err.Error(), tc.wantErr)
			}
		})
	}

	// flows(enabled = None) keeps default enabled = True.
	noneScript := `
flows(enabled = None)
srv = io.udp_server("edge", listen = "127.0.0.1:0")
chain("c", input = srv)
`
	res, err := config.Load("flows_none.star", noneScript, config.LoadConfig{})
	if err != nil {
		t.Fatalf("Load(flows_none): %v", err)
	}
	defer func() { _ = res.Close() }()
	if res.Flows == nil {
		t.Fatal("expected flows(enabled = None) to preserve default enabled = True")
	}
}

func TestSharedCompileStepBudgetAndClonedFilterRules(t *testing.T) {
	// A loop compiling sub-scripts must share the parent MaxSteps budget.
	budgetScript := `
for i in range(50):
    transform.starlark("tx_" + str(i), code = "x = sum(range(200))\ndef transform(pkt): return CONTINUE")
srv = io.udp_server("edge", listen = "127.0.0.1:0")
chain("c", input = srv)
`
	if err := config.Validate("budget.star", budgetScript, config.LoadConfig{MaxSteps: 2000}); err == nil {
		t.Fatal("expected shared compile step budget to reject step multiplication")
	}

	// Reusing one Starlark rule(...) across two filters must not share counters.
	reuseScript := `
shared = rule(name = "match_hi", payload = "hi", action = "accept")
f1 = transform.filter("f1", rules = [shared])
f2 = transform.filter("f2", rules = [shared])
srv = io.udp_server("edge", listen = "127.0.0.1:0")
chain("c", input = srv, transforms = [f1, f2])
`
	res, err := config.Load("reuse.star", reuseScript, config.LoadConfig{})
	if err != nil {
		t.Fatalf("Load reuse: %v", err)
	}
	defer func() { _ = res.Close() }()

	// Graph escaping handles Mermaid HTML/CR chars and DOT quotes/newlines.
	graphScript := `
srv = io.udp_server("a<b&c", listen = "127.0.0.1:0")
chain("c1", input = srv)
`
	mmd, err := config.RenderGraph("g.star", graphScript, config.LoadConfig{}, "mermaid")
	if err != nil {
		t.Fatalf("RenderGraph mermaid: %v", err)
	}
	if !strings.Contains(mmd, "a&lt;b&amp;c") {
		t.Fatalf("expected Mermaid HTML escaping, got:\n%s", mmd)
	}
}

func TestBufferSizeUpperBoundRejected(t *testing.T) {
	cases := []struct {
		name   string
		script string
	}{
		{
			name:   "engine default_buffer_size",
			script: `engine(default_buffer_size = 1000000000)`,
		},
		{
			name: "fanout buffer_size",
			script: `
s = io.udp_server("s", listen = "127.0.0.1:0")
c = io.udp_client("c", remote = "127.0.0.1:9")
f = fanout("f", branches = [c], buffer_size = 1000000000)
chain("ch", input = s, output = f)
`,
		},
		{
			name: "chain buffer_size",
			script: `
s = io.udp_server("s", listen = "127.0.0.1:0")
chain("ch", input = s, fan_in = True, buffer_size = 1000000000)
`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := config.Validate("buf.star", tc.script, config.LoadConfig{}); err == nil {
				t.Fatalf("expected Validate to reject oversized buffer_size for %s", tc.name)
			}
		})
	}
}
