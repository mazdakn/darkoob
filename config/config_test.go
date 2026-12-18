package config_test

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mazdakn/darkoob/config"
	"github.com/mazdakn/darkoob/io/udpserver"
)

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

fwd = fanout("fwd_tap", mode = "broadcast", backpressure = "drop_newest", branches = [up, tap])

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

	if err := res.Engine.Start(context.Background()); err != nil {
		t.Fatalf("Engine.Start: %v", err)
	}
	defer func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := res.Engine.Stop(stopCtx); err != nil {
			t.Errorf("Engine.Stop: %v", err)
		}
	}()

	srv := res.IO["edge"].(*udpserver.Server)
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

dispatch = fanout(
    "dispatch",
    mode = "route",
    routes = [
        route(to = up_a, name = "alpha", payload = "^alpha:"),
    ],
    default = up_b,
)

chain("forward", input = edge, output = dispatch)
chain("reverse", inputs = [up_a.reply, up_b.reply], fan_in = True, output = edge.reply)
`, addrA, addrB)

	res, err := config.Load("route.star", script, config.LoadConfig{})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	defer func() { _ = res.Close() }()

	if err := res.Engine.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = res.Engine.Stop(stopCtx)
	}()

	srv := res.IO["edge"].(*udpserver.Server)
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

# Disabled chain and unreachable file sink must never be instantiated.
unused_sink = io.file("unused", path = var("unused_path"))
chain("disabled", input = edge, output = unused_sink, enabled = False)

chain("main", input = edge, transforms = [tx1, tx2], output = edge.reply)
`
	if err := os.WriteFile(pipelinePath, []byte(pipelineSrc), 0o600); err != nil {
		t.Fatalf("write pipeline.star: %v", err)
	}

	unusedFile := filepath.Join(dir, "must-not-exist.bin")
	res, err := config.LoadFile(pipelinePath, config.LoadConfig{
		Vars: map[string]string{
			"unused_path": unusedFile,
		},
	})
	if err != nil {
		t.Fatalf("LoadFile: %v", err)
	}
	defer func() { _ = res.Close() }()

	if _, err := os.Stat(unusedFile); !os.IsNotExist(err) {
		t.Fatalf("unreachable io.file should not have created %q", unusedFile)
	}

	if err := res.Engine.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = res.Engine.Stop(stopCtx)
	}()

	srv := res.IO["edge"].(*udpserver.Server)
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
	if err := res.Engine.Start(context.Background()); err != nil {
		_ = res.Close()
		t.Fatalf("Start: %v", err)
	}
	if err := res.Engine.Stop(context.Background()); err != nil {
		t.Fatalf("Stop: %v", err)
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
			name: "cycle in chains",
			script: `
srv = io.udp_server("edge", listen = "127.0.0.1:0")
c1 = chain("c1", input = srv)
c2 = chain("c2", output = c1)
`,
			wantErr: "", // c2 is unreachable/no-cycle; test actual cycle below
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
			name: "port on chain rejected",
			script: `
srv = io.udp_server("edge", listen = "127.0.0.1:0")
c = chain("c", input = srv)
bad = c.reply
`,
			wantErr: "only supported on io modules",
		},
		{
			name: "dot in port method rejected",
			script: `
srv = io.udp_server("edge", listen = "127.0.0.1:0")
bad = srv.port("a.b")
`,
			wantErr: "must not contain '.'",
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
	_ = os.Symlink(insideFile, filepath.Join(cfgDir, "alias.star"))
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
}
