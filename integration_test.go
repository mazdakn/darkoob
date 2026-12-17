package darkoob_test

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/mazdakn/darkoob/config"
	darkoobstarlark "github.com/mazdakn/darkoob/config/starlark"
	"github.com/mazdakn/darkoob/engine"
	"github.com/mazdakn/darkoob/io/pcap"
	"github.com/mazdakn/darkoob/io/udpclient"
	"github.com/mazdakn/darkoob/io/udpserver"
	"github.com/mazdakn/darkoob/net/packet"
	"github.com/mazdakn/darkoob/net/proto"
	"github.com/mazdakn/darkoob/transform/echo"
	"github.com/mazdakn/darkoob/transform/filter"
)

func TestEndToEndUnidirectionalUDPPipeline(t *testing.T) {
	// Target UDP receiver.
	sink, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP sink: %v", err)
	}
	defer func() { _ = sink.Close() }()

	// Build darkoob pipeline: udpserver -> filter -> udpclient.
	srv, err := udpserver.New(udpserver.WithListenAddr("127.0.0.1:0"))
	if err != nil {
		t.Fatalf("udpserver.New: %v", err)
	}
	cli, err := udpclient.New(udpclient.WithRemoteAddr(sink.LocalAddr().String()))
	if err != nil {
		t.Fatalf("udpclient.New: %v", err)
	}

	pktFilter, err := filter.New(
		filter.WithFilterName("ingress-filter"),
		filter.WithDefaultAction(filter.Accept),
	)
	if err != nil {
		t.Fatalf("filter.New: %v", err)
	}
	dropRule, err := filter.NewRule(
		filter.WithName("drop-secret"),
		filter.WithProto(proto.UDP),
		filter.WithPayload("BLOCK"),
		filter.WithAction(filter.Drop),
	)
	if err != nil {
		t.Fatalf("NewRule: %v", err)
	}
	if err := pktFilter.AddRule(dropRule); err != nil {
		t.Fatalf("AddRule: %v", err)
	}

	fwdChain, err := engine.NewChain("forward",
		engine.WithTransformers(pktFilter),
		engine.WithOutput(cli),
	)
	if err != nil {
		t.Fatalf("NewChain: %v", err)
	}

	eng := engine.New()
	if err := eng.AddChain(fwdChain); err != nil {
		t.Fatalf("AddChain: %v", err)
	}
	if err := eng.Bind(srv, "forward"); err != nil {
		t.Fatalf("Bind: %v", err)
	}

	if err := eng.Start(context.Background()); err != nil {
		t.Fatalf("Engine.Start: %v", err)
	}
	defer func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := eng.Stop(stopCtx); err != nil {
			t.Errorf("Engine.Stop: %v", err)
		}
	}()

	sender, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP sender: %v", err)
	}
	defer func() { _ = sender.Close() }()

	// Send one blocked datagram and two allowed datagrams.
	for _, msg := range []string{"BLOCK-this", "hello-1", "hello-2"} {
		if _, err := sender.WriteToUDPAddrPort([]byte(msg), srv.Addr()); err != nil {
			t.Fatalf("sender write %q: %v", msg, err)
		}
	}

	buf := make([]byte, 256)
	var received []string
	for range 2 {
		_ = sink.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _, err := sink.ReadFromUDPAddrPort(buf)
		if err != nil {
			t.Fatalf("sink read: %v", err)
		}
		received = append(received, string(buf[:n]))
	}

	if received[0] != "hello-1" || received[1] != "hello-2" {
		t.Fatalf("received = %v; want [hello-1 hello-2]", received)
	}

	// Stop the engine before asserting final counters so the chain worker has
	// finished updating PacketsOut after writing the final UDP datagram.
	stopCtx, cancelStop := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancelStop()
	if err := eng.Stop(stopCtx); err != nil {
		t.Fatalf("Engine.Stop: %v", err)
	}

	if dropRule.PacketCount() != 1 {
		t.Errorf("dropRule.PacketCount() = %d; want 1", dropRule.PacketCount())
	}
	stats := eng.Stats().Chains["forward"]
	if stats.PacketsIn != 3 || stats.PacketsOut != 2 || stats.PacketsDropped != 1 {
		t.Errorf("unexpected forward chain stats: %+v", stats)
	}
}

func TestEndToEndBidirectionalUDPProxy(t *testing.T) {
	// Upstream echo server.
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
			_, _ = upstream.WriteToUDPAddrPort(append([]byte("ack:"), buf[:n]...), from)
		}
	}()

	srv, err := udpserver.New(udpserver.WithListenAddr("127.0.0.1:0"))
	if err != nil {
		t.Fatalf("udpserver.New: %v", err)
	}
	cli, err := udpclient.New(
		udpclient.WithRemoteAddr(upstream.LocalAddr().String()),
		udpclient.WithBidirectional(true),
		udpclient.WithSessionTimeout(5*time.Second),
	)
	if err != nil {
		t.Fatalf("udpclient.New: %v", err)
	}

	fwdFilter, _ := filter.New()
	dropFwd, _ := filter.NewRule(filter.WithPayload("DROP_REQ"), filter.WithAction(filter.Drop))
	_ = fwdFilter.AddRule(dropFwd)

	revFilter, _ := filter.New()
	dropRev, _ := filter.NewRule(filter.WithPayload("DROP_RESP"), filter.WithAction(filter.Drop))
	_ = revFilter.AddRule(dropRev)

	fwdChain, _ := engine.NewChain("forward",
		engine.WithTransformers(fwdFilter),
		engine.WithOutput(cli),
	)
	revChain, _ := engine.NewChain("reverse",
		engine.WithTransformers(revFilter),
		engine.WithOutput(srv.ReplyOutput()),
	)

	eng := engine.New()
	_ = eng.AddChain(fwdChain)
	_ = eng.AddChain(revChain)
	_ = eng.Bind(srv, "forward")
	_ = eng.Bind(cli.ReplyInput(), "reverse")

	if err := eng.Start(context.Background()); err != nil {
		t.Fatalf("Engine.Start: %v", err)
	}
	defer func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := eng.Stop(stopCtx); err != nil {
			t.Errorf("Engine.Stop: %v", err)
		}
	}()

	// Exercise two independent clients concurrently.
	var wg sync.WaitGroup
	for _, msg := range []string{"client-a", "client-b"} {
		payload := msg
		wg.Go(func() {
			c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Errorf("ListenUDP client: %v", err)
				return
			}
			defer func() { _ = c.Close() }()

			if _, err := c.WriteToUDPAddrPort([]byte(payload), srv.Addr()); err != nil {
				t.Errorf("write %q: %v", payload, err)
				return
			}
			_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
			buf := make([]byte, 256)
			n, _, err := c.ReadFromUDPAddrPort(buf)
			if err != nil {
				t.Errorf("read reply for %q: %v", payload, err)
				return
			}
			want := "ack:" + payload
			if string(buf[:n]) != want {
				t.Errorf("reply = %q; want %q", buf[:n], want)
			}
		})
	}
	wg.Wait()

	// Verify both forward and reverse filter drop rules work.
	probe, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP probe: %v", err)
	}
	defer func() { _ = probe.Close() }()

	_, _ = probe.WriteToUDPAddrPort([]byte("DROP_REQ"), srv.Addr())
	_, _ = probe.WriteToUDPAddrPort([]byte("DROP_RESP"), srv.Addr())
	_, _ = probe.WriteToUDPAddrPort([]byte("final"), srv.Addr())

	_ = probe.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 256)
	n, _, err := probe.ReadFromUDPAddrPort(buf)
	if err != nil {
		t.Fatalf("probe read: %v", err)
	}
	if string(buf[:n]) != "ack:final" {
		t.Fatalf("probe reply = %q; want ack:final", buf[:n])
	}
	if dropFwd.PacketCount() != 1 || dropRev.PacketCount() != 1 {
		t.Errorf("filter drops fwd=%d rev=%d; want 1, 1", dropFwd.PacketCount(), dropRev.PacketCount())
	}
}

func TestEndToEndUDPFanOut(t *testing.T) {
	sink, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP sink: %v", err)
	}
	defer func() { _ = sink.Close() }()

	srv, err := udpserver.New(udpserver.WithListenAddr("127.0.0.1:0"))
	if err != nil {
		t.Fatalf("udpserver.New: %v", err)
	}
	cli, err := udpclient.New(udpclient.WithRemoteAddr(sink.LocalAddr().String()))
	if err != nil {
		t.Fatalf("udpclient.New: %v", err)
	}

	tapCh := make(chan string, 4)
	tapOut := &chanOutput{name: "tap", ch: tapCh}

	fo, err := engine.NewFanOut("udp-tee", engine.WithBranches(cli, tapOut))
	if err != nil {
		t.Fatalf("NewFanOut: %v", err)
	}
	ch, err := engine.NewChain("ingress", engine.WithOutput(fo))
	if err != nil {
		t.Fatalf("NewChain: %v", err)
	}

	eng := engine.New()
	_ = eng.AddChain(ch)
	_ = eng.Bind(srv, "ingress")

	if err := eng.Start(context.Background()); err != nil {
		t.Fatalf("Engine.Start: %v", err)
	}
	defer func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := eng.Stop(stopCtx); err != nil {
			t.Errorf("Engine.Stop: %v", err)
		}
	}()

	sender, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP sender: %v", err)
	}
	defer func() { _ = sender.Close() }()

	if _, err := sender.WriteToUDPAddrPort([]byte("fanout-msg"), srv.Addr()); err != nil {
		t.Fatalf("sender write: %v", err)
	}

	_ = sink.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 64)
	n, _, err := sink.ReadFromUDPAddrPort(buf)
	if err != nil {
		t.Fatalf("sink read: %v", err)
	}
	if string(buf[:n]) != "fanout-msg" {
		t.Errorf("udp sink got %q; want fanout-msg", buf[:n])
	}

	select {
	case got := <-tapCh:
		if got != "fanout-msg" {
			t.Errorf("tap got %q; want fanout-msg", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for tap branch")
	}
}

func TestEndToEndUDPEcho(t *testing.T) {
	srv, err := udpserver.New(udpserver.WithListenAddr("127.0.0.1:0"))
	if err != nil {
		t.Fatalf("udpserver.New: %v", err)
	}

	echoTx, err := echo.New()
	if err != nil {
		t.Fatalf("echo.New: %v", err)
	}

	ch, err := engine.NewChain("echo",
		engine.WithTransformers(echoTx),
		engine.WithOutput(srv.ReplyOutput()),
	)
	if err != nil {
		t.Fatalf("NewChain: %v", err)
	}

	eng := engine.New()
	if err := eng.AddChain(ch); err != nil {
		t.Fatalf("AddChain: %v", err)
	}
	if err := eng.Bind(srv, "echo"); err != nil {
		t.Fatalf("Bind: %v", err)
	}

	if err := eng.Start(context.Background()); err != nil {
		t.Fatalf("Engine.Start: %v", err)
	}
	defer func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := eng.Stop(stopCtx); err != nil {
			t.Errorf("Engine.Stop: %v", err)
		}
	}()

	client, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP client: %v", err)
	}
	defer func() { _ = client.Close() }()

	if _, err := client.WriteToUDPAddrPort([]byte("hello-echo"), srv.Addr()); err != nil {
		t.Fatalf("write: %v", err)
	}

	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 64)
	n, _, err := client.ReadFromUDPAddrPort(buf)
	if err != nil {
		t.Fatalf("read echo reply: %v", err)
	}
	if string(buf[:n]) != "hello-echo" {
		t.Fatalf("echo reply = %q; want hello-echo", buf[:n])
	}

	stopCtx, cancelStop := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancelStop()
	if err := eng.Stop(stopCtx); err != nil {
		t.Fatalf("Engine.Stop: %v", err)
	}

	stats := eng.Stats().Chains["echo"]
	if stats.PacketsIn != 1 || stats.PacketsOut != 1 {
		t.Errorf("unexpected echo stats: %+v", stats)
	}
}

func TestEndToEndUDPProxyWithPCAPTap(t *testing.T) {
	sink, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP sink: %v", err)
	}
	defer func() { _ = sink.Close() }()

	srv, err := udpserver.New(udpserver.WithListenAddr("127.0.0.1:0"))
	if err != nil {
		t.Fatalf("udpserver.New: %v", err)
	}
	cli, err := udpclient.New(udpclient.WithRemoteAddr(sink.LocalAddr().String()))
	if err != nil {
		t.Fatalf("udpclient.New: %v", err)
	}

	pcapPath := filepath.Join(t.TempDir(), "tap.pcap")
	pcapOut, err := pcap.New(pcap.WithPath(pcapPath), pcap.WithSync(true))
	if err != nil {
		t.Fatalf("pcap.New: %v", err)
	}

	fo, err := engine.NewFanOut("tap-fanout", engine.WithBranches(cli, pcapOut))
	if err != nil {
		t.Fatalf("NewFanOut: %v", err)
	}
	fwd, err := engine.NewChain("forward", engine.WithOutput(fo))
	if err != nil {
		t.Fatalf("NewChain: %v", err)
	}

	eng := engine.New()
	if err := eng.AddChain(fwd); err != nil {
		t.Fatalf("AddChain: %v", err)
	}
	if err := eng.Bind(srv, "forward"); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	if err := eng.Start(context.Background()); err != nil {
		t.Fatalf("Engine.Start: %v", err)
	}

	sender, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP sender: %v", err)
	}
	defer func() { _ = sender.Close() }()

	if _, err := sender.WriteToUDPAddrPort([]byte("tap-payload"), srv.Addr()); err != nil {
		t.Fatalf("sender write: %v", err)
	}

	_ = sink.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 64)
	n, _, err := sink.ReadFromUDPAddrPort(buf)
	if err != nil {
		t.Fatalf("sink read: %v", err)
	}
	if string(buf[:n]) != "tap-payload" {
		t.Fatalf("sink got %q; want tap-payload", buf[:n])
	}

	stopCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := eng.Stop(stopCtx); err != nil {
		t.Fatalf("Engine.Stop: %v", err)
	}

	data, err := os.ReadFile(pcapPath)
	if err != nil {
		t.Fatalf("ReadFile pcap: %v", err)
	}
	// 24-byte global header + 16-byte record header + 20-byte IPv4 + 8-byte UDP + 11-byte payload = 79 bytes.
	if len(data) != 24+16+20+8+len("tap-payload") {
		t.Fatalf("pcap file size = %d; want %d", len(data), 24+16+20+8+len("tap-payload"))
	}
}

type chanOutput struct {
	name string
	ch   chan<- string
}

func (c *chanOutput) Name() string { return c.name }
func (c *chanOutput) Write(_ context.Context, pkt *packet.Packet) error {
	c.ch <- string(pkt.Payload)
	return nil
}

func TestEndToEndStarlarkBidirectionalFlowPipeline(t *testing.T) {
	// Upstream echo server.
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

	script := fmt.Sprintf(`
admit = hook.starlark("admit", code = """
def hook(ctx):
    if ctx.payload == "DENY":
        return DENY
    ctx.set_meta("tier", "gold")
    return ALLOW
""")

tag_fwd = hook.starlark("tag_fwd", code = """
def hook(ctx):
    if ctx.flow:
        tier = ctx.flow.get_meta("tier", "none")
        ctx.flow.set_meta("req_label", tier + "-" + ctx.flow.direction)
    return ALLOW
""")

tag_rev = hook.starlark("tag_rev", code = """
def hook(ctx):
    if ctx.flow:
        label = ctx.flow.get_meta("req_label", "missing")
        ctx.payload = label + ":" + ctx.flow.state + ":" + ctx.payload
    return ALLOW
""")

flows(
    max_flows = 1024,
    udp_timeout = "30s",
    hooks = {"flow_create": [admit]},
)

edge = io.udp_server("edge", listen = "127.0.0.1:0")
up   = io.udp_client("up", remote = %q, bidirectional = True)

fwd_pt = transform.passthrough("fwd_pt", hooks = {"packet": [tag_fwd]})
rev_fw = transform.filter(
    "rev_fw",
    default_action = "drop",
    rules = [
        rule(name = "allow-est-rev", state = "established", direction = "reverse", action = "accept"),
    ],
)
rev_pt = transform.passthrough("rev_pt", hooks = {"packet": [tag_rev]})

chain("forward", input = edge, transforms = [fwd_pt], output = up)
chain("reverse", input = up.reply, transforms = [rev_fw, rev_pt], output = edge.reply)
`, upstream.LocalAddr().String())

	spec, err := darkoobstarlark.Load("flow_proxy.star", script)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	res, err := config.Build(spec)
	if err != nil {
		t.Fatalf("config.Build: %v", err)
	}
	defer func() { _ = res.Close() }()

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

	// Denied client sends "DENY" -> rejected at flow_create before reaching upstream.
	deniedClient, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP deniedClient: %v", err)
	}
	defer func() { _ = deniedClient.Close() }()
	if _, err := deniedClient.WriteToUDPAddrPort([]byte("DENY"), srv.Addr()); err != nil {
		t.Fatalf("deniedClient write: %v", err)
	}

	// Allowed client sends "hello" -> forward flow_create sets tier=gold,
	// fwd_pt sets req_label=gold-forward on shared flow, udp_client binds reply tuple,
	// reverse reply resolves to same flow (established, reverse), passes stateful rev_fw,
	// and rev_pt prepends "gold-forward:established:" to "up:hello".
	client, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP client: %v", err)
	}
	defer func() { _ = client.Close() }()
	if _, err := client.WriteToUDPAddrPort([]byte("hello"), srv.Addr()); err != nil {
		t.Fatalf("client write: %v", err)
	}

	buf := make([]byte, 256)
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := client.ReadFromUDPAddrPort(buf)
	if err != nil {
		t.Fatalf("client read: %v", err)
	}
	want := "gold-forward:established:up:hello"
	if got := string(buf[:n]); got != want {
		t.Fatalf("reply = %q; want %q", got, want)
	}

	stopCtx, cancelStop := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancelStop()
	if err := res.Engine.Stop(stopCtx); err != nil {
		t.Fatalf("Engine.Stop: %v", err)
	}

	stats := res.Engine.Stats()
	if stats.Flows == nil || stats.Flows.Created != 1 || stats.Flows.Denied != 1 || stats.Flows.Expired != 1 {
		t.Fatalf("unexpected flow stats: %+v", stats.Flows)
	}
}

func TestEndToEndStarlarkUDPToFileSink(t *testing.T) {
	outPath := filepath.Join(t.TempDir(), "payloads.bin")

	script := `
srv = io.udp_server("edge", listen = "127.0.0.1:0")
flt = transform.filter(
    "ingress",
    default_action = "accept",
    rules = [
        rule(name = "drop-noise", payload = "NOISE", action = "drop"),
    ],
)
sink = io.file("sink", path = var("out"), delimiter = "\n", sync = True)

chain("cat", input = srv, transforms = [flt], output = sink)
`
	spec, err := darkoobstarlark.Load("cat.star", script, darkoobstarlark.WithVars(map[string]string{
		"out": outPath,
	}))
	if err != nil {
		t.Fatalf("starlark.Load: %v", err)
	}
	res, err := config.Build(spec)
	if err != nil {
		t.Fatalf("config.Build: %v", err)
	}
	defer func() { _ = res.Close() }()

	if err := res.Engine.Start(context.Background()); err != nil {
		t.Fatalf("Engine.Start: %v", err)
	}

	srv := res.IO["edge"].(*udpserver.Server)
	sender, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP sender: %v", err)
	}
	defer func() { _ = sender.Close() }()

	for _, msg := range []string{"alpha", "NOISE-skip", "beta"} {
		if _, err := sender.WriteToUDPAddrPort([]byte(msg), srv.Addr()); err != nil {
			t.Fatalf("sender write %q: %v", msg, err)
		}
	}

	want := "alpha\nbeta\n"
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		data, _ := os.ReadFile(outPath)
		if string(data) == want {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	stopCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := res.Engine.Stop(stopCtx); err != nil {
		t.Fatalf("Engine.Stop: %v", err)
	}

	got, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if string(got) != want {
		t.Fatalf("file sink contents = %q; want %q", string(got), want)
	}
}
