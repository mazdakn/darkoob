package flow_test

import (
	"context"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/mazdakn/darkoob/config"
	darkoobstarlark "github.com/mazdakn/darkoob/config/starlark"
	"github.com/mazdakn/darkoob/io/udpserver"
)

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
flows(
    max_flows = 1024,
    udp_timeout = "30s",
    on_create = """
def on_create(ev):
    if ev.payload == "DENY":
        return DENY
    ev.set_meta("tier", "gold")
    return ALLOW
""",
)

edge = io.udp_server("edge", listen = "127.0.0.1:0")
up   = io.udp_client("up", remote = %q, bidirectional = True)

fwd_tx = transform.starlark("fwd_tx", code = """
def transform(pkt):
    if pkt.flow:
        tier = pkt.flow.get_meta("tier", "none")
        pkt.flow.set_meta("req_label", tier + "-" + pkt.flow.direction)
    return CONTINUE
""")
rev_fw = transform.filter(
    "rev_fw",
    default_action = "drop",
    rules = [
        rule(name = "allow-est-rev", state = "established", direction = "reverse", action = "accept"),
    ],
)
rev_tx = transform.starlark("rev_tx", code = """
def transform(pkt):
    if pkt.flow:
        label = pkt.flow.get_meta("req_label", "missing")
        pkt.payload = label + ":" + pkt.flow.state + ":" + pkt.payload
    return CONTINUE
""")

chain("forward", input = edge, transforms = [fwd_tx], output = up)
chain("reverse", input = up.reply, transforms = [rev_fw, rev_tx], output = edge.reply)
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
