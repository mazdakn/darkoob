package udpserver_test

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mazdakn/darkoob/hook"
	starlarkhook "github.com/mazdakn/darkoob/hook/starlark"
	"github.com/mazdakn/darkoob/io/udpserver"
	"github.com/mazdakn/darkoob/net/packet"
	"github.com/mazdakn/darkoob/net/proto"
)

type funcHook struct {
	name string
	fn   func(context.Context, *hook.Context) (hook.Action, error)
}

func (f *funcHook) Name() string { return f.name }
func (f *funcHook) Run(ctx context.Context, hctx *hook.Context) (hook.Action, error) {
	if f.fn == nil {
		return hook.Allow, nil
	}
	return f.fn(ctx, hctx)
}

func newTestHook(name string, fn func(context.Context, *hook.Context) (hook.Action, error)) hook.Hook {
	return &funcHook{name: name, fn: fn}
}

func TestServerReceiveAndReply(t *testing.T) {
	srv, err := udpserver.New(
		udpserver.WithName("test-udp"),
		udpserver.WithListenAddr("127.0.0.1:0"),
	)
	if err != nil {
		t.Fatalf("udpserver.New: %v", err)
	}
	defer func() { _ = srv.Close() }()

	if srv.Name() != "test-udp" {
		t.Fatalf("Name() = %q; want test-udp", srv.Name())
	}
	if !srv.Addr().IsValid() || srv.Addr().Port() == 0 {
		t.Fatalf("invalid bound addr: %v", srv.Addr())
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	gotCh := make(chan *packet.Packet, 1)
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Run(ctx, func(_ context.Context, pkt *packet.Packet) error {
			gotCh <- pkt
			return nil
		})
	}()

	clientConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP client: %v", err)
	}
	defer func() { _ = clientConn.Close() }()

	if _, err := clientConn.WriteToUDPAddrPort([]byte("ping"), srv.Addr()); err != nil {
		t.Fatalf("client write: %v", err)
	}

	var received *packet.Packet
	select {
	case received = <-gotCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for packet from udpserver")
	}

	if received.Proto != proto.UDP {
		t.Errorf("Proto = %v; want UDP", received.Proto)
	}
	if string(received.Payload) != "ping" || received.Size != 4 {
		t.Errorf("Payload=%q Size=%d; want ping, 4", received.Payload, received.Size)
	}
	if received.Dst != srv.Addr() {
		t.Errorf("Dst = %v; want %v", received.Dst, srv.Addr())
	}

	// Verify ReplyOutput sends back to client through the same listener socket.
	reply := &packet.Packet{
		Src:     srv.Addr(),
		Dst:     received.Src,
		Proto:   proto.UDP,
		Payload: []byte("pong"),
		Size:    4,
	}
	if err := srv.ReplyOutput().Write(ctx, reply); err != nil {
		t.Fatalf("ReplyOutput.Write: %v", err)
	}

	_ = clientConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 64)
	n, from, err := clientConn.ReadFromUDPAddrPort(buf)
	if err != nil {
		t.Fatalf("client read reply: %v", err)
	}
	if string(buf[:n]) != "pong" {
		t.Errorf("reply payload = %q; want pong", buf[:n])
	}
	fromUnmapped := netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
	if fromUnmapped != srv.Addr() {
		t.Errorf("reply source = %v; want %v", fromUnmapped, srv.Addr())
	}

	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("Run returned error on cancel: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for udpserver.Run to exit")
	}
}

func TestServerClientAcceptStarlarkHook(t *testing.T) {
	var hookCalls atomic.Int32
	counterHook := newTestHook("counter", func(_ context.Context, _ *hook.Context) (hook.Action, error) {
		hookCalls.Add(1)
		return hook.Allow, nil
	})

	starHook, err := starlarkhook.New(
		starlarkhook.WithName("auth-handshake"),
		starlarkhook.WithCode(`
def hook(ctx):
    if ctx.event != "client_accept" or ctx.proto != "udp":
        return DENY
    if not ctx.payload.startswith("HELLO"):
        return DENY
    ctx.set_meta("client_auth", "starlark")
    ctx.set_meta("peer", ctx.client_addr)
    return ALLOW
`),
	)
	if err != nil {
		t.Fatalf("starlarkhook.New: %v", err)
	}

	srv, err := udpserver.New(
		udpserver.WithName("hooked-udp"),
		udpserver.WithListenAddr("127.0.0.1:0"),
		udpserver.WithClientTimeout(120*time.Millisecond),
		udpserver.WithHook(udpserver.EventClientAccept, counterHook),
		udpserver.WithHook(udpserver.EventClientAccept, starHook),
	)
	if err != nil {
		t.Fatalf("udpserver.New: %v", err)
	}
	defer func() { _ = srv.Close() }()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	gotCh := make(chan *packet.Packet, 8)
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Run(ctx, func(_ context.Context, pkt *packet.Packet) error {
			gotCh <- pkt
			return nil
		})
	}()

	// Client 1: rejected handshake -> dropped, not admitted.
	badClient, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP badClient: %v", err)
	}
	defer func() { _ = badClient.Close() }()

	// Client 2: accepted handshake -> admitted; second packet does NOT re-run hook.
	goodClient, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP goodClient: %v", err)
	}
	defer func() { _ = goodClient.Close() }()

	_, _ = badClient.WriteToUDPAddrPort([]byte("NOPE"), srv.Addr())
	_, _ = goodClient.WriteToUDPAddrPort([]byte("HELLO-1"), srv.Addr())
	_, _ = goodClient.WriteToUDPAddrPort([]byte("FOLLOWUP"), srv.Addr())

	var pkts []*packet.Packet
	for range 2 {
		select {
		case p := <-gotCh:
			pkts = append(pkts, p)
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for packet (received %d so far)", len(pkts))
		}
	}

	if string(pkts[0].Payload) != "HELLO-1" || string(pkts[1].Payload) != "FOLLOWUP" {
		t.Fatalf("payloads = [%q, %q]; want [HELLO-1, FOLLOWUP]", pkts[0].Payload, pkts[1].Payload)
	}
	for i, p := range pkts {
		if v, ok := p.GetMeta("client_auth"); !ok || v != "starlark" {
			t.Errorf("pkt[%d] meta[client_auth] = (%v, %v); want starlark", i, v, ok)
		}
	}
	// Hook ran once for badClient and once for goodClient (NOT on FOLLOWUP).
	if got := hookCalls.Load(); got != 2 {
		t.Errorf("hookCalls = %d; want 2", got)
	}

	// Wait for client timeout to expire; goodClient sending non-HELLO must now be rejected.
	time.Sleep(180 * time.Millisecond)
	_, _ = goodClient.WriteToUDPAddrPort([]byte("EXPIRED-NOPE"), srv.Addr())
	_, _ = goodClient.WriteToUDPAddrPort([]byte("HELLO-2"), srv.Addr())

	select {
	case p := <-gotCh:
		if string(p.Payload) != "HELLO-2" {
			t.Fatalf("after expiry got %q; want HELLO-2", p.Payload)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for HELLO-2 after expiry")
	}

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("Run error: %v", err)
	}
}

func TestServerClientAcceptCapabilitiesEnforced(t *testing.T) {
	// Attempting to write an event field inside client_accept must be rejected
	// because ClientAcceptSpec does not grant hook.CapWrite.
	mutateHook, err := starlarkhook.New(
		starlarkhook.WithName("mutate-attempt"),
		starlarkhook.WithCode(`
def hook(ctx):
    ctx.payload = "mutated"
    return ALLOW
`),
	)
	if err != nil {
		t.Fatalf("starlarkhook.New: %v", err)
	}

	srv, err := udpserver.New(
		udpserver.WithName("cap-udp"),
		udpserver.WithListenAddr("127.0.0.1:0"),
		udpserver.WithHook(udpserver.EventClientAccept, mutateHook),
	)
	if err != nil {
		t.Fatalf("udpserver.New: %v", err)
	}
	defer func() { _ = srv.Close() }()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	gotCh := make(chan *packet.Packet, 2)
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Run(ctx, func(_ context.Context, pkt *packet.Packet) error {
			gotCh <- pkt
			return nil
		})
	}()

	client, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP client: %v", err)
	}
	defer func() { _ = client.Close() }()

	_, _ = client.WriteToUDPAddrPort([]byte("hello"), srv.Addr())

	select {
	case p := <-gotCh:
		t.Fatalf("unexpectedly admitted packet %q despite capability violation", p.Payload)
	case <-time.After(120 * time.Millisecond):
	}

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("Run error: %v", err)
	}
}

func TestServerValidation(t *testing.T) {
	if _, err := udpserver.New(); err == nil {
		t.Error("New() without listen addr or conn expected error")
	}
	if _, err := udpserver.New(udpserver.WithName("")); err == nil {
		t.Error("WithName empty expected error")
	}
	if _, err := udpserver.New(udpserver.WithReadBufferSize(0)); err == nil {
		t.Error("WithReadBufferSize(0) expected error")
	}
	if _, err := udpserver.New(udpserver.WithWorkers(0)); err == nil {
		t.Error("WithWorkers(0) expected error")
	}
	if _, err := udpserver.New(udpserver.WithClientTimeout(0)); err == nil {
		t.Error("WithClientTimeout(0) expected error")
	}
	if _, err := udpserver.New(
		udpserver.WithListenAddr("127.0.0.1:0"),
		udpserver.WithHook("unknown_event", newTestHook("h", nil)),
	); err == nil {
		t.Error("WithHook unknown_event expected error")
	}
}

func TestServerMultiWorkerReceiveReplyAndHooks(t *testing.T) {
	sh, err := starlarkhook.New(
		starlarkhook.WithName("multi-worker-auth"),
		starlarkhook.WithCode(`
def hook(ctx):
    if ctx.payload.startswith("DENY"):
        return DENY
    ctx.set_meta("ok", "1")
    return ALLOW
`),
	)
	if err != nil {
		t.Fatalf("starlarkhook.New: %v", err)
	}

	srv, err := udpserver.New(
		udpserver.WithName("multi-udp"),
		udpserver.WithListenAddr("127.0.0.1:0"),
		udpserver.WithWorkers(4),
		udpserver.WithHook(udpserver.EventClientAccept, sh),
	)
	if err != nil {
		t.Fatalf("udpserver.New: %v", err)
	}
	defer func() { _ = srv.Close() }()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	replyOut := srv.ReplyOutput()
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Run(ctx, func(emitCtx context.Context, pkt *packet.Packet) error {
			okMeta, _ := pkt.GetMeta("ok")
			reply := &packet.Packet{
				Src:     pkt.Dst,
				Dst:     pkt.Src,
				Proto:   proto.UDP,
				Payload: []byte(fmt.Sprintf("%v:%s", okMeta, pkt.Payload)),
			}
			return replyOut.Write(emitCtx, reply)
		})
	}()

	const numClients = 8
	const msgsPerClient = 5
	var wg sync.WaitGroup
	for c := range numClients {
		cid := c
		wg.Go(func() {
			conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Errorf("client %d listen: %v", cid, err)
				return
			}
			defer func() { _ = conn.Close() }()

			buf := make([]byte, 128)
			for i := range msgsPerClient {
				msg := fmt.Sprintf("c%d-m%d", cid, i)
				if _, err := conn.WriteToUDPAddrPort([]byte(msg), srv.Addr()); err != nil {
					t.Errorf("client %d write: %v", cid, err)
					return
				}
				_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
				n, from, err := conn.ReadFromUDPAddrPort(buf)
				if err != nil {
					t.Errorf("client %d read %d: %v", cid, i, err)
					return
				}
				if got, want := string(buf[:n]), "1:"+msg; got != want {
					t.Errorf("client %d reply = %q; want %q", cid, got, want)
					return
				}
				fromUnmapped := netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
				if fromUnmapped != srv.Addr() {
					t.Errorf("client %d reply from %v; want %v", cid, fromUnmapped, srv.Addr())
					return
				}
			}
		})
	}
	wg.Wait()

	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("Run returned error on cancel: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for multi-worker udpserver.Run to exit")
	}
}

func TestServerMaxClientsAndRestartableRun(t *testing.T) {
	if _, err := udpserver.New(udpserver.WithListenAddr("127.0.0.1:0"), udpserver.WithMaxClients(-1)); err == nil {
		t.Fatal("expected error for negative max clients")
	}

	var hookCalls atomic.Int32
	srv, err := udpserver.New(
		udpserver.WithListenAddr("127.0.0.1:0"),
		udpserver.WithMaxClients(1),
		udpserver.WithClientTimeout(5*time.Second),
		udpserver.WithHook(udpserver.EventClientAccept, newTestHook("allow-all", func(_ context.Context, _ *hook.Context) (hook.Action, error) {
			hookCalls.Add(1)
			return hook.Allow, nil
		})),
	)
	if err != nil {
		t.Fatalf("udpserver.New: %v", err)
	}
	defer func() { _ = srv.Close() }()

	// Run cycle 1: admit client 1, reject client 2 due to max_clients=1.
	ctx1, cancel1 := context.WithCancel(context.Background())
	gotCh := make(chan *packet.Packet, 4)
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Run(ctx1, func(_ context.Context, pkt *packet.Packet) error {
			gotCh <- pkt
			return nil
		})
	}()

	c1, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	defer func() { _ = c1.Close() }()
	c2, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	defer func() { _ = c2.Close() }()

	_, _ = c1.WriteToUDPAddrPort([]byte("from-c1"), srv.Addr())
	select {
	case pkt := <-gotCh:
		if string(pkt.Payload) != "from-c1" {
			t.Fatalf("payload = %q; want from-c1", pkt.Payload)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for c1 packet")
	}

	_, _ = c2.WriteToUDPAddrPort([]byte("from-c2"), srv.Addr())
	select {
	case pkt := <-gotCh:
		t.Fatalf("unexpectedly admitted c2 despite max_clients=1: %q", pkt.Payload)
	case <-time.After(60 * time.Millisecond):
	}
	if hookCalls.Load() != 1 {
		t.Fatalf("hookCalls = %d; want 1 (c2 should be rejected before invoking hooks)", hookCalls.Load())
	}

	cancel1()
	if err := <-errCh; err != nil {
		t.Fatalf("Run 1 error: %v", err)
	}

	// Run cycle 2 on the same Server: read deadline from cancel1 must be cleared.
	ctx2, cancel2 := context.WithCancel(context.Background())
	go func() {
		errCh <- srv.Run(ctx2, func(_ context.Context, pkt *packet.Packet) error {
			gotCh <- pkt
			return nil
		})
	}()

	_, _ = c1.WriteToUDPAddrPort([]byte("after-restart"), srv.Addr())
	select {
	case pkt := <-gotCh:
		if string(pkt.Payload) != "after-restart" {
			t.Fatalf("payload after restart = %q; want after-restart", pkt.Payload)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for packet after Server.Run restart")
	}

	cancel2()
	if err := <-errCh; err != nil {
		t.Fatalf("Run 2 error: %v", err)
	}
}

func TestServerAcceptClientEvictsExpiredOnDemand(t *testing.T) {
	acceptHook := hook.Func("allow", func(_ context.Context, _ *hook.Context) (hook.Action, error) {
		return hook.Allow, nil
	})
	srv, err := udpserver.New(
		udpserver.WithListenAddr("127.0.0.1:0"),
		udpserver.WithMaxClients(1),
		udpserver.WithClientTimeout(60*time.Millisecond),
		udpserver.WithHook(udpserver.EventClientAccept, acceptHook),
	)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = srv.Close() }()

	ctx, cancel := context.WithCancel(context.Background())
	gotCh := make(chan string, 4)
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Run(ctx, func(_ context.Context, pkt *packet.Packet) error {
			gotCh <- string(pkt.Payload)
			return nil
		})
	}()

	c1, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	defer func() { _ = c1.Close() }()
	c2, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	defer func() { _ = c2.Close() }()

	_, _ = c1.WriteToUDPAddrPort([]byte("from-c1"), srv.Addr())
	select {
	case got := <-gotCh:
		if got != "from-c1" {
			t.Fatalf("got %q; want from-c1", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for c1")
	}

	// Wait past clientTimeout; c2 must evict expired c1 on demand and succeed.
	time.Sleep(80 * time.Millisecond)
	_, _ = c2.WriteToUDPAddrPort([]byte("from-c2"), srv.Addr())
	select {
	case got := <-gotCh:
		if got != "from-c2" {
			t.Fatalf("got %q; want from-c2", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for c2 after c1 expiry")
	}

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("Run error: %v", err)
	}
}
