package udpserver_test

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mazdakn/darkoob/hook"
	starlarkhook "github.com/mazdakn/darkoob/hook/starlark"
	wasmhook "github.com/mazdakn/darkoob/hook/wasm"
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

func writeWasmFile(t testing.TB, raw []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "hook.wasm")
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatalf("write wasm: %v", err)
	}
	return p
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

func TestServerClientAcceptWasmHook(t *testing.T) {
	// Minimal Wasm hook: denies if first payload byte == 'X', otherwise sets meta "gate"="wasm" and allows.
	wh, err := wasmhook.New(
		wasmhook.WithName("wasm-gate"),
		wasmhook.WithFile(writeWasmFile(t, buildRejectXWasmHook())),
	)
	if err != nil {
		t.Fatalf("wasmhook.New: %v", err)
	}

	srv, err := udpserver.New(
		udpserver.WithName("wasm-udp"),
		udpserver.WithListenAddr("127.0.0.1:0"),
		udpserver.WithHook(udpserver.EventClientAccept, wh),
	)
	if err != nil {
		_ = wh.Close()
		t.Fatalf("udpserver.New: %v", err)
	}
	defer func() { _ = srv.Close() }()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	gotCh := make(chan *packet.Packet, 4)
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Run(ctx, func(_ context.Context, pkt *packet.Packet) error {
			gotCh <- pkt
			return nil
		})
	}()

	c1, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	defer func() { _ = c1.Close() }()
	c2, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	defer func() { _ = c2.Close() }()

	_, _ = c1.WriteToUDPAddrPort([]byte("X-denied"), srv.Addr())
	_, _ = c2.WriteToUDPAddrPort([]byte("ok-client"), srv.Addr())

	select {
	case p := <-gotCh:
		if string(p.Payload) != "ok-client" {
			t.Fatalf("payload = %q; want ok-client", p.Payload)
		}
		if v, ok := p.GetMeta("gate"); !ok || v != "wasm" {
			t.Fatalf("meta[gate] = (%v, %v); want wasm", v, ok)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for packet")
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

// buildRejectXWasmHook builds a self-contained Wasm hook module that reads
// field "payload" into offset 256, denies (-1) if payload[0] == 'X', and
// otherwise sets meta "gate" = "wasm" and returns 0.
func buildRejectXWasmHook() []byte {
	uleb := func(v uint32) []byte {
		var out []byte
		for {
			b := byte(v & 0x7f)
			v >>= 7
			if v != 0 {
				b |= 0x80
			}
			out = append(out, b)
			if v == 0 {
				return out
			}
		}
	}
	sleb := func(v int32) []byte {
		var out []byte
		for {
			b := byte(v & 0x7f)
			v >>= 7
			if (v == 0 && b&0x40 == 0) || (v == -1 && b&0x40 != 0) {
				out = append(out, b)
				return out
			}
			out = append(out, b|0x80)
		}
	}
	sec := func(id byte, payload []byte) []byte {
		out := append([]byte{id}, uleb(uint32(len(payload)))...)
		return append(out, payload...)
	}
	wstr := func(s string) []byte {
		return append(uleb(uint32(len(s))), s...)
	}

	var mod []byte
	mod = append(mod, 0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00)

	// Types: 0=(i32,i32,i32,i32)->i32, 1=()->i32
	typeSec := []byte{
		2,
		0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f,
		0x60, 0, 1, 0x7f,
	}
	mod = append(mod, sec(1, typeSec)...)

	// Imports: darkoob.get_field (func 0), darkoob.set_meta (func 1)
	var impSec []byte
	impSec = append(impSec, 2)
	for _, fn := range []string{"get_field", "set_meta"} {
		impSec = append(impSec, wstr("darkoob")...)
		impSec = append(impSec, wstr(fn)...)
		impSec = append(impSec, 0x00, 0x00)
	}
	mod = append(mod, sec(2, impSec)...)

	// Defined func 2 -> type 1
	mod = append(mod, sec(3, []byte{1, 1})...)
	// Memory min=1
	mod = append(mod, sec(5, []byte{1, 0, 1})...)

	// Exports: memory + hook (func 2)
	var expSec []byte
	expSec = append(expSec, 2)
	expSec = append(expSec, wstr("memory")...)
	expSec = append(expSec, 0x02, 0x00)
	expSec = append(expSec, wstr("hook")...)
	expSec = append(expSec, 0x00, 0x02)
	mod = append(mod, sec(7, expSec)...)

	// Data offsets: 0="payload"(7), 16="gate"(4), 24="wasm"(4), 256=scratch
	var body []byte
	body = append(body, 0x01, 0x01, 0x7f) // local 0 = n
	body = append(body, 0x41, 0, 0x41, 7, 0x41)
	body = append(body, sleb(256)...)
	body = append(body, 0x41)
	body = append(body, sleb(256)...)
	body = append(body, 0x10, 0x00, 0x21, 0x00) // n = get_field("payload", 256, 256)

	body = append(body, 0x20, 0x00, 0x41, 0x00, 0x4a, 0x04, 0x40) // if n > 0
	body = append(body, 0x41)
	body = append(body, sleb(256)...)
	body = append(body, 0x2d, 0x00, 0x00, 0x41)
	body = append(body, sleb('X')...)
	body = append(body, 0x46, 0x04, 0x40, 0x41, 0x7f, 0x0f, 0x0b, 0x0b) // if mem[256]=='X' return -1

	body = append(body, 0x41, 16, 0x41, 4, 0x41, 24, 0x41, 4, 0x10, 0x01, 0x1a) // set_meta("gate","wasm")
	body = append(body, 0x41, 0x00, 0x0b)

	codeSec := append([]byte{1}, uleb(uint32(len(body)))...)
	codeSec = append(codeSec, body...)
	mod = append(mod, sec(10, codeSec)...)

	var dataSec []byte
	dataSec = append(dataSec, 3)
	for _, seg := range []struct {
		off int32
		s   string
	}{
		{0, "payload"},
		{16, "gate"},
		{24, "wasm"},
	} {
		dataSec = append(dataSec, 0x00, 0x41)
		dataSec = append(dataSec, sleb(seg.off)...)
		dataSec = append(dataSec, 0x0b)
		dataSec = append(dataSec, wstr(seg.s)...)
	}
	mod = append(mod, sec(11, dataSec)...)
	return mod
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
