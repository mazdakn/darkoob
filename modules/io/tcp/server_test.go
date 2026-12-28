package tcp_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/mazdakn/darkoob/engine"
	"github.com/mazdakn/darkoob/modules/io/tcp"
	"github.com/mazdakn/darkoob/modules/transform/echo"
	"github.com/mazdakn/darkoob/net/packet"
	"github.com/mazdakn/darkoob/net/proto"
)

func TestServerConfigValidation(t *testing.T) {
	bad := []tcp.ServerConfig{
		{},
		{ListenAddr: "invalid"},
		{ListenAddr: "127.0.0.1:0", ReadBufferSize: -1},
		{ListenAddr: "127.0.0.1:0", MaxConnections: -1},
		{ListenAddr: "127.0.0.1:0", IdleTimeout: -time.Second},
	}
	for _, cfg := range bad {
		if err := cfg.Validate(); err == nil {
			t.Errorf("expected Validate error for %+v", cfg)
		}
	}
}

func TestServerEchoAndHalfCloseReply(t *testing.T) {
	srv, err := tcp.NewServer(tcp.ServerConfig{
		Name:           "edge",
		ListenAddr:     "127.0.0.1:0",
		MaxConnections: 1,
		IdleTimeout:    30 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer func() { _ = srv.Close() }()

	replyOut := srv.ReplyOutput()
	if msg, attrs := srv.Status(); msg == "" || len(attrs) == 0 {
		t.Fatalf("unexpected Status: (%q, %v)", msg, attrs)
	}

	ch, err := engine.NewChain(engine.ChainConfig{
		Name:         "echo",
		Transformers: []engine.Transformer{echo.New(echo.Config{Prefix: []byte("re:")})},
		Output:       replyOut,
	})
	if err != nil {
		t.Fatalf("NewChain: %v", err)
	}

	eng := engine.New(engine.Config{})
	_ = eng.AddChain(ch)
	_ = eng.Bind("echo", srv)
	runCtx, cancelRun := context.WithCancel(context.Background())
	runDone := make(chan error, 1)
	go func() { runDone <- eng.Run(runCtx) }()
	defer func() {
		cancelRun()
		if err := <-runDone; err != nil {
			t.Errorf("Engine.Run: %v", err)
		}
	}()

	// Run two sequential connections against MaxConnections=1 and a 30s
	// IdleTimeout to verify both EOF propagation (io.ReadAll completes
	// immediately) and immediate session reclamation once both halves close.
	for _, msg := range []string{"hello", "second"} {
		conn, err := net.DialTimeout("tcp", srv.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatalf("Dial(%s): %v", msg, err)
		}
		if _, err := conn.Write([]byte(msg)); err != nil {
			_ = conn.Close()
			t.Fatalf("Write(%s): %v", msg, err)
		}
		_ = conn.(*net.TCPConn).CloseWrite()

		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		got, err := io.ReadAll(conn)
		_ = conn.Close()
		if err != nil {
			t.Fatalf("ReadAll(%s): %v", msg, err)
		}
		if string(got) != "re:"+msg {
			t.Fatalf("reply(%s) = %q; want re:%s", msg, got, msg)
		}
	}
}

func TestServerMaxConnectionsCap(t *testing.T) {
	srv, err := tcp.NewServer(tcp.ServerConfig{
		ListenAddr:     "127.0.0.1:0",
		MaxConnections: 1,
		IdleTimeout:    2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer func() { _ = srv.Close() }()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- srv.Run(ctx, func(_ context.Context, _ *packet.Packet) error { return nil })
	}()

	c1, err := net.DialTimeout("tcp", srv.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("Dial c1: %v", err)
	}
	defer func() { _ = c1.Close() }()
	// Wait briefly for c1 to be accepted and registered.
	time.Sleep(30 * time.Millisecond)

	c2, err := net.DialTimeout("tcp", srv.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("Dial c2: %v", err)
	}
	defer func() { _ = c2.Close() }()
	_ = c2.SetReadDeadline(time.Now().Add(time.Second))
	one := make([]byte, 1)
	if _, err := c2.Read(one); err == nil {
		t.Fatal("expected second connection above MaxConnections=1 to be closed by server")
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Run error: %v", err)
	}
}

func TestServerEvictsIdleConnAtMaxConnections(t *testing.T) {
	srv, err := tcp.NewServer(tcp.ServerConfig{
		ListenAddr:     "127.0.0.1:0",
		MaxConnections: 1,
		IdleTimeout:    50 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer func() { _ = srv.Close() }()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	received := make(chan string, 2)
	done := make(chan error, 1)
	go func() {
		done <- srv.Run(ctx, func(_ context.Context, pkt *packet.Packet) error {
			received <- string(pkt.Payload)
			return nil
		})
	}()

	c1, err := net.DialTimeout("tcp", srv.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("Dial c1: %v", err)
	}
	defer func() { _ = c1.Close() }()

	// Wait past IdleTimeout so c1 is eligible for eviction.
	time.Sleep(80 * time.Millisecond)

	c2, err := net.DialTimeout("tcp", srv.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("Dial c2: %v", err)
	}
	defer func() { _ = c2.Close() }()
	if _, err := c2.Write([]byte("after-evict")); err != nil {
		t.Fatalf("c2 Write: %v", err)
	}

	select {
	case got := <-received:
		if got != "after-evict" {
			t.Fatalf("received = %q; want after-evict", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for payload from c2 after idle eviction")
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Run error: %v", err)
	}
}

func TestBidirectionalProxySlowClientDoesNotStallHealthyClient(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer func() { _ = ln.Close() }()

	chunk := make([]byte, 32*1024)
	for i := range chunk {
		chunk[i] = 'X'
	}

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				buf := make([]byte, 64)
				n, err := conn.Read(buf)
				if err != nil || n == 0 {
					return
				}
				switch string(buf[:n]) {
				case "flood":
					for range 512 { // 16 MiB to saturate loopback send+recv buffers and reply queue
						if _, err := conn.Write(chunk); err != nil {
							return
						}
					}
				case "ping":
					_, _ = conn.Write([]byte("pong"))
				}
			}(c)
		}
	}()

	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv, err := tcp.NewServer(tcp.ServerConfig{
		Name:        "edge",
		ListenAddr:  "127.0.0.1:0",
		IdleTimeout: 30 * time.Second,
		Logger:      quiet,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	cli, err := tcp.NewClient(tcp.ClientConfig{
		Name:           "up",
		RemoteAddr:     ln.Addr().String(),
		Bidirectional:  true,
		SessionTimeout: 30 * time.Second,
		Logger:         quiet,
	})
	if err != nil {
		_ = srv.Close()
		t.Fatalf("NewClient: %v", err)
	}

	fwd, _ := engine.NewChain(engine.ChainConfig{Name: "forward", Output: cli})
	rev, _ := engine.NewChain(engine.ChainConfig{Name: "reverse", Output: srv.ReplyOutput()})

	eng := engine.New(engine.Config{Logger: quiet})
	_ = eng.AddChain(fwd)
	_ = eng.AddChain(rev)
	_ = eng.Bind("forward", srv)
	_ = eng.Bind("reverse", cli.ReplyInput())
	runCtx, cancelRun := context.WithCancel(context.Background())
	runDone := make(chan error, 1)
	go func() { runDone <- eng.Run(runCtx) }()
	defer func() {
		cancelRun()
		if err := <-runDone; err != nil {
			t.Errorf("Engine.Run: %v", err)
		}
	}()

	// Open a slow client that triggers a 16 MiB response and never reads it.
	slow, err := net.DialTimeout("tcp", srv.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("Dial slow: %v", err)
	}
	defer func() { _ = slow.Close() }()
	if tc, ok := slow.(*net.TCPConn); ok {
		_ = tc.SetReadBuffer(4096)
	}
	if _, err := slow.Write([]byte("flood")); err != nil {
		t.Fatalf("slow Write: %v", err)
	}

	// Give the flood a moment to fill buffers and trigger slow-client eviction.
	time.Sleep(200 * time.Millisecond)

	// A healthy client must still get its reply promptly rather than stalling
	// behind slow's 30s IdleTimeout write deadline.
	fast, err := net.DialTimeout("tcp", srv.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("Dial fast: %v", err)
	}
	defer func() { _ = fast.Close() }()

	if _, err := fast.Write([]byte("ping")); err != nil {
		t.Fatalf("fast Write: %v", err)
	}
	_ = fast.SetReadDeadline(time.Now().Add(2 * time.Second))
	got := make([]byte, 4)
	if _, err := io.ReadFull(fast, got); err != nil {
		t.Fatalf("fast client stalled behind slow client: %v", err)
	}
	if string(got) != "pong" {
		t.Fatalf("fast reply = %q; want pong", got)
	}
}

func TestServerReplyAfterHalfCloseFailsImmediately(t *testing.T) {
	srv, err := tcp.NewServer(tcp.ServerConfig{Name: "srv", ListenAddr: "127.0.0.1:0"})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer func() { _ = srv.Close() }()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	clientAddrCh := make(chan netip.AddrPort, 1)
	go func() {
		_ = srv.Run(ctx, func(_ context.Context, pkt *packet.Packet) error {
			select {
			case clientAddrCh <- pkt.Src:
			default:
			}
			return nil
		})
	}()

	conn, err := net.DialTimeout("tcp", srv.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer func() { _ = conn.Close() }()

	if _, err := conn.Write([]byte("hi")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	clientAP := <-clientAddrCh

	// Half-close server write side while client read/write side stays open.
	if err := srv.WriteReplyControl(ctx, &packet.Packet{Dst: clientAP, Proto: proto.TCP, EOF: true}); err != nil {
		t.Fatalf("WriteReplyControl EOF: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 16)
	if n, err := conn.Read(buf); !errors.Is(err, io.EOF) || n != 0 {
		t.Fatalf("client Read after server EOF = (%d, %v); want (0, io.EOF)", n, err)
	}

	// Subsequent WriteReply must fail immediately rather than queuing and stalling.
	start := time.Now()
	if err := srv.WriteReply(ctx, &packet.Packet{Dst: clientAP, Proto: proto.TCP, Payload: []byte("late")}); err == nil {
		t.Fatal("expected WriteReply after half-close to return error")
	}
	if elapsed := time.Since(start); elapsed > 50*time.Millisecond {
		t.Fatalf("WriteReply after half-close took %v; expected immediate failure", elapsed)
	}
}
