package tcp_test

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/mazdakn/darkoob/engine"
	"github.com/mazdakn/darkoob/io/tcp"
	"github.com/mazdakn/darkoob/module"
	"github.com/mazdakn/darkoob/net/packet"
	"github.com/mazdakn/darkoob/transform/echo"
)

func TestServerConfigValidation(t *testing.T) {
	bad := []tcp.ServerConfig{
		{},
		{ListenAddr: "invalid"},
		{ListenAddr: "127.0.0.1:0", ReadBufferSize: -1},
		{ListenAddr: "127.0.0.1:0", MaxConnections: -2},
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
		Name:        "edge",
		ListenAddr:  "127.0.0.1:0",
		IdleTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer func() { _ = srv.Close() }()

	if _, err := srv.OutputPort("bogus"); err == nil {
		t.Fatal("expected error for unknown output port")
	}
	replyOut, err := srv.OutputPort("reply")
	if err != nil {
		t.Fatalf("OutputPort(reply): %v", err)
	}
	if msg, attrs := srv.Status(); msg == "" || len(attrs) == 0 {
		t.Fatalf("unexpected Status: (%q, %v)", msg, attrs)
	}

	ch, err := engine.NewChain(engine.ChainConfig{
		Name:         "echo",
		Transformers: []module.Transformer{echo.New(echo.Config{Prefix: []byte("re:")})},
		Output:       replyOut,
	})
	if err != nil {
		t.Fatalf("NewChain: %v", err)
	}

	eng := engine.New(engine.Config{})
	_ = eng.AddChain(ch)
	_ = eng.Bind(srv, "echo")
	if err := eng.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = eng.Stop(stopCtx)
	}()

	conn, err := net.DialTimeout("tcp", srv.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer func() { _ = conn.Close() }()

	// Write then half-close (CloseWrite) — server must still deliver the reply.
	if _, err := conn.Write([]byte("hello")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	_ = conn.(*net.TCPConn).CloseWrite()

	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 32)
	n, err := io.ReadAtLeast(conn, buf, len("re:hello"))
	if err != nil {
		t.Fatalf("Read reply: %v", err)
	}
	if string(buf[:n]) != "re:hello" {
		t.Fatalf("reply = %q; want re:hello", buf[:n])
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
