package tcp_test

import (
	"context"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/mazdakn/darkoob/engine"
	"github.com/mazdakn/darkoob/modules/io/tcp"
	"github.com/mazdakn/darkoob/net/flow"
	"github.com/mazdakn/darkoob/net/packet"
	"github.com/mazdakn/darkoob/net/proto"
)

func startTCPEcho(t *testing.T, prefix string) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				buf := make([]byte, 4096)
				for {
					n, err := c.Read(buf)
					if n > 0 {
						_, _ = c.Write(append([]byte(prefix), buf[:n]...))
					}
					if err != nil {
						return
					}
				}
			}(conn)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func TestClientConfigValidation(t *testing.T) {
	bad := []tcp.ClientConfig{
		{},
		{RemoteAddr: "invalid"},
		{RemoteAddr: "127.0.0.1:9000", DialTimeout: -time.Second},
		{RemoteAddr: "127.0.0.1:9000", SessionTimeout: -time.Second},
		{RemoteAddr: "127.0.0.1:9000", MaxSessions: -1},
		{RemoteAddr: "127.0.0.1:9000", ReadBufferSize: -1},
		{RemoteAddr: "127.0.0.1:9000", ReplyBufferSize: -1},
	}
	for _, cfg := range bad {
		if err := cfg.Validate(); err == nil {
			t.Errorf("expected Validate error for %+v", cfg)
		}
	}
}

func TestOneWayForwarding(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer func() { _ = ln.Close() }()

	received := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		buf := make([]byte, 64)
		n, _ := conn.Read(buf)
		received <- string(buf[:n])
	}()

	cli, err := tcp.NewClient(tcp.ClientConfig{
		Name:       "oneway",
		RemoteAddr: ln.Addr().String(),
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer func() { _ = cli.Close() }()

	if err := cli.ReplyInput().Run(context.Background(), func(context.Context, *packet.Packet) error { return nil }); err == nil {
		t.Fatal("expected non-bidirectional ReplyInput().Run() to fail")
	}

	if err := cli.Write(context.Background(), &packet.Packet{
		Proto:   proto.TCP,
		Payload: []byte("one-way-msg"),
	}); err != nil {
		t.Fatalf("Write: %v", err)
	}

	select {
	case got := <-received:
		if got != "one-way-msg" {
			t.Fatalf("received = %q; want one-way-msg", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for one-way TCP payload")
	}
}

func TestBidirectionalTCPProxyWithFlowTracking(t *testing.T) {
	upAddr, stopUp := startTCPEcho(t, "up:")
	defer stopUp()

	tbl, err := flow.NewTable(flow.TableConfig{})
	if err != nil {
		t.Fatalf("NewTable: %v", err)
	}
	defer func() { _ = tbl.Close() }()

	srv, err := tcp.NewServer(tcp.ServerConfig{
		Name:       "edge",
		ListenAddr: "127.0.0.1:0",
	})
	if err != nil {
		t.Fatalf("tcp.NewServer: %v", err)
	}
	cli, err := tcp.NewClient(tcp.ClientConfig{
		Name:          "up",
		RemoteAddr:    upAddr,
		Bidirectional: true,
		Flows:         tbl,
	})
	if err != nil {
		_ = srv.Close()
		t.Fatalf("tcp.NewClient: %v", err)
	}

	fwd, _ := engine.NewChain(engine.ChainConfig{Name: "forward", Output: cli})
	rev, _ := engine.NewChain(engine.ChainConfig{Name: "reverse", Output: srv.ReplyOutput()})

	eng := engine.New(engine.Config{Flows: tbl})
	_ = eng.AddChain(fwd)
	_ = eng.AddChain(rev)
	_ = eng.Bind("forward", srv)
	_ = eng.Bind("reverse", cli.ReplyInput())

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
		t.Fatalf("Dial proxy: %v", err)
	}
	defer func() { _ = conn.Close() }()

	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 32)
	n, err := io.ReadAtLeast(conn, buf, len("up:ping"))
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if string(buf[:n]) != "up:ping" {
		t.Fatalf("reply = %q; want up:ping", buf[:n])
	}

	// Verify flow.Table correlated the proxied TCP reply via BindReplyTuple.
	snaps := tbl.Snapshot(10)
	if len(snaps) != 1 || snaps[0].State != "established" || snaps[0].Proto != "tcp" {
		t.Fatalf("expected 1 established TCP flow, got %+v", snaps)
	}
}

func TestMaxSessionsCap(t *testing.T) {
	upAddr, stopUp := startTCPEcho(t, "")
	defer stopUp()

	cli, err := tcp.NewClient(tcp.ClientConfig{
		RemoteAddr:     upAddr,
		Bidirectional:  true,
		MaxSessions:    1,
		SessionTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer func() { _ = cli.Close() }()

	if err := cli.Write(context.Background(), &packet.Packet{
		Src:     netip.MustParseAddrPort("10.0.0.1:1001"),
		Proto:   proto.TCP,
		Payload: []byte("a"),
	}); err != nil {
		t.Fatalf("first session Write: %v", err)
	}

	if err := cli.Write(context.Background(), &packet.Packet{
		Src:     netip.MustParseAddrPort("10.0.0.2:1002"),
		Proto:   proto.TCP,
		Payload: []byte("b"),
	}); err == nil {
		t.Fatal("expected second session to fail due to MaxSessions=1")
	}
}

func TestOneWayReconnectsAfterUpstreamClose(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer func() { _ = ln.Close() }()

	received := make(chan string, 2)
	go func() {
		for range 2 {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			buf := make([]byte, 64)
			n, _ := conn.Read(buf)
			received <- string(buf[:n])
			// Close immediately after first payload so the client's cached
			// one-way connection becomes stale before the second Write.
			_ = conn.Close()
		}
	}()

	cli, err := tcp.NewClient(tcp.ClientConfig{
		Name:           "oneway-reconn",
		RemoteAddr:     ln.Addr().String(),
		SessionTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer func() { _ = cli.Close() }()

	if err := cli.Write(context.Background(), &packet.Packet{
		Proto:   proto.TCP,
		Payload: []byte("first"),
	}); err != nil {
		t.Fatalf("first Write: %v", err)
	}
	if got := <-received; got != "first" {
		t.Fatalf("first received = %q; want first", got)
	}

	// Give the kernel a moment to deliver FIN/RST on loopback, then write
	// again; one-way client must redial transparently if the first write fails.
	time.Sleep(30 * time.Millisecond)
	deadline := time.Now().Add(2 * time.Second)
	for {
		if err := cli.Write(context.Background(), &packet.Packet{
			Proto:   proto.TCP,
			Payload: []byte("second"),
		}); err != nil {
			t.Fatalf("second Write: %v", err)
		}
		select {
		case got := <-received:
			if got != "second" {
				t.Fatalf("second received = %q; want second", got)
			}
			return
		case <-time.After(50 * time.Millisecond):
			if time.Now().After(deadline) {
				t.Fatal("timed out waiting for second payload after reconnect")
			}
		}
	}
}
