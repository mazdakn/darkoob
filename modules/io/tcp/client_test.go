package tcp_test

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/mazdakn/darkoob/engine"
	"github.com/mazdakn/darkoob/modules/io/tcp"
	"github.com/mazdakn/darkoob/modules/transform/filter"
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

	runCtx, cancelRun := context.WithCancel(context.Background())
	runDone := make(chan error, 1)
	go func() { runDone <- eng.Run(runCtx) }()
	defer func() {
		cancelRun()
		if err := <-runDone; err != nil {
			t.Errorf("Engine.Run: %v", err)
		}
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

	// Verify Engine.Metrics() collects TCP server/client active gauges.
	var sawSrv, sawCli bool
	for _, m := range eng.Metrics() {
		if m.Name == "darkoob_tcp_server_connections_active" && m.Labels["server"] == "edge" && m.Value == 1 {
			sawSrv = true
		}
		if m.Name == "darkoob_tcp_client_sessions_active" && m.Labels["client"] == "up" && m.Value == 1 {
			sawCli = true
		}
	}
	if !sawSrv || !sawCli {
		t.Fatalf("missing TCP metrics in Engine.Metrics(): sawSrv=%v sawCli=%v", sawSrv, sawCli)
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

func startEOFDelimitedServer(t *testing.T, prefix string) (string, func()) {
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
				req, err := io.ReadAll(c)
				if err != nil {
					return
				}
				_, _ = c.Write(append([]byte(prefix), req...))
			}(conn)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func TestBidirectionalProxyHalfCloseAndSessionReclaim(t *testing.T) {
	// Upstream waits for client FIN (io.ReadAll) before replying and closing.
	upAddr, stopUp := startEOFDelimitedServer(t, "done:")
	defer stopUp()

	srv, err := tcp.NewServer(tcp.ServerConfig{
		Name:           "edge",
		ListenAddr:     "127.0.0.1:0",
		MaxConnections: 1,
		IdleTimeout:    30 * time.Second,
	})
	if err != nil {
		t.Fatalf("tcp.NewServer: %v", err)
	}
	cli, err := tcp.NewClient(tcp.ClientConfig{
		Name:           "up",
		RemoteAddr:     upAddr,
		Bidirectional:  true,
		MaxSessions:    1,
		SessionTimeout: 30 * time.Second,
	})
	if err != nil {
		_ = srv.Close()
		t.Fatalf("tcp.NewClient: %v", err)
	}

	fwd, _ := engine.NewChain(engine.ChainConfig{Name: "forward", Output: cli})
	rev, _ := engine.NewChain(engine.ChainConfig{Name: "reverse", Output: srv.ReplyOutput()})

	eng := engine.New(engine.Config{})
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

	// With MaxConnections=1, MaxSessions=1, and 30s timeouts, running two
	// sequential requests proves both client->upstream FIN and upstream->client
	// FIN propagate and reclaim both server and client sessions immediately.
	for _, req := range []string{"req1", "req2"} {
		conn, err := net.DialTimeout("tcp", srv.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatalf("Dial(%s): %v", req, err)
		}
		if _, err := conn.Write([]byte(req)); err != nil {
			_ = conn.Close()
			t.Fatalf("Write(%s): %v", req, err)
		}
		_ = conn.(*net.TCPConn).CloseWrite()

		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		resp, err := io.ReadAll(conn)
		_ = conn.Close()
		if err != nil {
			t.Fatalf("ReadAll(%s): %v", req, err)
		}
		if string(resp) != "done:"+req {
			t.Fatalf("resp(%s) = %q; want done:%s", req, resp, req)
		}
	}
}

func TestBidirectionalProxyServerFirstCloseAndHalfClose(t *testing.T) {
	t.Run("server_closes_first", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("Listen: %v", err)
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
					buf := make([]byte, 64)
					if n, _ := conn.Read(buf); n > 0 {
						_, _ = conn.Write([]byte("HTTP/1.0 200 OK\r\n\r\n" + string(buf[:n])))
					}
				}(c)
			}
		}()

		srv, err := tcp.NewServer(tcp.ServerConfig{
			Name:           "edge",
			ListenAddr:     "127.0.0.1:0",
			MaxConnections: 1,
			IdleTimeout:    30 * time.Second,
		})
		if err != nil {
			t.Fatalf("tcp.NewServer: %v", err)
		}
		cli, err := tcp.NewClient(tcp.ClientConfig{
			Name:           "up",
			RemoteAddr:     ln.Addr().String(),
			Bidirectional:  true,
			MaxSessions:    1,
			SessionTimeout: 30 * time.Second,
		})
		if err != nil {
			_ = srv.Close()
			t.Fatalf("tcp.NewClient: %v", err)
		}

		fwd, _ := engine.NewChain(engine.ChainConfig{Name: "forward", Output: cli})
		rev, _ := engine.NewChain(engine.ChainConfig{Name: "reverse", Output: srv.ReplyOutput()})
		eng := engine.New(engine.Config{})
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

		for _, body := range []string{"first", "second"} {
			conn, err := net.DialTimeout("tcp", srv.Addr().String(), 2*time.Second)
			if err != nil {
				t.Fatalf("Dial(%s): %v", body, err)
			}
			// Client intentionally does NOT call CloseWrite(); upstream closes first.
			if _, err := conn.Write([]byte(body)); err != nil {
				_ = conn.Close()
				t.Fatalf("Write(%s): %v", body, err)
			}
			_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			got, err := io.ReadAll(conn)
			_ = conn.Close()
			if err != nil {
				t.Fatalf("ReadAll(%s): %v", body, err)
			}
			if string(got) != "HTTP/1.0 200 OK\r\n\r\n"+body {
				t.Fatalf("reply(%s) = %q", body, got)
			}
			// Give the proxy a brief moment to process client FIN and reclaim
			// the MaxConnections=1 / MaxSessions=1 slot before next dial.
			time.Sleep(20 * time.Millisecond)
		}
	})

	t.Run("server_half_closes_while_client_writes", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("Listen: %v", err)
		}
		defer func() { _ = ln.Close() }()

		received := make(chan string, 1)
		go func() {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer func() { _ = c.Close() }()
			tc := c.(*net.TCPConn)
			first := make([]byte, 16)
			n, _ := tc.Read(first)
			_, _ = tc.Write([]byte("banner"))
			_ = tc.CloseWrite()
			rest, _ := io.ReadAll(tc)
			received <- string(first[:n]) + "|" + string(rest)
		}()

		srv, err := tcp.NewServer(tcp.ServerConfig{Name: "edge", ListenAddr: "127.0.0.1:0"})
		if err != nil {
			t.Fatalf("tcp.NewServer: %v", err)
		}
		cli, err := tcp.NewClient(tcp.ClientConfig{Name: "up", RemoteAddr: ln.Addr().String(), Bidirectional: true})
		if err != nil {
			_ = srv.Close()
			t.Fatalf("tcp.NewClient: %v", err)
		}
		fwd, _ := engine.NewChain(engine.ChainConfig{Name: "forward", Output: cli})
		rev, _ := engine.NewChain(engine.ChainConfig{Name: "reverse", Output: srv.ReplyOutput()})
		eng := engine.New(engine.Config{})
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

		conn, err := net.DialTimeout("tcp", srv.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatalf("Dial: %v", err)
		}
		defer func() { _ = conn.Close() }()

		if _, err := conn.Write([]byte("hi")); err != nil {
			t.Fatalf("Write hi: %v", err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		got, err := io.ReadAll(conn)
		if err != nil {
			t.Fatalf("ReadAll banner: %v", err)
		}
		if string(got) != "banner" {
			t.Fatalf("banner = %q; want banner", got)
		}

		// After receiving upstream's FIN, client can still send data on the
		// half-open connection before closing its write side.
		if _, err := conn.Write([]byte("after-eof")); err != nil {
			t.Fatalf("Write after-eof: %v", err)
		}
		_ = conn.(*net.TCPConn).CloseWrite()

		select {
		case all := <-received:
			if all != "hi|after-eof" {
				t.Fatalf("upstream received %q; want hi|after-eof", all)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for upstream to receive post-EOF client data")
		}
	})
}

func TestEOFControlNoOpOnUnknownSessionAndOneWay(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer func() { _ = ln.Close() }()

	accepted := make(chan net.Conn, 2)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()

	// Bidirectional client must not dial on EOF for an unknown session.
	bidir, err := tcp.NewClient(tcp.ClientConfig{
		Name:          "bidir",
		RemoteAddr:    ln.Addr().String(),
		Bidirectional: true,
	})
	if err != nil {
		t.Fatalf("NewClient bidir: %v", err)
	}
	defer func() { _ = bidir.Close() }()

	if err := bidir.Write(context.Background(), &packet.Packet{
		Src:   netip.MustParseAddrPort("10.0.0.1:9999"),
		Proto: proto.TCP,
		EOF:   true,
	}); err != nil {
		t.Fatalf("bidir EOF unknown session err = %v; want nil", err)
	}
	select {
	case c := <-accepted:
		_ = c.Close()
		t.Fatal("bidirectional client dialed upstream on EOF for unknown session")
	case <-time.After(40 * time.Millisecond):
	}

	// One-way client must ignore EOF and keep its shared upstream connection open.
	oneWay, err := tcp.NewClient(tcp.ClientConfig{
		Name:       "oneway",
		RemoteAddr: ln.Addr().String(),
	})
	if err != nil {
		t.Fatalf("NewClient oneway: %v", err)
	}
	defer func() { _ = oneWay.Close() }()

	if err := oneWay.Write(context.Background(), &packet.Packet{Proto: proto.TCP, Payload: []byte("a")}); err != nil {
		t.Fatalf("oneWay Write a: %v", err)
	}
	upConn := <-accepted
	defer func() { _ = upConn.Close() }()

	if err := oneWay.Write(context.Background(), &packet.Packet{
		Src:   netip.MustParseAddrPort("10.0.0.1:1234"),
		Proto: proto.TCP,
		EOF:   true,
	}); err != nil {
		t.Fatalf("oneWay EOF err = %v; want nil", err)
	}
	if err := oneWay.Write(context.Background(), &packet.Packet{Proto: proto.TCP, Payload: []byte("b")}); err != nil {
		t.Fatalf("oneWay Write b: %v", err)
	}
	_ = upConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 8)
	n, err := io.ReadAtLeast(upConn, buf, 2)
	if err != nil || string(buf[:n]) != "ab" {
		t.Fatalf("oneWay upstream read = (%q, %v); want (ab, nil)", buf[:n], err)
	}

	// Server ReplyOutput must ignore EOF for an unknown client without error.
	srv, err := tcp.NewServer(tcp.ServerConfig{Name: "srv", ListenAddr: "127.0.0.1:0"})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer func() { _ = srv.Close() }()
	if err := srv.ReplyOutput().Write(context.Background(), &packet.Packet{
		Dst:   netip.MustParseAddrPort("10.0.0.1:9999"),
		Proto: proto.TCP,
		EOF:   true,
	}); err != nil {
		t.Fatalf("server ReplyOutput EOF unknown client err = %v; want nil", err)
	}
}

type tapOutput struct {
	name string
	mu   sync.Mutex
	pkts []*packet.Packet
}

func (o *tapOutput) Name() string { return o.name }
func (o *tapOutput) Write(_ context.Context, pkt *packet.Packet) error {
	o.mu.Lock()
	o.pkts = append(o.pkts, pkt)
	o.mu.Unlock()
	return nil
}

func TestBidirectionalProxyEOFThroughFilterRouterAndFanOut(t *testing.T) {
	upAddr, stopUp := startEOFDelimitedServer(t, "ok:")
	defer stopUp()

	srv, err := tcp.NewServer(tcp.ServerConfig{Name: "edge", ListenAddr: "127.0.0.1:0"})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	cli, err := tcp.NewClient(tcp.ClientConfig{Name: "up", RemoteAddr: upAddr, Bidirectional: true})
	if err != nil {
		_ = srv.Close()
		t.Fatalf("NewClient: %v", err)
	}

	allowRule, _ := filter.NewRule(filter.RuleConfig{
		Name:    "allow-hello",
		Match:   filter.Criteria{Protos: []proto.Proto{proto.TCP}},
		Payload: "^hello$",
		Action:  filter.Accept,
	})
	flt, _ := filter.New(filter.Config{
		Name:          "strict",
		DefaultAction: filter.Drop,
		Rules:         []*filter.Rule{allowRule},
	})

	tap := &tapOutput{name: "tap"}
	rt, _ := engine.NewRouter(engine.RouterConfig{
		Name:     "payload-router",
		Branches: []engine.Output{cli, tap},
		Route: func(pkt *packet.Packet) int {
			if string(pkt.Payload) == "hello" {
				return 0
			}
			return -1
		},
	})
	fo, _ := engine.NewFanOut(engine.FanOutConfig{
		Name:     "tee",
		Branches: []engine.Output{rt, tap},
	})

	fwd, _ := engine.NewChain(engine.ChainConfig{
		Name:         "forward",
		Transformers: []engine.Transformer{flt},
		Output:       fo,
	})
	rev, _ := engine.NewChain(engine.ChainConfig{
		Name:   "reverse",
		Output: srv.ReplyOutput(),
	})

	eng := engine.New(engine.Config{})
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

	conn, err := net.DialTimeout("tcp", srv.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer func() { _ = conn.Close() }()

	if _, err := conn.Write([]byte("hello")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	_ = conn.(*net.TCPConn).CloseWrite()

	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if string(got) != "ok:hello" {
		t.Fatalf("reply = %q; want ok:hello", got)
	}

	// Verify EOF did not trigger filter rules, non-control tap outputs, or
	// data-plane packet counters.
	if allowRule.PacketCount() != 1 {
		t.Errorf("allowRule PacketCount = %d; want 1", allowRule.PacketCount())
	}
	tap.mu.Lock()
	tapCount := len(tap.pkts)
	tap.mu.Unlock()
	if tapCount != 1 {
		t.Errorf("non-control tap received %d packets; want 1 (no EOF)", tapCount)
	}
	stats := eng.Stats()
	if stats.Chains["forward"].PacketsIn != 1 || stats.Chains["forward"].PacketsOut != 1 {
		t.Errorf("forward chain stats = %+v; want in=1 out=1", stats.Chains["forward"])
	}
	if stats.Chains["reverse"].PacketsIn != 1 || stats.Chains["reverse"].PacketsOut != 1 {
		t.Errorf("reverse chain stats = %+v; want in=1 out=1", stats.Chains["reverse"])
	}
	if stats.FanOuts["tee"].PacketsIn != 1 || stats.FanOuts["tee"].Dispatched != 2 {
		t.Errorf("fanout stats = %+v; want in=1 dispatched=2", stats.FanOuts["tee"])
	}
	if rt.Stats().PacketsIn != 1 || rt.Stats().Dispatched != 1 {
		t.Errorf("router stats = %+v; want in=1 dispatched=1", rt.Stats())
	}
}

func TestBidirectionalClientWriteErrorEmitsReplyEOF(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer func() { _ = ln.Close() }()

	// Accept once, wait for the first byte so the client session is established,
	// and immediately reset the connection with SO_LINGER=0.
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		var one [1]byte
		_, _ = c.Read(one[:])
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.SetLinger(0)
		}
		_ = c.Close()
	}()

	cli, err := tcp.NewClient(tcp.ClientConfig{
		Name:          "up",
		RemoteAddr:    ln.Addr().String(),
		Bidirectional: true,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer func() { _ = cli.Close() }()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var eofCount int
	eofCh := make(chan *packet.Packet, 4)
	go func() {
		_ = cli.ReplyInput().Run(ctx, func(_ context.Context, pkt *packet.Packet) error {
			if pkt.EOF {
				eofCh <- pkt
			}
			return nil
		})
	}()

	clientSrc := netip.MustParseAddrPort("10.0.0.1:44444")
	// First write dials the upstream and sends the trigger byte before reset.
	if err := cli.Write(ctx, &packet.Packet{Src: clientSrc, Proto: proto.TCP, Payload: []byte("a")}); err != nil {
		t.Fatalf("initial Write: %v", err)
	}
	// Retry writes briefly to exercise either read-side or write-side reset detection.
	for range 5 {
		if err := cli.Write(ctx, &packet.Packet{Src: clientSrc, Proto: proto.TCP, Payload: []byte("b")}); err != nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	select {
	case pkt := <-eofCh:
		eofCount++
		if pkt.Dst != clientSrc {
			t.Fatalf("EOF Dst = %v; want %v", pkt.Dst, clientSrc)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for EOF after upstream reset")
	}

	// Ensure at most one EOF is emitted for the reset session.
	select {
	case extra := <-eofCh:
		t.Fatalf("received duplicate EOF packet: %+v", extra)
	case <-time.After(40 * time.Millisecond):
	}
	if eofCount != 1 {
		t.Fatalf("eofCount = %d; want 1", eofCount)
	}
}

func TestClientFailedDialDoesNotBindReplyFlow(t *testing.T) {
	// Bind and immediately close a listener to get a guaranteed refused port.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	closedAddr := ln.Addr().String()
	_ = ln.Close()

	ftbl, err := flow.NewTable(flow.TableConfig{})
	if err != nil {
		t.Fatalf("flow.NewTable: %v", err)
	}
	defer func() { _ = ftbl.Close() }()

	cli, err := tcp.NewClient(tcp.ClientConfig{
		Name:          "up",
		RemoteAddr:    closedAddr,
		Bidirectional: true,
		DialTimeout:   500 * time.Millisecond,
		Flows:         ftbl,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer func() { _ = cli.Close() }()

	clientAP := netip.MustParseAddrPort("10.0.0.1:41234")
	gwAP := netip.MustParseAddrPort("10.0.0.2:9000")
	f, _, _, err := ftbl.Track(context.Background(), flow.Tuple{Proto: proto.TCP, Src: clientAP, Dst: gwAP}, 10, nil)
	if err != nil {
		t.Fatalf("Track: %v", err)
	}

	if err := cli.Write(context.Background(), &packet.Packet{
		Src:     clientAP,
		Dst:     gwAP,
		Proto:   proto.TCP,
		Payload: []byte("hi"),
		Flow:    f,
	}); err == nil {
		t.Fatal("expected dial failure")
	}

	targetAP := netip.MustParseAddrPort(closedAddr)
	if _, _, ok := ftbl.Lookup(flow.Tuple{Proto: proto.TCP, Src: targetAP, Dst: clientAP}); ok {
		t.Fatal("reply flow alias must not be bound when dial fails")
	}
}

func TestOneWayClientReapsPeerClosedConnWithoutDroppingNextWrite(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer func() { _ = ln.Close() }()

	received := make(chan string, 2)
	go func() {
		for range 2 {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			buf := make([]byte, 32)
			n, _ := c.Read(buf)
			received <- string(buf[:n])
			// Server closes immediately after reading the first message.
			_ = c.Close()
		}
	}()

	cli, err := tcp.NewClient(tcp.ClientConfig{
		Name:       "oneway",
		RemoteAddr: ln.Addr().String(),
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer func() { _ = cli.Close() }()

	if err := cli.Write(context.Background(), &packet.Packet{Payload: []byte("first")}); err != nil {
		t.Fatalf("first Write: %v", err)
	}
	if got := <-received; got != "first" {
		t.Fatalf("first received = %q; want first", got)
	}

	// Wait briefly for drainOneWayLoop to observe peer FIN and evict the dead socket.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if m := cli.Metrics(); len(m) == 1 && m[0].Value == 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if m := cli.Metrics(); len(m) != 1 || m[0].Value != 0 {
		t.Fatalf("expected peer-closed one-way session to be reaped, metrics=%+v", m)
	}

	// Second write must cleanly redial and deliver "second" without silent loss.
	if err := cli.Write(context.Background(), &packet.Packet{Payload: []byte("second")}); err != nil {
		t.Fatalf("second Write: %v", err)
	}
	if got := <-received; got != "second" {
		t.Fatalf("second received = %q; want second", got)
	}
}

func TestBidirectionalWriteErrorDoesNotBlockOnFullReplyQueue(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer func() { _ = ln.Close() }()

	// Upstream floods replies so the unattached 1-slot reply shard fills up,
	// then resets the connection so subsequent writes fail.
	serverReady := make(chan struct{})
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		tc := conn.(*net.TCPConn)
		_ = tc.SetLinger(0)
		_, _ = tc.Write([]byte("fill-1"))
		time.Sleep(10 * time.Millisecond)
		_, _ = tc.Write([]byte("fill-2"))
		time.Sleep(10 * time.Millisecond)
		close(serverReady)
		// Keep connection open long enough for reply shard to fill, then RST.
		time.Sleep(30 * time.Millisecond)
	}()

	cli, err := tcp.NewClient(tcp.ClientConfig{
		Name:            "bi-full-reply",
		RemoteAddr:      ln.Addr().String(),
		Bidirectional:   true,
		ReplyBufferSize: 1,
		SessionTimeout:  200 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer func() { _ = cli.Close() }()

	src := netip.MustParseAddrPort("10.0.0.9:12345")
	if err := cli.Write(context.Background(), &packet.Packet{
		Src:     src,
		Proto:   proto.TCP,
		Payload: []byte("init"),
	}); err != nil {
		t.Fatalf("initial Write: %v", err)
	}
	<-serverReady
	time.Sleep(60 * time.Millisecond)

	// Force a write failure (broken pipe / RST or canceled ctx) without any ReplyInput() reader.
	done := make(chan error, 1)
	go func() {
		var writeErr error
		for range 5 {
			writeErr = cli.Write(context.Background(), &packet.Packet{
				Src:     src,
				Proto:   proto.TCP,
				Payload: bytes.Repeat([]byte("x"), 1024),
			})
			if writeErr != nil {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		done <- writeErr
	}()

	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected write error after upstream RST")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Client.Write deadlocked on full reply queue during write error")
	}
}
