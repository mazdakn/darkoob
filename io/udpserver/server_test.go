package udpserver_test

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/mazdakn/darkoob/io/udpserver"
	"github.com/mazdakn/darkoob/net/packet"
	"github.com/mazdakn/darkoob/net/proto"
)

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

func TestServerValidation(t *testing.T) {
	if _, err := udpserver.New(); err == nil {
		t.Error("New() without listen addr expected error")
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
}

func TestServerMultiWorkerReceiveAndReply(t *testing.T) {
	srv, err := udpserver.New(
		udpserver.WithName("multi-udp"),
		udpserver.WithListenAddr("127.0.0.1:0"),
		udpserver.WithWorkers(4),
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
			reply := &packet.Packet{
				Src:     pkt.Dst,
				Dst:     pkt.Src,
				Proto:   proto.UDP,
				Payload: append([]byte("ok:"), pkt.Payload...),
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
				if got, want := string(buf[:n]), "ok:"+msg; got != want {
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

func TestServerRestartableRun(t *testing.T) {
	srv, err := udpserver.New(
		udpserver.WithListenAddr("127.0.0.1:0"),
	)
	if err != nil {
		t.Fatalf("udpserver.New: %v", err)
	}
	defer func() { _ = srv.Close() }()

	c1, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer func() { _ = c1.Close() }()

	ctx1, cancel1 := context.WithCancel(context.Background())
	gotCh := make(chan *packet.Packet, 4)
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Run(ctx1, func(_ context.Context, pkt *packet.Packet) error {
			gotCh <- pkt
			return nil
		})
	}()

	_, _ = c1.WriteToUDPAddrPort([]byte("from-c1"), srv.Addr())
	select {
	case pkt := <-gotCh:
		if string(pkt.Payload) != "from-c1" {
			t.Fatalf("payload = %q; want from-c1", pkt.Payload)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for c1 packet")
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
