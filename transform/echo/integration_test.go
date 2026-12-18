package echo_test

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/mazdakn/darkoob/engine"
	"github.com/mazdakn/darkoob/io/udpserver"
	"github.com/mazdakn/darkoob/module"
	"github.com/mazdakn/darkoob/transform/echo"
)

func TestEndToEndUDPEcho(t *testing.T) {
	srv, err := udpserver.New(udpserver.Config{ListenAddr: "127.0.0.1:0"})
	if err != nil {
		t.Fatalf("udpserver.New: %v", err)
	}

	echoTx := echo.New(echo.Config{})

	ch, err := engine.NewChain(engine.ChainConfig{
		Name:         "echo",
		Transformers: []module.Transformer{echoTx},
		Output:       srv.ReplyOutput(),
	})
	if err != nil {
		t.Fatalf("NewChain: %v", err)
	}

	eng := engine.New(engine.Config{})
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
