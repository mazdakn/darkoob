package udpclient_test

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/mazdakn/darkoob/engine"
	"github.com/mazdakn/darkoob/io/udpclient"
	"github.com/mazdakn/darkoob/io/udpserver"
	"github.com/mazdakn/darkoob/module"
	"github.com/mazdakn/darkoob/transform/filter"
)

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

	srv, err := udpserver.New(udpserver.Config{ListenAddr: "127.0.0.1:0"})
	if err != nil {
		t.Fatalf("udpserver.New: %v", err)
	}
	cli, err := udpclient.New(udpclient.Config{
		RemoteAddr:     upstream.LocalAddr().String(),
		Bidirectional:  true,
		SessionTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("udpclient.New: %v", err)
	}

	dropFwd, _ := filter.NewRule(filter.RuleConfig{Payload: "DROP_REQ", Action: filter.Drop})
	fwdFilter, _ := filter.New(filter.Config{Rules: []*filter.Rule{dropFwd}})

	dropRev, _ := filter.NewRule(filter.RuleConfig{Payload: "DROP_RESP", Action: filter.Drop})
	revFilter, _ := filter.New(filter.Config{Rules: []*filter.Rule{dropRev}})

	fwdChain, _ := engine.NewChain(engine.ChainConfig{
		Name:         "forward",
		Transformers: []module.Transformer{fwdFilter},
		Output:       cli,
	})
	revChain, _ := engine.NewChain(engine.ChainConfig{
		Name:         "reverse",
		Transformers: []module.Transformer{revFilter},
		Output:       srv.ReplyOutput(),
	})

	eng := engine.New(engine.Config{})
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
