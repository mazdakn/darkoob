package engine_test

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/mazdakn/darkoob/engine"
	"github.com/mazdakn/darkoob/io/udpclient"
	"github.com/mazdakn/darkoob/io/udpserver"
	"github.com/mazdakn/darkoob/module"
	"github.com/mazdakn/darkoob/net/packet"
	"github.com/mazdakn/darkoob/net/proto"
	"github.com/mazdakn/darkoob/transform/filter"
)

func TestEndToEndUnidirectionalUDPPipeline(t *testing.T) {
	// Target UDP receiver.
	sink, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP sink: %v", err)
	}
	defer func() { _ = sink.Close() }()

	// Build darkoob pipeline: udpserver -> filter -> udpclient.
	srv, err := udpserver.New(udpserver.Config{ListenAddr: "127.0.0.1:0"})
	if err != nil {
		t.Fatalf("udpserver.New: %v", err)
	}
	cli, err := udpclient.New(udpclient.Config{RemoteAddr: sink.LocalAddr().String()})
	if err != nil {
		t.Fatalf("udpclient.New: %v", err)
	}

	dropRule, err := filter.NewRule(filter.RuleConfig{
		Name:    "drop-secret",
		Protos:  []proto.Proto{proto.UDP},
		Payload: "BLOCK",
		Action:  filter.Drop,
	})
	if err != nil {
		t.Fatalf("NewRule: %v", err)
	}
	pktFilter, err := filter.New(filter.Config{
		Name:          "ingress-filter",
		DefaultAction: filter.Accept,
		Rules:         []*filter.Rule{dropRule},
	})
	if err != nil {
		t.Fatalf("filter.New: %v", err)
	}

	fwdChain, err := engine.NewChain(engine.ChainConfig{
		Name:         "forward",
		Transformers: []module.Transformer{pktFilter},
		Output:       cli,
	})
	if err != nil {
		t.Fatalf("NewChain: %v", err)
	}

	eng := engine.New(engine.Config{})
	if err := eng.AddChain(fwdChain); err != nil {
		t.Fatalf("AddChain: %v", err)
	}
	if err := eng.Bind(srv, "forward"); err != nil {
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

	sender, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP sender: %v", err)
	}
	defer func() { _ = sender.Close() }()

	// Send one blocked datagram and two allowed datagrams.
	for _, msg := range []string{"BLOCK-this", "hello-1", "hello-2"} {
		if _, err := sender.WriteToUDPAddrPort([]byte(msg), srv.Addr()); err != nil {
			t.Fatalf("sender write %q: %v", msg, err)
		}
	}

	buf := make([]byte, 256)
	var received []string
	for range 2 {
		_ = sink.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _, err := sink.ReadFromUDPAddrPort(buf)
		if err != nil {
			t.Fatalf("sink read: %v", err)
		}
		received = append(received, string(buf[:n]))
	}

	if received[0] != "hello-1" || received[1] != "hello-2" {
		t.Fatalf("received = %v; want [hello-1 hello-2]", received)
	}

	// Stop the engine before asserting final counters so the chain worker has
	// finished updating PacketsOut after writing the final UDP datagram.
	stopCtx, cancelStop := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancelStop()
	if err := eng.Stop(stopCtx); err != nil {
		t.Fatalf("Engine.Stop: %v", err)
	}

	if dropRule.PacketCount() != 1 {
		t.Errorf("dropRule.PacketCount() = %d; want 1", dropRule.PacketCount())
	}
	stats := eng.Stats().Chains["forward"]
	if stats.PacketsIn != 3 || stats.PacketsOut != 2 || stats.PacketsDropped != 1 {
		t.Errorf("unexpected forward chain stats: %+v", stats)
	}
}

func TestEndToEndUDPFanOut(t *testing.T) {
	sink, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP sink: %v", err)
	}
	defer func() { _ = sink.Close() }()

	srv, err := udpserver.New(udpserver.Config{ListenAddr: "127.0.0.1:0"})
	if err != nil {
		t.Fatalf("udpserver.New: %v", err)
	}
	cli, err := udpclient.New(udpclient.Config{RemoteAddr: sink.LocalAddr().String()})
	if err != nil {
		t.Fatalf("udpclient.New: %v", err)
	}

	tapCh := make(chan string, 4)
	tapOut := &chanOutput{name: "tap", ch: tapCh}

	fo, err := engine.NewFanOut(engine.FanOutConfig{
		Name:     "udp-tee",
		Branches: []module.Output{cli, tapOut},
	})
	if err != nil {
		t.Fatalf("NewFanOut: %v", err)
	}
	ch, err := engine.NewChain(engine.ChainConfig{Name: "ingress", Output: fo})
	if err != nil {
		t.Fatalf("NewChain: %v", err)
	}

	eng := engine.New(engine.Config{})
	_ = eng.AddChain(ch)
	_ = eng.Bind(srv, "ingress")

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

	sender, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP sender: %v", err)
	}
	defer func() { _ = sender.Close() }()

	if _, err := sender.WriteToUDPAddrPort([]byte("fanout-msg"), srv.Addr()); err != nil {
		t.Fatalf("sender write: %v", err)
	}

	_ = sink.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 64)
	n, _, err := sink.ReadFromUDPAddrPort(buf)
	if err != nil {
		t.Fatalf("sink read: %v", err)
	}
	if string(buf[:n]) != "fanout-msg" {
		t.Errorf("udp sink got %q; want fanout-msg", buf[:n])
	}

	select {
	case got := <-tapCh:
		if got != "fanout-msg" {
			t.Errorf("tap got %q; want fanout-msg", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for tap branch")
	}
}

type chanOutput struct {
	name string
	ch   chan<- string
}

func (c *chanOutput) Name() string { return c.name }
func (c *chanOutput) Write(_ context.Context, pkt *packet.Packet) error {
	c.ch <- string(pkt.Payload)
	return nil
}
