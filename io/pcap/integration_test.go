package pcap_test

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mazdakn/darkoob/engine"
	"github.com/mazdakn/darkoob/io/pcap"
	"github.com/mazdakn/darkoob/io/udpclient"
	"github.com/mazdakn/darkoob/io/udpserver"
	"github.com/mazdakn/darkoob/module"
)

func TestEndToEndUDPProxyWithPCAPTap(t *testing.T) {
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

	pcapPath := filepath.Join(t.TempDir(), "tap.pcap")
	pcapOut, err := pcap.New(pcap.Config{Path: pcapPath, Sync: true})
	if err != nil {
		t.Fatalf("pcap.New: %v", err)
	}

	fo, err := engine.NewFanOut(engine.FanOutConfig{
		Name:     "tap-fanout",
		Branches: []module.Output{cli, pcapOut},
	})
	if err != nil {
		t.Fatalf("NewFanOut: %v", err)
	}
	fwd, err := engine.NewChain(engine.ChainConfig{Name: "forward", Output: fo})
	if err != nil {
		t.Fatalf("NewChain: %v", err)
	}

	eng := engine.New(engine.Config{})
	if err := eng.AddChain(fwd); err != nil {
		t.Fatalf("AddChain: %v", err)
	}
	if err := eng.Bind(srv, "forward"); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	if err := eng.Start(context.Background()); err != nil {
		t.Fatalf("Engine.Start: %v", err)
	}

	sender, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP sender: %v", err)
	}
	defer func() { _ = sender.Close() }()

	if _, err := sender.WriteToUDPAddrPort([]byte("tap-payload"), srv.Addr()); err != nil {
		t.Fatalf("sender write: %v", err)
	}

	_ = sink.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 64)
	n, _, err := sink.ReadFromUDPAddrPort(buf)
	if err != nil {
		t.Fatalf("sink read: %v", err)
	}
	if string(buf[:n]) != "tap-payload" {
		t.Fatalf("sink got %q; want tap-payload", buf[:n])
	}

	// 24-byte global header + 16-byte record header + 20-byte IPv4 + 8-byte UDP + 11-byte payload = 79 bytes.
	wantSize := 24 + 16 + 20 + 8 + len("tap-payload")
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if info, err := os.Stat(pcapPath); err == nil && int(info.Size()) >= wantSize {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	stopCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := eng.Stop(stopCtx); err != nil {
		t.Fatalf("Engine.Stop: %v", err)
	}

	data, err := os.ReadFile(pcapPath)
	if err != nil {
		t.Fatalf("ReadFile pcap: %v", err)
	}
	if len(data) != wantSize {
		t.Fatalf("pcap file size = %d; want %d", len(data), wantSize)
	}
}
