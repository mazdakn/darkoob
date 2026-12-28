package udp_test

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/mazdakn/darkoob/modules/io/udp"
	"github.com/mazdakn/darkoob/net/packet"
	"github.com/mazdakn/darkoob/net/proto"
)

func TestClientStatelessForward(t *testing.T) {
	sink, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP sink: %v", err)
	}
	defer func() { _ = sink.Close() }()

	client, err := udp.NewClient(udp.ClientConfig{
		Name:       "out-udp",
		RemoteAddr: sink.LocalAddr().String(),
	})
	if err != nil {
		t.Fatalf("udp.NewClient: %v", err)
	}
	defer func() { _ = client.Close() }()

	if client.Name() != "out-udp" {
		t.Fatalf("Name() = %q; want out-udp", client.Name())
	}
	if metrics := client.Metrics(); metrics != nil {
		t.Fatalf("stateless UDP client Metrics() = %+v; want nil", metrics)
	}

	pkt := &packet.Packet{
		Proto:   proto.UDP,
		Payload: []byte("hello-udp"),
		Size:    9,
	}
	if err := client.Write(context.Background(), pkt); err != nil {
		t.Fatalf("Write: %v", err)
	}

	_ = sink.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 64)
	n, _, err := sink.ReadFromUDPAddrPort(buf)
	if err != nil {
		t.Fatalf("sink read: %v", err)
	}
	if string(buf[:n]) != "hello-udp" {
		t.Errorf("received = %q; want hello-udp", buf[:n])
	}

	// Verify concurrent stateless writes across the socket pool succeed cleanly.
	const numWorkers = 8
	var wg sync.WaitGroup
	for range numWorkers {
		wg.Go(func() {
			if err := client.Write(context.Background(), pkt); err != nil {
				t.Errorf("concurrent stateless Write: %v", err)
			}
		})
	}
	wg.Wait()
	for i := range numWorkers {
		_ = sink.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _, err := sink.ReadFromUDPAddrPort(buf)
		if err != nil {
			t.Fatalf("sink read %d: %v", i, err)
		}
		if string(buf[:n]) != "hello-udp" {
			t.Fatalf("received[%d] = %q; want hello-udp", i, buf[:n])
		}
	}
}

func TestClientBidirectionalSessionsAndReaping(t *testing.T) {
	// Echo UDP upstream server.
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
			_, _ = upstream.WriteToUDPAddrPort(append([]byte("echo:"), buf[:n]...), from)
		}
	}()

	client, err := udp.NewClient(udp.ClientConfig{
		RemoteAddr:     upstream.LocalAddr().String(),
		Bidirectional:  true,
		SessionTimeout: 80 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("udp.NewClient: %v", err)
	}
	defer func() { _ = client.Close() }()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	replyCh := make(chan *packet.Packet, 4)
	errCh := make(chan error, 1)
	go func() {
		errCh <- client.ReplyInput().Run(ctx, func(_ context.Context, pkt *packet.Packet) error {
			replyCh <- pkt
			return nil
		})
	}()

	clientSrc := netip.MustParseAddrPort("127.0.0.1:42424")
	pkt := &packet.Packet{
		Src:     clientSrc,
		Proto:   proto.UDP,
		Payload: []byte("world"),
		Size:    5,
	}
	if err := client.Write(ctx, pkt); err != nil {
		t.Fatalf("Write: %v", err)
	}

	var reply *packet.Packet
	select {
	case reply = <-replyCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for upstream reply")
	}

	if string(reply.Payload) != "echo:world" {
		t.Errorf("reply payload = %q; want echo:world", reply.Payload)
	}
	if reply.Dst != clientSrc {
		t.Errorf("reply Dst = %v; want %v", reply.Dst, clientSrc)
	}
	if client.SessionCount() != 1 {
		t.Errorf("SessionCount = %d; want 1", client.SessionCount())
	}
	if metrics := client.Metrics(); len(metrics) != 1 || metrics[0].Name != "darkoob_udp_client_sessions_active" || metrics[0].Value != 1 {
		t.Errorf("unexpected bidirectional UDP client metrics: %+v", metrics)
	}

	// Wait for idle session to be reaped.
	deadline := time.Now().Add(2 * time.Second)
	for client.SessionCount() != 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if client.SessionCount() != 0 {
		t.Errorf("SessionCount after idle timeout = %d; want 0", client.SessionCount())
	}

	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("ReplyInput.Run error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for ReplyInput.Run to exit")
	}
}

func TestClientValidation(t *testing.T) {
	if _, err := udp.NewClient(udp.ClientConfig{}); err == nil {
		t.Error("NewClient() without remote addr or UsePacketDst expected error")
	}
	if _, err := udp.NewClient(udp.ClientConfig{RemoteAddr: "127.0.0.1:9000", SessionTimeout: -time.Second}); err == nil {
		t.Error("negative SessionTimeout expected error")
	}
	if _, err := udp.NewClient(udp.ClientConfig{RemoteAddr: "127.0.0.1:9000", MaxSessions: -1}); err == nil {
		t.Error("MaxSessions(-1) expected error")
	}
}

func TestClientMaxSessionsAndReapUnblocksFullReplies(t *testing.T) {
	upstream, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP upstream: %v", err)
	}
	defer func() { _ = upstream.Close() }()

	// Echo 3 replies per request so a reply buffer of 1 fills up and blocks
	// readUpstreamLoop when the consumer is stalled.
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := upstream.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			for range 3 {
				_, _ = upstream.WriteToUDPAddrPort(buf[:n], from)
			}
		}
	}()

	client, err := udp.NewClient(udp.ClientConfig{
		RemoteAddr:      upstream.LocalAddr().String(),
		Bidirectional:   true,
		SessionTimeout:  60 * time.Millisecond,
		ReplyBufferSize: 1,
		MaxSessions:     2,
	})
	if err != nil {
		t.Fatalf("udp.NewClient: %v", err)
	}
	defer func() { _ = client.Close() }()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Stall emit so the reply channel fills up while the idle reaper still runs.
	unblockEmit := make(chan struct{})
	replyDone := make(chan error, 1)
	go func() {
		replyDone <- client.ReplyInput().Run(ctx, func(_ context.Context, _ *packet.Packet) error {
			select {
			case <-unblockEmit:
			case <-ctx.Done():
			}
			return nil
		})
	}()

	sendFrom := func(ap string) error {
		return client.Write(ctx, &packet.Packet{
			Src:     netip.MustParseAddrPort(ap),
			Proto:   proto.UDP,
			Payload: []byte("ping"),
			Size:    4,
		})
	}

	if err := sendFrom("127.0.0.1:41001"); err != nil {
		t.Fatalf("session 1 write: %v", err)
	}
	if err := sendFrom("127.0.0.1:41002"); err != nil {
		t.Fatalf("session 2 write: %v", err)
	}
	// Third distinct client must hit max_sessions limit.
	if err := sendFrom("127.0.0.1:41003"); err == nil {
		t.Fatal("expected error when max_sessions limit (2) is exceeded")
	}

	// Wait for idle sessions to be reaped while reply channel is full;
	// readUpstreamLoop must exit via sess.closed without hanging.
	deadline := time.Now().Add(2 * time.Second)
	for client.SessionCount() != 0 && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if client.SessionCount() != 0 {
		t.Fatalf("SessionCount after idle timeout = %d; want 0", client.SessionCount())
	}

	close(unblockEmit)
	cancel()
	select {
	case err := <-replyDone:
		if err != nil {
			t.Fatalf("ReplyInput.Run error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for ReplyInput.Run")
	}
}

func TestClientReapsSessionsWithoutReplyInputAndEvictsOnDemand(t *testing.T) {
	upstream, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP upstream: %v", err)
	}
	defer func() { _ = upstream.Close() }()

	// Bidirectional client WITHOUT starting ReplyInput().Run().
	client, err := udp.NewClient(udp.ClientConfig{
		RemoteAddr:     upstream.LocalAddr().String(),
		Bidirectional:  true,
		SessionTimeout: 60 * time.Millisecond,
		MaxSessions:    1,
	})
	if err != nil {
		t.Fatalf("udp.NewClient: %v", err)
	}
	defer func() { _ = client.Close() }()

	sendFrom := func(ap string) error {
		return client.Write(context.Background(), &packet.Packet{
			Src:     netip.MustParseAddrPort(ap),
			Proto:   proto.UDP,
			Payload: []byte("ping"),
			Size:    4,
		})
	}

	if err := sendFrom("127.0.0.1:42001"); err != nil {
		t.Fatalf("first session write: %v", err)
	}
	if err := sendFrom("127.0.0.1:42002"); err == nil {
		t.Fatal("expected max_sessions rejection while first session is active")
	}

	// Wait past sessionTimeout; even without ReplyInput running, background
	// reaper and/or on-demand eviction must clear the expired session.
	time.Sleep(80 * time.Millisecond)
	if err := sendFrom("127.0.0.1:42002"); err != nil {
		t.Fatalf("expected expired session to be evicted on demand, got: %v", err)
	}

	// Background reaper must also reclaim the new session cleanly without ReplyInput.
	deadline := time.Now().Add(2 * time.Second)
	for client.SessionCount() != 0 && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if client.SessionCount() != 0 {
		t.Fatalf("SessionCount = %d; want 0 (reaped without ReplyInput)", client.SessionCount())
	}
}

func TestClientDropsSpoofedUpstreamReplies(t *testing.T) {
	upstream, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP upstream: %v", err)
	}
	defer func() { _ = upstream.Close() }()

	spoofer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP spoofer: %v", err)
	}
	defer func() { _ = spoofer.Close() }()

	client, err := udp.NewClient(udp.ClientConfig{
		RemoteAddr:    upstream.LocalAddr().String(),
		Bidirectional: true,
	})
	if err != nil {
		t.Fatalf("udp.NewClient: %v", err)
	}
	defer func() { _ = client.Close() }()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	replies := make(chan string, 4)
	done := make(chan error, 1)
	go func() {
		done <- client.ReplyInput().Run(ctx, func(_ context.Context, pkt *packet.Packet) error {
			replies <- string(pkt.Payload)
			return nil
		})
	}()

	if err := client.Write(ctx, &packet.Packet{
		Src:     netip.MustParseAddrPort("127.0.0.1:43001"),
		Proto:   proto.UDP,
		Payload: []byte("hello"),
	}); err != nil {
		t.Fatalf("Write: %v", err)
	}

	buf := make([]byte, 64)
	_ = upstream.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, sessAddr, err := upstream.ReadFromUDPAddrPort(buf)
	if err != nil {
		t.Fatalf("upstream read: %v", err)
	}

	// Spoofer sends a datagram to the session's ephemeral port; it must be dropped.
	if _, err := spoofer.WriteToUDPAddrPort([]byte("spoofed"), sessAddr); err != nil {
		t.Fatalf("spoofer write: %v", err)
	}
	// Legitimate upstream sends its reply.
	if _, err := upstream.WriteToUDPAddrPort([]byte("legit"), sessAddr); err != nil {
		t.Fatalf("upstream reply: %v", err)
	}

	select {
	case got := <-replies:
		if got != "legit" {
			t.Fatalf("received reply = %q; want legit (spoofed packet leaked)", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for legitimate reply")
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("ReplyInput.Run: %v", err)
	}
}

func TestClientUsePacketDstDropsSpoofedReplies(t *testing.T) {
	up1, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP up1: %v", err)
	}
	defer func() { _ = up1.Close() }()

	up2, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP up2: %v", err)
	}
	defer func() { _ = up2.Close() }()

	spoofer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP spoofer: %v", err)
	}
	defer func() { _ = spoofer.Close() }()

	client, err := udp.NewClient(udp.ClientConfig{
		UsePacketDst:  true,
		Bidirectional: true,
	})
	if err != nil {
		t.Fatalf("udp.NewClient: %v", err)
	}
	defer func() { _ = client.Close() }()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	replies := make(chan string, 4)
	done := make(chan error, 1)
	go func() {
		done <- client.ReplyInput().Run(ctx, func(_ context.Context, pkt *packet.Packet) error {
			replies <- string(pkt.Payload)
			return nil
		})
	}()

	clientSrc := netip.MustParseAddrPort("127.0.0.1:43002")
	up1Addr := up1.LocalAddr().(*net.UDPAddr).AddrPort()
	up2Addr := up2.LocalAddr().(*net.UDPAddr).AddrPort()

	// Send first datagram to up1.
	if err := client.Write(ctx, &packet.Packet{
		Src:     clientSrc,
		Dst:     up1Addr,
		Proto:   proto.UDP,
		Payload: []byte("req1"),
	}); err != nil {
		t.Fatalf("Write up1: %v", err)
	}

	buf := make([]byte, 64)
	_ = up1.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, sessAddr, err := up1.ReadFromUDPAddrPort(buf)
	if err != nil {
		t.Fatalf("up1 read: %v", err)
	}

	// Spoofer and uncontacted up2 must both be dropped before up2 is contacted.
	if _, err := spoofer.WriteToUDPAddrPort([]byte("spoofed"), sessAddr); err != nil {
		t.Fatalf("spoofer write: %v", err)
	}
	if _, err := up2.WriteToUDPAddrPort([]byte("unsolicited-up2"), sessAddr); err != nil {
		t.Fatalf("up2 unsolicited write: %v", err)
	}
	if _, err := up1.WriteToUDPAddrPort([]byte("legit1"), sessAddr); err != nil {
		t.Fatalf("up1 reply: %v", err)
	}

	select {
	case got := <-replies:
		if got != "legit1" {
			t.Fatalf("reply 1 = %q; want legit1 (spoofed/unsolicited packet leaked)", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for legit1")
	}

	// Now contact up2 on the same session; its reply must be accepted while spoofer stays dropped.
	if err := client.Write(ctx, &packet.Packet{
		Src:     clientSrc,
		Dst:     up2Addr,
		Proto:   proto.UDP,
		Payload: []byte("req2"),
	}); err != nil {
		t.Fatalf("Write up2: %v", err)
	}
	_ = up2.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, _, err := up2.ReadFromUDPAddrPort(buf); err != nil {
		t.Fatalf("up2 read: %v", err)
	}

	if _, err := spoofer.WriteToUDPAddrPort([]byte("spoofed2"), sessAddr); err != nil {
		t.Fatalf("spoofer write 2: %v", err)
	}
	if _, err := up2.WriteToUDPAddrPort([]byte("legit2"), sessAddr); err != nil {
		t.Fatalf("up2 reply: %v", err)
	}

	select {
	case got := <-replies:
		if got != "legit2" {
			t.Fatalf("reply 2 = %q; want legit2", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for legit2")
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("ReplyInput.Run: %v", err)
	}
}

func TestStatelessClientPreservesFlowSourcePortAffinity(t *testing.T) {
	upstream, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer func() { _ = upstream.Close() }()

	client, err := udp.NewClient(udp.ClientConfig{
		RemoteAddr: upstream.LocalAddr().String(),
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer func() { _ = client.Close() }()

	src := netip.MustParseAddrPort("127.0.0.1:44100")
	buf := make([]byte, 64)
	var firstRemote netip.AddrPort
	for i := range 16 {
		if err := client.Write(context.Background(), &packet.Packet{
			Src:     src,
			Proto:   proto.UDP,
			Payload: []byte("pkt"),
		}); err != nil {
			t.Fatalf("Write[%d]: %v", i, err)
		}
		_ = upstream.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, remote, err := upstream.ReadFromUDPAddrPort(buf)
		if err != nil {
			t.Fatalf("Read[%d]: %v", i, err)
		}
		if i == 0 {
			firstRemote = remote
		} else if remote != firstRemote {
			t.Fatalf("packet %d came from %v; want consistent %v for same flow", i, remote, firstRemote)
		}
	}
}
