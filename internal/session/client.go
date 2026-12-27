package session

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/mazdakn/darkoob/internal/netutil"
	"github.com/mazdakn/darkoob/net/flow"
	"github.com/mazdakn/darkoob/net/packet"
	"github.com/mazdakn/darkoob/net/proto"
)

// ResolveRemoteAddr resolves a static TCP or UDP remote host:port into a
// canonical AddrPort with a non-zero port.
func ResolveRemoteAddr(network, raw string) (netip.AddrPort, error) {
	if raw == "" {
		return netip.AddrPort{}, nil
	}
	var ap netip.AddrPort
	switch network {
	case "tcp":
		addr, err := net.ResolveTCPAddr("tcp", raw)
		if err != nil {
			return netip.AddrPort{}, fmt.Errorf("resolve remote addr %q: %w", raw, err)
		}
		ap = addr.AddrPort()
	case "udp":
		addr, err := net.ResolveUDPAddr("udp", raw)
		if err != nil {
			return netip.AddrPort{}, fmt.Errorf("resolve remote addr %q: %w", raw, err)
		}
		ap = addr.AddrPort()
	default:
		return netip.AddrPort{}, fmt.Errorf("unsupported network %q", network)
	}
	ap = netutil.NormalizeAddrPort(ap)
	if !ap.IsValid() || ap.Port() == 0 {
		return netip.AddrPort{}, fmt.Errorf("resolve remote addr %q: invalid destination %v", raw, ap)
	}
	return ap, nil
}

// ValidateClientConfig validates the shared fields of TCP and UDP client
// configurations without resolving DNS or opening sockets.
func ValidateClientConfig(label, remoteAddr string, usePacketDst bool, sessionTimeout time.Duration, maxSessions, readBuf, replyBuf int) error {
	if remoteAddr == "" && !usePacketDst {
		return fmt.Errorf("%s requires RemoteAddr or UsePacketDst", label)
	}
	if remoteAddr != "" {
		if err := netutil.ValidateHostPort(remoteAddr, false, false); err != nil {
			return fmt.Errorf("%s remote: %w", label, err)
		}
	}
	if sessionTimeout < 0 {
		return fmt.Errorf("session timeout must be positive, got %v", sessionTimeout)
	}
	if maxSessions < 0 {
		return fmt.Errorf("max sessions must be non-negative, got %d", maxSessions)
	}
	if readBuf < 0 {
		return fmt.Errorf("read buffer size must be positive, got %d", readBuf)
	}
	if replyBuf < 0 {
		return fmt.Errorf("reply buffer size must be positive, got %d", replyBuf)
	}
	return nil
}

// PrepareClientWrite runs the standard nil-packet, context-cancellation, and
// destination-address checks shared by TCP and UDP Client.Write.
func PrepareClientWrite(label, name string, ctx context.Context, pkt *packet.Packet, usePacketDst bool, remoteAddr netip.AddrPort) (netip.AddrPort, error) {
	if pkt == nil {
		return netip.AddrPort{}, fmt.Errorf("%s %q: nil packet", label, name)
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return netip.AddrPort{}, err
		}
	}
	if usePacketDst && pkt.Dst.IsValid() && pkt.Dst.Port() != 0 {
		return netutil.NormalizeAddrPort(pkt.Dst), nil
	}
	if remoteAddr.IsValid() {
		return remoteAddr, nil
	}
	return netip.AddrPort{}, fmt.Errorf("%s %q: no valid destination address", label, name)
}

// BindReplyFlow registers the asymmetric reverse tuple for a NAT/proxy client
// session when flow tracking is enabled on pkt.
func BindReplyFlow(flows *flow.Table, pkt *packet.Packet, p proto.Proto, target, client netip.AddrPort) {
	if flows != nil && pkt.Flow != nil {
		flows.BindReplyTuple(pkt.Flow, flow.Tuple{
			Proto: p,
			Src:   target,
			Dst:   client,
		})
	}
}

// ClientStatus formats the standard startup log message and attributes for
// TCP and UDP client modules.
func ClientStatus(msg string, remoteAddr netip.AddrPort, bidirectional bool) (string, []slog.Attr) {
	remote := "packet_dst"
	if remoteAddr.IsValid() {
		remote = remoteAddr.String()
	}
	return msg, []slog.Attr{
		slog.String("remote", remote),
		slog.Bool("bidirectional", bidirectional),
	}
}

// BufferPool pools fixed-size byte slices for session read loops, falling back
// to a direct allocation when a caller requests a non-default size.
type BufferPool struct {
	size int
	pool sync.Pool
}

// NewBufferPool constructs a BufferPool for slices of size bytes.
func NewBufferPool(size int) *BufferPool {
	return &BufferPool{
		size: size,
		pool: sync.Pool{
			New: func() any {
				b := make([]byte, size)
				return &b
			},
		},
	}
}

// Get returns a byte slice of length size and a release function that returns
// it to the pool when it matches the pool's fixed size.
func (p *BufferPool) Get(size int) (buf []byte, release func()) {
	if size != p.size {
		return make([]byte, size), func() {}
	}
	bp := p.pool.Get().(*[]byte)
	return *bp, func() { p.pool.Put(bp) }
}
