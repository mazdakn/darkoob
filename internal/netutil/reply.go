package netutil

import (
	"context"
	"fmt"
	"net/netip"

	"github.com/mazdakn/darkoob/net/packet"
)

// PrepareReplyDst runs the standard nil-packet, context-cancellation, and
// destination-address validation shared by TCP and UDP Server.WriteReply.
func PrepareReplyDst(label, name string, ctx context.Context, pkt *packet.Packet) (netip.AddrPort, error) {
	if pkt == nil {
		return netip.AddrPort{}, fmt.Errorf("%s %q reply: nil packet", label, name)
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return netip.AddrPort{}, err
		}
	}
	if !pkt.Dst.IsValid() || pkt.Dst.Port() == 0 {
		return netip.AddrPort{}, fmt.Errorf("%s %q reply: invalid destination address", label, name)
	}
	return NormalizeAddrPort(pkt.Dst), nil
}

// ReplyWriter is implemented by Input modules that accept reverse-chain
// packets on a paired ReplyOutput.
type ReplyWriter interface {
	Name() string
	Close() error
	WriteReply(ctx context.Context, pkt *packet.Packet) error
}

// ControlReplyWriter is implemented by stream Input modules (such as
// modules/io/tcp.Server) whose ReplyOutput also handles transport control
// packets (e.g. pkt.EOF).
type ControlReplyWriter interface {
	ReplyWriter
	WriteReplyControl(ctx context.Context, pkt *packet.Packet) error
}

// comparableReplyWriter constrains ReplyOutput type arguments so ReplyOutput
// values remain comparable (required by Engine's module deduplication).
type comparableReplyWriter interface {
	comparable
	ReplyWriter
}

type comparableControlReplyWriter interface {
	comparable
	ControlReplyWriter
}

// ReplyOutput is a comparable value-type engine.Output adapter forwarding
// Write calls to a parent ReplyWriter (modules/io/udp.Server,
// modules/io/tun.Device).
type ReplyOutput[T comparableReplyWriter] struct {
	Parent T
}

// Name returns "<parent>-reply".
func (r ReplyOutput[T]) Name() string { return r.Parent.Name() + "-reply" }

// Close closes the parent module.
func (r ReplyOutput[T]) Close() error { return r.Parent.Close() }

// Write forwards pkt to the parent's WriteReply method.
func (r ReplyOutput[T]) Write(ctx context.Context, pkt *packet.Packet) error {
	return r.Parent.WriteReply(ctx, pkt)
}

// ControlReplyOutput is a comparable value-type engine.Output and
// engine.ControlOutput adapter forwarding both data and control packets to a
// parent ControlReplyWriter (modules/io/tcp.Server).
type ControlReplyOutput[T comparableControlReplyWriter] struct {
	ReplyOutput[T]
}

// WriteControl forwards control packets (such as pkt.EOF) to the parent's
// WriteReplyControl method.
func (r ControlReplyOutput[T]) WriteControl(ctx context.Context, pkt *packet.Packet) error {
	return r.Parent.WriteReplyControl(ctx, pkt)
}
