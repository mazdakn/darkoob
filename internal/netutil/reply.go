package netutil

import (
	"context"

	"github.com/mazdakn/darkoob/net/packet"
)

// ReplyWriter is implemented by Input modules that accept reverse-chain
// packets on a paired ReplyOutput.
type ReplyWriter interface {
	Name() string
	Close() error
	WriteReply(ctx context.Context, pkt *packet.Packet) error
}

// comparableReplyWriter constrains ReplyOutput type arguments so ReplyOutput
// values remain comparable (required by Engine's module deduplication).
type comparableReplyWriter interface {
	comparable
	ReplyWriter
}

// ReplyOutput is a comparable value-type engine.Output adapter forwarding
// Write calls to a parent ReplyWriter (modules/io/tcp.Server,
// modules/io/udp.Server, modules/io/tun.Device).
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
