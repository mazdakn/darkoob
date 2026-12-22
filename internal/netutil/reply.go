package netutil

import (
	"context"
	"fmt"

	"github.com/mazdakn/darkoob/module"
	"github.com/mazdakn/darkoob/net/packet"
)

// ReplyWriter is implemented by Input modules that accept reverse-chain
// packets on a paired "reply" Output port.
type ReplyWriter interface {
	Name() string
	Close() error
	WriteReply(ctx context.Context, pkt *packet.Packet) error
}

// ComparableReplyWriter constrains ReplyOutput type arguments so ReplyOutput
// values remain comparable (required by Engine's module deduplication).
type ComparableReplyWriter interface {
	comparable
	ReplyWriter
}

// ReplyOutput is a comparable value-type module.Output adapter forwarding
// Write calls to a parent ReplyWriter (io/tcp.Server, io/udp.Server,
// io/tun.Device).
type ReplyOutput[T ComparableReplyWriter] struct {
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

// ReplyOutputPort resolves the standard "reply" output port for a ReplyWriter.
func ReplyOutputPort[T ComparableReplyWriter](label string, parent T, portName string) (module.Output, error) {
	switch portName {
	case "reply":
		return ReplyOutput[T]{Parent: parent}, nil
	default:
		return nil, fmt.Errorf("%s %q: unknown output port %q (supported: reply)", label, parent.Name(), portName)
	}
}
