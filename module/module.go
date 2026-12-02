// Package module defines the core interfaces implemented by darkoob pipeline
// components: Input I/O sources, synchronous Transformers, and Output sinks.
package module

import (
	"context"
	"fmt"

	"github.com/mazdakn/darkoob/net/packet"
)

// Action directs how a Chain proceeds after a Transformer processes a packet.
type Action uint8

const (
	// Continue passes the packet to the next stage in the Chain.
	Continue Action = iota
	// Drop halts Chain evaluation immediately and discards the packet.
	Drop
)

// String returns the human-readable name of the action.
func (a Action) String() string {
	switch a {
	case Continue:
		return "Continue"
	case Drop:
		return "Drop"
	default:
		return fmt.Sprintf("Action(%d)", a)
	}
}

// EmitFunc delivers a packet from an Input into the engine's execution graph.
type EmitFunc func(ctx context.Context, pkt *packet.Packet) error

// Input produces packets and emits them until ctx is canceled or a fatal error
// occurs. Modules holding sockets or other resources may also implement
// io.Closer; Engine closes them during shutdown.
type Input interface {
	Name() string
	Run(ctx context.Context, emit EmitFunc) error
}

// Transformer inspects, filters, or mutates a packet synchronously inside a
// Chain. Returning Drop or a nil packet stops further Chain evaluation.
// Implementations must be safe for concurrent use if bound to multiple
// goroutines.
type Transformer interface {
	Name() string
	Process(ctx context.Context, pkt *packet.Packet) (*packet.Packet, Action, error)
}

// Output consumes packets at the end of a Chain or FanOut branch.
type Output interface {
	Name() string
	Write(ctx context.Context, pkt *packet.Packet) error
}

// InputPorts is an optional interface implemented by modules that expose
// secondary named Input endpoints (e.g. "reply" on a bidirectional client).
type InputPorts interface {
	InputPort(name string) (Input, error)
}

// OutputPorts is an optional interface implemented by modules that expose
// secondary named Output endpoints (e.g. "reply" on a bidirectional server).
type OutputPorts interface {
	OutputPort(name string) (Output, error)
}

// TransformerFunc adapts a plain function to the Transformer interface.
type TransformerFunc struct {
	name string
	fn   func(ctx context.Context, pkt *packet.Packet) (*packet.Packet, Action, error)
}

// NewTransformerFunc constructs a named Transformer backed by fn.
func NewTransformerFunc(name string, fn func(ctx context.Context, pkt *packet.Packet) (*packet.Packet, Action, error)) *TransformerFunc {
	return &TransformerFunc{name: name, fn: fn}
}

func (f *TransformerFunc) Name() string { return f.name }

func (f *TransformerFunc) Process(ctx context.Context, pkt *packet.Packet) (*packet.Packet, Action, error) {
	return f.fn(ctx, pkt)
}

// OutputFunc adapts a plain function to the Output interface.
type OutputFunc struct {
	name string
	fn   func(ctx context.Context, pkt *packet.Packet) error
}

// NewOutputFunc constructs a named Output backed by fn.
func NewOutputFunc(name string, fn func(ctx context.Context, pkt *packet.Packet) error) *OutputFunc {
	return &OutputFunc{name: name, fn: fn}
}

func (f *OutputFunc) Name() string { return f.name }

func (f *OutputFunc) Write(ctx context.Context, pkt *packet.Packet) error {
	return f.fn(ctx, pkt)
}
