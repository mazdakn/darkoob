// Package echo provides a Transformer module that turns incoming packets around
// by swapping source and destination endpoints (and interfaces), optionally
// prepending a prefix to the payload.
package echo

import (
	"bytes"
	"context"
	"fmt"

	"github.com/mazdakn/darkoob/module"
	"github.com/mazdakn/darkoob/net/packet"
)

// Option configures an Echo transformer.
type Option func(*Echo)

// WithName sets the module name returned by Echo.Name.
func WithName(name string) Option {
	return func(e *Echo) {
		if name != "" {
			e.name = name
		}
	}
}

// WithPrefix configures an optional byte prefix prepended to every echoed
// packet's payload.
func WithPrefix(prefix []byte) Option {
	return func(e *Echo) {
		e.prefix = bytes.Clone(prefix)
	}
}

// Echo implements module.Transformer by swapping pkt.Src with pkt.Dst (and
// pkt.IngressIface with pkt.EgressIface) so downstream reply outputs send the
// packet back to its sender.
type Echo struct {
	name   string
	prefix []byte
}

var _ module.Transformer = (*Echo)(nil)

// New creates an Echo transformer with the supplied options.
func New(opts ...Option) *Echo {
	e := &Echo{name: "echo"}
	for _, opt := range opts {
		if opt != nil {
			opt(e)
		}
	}
	return e
}

// Name returns the transformer's module name.
func (e *Echo) Name() string {
	return e.name
}

// Process swaps source and destination metadata on pkt and optionally prepends
// the configured prefix to pkt.Payload.
func (e *Echo) Process(_ context.Context, pkt *packet.Packet) (*packet.Packet, module.Action, error) {
	if pkt == nil {
		return nil, module.Drop, fmt.Errorf("echo %q: nil packet", e.name)
	}

	pkt.Src, pkt.Dst = pkt.Dst, pkt.Src
	pkt.IngressIface, pkt.EgressIface = pkt.EgressIface, pkt.IngressIface

	if len(e.prefix) > 0 {
		out := make([]byte, len(e.prefix)+len(pkt.Payload))
		copy(out, e.prefix)
		copy(out[len(e.prefix):], pkt.Payload)
		pkt.Payload = out
		if pkt.Size == 0 {
			pkt.Size = uint32(len(out))
		} else {
			pkt.Size += uint32(len(e.prefix))
		}
	}

	return pkt, module.Continue, nil
}
