// Package echo provides a Transformer module that turns incoming packets around
// by swapping source and destination endpoints (and interfaces), optionally
// prepending a prefix to the payload.
package echo

import (
	"bytes"
	"context"
	"fmt"

	"github.com/mazdakn/darkoob/engine"
	"github.com/mazdakn/darkoob/net/flow"
	"github.com/mazdakn/darkoob/net/packet"
)

// Config configures an Echo transformer. Zero values apply safe defaults.
type Config struct {
	Name   string
	Prefix []byte
}

// Echo implements engine.Transformer by swapping pkt.Src with pkt.Dst (and
// pkt.IngressIface with pkt.EgressIface) so downstream reply outputs send the
// packet back to its sender.
type Echo struct {
	name   string
	prefix []byte
}

var (
	_ engine.Transformer        = (*Echo)(nil)
	_ engine.ControlTransformer = (*Echo)(nil)
)

// New creates an Echo transformer with the supplied configuration.
func New(cfg Config) *Echo {
	if cfg.Name == "" {
		cfg.Name = "echo"
	}
	return &Echo{
		name:   cfg.Name,
		prefix: bytes.Clone(cfg.Prefix),
	}
}

// Name returns the transformer's module name.
func (e *Echo) Name() string {
	return e.name
}

// Process swaps source and destination metadata on pkt and optionally prepends
// the configured prefix to pkt.Payload.
func (e *Echo) Process(_ context.Context, pkt *packet.Packet) (*packet.Packet, engine.Action, error) {
	if pkt == nil {
		return nil, engine.Drop, fmt.Errorf("echo %q: nil packet", e.name)
	}

	pkt.Src, pkt.Dst = pkt.Dst, pkt.Src
	pkt.IngressIface, pkt.EgressIface = pkt.EgressIface, pkt.IngressIface
	if pkt.Flow != nil {
		switch pkt.Direction {
		case flow.DirForward:
			pkt.Direction = flow.DirReverse
		case flow.DirReverse:
			pkt.Direction = flow.DirForward
		}
	}
	pkt.InvalidateCaptureRaw()

	if !pkt.EOF && len(e.prefix) > 0 {
		buf := make([]byte, len(e.prefix)+len(pkt.Payload))
		copy(buf, e.prefix)
		copy(buf[len(e.prefix):], pkt.Payload)
		pkt.SetPayloadOwned(buf)
	}

	return pkt, engine.Continue, nil
}

// ProcessControl implements engine.ControlTransformer by swapping endpoints
// on transport control packets (such as TCP EOF) without prepending Prefix.
func (e *Echo) ProcessControl(ctx context.Context, pkt *packet.Packet) (*packet.Packet, engine.Action, error) {
	return e.Process(ctx, pkt)
}
