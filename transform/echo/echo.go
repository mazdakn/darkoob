// Package echo provides a Transformer module that turns incoming packets around
// by swapping source and destination endpoints (and interfaces), optionally
// prepending a prefix to the payload.
package echo

import (
	"bytes"
	"context"
	"fmt"
	"math"

	"github.com/mazdakn/darkoob/flow"
	"github.com/mazdakn/darkoob/module"
	"github.com/mazdakn/darkoob/net/packet"
)

// Config configures an Echo transformer. Zero values apply safe defaults.
type Config struct {
	Name   string
	Prefix []byte
}

// Echo implements module.Transformer by swapping pkt.Src with pkt.Dst (and
// pkt.IngressIface with pkt.EgressIface) so downstream reply outputs send the
// packet back to its sender.
type Echo struct {
	name   string
	prefix []byte
}

var _ module.Transformer = (*Echo)(nil)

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
func (e *Echo) Process(_ context.Context, pkt *packet.Packet) (*packet.Packet, module.Action, error) {
	if pkt == nil {
		return nil, module.Drop, fmt.Errorf("echo %q: nil packet", e.name)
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

	if len(e.prefix) > 0 {
		oldLen := len(pkt.Payload)
		buf := make([]byte, len(e.prefix)+oldLen)
		copy(buf, e.prefix)
		copy(buf[len(e.prefix):], pkt.Payload)
		pkt.Payload = buf
		newLen := len(buf)
		if pkt.Size == 0 {
			pkt.Size = uint32(min(uint64(newLen), math.MaxUint32))
		} else {
			adjusted := max(int64(pkt.Size)+int64(newLen-oldLen), int64(newLen))
			pkt.Size = uint32(min(adjusted, math.MaxUint32))
		}
	}

	return pkt, module.Continue, nil
}
