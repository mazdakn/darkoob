package engine

import (
	"context"
	"fmt"
	"slices"
	"sync/atomic"

	"github.com/mazdakn/darkoob/module"
	"github.com/mazdakn/darkoob/net/packet"
)

// ChainStats holds atomic counter snapshots for a single Chain.
type ChainStats struct {
	Name           string
	PacketsIn      uint64
	PacketsOut     uint64
	PacketsDropped uint64
	Errors         uint64
}

// ChainConfig configures an immutable sequential Chain.
// Flow tracking is enabled by default when the Engine has a flow Table; set
// DisableFlowTracking to opt a Chain out.
type ChainConfig struct {
	Name                string
	Transformers        []module.Transformer
	Output              module.Output
	DisableFlowTracking bool
}

// Chain evaluates an immutable, ordered sequence of Transformers synchronously
// in the caller's goroutine and forwards surviving packets to its terminal
// Output. Chain itself implements module.Output so chains can be composed or
// attached as FanOut branches.
type Chain struct {
	name         string
	trackFlows   bool
	transformers []module.Transformer
	output       module.Output

	packetsIn      atomic.Uint64
	packetsOut     atomic.Uint64
	packetsDropped atomic.Uint64
	errors         atomic.Uint64
}

var _ module.Output = (*Chain)(nil)

// NewChain creates an immutable named sequential Chain.
func NewChain(cfg ChainConfig) (*Chain, error) {
	if cfg.Name == "" {
		return nil, fmt.Errorf("chain name must not be empty")
	}
	for _, t := range cfg.Transformers {
		if t == nil {
			return nil, fmt.Errorf("chain %q: transformer must not be nil", cfg.Name)
		}
	}
	return &Chain{
		name:         cfg.Name,
		trackFlows:   !cfg.DisableFlowTracking,
		transformers: slices.Clone(cfg.Transformers),
		output:       cfg.Output,
	}, nil
}

// Name returns the Chain's unique identifier.
func (c *Chain) Name() string {
	return c.name
}

// TracksFlows reports whether packets entering this Chain participate in the
// Engine's flow table when configured.
func (c *Chain) TracksFlows() bool {
	return c.trackFlows
}

// Write evaluates pkt sequentially through every transformer in the Chain and,
// if it survives, writes it to the terminal Output.
func (c *Chain) Write(ctx context.Context, pkt *packet.Packet) error {
	if pkt == nil {
		c.errors.Add(1)
		return fmt.Errorf("chain %q: nil packet", c.name)
	}

	c.packetsIn.Add(1)

	cur := pkt
	for _, t := range c.transformers {
		next, action, err := t.Process(ctx, cur)
		if err != nil {
			if !isCtxDone(err) {
				c.errors.Add(1)
			}
			return fmt.Errorf("chain %q transformer %q: %w", c.name, t.Name(), err)
		}
		if action == module.Drop || next == nil {
			c.packetsDropped.Add(1)
			return nil
		}
		cur = next
	}

	if c.output != nil {
		if err := c.output.Write(ctx, cur); err != nil {
			if !isCtxDone(err) {
				c.errors.Add(1)
			}
			return fmt.Errorf("chain %q output %q: %w", c.name, c.output.Name(), err)
		}
	}

	c.packetsOut.Add(1)
	return nil
}

// Stats returns a point-in-time snapshot of the Chain's packet counters.
func (c *Chain) Stats() ChainStats {
	return ChainStats{
		Name:           c.name,
		PacketsIn:      c.packetsIn.Load(),
		PacketsOut:     c.packetsOut.Load(),
		PacketsDropped: c.packetsDropped.Load(),
		Errors:         c.errors.Load(),
	}
}
