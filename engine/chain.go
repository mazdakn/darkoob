package engine

import (
	"context"
	"fmt"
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

// ChainOption configures a Chain during construction.
type ChainOption func(*Chain) error

// WithTransformers appends one or more transformers to the Chain in order.
func WithTransformers(ts ...module.Transformer) ChainOption {
	return func(c *Chain) error {
		for _, t := range ts {
			if err := c.AddTransformer(t); err != nil {
				return err
			}
		}
		return nil
	}
}

// WithOutput sets the terminal Output of the Chain.
func WithOutput(out module.Output) ChainOption {
	return func(c *Chain) error {
		return c.SetOutput(out)
	}
}

// WithFlowTracking controls whether packets entering this Chain participate in
// the Engine's flow table when one is configured. Defaults to true.
func WithFlowTracking(enabled bool) ChainOption {
	return func(c *Chain) error {
		c.trackFlows = enabled
		return nil
	}
}

// Chain evaluates an ordered sequence of Transformers synchronously in the
// caller's goroutine and forwards surviving packets to its terminal Output.
// Chain itself implements module.Output so chains can be composed or attached
// as FanOut branches.
type Chain struct {
	name         string
	transformers []module.Transformer
	output       module.Output
	trackFlows   bool

	packetsIn      atomic.Uint64
	packetsOut     atomic.Uint64
	packetsDropped atomic.Uint64
	errors         atomic.Uint64
}

var _ module.Output = (*Chain)(nil)

// NewChain creates a named sequential Chain.
func NewChain(name string, opts ...ChainOption) (*Chain, error) {
	if name == "" {
		return nil, fmt.Errorf("chain name must not be empty")
	}
	c := &Chain{
		name:       name,
		trackFlows: true,
	}
	for _, opt := range opts {
		if opt == nil {
			return nil, fmt.Errorf("chain option must not be nil")
		}
		if err := opt(c); err != nil {
			return nil, err
		}
	}
	return c, nil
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

// AddTransformer appends t to the end of the Chain's transformer list.
func (c *Chain) AddTransformer(t module.Transformer) error {
	if t == nil {
		return fmt.Errorf("chain %q: transformer must not be nil", c.name)
	}
	c.transformers = append(c.transformers, t)
	return nil
}

// SetOutput assigns the terminal Output for packets that survive all
// transformers in the Chain. Passing nil clears the output.
func (c *Chain) SetOutput(out module.Output) error {
	c.output = out
	return nil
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
