package engine

import (
	"context"
	"fmt"
	"slices"
	"sync/atomic"

	"github.com/mazdakn/darkoob/net/packet"
)

// RouteFunc selects a single branch index for pkt.
// Returning an out-of-range index (e.g. -1) drops the packet.
type RouteFunc func(pkt *packet.Packet) int

// RouterStats holds counter snapshots for a synchronous Router.
type RouterStats struct {
	Name       string
	PacketsIn  uint64
	Dispatched uint64
	Dropped    uint64
	Errors     uint64
}

// RouterConfig configures a synchronous Router.
type RouterConfig struct {
	Name     string
	Branches []Output
	Route    RouteFunc
}

// Router implements Output and synchronously dispatches each packet to a single
// downstream branch selected by Route, without spawning goroutines or channels.
type Router struct {
	name     string
	branches []Output
	route    RouteFunc

	packetsIn  atomic.Uint64
	dispatched atomic.Uint64
	dropped    atomic.Uint64
	errors     atomic.Uint64
}

var (
	_ Output          = (*Router)(nil)
	_ ControlOutput   = (*Router)(nil)
	_ MetricsReporter = (*Router)(nil)
)

// NewRouter creates a synchronous single-target packet Router.
func NewRouter(cfg RouterConfig) (*Router, error) {
	if err := validateBranches("router", cfg.Name, cfg.Branches); err != nil {
		return nil, err
	}
	if cfg.Route == nil {
		return nil, fmt.Errorf("router %q: route function must not be nil", cfg.Name)
	}
	return &Router{
		name:     cfg.Name,
		branches: slices.Clone(cfg.Branches),
		route:    cfg.Route,
	}, nil
}

// Name returns the Router identifier.
func (r *Router) Name() string { return r.name }

// Write synchronously routes pkt to the branch selected by Route.
func (r *Router) Write(ctx context.Context, pkt *packet.Packet) error {
	if pkt == nil {
		r.errors.Add(1)
		return fmt.Errorf("router %q: nil packet", r.name)
	}
	if pkt.EOF {
		return r.WriteControl(ctx, pkt)
	}
	r.packetsIn.Add(1)
	idx := r.route(pkt)
	if idx < 0 || idx >= len(r.branches) {
		r.dropped.Add(1)
		return nil
	}
	branch := r.branches[idx]
	if err := branch.Write(ctx, pkt); err != nil {
		if !isCtxDone(err) {
			r.errors.Add(1)
		}
		return fmt.Errorf("router %q branch %q: %w", r.name, branch.Name(), err)
	}
	r.dispatched.Add(1)
	return nil
}

// WriteControl forwards a transport control packet (such as pkt.EOF) to every
// downstream branch implementing ControlOutput so stream closes reach the
// owning upstream regardless of how earlier data packets were routed.
func (r *Router) WriteControl(ctx context.Context, pkt *packet.Packet) error {
	if pkt == nil {
		return fmt.Errorf("router %q: nil packet", r.name)
	}
	lastControl := -1
	for i, b := range r.branches {
		if _, ok := b.(ControlOutput); ok {
			lastControl = i
		}
	}
	if lastControl < 0 {
		return nil
	}
	var firstErr error
	for i := 0; i <= lastControl; i++ {
		co, ok := r.branches[i].(ControlOutput)
		if !ok {
			continue
		}
		outPkt := pkt
		if i < lastControl {
			outPkt = pkt.Clone()
		}
		if err := co.WriteControl(ctx, outPkt); err != nil {
			if isCtxDone(err) {
				return fmt.Errorf("router %q branch %q: %w", r.name, r.branches[i].Name(), err)
			}
			if firstErr == nil {
				firstErr = fmt.Errorf("router %q branch %q: %w", r.name, r.branches[i].Name(), err)
			}
		}
	}
	return firstErr
}

// Stats returns a point-in-time snapshot of the Router's counters.
func (r *Router) Stats() RouterStats {
	return RouterStats{
		Name:       r.name,
		PacketsIn:  r.packetsIn.Load(),
		Dispatched: r.dispatched.Load(),
		Dropped:    r.dropped.Load(),
		Errors:     r.errors.Load(),
	}
}

// Metrics implements MetricsReporter, exposing per-router packet counters.
func (r *Router) Metrics() []Metric {
	s := r.Stats()
	lbl := map[string]string{"router": r.name}
	return []Metric{
		{Name: "darkoob_router_packets_in_total", Help: "Total packets entering a router.", Type: "counter", Labels: lbl, Value: float64(s.PacketsIn)},
		{Name: "darkoob_router_dispatched_total", Help: "Total packets dispatched by a router.", Type: "counter", Labels: lbl, Value: float64(s.Dispatched)},
		{Name: "darkoob_router_dropped_total", Help: "Total packets dropped by a router.", Type: "counter", Labels: lbl, Value: float64(s.Dropped)},
		{Name: "darkoob_router_errors_total", Help: "Total branch write errors in a router.", Type: "counter", Labels: lbl, Value: float64(s.Errors)},
	}
}
