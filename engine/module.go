package engine

import (
	"context"
	"fmt"
	"log/slog"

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

type funcTransformer struct {
	name string
	fn   func(context.Context, *packet.Packet) (*packet.Packet, Action, error)
}

func (f *funcTransformer) Name() string { return f.name }

func (f *funcTransformer) Process(ctx context.Context, pkt *packet.Packet) (*packet.Packet, Action, error) {
	if f.fn == nil {
		return pkt, Continue, nil
	}
	return f.fn(ctx, pkt)
}

// TransformFunc adapts a Go function into a named Transformer. If name is
// empty, "func" is used. If fn is nil, Process forwards packets unchanged.
func TransformFunc(name string, fn func(context.Context, *packet.Packet) (*packet.Packet, Action, error)) Transformer {
	if name == "" {
		name = "func"
	}
	return &funcTransformer{name: name, fn: fn}
}

// Output consumes packets at the end of a Chain or FanOut branch.
type Output interface {
	Name() string
	Write(ctx context.Context, pkt *packet.Packet) error
}

// ControlTransformer is an optional interface implemented by Transformers
// (such as modules/transform/echo) that inspect or rewrite transport control
// packets (e.g. pkt.EOF). Transformers that do not implement
// ControlTransformer are bypassed for control packets so data-plane filters,
// L7 inspectors, and payload rewriters do not misinterpret empty stream EOF
// signals.
type ControlTransformer interface {
	ProcessControl(ctx context.Context, pkt *packet.Packet) (*packet.Packet, Action, error)
}

// ControlOutput is an optional interface implemented by Outputs that handle
// transport control packets (such as pkt.EOF for TCP half-close propagation).
// Chain, Router, and FanOut forward control packets only to downstream outputs
// implementing ControlOutput; other outputs are skipped.
type ControlOutput interface {
	WriteControl(ctx context.Context, pkt *packet.Packet) error
}

// StatusReporter is an optional interface implemented by modules that expose
// a startup status message and structured attributes for logging.
type StatusReporter interface {
	Status() (msg string, attrs []slog.Attr)
}

// Metric represents a single Prometheus/OpenMetrics sample exposed by a
// pipeline module.
type Metric struct {
	Name   string
	Help   string
	Type   string // "counter" or "gauge"
	Labels map[string]string
	Value  float64
}

// MetricsReporter is an optional interface implemented by modules that expose
// custom metrics (such as per-rule filter counters).
type MetricsReporter interface {
	Metrics() []Metric
}

type counterSample struct {
	name  string
	help  string
	value uint64
}

func counterMetrics(labelKey, labelVal string, samples ...counterSample) []Metric {
	lbl := map[string]string{labelKey: labelVal}
	out := make([]Metric, len(samples))
	for i, s := range samples {
		out[i] = Metric{
			Name:   s.name,
			Help:   s.help,
			Type:   "counter",
			Labels: lbl,
			Value:  float64(s.value),
		}
	}
	return out
}
