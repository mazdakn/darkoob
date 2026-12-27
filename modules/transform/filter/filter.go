package filter

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/mazdakn/darkoob/engine"
	"github.com/mazdakn/darkoob/net/packet"
)

// TraceMetaKey is the packet.Packet metadata key populated with []*Rule when
// tracing is enabled via Config.Trace.
const TraceMetaKey = "filter.trace"

// Result is the outcome of evaluating a packet with Filter.Evaluate.
type Result struct {
	// Verdict is the final decision (Accept or Drop), or Undecided if no rule
	// matched.
	Verdict Action
	// Trace lists every rule inspected during evaluation, in the order
	// evaluated, regardless of whether each one matched.
	Trace []*Rule
}

// Config configures an immutable Filter. Zero values default to Name "filter"
// and DefaultAction Accept.
type Config struct {
	Name          string
	DefaultAction Action
	Trace         bool
	Rules         []*Rule
}

// Validate checks c's default action and rules (non-nil, valid action, unique
// non-empty names).
func (c Config) Validate() error {
	if c.DefaultAction != Undecided {
		if err := c.DefaultAction.Validate(); err != nil {
			return fmt.Errorf("invalid default action: %w", err)
		}
	}
	seen := make(map[string]struct{}, len(c.Rules))
	for _, r := range c.Rules {
		if r == nil {
			return fmt.Errorf("rule must not be nil")
		}
		if err := r.action.Validate(); err != nil {
			return fmt.Errorf("rule %q: %w", r.name, err)
		}
		if r.name != "" {
			if _, dup := seen[r.name]; dup {
				return fmt.Errorf("rule %q already exists", r.name)
			}
			seen[r.name] = struct{}{}
		}
	}
	return nil
}

// Filter is an immutable, lock-free packet filter that evaluates packets
// against an ordered list of firewall-style Rules and implements
// engine.Transformer.
type Filter struct {
	rules         []*Rule
	name          string
	defaultAction Action
	trace         bool
}

var (
	_ engine.Transformer     = (*Filter)(nil)
	_ engine.MetricsReporter = (*Filter)(nil)
)

// New creates an immutable Filter with the given configuration. Rules are
// stably sorted by ascending Order. Zero values default to name "filter" and a
// default action of Accept for unmatched packets.
func New(cfg Config) (*Filter, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if cfg.Name == "" {
		cfg.Name = "filter"
	}
	if cfg.DefaultAction == Undecided {
		cfg.DefaultAction = Accept
	}
	rules := slices.Clone(cfg.Rules)
	slices.SortStableFunc(rules, func(a, b *Rule) int {
		return cmp.Compare(a.order, b.order)
	})
	return &Filter{
		name:          cfg.Name,
		defaultAction: cfg.DefaultAction,
		trace:         cfg.Trace,
		rules:         rules,
	}, nil
}

// Name returns the transformer's module name.
func (f *Filter) Name() string {
	return f.name
}

// Rules returns a snapshot copy of the filter's ordered rules.
func (f *Filter) Rules() []*Rule {
	if len(f.rules) == 0 {
		return nil
	}
	return slices.Clone(f.rules)
}

// Metrics implements engine.MetricsReporter, exposing per-rule packet and byte
// match counters.
func (f *Filter) Metrics() []engine.Metric {
	if len(f.rules) == 0 {
		return nil
	}
	out := make([]engine.Metric, 0, len(f.rules)*2)
	for i, r := range f.rules {
		ruleName := r.name
		if ruleName == "" {
			ruleName = "#" + strconv.Itoa(i)
		}
		labels := map[string]string{
			"filter": f.name,
			"rule":   ruleName,
			"action": strings.ToLower(r.action.String()),
		}
		out = append(out,
			engine.Metric{
				Name:   "darkoob_filter_rule_packets_total",
				Help:   "Total packets matched by a filter rule.",
				Type:   "counter",
				Labels: labels,
				Value:  float64(r.PacketCount()),
			},
			engine.Metric{
				Name:   "darkoob_filter_rule_bytes_total",
				Help:   "Total bytes matched by a filter rule.",
				Type:   "counter",
				Labels: labels,
				Value:  float64(r.ByteCount()),
			},
		)
	}
	return out
}

// Evaluate inspects pkt against every rule in ascending Order until a rule
// with Accept or Drop matches.
func (f *Filter) Evaluate(pkt *packet.Packet) (*Result, error) {
	if pkt == nil {
		return nil, fmt.Errorf("evaluate: nil packet")
	}

	result := &Result{}
	for _, r := range f.rules {
		result.Trace = append(result.Trace, r)
		if r.match(pkt) {
			result.Verdict = r.action
			break
		}
	}

	return result, nil
}

// Process implements engine.Transformer. It evaluates pkt against the rule list,
// applies DefaultAction if no rule matched, optionally records the trace in
// pkt.Meta, and returns engine.Drop or engine.Continue.
func (f *Filter) Process(_ context.Context, pkt *packet.Packet) (*packet.Packet, engine.Action, error) {
	if f.trace {
		res, err := f.Evaluate(pkt)
		if err != nil {
			return nil, engine.Drop, err
		}
		pkt.SetMeta(TraceMetaKey, res.Trace)
		return f.applyVerdict(pkt, res.Verdict)
	}

	if pkt == nil {
		return nil, engine.Drop, fmt.Errorf("evaluate: nil packet")
	}

	return f.applyVerdict(pkt, f.evaluateFast(pkt))
}

func (f *Filter) evaluateFast(pkt *packet.Packet) Action {
	for _, r := range f.rules {
		if r.match(pkt) {
			return r.action
		}
	}
	return Undecided
}

func (f *Filter) applyVerdict(pkt *packet.Packet, verdict Action) (*packet.Packet, engine.Action, error) {
	if verdict == Undecided {
		verdict = f.defaultAction
	}

	if verdict == Drop {
		return nil, engine.Drop, nil
	}
	return pkt, engine.Continue, nil
}
