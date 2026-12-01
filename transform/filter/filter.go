package filter

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"sync"

	"github.com/mazdakn/darkoob/module"
	"github.com/mazdakn/darkoob/net/packet"
)

// TraceMetaKey is the packet.Packet metadata key populated with []*Rule when
// tracing is enabled via WithTrace(true).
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

// Option configures a Filter during construction.
type Option func(*Filter)

// WithFilterName sets the module name returned by Filter.Name.
func WithFilterName(name string) Option {
	return func(f *Filter) {
		if name != "" {
			f.name = name
		}
	}
}

// WithDefaultAction configures the verdict applied by Filter.Process when no
// rule matches (i.e. Evaluate returns Undecided). Defaults to Accept.
func WithDefaultAction(action Action) Option {
	return func(f *Filter) {
		if action == Accept || action == Drop {
			f.defaultAction = action
		}
	}
}

// WithTrace enables or disables attaching the rule evaluation trace to
// pkt.Meta[TraceMetaKey] during Filter.Process.
func WithTrace(enabled bool) Option {
	return func(f *Filter) {
		f.trace = enabled
	}
}

// Filter evaluates packets against an ordered list of firewall-style Rules and
// implements module.Transformer.
type Filter struct {
	mu            sync.RWMutex
	Rules         []*Rule
	name          string
	defaultAction Action
	trace         bool
}

var _ module.Transformer = (*Filter)(nil)

// New creates a Filter with the given options. With no options it defaults to
// name "filter" and a default action of Accept for unmatched packets.
func New(opts ...Option) *Filter {
	f := &Filter{
		name:          "filter",
		defaultAction: Accept,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(f)
		}
	}
	return f
}

// Name returns the transformer's module name.
func (f *Filter) Name() string {
	return f.name
}

// AddRule inserts r into the filter, maintaining ascending order by Rule.Order.
// Unnamed rules (Rule.Name == "") are anonymous and may repeat; a non-empty
// name must be unique within the filter.
func (f *Filter) AddRule(r *Rule) error {
	if r == nil {
		return fmt.Errorf("rule must not be nil")
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	if r.Name != "" {
		for _, existing := range f.Rules {
			if existing.Name == r.Name {
				return fmt.Errorf("rule %q already exists", r.Name)
			}
		}
	}

	i := sort.Search(len(f.Rules), func(i int) bool {
		return f.Rules[i].Order > r.Order
	})
	f.Rules = slices.Insert(f.Rules, i, r)
	return nil
}

// Evaluate inspects pkt against every rule in ascending Order until a rule
// with Accept or Drop matches.
func (f *Filter) Evaluate(pkt *packet.Packet) (*Result, error) {
	if pkt == nil {
		return nil, fmt.Errorf("evaluate: nil packet")
	}

	f.mu.RLock()
	defer f.mu.RUnlock()

	result := &Result{}
	for _, r := range f.Rules {
		result.Trace = append(result.Trace, r)
		if r.match(pkt) && (r.Action == Accept || r.Action == Drop) {
			result.Verdict = r.Action
			break
		}
	}

	return result, nil
}

// Process implements module.Transformer. It evaluates pkt against the rule list,
// applies DefaultAction if no rule matched, optionally records the trace in
// pkt.Meta, and returns module.Drop or module.Continue.
func (f *Filter) Process(_ context.Context, pkt *packet.Packet) (*packet.Packet, module.Action, error) {
	res, err := f.Evaluate(pkt)
	if err != nil {
		return nil, module.Drop, err
	}

	if f.trace {
		pkt.SetMeta(TraceMetaKey, res.Trace)
	}

	verdict := res.Verdict
	if verdict == Undecided {
		verdict = f.defaultAction
	}

	if verdict == Drop {
		return nil, module.Drop, nil
	}
	return pkt, module.Continue, nil
}
