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
type Option func(*Filter) error

// WithFilterName sets the module name returned by Filter.Name.
func WithFilterName(name string) Option {
	return func(f *Filter) error {
		if name == "" {
			return fmt.Errorf("filter name must not be empty")
		}
		f.name = name
		return nil
	}
}

// WithDefaultAction configures the verdict applied by Filter.Process when no
// rule matches (i.e. Evaluate returns Undecided). Defaults to Accept.
func WithDefaultAction(action Action) Option {
	return func(f *Filter) error {
		if err := action.Validate(); err != nil {
			return fmt.Errorf("invalid default action: %w", err)
		}
		f.defaultAction = action
		return nil
	}
}

// WithTrace enables or disables attaching the rule evaluation trace to
// pkt.Meta[TraceMetaKey] during Filter.Process.
func WithTrace(enabled bool) Option {
	return func(f *Filter) error {
		f.trace = enabled
		return nil
	}
}

type ruleEntry struct {
	rule   *Rule
	name   string
	order  uint64
	action Action
}

// Filter evaluates packets against an ordered list of firewall-style Rules and
// implements module.Transformer.
type Filter struct {
	mu            sync.RWMutex
	rules         []ruleEntry
	name          string
	defaultAction Action
	trace         bool
}

var _ module.Transformer = (*Filter)(nil)

// New creates a Filter with the given options. With no options it defaults to
// name "filter" and a default action of Accept for unmatched packets.
func New(opts ...Option) (*Filter, error) {
	f := &Filter{
		name:          "filter",
		defaultAction: Accept,
	}
	for _, opt := range opts {
		if opt == nil {
			return nil, fmt.Errorf("filter option must not be nil")
		}
		if err := opt(f); err != nil {
			return nil, err
		}
	}
	return f, nil
}

// Name returns the transformer's module name.
func (f *Filter) Name() string {
	return f.name
}

// Rules returns a snapshot copy of the filter's ordered rules.
func (f *Filter) Rules() []*Rule {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if len(f.rules) == 0 {
		return nil
	}
	out := make([]*Rule, len(f.rules))
	for i, e := range f.rules {
		out[i] = e.rule
	}
	return out
}

// AddRule inserts r into the filter, maintaining ascending order by Rule.Order.
// Unnamed rules (Rule.Name == "") are anonymous and may repeat; a non-empty
// name must be unique within the filter. The rule must have a valid Action
// (Accept or Drop). Name, Order, and Action are captured at insertion time so
// subsequent mutations to r cannot break ordering or race with evaluation.
func (f *Filter) AddRule(r *Rule) error {
	if r == nil {
		return fmt.Errorf("rule must not be nil")
	}
	entry := ruleEntry{
		rule:   r,
		name:   r.Name,
		order:  r.Order,
		action: r.Action,
	}
	if err := entry.action.Validate(); err != nil {
		return fmt.Errorf("rule %q: %w", entry.name, err)
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	if entry.name != "" {
		for _, existing := range f.rules {
			if existing.name == entry.name {
				return fmt.Errorf("rule %q already exists", entry.name)
			}
		}
	}

	i := sort.Search(len(f.rules), func(i int) bool {
		return f.rules[i].order > entry.order
	})
	f.rules = slices.Insert(f.rules, i, entry)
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
	for _, e := range f.rules {
		result.Trace = append(result.Trace, e.rule)
		if e.rule.match(pkt) && (e.action == Accept || e.action == Drop) {
			result.Verdict = e.action
			break
		}
	}

	return result, nil
}

// Process implements module.Transformer. It evaluates pkt against the rule list,
// applies DefaultAction if no rule matched, optionally records the trace in
// pkt.Meta, and returns module.Drop or module.Continue.
func (f *Filter) Process(_ context.Context, pkt *packet.Packet) (*packet.Packet, module.Action, error) {
	if f.trace {
		res, err := f.Evaluate(pkt)
		if err != nil {
			return nil, module.Drop, err
		}
		pkt.SetMeta(TraceMetaKey, res.Trace)
		return f.applyVerdict(pkt, res.Verdict)
	}

	if pkt == nil {
		return nil, module.Drop, fmt.Errorf("evaluate: nil packet")
	}

	return f.applyVerdict(pkt, f.evaluateFast(pkt))
}

func (f *Filter) evaluateFast(pkt *packet.Packet) Action {
	f.mu.RLock()
	defer f.mu.RUnlock()

	for _, e := range f.rules {
		if e.rule.match(pkt) && (e.action == Accept || e.action == Drop) {
			return e.action
		}
	}
	return Undecided
}

func (f *Filter) applyVerdict(pkt *packet.Packet, verdict Action) (*packet.Packet, module.Action, error) {
	if verdict == Undecided {
		verdict = f.defaultAction
	}

	if verdict == Drop {
		return nil, module.Drop, nil
	}
	return pkt, module.Continue, nil
}
