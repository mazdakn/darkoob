package config

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
)

// ReachableSet records every named element reachable from enabled Chains that
// have at least one Input binding.
type ReachableSet struct {
	IO         map[string]bool
	Transforms map[string]bool
	Hooks      map[string]bool
	FanOuts    map[string]bool
	Chains     map[string]bool
}

// Validate performs static validation of the pipeline Graph IR without opening
// any sockets or instantiating modules.
func (s *Spec) Validate() error {
	if s == nil {
		return fmt.Errorf("config spec must not be nil")
	}
	if s.Engine.DefaultBufferSize < 0 {
		return fmt.Errorf("engine.default_buffer_size must be non-negative, got %d", s.Engine.DefaultBufferSize)
	}
	if s.Engine.LogLevel != "" {
		if _, err := ParseLogLevel(s.Engine.LogLevel); err != nil {
			return fmt.Errorf("engine.log_level: %w", err)
		}
	}

	if err := s.validateNamesAndTypes(); err != nil {
		return err
	}

	if err := s.validateFlows(); err != nil {
		return err
	}

	boundChains := 0
	boundInputs := make(map[string]string)
	for _, name := range slices.Sorted(maps.Keys(s.Chains)) {
		ch := s.Chains[name]
		if !ch.IsEnabled() {
			continue
		}
		if err := s.validateChain(name, ch, boundInputs); err != nil {
			return err
		}
		if len(ch.From) > 0 {
			boundChains++
		}
	}

	reachable := s.Reachable()
	for _, name := range slices.Sorted(maps.Keys(s.FanOuts)) {
		if !reachable.FanOuts[name] {
			continue
		}
		if err := s.validateFanOut(name, s.FanOuts[name]); err != nil {
			return err
		}
	}

	if err := s.detectCycles(reachable); err != nil {
		return err
	}

	if boundChains == 0 {
		return fmt.Errorf("pipeline has no enabled chains with bound inputs")
	}

	return nil
}

func (s *Spec) validateFlows() error {
	if s.Flows == nil {
		return nil
	}
	if s.Flows.MaxFlows < 0 {
		return fmt.Errorf("flows.max_flows must be non-negative, got %d", s.Flows.MaxFlows)
	}
	timeouts := []struct {
		name string
		val  string
	}{
		{"default_timeout", s.Flows.DefaultTimeout},
		{"udp_timeout", s.Flows.UDPTimeout},
		{"tcp_timeout", s.Flows.TCPTimeout},
		{"icmp_timeout", s.Flows.ICMPTimeout},
		{"closing_timeout", s.Flows.ClosingTimeout},
	}
	for _, to := range timeouts {
		if to.val == "" {
			continue
		}
		d, err := time.ParseDuration(to.val)
		if err != nil {
			return fmt.Errorf("flows.%s: invalid duration %q: %w", to.name, to.val, err)
		}
		if d <= 0 {
			return fmt.Errorf("flows.%s must be positive, got %v", to.name, d)
		}
	}
	return s.validateModuleHooks("flows", s.Flows.Hooks)
}

func (s *Spec) validateNamesAndTypes() error {
	endpointOwners := make(map[string]string, len(s.IO)+len(s.FanOuts)+len(s.Chains))

	registerEndpoint := func(name, kind string) error {
		if name == "" {
			return fmt.Errorf("%s name must not be empty", kind)
		}
		if strings.Contains(name, ".") {
			return fmt.Errorf("%s name %q must not contain '.'", kind, name)
		}
		if prev, exists := endpointOwners[name]; exists {
			return fmt.Errorf("duplicate endpoint name %q used by both %s and %s", name, prev, kind)
		}
		endpointOwners[name] = kind
		return nil
	}

	for _, name := range slices.Sorted(maps.Keys(s.IO)) {
		if err := registerEndpoint(name, "io"); err != nil {
			return err
		}
		if s.IO[name].Type == "" {
			return fmt.Errorf("io %q: type must not be empty", name)
		}
		if err := s.validateModuleHooks(fmt.Sprintf("io %q", name), s.IO[name].Hooks); err != nil {
			return err
		}
	}

	for _, name := range slices.Sorted(maps.Keys(s.Transforms)) {
		if name == "" {
			return fmt.Errorf("transform name must not be empty")
		}
		if s.Transforms[name].Type == "" {
			return fmt.Errorf("transform %q: type must not be empty", name)
		}
		if err := s.validateModuleHooks(fmt.Sprintf("transform %q", name), s.Transforms[name].Hooks); err != nil {
			return err
		}
	}

	for _, name := range slices.Sorted(maps.Keys(s.Hooks)) {
		if name == "" {
			return fmt.Errorf("hook name must not be empty")
		}
		if s.Hooks[name].Type == "" {
			return fmt.Errorf("hook %q: type must not be empty", name)
		}
		if len(s.Hooks[name].Hooks) > 0 {
			return fmt.Errorf("hook %q: nested hooks are not supported", name)
		}
		if _, _, err := parseHookCaps(s.Hooks[name].Config); err != nil {
			return fmt.Errorf("hook %q: %w", name, err)
		}
	}

	for _, name := range slices.Sorted(maps.Keys(s.FanOuts)) {
		if err := registerEndpoint(name, "fanout"); err != nil {
			return err
		}
	}

	for _, name := range slices.Sorted(maps.Keys(s.Chains)) {
		if err := registerEndpoint(name, "chain"); err != nil {
			return err
		}
	}

	return nil
}

func (s *Spec) validateChain(name string, ch ChainSpec, boundInputs map[string]string) error {
	if ch.FanInBufferSize < 0 {
		return fmt.Errorf("chain %q: fan_in_buffer_size must be non-negative, got %d", name, ch.FanInBufferSize)
	}

	for i, from := range ch.From {
		if from.Module == "" {
			return fmt.Errorf("chain %q: from[%d] module must not be empty", name, i)
		}
		if strings.Contains(from.Port, ".") {
			return fmt.Errorf("chain %q: from[%d] port %q must not contain '.'", name, i, from.Port)
		}
		if _, ok := s.IO[from.Module]; !ok {
			return fmt.Errorf("chain %q: from[%d] references unknown io module %q", name, i, from.String())
		}
		key := from.String()
		if prevChain, exists := boundInputs[key]; exists {
			if prevChain == name {
				return fmt.Errorf("chain %q: duplicate input binding %q", name, key)
			}
			return fmt.Errorf("chain %q: input %q is already bound to chain %q", name, key, prevChain)
		}
		boundInputs[key] = name
	}

	chainOwner := fmt.Sprintf("chain %q", name)
	for i, tr := range ch.Transforms {
		refLabel := fmt.Sprintf("transforms[%d]", i)
		err := validateModuleRef(chainOwner, refLabel, "transform", tr.Ref, tr.Inline, s.Transforms, func(_ string, spec *ModuleSpec) error {
			return s.validateModuleHooks(fmt.Sprintf("%s inline %s", chainOwner, refLabel), spec.Hooks)
		})
		if err != nil {
			return err
		}
	}

	if ch.To != nil {
		if err := s.validateOutputTarget(fmt.Sprintf("chain %q output", name), *ch.To); err != nil {
			return err
		}
	}

	return nil
}

func (s *Spec) validateFanOut(name string, fo FanOutSpec) error {
	if fo.BufferSize < 0 {
		return fmt.Errorf("fanout %q: buffer_size must be non-negative, got %d", name, fo.BufferSize)
	}

	switch fo.EffectiveBackpressure() {
	case BackpressureBlock, BackpressureDropNewest:
	default:
		return fmt.Errorf("fanout %q: unknown backpressure %q (supported: block, drop_newest)", name, fo.Backpressure)
	}

	switch fo.EffectiveMode() {
	case FanOutModeBroadcast:
		if len(fo.Routes) > 0 || fo.Default != nil {
			return fmt.Errorf("fanout %q: broadcast mode cannot specify routes or default", name)
		}
		if len(fo.Branches) == 0 {
			return fmt.Errorf("fanout %q: broadcast mode requires at least one branch", name)
		}
		for i, br := range fo.Branches {
			if err := s.validateOutputTarget(fmt.Sprintf("fanout %q branch[%d]", name, i), br); err != nil {
				return err
			}
		}
	case FanOutModeRoute:
		if len(fo.Branches) > 0 {
			return fmt.Errorf("fanout %q: route mode cannot specify branches (use routes/default)", name)
		}
		if len(fo.Routes) == 0 && fo.Default == nil {
			return fmt.Errorf("fanout %q: route mode requires at least one route or default", name)
		}
		for i, r := range fo.Routes {
			if err := s.validateOutputTarget(fmt.Sprintf("fanout %q route[%d]", name, i), r.To); err != nil {
				return err
			}
			if _, err := buildRouteMatcher(r.Match); err != nil {
				return fmt.Errorf("fanout %q route[%d] match: %w", name, i, err)
			}
		}
		if fo.Default != nil {
			if err := s.validateOutputTarget(fmt.Sprintf("fanout %q default", name), *fo.Default); err != nil {
				return err
			}
		}
	default:
		return fmt.Errorf("fanout %q: unknown mode %q (supported: broadcast, route)", name, fo.Mode)
	}

	return nil
}

func (s *Spec) validateOutputTarget(contextLabel string, ref EndpointRef) error {
	if ref.Module == "" {
		return fmt.Errorf("%s: target module must not be empty", contextLabel)
	}
	if strings.Contains(ref.Port, ".") {
		return fmt.Errorf("%s: port %q must not contain '.'", contextLabel, ref.Port)
	}
	if _, ok := s.IO[ref.Module]; ok {
		return nil
	}
	if _, ok := s.FanOuts[ref.Module]; ok {
		if ref.Port != "" {
			return fmt.Errorf("%s: fanout %q does not support ports (got %q)", contextLabel, ref.Module, ref.String())
		}
		return nil
	}
	if ch, ok := s.Chains[ref.Module]; ok {
		if ref.Port != "" {
			return fmt.Errorf("%s: chain %q does not support ports (got %q)", contextLabel, ref.Module, ref.String())
		}
		if !ch.IsEnabled() {
			return fmt.Errorf("%s: references disabled chain %q", contextLabel, ref.Module)
		}
		return nil
	}
	return fmt.Errorf("%s: references unknown target %q", contextLabel, ref.String())
}

// detectCycles ensures the directed output graph over Chains and FanOuts is
// acyclic so synchronous chains cannot stack-overflow and packets cannot loop
// infinitely through fan-outs.
func (s *Spec) detectCycles(reachable ReachableSet) error {
	const (
		unvisited = 0
		visiting  = 1
		visited   = 2
	)
	state := make(map[string]int, len(reachable.Chains)+len(reachable.FanOuts))

	var dfs func(node string, path []string) error
	dfs = func(node string, path []string) error {
		state[node] = visiting
		path = append(path, node)

		for _, next := range s.downstreamNodes(node) {
			switch state[next] {
			case visiting:
				cycle := append(slices.Clone(path), next)
				return fmt.Errorf("cycle detected in pipeline graph: %s", strings.Join(cycle, " -> "))
			case unvisited:
				if err := dfs(next, path); err != nil {
					return err
				}
			}
		}

		state[node] = visited
		return nil
	}

	nodes := make([]string, 0, len(reachable.Chains)+len(reachable.FanOuts))
	for name := range reachable.Chains {
		nodes = append(nodes, name)
	}
	for name := range reachable.FanOuts {
		nodes = append(nodes, name)
	}
	slices.Sort(nodes)

	for _, n := range nodes {
		if state[n] == unvisited {
			if err := dfs(n, nil); err != nil {
				return err
			}
		}
	}
	return nil
}

// downstreamNodes returns all Chain/FanOut names directly targeted by node.
func (s *Spec) downstreamNodes(node string) []string {
	var targets []EndpointRef
	if ch, ok := s.Chains[node]; ok && ch.IsEnabled() {
		if ch.To != nil {
			targets = append(targets, *ch.To)
		}
	} else if fo, ok := s.FanOuts[node]; ok {
		targets = append(targets, fo.Branches...)
		for _, r := range fo.Routes {
			targets = append(targets, r.To)
		}
		if fo.Default != nil {
			targets = append(targets, *fo.Default)
		}
	}

	var out []string
	seen := make(map[string]bool, len(targets))
	for _, ref := range targets {
		_, isChain := s.Chains[ref.Module]
		_, isFO := s.FanOuts[ref.Module]
		if (isChain || isFO) && !seen[ref.Module] {
			seen[ref.Module] = true
			out = append(out, ref.Module)
		}
	}
	return out
}

func validateModuleRef(
	owner, refLabel, kind, ref string,
	inline *ModuleSpec,
	known map[string]ModuleSpec,
	checkInline func(inlineLabel string, spec *ModuleSpec) error,
) error {
	switch {
	case ref != "" && inline != nil:
		return fmt.Errorf("%s: %s cannot set both ref and inline", owner, refLabel)
	case ref != "":
		if _, ok := known[ref]; !ok {
			return fmt.Errorf("%s: %s references unknown %s %q", owner, refLabel, kind, ref)
		}
		return nil
	case inline != nil:
		inlineLabel := fmt.Sprintf("%s: inline %s", owner, refLabel)
		if inline.Type == "" {
			return fmt.Errorf("%s type must not be empty", inlineLabel)
		}
		return checkInline(inlineLabel, inline)
	default:
		return fmt.Errorf("%s: %s must reference a %s or define an inline spec", owner, refLabel, kind)
	}
}

func (s *Spec) validateModuleHooks(owner string, hooks map[string][]ModuleRef) error {
	for _, event := range slices.Sorted(maps.Keys(hooks)) {
		if event == "" {
			return fmt.Errorf("%s: hook event name must not be empty", owner)
		}
		for i, hr := range hooks[event] {
			refLabel := fmt.Sprintf("hooks[%q][%d]", event, i)
			err := validateModuleRef(owner, refLabel, "hook", hr.Ref, hr.Inline, s.Hooks, func(inlineLabel string, spec *ModuleSpec) error {
				if len(spec.Hooks) > 0 {
					return fmt.Errorf("%s nested hooks are not supported", inlineLabel)
				}
				if _, _, err := parseHookCaps(spec.Config); err != nil {
					return fmt.Errorf("%s: %w", inlineLabel, err)
				}
				return nil
			})
			if err != nil {
				return err
			}
		}
	}
	return nil
}

// Reachable computes the subset of IO modules, Transforms, Hooks, FanOuts, and
// Chains reachable from enabled Chains that have at least one Input binding.
func (s *Spec) Reachable() ReachableSet {
	r := ReachableSet{
		IO:         make(map[string]bool),
		Transforms: make(map[string]bool),
		Hooks:      make(map[string]bool),
		FanOuts:    make(map[string]bool),
		Chains:     make(map[string]bool),
	}

	markHooks := func(hooks map[string][]ModuleRef) {
		for _, refs := range hooks {
			for _, hr := range refs {
				if hr.Ref != "" {
					r.Hooks[hr.Ref] = true
				}
			}
		}
	}

	markIO := func(name string) {
		if r.IO[name] {
			return
		}
		r.IO[name] = true
		if ms, ok := s.IO[name]; ok {
			markHooks(ms.Hooks)
		}
	}

	var visitTarget func(ref EndpointRef)
	var visitChain func(name string)
	var visitFanOut func(name string)

	visitTarget = func(ref EndpointRef) {
		if _, ok := s.IO[ref.Module]; ok {
			markIO(ref.Module)
			return
		}
		if _, ok := s.FanOuts[ref.Module]; ok {
			visitFanOut(ref.Module)
			return
		}
		if _, ok := s.Chains[ref.Module]; ok {
			visitChain(ref.Module)
		}
	}

	visitChain = func(name string) {
		if r.Chains[name] {
			return
		}
		ch, ok := s.Chains[name]
		if !ok || !ch.IsEnabled() {
			return
		}
		r.Chains[name] = true
		for _, from := range ch.From {
			markIO(from.Module)
		}
		for _, tr := range ch.Transforms {
			if tr.Ref != "" {
				if !r.Transforms[tr.Ref] {
					r.Transforms[tr.Ref] = true
					if ms, ok := s.Transforms[tr.Ref]; ok {
						markHooks(ms.Hooks)
					}
				}
			} else if tr.Inline != nil {
				markHooks(tr.Inline.Hooks)
			}
		}
		if ch.To != nil {
			visitTarget(*ch.To)
		}
	}

	visitFanOut = func(name string) {
		if r.FanOuts[name] {
			return
		}
		fo, ok := s.FanOuts[name]
		if !ok {
			return
		}
		r.FanOuts[name] = true
		for _, br := range fo.Branches {
			visitTarget(br)
		}
		for _, rt := range fo.Routes {
			visitTarget(rt.To)
		}
		if fo.Default != nil {
			visitTarget(*fo.Default)
		}
	}

	for _, name := range slices.Sorted(maps.Keys(s.Chains)) {
		ch := s.Chains[name]
		if ch.IsEnabled() && len(ch.From) > 0 {
			visitChain(name)
		}
	}
	if s.Flows.IsEnabled() {
		markHooks(s.Flows.Hooks)
	}

	return r
}
