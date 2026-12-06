package config

import (
	"fmt"
	"maps"
	"slices"
	"strings"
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

	if err := s.validateNamesAndTypes(); err != nil {
		return err
	}

	boundChains := 0
	for _, name := range slices.Sorted(maps.Keys(s.Chains)) {
		ch := s.Chains[name]
		if !ch.IsEnabled() {
			continue
		}
		if err := s.validateChain(name, ch); err != nil {
			return err
		}
		if len(ch.From) > 0 {
			boundChains++
		}
	}

	for _, name := range slices.Sorted(maps.Keys(s.FanOuts)) {
		if err := s.validateFanOut(name, s.FanOuts[name]); err != nil {
			return err
		}
	}

	if err := s.detectCycles(); err != nil {
		return err
	}

	if boundChains == 0 {
		return fmt.Errorf("pipeline has no enabled chains with bound inputs")
	}

	return nil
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

func (s *Spec) validateChain(name string, ch ChainSpec) error {
	if ch.FanInBufferSize < 0 {
		return fmt.Errorf("chain %q: fan_in_buffer_size must be non-negative, got %d", name, ch.FanInBufferSize)
	}

	for i, from := range ch.From {
		if from.Module == "" {
			return fmt.Errorf("chain %q: from[%d] module must not be empty", name, i)
		}
		if _, ok := s.IO[from.Module]; !ok {
			return fmt.Errorf("chain %q: from[%d] references unknown io module %q", name, i, from.String())
		}
	}

	for i, tr := range ch.Transforms {
		switch {
		case tr.Ref != "" && tr.Inline != nil:
			return fmt.Errorf("chain %q: transforms[%d] cannot set both ref and inline", name, i)
		case tr.Ref != "":
			if _, ok := s.Transforms[tr.Ref]; !ok {
				return fmt.Errorf("chain %q: transforms[%d] references unknown transform %q", name, i, tr.Ref)
			}
		case tr.Inline != nil:
			if tr.Inline.Type == "" {
				return fmt.Errorf("chain %q: inline transforms[%d] type must not be empty", name, i)
			}
			if err := s.validateModuleHooks(fmt.Sprintf("chain %q inline transforms[%d]", name, i), tr.Inline.Hooks); err != nil {
				return err
			}
		default:
			return fmt.Errorf("chain %q: transforms[%d] must reference a transform or define an inline spec", name, i)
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
func (s *Spec) detectCycles() error {
	const (
		unvisited = 0
		visiting  = 1
		visited   = 2
	)
	state := make(map[string]int, len(s.Chains)+len(s.FanOuts))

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

	nodes := make([]string, 0, len(s.Chains)+len(s.FanOuts))
	for name, ch := range s.Chains {
		if ch.IsEnabled() {
			nodes = append(nodes, name)
		}
	}
	for name := range s.FanOuts {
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
		if _, isChain := s.Chains[ref.Module]; isChain {
			if !seen[ref.Module] {
				seen[ref.Module] = true
				out = append(out, ref.Module)
			}
		} else if _, isFO := s.FanOuts[ref.Module]; isFO {
			if !seen[ref.Module] {
				seen[ref.Module] = true
				out = append(out, ref.Module)
			}
		}
	}
	return out
}

func (s *Spec) validateModuleHooks(owner string, hooks map[string][]HookRef) error {
	for _, event := range slices.Sorted(maps.Keys(hooks)) {
		if event == "" {
			return fmt.Errorf("%s: hook event name must not be empty", owner)
		}
		for i, hr := range hooks[event] {
			switch {
			case hr.Ref != "" && hr.Inline != nil:
				return fmt.Errorf("%s: hooks[%q][%d] cannot set both ref and inline", owner, event, i)
			case hr.Ref != "":
				if _, ok := s.Hooks[hr.Ref]; !ok {
					return fmt.Errorf("%s: hooks[%q][%d] references unknown hook %q", owner, event, i, hr.Ref)
				}
			case hr.Inline != nil:
				if hr.Inline.Type == "" {
					return fmt.Errorf("%s: inline hooks[%q][%d] type must not be empty", owner, event, i)
				}
				if len(hr.Inline.Hooks) > 0 {
					return fmt.Errorf("%s: inline hooks[%q][%d] nested hooks are not supported", owner, event, i)
				}
				if _, _, err := parseHookCaps(hr.Inline.Config); err != nil {
					return fmt.Errorf("%s: inline hooks[%q][%d]: %w", owner, event, i, err)
				}
			default:
				return fmt.Errorf("%s: hooks[%q][%d] must reference a hook or define an inline spec", owner, event, i)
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

	markHooks := func(hooks map[string][]HookRef) {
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

	return r
}
