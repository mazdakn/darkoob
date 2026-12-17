package config

import (
	"fmt"
	"maps"
	"slices"
	"strings"
)

// FormatDOT renders the active (reachable) pipeline Graph IR as a Graphviz DOT
// digraph.
func (s *Spec) FormatDOT() string {
	reachable := s.Reachable()
	var b strings.Builder
	b.WriteString("digraph darkoob {\n")
	b.WriteString("  rankdir=LR;\n")

	for _, name := range slices.Sorted(maps.Keys(s.IO)) {
		if !reachable.IO[name] {
			continue
		}
		spec := s.IO[name]
		fmt.Fprintf(&b, "  %q [shape=box, label=%q];\n", "io:"+name, fmt.Sprintf("%s\n(%s)", name, spec.Type))
	}

	for _, name := range slices.Sorted(maps.Keys(s.FanOuts)) {
		if !reachable.FanOuts[name] {
			continue
		}
		fo := s.FanOuts[name]
		fmt.Fprintf(&b, "  %q [shape=diamond, label=%q];\n", "fanout:"+name, fmt.Sprintf("%s\n(fanout:%s)", name, fo.EffectiveMode()))
	}

	for _, name := range slices.Sorted(maps.Keys(s.Chains)) {
		if !reachable.Chains[name] {
			continue
		}
		ch := s.Chains[name]
		var steps []string
		for _, tr := range ch.Transforms {
			if tr.Ref != "" {
				steps = append(steps, tr.Ref)
			} else if tr.Inline != nil {
				steps = append(steps, tr.Inline.Type)
			}
		}
		label := "chain: " + name
		if len(steps) > 0 {
			label += "\n[" + strings.Join(steps, " -> ") + "]"
		}
		fmt.Fprintf(&b, "  %q [shape=ellipse, label=%q];\n", "chain:"+name, label)
	}

	nodeID := func(ref EndpointRef) string {
		if _, ok := s.IO[ref.Module]; ok {
			return "io:" + ref.Module
		}
		if _, ok := s.FanOuts[ref.Module]; ok {
			return "fanout:" + ref.Module
		}
		return "chain:" + ref.Module
	}

	for _, name := range slices.Sorted(maps.Keys(s.Chains)) {
		if !reachable.Chains[name] {
			continue
		}
		ch := s.Chains[name]
		for _, from := range ch.From {
			edgeLabel := from.Port
			if ch.UsesFanIn() {
				if edgeLabel != "" {
					edgeLabel += " (fan-in)"
				} else {
					edgeLabel = "fan-in"
				}
			}
			writeDOTEdge(&b, "io:"+from.Module, "chain:"+name, edgeLabel)
		}
		if ch.To != nil {
			writeDOTEdge(&b, "chain:"+name, nodeID(*ch.To), ch.To.Port)
		}
	}

	for _, name := range slices.Sorted(maps.Keys(s.FanOuts)) {
		if !reachable.FanOuts[name] {
			continue
		}
		fo := s.FanOuts[name]
		for _, br := range fo.Branches {
			writeDOTEdge(&b, "fanout:"+name, nodeID(br), br.Port)
		}
		for i, rt := range fo.Routes {
			label := rt.Name
			if label == "" {
				label = fmt.Sprintf("route[%d]", i)
			}
			if rt.To.Port != "" {
				label += " -> ." + rt.To.Port
			}
			writeDOTEdge(&b, "fanout:"+name, nodeID(rt.To), label)
		}
		if fo.Default != nil {
			label := "default"
			if fo.Default.Port != "" {
				label += " -> ." + fo.Default.Port
			}
			writeDOTEdge(&b, "fanout:"+name, nodeID(*fo.Default), label)
		}
	}

	b.WriteString("}\n")
	return b.String()
}

func writeDOTEdge(b *strings.Builder, from, to, label string) {
	if label == "" {
		fmt.Fprintf(b, "  %q -> %q;\n", from, to)
		return
	}
	fmt.Fprintf(b, "  %q -> %q [label=%q];\n", from, to, label)
}
