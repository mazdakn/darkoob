package config

import (
	"fmt"
	"maps"
	"slices"
	"strings"
)

// RenderGraphFile parses and validates a Starlark pipeline script from disk
// without opening sockets or files, and renders its reachable topology as a
// Mermaid flowchart ("mermaid") or Graphviz DOT graph ("dot").
func RenderGraphFile(path string, cfg LoadConfig, format string) (string, error) {
	snap, err := ReadFile(path, cfg)
	if err != nil {
		return "", err
	}
	return RenderGraph(snap.Path, snap.Source, snap.Config, format)
}

// RenderGraph parses and validates a Starlark pipeline script and renders its
// reachable topology as a Mermaid flowchart ("mermaid", default when empty) or
// Graphviz DOT graph ("dot").
func RenderGraph(filename string, src any, cfg LoadConfig, format string) (string, error) {
	if format == "" {
		format = "mermaid"
	}
	format = strings.ToLower(format)
	if format != "mermaid" && format != "dot" {
		return "", fmt.Errorf("unsupported graph format %q (supported: mermaid, dot)", format)
	}
	env, err := eval(filename, src, cfg)
	if err != nil {
		return "", err
	}
	return env.renderGraph(format), nil
}

type graphNode struct {
	id    string
	label string
	kind  endpointKind
}

type graphEdge struct {
	from  string
	to    string
	label string
}

func (e *scriptEnv) renderGraph(format string) string {
	reach := e.reach

	ids := make(map[string]string)
	var nodes []graphNode
	var edges []graphEdge

	nodeID := func(kind endpointKind, key, label string) string {
		mapKey := string(kind) + ":" + key
		if id, ok := ids[mapKey]; ok {
			return id
		}
		id := fmt.Sprintf("n%d", len(nodes))
		ids[mapKey] = id
		nodes = append(nodes, graphNode{id: id, label: label, kind: kind})
		return id
	}

	endpointNode := func(ep *endpointHandle) string {
		switch ep.kind {
		case kindIO:
			return nodeID(kindIO, ep.String(), "io: "+ep.String())
		case kindFanOut, kindRouter:
			return nodeID(ep.kind, ep.module, string(ep.kind)+": "+ep.module)
		default:
			return nodeID(kindChain, ep.module, e.chainLabel(ep.module))
		}
	}

	for _, name := range slices.Sorted(maps.Keys(reach.chains)) {
		ch := e.chainDefs[name]
		chID := nodeID(kindChain, name, e.chainLabel(name))
		inLabel := ""
		if ch.fanIn || len(ch.from) > 1 {
			inLabel = "fan-in"
		}
		for _, from := range ch.from {
			fromID := endpointNode(from)
			edges = append(edges, graphEdge{from: fromID, to: chID, label: inLabel})
		}
		if ch.to != nil {
			toID := endpointNode(ch.to)
			edges = append(edges, graphEdge{from: chID, to: toID})
		}
	}

	for _, name := range slices.Sorted(maps.Keys(reach.fanOuts)) {
		fo := e.fanOutDefs[name]
		foID := endpointNode(&endpointHandle{module: name, kind: kindFanOut})
		for _, br := range fo.branches {
			edges = append(edges, graphEdge{from: foID, to: endpointNode(br)})
		}
	}

	for _, name := range slices.Sorted(maps.Keys(reach.routers)) {
		rt := e.routerDefs[name]
		rtID := endpointNode(&endpointHandle{module: name, kind: kindRouter})
		for i, r := range rt.routes {
			lbl := r.rule.Name()
			if lbl == "" {
				lbl = fmt.Sprintf("route#%d", i)
			}
			edges = append(edges, graphEdge{from: rtID, to: endpointNode(r.target), label: lbl})
		}
		if rt.defaultTo != nil {
			edges = append(edges, graphEdge{from: rtID, to: endpointNode(rt.defaultTo), label: "default"})
		}
	}

	var b strings.Builder
	if format == "dot" {
		b.WriteString("digraph darkoob {\n  rankdir=LR;\n")
		for _, n := range nodes {
			shape := "box"
			switch n.kind {
			case kindIO:
				shape = "ellipse"
			case kindFanOut, kindRouter:
				shape = "diamond"
			}
			fmt.Fprintf(&b, "  %s [label=\"%s\", shape=%s];\n", n.id, escapeDOT(n.label), shape)
		}
		for _, ed := range edges {
			if ed.label != "" {
				fmt.Fprintf(&b, "  %s -> %s [label=\"%s\"];\n", ed.from, ed.to, escapeDOT(ed.label))
			} else {
				fmt.Fprintf(&b, "  %s -> %s;\n", ed.from, ed.to)
			}
		}
		b.WriteString("}\n")
		return b.String()
	}

	b.WriteString("flowchart LR\n")
	for _, n := range nodes {
		lbl := escapeMermaid(n.label)
		switch n.kind {
		case kindIO:
			fmt.Fprintf(&b, "  %s([\"%s\"])\n", n.id, lbl)
		case kindFanOut, kindRouter:
			fmt.Fprintf(&b, "  %s{\"%s\"}\n", n.id, lbl)
		default:
			fmt.Fprintf(&b, "  %s[\"%s\"]\n", n.id, lbl)
		}
	}
	for _, ed := range edges {
		if ed.label != "" {
			fmt.Fprintf(&b, "  %s -->|\"%s\"| %s\n", ed.from, escapeMermaid(ed.label), ed.to)
		} else {
			fmt.Fprintf(&b, "  %s --> %s\n", ed.from, ed.to)
		}
	}
	return b.String()
}

func (e *scriptEnv) chainLabel(name string) string {
	ch := e.chainDefs[name]
	if len(ch.transforms) == 0 {
		return "chain: " + name
	}
	names := make([]string, len(ch.transforms))
	for i, tx := range ch.transforms {
		names[i] = tx.Name()
	}
	return fmt.Sprintf("chain: %s [%s]", name, strings.Join(names, " -> "))
}

var (
	mermaidEscaper = strings.NewReplacer(
		`"`, `'`,
		"\r", " ",
		"\n", " ",
		"<", "&lt;",
		">", "&gt;",
		"&", "&amp;",
		"#", "&#35;",
	)
	dotEscaper = strings.NewReplacer(
		`\`, `\\`,
		`"`, `\"`,
		"\r", " ",
		"\n", `\n`,
	)
)

func escapeMermaid(s string) string {
	return mermaidEscaper.Replace(s)
}

func escapeDOT(s string) string {
	return dotEscaper.Replace(s)
}
