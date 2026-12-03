// Package config defines darkoob's format-agnostic pipeline Graph IR, static
// validator, extensible module Registry, and Engine builder.
//
// Frontends (such as the Starlark loader in config/starlark or CLI flags)
// translate user input into a *Spec. Spec.Validate verifies references,
// namespaces, and DAG acyclicity without opening sockets, and Build
// instantiates only the reachable modules and wires them into an *engine.Engine.
package config

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Fan-out modes and backpressure strategy names in the IR.
const (
	FanOutModeBroadcast = "broadcast"
	FanOutModeRoute     = "route"

	BackpressureBlock      = "block"
	BackpressureDropNewest = "drop_newest"
)

// Spec is the top-level format-agnostic pipeline Intermediate Representation.
type Spec struct {
	Engine     EngineSpec            `json:"engine,omitempty"`
	IO         map[string]ModuleSpec `json:"io,omitempty"`
	Transforms map[string]ModuleSpec `json:"transforms,omitempty"`
	Hooks      map[string]ModuleSpec `json:"hooks,omitempty"`
	FanOuts    map[string]FanOutSpec `json:"fanouts,omitempty"`
	Chains     map[string]ChainSpec  `json:"chains,omitempty"`
}

// NewSpec creates an initialized empty pipeline Spec.
func NewSpec() *Spec {
	return &Spec{
		IO:         make(map[string]ModuleSpec),
		Transforms: make(map[string]ModuleSpec),
		Hooks:      make(map[string]ModuleSpec),
		FanOuts:    make(map[string]FanOutSpec),
		Chains:     make(map[string]ChainSpec),
	}
}

// EngineSpec holds engine-wide configuration options.
type EngineSpec struct {
	DefaultBufferSize int `json:"default_buffer_size,omitempty"`
}

// ModuleSpec describes a typed module instance (an I/O module, Transformer, or Hook).
type ModuleSpec struct {
	Type   string               `json:"type"`
	Config map[string]any       `json:"config,omitempty"`
	Hooks  map[string][]HookRef `json:"hooks,omitempty"`
}

// HookRef references either a named hook in Spec.Hooks or an inline ModuleSpec
// attached to a module event.
type HookRef struct {
	Ref    string
	Inline *ModuleSpec
}

// MarshalJSON encodes a named hook reference as a JSON string and an inline
// hook as a ModuleSpec object.
func (h HookRef) MarshalJSON() ([]byte, error) {
	if h.Inline != nil {
		return json.Marshal(h.Inline)
	}
	return json.Marshal(h.Ref)
}

// UnmarshalJSON decodes either a JSON string (named reference) or a JSON object
// (inline ModuleSpec).
func (h *HookRef) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err == nil {
		h.Ref = s
		h.Inline = nil
		return nil
	}
	var m ModuleSpec
	if err := json.Unmarshal(data, &m); err != nil {
		return fmt.Errorf("hook ref must be a string or module object: %w", err)
	}
	h.Ref = ""
	h.Inline = &m
	return nil
}

// EndpointRef identifies a module (an I/O module, FanOut, or Chain) and an
// optional named port on an I/O module (for example "edge.reply").
type EndpointRef struct {
	Module string
	Port   string
}

// ParseEndpointRef parses "module" or "module.port" into an EndpointRef.
func ParseEndpointRef(s string) (EndpointRef, error) {
	if s == "" {
		return EndpointRef{}, fmt.Errorf("endpoint reference must not be empty")
	}
	parts := strings.Split(s, ".")
	switch len(parts) {
	case 1:
		return EndpointRef{Module: parts[0]}, nil
	case 2:
		if parts[0] == "" || parts[1] == "" {
			return EndpointRef{}, fmt.Errorf("invalid endpoint reference %q", s)
		}
		return EndpointRef{Module: parts[0], Port: parts[1]}, nil
	default:
		return EndpointRef{}, fmt.Errorf("invalid endpoint reference %q: expected module or module.port", s)
	}
}

// IsZero reports whether the EndpointRef is unset.
func (r EndpointRef) IsZero() bool {
	return r.Module == "" && r.Port == ""
}

// String formats r as "module" or "module.port".
func (r EndpointRef) String() string {
	if r.Port == "" {
		return r.Module
	}
	return r.Module + "." + r.Port
}

// MarshalJSON serializes EndpointRef as its compact string representation.
func (r EndpointRef) MarshalJSON() ([]byte, error) {
	return json.Marshal(r.String())
}

// UnmarshalJSON parses an EndpointRef from a JSON string.
func (r *EndpointRef) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	parsed, err := ParseEndpointRef(s)
	if err != nil {
		return err
	}
	*r = parsed
	return nil
}

// TransformRef references either a named transformer in Spec.Transforms or an
// inline ModuleSpec owned by a single Chain.
type TransformRef struct {
	Ref    string
	Inline *ModuleSpec
}

// MarshalJSON encodes a named reference as a JSON string and an inline
// transformer as a ModuleSpec object.
func (t TransformRef) MarshalJSON() ([]byte, error) {
	if t.Inline != nil {
		return json.Marshal(t.Inline)
	}
	return json.Marshal(t.Ref)
}

// UnmarshalJSON decodes either a JSON string (named reference) or a JSON object
// (inline ModuleSpec).
func (t *TransformRef) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err == nil {
		t.Ref = s
		t.Inline = nil
		return nil
	}
	var m ModuleSpec
	if err := json.Unmarshal(data, &m); err != nil {
		return fmt.Errorf("transform ref must be a string or module object: %w", err)
	}
	t.Ref = ""
	t.Inline = &m
	return nil
}

// RouteSpec defines a single match-based routing entry in a routed FanOut.
type RouteSpec struct {
	Name  string         `json:"name,omitempty"`
	Match map[string]any `json:"match,omitempty"`
	To    EndpointRef    `json:"to"`
}

// FanOutSpec describes a goroutine-backed FanOut connector (broadcast or routed).
type FanOutSpec struct {
	Mode         string        `json:"mode,omitempty"`
	BufferSize   int           `json:"buffer_size,omitempty"`
	Backpressure string        `json:"backpressure,omitempty"`
	Branches     []EndpointRef `json:"branches,omitempty"`
	Routes       []RouteSpec   `json:"routes,omitempty"`
	Default      *EndpointRef  `json:"default,omitempty"`
}

// EffectiveMode returns the normalized FanOut mode ("broadcast" when unset).
func (f FanOutSpec) EffectiveMode() string {
	if f.Mode == "" {
		return FanOutModeBroadcast
	}
	return strings.ToLower(f.Mode)
}

// EffectiveBackpressure returns the normalized backpressure mode ("block" when unset).
func (f FanOutSpec) EffectiveBackpressure() string {
	if f.Backpressure == "" {
		return BackpressureBlock
	}
	return strings.ToLower(f.Backpressure)
}

// ChainSpec describes a sequential processing Chain and its optional Input bindings.
type ChainSpec struct {
	Enabled         *bool          `json:"enabled,omitempty"`
	From            []EndpointRef  `json:"from,omitempty"`
	FanIn           bool           `json:"fan_in,omitempty"`
	FanInBufferSize int            `json:"fan_in_buffer_size,omitempty"`
	Transforms      []TransformRef `json:"transforms,omitempty"`
	To              *EndpointRef   `json:"to,omitempty"`
}

// IsEnabled reports whether the Chain is active (defaults to true when Enabled is nil).
func (c ChainSpec) IsEnabled() bool {
	return c.Enabled == nil || *c.Enabled
}

// UsesFanIn reports whether the Chain should be bound via Engine.BindFanIn
// rather than direct Engine.Bind.
func (c ChainSpec) UsesFanIn() bool {
	return c.FanIn || len(c.From) > 1
}
