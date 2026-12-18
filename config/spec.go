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
	"log/slog"
	"os"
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
	Flows      *FlowSpec             `json:"flows,omitempty"`
	IO         map[string]ModuleSpec `json:"io,omitempty"`
	Transforms map[string]ModuleSpec `json:"transforms,omitempty"`
	FanOuts    map[string]FanOutSpec `json:"fanouts,omitempty"`
	Chains     map[string]ChainSpec  `json:"chains,omitempty"`
}

// ScriptSpec describes a Starlark lifecycle callback attached to FlowSpec.
type ScriptSpec struct {
	Code     string `json:"code,omitempty"`
	File     string `json:"file,omitempty"`
	Entry    string `json:"entry,omitempty"`
	MaxSteps int    `json:"max_steps,omitempty"`
}

// FlowSpec configures the optional pipeline-wide flow/session table.
type FlowSpec struct {
	Enabled        *bool        `json:"enabled,omitempty"`
	MaxFlows       int          `json:"max_flows,omitempty"`
	DefaultTimeout string       `json:"default_timeout,omitempty"`
	UDPTimeout     string       `json:"udp_timeout,omitempty"`
	TCPTimeout     string       `json:"tcp_timeout,omitempty"`
	ICMPTimeout    string       `json:"icmp_timeout,omitempty"`
	ClosingTimeout string       `json:"closing_timeout,omitempty"`
	OnCreate       []ScriptSpec `json:"on_create,omitempty"`
	OnEstablished  []ScriptSpec `json:"on_established,omitempty"`
	OnExpire       []ScriptSpec `json:"on_expire,omitempty"`
}

// IsEnabled reports whether pipeline flow tracking is active (defaults to true
// when FlowSpec is non-nil and Enabled is nil).
func (f *FlowSpec) IsEnabled() bool {
	return f != nil && (f.Enabled == nil || *f.Enabled)
}

// NewSpec creates an initialized empty pipeline Spec.
func NewSpec() *Spec {
	return &Spec{
		IO:         make(map[string]ModuleSpec),
		Transforms: make(map[string]ModuleSpec),
		FanOuts:    make(map[string]FanOutSpec),
		Chains:     make(map[string]ChainSpec),
	}
}

// EngineSpec holds engine-wide configuration options.
type EngineSpec struct {
	DefaultBufferSize int    `json:"default_buffer_size,omitempty"`
	LogLevel          string `json:"log_level,omitempty"`
}

// ParseLogLevel parses a canonical log level name ("debug", "info", "warn",
// "error"). An empty string defaults to slog.LevelInfo.
func ParseLogLevel(level string) (slog.Level, error) {
	switch strings.ToLower(level) {
	case "", "info":
		return slog.LevelInfo, nil
	case "debug":
		return slog.LevelDebug, nil
	case "warn":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return 0, fmt.Errorf("invalid log level %q (supported: debug, info, warn, error)", level)
	}
}

// NewLogger constructs a structured text logger writing to stderr at the given
// level (empty defaults to "info").
func NewLogger(level string) (*slog.Logger, error) {
	lvl, err := ParseLogLevel(level)
	if err != nil {
		return nil, err
	}
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: lvl})), nil
}

// ModuleSpec describes a typed module instance (an I/O module or Transformer).
type ModuleSpec struct {
	Type   string         `json:"type"`
	Config map[string]any `json:"config,omitempty"`
}

// ModuleRef references either a named transform (in Spec.Transforms) or an
// inline ModuleSpec.
type ModuleRef struct {
	Ref    string
	Inline *ModuleSpec
}

// MarshalJSON encodes a named module reference as a JSON string and an inline
// module as a ModuleSpec object.
func (r ModuleRef) MarshalJSON() ([]byte, error) {
	if r.Inline != nil {
		return json.Marshal(r.Inline)
	}
	return json.Marshal(r.Ref)
}

// UnmarshalJSON decodes either a JSON string (named reference) or a JSON object
// (inline ModuleSpec).
func (r *ModuleRef) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err == nil {
		r.Ref = s
		r.Inline = nil
		return nil
	}
	var m ModuleSpec
	if err := json.Unmarshal(data, &m); err != nil {
		return fmt.Errorf("module ref must be a string or module object: %w", err)
	}
	r.Ref = ""
	r.Inline = &m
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
	Enabled         *bool         `json:"enabled,omitempty"`
	TrackFlows      *bool         `json:"track_flows,omitempty"`
	From            []EndpointRef `json:"from,omitempty"`
	FanIn           bool          `json:"fan_in,omitempty"`
	FanInBufferSize int           `json:"fan_in_buffer_size,omitempty"`
	Transforms      []ModuleRef   `json:"transforms,omitempty"`
	To              *EndpointRef  `json:"to,omitempty"`
}

// IsEnabled reports whether the Chain is active (defaults to true when Enabled is nil).
func (c ChainSpec) IsEnabled() bool {
	return c.Enabled == nil || *c.Enabled
}

// TracksFlows reports whether packets entering the Chain participate in the
// pipeline flow table (defaults to true when TrackFlows is nil).
func (c ChainSpec) TracksFlows() bool {
	return c.TrackFlows == nil || *c.TrackFlows
}

// UsesFanIn reports whether the Chain should be bound via Engine.BindFanIn
// rather than direct Engine.Bind.
func (c ChainSpec) UsesFanIn() bool {
	return c.FanIn || len(c.From) > 1
}
