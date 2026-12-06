// Package hook defines darkoob's generic module hook abstraction.
//
// Any module (I/O, Transformer, etc.) can embed or hold a *Runner to expose
// named lifecycle or event hook points (for example, udpserver's
// "client_accept" event). Modules populate a *Context with event-specific
// fields, invoke registered hooks (Go functions, Starlark scripts, or
// WebAssembly modules), act on the returned Action verdict (Allow or Deny),
// and optionally read metadata attached by hooks via Context.Meta.
package hook

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"maps"
	"reflect"
	"slices"
	"strings"
	"sync"
)

// Action directs how a module proceeds after a Hook executes for an event.
type Action uint8

const (
	// Allow permits the module to proceed with the event and continues
	// evaluating subsequent hooks registered for the same event.
	Allow Action = iota
	// Deny rejects the event and halts evaluation of subsequent hooks.
	Deny
)

// String returns the human-readable name of the action.
func (a Action) String() string {
	switch a {
	case Allow:
		return "Allow"
	case Deny:
		return "Deny"
	default:
		return fmt.Sprintf("Action(%d)", a)
	}
}

// Context carries module-supplied event information into a Hook invocation,
// along with a mutable Meta map that hooks can read and write to pass data
// back to the calling module or downstream hooks. Hooks may also mutate or add
// fields via SetField; modules can inspect ChangedKeys to apply field updates.
type Context struct {
	Event  string
	Module string
	Fields map[string]any
	Meta   map[string]any

	changedKeys []string
}

// NewContext constructs a Context for the given event and module name.
func NewContext(event, moduleName string) *Context {
	return &Context{
		Event:  event,
		Module: moduleName,
	}
}

// WithField sets a module-provided initial context field and returns c for
// chaining. Initial fields are not recorded as hook mutations.
func (c *Context) WithField(key string, val any) *Context {
	if c.Fields == nil {
		c.Fields = make(map[string]any)
	}
	c.Fields[key] = val
	return c
}

// WithFields copies all entries from fields into c.Fields and returns c.
// Initial fields are not recorded as hook mutations.
func (c *Context) WithFields(fields map[string]any) *Context {
	if len(fields) == 0 {
		return c
	}
	if c.Fields == nil {
		c.Fields = make(map[string]any, len(fields))
	}
	maps.Copy(c.Fields, fields)
	return c
}

// SetField sets or updates a field in c.Fields and records key as mutated in
// write order so the calling module can apply field updates back if desired.
func (c *Context) SetField(key string, val any) {
	if c.Fields == nil {
		c.Fields = make(map[string]any)
	}
	c.Fields[key] = val
	if idx := slices.Index(c.changedKeys, key); idx >= 0 {
		c.changedKeys = slices.Delete(c.changedKeys, idx, idx+1)
	}
	c.changedKeys = append(c.changedKeys, key)
}

// ChangedKeys returns the field keys modified via SetField in order of their
// most recent write.
func (c *Context) ChangedKeys() []string {
	if c == nil || len(c.changedKeys) == 0 {
		return nil
	}
	return slices.Clone(c.changedKeys)
}

// Field returns the value of a module-provided context field.
func (c *Context) Field(key string) (any, bool) {
	if c == nil || c.Fields == nil {
		return nil, false
	}
	v, ok := c.Fields[key]
	return v, ok
}

// HasField reports whether key is present in c.Fields.
func (c *Context) HasField(key string) bool {
	_, ok := c.Field(key)
	return ok
}

// FieldKeys returns the sorted keys present in c.Fields.
func (c *Context) FieldKeys() []string {
	if c == nil || len(c.Fields) == 0 {
		return nil
	}
	return slices.Sorted(maps.Keys(c.Fields))
}

// GetMeta returns the metadata value stored under key.
func (c *Context) GetMeta(key string) (any, bool) {
	if c == nil || c.Meta == nil {
		return nil, false
	}
	v, ok := c.Meta[key]
	return v, ok
}

// SetMeta stores a metadata value under key, initializing Meta if needed.
func (c *Context) SetMeta(key string, val any) {
	if c.Meta == nil {
		c.Meta = make(map[string]any)
	}
	c.Meta[key] = val
}

// DelMeta removes key from Meta.
func (c *Context) DelMeta(key string) {
	if c == nil || c.Meta == nil {
		return
	}
	delete(c.Meta, key)
}

// MetaKeys returns the sorted keys present in c.Meta.
func (c *Context) MetaKeys() []string {
	if c == nil || len(c.Meta) == 0 {
		return nil
	}
	return slices.Sorted(maps.Keys(c.Meta))
}

// Clone returns a copy of c with cloned Fields and Meta maps. Byte slices,
// string slices, []any slices, and map[string]any values are deep-copied.
func (c *Context) Clone() *Context {
	if c == nil {
		return nil
	}
	return &Context{
		Event:       c.Event,
		Module:      c.Module,
		Fields:      CloneMap(c.Fields),
		Meta:        CloneMap(c.Meta),
		changedKeys: slices.Clone(c.changedKeys),
	}
}

// CloneMap returns a deep copy of a string-keyed metadata/field map.
// Returns nil when src is empty.
func CloneMap(src map[string]any) map[string]any {
	if len(src) == 0 {
		return nil
	}
	dst := make(map[string]any, len(src))
	for k, v := range src {
		dst[k] = cloneValue(v)
	}
	return dst
}

func cloneValue(v any) any {
	switch x := v.(type) {
	case []byte:
		return bytes.Clone(x)
	case []string:
		return slices.Clone(x)
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = cloneValue(item)
		}
		return out
	case map[string]any:
		return CloneMap(x)
	default:
		return v
	}
}

// Hook executes user-defined logic at a module lifecycle or event point.
// Implementations must be safe for concurrent use if attached to modules that
// fire hooks from multiple goroutines. Hooks that hold resources (such as a
// WebAssembly runtime) may also implement io.Closer.
type Hook interface {
	Name() string
	Run(ctx context.Context, hctx *Context) (Action, error)
}

// Hookable is an optional interface implemented by modules that expose named
// hook event points.
type Hookable interface {
	SupportedHooks() []string
}

// Func adapts a plain Go function to the Hook interface.
type Func struct {
	name string
	fn   func(ctx context.Context, hctx *Context) (Action, error)
}

// NewFunc constructs a named Hook backed by fn.
func NewFunc(name string, fn func(ctx context.Context, hctx *Context) (Action, error)) *Func {
	return &Func{name: name, fn: fn}
}

// Name returns the hook name.
func (f *Func) Name() string { return f.name }

// Run invokes the underlying function, defaulting to Allow if fn is nil.
func (f *Func) Run(ctx context.Context, hctx *Context) (Action, error) {
	if f.fn == nil {
		return Allow, nil
	}
	return f.fn(ctx, hctx)
}

// Registration pairs a hook event name with a Hook before attaching to a
// Runner. Modules that accept hooks via functional options can store
// []Registration and pass them to NewRunnerWith.
type Registration struct {
	Event string
	Hook  Hook
}

// Runner manages hooks registered per event name on a module and executes them
// sequentially in registration order. It is safe for concurrent use and
// implements io.Closer to release any closable hooks.
type Runner struct {
	mu      sync.RWMutex
	allowed map[string]bool
	hooks   map[string][]Hook
}

// NewRunner creates a Runner. When allowedEvents is non-empty, Add rejects any
// event name not in allowedEvents.
func NewRunner(allowedEvents ...string) *Runner {
	r := &Runner{
		hooks: make(map[string][]Hook),
	}
	if len(allowedEvents) > 0 {
		r.allowed = make(map[string]bool, len(allowedEvents))
		for _, ev := range allowedEvents {
			if ev != "" {
				r.allowed[ev] = true
			}
		}
	}
	return r
}

// NewRunnerWith creates a Runner for allowedEvents and adds all registrations
// in order, returning the first registration error encountered.
func NewRunnerWith(allowedEvents []string, regs []Registration) (*Runner, error) {
	r := NewRunner(allowedEvents...)
	for _, reg := range regs {
		if err := r.Add(reg.Event, reg.Hook); err != nil {
			return nil, err
		}
	}
	return r, nil
}

// Add appends h to the hook chain for event.
func (r *Runner) Add(event string, h Hook) error {
	if event == "" {
		return fmt.Errorf("hook event name must not be empty")
	}
	if h == nil {
		return fmt.Errorf("hook for event %q must not be nil", event)
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if len(r.allowed) > 0 && !r.allowed[event] {
		return fmt.Errorf("unsupported hook event %q (supported: %s)", event, strings.Join(slices.Sorted(maps.Keys(r.allowed)), ", "))
	}

	r.hooks[event] = append(r.hooks[event], h)
	return nil
}

// Has reports whether at least one hook is registered for event.
func (r *Runner) Has(event string) bool {
	if r == nil {
		return false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.hooks[event]) > 0
}

// Hooks returns a snapshot slice of hooks registered for event.
func (r *Runner) Hooks(event string) []Hook {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return slices.Clone(r.hooks[event])
}

// SupportedEvents returns the sorted list of allowed event names configured
// on this Runner, or nil if all event names are allowed.
func (r *Runner) SupportedEvents() []string {
	if r == nil || len(r.allowed) == 0 {
		return nil
	}
	return slices.Sorted(maps.Keys(r.allowed))
}

// Run executes all hooks registered for hctx.Event sequentially in
// registration order. If any hook returns Deny or an error, execution stops
// immediately and that result is returned.
func (r *Runner) Run(ctx context.Context, hctx *Context) (Action, error) {
	if hctx == nil {
		return Deny, fmt.Errorf("hook context must not be nil")
	}
	if r == nil {
		return Allow, nil
	}

	r.mu.RLock()
	list := slices.Clone(r.hooks[hctx.Event])
	r.mu.RUnlock()

	if len(list) == 0 {
		return Allow, nil
	}

	for _, h := range list {
		if ctx != nil {
			if err := ctx.Err(); err != nil {
				return Deny, err
			}
		}
		act, err := h.Run(ctx, hctx)
		if err != nil {
			return Deny, fmt.Errorf("hook %q (%s): %w", h.Name(), hctx.Event, err)
		}
		if act == Deny {
			return Deny, nil
		}
	}
	return Allow, nil
}

// Close closes every unique registered hook that implements io.Closer.
func (r *Runner) Close() error {
	if r == nil {
		return nil
	}

	r.mu.RLock()
	var all []Hook
	for _, list := range r.hooks {
		all = append(all, list...)
	}
	r.mu.RUnlock()

	seen := make(map[any]bool, len(all))
	var firstErr error
	for _, h := range all {
		if h == nil {
			continue
		}
		if reflect.TypeOf(h).Comparable() {
			if seen[h] {
				continue
			}
			seen[h] = true
		}
		if c, ok := h.(io.Closer); ok {
			if err := c.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}
