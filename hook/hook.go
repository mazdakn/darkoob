// Package hook defines darkoob's generic, capability-based module hook
// abstraction.
//
// Any module (I/O, Transformer, etc.) can hold a *Runner configured with
// EventSpec declarations that define each hookable event point and the exact
// Capabilities granted to hooks invoked for that event (for example,
// udpserver's "client_accept" grants CapRead | CapMeta | CapVerdict, whereas
// passthrough's "packet" grants CapAll with an explicit WritableFields
// allowlist). Individual hooks may be further attenuated with Restrict.
//
// Modules build a host-owned *Event with initial fields and metadata, invoke
// registered hooks (Go functions, Starlark scripts, or WebAssembly modules) via
// Runner.Run, and inspect the resulting Action, changed fields, and metadata.
// Hooks only receive a capability-scoped *Context and cannot perform operations
// or access data outside their granted capabilities.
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

type compiledSpec struct {
	spec        EventSpec
	writableSet map[string]bool
	writableAll bool
}

func compileEventSpec(spec EventSpec) *compiledSpec {
	cloned := spec.Clone()
	cs := &compiledSpec{
		spec:        cloned,
		writableAll: len(cloned.WritableFields) == 0,
	}
	if !cs.writableAll {
		cs.writableSet = make(map[string]bool, len(cloned.WritableFields))
		for _, k := range cloned.WritableFields {
			if k != "" {
				cs.writableSet[k] = true
			}
		}
	}
	return cs
}

// Event is the host-owned event invocation built by a module before invoking
// hooks and inspected afterward to read changed fields and metadata. Hooks
// never receive *Event directly; instead they receive a capability-restricted
// *Context view via Event.Context().
type Event struct {
	compiled    *compiledSpec
	module      string
	fields      map[string]any
	meta        map[string]any
	changedKeys []string
}

// NewEvent constructs a host-owned Event for spec and moduleName.
func NewEvent(spec EventSpec, moduleName string) *Event {
	return &Event{
		compiled: compileEventSpec(spec),
		module:   moduleName,
	}
}

// Event returns the event name.
func (e *Event) Event() string {
	if e == nil || e.compiled == nil {
		return ""
	}
	return e.compiled.spec.Name
}

// Module returns the originating module name.
func (e *Event) Module() string {
	if e == nil {
		return ""
	}
	return e.module
}

// Spec returns a copy of the event's capability specification.
func (e *Event) Spec() EventSpec {
	if e == nil || e.compiled == nil {
		return EventSpec{}
	}
	return e.compiled.spec.Clone()
}

// WithField sets an initial module-provided field and returns e for chaining.
// Initial fields are not recorded in ChangedKeys.
func (e *Event) WithField(key string, val any) *Event {
	if e == nil {
		return nil
	}
	if e.fields == nil {
		e.fields = make(map[string]any)
	}
	e.fields[key] = val
	return e
}

// WithFields copies all entries from fields into the event's initial fields and
// returns e for chaining. Initial fields are not recorded in ChangedKeys.
func (e *Event) WithFields(fields map[string]any) *Event {
	if e == nil || len(fields) == 0 {
		return e
	}
	if e.fields == nil {
		e.fields = make(map[string]any, len(fields))
	}
	maps.Copy(e.fields, fields)
	return e
}

// WithMeta seeds the event's initial metadata with a deep copy of meta and
// returns e for chaining.
func (e *Event) WithMeta(meta map[string]any) *Event {
	if e == nil {
		return nil
	}
	if len(meta) == 0 {
		e.meta = nil
		return e
	}
	e.meta = CloneMap(meta)
	return e
}

// Field returns the host-visible value of key regardless of hook capabilities.
func (e *Event) Field(key string) (any, bool) {
	if e == nil || e.fields == nil {
		return nil, false
	}
	v, ok := e.fields[key]
	return v, ok
}

// FieldKeys returns the sorted keys present in the event's fields.
func (e *Event) FieldKeys() []string {
	if e == nil || len(e.fields) == 0 {
		return nil
	}
	return slices.Sorted(maps.Keys(e.fields))
}

// ChangedKeys returns the field keys mutated by hooks in order of their most
// recent write.
func (e *Event) ChangedKeys() []string {
	if e == nil || len(e.changedKeys) == 0 {
		return nil
	}
	return slices.Clone(e.changedKeys)
}

// GetMeta returns the host-visible metadata value stored under key.
func (e *Event) GetMeta(key string) (any, bool) {
	if e == nil || e.meta == nil {
		return nil, false
	}
	v, ok := e.meta[key]
	return v, ok
}

// Meta returns a deep-cloned snapshot of the event's metadata map (or nil when
// empty).
func (e *Event) Meta() map[string]any {
	if e == nil || len(e.meta) == 0 {
		return nil
	}
	return CloneMap(e.meta)
}

// MetaKeys returns the sorted keys present in the event's metadata.
func (e *Event) MetaKeys() []string {
	if e == nil || len(e.meta) == 0 {
		return nil
	}
	return slices.Sorted(maps.Keys(e.meta))
}

// Clone returns an independent deep copy of e.
func (e *Event) Clone() *Event {
	if e == nil {
		return nil
	}
	return &Event{
		compiled:    e.compiled,
		module:      e.module,
		fields:      CloneMap(e.fields),
		meta:        CloneMap(e.meta),
		changedKeys: slices.Clone(e.changedKeys),
	}
}

// Context returns a capability-scoped *Context view backed by e, suitable for
// passing to Hook.Run.
func (e *Event) Context() *Context {
	if e == nil || e.compiled == nil {
		return nil
	}
	return &Context{
		ev:          e,
		caps:        e.compiled.spec.Capabilities,
		writableSet: e.compiled.writableSet,
		writableAll: e.compiled.writableAll,
	}
}

func (e *Event) restrictedContext(cs *compiledSpec) *Context {
	// Fast path: event was created via Runner.NewEvent using the exact same
	// pre-compiled spec, avoiding any map allocations.
	if e.compiled == cs {
		return &Context{
			ev:          e,
			caps:        cs.spec.Capabilities,
			writableSet: cs.writableSet,
			writableAll: cs.writableAll,
		}
	}

	caps := e.compiled.spec.Capabilities & cs.spec.Capabilities

	var writableSet map[string]bool
	var writableAll bool

	switch {
	case e.compiled.writableAll && cs.writableAll:
		writableAll = true
	case e.compiled.writableAll:
		writableAll = false
		writableSet = cs.writableSet
	case cs.writableAll:
		writableAll = false
		writableSet = e.compiled.writableSet
	default:
		writableAll = false
		if slices.Equal(e.compiled.spec.WritableFields, cs.spec.WritableFields) {
			writableSet = cs.writableSet
		} else {
			writableSet = make(map[string]bool)
			for k := range cs.writableSet {
				if e.compiled.writableSet[k] {
					writableSet[k] = true
				}
			}
		}
	}

	return &Context{
		ev:          e,
		caps:        caps,
		writableSet: writableSet,
		writableAll: writableAll,
	}
}

func (e *Event) setFieldInternal(key string, val any) {
	if e.fields == nil {
		e.fields = make(map[string]any)
	}
	e.fields[key] = val
	if idx := slices.Index(e.changedKeys, key); idx >= 0 {
		e.changedKeys = slices.Delete(e.changedKeys, idx, idx+1)
	}
	e.changedKeys = append(e.changedKeys, key)
}

// Context is the capability-scoped handle passed to Hook.Run. Every operation
// is checked against the capabilities granted for the invocation, and hooks
// cannot escalate or mutate their own capabilities.
type Context struct {
	ev          *Event
	caps        Capability
	writableSet map[string]bool
	writableAll bool
}

// Restrict returns a narrower Context whose capabilities are intersected with
// maxCaps. Restrict can only attenuate privileges and never escalate them.
func (c *Context) Restrict(maxCaps Capability) *Context {
	if c == nil {
		return nil
	}
	return &Context{
		ev:          c.ev,
		caps:        c.caps & maxCaps,
		writableSet: c.writableSet,
		writableAll: c.writableAll,
	}
}

// Event returns the event name. Always permitted.
func (c *Context) Event() string {
	if c == nil || c.ev == nil {
		return ""
	}
	return c.ev.Event()
}

// Module returns the originating module name. Always permitted.
func (c *Context) Module() string {
	if c == nil || c.ev == nil {
		return ""
	}
	return c.ev.module
}

// Capabilities returns the bitmask of capabilities granted to this Context.
func (c *Context) Capabilities() Capability {
	if c == nil {
		return CapNone
	}
	return c.caps
}

// HasCapability reports whether this Context grants every flag in required.
func (c *Context) HasCapability(required Capability) bool {
	if c == nil {
		return false
	}
	return c.caps.Has(required)
}

// CanWriteField reports whether this Context permits writing key.
func (c *Context) CanWriteField(key string) bool {
	if c == nil || !c.caps.Has(CapWrite) || key == "" {
		return false
	}
	if c.writableAll {
		return true
	}
	return c.writableSet[key]
}

// WritableFields returns the sorted list of writable field keys when a field
// allowlist is active (returning a non-nil empty slice when the allowlist
// permits no fields), or nil when CapWrite is not granted or all fields are
// writable.
func (c *Context) WritableFields() []string {
	if c == nil || !c.caps.Has(CapWrite) || c.writableAll {
		return nil
	}
	if len(c.writableSet) == 0 {
		return []string{}
	}
	return slices.Sorted(maps.Keys(c.writableSet))
}

// Field returns a cloned copy of the event field under key if CapRead is
// granted and key exists.
func (c *Context) Field(key string) (any, bool) {
	if c == nil || c.ev == nil || !c.caps.Has(CapRead) || c.ev.fields == nil {
		return nil, false
	}
	v, ok := c.ev.fields[key]
	if !ok {
		return nil, false
	}
	return cloneValue(v), true
}

// Fields returns a deep-cloned snapshot of all event fields if CapRead is
// granted, or nil otherwise.
func (c *Context) Fields() map[string]any {
	if c == nil || c.ev == nil || !c.caps.Has(CapRead) {
		return nil
	}
	return CloneMap(c.ev.fields)
}

// HasField reports whether key exists in the event's fields (requires CapRead).
func (c *Context) HasField(key string) bool {
	if c == nil || c.ev == nil || !c.caps.Has(CapRead) || c.ev.fields == nil {
		return false
	}
	_, ok := c.ev.fields[key]
	return ok
}

// FieldKeys returns the sorted field keys if CapRead is granted.
func (c *Context) FieldKeys() []string {
	if c == nil || c.ev == nil || !c.caps.Has(CapRead) {
		return nil
	}
	return c.ev.FieldKeys()
}

// SetField mutates an event field if CapWrite is granted and key is permitted
// by the event's writable field allowlist.
func (c *Context) SetField(key string, val any) error {
	if c == nil || c.ev == nil {
		return fmt.Errorf("hook context must not be nil")
	}
	if !c.caps.Has(CapWrite) {
		return DeniedError(CapWrite, c.Event())
	}
	if key == "" {
		return fmt.Errorf("field key must not be empty")
	}
	if !c.writableAll && !c.writableSet[key] {
		return FieldNotWritableError(key, c.Event())
	}
	c.ev.setFieldInternal(key, cloneValue(val))
	return nil
}

// GetMeta returns a cloned copy of the metadata value under key if CapRead is
// granted and key exists.
func (c *Context) GetMeta(key string) (any, bool) {
	if c == nil || c.ev == nil || !c.caps.Has(CapRead) || c.ev.meta == nil {
		return nil, false
	}
	v, ok := c.ev.meta[key]
	if !ok {
		return nil, false
	}
	return cloneValue(v), true
}

// Meta returns a deep-cloned snapshot of event metadata if CapRead is granted,
// or nil otherwise.
func (c *Context) Meta() map[string]any {
	if c == nil || c.ev == nil || !c.caps.Has(CapRead) {
		return nil
	}
	return CloneMap(c.ev.meta)
}

// MetaKeys returns the sorted metadata keys if CapRead is granted.
func (c *Context) MetaKeys() []string {
	if c == nil || c.ev == nil || !c.caps.Has(CapRead) {
		return nil
	}
	return c.ev.MetaKeys()
}

// SetMeta stores a metadata value under key if CapMeta is granted.
func (c *Context) SetMeta(key string, val any) error {
	if c == nil || c.ev == nil {
		return fmt.Errorf("hook context must not be nil")
	}
	if !c.caps.Has(CapMeta) {
		return DeniedError(CapMeta, c.Event())
	}
	if key == "" {
		return fmt.Errorf("meta key must not be empty")
	}
	if c.ev.meta == nil {
		c.ev.meta = make(map[string]any)
	}
	c.ev.meta[key] = cloneValue(val)
	return nil
}

// DelMeta removes key from metadata if CapMeta is granted.
func (c *Context) DelMeta(key string) error {
	if c == nil || c.ev == nil {
		return fmt.Errorf("hook context must not be nil")
	}
	if !c.caps.Has(CapMeta) {
		return DeniedError(CapMeta, c.Event())
	}
	if c.ev.meta == nil {
		return nil
	}
	delete(c.ev.meta, key)
	return nil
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
// hook event points and their capability specifications.
type Hookable interface {
	SupportedHooks() []string
	HookSpecs() []EventSpec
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

type restrictedHook struct {
	inner   Hook
	maxCaps Capability
}

// Restrict wraps h so that its Context capabilities are attenuated to at most
// maxCaps (intersected with the event's granted capabilities). Restrict can
// only narrow privileges, never escalate them. If h implements io.Closer, the
// returned Hook forwards Close to h.
func Restrict(h Hook, maxCaps Capability) Hook {
	if h == nil {
		return nil
	}
	if rh, ok := h.(*restrictedHook); ok {
		return &restrictedHook{
			inner:   rh.inner,
			maxCaps: rh.maxCaps & maxCaps,
		}
	}
	return &restrictedHook{inner: h, maxCaps: maxCaps}
}

func (r *restrictedHook) Name() string { return r.inner.Name() }

func (r *restrictedHook) Run(ctx context.Context, hctx *Context) (Action, error) {
	scoped := hctx.Restrict(r.maxCaps)
	act, err := r.inner.Run(ctx, scoped)
	if err != nil {
		return act, err
	}
	if act == Deny && !scoped.HasCapability(CapVerdict) {
		return Deny, DeniedError(CapVerdict, scoped.Event())
	}
	return act, nil
}

func (r *restrictedHook) Close() error {
	if c, ok := r.inner.(io.Closer); ok {
		return c.Close()
	}
	return nil
}

func unwrapHook(h Hook) Hook {
	for {
		rh, ok := h.(*restrictedHook)
		if !ok {
			return h
		}
		h = rh.inner
	}
}

// Registration pairs a hook event name with a Hook before attaching to a
// Runner. Modules that accept hooks via functional options can store
// []Registration and pass them to NewRunnerWith.
type Registration struct {
	Event string
	Hook  Hook
}

// Runner manages hooks registered per event name on a module and executes them
// sequentially in registration order with capability enforcement. It is safe
// for concurrent use and implements io.Closer to release any closable hooks.
type Runner struct {
	mu    sync.RWMutex
	specs map[string]*compiledSpec // immutable after NewRunner
	hooks map[string][]Hook        // copy-on-write slices guarded by mu
}

// NewRunner creates a Runner. When specs is non-empty, Add rejects any event
// name not declared in specs, and Run enforces each event's declared
// capabilities.
func NewRunner(specs ...EventSpec) *Runner {
	r := &Runner{
		hooks: make(map[string][]Hook),
	}
	if len(specs) > 0 {
		r.specs = make(map[string]*compiledSpec, len(specs))
		for _, spec := range specs {
			if spec.Name != "" {
				r.specs[spec.Name] = compileEventSpec(spec)
			}
		}
	}
	return r
}

// NewRunnerWith creates a Runner for specs and adds all registrations in order,
// returning the first registration error encountered.
func NewRunnerWith(specs []EventSpec, regs []Registration) (*Runner, error) {
	r := NewRunner(specs...)
	for _, reg := range regs {
		if err := r.Add(reg.Event, reg.Hook); err != nil {
			return nil, err
		}
	}
	return r, nil
}

// NewEvent constructs a host-owned Event for a declared event name on r,
// reusing r's pre-compiled EventSpec without extra map allocations.
func (r *Runner) NewEvent(event, moduleName string) (*Event, error) {
	if r == nil {
		return nil, fmt.Errorf("hook runner must not be nil")
	}
	cs, ok := r.specs[event]
	if !ok {
		return nil, fmt.Errorf("unsupported hook event %q", event)
	}
	return &Event{
		compiled: cs,
		module:   moduleName,
	}, nil
}

// Add appends h to the hook chain for event.
func (r *Runner) Add(event string, h Hook) error {
	if event == "" {
		return fmt.Errorf("hook event name must not be empty")
	}
	if h == nil {
		return fmt.Errorf("hook for event %q must not be nil", event)
	}

	if len(r.specs) > 0 {
		if _, ok := r.specs[event]; !ok {
			return fmt.Errorf("unsupported hook event %q (supported: %s)", event, strings.Join(slices.Sorted(maps.Keys(r.specs)), ", "))
		}
	}

	r.mu.Lock()
	old := r.hooks[event]
	next := make([]Hook, len(old)+1)
	copy(next, old)
	next[len(old)] = h
	r.hooks[event] = next
	r.mu.Unlock()
	return nil
}

// Has reports whether at least one hook is registered for event.
func (r *Runner) Has(event string) bool {
	if r == nil {
		return false
	}
	r.mu.RLock()
	has := len(r.hooks[event]) > 0
	r.mu.RUnlock()
	return has
}

// Hooks returns a snapshot slice of hooks registered for event.
func (r *Runner) Hooks(event string) []Hook {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	list := slices.Clone(r.hooks[event])
	r.mu.RUnlock()
	return list
}

// SupportedEvents returns the sorted list of allowed event names configured on
// this Runner, or nil if all event names are allowed.
func (r *Runner) SupportedEvents() []string {
	if r == nil || len(r.specs) == 0 {
		return nil
	}
	return slices.Sorted(maps.Keys(r.specs))
}

// EventSpecs returns the sorted list of EventSpec declarations configured on
// this Runner, or nil if no specs were declared.
func (r *Runner) EventSpecs() []EventSpec {
	if r == nil || len(r.specs) == 0 {
		return nil
	}
	names := slices.Sorted(maps.Keys(r.specs))
	out := make([]EventSpec, len(names))
	for i, name := range names {
		out[i] = r.specs[name].spec.Clone()
	}
	return out
}

// EventSpec returns the declared EventSpec for event, if any.
func (r *Runner) EventSpec(event string) (EventSpec, bool) {
	if r == nil || len(r.specs) == 0 {
		return EventSpec{}, false
	}
	cs, ok := r.specs[event]
	if !ok {
		return EventSpec{}, false
	}
	return cs.spec.Clone(), true
}

// Run executes all hooks registered for ev.Event() sequentially in registration
// order, passing each hook a capability-scoped *Context derived from ev (and
// bounded by the Runner's declared EventSpec if present). If any hook returns
// Deny or an error, execution stops immediately and that result is returned.
// Returning Deny when CapVerdict is not granted fails with ErrCapabilityDenied.
func (r *Runner) Run(ctx context.Context, ev *Event) (Action, error) {
	if ev == nil {
		return Deny, fmt.Errorf("hook event must not be nil")
	}
	if r == nil {
		return Allow, nil
	}

	evName := ev.Event()
	var (
		cs      *compiledSpec
		hasSpec bool
	)
	if len(r.specs) > 0 {
		cs, hasSpec = r.specs[evName]
		if !hasSpec {
			return Deny, fmt.Errorf("unsupported hook event %q", evName)
		}
	}

	r.mu.RLock()
	list := r.hooks[evName]
	r.mu.RUnlock()

	if len(list) == 0 {
		return Allow, nil
	}

	var hctx *Context
	if hasSpec {
		hctx = ev.restrictedContext(cs)
	} else {
		hctx = ev.Context()
	}

	for _, h := range list {
		if ctx != nil {
			if err := ctx.Err(); err != nil {
				return Deny, err
			}
		}
		act, err := h.Run(ctx, hctx)
		if err != nil {
			return Deny, fmt.Errorf("hook %q (%s): %w", h.Name(), evName, err)
		}
		if act == Deny {
			if !hctx.HasCapability(CapVerdict) {
				return Deny, fmt.Errorf("hook %q (%s): %w", h.Name(), evName, DeniedError(CapVerdict, evName))
			}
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
		target := unwrapHook(h)
		if reflect.TypeOf(target).Comparable() {
			if seen[target] {
				continue
			}
			seen[target] = true
		}
		if c, ok := target.(io.Closer); ok {
			if err := c.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}
