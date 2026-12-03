package config

import (
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"sync"

	"github.com/mazdakn/darkoob/hook"
	"github.com/mazdakn/darkoob/module"
)

// BuildContext provides shared runtime dependencies to module factories during
// pipeline construction.
type BuildContext struct {
	Logger *slog.Logger
	// Hooks contains resolved hooks attached to the module currently being
	// constructed, keyed by event name.
	Hooks map[string][]hook.Hook
}

// IOFactory constructs an I/O module instance (implementing module.Input,
// module.Output, and optionally module.InputPorts / module.OutputPorts /
// io.Closer) from a module name and configuration map.
type IOFactory func(ctx BuildContext, name string, cfg map[string]any) (any, error)

// TransformFactory constructs a module.Transformer from a module name and
// configuration map.
type TransformFactory func(ctx BuildContext, name string, cfg map[string]any) (module.Transformer, error)

// HookFactory constructs a hook.Hook from a hook name and configuration map.
type HookFactory func(ctx BuildContext, name string, cfg map[string]any) (hook.Hook, error)

// Registry maps module type names in a Spec to their Go constructors.
type Registry struct {
	mu         sync.RWMutex
	io         map[string]IOFactory
	transforms map[string]TransformFactory
	hooks      map[string]HookFactory
}

// NewRegistry returns an empty module Registry.
func NewRegistry() *Registry {
	return &Registry{
		io:         make(map[string]IOFactory),
		transforms: make(map[string]TransformFactory),
		hooks:      make(map[string]HookFactory),
	}
}

// DefaultRegistry returns a Registry pre-populated with darkoob's built-in
// I/O modules, transformers, and hooks.
func DefaultRegistry() *Registry {
	r := NewRegistry()
	registerBuiltins(r)
	return r
}

// RegisterIO registers an I/O module factory under typeName.
func (r *Registry) RegisterIO(typeName string, factory IOFactory) error {
	if typeName == "" {
		return fmt.Errorf("io type name must not be empty")
	}
	if factory == nil {
		return fmt.Errorf("io factory for %q must not be nil", typeName)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.io[typeName]; exists {
		return fmt.Errorf("io type %q is already registered", typeName)
	}
	r.io[typeName] = factory
	return nil
}

// RegisterTransform registers a Transformer factory under typeName.
func (r *Registry) RegisterTransform(typeName string, factory TransformFactory) error {
	if typeName == "" {
		return fmt.Errorf("transform type name must not be empty")
	}
	if factory == nil {
		return fmt.Errorf("transform factory for %q must not be nil", typeName)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.transforms[typeName]; exists {
		return fmt.Errorf("transform type %q is already registered", typeName)
	}
	r.transforms[typeName] = factory
	return nil
}

// RegisterHook registers a Hook factory under typeName.
func (r *Registry) RegisterHook(typeName string, factory HookFactory) error {
	if typeName == "" {
		return fmt.Errorf("hook type name must not be empty")
	}
	if factory == nil {
		return fmt.Errorf("hook factory for %q must not be nil", typeName)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.hooks[typeName]; exists {
		return fmt.Errorf("hook type %q is already registered", typeName)
	}
	r.hooks[typeName] = factory
	return nil
}

// LookupIO retrieves the I/O factory registered for typeName.
func (r *Registry) LookupIO(typeName string) (IOFactory, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	f, ok := r.io[typeName]
	return f, ok
}

// LookupTransform retrieves the Transformer factory registered for typeName.
func (r *Registry) LookupTransform(typeName string) (TransformFactory, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	f, ok := r.transforms[typeName]
	return f, ok
}

// LookupHook retrieves the Hook factory registered for typeName.
func (r *Registry) LookupHook(typeName string) (HookFactory, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	f, ok := r.hooks[typeName]
	return f, ok
}

// IOTypes returns the sorted list of registered I/O module types.
func (r *Registry) IOTypes() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return slices.Sorted(maps.Keys(r.io))
}

// TransformTypes returns the sorted list of registered Transformer types.
func (r *Registry) TransformTypes() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return slices.Sorted(maps.Keys(r.transforms))
}

// HookTypes returns the sorted list of registered Hook types.
func (r *Registry) HookTypes() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return slices.Sorted(maps.Keys(r.hooks))
}
