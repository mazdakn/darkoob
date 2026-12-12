package config

// WithRegistry sets the module Registry used by Build (test-only helper).
func WithRegistry(r *Registry) BuildOption {
	return func(o *buildOptions) {
		if r != nil {
			o.registry = r
		}
	}
}
