package hook

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// ErrCapabilityDenied is returned when a hook attempts an operation that is not
// permitted by its event Context's capabilities.
var ErrCapabilityDenied = errors.New("hook capability denied")

// Capability identifies an operation that a Hook is permitted to perform on an
// event Context. Capabilities form a bitmask combined with bitwise OR.
type Capability uint32

const (
	// CapRead permits inspecting event fields and metadata.
	CapRead Capability = 1 << iota
	// CapMeta permits mutating or deleting event metadata.
	CapMeta
	// CapWrite permits mutating event fields (constrained by
	// EventSpec.WritableFields when non-empty).
	CapWrite
	// CapVerdict permits rejecting or dropping an event by returning hook.Deny.
	CapVerdict

	// CapNone grants no capabilities beyond reading event/module identity.
	CapNone Capability = 0
	// CapAll grants every capability.
	CapAll = CapRead | CapMeta | CapWrite | CapVerdict
)

type capEntry struct {
	cap  Capability
	name string
}

var capabilityTable = []capEntry{
	{CapMeta, "meta"},
	{CapRead, "read"},
	{CapVerdict, "verdict"},
	{CapWrite, "write"},
}

// ParseCapability parses a canonical capability name ("read", "meta", "write",
// "verdict") into its Capability flag.
func ParseCapability(name string) (Capability, bool) {
	switch name {
	case "read":
		return CapRead, true
	case "meta":
		return CapMeta, true
	case "write":
		return CapWrite, true
	case "verdict":
		return CapVerdict, true
	default:
		return CapNone, false
	}
}

// Has reports whether c contains every flag set in required.
func (c Capability) Has(required Capability) bool {
	return (c & required) == required
}

// Names returns the sorted canonical names of all capability flags set in c.
func (c Capability) Names() []string {
	var out []string
	for _, entry := range capabilityTable {
		if c.Has(entry.cap) {
			out = append(out, entry.name)
		}
	}
	return out
}

// String returns a human-readable representation of c (e.g. "meta|read|verdict"
// or "none").
func (c Capability) String() string {
	names := c.Names()
	if len(names) == 0 {
		return "none"
	}
	return strings.Join(names, "|")
}

// DeniedError constructs an error wrapping ErrCapabilityDenied for an
// unpermitted capability on event.
func DeniedError(required Capability, event string) error {
	return fmt.Errorf("%w: %q not granted for event %q", ErrCapabilityDenied, required.String(), event)
}

// FieldNotWritableError constructs an error wrapping ErrCapabilityDenied when a
// hook attempts to write a field outside an event's WritableFields allowlist.
func FieldNotWritableError(field, event string) error {
	return fmt.Errorf("%w: field %q is not writable for event %q", ErrCapabilityDenied, field, event)
}

// EventSpec declares a named hook event point, the capabilities granted to
// hooks invoked for that event, and an optional allowlist of writable field
// keys. When CapWrite is set and WritableFields is empty, any field may be
// written; when WritableFields is non-empty, only listed keys may be written.
type EventSpec struct {
	Name           string
	Capabilities   Capability
	WritableFields []string
}

// Clone returns a copy of s with a cloned WritableFields slice.
func (s EventSpec) Clone() EventSpec {
	return EventSpec{
		Name:           s.Name,
		Capabilities:   s.Capabilities,
		WritableFields: slices.Clone(s.WritableFields),
	}
}

// HasCapability reports whether s grants required.
func (s EventSpec) HasCapability(required Capability) bool {
	return s.Capabilities.Has(required)
}

// CanWriteField reports whether s permits writing key.
func (s EventSpec) CanWriteField(key string) bool {
	if !s.Capabilities.Has(CapWrite) || key == "" {
		return false
	}
	if len(s.WritableFields) == 0 {
		return true
	}
	return slices.Contains(s.WritableFields, key)
}
