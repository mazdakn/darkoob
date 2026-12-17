package set

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"sync"

	"github.com/mazdakn/darkoob/net/port"
)

// portRange represents an inclusive range of port numbers [start, end].
type portRange struct {
	start, end uint16
}

func (r portRange) contains(p uint16) bool {
	return p >= r.start && p <= r.end
}

func (r portRange) String() string {
	if r.start == r.end {
		return strconv.Itoa(int(r.start))
	}
	return strconv.Itoa(int(r.start)) + "-" + strconv.Itoa(int(r.end))
}

// PortSet is a set of uint16 port values and port ranges.
// PortSet is safe for concurrent use.
type PortSet struct {
	mu sync.RWMutex
	set[uint16]
	ranges []portRange
}

// NewPortSet returns an empty PortSet.
func NewPortSet() *PortSet {
	return &PortSet{set: *newSet[uint16]()}
}

func toPortRange(v any) (portRange, error) {
	switch val := v.(type) {
	case uint16:
		return portRange{val, val}, nil
	case port.Port:
		if val.End != 0 && val.End < val.Number {
			return portRange{}, fmt.Errorf("invalid port range: end %d must be >= start %d", val.End, val.Number)
		}
		if val.IsRange() {
			return portRange{val.Number, val.End}, nil
		}
		n := val.Resolve()
		return portRange{n, n}, nil
	case string:
		parsed, err := port.Parse(val)
		if err != nil {
			return portRange{}, fmt.Errorf("invalid port %q: %w", val, err)
		}
		if parsed.IsRange() {
			return portRange{parsed.Number, parsed.End}, nil
		}
		return portRange{parsed.Number, parsed.Number}, nil
	default:
		return portRange{}, fmt.Errorf("PortSet.Add: unsupported type %T", v)
	}
}

// Add inserts a value into the set. v must be a uint16 port number, a port.Port
// (optionally representing a range), or a string representation of a port
// number, well-known port name (e.g. "http"), or port range (e.g. "1024-65535").
func (p *PortSet) Add(v any) error {
	r, err := toPortRange(v)
	if err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if r.start == r.end {
		p.add(r.start)
	} else if !slices.Contains(p.ranges, r) {
		p.ranges = append(p.ranges, r)
	}
	return nil
}

// Match reports whether port is present in the set or falls within any stored
// range.
func (p *PortSet) Match(port uint16) bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.exists(port) {
		return true
	}
	for _, r := range p.ranges {
		if r.contains(port) {
			return true
		}
	}
	return false
}

// MatchEndpoint implements EndpointSet by matching against ap.Port().
// A zero (unset) netip.AddrPort{} never matches.
func (p *PortSet) MatchEndpoint(ap netip.AddrPort, _ string) bool {
	if ap == (netip.AddrPort{}) {
		return false
	}
	return p.Match(ap.Port())
}

// String returns a human-readable representation of the PortSet.
// A single-entry set renders as its number or range (e.g. "80" or "1024-65535").
// A multi-entry set renders as a sorted brace-enclosed list (e.g. "{80,443}").
func (p *PortSet) String() string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	entries := make([]portRange, 0, len(p.items)+len(p.ranges))
	for port := range p.items {
		entries = append(entries, portRange{port, port})
	}
	entries = append(entries, p.ranges...)
	slices.SortFunc(entries, func(a, b portRange) int {
		if c := cmp.Compare(a.start, b.start); c != 0 {
			return c
		}
		return cmp.Compare(a.end, b.end)
	})
	return formatStringers(entries)
}
