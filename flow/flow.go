// Package flow implements darkoob's pipeline-wide bidirectional flow/session
// table.
//
// Flows are indexed by a 5-tuple (proto, src, dst) across a sharded,
// lock-striped table with dual-tuple conntrack-style lookup:
//   - For symmetric L3 flows (e.g. io/tun <-> io/wireguard), forward packets
//     (A -> B) and reverse packets (B -> A) automatically resolve to the same
//     *Flow with DirForward and DirReverse respectively.
//   - For NAT or proxy flows (e.g. io/udpserver -> io/udpclient), outputs can
//     register an asymmetric reply tuple via Table.BindReplyTuple so upstream
//     replies resolve to the exact same *Flow and share its metadata.
package flow

import (
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mazdakn/darkoob/internal/clone"
	"github.com/mazdakn/darkoob/net/proto"
)

// ID uniquely identifies a Flow within a Table.
type ID uint64

// Direction indicates whether a packet is travelling from the flow's initiator
// to responder (DirForward) or from responder back to initiator (DirReverse).
type Direction uint8

const (
	// DirForward is the direction of the packet that created the flow.
	DirForward Direction = iota
	// DirReverse is the opposite direction (responder back to initiator).
	DirReverse
)

// String returns the canonical lowercase direction name ("forward" or "reverse").
func (d Direction) String() string {
	switch d {
	case DirForward:
		return "forward"
	case DirReverse:
		return "reverse"
	default:
		return fmt.Sprintf("direction(%d)", d)
	}
}

// ParseDirection parses a direction string ("forward" or "reverse").
func ParseDirection(s string) (Direction, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "forward", "fwd":
		return DirForward, nil
	case "reverse", "rev":
		return DirReverse, nil
	default:
		return DirForward, fmt.Errorf("unknown flow direction %q (supported: forward, reverse)", s)
	}
}

// State represents the lifecycle state of a Flow.
type State uint8

const (
	// StateNew indicates only initiator-to-responder packets have been seen.
	StateNew State = iota
	// StateEstablished indicates bidirectional traffic has been seen (or the
	// flow was explicitly promoted).
	StateEstablished
	// StateClosing indicates the flow is shutting down (e.g. FIN/RST) and uses
	// the shorter closing idle timeout.
	StateClosing
	// StateClosed indicates the flow has expired or been removed from its Table.
	StateClosed
)

// String returns the canonical lowercase state name.
func (s State) String() string {
	switch s {
	case StateNew:
		return "new"
	case StateEstablished:
		return "established"
	case StateClosing:
		return "closing"
	case StateClosed:
		return "closed"
	default:
		return fmt.Sprintf("state(%d)", s)
	}
}

// ParseState parses a flow state name ("new", "established", "closing", "closed").
func ParseState(s string) (State, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "new":
		return StateNew, nil
	case "established":
		return StateEstablished, nil
	case "closing":
		return StateClosing, nil
	case "closed":
		return StateClosed, nil
	default:
		return StateNew, fmt.Errorf("unknown flow state %q (supported: new, established, closing, closed)", s)
	}
}

// Tuple identifies one directional 5-tuple endpoint pair.
type Tuple struct {
	Proto proto.Proto
	Src   netip.AddrPort
	Dst   netip.AddrPort
}

// Normalize returns a canonical copy of t with IPv4-mapped IPv6 addresses
// unmapped.
func (t Tuple) Normalize() Tuple {
	return Tuple{
		Proto: t.Proto,
		Src:   netip.AddrPortFrom(t.Src.Addr().Unmap(), t.Src.Port()),
		Dst:   netip.AddrPortFrom(t.Dst.Addr().Unmap(), t.Dst.Port()),
	}
}

// Reverse returns the symmetric reverse tuple (Src and Dst swapped, normalized).
func (t Tuple) Reverse() Tuple {
	n := t.Normalize()
	return Tuple{
		Proto: n.Proto,
		Src:   n.Dst,
		Dst:   n.Src,
	}
}

// IsValid reports whether both Src and Dst carry valid IP addresses.
func (t Tuple) IsValid() bool {
	return t.Src.Addr().IsValid() && t.Dst.Addr().IsValid()
}

// String formats t as "<proto> <src>-><dst>".
func (t Tuple) String() string {
	return fmt.Sprintf("%s %s->%s", t.Proto, t.Src, t.Dst)
}

// Stats holds point-in-time counters for a flow Table.
type Stats struct {
	Active   uint64
	Created  uint64
	Expired  uint64
	Denied   uint64
	Rejected uint64
}

// Flow tracks bidirectional state, counters, and shared metadata for a network
// session across forward and reverse pipeline chains. All methods are safe for
// concurrent use.
type Flow struct {
	id        ID
	origTuple Tuple
	createdAt time.Time

	lastSeenOff atomic.Int64 // monotonic ns offset from createdAt
	fwdPackets atomic.Uint64
	fwdBytes   atomic.Uint64
	revPackets atomic.Uint64
	revBytes   atomic.Uint64
	state      atomic.Uint32

	mu         sync.RWMutex
	replyTuple Tuple
	aliases    []Tuple
	meta       map[string]any
	ext        map[any]any
}

func newFlow(id ID, orig, reply Tuple, now time.Time, initialMeta map[string]any) *Flow {
	f := &Flow{
		id:         id,
		origTuple:  orig,
		replyTuple: reply,
		createdAt:  now,
		meta:       clone.Map(initialMeta),
	}
	f.lastSeenOff.Store(0)
	f.state.Store(uint32(StateNew))
	return f
}

// ID returns the flow's unique identifier within its Table.
func (f *Flow) ID() ID {
	if f == nil {
		return 0
	}
	return f.id
}

// OrigTuple returns the normalized 5-tuple of the packet that created the flow.
func (f *Flow) OrigTuple() Tuple {
	if f == nil {
		return Tuple{}
	}
	return f.origTuple
}

// ReplyTuple returns the expected reverse 5-tuple for responder-to-initiator
// packets. By default this is OrigTuple().Reverse(), and may be updated by
// NAT/proxy modules via Table.BindReplyTuple.
func (f *Flow) ReplyTuple() Tuple {
	if f == nil {
		return Tuple{}
	}
	f.mu.RLock()
	rt := f.replyTuple
	f.mu.RUnlock()
	return rt
}

// CreatedAt returns the timestamp when the flow was created.
func (f *Flow) CreatedAt() time.Time {
	if f == nil {
		return time.Time{}
	}
	return f.createdAt
}

// LastSeen returns the timestamp of the most recent packet matched to the flow.
func (f *Flow) LastSeen() time.Time {
	if f == nil {
		return time.Time{}
	}
	return f.createdAt.Add(time.Duration(f.lastSeenOff.Load()))
}

// State returns the flow's current lifecycle state.
func (f *Flow) State() State {
	if f == nil {
		return StateClosed
	}
	return State(f.state.Load())
}

// SetState updates the flow's lifecycle state to a live state (StateNew,
// StateEstablished, or StateClosing) unless the flow is already StateClosed.
// Transitioning a flow to StateClosed must go through Table.Remove,
// Table.ReapExpired, or Table.Close so shard entries and counters stay
// consistent.
func (f *Flow) SetState(s State) {
	if f == nil || (s != StateNew && s != StateEstablished && s != StateClosing) {
		return
	}
	for {
		cur := State(f.state.Load())
		if cur == StateClosed {
			return
		}
		if f.state.CompareAndSwap(uint32(cur), uint32(s)) {
			return
		}
	}
}

// FwdPackets returns the number of forward-direction packets seen on this flow.
func (f *Flow) FwdPackets() uint64 {
	if f == nil {
		return 0
	}
	return f.fwdPackets.Load()
}

// FwdBytes returns the total forward-direction bytes seen on this flow.
func (f *Flow) FwdBytes() uint64 {
	if f == nil {
		return 0
	}
	return f.fwdBytes.Load()
}

// RevPackets returns the number of reverse-direction packets seen on this flow.
func (f *Flow) RevPackets() uint64 {
	if f == nil {
		return 0
	}
	return f.revPackets.Load()
}

// RevBytes returns the total reverse-direction bytes seen on this flow.
func (f *Flow) RevBytes() uint64 {
	if f == nil {
		return 0
	}
	return f.revBytes.Load()
}

// GetMeta returns a deep-cloned copy of the flow metadata value under key.
func (f *Flow) GetMeta(key string) (any, bool) {
	if f == nil {
		return nil, false
	}
	f.mu.RLock()
	v, ok := f.meta[key]
	if ok {
		v = clone.Value(v)
	}
	f.mu.RUnlock()
	return v, ok
}

// SetMeta stores a deep-cloned metadata value under key on the flow.
func (f *Flow) SetMeta(key string, val any) {
	if f == nil || key == "" {
		return
	}
	f.mu.Lock()
	if f.meta == nil {
		f.meta = make(map[string]any)
	}
	f.meta[key] = clone.Value(val)
	f.mu.Unlock()
}

// DelMeta removes key from the flow's metadata.
func (f *Flow) DelMeta(key string) {
	if f == nil {
		return
	}
	f.mu.Lock()
	delete(f.meta, key)
	f.mu.Unlock()
}

// Meta returns a deep-cloned snapshot of all flow metadata (or nil if empty).
func (f *Flow) Meta() map[string]any {
	if f == nil {
		return nil
	}
	f.mu.RLock()
	cp := clone.Map(f.meta)
	f.mu.RUnlock()
	return cp
}

// ReplaceMeta replaces the flow's metadata map with a deep clone of m.
func (f *Flow) ReplaceMeta(m map[string]any) {
	if f == nil {
		return
	}
	cp := clone.Map(m)
	f.mu.Lock()
	f.meta = cp
	f.mu.Unlock()
}

// ApplyMetaDelta atomically applies per-key metadata additions/updates and
// deletions without clobbering concurrent writes to unrelated keys.
func (f *Flow) ApplyMetaDelta(set map[string]any, del []string) {
	if f == nil || (len(set) == 0 && len(del) == 0) {
		return
	}
	f.mu.Lock()
	for _, k := range del {
		delete(f.meta, k)
	}
	if len(set) > 0 {
		if f.meta == nil {
			f.meta = make(map[string]any, len(set))
		}
		for k, v := range set {
			if k != "" {
				f.meta[k] = clone.Value(v)
			}
		}
	}
	f.mu.Unlock()
}

// GetExt retrieves an arbitrary typed extension value stored under key (for
// example, L4/L7 protocol parser state attached by Go modules).
func (f *Flow) GetExt(key any) (any, bool) {
	if f == nil {
		return nil, false
	}
	f.mu.RLock()
	v, ok := f.ext[key]
	f.mu.RUnlock()
	return v, ok
}

// SetExt stores an arbitrary typed extension value under key.
func (f *Flow) SetExt(key, val any) {
	if f == nil || key == nil {
		return
	}
	f.mu.Lock()
	if f.ext == nil {
		f.ext = make(map[any]any)
	}
	f.ext[key] = val
	f.mu.Unlock()
}

// DelExt removes an extension value stored under key.
func (f *Flow) DelExt(key any) {
	if f == nil {
		return
	}
	f.mu.Lock()
	delete(f.ext, key)
	f.mu.Unlock()
}

func (f *Flow) updateLastSeen(now time.Time) {
	off := int64(now.Sub(f.createdAt))
	for {
		cur := f.lastSeenOff.Load()
		if off <= cur {
			return
		}
		if f.lastSeenOff.CompareAndSwap(cur, off) {
			return
		}
	}
}

func (f *Flow) recordPacket(dir Direction, byteCount int, now time.Time) (becameEstablished bool) {
	f.updateLastSeen(now)
	if byteCount < 0 {
		byteCount = 0
	}
	if dir == DirForward {
		f.fwdPackets.Add(1)
		f.fwdBytes.Add(uint64(byteCount))
		return false
	}
	f.revPackets.Add(1)
	f.revBytes.Add(uint64(byteCount))
	return f.state.CompareAndSwap(uint32(StateNew), uint32(StateEstablished))
}

const maxFlowAliases = 16

func (f *Flow) addAlias(reply Tuple) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if State(f.state.Load()) == StateClosed {
		return false
	}
	if reply == f.origTuple || reply == f.replyTuple {
		return false
	}
	for _, a := range f.aliases {
		if a == reply {
			return false
		}
	}
	if len(f.aliases) >= maxFlowAliases {
		return false
	}
	f.replyTuple = reply
	f.aliases = append(f.aliases, reply)
	return true
}

func (f *Flow) allTuples() []Tuple {
	f.mu.RLock()
	origRev := f.origTuple.Reverse()
	tuples := make([]Tuple, 0, 2+len(f.aliases))
	tuples = append(tuples, f.origTuple)
	if origRev != f.origTuple {
		tuples = append(tuples, origRev)
	}
	tuples = append(tuples, f.aliases...)
	f.mu.RUnlock()
	return tuples
}
