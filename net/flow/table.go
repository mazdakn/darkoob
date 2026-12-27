package flow

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mazdakn/darkoob/internal/util"
	"github.com/mazdakn/darkoob/net/proto"
)

const (
	// DefaultMaxFlows is the default active-flow cap applied by Starlark
	// flows(...) configurations when max_flows is omitted.
	DefaultMaxFlows = 65536

	defaultTimeout        = 60 * time.Second
	defaultUDPTimeout     = 60 * time.Second
	defaultTCPTimeout     = 5 * time.Minute
	defaultICMPTimeout    = 30 * time.Second
	defaultClosingTimeout = 15 * time.Second

	minReapInterval = 50 * time.Millisecond
	maxReapInterval = 10 * time.Second
)

// CreateEvent carries attributes of the first packet of a prospective flow
// passed to CreateHook callbacks before inserting the flow into the Table.
type CreateEvent struct {
	ID      ID
	Tuple   Tuple
	Payload []byte
	Size    int
	meta    map[string]any
}

// GetMeta returns a deep-cloned copy of the initial metadata value under key.
func (e *CreateEvent) GetMeta(key string) (any, bool) {
	if e == nil || e.meta == nil {
		return nil, false
	}
	v, ok := e.meta[key]
	if !ok {
		return nil, false
	}
	return util.CloneValue(v), true
}

// SetMeta stores a deep-cloned initial metadata value that will be attached to
// the newly created Flow if admitted.
func (e *CreateEvent) SetMeta(key string, val any) {
	if e == nil || key == "" {
		return
	}
	if e.meta == nil {
		e.meta = make(map[string]any)
	}
	e.meta[key] = util.CloneValue(val)
}

// DelMeta removes key from the prospective flow's initial metadata.
func (e *CreateEvent) DelMeta(key string) {
	if e == nil {
		return
	}
	delete(e.meta, key)
}

// Meta returns a deep-cloned snapshot of the prospective flow's initial
// metadata (or nil when empty).
func (e *CreateEvent) Meta() map[string]any {
	if e == nil || len(e.meta) == 0 {
		return nil
	}
	return util.CloneMap(e.meta)
}

// ExpireEvent carries lifecycle details passed to ExpireHook callbacks after a
// flow is evicted from the Table.
type ExpireEvent struct {
	Flow      *Flow
	PrevState State
	Duration  time.Duration
}

// CreateHook evaluates a prospective flow before insertion. Returning
// (false, nil) rejects the flow and drops the packet without inserting it.
type CreateHook func(ctx context.Context, ev *CreateEvent) (allow bool, err error)

// EstablishedHook runs once when a flow transitions from StateNew to
// StateEstablished upon seeing the first reverse-direction packet.
type EstablishedHook func(ctx context.Context, f *Flow) error

// ExpireHook runs when a flow is reaped due to idle timeout, explicitly
// removed, or closed during Table shutdown.
type ExpireHook func(ctx context.Context, ev ExpireEvent) error

// TableConfig configures a flow Table. Zero values apply safe defaults
// (MaxFlows: 0 means unlimited).
type TableConfig struct {
	Name           string
	MaxFlows       int
	DefaultTimeout time.Duration
	UDPTimeout     time.Duration
	TCPTimeout     time.Duration
	ICMPTimeout    time.Duration
	ClosingTimeout time.Duration
	ReapInterval   time.Duration
	OnCreate       []CreateHook
	OnEstablished  []EstablishedHook
	OnExpire       []ExpireHook
	Logger         *slog.Logger
}

// Validate checks c for invalid limits, timeouts, or nil hooks.
func (c TableConfig) Validate() error {
	if c.MaxFlows < 0 {
		return fmt.Errorf("flow max_flows must be non-negative, got %d", c.MaxFlows)
	}
	for _, tc := range []struct {
		name string
		val  time.Duration
	}{
		{"default_timeout", c.DefaultTimeout},
		{"udp_timeout", c.UDPTimeout},
		{"tcp_timeout", c.TCPTimeout},
		{"icmp_timeout", c.ICMPTimeout},
		{"closing_timeout", c.ClosingTimeout},
		{"reap_interval", c.ReapInterval},
	} {
		if tc.val < 0 {
			return fmt.Errorf("flow %s must be positive, got %v", tc.name, tc.val)
		}
	}
	for _, fn := range c.OnCreate {
		if fn == nil {
			return fmt.Errorf("flow on_create hook must not be nil")
		}
	}
	for _, fn := range c.OnEstablished {
		if fn == nil {
			return fmt.Errorf("flow on_established hook must not be nil")
		}
	}
	for _, fn := range c.OnExpire {
		if fn == nil {
			return fmt.Errorf("flow on_expire hook must not be nil")
		}
	}
	return nil
}

type tupleEntry struct {
	flow *Flow
	dir  Direction
}

type pendingFlow struct {
	done chan struct{}
}

// Table is a concurrent, dual-tuple flow/session table.
type Table struct {
	cfg TableConfig

	mu       sync.RWMutex
	entries  map[Tuple]tupleEntry
	creating map[Tuple]*pendingFlow

	nextID   atomic.Uint64
	active   atomic.Int64
	created  atomic.Uint64
	expired  atomic.Uint64
	denied   atomic.Uint64
	rejected atomic.Uint64

	closeOnce sync.Once
	closed    atomic.Bool
}

var _ io.Closer = (*Table)(nil)

// NewTable constructs a flow Table with the supplied configuration.
func NewTable(cfg TableConfig) (*Table, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if cfg.Name == "" {
		cfg.Name = "flows"
	}
	for _, tc := range []struct {
		val *time.Duration
		def time.Duration
	}{
		{&cfg.DefaultTimeout, defaultTimeout},
		{&cfg.UDPTimeout, defaultUDPTimeout},
		{&cfg.TCPTimeout, defaultTCPTimeout},
		{&cfg.ICMPTimeout, defaultICMPTimeout},
		{&cfg.ClosingTimeout, defaultClosingTimeout},
	} {
		if *tc.val == 0 {
			*tc.val = tc.def
		}
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.ReapInterval == 0 {
		minTO := min(cfg.DefaultTimeout, cfg.UDPTimeout, cfg.TCPTimeout, cfg.ICMPTimeout, cfg.ClosingTimeout)
		cfg.ReapInterval = min(max(minTO/2, minReapInterval), maxReapInterval)
	}
	cfg.OnCreate = slices.Clone(cfg.OnCreate)
	cfg.OnEstablished = slices.Clone(cfg.OnEstablished)
	cfg.OnExpire = slices.Clone(cfg.OnExpire)

	return &Table{
		cfg:      cfg,
		entries:  make(map[Tuple]tupleEntry),
		creating: make(map[Tuple]*pendingFlow),
	}, nil
}

// Name returns the table's module name.
func (t *Table) Name() string {
	return t.cfg.Name
}

func (t *Table) timeoutFor(f *Flow) time.Duration {
	return t.timeoutForState(f, f.State())
}

func (t *Table) timeoutForState(f *Flow, st State) time.Duration {
	if st == StateClosing {
		return t.cfg.ClosingTimeout
	}
	switch f.origTuple.Proto {
	case proto.UDP:
		return t.cfg.UDPTimeout
	case proto.TCP:
		return t.cfg.TCPTimeout
	case proto.ICMP, proto.ICMPv6:
		return t.cfg.ICMPTimeout
	default:
		return t.cfg.DefaultTimeout
	}
}

// Lookup finds an existing Flow matching tuple without mutating counters or
// creating a new entry.
func (t *Table) Lookup(tuple Tuple) (*Flow, Direction, bool) {
	if t == nil || !tuple.IsValid() {
		return nil, DirForward, false
	}
	norm := tuple.Normalize()
	t.mu.RLock()
	entry, ok := t.entries[norm]
	t.mu.RUnlock()
	if !ok || entry.flow.State() == StateClosed {
		return nil, DirForward, false
	}
	return entry.flow, entry.dir, true
}

// Track resolves tuple against existing flows or creates a new Flow if none
// matches, updating counters, timestamps, and lifecycle state.
//
// If tuple is invalid (e.g. missing IP endpoints), Track returns
// (nil, DirForward, true, nil) so non-IP packets pass through unaffected.
// If an on_create hook denies admission, Track returns
// (nil, DirForward, false, nil).
func (t *Table) Track(ctx context.Context, tuple Tuple, packetBytes int, payload []byte) (*Flow, Direction, bool, error) {
	if t.closed.Load() {
		return nil, DirForward, false, fmt.Errorf("flow table %q is closed", t.cfg.Name)
	}
	if !tuple.IsValid() {
		return nil, DirForward, true, nil
	}

	now := time.Now()
	norm := tuple.Normalize()

	// Fast path: existing flow lookup under a read lock.
	t.mu.RLock()
	entry, ok := t.entries[norm]
	t.mu.RUnlock()

	if ok {
		st := entry.flow.State()
		if st != StateClosed {
			if now.Sub(entry.flow.LastSeen()) <= t.timeoutForState(entry.flow, st) {
				t.touchExisting(ctx, entry.flow, entry.dir, packetBytes, now)
				return entry.flow, entry.dir, true, nil
			}
			// Stale entry encountered before the reaper ran: evict only if still
			// idle so a concurrent packet refresh is not lost.
			if !t.expireFlowIfIdle(ctx, entry.flow, now, true) && entry.flow.State() != StateClosed {
				t.touchExisting(ctx, entry.flow, entry.dir, packetBytes, now)
				return entry.flow, entry.dir, true, nil
			}
		}
	}

	return t.createFlow(ctx, norm, packetBytes, payload, now)
}

func (t *Table) rejectIfFull() error {
	if t.cfg.MaxFlows > 0 && t.active.Load() >= int64(t.cfg.MaxFlows) {
		t.rejected.Add(1)
		return fmt.Errorf("flow table %q: max flows limit (%d) reached", t.cfg.Name, t.cfg.MaxFlows)
	}
	return nil
}

func (t *Table) createFlow(ctx context.Context, norm Tuple, packetBytes int, payload []byte, now time.Time) (*Flow, Direction, bool, error) {
	if len(t.cfg.OnCreate) == 0 {
		id := ID(t.nextID.Add(1))
		f := newFlow(t, id, norm, now, nil)
		f.recordPacket(DirForward, packetBytes, now)

		t.mu.Lock()
		existing, err := t.insertNewFlowLocked(norm, f)
		t.mu.Unlock()
		if err != nil {
			return nil, DirForward, false, err
		}
		if existing != nil {
			t.touchExisting(ctx, existing.flow, existing.dir, packetBytes, now)
			return existing.flow, existing.dir, true, nil
		}
		return f, DirForward, true, nil
	}

	var ctxDone <-chan struct{}
	if ctx != nil {
		ctxDone = ctx.Done()
	}

	reply := norm.Reverse()
	var pending *pendingFlow
	for {
		t.mu.Lock()
		if t.closed.Load() {
			t.mu.Unlock()
			return nil, DirForward, false, fmt.Errorf("flow table %q is closed", t.cfg.Name)
		}
		if existing, exists := t.entries[norm]; exists && existing.flow.State() != StateClosed {
			t.mu.Unlock()
			t.touchExisting(ctx, existing.flow, existing.dir, packetBytes, now)
			return existing.flow, existing.dir, true, nil
		}
		wait := t.creating[norm]
		if wait == nil && reply != norm {
			wait = t.creating[reply]
		}
		if wait != nil {
			t.mu.Unlock()
			select {
			case <-wait.done:
				continue
			case <-ctxDone:
				return nil, DirForward, false, ctx.Err()
			}
		}
		if err := t.rejectIfFull(); err != nil {
			t.mu.Unlock()
			return nil, DirForward, false, err
		}
		pending = &pendingFlow{done: make(chan struct{})}
		t.creating[norm] = pending
		t.mu.Unlock()
		break
	}

	// Always release waiting goroutines if hooks deny, error, or panic.
	released := false
	defer func() {
		if released {
			return
		}
		t.mu.Lock()
		delete(t.creating, norm)
		close(pending.done)
		t.mu.Unlock()
	}()

	id := ID(t.nextID.Add(1))
	allowed, initialMeta, err := t.runCreateHooks(ctx, id, norm, packetBytes, payload)
	if err != nil {
		return nil, DirForward, false, err
	}
	if !allowed {
		t.denied.Add(1)
		return nil, DirForward, false, nil
	}

	f := newFlow(t, id, norm, now, initialMeta)
	f.recordPacket(DirForward, packetBytes, now)

	t.mu.Lock()
	delete(t.creating, norm)
	released = true
	existing, err := t.insertNewFlowLocked(norm, f)
	close(pending.done)
	t.mu.Unlock()
	if err != nil {
		return nil, DirForward, false, err
	}
	if existing != nil {
		t.touchExisting(ctx, existing.flow, existing.dir, packetBytes, now)
		return existing.flow, existing.dir, true, nil
	}
	return f, DirForward, true, nil
}

func (t *Table) insertNewFlowLocked(norm Tuple, f *Flow) (*tupleEntry, error) {
	if t.closed.Load() {
		return nil, fmt.Errorf("flow table %q is closed", t.cfg.Name)
	}
	if existing, exists := t.entries[norm]; exists && existing.flow.State() != StateClosed {
		return &existing, nil
	}
	if err := t.rejectIfFull(); err != nil {
		return nil, err
	}

	t.entries[norm] = tupleEntry{flow: f, dir: DirForward}
	if reply := norm.Reverse(); reply != norm {
		if cur, occupied := t.entries[reply]; !occupied || cur.flow.State() == StateClosed {
			t.entries[reply] = tupleEntry{flow: f, dir: DirReverse}
		}
	}
	t.active.Add(1)
	t.created.Add(1)
	return nil, nil
}

func (t *Table) touchExisting(ctx context.Context, f *Flow, dir Direction, packetBytes int, now time.Time) {
	becameEst := f.recordPacket(dir, packetBytes, now)
	if becameEst && len(t.cfg.OnEstablished) > 0 {
		t.runEstablishedHooks(ctx, f)
	}
}

// BindReplyTuple registers an asymmetric reply 5-tuple alias for f (for
// example, when a NAT or proxy output forwards to a different upstream address
// than f.OrigTuple().Dst). Subsequent packets matching reply resolve to f with
// DirReverse.
func (t *Table) BindReplyTuple(f *Flow, reply Tuple) {
	if t == nil || f == nil || f.owner != t || !reply.IsValid() {
		return
	}
	norm := reply.Normalize()
	t.mu.Lock()
	defer t.mu.Unlock()

	if f.State() == StateClosed {
		return
	}
	if cur, occupied := t.entries[norm]; occupied && cur.flow != f && cur.flow.State() != StateClosed {
		return
	}
	if !f.addAlias(norm) {
		return
	}
	t.entries[norm] = tupleEntry{flow: f, dir: DirReverse}
}

// Remove explicitly removes f from the table and fires on_expire hooks.
func (t *Table) Remove(ctx context.Context, f *Flow) {
	if t == nil || f == nil {
		return
	}
	t.expireFlow(ctx, f, time.Now())
}

func (t *Table) collectFlows(pred func(*Flow) bool) []*Flow {
	t.mu.RLock()
	defer t.mu.RUnlock()
	var flows []*Flow
	for _, entry := range t.entries {
		if entry.dir != DirForward {
			continue
		}
		if pred == nil || pred(entry.flow) {
			flows = append(flows, entry.flow)
		}
	}
	return flows
}

// ReapExpired removes all flows idle past their protocol/state timeout as of
// now and returns the number of expired flows.
func (t *Table) ReapExpired(ctx context.Context, now time.Time) int {
	expired := t.collectFlows(func(f *Flow) bool {
		return now.Sub(f.LastSeen()) > t.timeoutFor(f)
	})

	reaped := 0
	for _, f := range expired {
		if t.expireFlowIfIdle(ctx, f, now, true) {
			reaped++
		}
	}
	return reaped
}

// RunReaper periodically reaps idle flows until ctx is canceled.
func (t *Table) RunReaper(ctx context.Context) {
	ticker := time.NewTicker(t.cfg.ReapInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			t.ReapExpired(ctx, now)
		}
	}
}

// Len returns the current number of active flows in the table.
func (t *Table) Len() int {
	if t == nil {
		return 0
	}
	n := t.active.Load()
	if n < 0 {
		return 0
	}
	return int(n)
}

// Stats returns a point-in-time snapshot of the table's counters.
func (t *Table) Stats() Stats {
	if t == nil {
		return Stats{}
	}
	active := t.active.Load()
	if active < 0 {
		active = 0
	}
	return Stats{
		Active:   uint64(active),
		Created:  t.created.Load(),
		Expired:  t.expired.Load(),
		Denied:   t.denied.Load(),
		Rejected: t.rejected.Load(),
	}
}

// Snapshot is a read-only point-in-time view of an active Flow suitable
// for JSON/admin inspection.
type Snapshot struct {
	ID         ID             `json:"id"`
	Proto      string         `json:"proto"`
	Src        string         `json:"src"`
	Dst        string         `json:"dst"`
	ReplySrc   string         `json:"reply_src"`
	ReplyDst   string         `json:"reply_dst"`
	State      string         `json:"state"`
	FwdPackets uint64         `json:"fwd_packets"`
	FwdBytes   uint64         `json:"fwd_bytes"`
	RevPackets uint64         `json:"rev_packets"`
	RevBytes   uint64         `json:"rev_bytes"`
	CreatedAt  time.Time      `json:"created_at"`
	LastSeen   time.Time      `json:"last_seen"`
	Meta       map[string]any `json:"meta,omitempty"`
}

// Snapshot returns up to limit active flows sorted by ascending Flow ID.
// If limit <= 0, all active flows are returned.
func (t *Table) Snapshot(limit int) []Snapshot {
	if t == nil {
		return nil
	}
	flows := t.collectFlows(func(f *Flow) bool {
		return f.State() != StateClosed
	})
	slices.SortFunc(flows, func(a, b *Flow) int {
		return cmp.Compare(a.id, b.id)
	})
	if limit > 0 && len(flows) > limit {
		flows = flows[:limit]
	}
	out := make([]Snapshot, 0, len(flows))
	for _, f := range flows {
		orig := f.OrigTuple()
		reply := f.ReplyTuple()
		out = append(out, Snapshot{
			ID:         f.ID(),
			Proto:      orig.Proto.String(),
			Src:        orig.Src.String(),
			Dst:        orig.Dst.String(),
			ReplySrc:   reply.Src.String(),
			ReplyDst:   reply.Dst.String(),
			State:      f.State().String(),
			FwdPackets: f.FwdPackets(),
			FwdBytes:   f.FwdBytes(),
			RevPackets: f.RevPackets(),
			RevBytes:   f.RevBytes(),
			CreatedAt:  f.CreatedAt(),
			LastSeen:   f.LastSeen(),
			Meta:       f.Meta(),
		})
	}
	return out
}

// IsClosed reports whether Close has been called on the table.
func (t *Table) IsClosed() bool {
	return t != nil && t.closed.Load()
}

// Close expires all remaining active flows (firing on_expire hooks).
// Safe to call multiple times.
func (t *Table) Close() error {
	if t == nil {
		return nil
	}
	t.closeOnce.Do(func() {
		t.closed.Store(true)
		now := time.Now()
		for _, f := range t.collectFlows(nil) {
			t.expireFlow(context.Background(), f, now)
		}
	})
	return nil
}

func (t *Table) expireFlow(ctx context.Context, f *Flow, now time.Time) {
	t.expireFlowIfIdle(ctx, f, now, false)
}

func (t *Table) expireFlowIfIdle(ctx context.Context, f *Flow, now time.Time, checkIdle bool) bool {
	if f == nil || f.owner != t {
		return false
	}
	// Atomically claim closure so concurrent reapers / stale lookups / Close
	// expire each flow at most once.
	var prevState State
	for {
		cur := State(f.state.Load())
		if cur == StateClosed {
			return false
		}
		if checkIdle && now.Sub(f.LastSeen()) <= t.timeoutForState(f, cur) {
			return false
		}
		if f.state.CompareAndSwap(uint32(cur), uint32(StateClosed)) {
			prevState = cur
			break
		}
	}

	t.active.Add(-1)
	t.expired.Add(1)

	// Snapshot all tuple keys after transitioning to StateClosed so any
	// concurrent BindReplyTuple either recorded its alias before this lock
	// or observes StateClosed and skips insertion.
	tuples := f.allTuples()
	t.mu.Lock()
	for _, tup := range tuples {
		if cur, ok := t.entries[tup]; ok && cur.flow == f {
			delete(t.entries, tup)
		}
	}
	t.mu.Unlock()

	if len(t.cfg.OnExpire) > 0 {
		t.runExpireHooks(ctx, f, prevState, now)
	}
	return true
}

func (t *Table) runCreateHooks(ctx context.Context, id ID, orig Tuple, packetBytes int, payload []byte) (bool, map[string]any, error) {
	ev := &CreateEvent{
		ID:      id,
		Tuple:   orig,
		Payload: payload,
		Size:    packetBytes,
	}
	for _, fn := range t.cfg.OnCreate {
		if ctx != nil {
			if err := ctx.Err(); err != nil {
				return false, nil, err
			}
		}
		allow, err := fn(ctx, ev)
		if err != nil {
			return false, nil, err
		}
		if !allow {
			return false, nil, nil
		}
	}
	return true, ev.meta, nil
}

func (t *Table) runEstablishedHooks(ctx context.Context, f *Flow) {
	for _, fn := range t.cfg.OnEstablished {
		if ctx != nil && ctx.Err() != nil {
			return
		}
		if err := fn(ctx, f); err != nil {
			t.cfg.Logger.Error("flow on_established hook error", "module", t.cfg.Name, "flow_id", f.id, "err", err)
			return
		}
	}
}

func (t *Table) runExpireHooks(ctx context.Context, f *Flow, prevState State, now time.Time) {
	if ctx == nil {
		ctx = context.Background()
	}
	ev := ExpireEvent{
		Flow:      f,
		PrevState: prevState,
		Duration:  now.Sub(f.createdAt),
	}
	for _, fn := range t.cfg.OnExpire {
		if err := fn(ctx, ev); err != nil {
			t.cfg.Logger.Error("flow on_expire hook error", "module", t.cfg.Name, "flow_id", f.id, "err", err)
			return
		}
	}
}
