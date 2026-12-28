package flow

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"hash/maphash"
	"io"
	"log/slog"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mazdakn/darkoob/net/proto"
)

const (
	// DefaultMaxFlows is the default active-flow cap applied by Starlark
	// flows(...) configurations when max_flows is omitted.
	DefaultMaxFlows = 65536

	flowShardCount = 64

	defaultTimeout        = 60 * time.Second
	defaultUDPTimeout     = 60 * time.Second
	defaultTCPTimeout     = 5 * time.Minute
	defaultICMPTimeout    = 30 * time.Second
	defaultClosingTimeout = 15 * time.Second

	minExplicitReapInterval = time.Millisecond
	minReapInterval         = 50 * time.Millisecond
	maxReapInterval         = 10 * time.Second
	maxLastSeenCoalesce     = time.Millisecond
	mapShrinkPeakThreshold  = 256
)

// CreateEvent carries attributes of the first packet of a prospective flow
// passed to CreateHook callbacks before inserting the flow into the Table.
type CreateEvent struct {
	ID      ID
	Tuple   Tuple
	Payload []byte
	Size    int
	meta    cappedMeta
}

// GetMeta returns a deep-cloned copy of the initial metadata value under key.
func (e *CreateEvent) GetMeta(key string) (any, bool) {
	if e == nil {
		return nil, false
	}
	return e.meta.get(key)
}

// SetMeta stores a deep-cloned initial metadata value that will be attached to
// the newly created Flow if admitted. New keys beyond the per-flow cap are
// ignored.
func (e *CreateEvent) SetMeta(key string, val any) {
	if e == nil {
		return
	}
	e.meta.set(key, val)
}

// DelMeta removes key from the prospective flow's initial metadata.
func (e *CreateEvent) DelMeta(key string) {
	if e == nil {
		return
	}
	e.meta.del(key)
}

// Meta returns a deep-cloned snapshot of the prospective flow's initial
// metadata (or nil when empty).
func (e *CreateEvent) Meta() map[string]any {
	if e == nil {
		return nil
	}
	return e.meta.clone()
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
			return fmt.Errorf("flow %s must be non-negative, got %v", tc.name, tc.val)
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

type flowShard struct {
	mu      sync.RWMutex
	entries map[Tuple]tupleEntry
	peak    int
	_       [64]byte // prevent false sharing between adjacent shard mutexes
}

func (sh *flowShard) setEntry(tup Tuple, entry tupleEntry) {
	sh.entries[tup] = entry
	if n := len(sh.entries); n > sh.peak {
		sh.peak = n
	}
}

func (sh *flowShard) maybeShrinkLocked() {
	if len(sh.entries) == 0 && sh.peak >= mapShrinkPeakThreshold {
		sh.entries = make(map[Tuple]tupleEntry)
		sh.peak = 0
	}
}

type createShard struct {
	mu       sync.Mutex
	creating map[Tuple]*pendingFlow
	peak     int
	_        [64]byte // prevent false sharing between adjacent create shard mutexes
}

func (t *Table) tupleShard(tup Tuple) uint64 {
	return maphash.Comparable(t.hashSeed, tup) & (flowShardCount - 1)
}

func (t *Table) createShardFor(norm, reply Tuple) *createShard {
	idx := t.tupleShard(norm)
	if reply != norm {
		if rIdx := t.tupleShard(reply); rIdx < idx {
			idx = rIdx
		}
	}
	return &t.createShards[idx]
}

// ErrMaxFlows is returned by Table.Track when the active flow table is at
// MaxFlows capacity.
var ErrMaxFlows = errors.New("max flows limit reached")

// Table is a concurrent, sharded dual-tuple flow/session table.
type Table struct {
	cfg          TableConfig
	hashSeed     maphash.Seed
	lastSeenStep int64
	maxFlowsErr  error
	closed       atomic.Bool
	closeOnce    sync.Once

	_ [64]byte // isolate read-mostly fields (closed, cfg, hashSeed) from hot counters

	shards       [flowShardCount]flowShard
	createShards [flowShardCount]createShard

	nextID          atomic.Uint64
	active          atomic.Int64
	reserved        atomic.Int64 // active + in-flight capacity slots when MaxFlows > 0
	created         atomic.Uint64
	expired         atomic.Uint64
	denied          atomic.Uint64
	rejected        atomic.Uint64
	lastInlineEvict atomic.Int64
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
	minTO := min(cfg.DefaultTimeout, cfg.UDPTimeout, cfg.TCPTimeout, cfg.ICMPTimeout, cfg.ClosingTimeout)
	if cfg.ReapInterval == 0 {
		cfg.ReapInterval = min(max(minTO/2, minReapInterval), maxReapInterval)
	} else if cfg.ReapInterval < minExplicitReapInterval {
		cfg.ReapInterval = minExplicitReapInterval
	}
	cfg.OnCreate = slices.Clone(cfg.OnCreate)
	cfg.OnEstablished = slices.Clone(cfg.OnEstablished)
	cfg.OnExpire = slices.Clone(cfg.OnExpire)

	tbl := &Table{
		cfg:          cfg,
		hashSeed:     maphash.MakeSeed(),
		lastSeenStep: int64(min(minTO/4, maxLastSeenCoalesce)),
		maxFlowsErr:  fmt.Errorf("flow table %q: %w (%d)", cfg.Name, ErrMaxFlows, cfg.MaxFlows),
	}
	for i := range tbl.shards {
		tbl.shards[i].entries = make(map[Tuple]tupleEntry)
	}
	if len(cfg.OnCreate) > 0 {
		for i := range tbl.createShards {
			tbl.createShards[i].creating = make(map[Tuple]*pendingFlow)
		}
	}
	return tbl, nil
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

func (t *Table) lookupShard(norm Tuple) (tupleEntry, bool) {
	sh := &t.shards[t.tupleShard(norm)]
	sh.mu.RLock()
	entry, ok := sh.entries[norm]
	sh.mu.RUnlock()
	return entry, ok
}

// Lookup finds an existing Flow matching tuple without mutating counters or
// creating a new entry.
func (t *Table) Lookup(tuple Tuple) (*Flow, Direction, bool) {
	if t == nil || !tuple.IsValid() {
		return nil, DirForward, false
	}
	entry, ok := t.lookupShard(tuple.Normalize())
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

	// Fast path: existing flow lookup under a single shard read lock.
	entry, ok := t.lookupShard(norm)
	if ok {
		st := entry.flow.State()
		if st != StateClosed {
			if now.Sub(entry.flow.LastSeen()) <= t.timeoutForState(entry.flow, st) {
				t.touchExisting(ctx, entry.flow, entry.dir, packetBytes, now)
				return entry.flow, entry.dir, true, nil
			}
			// Stale entry encountered before the reaper ran: evict only if still
			// idle so a concurrent packet refresh is not lost.
			if !t.expireFlowIfIdle(ctx, entry.flow, now) && entry.flow.State() != StateClosed {
				t.touchExisting(ctx, entry.flow, entry.dir, packetBytes, now)
				return entry.flow, entry.dir, true, nil
			}
		}
	}

	return t.createFlow(ctx, norm, packetBytes, payload, now)
}

func (t *Table) tryInlineEvict(ctx context.Context, now time.Time) bool {
	minInterval := max(min(t.cfg.ReapInterval/2, minReapInterval), minExplicitReapInterval)
	nowNs := now.UnixNano()
	last := t.lastInlineEvict.Load()
	if last != 0 && nowNs-last < int64(minInterval) {
		return false
	}
	if !t.lastInlineEvict.CompareAndSwap(last, nowNs) {
		return false
	}
	return t.ReapExpired(ctx, now) > 0
}

func (t *Table) tryReserveSlot() bool {
	if t.cfg.MaxFlows <= 0 {
		return true
	}
	maxF := int64(t.cfg.MaxFlows)
	for {
		cur := t.reserved.Load()
		if cur >= maxF {
			return false
		}
		if t.reserved.CompareAndSwap(cur, cur+1) {
			return true
		}
	}
}

func (t *Table) releaseSlot() {
	if t.cfg.MaxFlows > 0 {
		t.reserved.Add(-1)
	}
}

func (t *Table) admitFlow(ctx context.Context, id ID, norm Tuple, packetBytes int, now time.Time, initialMeta map[string]any, preReserved bool, onInserted func(inserted bool)) (*Flow, Direction, bool, error) {
	f := newFlow(t, id, norm, now, initialMeta)
	f.recordPacket(DirForward, packetBytes, now)

	existing, err := t.insertNewFlow(norm, f, preReserved)
	if onInserted != nil {
		onInserted(existing == nil && err == nil)
	}
	if err != nil {
		return nil, DirForward, false, err
	}
	if existing != nil {
		t.touchExisting(ctx, existing.flow, existing.dir, packetBytes, now)
		return existing.flow, existing.dir, true, nil
	}
	return f, DirForward, true, nil
}

func (t *Table) createFlow(ctx context.Context, norm Tuple, packetBytes int, payload []byte, now time.Time) (*Flow, Direction, bool, error) {
	if len(t.cfg.OnCreate) == 0 {
		if t.cfg.MaxFlows > 0 && t.reserved.Load() >= int64(t.cfg.MaxFlows) {
			t.tryInlineEvict(ctx, now)
			if t.reserved.Load() >= int64(t.cfg.MaxFlows) {
				t.rejected.Add(1)
				return nil, DirForward, false, t.maxFlowsErr
			}
		}
		return t.admitFlow(ctx, ID(t.nextID.Add(1)), norm, packetBytes, now, nil, false, nil)
	}

	var ctxDone <-chan struct{}
	if ctx != nil {
		ctxDone = ctx.Done()
	}

	reply := norm.reverseNormalized()
	cs := t.createShardFor(norm, reply)
	var pending *pendingFlow
	for {
		cs.mu.Lock()
		if t.closed.Load() {
			cs.mu.Unlock()
			return nil, DirForward, false, fmt.Errorf("flow table %q is closed", t.cfg.Name)
		}
		if existing, exists := t.lookupShard(norm); exists && existing.flow.State() != StateClosed {
			cs.mu.Unlock()
			t.touchExisting(ctx, existing.flow, existing.dir, packetBytes, now)
			return existing.flow, existing.dir, true, nil
		}
		wait := cs.creating[norm]
		if wait == nil && reply != norm {
			wait = cs.creating[reply]
		}
		if wait != nil {
			cs.mu.Unlock()
			select {
			case <-wait.done:
				continue
			case <-ctxDone:
				return nil, DirForward, false, ctx.Err()
			}
		}
		if !t.tryReserveSlot() {
			cs.mu.Unlock()
			if t.tryInlineEvict(ctx, now) {
				continue
			}
			t.rejected.Add(1)
			return nil, DirForward, false, t.maxFlowsErr
		}
		pending = &pendingFlow{done: make(chan struct{})}
		cs.creating[norm] = pending
		if n := len(cs.creating); n > cs.peak {
			cs.peak = n
		}
		cs.mu.Unlock()
		break
	}

	// Always release waiting goroutines and un-committed capacity slots if
	// hooks deny, error, or panic.
	slotCommitted := false
	released := false
	csLocked := false
	release := func() {
		if released {
			return
		}
		delete(cs.creating, norm)
		if len(cs.creating) == 0 && cs.peak >= mapShrinkPeakThreshold {
			cs.creating = make(map[Tuple]*pendingFlow)
			cs.peak = 0
		}
		if !slotCommitted {
			t.releaseSlot()
		}
		released = true
		close(pending.done)
	}
	defer func() {
		if released {
			return
		}
		if !csLocked {
			cs.mu.Lock()
		}
		release()
		cs.mu.Unlock()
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

	cs.mu.Lock()
	csLocked = true
	return t.admitFlow(ctx, id, norm, packetBytes, now, initialMeta, true, func(inserted bool) {
		slotCommitted = inserted
		release()
		csLocked = false
		cs.mu.Unlock()
	})
}

func (t *Table) insertNewFlow(norm Tuple, f *Flow, preReserved bool) (*tupleEntry, error) {
	idx1 := t.tupleShard(norm)
	reply := norm.reverseNormalized()
	hasReply := reply != norm
	idx2 := idx1
	if hasReply {
		idx2 = t.tupleShard(reply)
	}

	if idx1 == idx2 {
		sh := &t.shards[idx1]
		sh.mu.Lock()
		defer sh.mu.Unlock()
	} else {
		lo, hi := min(idx1, idx2), max(idx1, idx2)
		t.shards[lo].mu.Lock()
		t.shards[hi].mu.Lock()
		defer t.shards[hi].mu.Unlock()
		defer t.shards[lo].mu.Unlock()
	}

	if t.closed.Load() {
		return nil, fmt.Errorf("flow table %q is closed", t.cfg.Name)
	}
	if existing, exists := t.shards[idx1].entries[norm]; exists && existing.flow.State() != StateClosed {
		return &existing, nil
	}
	if !preReserved && !t.tryReserveSlot() {
		t.rejected.Add(1)
		return nil, t.maxFlowsErr
	}

	t.shards[idx1].setEntry(norm, tupleEntry{flow: f, dir: DirForward})
	if hasReply {
		if cur, occupied := t.shards[idx2].entries[reply]; !occupied || cur.flow.State() == StateClosed {
			t.shards[idx2].setEntry(reply, tupleEntry{flow: f, dir: DirReverse})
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
	sh := &t.shards[t.tupleShard(norm)]
	sh.mu.Lock()
	defer sh.mu.Unlock()

	if f.State() == StateClosed {
		return
	}
	if cur, occupied := sh.entries[norm]; occupied && cur.flow != f && cur.flow.State() != StateClosed {
		return
	}
	if !f.addAlias(norm) {
		return
	}
	sh.setEntry(norm, tupleEntry{flow: f, dir: DirReverse})
}

func (t *Table) collectFlows(pred func(*Flow) bool) []*Flow {
	var flows []*Flow
	for i := range t.shards {
		sh := &t.shards[i]
		sh.mu.RLock()
		for _, entry := range sh.entries {
			if entry.dir != DirForward {
				continue
			}
			if pred == nil || pred(entry.flow) {
				flows = append(flows, entry.flow)
			}
		}
		sh.mu.RUnlock()
	}
	return flows
}

// ReapExpired removes all flows idle past their protocol/state timeout as of
// now and returns the number of expired flows.
func (t *Table) ReapExpired(ctx context.Context, now time.Time) int {
	candidates := t.collectFlows(func(f *Flow) bool {
		return now.Sub(f.LastSeen()) > t.timeoutFor(f)
	})
	return t.expireFlowsBatch(ctx, candidates, now, true)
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

// Snapshot returns up to limit active flows sorted by ascending Flow ID,
// including deep-cloned flow metadata. If limit <= 0, all active flows are
// returned.
func (t *Table) Snapshot(limit int) []Snapshot {
	return t.snapshot(limit, true)
}

// SnapshotWithoutMeta returns up to limit active flows sorted by ascending
// Flow ID without cloning flow metadata maps.
func (t *Table) SnapshotWithoutMeta(limit int) []Snapshot {
	return t.snapshot(limit, false)
}

func (t *Table) collectTopFlows(limit int) []*Flow {
	top := make([]*Flow, 0, min(limit, 64))
	siftUp := func(i int) {
		for i > 0 {
			p := (i - 1) / 2
			if top[p].id >= top[i].id {
				break
			}
			top[p], top[i] = top[i], top[p]
			i = p
		}
	}
	siftDown := func(i int) {
		n := len(top)
		for {
			l := 2*i + 1
			if l >= n {
				break
			}
			best := l
			if r := l + 1; r < n && top[r].id > top[l].id {
				best = r
			}
			if top[i].id >= top[best].id {
				break
			}
			top[i], top[best] = top[best], top[i]
			i = best
		}
	}

	for i := range t.shards {
		sh := &t.shards[i]
		sh.mu.RLock()
		for _, entry := range sh.entries {
			if entry.dir != DirForward || entry.flow.State() == StateClosed {
				continue
			}
			f := entry.flow
			if len(top) < limit {
				top = append(top, f)
				siftUp(len(top) - 1)
			} else if f.id < top[0].id {
				top[0] = f
				siftDown(0)
			}
		}
		sh.mu.RUnlock()
	}
	slices.SortFunc(top, func(a, b *Flow) int {
		return cmp.Compare(a.id, b.id)
	})
	return top
}

func (t *Table) snapshot(limit int, includeMeta bool) []Snapshot {
	if t == nil {
		return nil
	}
	var flows []*Flow
	if limit > 0 {
		flows = t.collectTopFlows(limit)
	} else {
		flows = t.collectFlows(func(f *Flow) bool {
			return f.State() != StateClosed
		})
		slices.SortFunc(flows, func(a, b *Flow) int {
			return cmp.Compare(a.id, b.id)
		})
	}
	out := make([]Snapshot, 0, len(flows))
	for _, f := range flows {
		orig := f.OrigTuple()
		reply := f.ReplyTuple()
		var meta map[string]any
		if includeMeta {
			meta = f.Meta()
		}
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
			Meta:       meta,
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
		t.expireFlowsBatch(context.Background(), t.collectFlows(nil), time.Now(), false)
	})
	return nil
}

func (t *Table) claimFlowClose(f *Flow, now time.Time, checkIdle bool) (State, bool) {
	if f == nil || f.owner != t {
		return StateClosed, false
	}
	for {
		cur := State(f.state.Load())
		if cur == StateClosed {
			return StateClosed, false
		}
		if checkIdle && now.Sub(f.LastSeen()) <= t.timeoutForState(f, cur) {
			return cur, false
		}
		if f.state.CompareAndSwap(uint32(cur), uint32(StateClosed)) {
			t.active.Add(-1)
			t.releaseSlot()
			t.expired.Add(1)
			return cur, true
		}
	}
}

type tupleDelete struct {
	tup  Tuple
	flow *Flow
}

func (sh *flowShard) deleteIfOwner(tup Tuple, f *Flow) {
	if cur, ok := sh.entries[tup]; ok && cur.flow == f {
		delete(sh.entries, tup)
	}
}

func (t *Table) deleteTuplesByShard(byShard *[flowShardCount][]tupleDelete) {
	for i := range byShard {
		dels := byShard[i]
		if len(dels) == 0 {
			continue
		}
		sh := &t.shards[i]
		sh.mu.Lock()
		for _, d := range dels {
			sh.deleteIfOwner(d.tup, d.flow)
		}
		sh.maybeShrinkLocked()
		sh.mu.Unlock()
	}
}

func (t *Table) expireFlowsBatch(ctx context.Context, flows []*Flow, now time.Time, checkIdle bool) int {
	if len(flows) == 0 {
		return 0
	}
	type expiredRec struct {
		flow      *Flow
		prevState State
	}
	var (
		byShard [flowShardCount][]tupleDelete
		hooked  []expiredRec
		reaped  int
	)
	hasHooks := len(t.cfg.OnExpire) > 0
	for _, f := range flows {
		prevState, claimed := t.claimFlowClose(f, now, checkIdle)
		if !claimed {
			continue
		}
		reaped++
		for _, tup := range f.allTuples() {
			idx := t.tupleShard(tup)
			byShard[idx] = append(byShard[idx], tupleDelete{tup: tup, flow: f})
		}
		if hasHooks {
			hooked = append(hooked, expiredRec{flow: f, prevState: prevState})
		}
	}
	if reaped > 0 {
		t.deleteTuplesByShard(&byShard)
		for _, rec := range hooked {
			t.runExpireHooks(ctx, rec.flow, rec.prevState, now)
		}
	}
	return reaped
}

func (t *Table) expireFlowIfIdle(ctx context.Context, f *Flow, now time.Time) bool {
	prevState, claimed := t.claimFlowClose(f, now, true)
	if !claimed {
		return false
	}

	for _, tup := range f.allTuples() {
		sh := &t.shards[t.tupleShard(tup)]
		sh.mu.Lock()
		sh.deleteIfOwner(tup, f)
		sh.maybeShrinkLocked()
		sh.mu.Unlock()
	}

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
	return true, ev.meta.m, nil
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
