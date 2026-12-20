package flow

import (
	"cmp"
	"context"
	"encoding/binary"
	"fmt"
	"hash/maphash"
	"io"
	"log/slog"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mazdakn/darkoob/internal/clone"
	"github.com/mazdakn/darkoob/net/proto"
)

const (
	numShards = 64

	defaultMaxFlows       = 65536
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
	return clone.Value(v), true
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
	e.meta[key] = clone.Value(val)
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
	return clone.Map(e.meta)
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

// UnlimitedFlows disables the active-flow capacity cap in TableConfig.MaxFlows.
// Leaving MaxFlows at its zero value applies the safe default cap (65536).
const UnlimitedFlows = -1

// TableConfig configures a flow Table. Zero values apply safe defaults.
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
	if c.MaxFlows < UnlimitedFlows {
		return fmt.Errorf("flow max_flows must be >= %d, got %d", UnlimitedFlows, c.MaxFlows)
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

type flowShard struct {
	mu      sync.RWMutex
	entries map[Tuple]tupleEntry
}

// Table is a concurrent, sharded, dual-tuple flow/session table.
type Table struct {
	name           string
	maxFlows       int
	defaultTimeout time.Duration
	udpTimeout     time.Duration
	tcpTimeout     time.Duration
	icmpTimeout    time.Duration
	closingTimeout time.Duration
	reapInterval   time.Duration
	onCreate       []CreateHook
	onEstablished  []EstablishedHook
	onExpire       []ExpireHook
	logger         *slog.Logger

	seed   maphash.Seed
	shards [numShards]flowShard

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
	maxFlows := cfg.MaxFlows
	switch maxFlows {
	case 0:
		maxFlows = defaultMaxFlows
	case UnlimitedFlows:
		maxFlows = 0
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

	reapInterval := cfg.ReapInterval
	if reapInterval == 0 {
		minTO := min(cfg.DefaultTimeout, cfg.UDPTimeout, cfg.TCPTimeout, cfg.ICMPTimeout, cfg.ClosingTimeout)
		reapInterval = min(max(minTO/2, minReapInterval), maxReapInterval)
	}

	t := &Table{
		name:           cfg.Name,
		maxFlows:       maxFlows,
		defaultTimeout: cfg.DefaultTimeout,
		udpTimeout:     cfg.UDPTimeout,
		tcpTimeout:     cfg.TCPTimeout,
		icmpTimeout:    cfg.ICMPTimeout,
		closingTimeout: cfg.ClosingTimeout,
		reapInterval:   reapInterval,
		onCreate:       slices.Clone(cfg.OnCreate),
		onEstablished:  slices.Clone(cfg.OnEstablished),
		onExpire:       slices.Clone(cfg.OnExpire),
		logger:         cfg.Logger,
		seed:           maphash.MakeSeed(),
	}
	for i := range t.shards {
		t.shards[i].entries = make(map[Tuple]tupleEntry)
	}
	return t, nil
}

// Name returns the table's module name.
func (t *Table) Name() string {
	return t.name
}

func (t *Table) shardIdx(tuple Tuple) uint64 {
	var h maphash.Hash
	h.SetSeed(t.seed)
	var buf [37]byte
	buf[0] = byte(tuple.Proto)
	s16 := tuple.Src.Addr().As16()
	copy(buf[1:17], s16[:])
	binary.LittleEndian.PutUint16(buf[17:19], tuple.Src.Port())
	d16 := tuple.Dst.Addr().As16()
	copy(buf[19:35], d16[:])
	binary.LittleEndian.PutUint16(buf[35:37], tuple.Dst.Port())
	_, _ = h.Write(buf[:])
	return h.Sum64() % numShards
}

func (t *Table) timeoutFor(f *Flow) time.Duration {
	if f.State() == StateClosing {
		return t.closingTimeout
	}
	switch f.origTuple.Proto {
	case proto.UDP:
		return t.udpTimeout
	case proto.TCP:
		return t.tcpTimeout
	case proto.ICMP, proto.ICMPv6:
		return t.icmpTimeout
	default:
		return t.defaultTimeout
	}
}

// Lookup finds an existing Flow matching tuple without mutating counters or
// creating a new entry.
func (t *Table) Lookup(tuple Tuple) (*Flow, Direction, bool) {
	if !tuple.IsValid() {
		return nil, DirForward, false
	}
	norm := tuple.Normalize()
	s := &t.shards[t.shardIdx(norm)]
	s.mu.RLock()
	entry, ok := s.entries[norm]
	s.mu.RUnlock()
	if !ok {
		return nil, DirForward, false
	}
	return entry.flow, entry.dir, true
}

// Track resolves tuple against existing flows or creates a new Flow if none
// matches, updating counters, timestamps, and lifecycle state.
//
// If tuple is invalid (e.g. missing IP endpoints), Track returns
// (nil, DirForward, true, nil) so non-IP packets pass through unaffected.
// If a flow_create hook returns hook.Deny, Track returns
// (nil, DirForward, false, nil).
func (t *Table) Track(ctx context.Context, tuple Tuple, packetBytes int, payload []byte) (*Flow, Direction, bool, error) {
	if t.closed.Load() {
		return nil, DirForward, false, fmt.Errorf("flow table %q is closed", t.name)
	}
	if !tuple.IsValid() {
		return nil, DirForward, true, nil
	}

	now := time.Now()
	norm := tuple.Normalize()
	idxOrig := t.shardIdx(norm)

	// Fast path: existing flow lookup under a single shard read lock.
	sOrig := &t.shards[idxOrig]
	sOrig.mu.RLock()
	entry, ok := sOrig.entries[norm]
	sOrig.mu.RUnlock()

	if ok {
		if entry.flow.State() != StateClosed && now.Sub(entry.flow.LastSeen()) <= t.timeoutFor(entry.flow) {
			t.touchExisting(ctx, entry.flow, entry.dir, packetBytes, now)
			return entry.flow, entry.dir, true, nil
		}
		// Stale or closed entry encountered before the reaper ran: evict it
		// cleanly and treat this packet as starting a fresh flow.
		t.expireFlow(ctx, entry.flow, now)
	}

	if t.maxFlows > 0 && t.active.Load() >= int64(t.maxFlows) {
		t.rejected.Add(1)
		return nil, DirForward, false, fmt.Errorf("flow table %q: max flows limit (%d) reached", t.name, t.maxFlows)
	}

	id := ID(t.nextID.Add(1))
	var initialMeta map[string]any
	if len(t.onCreate) > 0 {
		allowed, meta, err := t.runCreateHooks(ctx, id, norm, packetBytes, payload)
		if err != nil {
			return nil, DirForward, false, err
		}
		if !allowed {
			t.denied.Add(1)
			return nil, DirForward, false, nil
		}
		initialMeta = meta
	}

	reply := norm.Reverse()
	idxReply := t.shardIdx(reply)

	f := newFlow(id, norm, reply, now, initialMeta)
	f.recordPacket(DirForward, packetBytes, now)

	t.lockTwoShards(idxOrig, idxReply)
	if existing, exists := t.shards[idxOrig].entries[norm]; exists && existing.flow.State() != StateClosed {
		t.unlockTwoShards(idxOrig, idxReply)
		t.touchExisting(ctx, existing.flow, existing.dir, packetBytes, now)
		return existing.flow, existing.dir, true, nil
	}
	if !t.reserveSlot() {
		t.unlockTwoShards(idxOrig, idxReply)
		t.rejected.Add(1)
		return nil, DirForward, false, fmt.Errorf("flow table %q: max flows limit (%d) reached", t.name, t.maxFlows)
	}

	t.shards[idxOrig].entries[norm] = tupleEntry{flow: f, dir: DirForward}
	if reply != norm {
		if cur, occupied := t.shards[idxReply].entries[reply]; !occupied || cur.flow.State() == StateClosed {
			t.shards[idxReply].entries[reply] = tupleEntry{flow: f, dir: DirReverse}
		}
	}
	t.created.Add(1)
	t.unlockTwoShards(idxOrig, idxReply)

	return f, DirForward, true, nil
}

func (t *Table) touchExisting(ctx context.Context, f *Flow, dir Direction, packetBytes int, now time.Time) {
	becameEst := f.recordPacket(dir, packetBytes, now)
	if becameEst && len(t.onEstablished) > 0 {
		t.runEstablishedHooks(ctx, f)
	}
}

// BindReplyTuple registers an asymmetric reply 5-tuple alias for f (for
// example, when a NAT or proxy output forwards to a different upstream address
// than f.OrigTuple().Dst). Subsequent packets matching reply resolve to f with
// DirReverse.
func (t *Table) BindReplyTuple(f *Flow, reply Tuple) {
	if t == nil || f == nil || !reply.IsValid() {
		return
	}
	norm := reply.Normalize()
	s := &t.shards[t.shardIdx(norm)]
	s.mu.Lock()
	defer s.mu.Unlock()

	if f.State() == StateClosed {
		return
	}
	if cur, occupied := s.entries[norm]; occupied && cur.flow != f && cur.flow.State() != StateClosed {
		return
	}
	if !f.addAlias(norm) {
		return
	}
	s.entries[norm] = tupleEntry{flow: f, dir: DirReverse}
}

// Remove explicitly removes f from the table and fires flow_expire hooks.
func (t *Table) Remove(ctx context.Context, f *Flow) {
	if t == nil || f == nil {
		return
	}
	t.expireFlow(ctx, f, time.Now())
}

// ReapExpired removes all flows idle past their protocol/state timeout as of
// now and returns the number of expired flows.
func (t *Table) ReapExpired(ctx context.Context, now time.Time) int {
	var expired []*Flow

	for i := range t.shards {
		s := &t.shards[i]
		s.mu.RLock()
		for _, entry := range s.entries {
			// Collect each flow once (from its DirForward primary entry).
			if entry.dir != DirForward {
				continue
			}
			if now.Sub(entry.flow.LastSeen()) > t.timeoutFor(entry.flow) {
				expired = append(expired, entry.flow)
			}
		}
		s.mu.RUnlock()
	}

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
	ticker := time.NewTicker(t.reapInterval)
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

// FlowSnapshot is a read-only point-in-time view of an active Flow suitable
// for JSON/admin inspection.
type FlowSnapshot struct {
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
func (t *Table) Snapshot(limit int) []FlowSnapshot {
	if t == nil {
		return nil
	}
	var flows []*Flow
	for i := range t.shards {
		s := &t.shards[i]
		s.mu.RLock()
		for _, entry := range s.entries {
			if entry.dir != DirForward || entry.flow.State() == StateClosed {
				continue
			}
			flows = append(flows, entry.flow)
		}
		s.mu.RUnlock()
	}
	slices.SortFunc(flows, func(a, b *Flow) int {
		return cmp.Compare(a.id, b.id)
	})
	if limit > 0 && len(flows) > limit {
		flows = flows[:limit]
	}
	out := make([]FlowSnapshot, 0, len(flows))
	for _, f := range flows {
		orig := f.OrigTuple()
		reply := f.ReplyTuple()
		out = append(out, FlowSnapshot{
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
		var remaining []*Flow
		for i := range t.shards {
			s := &t.shards[i]
			s.mu.RLock()
			for _, entry := range s.entries {
				if entry.dir == DirForward {
					remaining = append(remaining, entry.flow)
				}
			}
			s.mu.RUnlock()
		}
		for _, f := range remaining {
			t.expireFlow(context.Background(), f, now)
		}
	})
	return nil
}

func (t *Table) reserveSlot() bool {
	if t.maxFlows <= 0 {
		t.active.Add(1)
		return true
	}
	for {
		cur := t.active.Load()
		if cur >= int64(t.maxFlows) {
			return false
		}
		if t.active.CompareAndSwap(cur, cur+1) {
			return true
		}
	}
}

func (t *Table) expireFlow(ctx context.Context, f *Flow, now time.Time) bool {
	return t.expireFlowIfIdle(ctx, f, now, false)
}

func (t *Table) expireFlowIfIdle(ctx context.Context, f *Flow, now time.Time, checkIdle bool) bool {
	// Atomically claim closure so concurrent reapers / stale lookups / Close
	// expire each flow at most once.
	var prevState State
	for {
		cur := State(f.state.Load())
		if cur == StateClosed {
			return false
		}
		if checkIdle && now.Sub(f.LastSeen()) <= t.timeoutFor(f) {
			return false
		}
		if f.state.CompareAndSwap(uint32(cur), uint32(StateClosed)) {
			prevState = cur
			break
		}
	}

	// Snapshot all tuple keys after transitioning to StateClosed so any
	// concurrent BindReplyTuple either recorded its alias before this lock
	// or observes StateClosed and skips insertion.
	tuples := f.allTuples()
	for _, tup := range tuples {
		s := &t.shards[t.shardIdx(tup)]
		s.mu.Lock()
		if cur, ok := s.entries[tup]; ok && cur.flow == f {
			delete(s.entries, tup)
		}
		s.mu.Unlock()
	}

	t.active.Add(-1)
	t.expired.Add(1)

	if len(t.onExpire) > 0 {
		t.runExpireHooks(ctx, f, prevState, now)
	}
	return true
}

func (t *Table) lockTwoShards(a, b uint64) {
	if a == b {
		t.shards[a].mu.Lock()
		return
	}
	if a < b {
		t.shards[a].mu.Lock()
		t.shards[b].mu.Lock()
		return
	}
	t.shards[b].mu.Lock()
	t.shards[a].mu.Lock()
}

func (t *Table) unlockTwoShards(a, b uint64) {
	if a == b {
		t.shards[a].mu.Unlock()
		return
	}
	if a < b {
		t.shards[b].mu.Unlock()
		t.shards[a].mu.Unlock()
		return
	}
	t.shards[a].mu.Unlock()
	t.shards[b].mu.Unlock()
}

func (t *Table) runCreateHooks(ctx context.Context, id ID, orig Tuple, packetBytes int, payload []byte) (bool, map[string]any, error) {
	ev := &CreateEvent{
		ID:      id,
		Tuple:   orig,
		Payload: payload,
		Size:    packetBytes,
	}
	for _, fn := range t.onCreate {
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
	return true, ev.Meta(), nil
}

func (t *Table) runEstablishedHooks(ctx context.Context, f *Flow) {
	for _, fn := range t.onEstablished {
		if ctx != nil && ctx.Err() != nil {
			return
		}
		if err := fn(ctx, f); err != nil {
			t.logger.Error("flow on_established hook error", "module", t.name, "flow_id", f.id, "err", err)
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
	for _, fn := range t.onExpire {
		if err := fn(ctx, ev); err != nil {
			t.logger.Error("flow on_expire hook error", "module", t.name, "flow_id", f.id, "err", err)
			return
		}
	}
}
