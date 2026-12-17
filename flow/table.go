package flow

import (
	"context"
	"encoding/binary"
	"fmt"
	"hash/maphash"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mazdakn/darkoob/hook"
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

// Hook event names fired by Table.
const (
	// EventFlowCreate fires on the first packet of a new flow before inserting
	// it into the table. Returning hook.Deny drops the packet without creating
	// the flow. Any metadata written via SetMeta is stored on the new Flow.
	EventFlowCreate = "flow_create"

	// EventFlowEstablished fires once when a flow transitions from StateNew to
	// StateEstablished upon seeing the first reverse-direction packet.
	EventFlowEstablished = "flow_established"

	// EventFlowExpire fires when a flow is reaped due to idle timeout or closed
	// during Table shutdown.
	EventFlowExpire = "flow_expire"
)

// EventSpec declarations for Table's hookable lifecycle events.
var (
	FlowCreateSpec = hook.EventSpec{
		Name:         EventFlowCreate,
		Capabilities: hook.CapRead | hook.CapMeta | hook.CapVerdict,
	}
	FlowEstablishedSpec = hook.EventSpec{
		Name:         EventFlowEstablished,
		Capabilities: hook.CapRead | hook.CapMeta,
	}
	FlowExpireSpec = hook.EventSpec{
		Name:         EventFlowExpire,
		Capabilities: hook.CapRead,
	}
)

// Option configures a flow Table.
type Option func(*tableConfig) error

type tableConfig struct {
	name           string
	maxFlows       int
	defaultTimeout time.Duration
	udpTimeout     time.Duration
	tcpTimeout     time.Duration
	icmpTimeout    time.Duration
	closingTimeout time.Duration
	reapInterval   time.Duration
	hooks          []hook.Registration
	logger         *slog.Logger
}

// WithName sets the table's module name reported to hooks and logs.
func WithName(name string) Option {
	return func(c *tableConfig) error {
		if name == "" {
			return fmt.Errorf("flow table name must not be empty")
		}
		c.name = name
		return nil
	}
}

// WithMaxFlows sets the maximum number of active flows tracked concurrently.
// Defaults to 65536; pass 0 for unlimited.
func WithMaxFlows(n int) Option {
	return func(c *tableConfig) error {
		if n < 0 {
			return fmt.Errorf("flow max_flows must be non-negative, got %d", n)
		}
		c.maxFlows = n
		return nil
	}
}

// WithDefaultTimeout sets the idle timeout for protocols without a specific
// timeout override. Defaults to 60s.
func WithDefaultTimeout(d time.Duration) Option {
	return func(c *tableConfig) error {
		if d <= 0 {
			return fmt.Errorf("flow default_timeout must be positive, got %v", d)
		}
		c.defaultTimeout = d
		return nil
	}
}

// WithUDPTimeout sets the idle timeout for UDP flows. Defaults to 60s.
func WithUDPTimeout(d time.Duration) Option {
	return func(c *tableConfig) error {
		if d <= 0 {
			return fmt.Errorf("flow udp_timeout must be positive, got %v", d)
		}
		c.udpTimeout = d
		return nil
	}
}

// WithTCPTimeout sets the idle timeout for TCP flows. Defaults to 5m.
func WithTCPTimeout(d time.Duration) Option {
	return func(c *tableConfig) error {
		if d <= 0 {
			return fmt.Errorf("flow tcp_timeout must be positive, got %v", d)
		}
		c.tcpTimeout = d
		return nil
	}
}

// WithICMPTimeout sets the idle timeout for ICMP/ICMPv6 flows. Defaults to 30s.
func WithICMPTimeout(d time.Duration) Option {
	return func(c *tableConfig) error {
		if d <= 0 {
			return fmt.Errorf("flow icmp_timeout must be positive, got %v", d)
		}
		c.icmpTimeout = d
		return nil
	}
}

// WithClosingTimeout sets the idle timeout for flows in StateClosing.
// Defaults to 15s.
func WithClosingTimeout(d time.Duration) Option {
	return func(c *tableConfig) error {
		if d <= 0 {
			return fmt.Errorf("flow closing_timeout must be positive, got %v", d)
		}
		c.closingTimeout = d
		return nil
	}
}

// WithReapInterval overrides how frequently RunReaper scans for expired flows.
func WithReapInterval(d time.Duration) Option {
	return func(c *tableConfig) error {
		if d <= 0 {
			return fmt.Errorf("flow reap_interval must be positive, got %v", d)
		}
		c.reapInterval = d
		return nil
	}
}

// WithHook registers a hook.Hook for a Table lifecycle event.
// Supported events: EventFlowCreate, EventFlowEstablished, EventFlowExpire.
func WithHook(event string, h hook.Hook) Option {
	return func(c *tableConfig) error {
		if event == "" {
			return fmt.Errorf("flow hook event must not be empty")
		}
		if h == nil {
			return fmt.Errorf("flow hook for event %q must not be nil", event)
		}
		c.hooks = append(c.hooks, hook.Registration{Event: event, Hook: h})
		return nil
	}
}

// WithLogger sets the structured logger used by the Table.
func WithLogger(logger *slog.Logger) Option {
	return func(c *tableConfig) error {
		if logger != nil {
			c.logger = logger
		}
		return nil
	}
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
	hooks          *hook.Runner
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

// NewTable constructs a flow Table with the supplied options.
func NewTable(opts ...Option) (*Table, error) {
	cfg := tableConfig{
		name:           "flows",
		maxFlows:       defaultMaxFlows,
		defaultTimeout: defaultTimeout,
		udpTimeout:     defaultUDPTimeout,
		tcpTimeout:     defaultTCPTimeout,
		icmpTimeout:    defaultICMPTimeout,
		closingTimeout: defaultClosingTimeout,
		logger:         slog.Default(),
	}
	for _, opt := range opts {
		if opt == nil {
			return nil, fmt.Errorf("flow table option must not be nil")
		}
		if err := opt(&cfg); err != nil {
			return nil, err
		}
	}

	runner, err := hook.NewRunnerWith(
		[]hook.EventSpec{FlowCreateSpec, FlowEstablishedSpec, FlowExpireSpec},
		cfg.hooks,
	)
	if err != nil {
		return nil, fmt.Errorf("flow table %q: %w", cfg.name, err)
	}

	reapInterval := cfg.reapInterval
	if reapInterval == 0 {
		minTO := min(cfg.defaultTimeout, cfg.udpTimeout, cfg.tcpTimeout, cfg.icmpTimeout, cfg.closingTimeout)
		reapInterval = min(max(minTO/2, minReapInterval), maxReapInterval)
	}

	t := &Table{
		name:           cfg.name,
		maxFlows:       cfg.maxFlows,
		defaultTimeout: cfg.defaultTimeout,
		udpTimeout:     cfg.udpTimeout,
		tcpTimeout:     cfg.tcpTimeout,
		icmpTimeout:    cfg.icmpTimeout,
		closingTimeout: cfg.closingTimeout,
		reapInterval:   reapInterval,
		hooks:          runner,
		logger:         cfg.logger,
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
	if t.hooks.Has(EventFlowCreate) {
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
	if becameEst && t.hooks.Has(EventFlowEstablished) {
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

// IsClosed reports whether Close has been called on the table.
func (t *Table) IsClosed() bool {
	return t != nil && t.closed.Load()
}

// Close expires all remaining active flows (firing flow_expire hooks) and
// closes any closable hooks attached to the table. Safe to call multiple times.
func (t *Table) Close() error {
	if t == nil {
		return nil
	}
	var err error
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
		err = t.hooks.Close()
	})
	return err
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

	if t.hooks.Has(EventFlowExpire) {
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
	ev, err := t.hooks.NewEvent(EventFlowCreate, t.name)
	if err != nil {
		return false, nil, err
	}
	ev.WithField("flow_id", uint64(id)).
		WithField("proto", orig.Proto.String()).
		WithField("src", orig.Src.String()).
		WithField("src_ip", orig.Src.Addr().String()).
		WithField("src_port", int(orig.Src.Port())).
		WithField("dst", orig.Dst.String()).
		WithField("dst_ip", orig.Dst.Addr().String()).
		WithField("dst_port", int(orig.Dst.Port())).
		WithField("payload", payload).
		WithField("size", packetBytes)

	act, err := t.hooks.Run(ctx, ev)
	if err != nil {
		return false, nil, err
	}
	if act == hook.Deny {
		return false, nil, nil
	}
	return true, ev.Meta(), nil
}

func (t *Table) runEstablishedHooks(ctx context.Context, f *Flow) {
	ev, err := t.hooks.NewEvent(EventFlowEstablished, t.name)
	if err != nil {
		t.logger.Error("flow established hook init error", "module", t.name, "flow_id", f.id, "err", err)
		return
	}
	ev.WithField("flow_id", uint64(f.id)).
		WithField("proto", f.origTuple.Proto.String()).
		WithField("src", f.origTuple.Src.String()).
		WithField("src_ip", f.origTuple.Src.Addr().String()).
		WithField("src_port", int(f.origTuple.Src.Port())).
		WithField("dst", f.origTuple.Dst.String()).
		WithField("dst_ip", f.origTuple.Dst.Addr().String()).
		WithField("dst_port", int(f.origTuple.Dst.Port())).
		WithField("state", StateEstablished.String()).
		WithMeta(f.Meta())

	if _, err := t.hooks.Run(ctx, ev); err != nil {
		t.logger.Error("flow established hook error", "module", t.name, "flow_id", f.id, "err", err)
		return
	}
	set, del := ev.MetaDelta()
	f.ApplyMetaDelta(set, del)
}

func (t *Table) runExpireHooks(ctx context.Context, f *Flow, prevState State, now time.Time) {
	ev, err := t.hooks.NewEvent(EventFlowExpire, t.name)
	if err != nil {
		t.logger.Error("flow expire hook init error", "module", t.name, "flow_id", f.id, "err", err)
		return
	}
	ev.WithField("flow_id", uint64(f.id)).
		WithField("proto", f.origTuple.Proto.String()).
		WithField("src", f.origTuple.Src.String()).
		WithField("src_ip", f.origTuple.Src.Addr().String()).
		WithField("src_port", int(f.origTuple.Src.Port())).
		WithField("dst", f.origTuple.Dst.String()).
		WithField("dst_ip", f.origTuple.Dst.Addr().String()).
		WithField("dst_port", int(f.origTuple.Dst.Port())).
		WithField("state", prevState.String()).
		WithField("fwd_packets", f.FwdPackets()).
		WithField("fwd_bytes", f.FwdBytes()).
		WithField("rev_packets", f.RevPackets()).
		WithField("rev_bytes", f.RevBytes()).
		WithField("duration_ms", now.Sub(f.createdAt).Milliseconds()).
		WithMeta(f.Meta())

	if ctx == nil {
		ctx = context.Background()
	}
	if _, err := t.hooks.Run(ctx, ev); err != nil {
		t.logger.Error("flow expire hook error", "module", t.name, "flow_id", f.id, "err", err)
	}
}
