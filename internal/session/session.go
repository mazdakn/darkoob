// Package session provides a generic, bounded, idle-reaped session table and
// reply engine.Input adapter shared by modules/io/tcp and modules/io/udp.
package session

import (
	"context"
	"errors"
	"fmt"
	"hash/maphash"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mazdakn/darkoob/engine"
	"github.com/mazdakn/darkoob/net/packet"
)

var monoEpoch = time.Now()

const (
	defaultReplyBufferSize = 256
	maxReplyShards         = 8
	DefaultSessionTimeout  = 60 * time.Second
	DefaultMaxSessions     = 512
	minReapInterval        = 20 * time.Millisecond
	maxReapInterval        = 10 * time.Second
	mapShrinkPeakThreshold = 256
)

// Options configures a session Table.
type Options[T any] struct {
	Label          string
	Name           string
	Timeout        time.Duration
	MaxSessions    int
	ReplyBuffer    int
	DisableReplies bool
	MatchTarget    bool
	KeepOnReadExit bool
	OnClose        func(T)
	ReadLoop       func(*Session[T])
}

// Session represents a single active bidirectional client session.
type Session[T any] struct {
	Key    netip.AddrPort
	Target netip.AddrPort
	Value  T

	replyShard uint8
	lastActive atomic.Int64 // monotonic ns since monoEpoch
	closed     chan struct{}
	closeOnce  sync.Once
}

// Touch refreshes the session's last-activity timestamp.
func (s *Session[T]) Touch() {
	s.lastActive.Store(int64(time.Since(monoEpoch)))
}

// Closed returns a channel that is closed when the session terminates.
func (s *Session[T]) Closed() <-chan struct{} { return s.closed }

func (s *Session[T]) close(onClose func(T)) {
	s.closeOnce.Do(func() {
		close(s.closed)
		if onClose != nil {
			onClose(s.Value)
		}
	})
}

// ErrMaxSessions is returned by Table.Add and Table.GetOrCreate when the
// session table is at MaxSessions capacity.
var ErrMaxSessions = errors.New("max sessions limit reached")

type maxSessionsError struct {
	msg string
}

func (e maxSessionsError) Error() string       { return e.msg }
func (e maxSessionsError) Unwrap() error       { return ErrMaxSessions }
func (e maxSessionsError) CapacityLimit() bool { return true }

type pendingSession struct {
	done chan struct{}
}

// Table manages bounded, idle-reaped bidirectional sessions keyed by client
// address and buffers upstream reply packets for a ReplyInput consumer.
type Table[T any] struct {
	label          string
	name           string
	timeout        time.Duration
	maxSessions    int
	maxSessionsErr error
	matchTarget    bool
	keepOnReadExit bool
	onClose        func(T)
	readLoop       func(*Session[T])

	mu              sync.RWMutex
	sessions        map[netip.AddrPort]*Session[T]
	creating        map[netip.AddrPort]*pendingSession
	sessionsPeak    int
	creatingPeak    int
	inFlight        int
	lastInlineEvict int64
	closed          bool
	reaperStarted   bool

	replyShards []chan *packet.Packet
	hashSeed    maphash.Seed
	done        chan struct{}
	wg          sync.WaitGroup
	closeOnce   sync.Once
}

// New constructs a session Table.
func New[T any](opts Options[T]) *Table[T] {
	timeout := opts.Timeout
	if timeout == 0 {
		timeout = DefaultSessionTimeout
	}
	var replyShards []chan *packet.Packet
	if !opts.DisableReplies {
		replyBuf := opts.ReplyBuffer
		if replyBuf == 0 {
			replyBuf = defaultReplyBufferSize
		}
		nShards := 1
		if replyBuf >= 16 {
			nShards = min(max(runtime.GOMAXPROCS(0), 1), maxReplyShards, replyBuf/4)
		}
		perShard := max(1, replyBuf/nShards)
		replyShards = make([]chan *packet.Packet, nShards)
		for i := range replyShards {
			replyShards[i] = make(chan *packet.Packet, perShard)
		}
	}
	return &Table[T]{
		label:          opts.Label,
		name:           opts.Name,
		timeout:        timeout,
		maxSessions:    opts.MaxSessions,
		maxSessionsErr: maxSessionsError{msg: fmt.Sprintf("%s %q: max sessions limit (%d) reached", opts.Label, opts.Name, opts.MaxSessions)},
		matchTarget:    opts.MatchTarget,
		keepOnReadExit: opts.KeepOnReadExit,
		onClose:        opts.OnClose,
		readLoop:       opts.ReadLoop,
		sessions:       make(map[netip.AddrPort]*Session[T]),
		creating:       make(map[netip.AddrPort]*pendingSession),
		replyShards:    replyShards,
		hashSeed:       maphash.MakeSeed(),
		done:           make(chan struct{}),
	}
}

// Get returns the active session registered for key, if any.
func (t *Table[T]) Get(key netip.AddrPort) (*Session[T], bool) {
	if t == nil {
		return nil, false
	}
	t.mu.RLock()
	sess, ok := t.sessions[key]
	t.mu.RUnlock()
	return sess, ok
}

// Add registers a pre-created session value under key, replacing any previous
// session for key and evicting expired sessions if at capacity. If Add fails,
// the table's OnClose callback is invoked on val.
func (t *Table[T]) Add(key, target netip.AddrPort, val T) (*Session[T], error) {
	return t.insert(t.newSession(key, target, val), false, false, false, nil)
}

func (t *Table[T]) newSession(key, target netip.AddrPort, val T) *Session[T] {
	var shard uint8
	if n := len(t.replyShards); n > 1 {
		shard = uint8(maphash.Comparable(t.hashSeed, key) % uint64(n))
	}
	sess := &Session[T]{
		Key:        key,
		Target:     target,
		Value:      val,
		replyShard: shard,
		closed:     make(chan struct{}),
	}
	sess.Touch()
	return sess
}

func (t *Table[T]) insert(sess *Session[T], reuseExisting, runReadLoop, reserved bool, releasePending func()) (*Session[T], error) {
	t.mu.Lock()
	if releasePending != nil {
		releasePending()
	}
	if t.closed {
		t.mu.Unlock()
		sess.close(t.onClose)
		return nil, net.ErrClosed
	}
	var (
		replaced *Session[T]
		expired  []*Session[T]
	)
	if existing, ok := t.sessions[sess.Key]; ok {
		if reuseExisting && (!t.matchTarget || existing.Target == sess.Target) {
			t.mu.Unlock()
			sess.close(t.onClose)
			existing.Touch()
			return existing, nil
		}
		replaced = existing
		delete(t.sessions, sess.Key)
	} else if !reserved {
		var capErr error
		expired, capErr = t.ensureCapacityLocked()
		if capErr != nil {
			t.mu.Unlock()
			sess.close(t.onClose)
			t.closeAll(expired)
			return nil, capErr
		}
	}
	t.sessions[sess.Key] = sess
	if n := len(t.sessions); n > t.sessionsPeak {
		t.sessionsPeak = n
	}
	t.ensureReaperLocked()
	if runReadLoop && t.readLoop != nil {
		t.wg.Go(func() {
			if !t.keepOnReadExit {
				defer t.Remove(sess)
			}
			t.readLoop(sess)
		})
	}
	t.mu.Unlock()
	if replaced != nil {
		replaced.close(t.onClose)
	}
	t.closeAll(expired)
	return sess, nil
}

// Done returns a channel closed when the Table is shutting down.
func (t *Table[T]) Done() <-chan struct{} { return t.done }

// Len returns the number of currently active sessions.
func (t *Table[T]) Len() int {
	if t == nil {
		return 0
	}
	t.mu.RLock()
	n := len(t.sessions)
	t.mu.RUnlock()
	return n
}

// GetOrCreate returns an active session for key, or dials a new one and starts
// the table's ReadLoop goroutine (plus the lazy idle reaper). Concurrent calls
// for the same key deduplicate on a single dial, and in-flight dials count
// toward MaxSessions. When MatchTarget is true and the existing session targets
// a different address, the old session is replaced and closed.
func (t *Table[T]) GetOrCreate(ctx context.Context, key, target netip.AddrPort, dial func() (T, error)) (*Session[T], error) {
	// Fast path: existing session lookup under a shared read lock.
	t.mu.RLock()
	if t.closed {
		t.mu.RUnlock()
		return nil, net.ErrClosed
	}
	if sess, ok := t.sessions[key]; ok && (!t.matchTarget || sess.Target == target) {
		t.mu.RUnlock()
		sess.Touch()
		return sess, nil
	}
	t.mu.RUnlock()

	var ctxDone <-chan struct{}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		ctxDone = ctx.Done()
	}

	var (
		pending  *pendingSession
		reserved bool
	)
	for {
		t.mu.Lock()
		if t.closed {
			t.mu.Unlock()
			return nil, net.ErrClosed
		}
		if sess, ok := t.sessions[key]; ok && (!t.matchTarget || sess.Target == target) {
			t.mu.Unlock()
			sess.Touch()
			return sess, nil
		}
		if wait := t.creating[key]; wait != nil {
			t.mu.Unlock()
			select {
			case <-wait.done:
				continue
			case <-ctxDone:
				return nil, ctx.Err()
			case <-t.done:
				return nil, net.ErrClosed
			}
		}
		_, replacing := t.sessions[key]
		var expired []*Session[T]
		if !replacing {
			var capErr error
			expired, capErr = t.ensureCapacityLocked()
			if capErr != nil {
				t.mu.Unlock()
				t.closeAll(expired)
				return nil, capErr
			}
			t.inFlight++
			reserved = true
		}
		pending = &pendingSession{done: make(chan struct{})}
		t.creating[key] = pending
		if n := len(t.creating); n > t.creatingPeak {
			t.creatingPeak = n
		}
		t.mu.Unlock()
		t.closeAll(expired)
		break
	}

	released := false
	releaseLocked := func() {
		if released {
			return
		}
		released = true
		delete(t.creating, key)
		if len(t.creating) == 0 && t.creatingPeak >= mapShrinkPeakThreshold {
			t.creating = make(map[netip.AddrPort]*pendingSession)
			t.creatingPeak = 0
		}
		if reserved {
			t.inFlight--
		}
		close(pending.done)
	}
	defer func() {
		if released {
			return
		}
		t.mu.Lock()
		releaseLocked()
		t.mu.Unlock()
	}()

	val, err := dial()
	if err != nil {
		return nil, err
	}

	return t.insert(t.newSession(key, target, val), true, true, reserved, releaseLocked)
}

// Remove closes sess and removes it from the table if still registered.
func (t *Table[T]) Remove(sess *Session[T]) {
	sess.close(t.onClose)
	t.mu.Lock()
	if cur, ok := t.sessions[sess.Key]; ok && cur == sess {
		delete(t.sessions, sess.Key)
		t.maybeShrinkSessionsLocked()
	}
	t.mu.Unlock()
}

func (t *Table[T]) maybeShrinkSessionsLocked() {
	if len(t.sessions) == 0 && t.sessionsPeak >= mapShrinkPeakThreshold {
		t.sessions = make(map[netip.AddrPort]*Session[T])
		t.sessionsPeak = 0
	}
}

// EmitReply delivers pkt to the session's reply shard, returning false if
// replies are disabled or either sess or the table has been closed.
func (t *Table[T]) EmitReply(sess *Session[T], pkt *packet.Packet) bool {
	if len(t.replyShards) == 0 {
		return false
	}
	select {
	case <-sess.closed:
		return false
	case <-t.done:
		return false
	default:
	}
	ch := t.replyShards[sess.replyShard]
	select {
	case ch <- pkt:
		return true
	case <-sess.closed:
		return false
	case <-t.done:
		return false
	}
}

// TryEmitReply attempts to deliver pkt to the session's reply shard without
// blocking, returning false if the shard is full, replies are disabled, or
// either sess or the table has been closed.
func (t *Table[T]) TryEmitReply(sess *Session[T], pkt *packet.Packet) bool {
	if len(t.replyShards) == 0 {
		return false
	}
	select {
	case <-sess.closed:
		return false
	case <-t.done:
		return false
	default:
	}
	select {
	case t.replyShards[sess.replyShard] <- pkt:
		return true
	default:
		return false
	}
}

// CloseAll closes and removes all currently active sessions without closing
// the Table itself.
func (t *Table[T]) CloseAll() {
	if t == nil {
		return
	}
	t.mu.Lock()
	sessions := t.drainLocked()
	t.mu.Unlock()
	t.closeAll(sessions)
}

// Close shuts down all active sessions and waits for reader and reaper
// goroutines to exit. Safe to call multiple times or on a nil receiver.
func (t *Table[T]) Close() error {
	if t == nil {
		return nil
	}
	t.closeOnce.Do(func() {
		close(t.done)

		t.mu.Lock()
		t.closed = true
		sessions := t.drainLocked()
		t.mu.Unlock()

		t.closeAll(sessions)
		t.wg.Wait()
	})
	return nil
}

func (t *Table[T]) drainLocked() []*Session[T] {
	sessions := make([]*Session[T], 0, len(t.sessions))
	for _, s := range t.sessions {
		sessions = append(sessions, s)
	}
	if t.sessionsPeak >= mapShrinkPeakThreshold {
		t.sessions = make(map[netip.AddrPort]*Session[T])
		t.sessionsPeak = 0
	} else {
		clear(t.sessions)
	}
	return sessions
}

func (t *Table[T]) ensureReaperLocked() {
	if !t.reaperStarted {
		t.reaperStarted = true
		t.wg.Go(t.reapIdle)
	}
}

func (t *Table[T]) evictExpiredLocked() []*Session[T] {
	cutoff := int64(time.Since(monoEpoch) - t.timeout)
	var expired []*Session[T]
	for addr, sess := range t.sessions {
		if sess.lastActive.Load() < cutoff {
			expired = append(expired, sess)
			delete(t.sessions, addr)
		}
	}
	t.maybeShrinkSessionsLocked()
	return expired
}

func (t *Table[T]) ensureCapacityLocked() ([]*Session[T], error) {
	if t.maxSessions <= 0 || len(t.sessions)+t.inFlight < t.maxSessions {
		return nil, nil
	}
	var expired []*Session[T]
	now := int64(time.Since(monoEpoch))
	minInterval := int64(min(t.timeout/2, minReapInterval))
	if t.lastInlineEvict == 0 || now-t.lastInlineEvict >= minInterval {
		t.lastInlineEvict = now
		expired = t.evictExpiredLocked()
	}
	if len(t.sessions)+t.inFlight >= t.maxSessions {
		return expired, t.maxSessionsErr
	}
	return expired, nil
}

func (t *Table[T]) reapIdle() {
	interval := min(max(t.timeout/2, minReapInterval), maxReapInterval)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-t.done:
			return
		case <-ticker.C:
			t.mu.Lock()
			expired := t.evictExpiredLocked()
			t.mu.Unlock()
			t.closeAll(expired)
		}
	}
}

func (t *Table[T]) closeAll(sessions []*Session[T]) {
	for _, s := range sessions {
		s.close(t.onClose)
	}
}

// ReplyInput is a comparable value-type engine.Input adapter that streams
// upstream replies buffered by a Table into a reverse Engine Chain.
type ReplyInput[T any] struct {
	label  string
	name   string
	table  *Table[T]
	closer io.Closer
	logger *slog.Logger
}

var (
	_ engine.Input = ReplyInput[any]{}
	_ io.Closer    = ReplyInput[any]{}
)

// NewReplyInput builds a comparable ReplyInput for a client module. table may
// be nil when bidirectional mode is disabled; Run then returns an error.
func NewReplyInput[T any](label, name string, table *Table[T], closer io.Closer, logger *slog.Logger) ReplyInput[T] {
	if logger == nil {
		logger = slog.Default()
	}
	return ReplyInput[T]{
		label:  label,
		name:   name,
		table:  table,
		closer: closer,
		logger: logger,
	}
}

func (r ReplyInput[T]) Name() string { return r.name + "-replies" }

func (r ReplyInput[T]) Close() error {
	if r.closer == nil {
		return nil
	}
	return r.closer.Close()
}

func (r ReplyInput[T]) Run(ctx context.Context, emit engine.EmitFunc) error {
	if r.table == nil || len(r.table.replyShards) == 0 {
		return fmt.Errorf("%s %q: ReplyInput requires Bidirectional: true", r.label, r.name)
	}
	if emit == nil {
		return fmt.Errorf("%s %q: emit function must not be nil", r.label, r.name)
	}

	drain := func(ch <-chan *packet.Packet) {
		for {
			select {
			case <-ctx.Done():
				return
			case <-r.table.done:
				return
			case pkt := <-ch:
				if err := emit(ctx, pkt); err != nil && ctx.Err() == nil {
					r.logger.Error(r.label+" reply emit error", "module", r.name, "err", err)
				}
			}
		}
	}

	if len(r.table.replyShards) == 1 {
		drain(r.table.replyShards[0])
		return nil
	}

	var wg sync.WaitGroup
	for _, ch := range r.table.replyShards {
		c := ch
		wg.Go(func() { drain(c) })
	}
	wg.Wait()
	return nil
}
