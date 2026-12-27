// Package session provides a generic, bounded, idle-reaped session table and
// reply engine.Input adapter shared by modules/io/tcp and modules/io/udp.
package session

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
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

// Table manages bounded, idle-reaped bidirectional sessions keyed by client
// address and buffers upstream reply packets for a ReplyInput consumer.
type Table[T any] struct {
	label          string
	name           string
	timeout        time.Duration
	maxSessions    int
	matchTarget    bool
	keepOnReadExit bool
	onClose        func(T)
	readLoop       func(*Session[T])

	mu            sync.RWMutex
	sessions      map[netip.AddrPort]*Session[T]
	closed        bool
	reaperStarted bool

	replyShards []chan *packet.Packet
	hashSeed    uint64
	done        chan struct{}
	wg          sync.WaitGroup
	closeOnce   sync.Once
}

func addrPortHash(seed uint64, ap netip.AddrPort) uint64 {
	h := uint64(14695981039346656037) ^ seed
	if a := ap.Addr(); a.Is4() {
		b := a.As4()
		h ^= uint64(b[0]) | uint64(b[1])<<8 | uint64(b[2])<<16 | uint64(b[3])<<24
		h *= 1099511628211
	} else {
		b := a.As16()
		h ^= binary.LittleEndian.Uint64(b[0:8])
		h *= 1099511628211
		h ^= binary.LittleEndian.Uint64(b[8:16])
		h *= 1099511628211
	}
	h ^= uint64(ap.Port())
	h *= 1099511628211
	return h ^ (h >> 32)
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
		matchTarget:    opts.MatchTarget,
		keepOnReadExit: opts.KeepOnReadExit,
		onClose:        opts.OnClose,
		readLoop:       opts.ReadLoop,
		sessions:       make(map[netip.AddrPort]*Session[T]),
		replyShards:    replyShards,
		hashSeed:       rand.Uint64(),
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
	return t.insert(t.newSession(key, target, val), false, false)
}

func (t *Table[T]) newSession(key, target netip.AddrPort, val T) *Session[T] {
	var shard uint8
	if n := len(t.replyShards); n > 1 {
		shard = uint8(addrPortHash(t.hashSeed, key) % uint64(n))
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

func (t *Table[T]) insert(sess *Session[T], reuseExisting, runReadLoop bool) (*Session[T], error) {
	t.mu.Lock()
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
	} else {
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
// the table's ReadLoop goroutine (plus the lazy idle reaper). When MatchTarget
// is true and the existing session targets a different address, the old session
// is replaced and closed.
func (t *Table[T]) GetOrCreate(key, target netip.AddrPort, dial func() (T, error)) (*Session[T], error) {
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

	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil, net.ErrClosed
	}
	if sess, ok := t.sessions[key]; ok {
		if !t.matchTarget || sess.Target == target {
			t.mu.Unlock()
			sess.Touch()
			return sess, nil
		}
		t.mu.Unlock()
	} else {
		expired, capErr := t.ensureCapacityLocked()
		t.mu.Unlock()
		t.closeAll(expired)
		if capErr != nil {
			return nil, capErr
		}
	}

	val, err := dial()
	if err != nil {
		return nil, err
	}

	return t.insert(t.newSession(key, target, val), true, true)
}

// Remove closes sess and removes it from the table if still registered.
func (t *Table[T]) Remove(sess *Session[T]) {
	sess.close(t.onClose)
	t.mu.Lock()
	if cur, ok := t.sessions[sess.Key]; ok && cur == sess {
		delete(t.sessions, sess.Key)
	}
	t.mu.Unlock()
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
	for k, s := range t.sessions {
		sessions = append(sessions, s)
		delete(t.sessions, k)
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
	return expired
}

func (t *Table[T]) ensureCapacityLocked() ([]*Session[T], error) {
	if t.maxSessions <= 0 || len(t.sessions) < t.maxSessions {
		return nil, nil
	}
	expired := t.evictExpiredLocked()
	if len(t.sessions) >= t.maxSessions {
		return expired, fmt.Errorf("%s %q: max sessions limit (%d) reached", t.label, t.name, t.maxSessions)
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

func (r ReplyInput[T]) Close() error { return r.closer.Close() }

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
