// Package session provides a generic, bounded, idle-reaped session table and
// reply module.Input adapter shared by io/tcp and io/udp.
package session

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mazdakn/darkoob/internal/netutil"
	"github.com/mazdakn/darkoob/module"
	"github.com/mazdakn/darkoob/net/packet"
)

const (
	DefaultReplyBufferSize = 256
	DefaultSessionTimeout  = 60 * time.Second
	DefaultMaxSessions     = 512

	// Unlimited disables the concurrent bidirectional session cap. Leaving
	// MaxSessions at zero applies DefaultMaxSessions.
	Unlimited = -1
)

// ValidateClientConfig validates the shared fields of TCP and UDP client
// configurations without resolving DNS or opening sockets.
func ValidateClientConfig(label, remoteAddr string, usePacketDst bool, sessionTimeout time.Duration, maxSessions, readBuf, replyBuf int) error {
	if remoteAddr == "" && !usePacketDst {
		return fmt.Errorf("%s requires RemoteAddr or UsePacketDst", label)
	}
	if remoteAddr != "" {
		if err := netutil.ValidateHostPort(remoteAddr, false, false); err != nil {
			return fmt.Errorf("%s remote: %w", label, err)
		}
	}
	if sessionTimeout < 0 {
		return fmt.Errorf("session timeout must be positive, got %v", sessionTimeout)
	}
	if maxSessions < Unlimited {
		return fmt.Errorf("max sessions must be >= %d, got %d", Unlimited, maxSessions)
	}
	if readBuf < 0 {
		return fmt.Errorf("read buffer size must be positive, got %d", readBuf)
	}
	if replyBuf < 0 {
		return fmt.Errorf("reply buffer size must be positive, got %d", replyBuf)
	}
	return nil
}

// ResolveTarget selects the destination address from pkt.Dst (when
// usePacketDst is enabled and pkt.Dst is valid) or falls back to remoteAddr.
func ResolveTarget(label, name string, usePacketDst bool, remoteAddr netip.AddrPort, pkt *packet.Packet) (netip.AddrPort, error) {
	if usePacketDst && pkt.Dst.IsValid() {
		return netutil.NormalizeAddrPort(pkt.Dst), nil
	}
	if remoteAddr.IsValid() {
		return remoteAddr, nil
	}
	return netip.AddrPort{}, fmt.Errorf("%s %q: no valid destination address", label, name)
}

// ClientStatus formats the standard startup log message and attributes for
// TCP and UDP client modules.
func ClientStatus(msg string, remoteAddr netip.AddrPort, bidirectional bool) (string, []slog.Attr) {
	remote := "packet_dst"
	if remoteAddr.IsValid() {
		remote = remoteAddr.String()
	}
	return msg, []slog.Attr{
		slog.String("remote", remote),
		slog.Bool("bidirectional", bidirectional),
	}
}

// InputPort resolves the standard "reply" input port for bidirectional clients.
func InputPort(label, modName string, bidirectional bool, portName string, reply module.Input) (module.Input, error) {
	switch portName {
	case "reply":
		if !bidirectional {
			return nil, fmt.Errorf("%s %q: input port %q requires bidirectional mode", label, modName, portName)
		}
		return reply, nil
	default:
		return nil, fmt.Errorf("%s %q: unknown input port %q (supported: reply)", label, modName, portName)
	}
}

// Options configures a session Table.
type Options struct {
	Label          string
	Name           string
	Timeout        time.Duration
	MaxSessions    int
	ReplyBuffer    int
	DisableReplies bool
	MatchTarget    bool
	Logger         *slog.Logger
}

// Session represents a single active bidirectional client session.
type Session[T any] struct {
	Key    netip.AddrPort
	Target netip.AddrPort
	Value  T

	epoch      time.Time
	lastActive atomic.Int64 // monotonic ns since Table.epoch
	closed     chan struct{}
	closeOnce  sync.Once
	onClose    func(T)
}

// Touch refreshes the session's last-activity timestamp.
func (s *Session[T]) Touch() {
	s.lastActive.Store(int64(time.Since(s.epoch)))
}

// IdleFor returns the elapsed duration since the session was last touched.
func (s *Session[T]) IdleFor() time.Duration {
	return time.Since(s.epoch) - time.Duration(s.lastActive.Load())
}

// Closed returns a channel that is closed when the session terminates.
func (s *Session[T]) Closed() <-chan struct{} { return s.closed }

// Close terminates the session and invokes its onClose callback once.
func (s *Session[T]) Close() {
	s.closeOnce.Do(func() {
		close(s.closed)
		if s.onClose != nil {
			s.onClose(s.Value)
		}
	})
}

// Table manages bounded, idle-reaped bidirectional sessions keyed by client
// address and buffers upstream reply packets for a ReplyInput consumer.
type Table[T any] struct {
	label       string
	name        string
	timeout     time.Duration
	maxSessions int
	matchTarget bool
	logger      *slog.Logger
	epoch       time.Time

	mu            sync.Mutex
	sessions      map[netip.AddrPort]*Session[T]
	closed        bool
	reaperStarted bool

	replies   chan *packet.Packet
	done      chan struct{}
	wg        sync.WaitGroup
	closeOnce sync.Once
}

// New constructs a session Table.
func New[T any](opts Options) *Table[T] {
	timeout := opts.Timeout
	if timeout == 0 {
		timeout = DefaultSessionTimeout
	}
	maxSessions := opts.MaxSessions
	switch maxSessions {
	case 0:
		maxSessions = DefaultMaxSessions
	case Unlimited:
		maxSessions = 0
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	var replies chan *packet.Packet
	if !opts.DisableReplies {
		replyBuf := opts.ReplyBuffer
		if replyBuf == 0 {
			replyBuf = DefaultReplyBufferSize
		}
		replies = make(chan *packet.Packet, replyBuf)
	}
	return &Table[T]{
		label:       opts.Label,
		name:        opts.Name,
		timeout:     timeout,
		maxSessions: maxSessions,
		matchTarget: opts.MatchTarget,
		logger:      logger,
		epoch:       time.Now(),
		sessions:    make(map[netip.AddrPort]*Session[T]),
		replies:     replies,
		done:        make(chan struct{}),
	}
}

// Get returns the active session registered for key, if any.
func (t *Table[T]) Get(key netip.AddrPort) (*Session[T], bool) {
	if t == nil {
		return nil, false
	}
	t.mu.Lock()
	sess, ok := t.sessions[key]
	t.mu.Unlock()
	return sess, ok
}

// Add registers a pre-created session value under key, replacing any previous
// session for key and evicting expired sessions if at capacity. If Add fails,
// onClose is invoked on val.
func (t *Table[T]) Add(key, target netip.AddrPort, val T, onClose func(T)) (*Session[T], error) {
	return t.insert(t.newSession(key, target, val, onClose), false, nil)
}

func (t *Table[T]) newSession(key, target netip.AddrPort, val T, onClose func(T)) *Session[T] {
	sess := &Session[T]{
		Key:     key,
		Target:  target,
		Value:   val,
		epoch:   t.epoch,
		closed:  make(chan struct{}),
		onClose: onClose,
	}
	sess.Touch()
	return sess
}

func (t *Table[T]) insert(sess *Session[T], reuseExisting bool, readLoop func(*Session[T])) (*Session[T], error) {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		sess.Close()
		return nil, net.ErrClosed
	}
	var replaced *Session[T]
	if existing, ok := t.sessions[sess.Key]; ok {
		if reuseExisting && (!t.matchTarget || existing.Target == sess.Target) {
			t.mu.Unlock()
			sess.Close()
			existing.Touch()
			return existing, nil
		}
		replaced = existing
		delete(t.sessions, sess.Key)
	}
	expired, capErr := t.ensureCapacityLocked()
	if capErr != nil {
		t.mu.Unlock()
		sess.Close()
		if replaced != nil {
			replaced.Close()
		}
		closeAll(expired)
		return nil, capErr
	}
	t.sessions[sess.Key] = sess
	t.ensureReaperLocked()
	if readLoop != nil {
		t.wg.Go(func() {
			defer t.Remove(sess)
			readLoop(sess)
		})
	}
	t.mu.Unlock()
	if replaced != nil {
		replaced.Close()
	}
	closeAll(expired)
	return sess, nil
}

// Done returns a channel closed when the Table is shutting down.
func (t *Table[T]) Done() <-chan struct{} { return t.done }

// Len returns the number of currently active sessions.
func (t *Table[T]) Len() int {
	if t == nil {
		return 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.sessions)
}

// GetOrCreate returns an active session for key, or dials a new one and starts
// its readLoop goroutine (plus the lazy idle reaper). When MatchTarget is true
// and the existing session targets a different address, the old session is
// replaced and closed.
func (t *Table[T]) GetOrCreate(
	key, target netip.AddrPort,
	dial func() (T, error),
	onClose func(T),
	readLoop func(*Session[T]),
) (*Session[T], error) {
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
		delete(t.sessions, key)
		t.mu.Unlock()
		sess.Close()
	} else {
		expired, capErr := t.ensureCapacityLocked()
		t.mu.Unlock()
		closeAll(expired)
		if capErr != nil {
			return nil, capErr
		}
	}

	val, err := dial()
	if err != nil {
		return nil, err
	}

	return t.insert(t.newSession(key, target, val, onClose), true, readLoop)
}

// Remove closes sess and removes it from the table if still registered.
func (t *Table[T]) Remove(sess *Session[T]) {
	sess.Close()
	t.mu.Lock()
	if cur, ok := t.sessions[sess.Key]; ok && cur == sess {
		delete(t.sessions, sess.Key)
	}
	t.mu.Unlock()
}

// EmitReply delivers pkt to the reply channel, returning false if replies are
// disabled or either sess or the table has been closed.
func (t *Table[T]) EmitReply(sess *Session[T], pkt *packet.Packet) bool {
	if t.replies == nil {
		return false
	}
	select {
	case t.replies <- pkt:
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
	closeAll(sessions)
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

		closeAll(sessions)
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
	cutoff := int64(time.Since(t.epoch) - t.timeout)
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
	interval := max(t.timeout/2, 20*time.Millisecond)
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
			closeAll(expired)
		}
	}
}

func closeAll[T any](sessions []*Session[T]) {
	for _, s := range sessions {
		s.Close()
	}
}

// ReplyInput is a comparable value-type module.Input adapter that streams
// upstream replies buffered by a Table into a reverse Engine Chain.
type ReplyInput[T any] struct {
	label  string
	name   string
	table  *Table[T]
	closer io.Closer
	logger *slog.Logger
}

var (
	_ module.Input = ReplyInput[any]{}
	_ io.Closer    = ReplyInput[any]{}
)

// NewReplyInput builds a comparable ReplyInput for a client module. table may
// be nil when bidirectional mode is disabled; Run then returns an error.
func NewReplyInput[T any](label, name string, table *Table[T], closer io.Closer, logger *slog.Logger) ReplyInput[T] {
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

func (r ReplyInput[T]) Run(ctx context.Context, emit module.EmitFunc) error {
	if r.table == nil || r.table.replies == nil {
		return fmt.Errorf("%s %q: ReplyInput requires Bidirectional: true", r.label, r.name)
	}
	if emit == nil {
		return fmt.Errorf("%s %q: emit function must not be nil", r.label, r.name)
	}

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-r.table.done:
			return nil
		case pkt := <-r.table.replies:
			if err := emit(ctx, pkt); err != nil && ctx.Err() == nil {
				r.logger.Error(r.label+" reply emit error", "module", r.name, "err", err)
			}
		}
	}
}
