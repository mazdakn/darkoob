// Package tcpclient provides a TCP Output I/O module for darkoob. It supports
// both one-way forwarding and session-aware bidirectional proxying (with a
// ReplyInput that emits upstream stream chunks into a reverse Chain).
package tcpclient

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mazdakn/darkoob/flow"
	"github.com/mazdakn/darkoob/internal/netutil"
	"github.com/mazdakn/darkoob/module"
	"github.com/mazdakn/darkoob/net/packet"
	"github.com/mazdakn/darkoob/net/proto"
)

const (
	defaultReadBufferSize  = 32 * 1024
	defaultReplyBufferSize = 256
	defaultDialTimeout     = 5 * time.Second
	defaultSessionTimeout  = 60 * time.Second
	defaultMaxSessions     = 512
)

// UnlimitedSessions disables the concurrent bidirectional session cap in
// Config.MaxSessions. Leaving MaxSessions at its zero value applies the safe
// default cap (512).
const UnlimitedSessions = -1

// Config configures a TCP Client. Zero values apply safe defaults.
type Config struct {
	Name            string
	RemoteAddr      string
	UsePacketDst    bool
	Bidirectional   bool
	DialTimeout     time.Duration
	SessionTimeout  time.Duration
	MaxSessions     int
	ReadBufferSize  int
	ReplyBufferSize int
	Flows           *flow.Table
	Logger          *slog.Logger
}

// Validate checks c for invalid field values without resolving DNS or opening
// sockets.
func (c Config) Validate() error {
	if c.RemoteAddr == "" && !c.UsePacketDst {
		return fmt.Errorf("tcpclient requires RemoteAddr or UsePacketDst")
	}
	if c.RemoteAddr != "" {
		if err := netutil.ValidateHostPort(c.RemoteAddr, false, false); err != nil {
			return fmt.Errorf("tcpclient remote: %w", err)
		}
	}
	if c.DialTimeout < 0 {
		return fmt.Errorf("dial timeout must be positive, got %v", c.DialTimeout)
	}
	if c.SessionTimeout < 0 {
		return fmt.Errorf("session timeout must be positive, got %v", c.SessionTimeout)
	}
	if c.MaxSessions < UnlimitedSessions {
		return fmt.Errorf("max sessions must be >= %d, got %d", UnlimitedSessions, c.MaxSessions)
	}
	if c.ReadBufferSize < 0 {
		return fmt.Errorf("read buffer size must be positive, got %d", c.ReadBufferSize)
	}
	if c.ReplyBufferSize < 0 {
		return fmt.Errorf("reply buffer size must be positive, got %d", c.ReplyBufferSize)
	}
	return nil
}

type tcpSession struct {
	clientAddr netip.AddrPort
	targetAddr netip.AddrPort
	conn       *net.TCPConn
	writeMu    sync.Mutex
	lastActive atomic.Int64 // monotonic ns since Client.epoch
	closed     chan struct{}
	closeOnce  sync.Once
}

func (s *tcpSession) touch(epoch time.Time) {
	s.lastActive.Store(int64(time.Since(epoch)))
}

func (s *tcpSession) close() {
	s.closeOnce.Do(func() {
		close(s.closed)
		_ = s.conn.Close()
	})
}

// Client is a TCP Output I/O module. In stateless mode it forwards payloads
// over a dial-on-demand TCP connection. In bidirectional mode it maintains
// per-client upstream TCP connections and exposes ReplyInput() /
// InputPort("reply") to feed upstream responses into a reverse Engine Chain.
type Client struct {
	name           string
	remoteAddr     netip.AddrPort
	usePacketDst   bool
	bidirectional  bool
	dialTimeout    time.Duration
	sessionTimeout time.Duration
	maxSessions    int
	readBuf        int
	flows          *flow.Table
	logger         *slog.Logger
	epoch          time.Time

	// One-way mode connections keyed by target AddrPort.
	oneWayMu    sync.Mutex
	oneWayConns map[netip.AddrPort]*net.TCPConn

	// Bidirectional session state.
	sessionsMu    sync.Mutex
	sessions      map[netip.AddrPort]*tcpSession
	closed        bool
	reaperStarted bool
	replies       chan *packet.Packet
	done          chan struct{}
	sessionWG     sync.WaitGroup

	closeOnce sync.Once
}

var (
	_ module.Output         = (*Client)(nil)
	_ module.InputPorts     = (*Client)(nil)
	_ module.StatusReporter = (*Client)(nil)
	_ io.Closer             = (*Client)(nil)
	_ module.Input          = replyInput{}
	_ io.Closer             = replyInput{}
)

// New creates a TCP Client Output module.
func New(cfg Config) (*Client, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if cfg.Name == "" {
		cfg.Name = "tcp-client"
	}
	if cfg.DialTimeout == 0 {
		cfg.DialTimeout = defaultDialTimeout
	}
	if cfg.SessionTimeout == 0 {
		cfg.SessionTimeout = defaultSessionTimeout
	}
	maxSessions := cfg.MaxSessions
	switch maxSessions {
	case 0:
		maxSessions = defaultMaxSessions
	case UnlimitedSessions:
		maxSessions = 0
	}
	if cfg.ReadBufferSize == 0 {
		cfg.ReadBufferSize = defaultReadBufferSize
	}
	if cfg.ReplyBufferSize == 0 {
		cfg.ReplyBufferSize = defaultReplyBufferSize
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}

	var remoteAP netip.AddrPort
	if cfg.RemoteAddr != "" {
		addr, err := net.ResolveTCPAddr("tcp", cfg.RemoteAddr)
		if err != nil {
			return nil, fmt.Errorf("resolve remote addr %q: %w", cfg.RemoteAddr, err)
		}
		remoteAP = netutil.NormalizeAddrPort(addr.AddrPort())
		if !remoteAP.IsValid() || remoteAP.Port() == 0 {
			return nil, fmt.Errorf("resolve remote addr %q: invalid destination %v", cfg.RemoteAddr, remoteAP)
		}
	}

	c := &Client{
		name:           cfg.Name,
		remoteAddr:     remoteAP,
		usePacketDst:   cfg.UsePacketDst,
		bidirectional:  cfg.Bidirectional,
		dialTimeout:    cfg.DialTimeout,
		sessionTimeout: cfg.SessionTimeout,
		maxSessions:    maxSessions,
		readBuf:        cfg.ReadBufferSize,
		flows:          cfg.Flows,
		logger:         cfg.Logger,
		epoch:          time.Now(),
		done:           make(chan struct{}),
	}

	if cfg.Bidirectional {
		c.sessions = make(map[netip.AddrPort]*tcpSession)
		c.replies = make(chan *packet.Packet, cfg.ReplyBufferSize)
	} else {
		c.oneWayConns = make(map[netip.AddrPort]*net.TCPConn)
	}
	return c, nil
}

// Name returns the module name.
func (c *Client) Name() string { return c.name }

// RemoteAddr returns the configured static upstream address, or an invalid
// AddrPort when routing dynamically via pkt.Dst.
func (c *Client) RemoteAddr() netip.AddrPort { return c.remoteAddr }

// Bidirectional reports whether session-aware reply tracking is enabled.
func (c *Client) Bidirectional() bool { return c.bidirectional }

// Status returns the client's startup log message and attributes.
func (c *Client) Status() (string, []slog.Attr) {
	remote := "packet_dst"
	if c.remoteAddr.IsValid() {
		remote = c.remoteAddr.String()
	}
	return "tcp client active", []slog.Attr{
		slog.String("remote", remote),
		slog.Bool("bidirectional", c.bidirectional),
	}
}

// Write sends pkt.Payload to the resolved upstream TCP address.
func (c *Client) Write(ctx context.Context, pkt *packet.Packet) error {
	if pkt == nil {
		return fmt.Errorf("tcpclient %q: nil packet", c.name)
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}

	target, err := c.resolveTarget(pkt)
	if err != nil {
		return err
	}

	if !c.bidirectional {
		return c.writeOneWay(ctx, target, pkt.Payload)
	}

	if !pkt.Src.IsValid() {
		return fmt.Errorf("tcpclient %q: bidirectional mode requires valid pkt.Src", c.name)
	}

	clientAddr := netutil.NormalizeAddrPort(pkt.Src)
	sess, err := c.getOrCreateSession(ctx, clientAddr, target)
	if err != nil {
		return err
	}

	if c.flows != nil && pkt.Flow != nil {
		c.flows.BindReplyTuple(pkt.Flow, flow.Tuple{
			Proto: proto.TCP,
			Src:   target,
			Dst:   clientAddr,
		})
	}

	if len(pkt.Payload) == 0 {
		return nil
	}

	sess.writeMu.Lock()
	_ = sess.conn.SetWriteDeadline(time.Now().Add(c.sessionTimeout))
	_, err = sess.conn.Write(pkt.Payload)
	sess.writeMu.Unlock()
	if err != nil {
		c.removeSession(sess)
		return fmt.Errorf("tcpclient %q write to %s: %w", c.name, target, err)
	}
	sess.touch(c.epoch)
	return nil
}

func (c *Client) dialTCP(ctx context.Context, target netip.AddrPort) (*net.TCPConn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	d := net.Dialer{Timeout: c.dialTimeout}
	conn, err := d.DialContext(ctx, "tcp", target.String())
	if err != nil {
		return nil, fmt.Errorf("tcpclient %q dial %s: %w", c.name, target, err)
	}
	tcpConn, ok := conn.(*net.TCPConn)
	if !ok {
		_ = conn.Close()
		return nil, fmt.Errorf("tcpclient %q dial %s: unexpected conn type %T", c.name, target, conn)
	}
	return tcpConn, nil
}

func (c *Client) writeOneWay(ctx context.Context, target netip.AddrPort, payload []byte) error {
	c.oneWayMu.Lock()
	defer c.oneWayMu.Unlock()
	if c.closed {
		return net.ErrClosed
	}

	conn := c.oneWayConns[target]
	if conn != nil {
		_ = conn.SetWriteDeadline(time.Now().Add(c.sessionTimeout))
		if _, err := conn.Write(payload); err == nil {
			return nil
		}
		_ = conn.Close()
		delete(c.oneWayConns, target)
	}

	newConn, err := c.dialTCP(ctx, target)
	if err != nil {
		return err
	}
	_ = newConn.SetWriteDeadline(time.Now().Add(c.sessionTimeout))
	if _, err := newConn.Write(payload); err != nil {
		_ = newConn.Close()
		return fmt.Errorf("tcpclient %q write to %s: %w", c.name, target, err)
	}
	c.oneWayConns[target] = newConn
	return nil
}

// ReplyInput returns a module.Input that emits upstream TCP stream chunks in
// bidirectional mode.
func (c *Client) ReplyInput() module.Input {
	return replyInput{client: c}
}

// InputPort resolves a named secondary Input endpoint on the client.
// Supported ports: "reply" (requires bidirectional mode).
func (c *Client) InputPort(name string) (module.Input, error) {
	switch name {
	case "reply":
		if !c.bidirectional {
			return nil, fmt.Errorf("tcpclient %q: input port %q requires bidirectional mode", c.name, name)
		}
		return c.ReplyInput(), nil
	default:
		return nil, fmt.Errorf("tcpclient %q: unknown input port %q (supported: reply)", c.name, name)
	}
}

// Close shuts down all TCP connections and waits for upstream reader
// goroutines to exit. Safe to call multiple times.
func (c *Client) Close() error {
	c.closeOnce.Do(func() {
		close(c.done)

		if !c.bidirectional {
			c.oneWayMu.Lock()
			c.closed = true
			for k, conn := range c.oneWayConns {
				_ = conn.Close()
				delete(c.oneWayConns, k)
			}
			c.oneWayMu.Unlock()
			return
		}

		c.sessionsMu.Lock()
		c.closed = true
		sessions := make([]*tcpSession, 0, len(c.sessions))
		for k, s := range c.sessions {
			sessions = append(sessions, s)
			delete(c.sessions, k)
		}
		c.sessionsMu.Unlock()

		closeSessions(sessions)
		c.sessionWG.Wait()
	})
	return nil
}

func (c *Client) resolveTarget(pkt *packet.Packet) (netip.AddrPort, error) {
	if c.usePacketDst && pkt.Dst.IsValid() {
		return netutil.NormalizeAddrPort(pkt.Dst), nil
	}
	if c.remoteAddr.IsValid() {
		return c.remoteAddr, nil
	}
	return netip.AddrPort{}, fmt.Errorf("tcpclient %q: no valid destination address", c.name)
}

func (c *Client) evictExpiredLocked() []*tcpSession {
	cutoff := int64(time.Since(c.epoch) - c.sessionTimeout)
	var expired []*tcpSession
	for addr, sess := range c.sessions {
		if sess.lastActive.Load() < cutoff {
			expired = append(expired, sess)
			delete(c.sessions, addr)
		}
	}
	return expired
}

func closeSessions(sessions []*tcpSession) {
	for _, s := range sessions {
		s.close()
	}
}

func (c *Client) ensureSessionCapacityLocked() ([]*tcpSession, error) {
	if c.maxSessions <= 0 || len(c.sessions) < c.maxSessions {
		return nil, nil
	}
	expired := c.evictExpiredLocked()
	if len(c.sessions) >= c.maxSessions {
		return expired, fmt.Errorf("tcpclient %q: max sessions limit (%d) reached", c.name, c.maxSessions)
	}
	return expired, nil
}

func (c *Client) getOrCreateSession(ctx context.Context, clientAddr, target netip.AddrPort) (*tcpSession, error) {
	c.sessionsMu.Lock()
	if c.closed {
		c.sessionsMu.Unlock()
		return nil, net.ErrClosed
	}
	if sess, ok := c.sessions[clientAddr]; ok {
		if sess.targetAddr == target {
			c.sessionsMu.Unlock()
			sess.touch(c.epoch)
			return sess, nil
		}
		// Target changed (e.g. dynamic routing): replace old session.
		delete(c.sessions, clientAddr)
		c.sessionsMu.Unlock()
		sess.close()
	} else {
		expired, capErr := c.ensureSessionCapacityLocked()
		c.sessionsMu.Unlock()
		closeSessions(expired)
		if capErr != nil {
			return nil, capErr
		}
	}

	conn, err := c.dialTCP(ctx, target)
	if err != nil {
		return nil, err
	}

	sess := &tcpSession{
		clientAddr: clientAddr,
		targetAddr: target,
		conn:       conn,
		closed:     make(chan struct{}),
	}
	sess.touch(c.epoch)

	c.sessionsMu.Lock()
	if c.closed {
		c.sessionsMu.Unlock()
		sess.close()
		return nil, net.ErrClosed
	}
	if existing, ok := c.sessions[clientAddr]; ok && existing.targetAddr == target {
		c.sessionsMu.Unlock()
		sess.close()
		existing.touch(c.epoch)
		return existing, nil
	}
	expired2, capErr := c.ensureSessionCapacityLocked()
	if capErr != nil {
		c.sessionsMu.Unlock()
		sess.close()
		closeSessions(expired2)
		return nil, capErr
	}
	c.sessions[clientAddr] = sess
	if !c.reaperStarted {
		c.reaperStarted = true
		c.sessionWG.Go(c.reapIdleSessions)
	}
	c.sessionWG.Go(func() {
		defer c.removeSession(sess)
		c.readUpstreamLoop(sess)
	})
	c.sessionsMu.Unlock()
	closeSessions(expired2)

	return sess, nil
}

func (c *Client) removeSession(sess *tcpSession) {
	sess.close()
	c.sessionsMu.Lock()
	if cur, ok := c.sessions[sess.clientAddr]; ok && cur == sess {
		delete(c.sessions, sess.clientAddr)
	}
	c.sessionsMu.Unlock()
}

func (c *Client) readUpstreamLoop(sess *tcpSession) {
	buf := make([]byte, c.readBuf)
	for {
		_ = sess.conn.SetReadDeadline(time.Now().Add(c.sessionTimeout))
		n, err := sess.conn.Read(buf)
		if n > 0 {
			sess.touch(c.epoch)
			pkt := &packet.Packet{
				Src:     sess.targetAddr,
				Dst:     sess.clientAddr,
				Proto:   proto.TCP,
				Payload: bytes.Clone(buf[:n]),
				Size:    uint32(n),
			}
			select {
			case c.replies <- pkt:
			case <-sess.closed:
				return
			case <-c.done:
				return
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				return
			}
			select {
			case <-sess.closed:
				return
			case <-c.done:
				return
			default:
			}
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				if time.Since(c.epoch)-time.Duration(sess.lastActive.Load()) < c.sessionTimeout {
					continue
				}
				return
			}
			c.logger.Debug("tcpclient upstream read error", "module", c.name, "client", sess.clientAddr, "err", err)
			return
		}
	}
}

func (c *Client) reapIdleSessions() {
	interval := max(c.sessionTimeout/2, 20*time.Millisecond)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-c.done:
			return
		case <-ticker.C:
			c.sessionsMu.Lock()
			expired := c.evictExpiredLocked()
			c.sessionsMu.Unlock()
			closeSessions(expired)
		}
	}
}

type replyInput struct {
	client *Client
}

func (r replyInput) Name() string { return r.client.name + "-replies" }

func (r replyInput) Close() error { return r.client.Close() }

func (r replyInput) Run(ctx context.Context, emit module.EmitFunc) error {
	if !r.client.bidirectional {
		return fmt.Errorf("tcpclient %q: ReplyInput requires Bidirectional: true", r.client.name)
	}
	if emit == nil {
		return fmt.Errorf("tcpclient %q: emit function must not be nil", r.client.name)
	}

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-r.client.done:
			return nil
		case pkt := <-r.client.replies:
			if err := emit(ctx, pkt); err != nil && ctx.Err() == nil {
				r.client.logger.Error("tcpclient reply emit error", "module", r.client.name, "err", err)
			}
		}
	}
}
