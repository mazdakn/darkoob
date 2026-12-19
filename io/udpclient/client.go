// Package udpclient provides a UDP Output I/O module for darkoob. It supports
// both stateless one-way forwarding and session-aware bidirectional proxying
// (with a ReplyInput that emits upstream responses into a reverse Chain).
package udpclient

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/mazdakn/darkoob/flow"
	"github.com/mazdakn/darkoob/internal/netutil"
	"github.com/mazdakn/darkoob/module"
	"github.com/mazdakn/darkoob/net/packet"
	"github.com/mazdakn/darkoob/net/proto"
)

const (
	defaultReadBufferSize  = 64 * 1024
	defaultReplyBufferSize = 256
	defaultSessionTimeout  = 60 * time.Second
	defaultMaxSessions     = 512
)

// UnlimitedSessions disables the concurrent bidirectional session cap in
// Config.MaxSessions. Leaving MaxSessions at its zero value applies the safe
// default cap (512).
const UnlimitedSessions = -1

// Config configures a UDP Client. Zero values apply safe defaults.
type Config struct {
	Name            string
	RemoteAddr      string
	UsePacketDst    bool
	Bidirectional   bool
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
		return fmt.Errorf("udpclient requires RemoteAddr or UsePacketDst")
	}
	if c.RemoteAddr != "" {
		if err := netutil.ValidateHostPort(c.RemoteAddr, false, false); err != nil {
			return fmt.Errorf("udpclient remote: %w", err)
		}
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

type udpSession struct {
	clientAddr     netip.AddrPort
	expectedRemote netip.AddrPort
	upstreamConn   *net.UDPConn
	lastActive     atomic.Int64 // monotonic nanoseconds since Client.epoch
	closed         chan struct{}
	closeOnce      sync.Once
}

func (s *udpSession) touch(epoch time.Time) {
	s.lastActive.Store(int64(time.Since(epoch)))
}

func (s *udpSession) close() {
	s.closeOnce.Do(func() {
		close(s.closed)
		_ = s.upstreamConn.Close()
	})
}

// Client is a UDP Output I/O module. In stateless mode it forwards packets
// over a single UDP socket. In bidirectional mode it tracks per-client
// upstream sockets and exposes ReplyInput() to feed upstream responses into a
// reverse Engine Chain.
type Client struct {
	name           string
	remoteAddr     netip.AddrPort
	usePacketDst   bool
	bidirectional  bool
	sessionTimeout time.Duration
	maxSessions    int
	readBuf        int
	flows          *flow.Table
	logger         *slog.Logger
	epoch          time.Time

	// Stateless mode socket.
	conn *net.UDPConn

	// Bidirectional session state.
	sessionsMu    sync.Mutex
	sessions      map[netip.AddrPort]*udpSession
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

// New creates a UDP Client Output module.
func New(cfg Config) (*Client, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if cfg.Name == "" {
		cfg.Name = "udp-client"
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
		addr, err := net.ResolveUDPAddr("udp", cfg.RemoteAddr)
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
		sessionTimeout: cfg.SessionTimeout,
		maxSessions:    maxSessions,
		readBuf:        cfg.ReadBufferSize,
		flows:          cfg.Flows,
		logger:         cfg.Logger,
		epoch:          time.Now(),
		done:           make(chan struct{}),
	}

	if cfg.Bidirectional {
		c.sessions = make(map[netip.AddrPort]*udpSession)
		c.replies = make(chan *packet.Packet, cfg.ReplyBufferSize)
	} else {
		network := "udp"
		if remoteAP.IsValid() && !cfg.UsePacketDst {
			network = udpNetworkForAddr(remoteAP)
		}
		conn, err := net.ListenUDP(network, nil)
		if err != nil {
			return nil, fmt.Errorf("open udp client socket: %w", err)
		}
		c.conn = conn
	}

	return c, nil
}

// Name returns the module name.
func (c *Client) Name() string {
	return c.name
}

// RemoteAddr returns the configured static upstream address, or an invalid
// AddrPort when routing dynamically via pkt.Dst.
func (c *Client) RemoteAddr() netip.AddrPort {
	return c.remoteAddr
}

// Bidirectional reports whether session-aware reply tracking is enabled.
func (c *Client) Bidirectional() bool {
	return c.bidirectional
}

// Status returns the client's startup log message and attributes.
func (c *Client) Status() (string, []slog.Attr) {
	remote := "packet_dst"
	if c.remoteAddr.IsValid() {
		remote = c.remoteAddr.String()
	}
	return "udp client active", []slog.Attr{
		slog.String("remote", remote),
		slog.Bool("bidirectional", c.bidirectional),
	}
}

// Write sends pkt.Payload to the resolved target UDP address.
func (c *Client) Write(ctx context.Context, pkt *packet.Packet) error {
	if pkt == nil {
		return fmt.Errorf("udpclient %q: nil packet", c.name)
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
		_, err := c.conn.WriteToUDPAddrPort(pkt.Payload, target)
		return err
	}

	if !pkt.Src.IsValid() {
		return fmt.Errorf("udpclient %q: bidirectional mode requires valid pkt.Src", c.name)
	}

	clientAddr := netutil.NormalizeAddrPort(pkt.Src)
	sess, err := c.getOrCreateSession(clientAddr, target)
	if err != nil {
		return err
	}

	if c.flows != nil && pkt.Flow != nil {
		c.flows.BindReplyTuple(pkt.Flow, flow.Tuple{
			Proto: proto.UDP,
			Src:   target,
			Dst:   clientAddr,
		})
	}

	_, err = sess.upstreamConn.WriteToUDPAddrPort(pkt.Payload, target)
	return err
}

// ReplyInput returns a module.Input that emits upstream reply datagrams in
// bidirectional mode. It also runs idle-session reaping while active.
func (c *Client) ReplyInput() module.Input {
	return replyInput{client: c}
}

// InputPort resolves a named secondary Input endpoint on the client.
// Supported ports: "reply" (requires bidirectional mode).
func (c *Client) InputPort(name string) (module.Input, error) {
	switch name {
	case "reply":
		if !c.bidirectional {
			return nil, fmt.Errorf("udpclient %q: input port %q requires bidirectional mode", c.name, name)
		}
		return c.ReplyInput(), nil
	default:
		return nil, fmt.Errorf("udpclient %q: unknown input port %q (supported: reply)", c.name, name)
	}
}

// Close shuts down the Client's socket(s) and waits for any upstream session
// reader goroutines to exit. Safe to call multiple times.
func (c *Client) Close() error {
	var closeErr error
	c.closeOnce.Do(func() {
		close(c.done)

		if !c.bidirectional {
			if c.conn != nil {
				closeErr = c.conn.Close()
			}
			return
		}

		c.sessionsMu.Lock()
		c.closed = true
		sessions := make([]*udpSession, 0, len(c.sessions))
		for k, s := range c.sessions {
			sessions = append(sessions, s)
			delete(c.sessions, k)
		}
		c.sessionsMu.Unlock()

		for _, s := range sessions {
			s.close()
		}
		c.sessionWG.Wait()
	})
	return closeErr
}

func (c *Client) resolveTarget(pkt *packet.Packet) (netip.AddrPort, error) {
	if c.usePacketDst && pkt.Dst.IsValid() {
		return netutil.NormalizeAddrPort(pkt.Dst), nil
	}
	if c.remoteAddr.IsValid() {
		return c.remoteAddr, nil
	}
	return netip.AddrPort{}, fmt.Errorf("udpclient %q: no valid destination address", c.name)
}

func udpNetworkForAddr(ap netip.AddrPort) string {
	if ap.IsValid() {
		if ap.Addr().Is4() {
			return "udp4"
		}
		if ap.Addr().Is6() {
			return "udp6"
		}
	}
	return "udp"
}

func isTransientReadErr(err error) bool {
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	return errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.EMSGSIZE) ||
		errors.Is(err, syscall.EHOSTUNREACH) ||
		errors.Is(err, syscall.ENETUNREACH)
}

func (c *Client) evictExpiredLocked() []*udpSession {
	cutoff := int64(time.Since(c.epoch) - c.sessionTimeout)
	var expired []*udpSession
	for addr, sess := range c.sessions {
		if sess.lastActive.Load() < cutoff {
			expired = append(expired, sess)
			delete(c.sessions, addr)
		}
	}
	return expired
}

func (c *Client) getOrCreateSession(clientAddr, target netip.AddrPort) (*udpSession, error) {
	c.sessionsMu.Lock()
	if c.closed {
		c.sessionsMu.Unlock()
		return nil, net.ErrClosed
	}
	if sess, ok := c.sessions[clientAddr]; ok {
		c.sessionsMu.Unlock()
		sess.touch(c.epoch)
		return sess, nil
	}
	var expired []*udpSession
	if c.maxSessions > 0 && len(c.sessions) >= c.maxSessions {
		expired = c.evictExpiredLocked()
		if len(c.sessions) >= c.maxSessions {
			c.sessionsMu.Unlock()
			for _, s := range expired {
				s.close()
			}
			return nil, fmt.Errorf("udpclient %q: max sessions limit (%d) reached", c.name, c.maxSessions)
		}
	}
	c.sessionsMu.Unlock()
	for _, s := range expired {
		s.close()
	}

	network := "udp"
	var expectedRemote netip.AddrPort
	if !c.usePacketDst && target.IsValid() {
		network = udpNetworkForAddr(target)
		expectedRemote = target
	}
	upstreamConn, err := net.ListenUDP(network, nil)
	if err != nil {
		return nil, fmt.Errorf("open upstream udp socket for %s: %w", clientAddr, err)
	}

	sess := &udpSession{
		clientAddr:     clientAddr,
		expectedRemote: expectedRemote,
		upstreamConn:   upstreamConn,
		closed:         make(chan struct{}),
	}
	sess.touch(c.epoch)

	c.sessionsMu.Lock()
	if c.closed {
		c.sessionsMu.Unlock()
		sess.close()
		return nil, net.ErrClosed
	}
	if existing, ok := c.sessions[clientAddr]; ok {
		c.sessionsMu.Unlock()
		sess.close()
		existing.touch(c.epoch)
		return existing, nil
	}
	var expired2 []*udpSession
	if c.maxSessions > 0 && len(c.sessions) >= c.maxSessions {
		expired2 = c.evictExpiredLocked()
		if len(c.sessions) >= c.maxSessions {
			c.sessionsMu.Unlock()
			sess.close()
			for _, s := range expired2 {
				s.close()
			}
			return nil, fmt.Errorf("udpclient %q: max sessions limit (%d) reached", c.name, c.maxSessions)
		}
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
	for _, s := range expired2 {
		s.close()
	}

	return sess, nil
}

func (c *Client) removeSession(sess *udpSession) {
	sess.close()
	c.sessionsMu.Lock()
	if cur, ok := c.sessions[sess.clientAddr]; ok && cur == sess {
		delete(c.sessions, sess.clientAddr)
	}
	c.sessionsMu.Unlock()
}

func (c *Client) readUpstreamLoop(sess *udpSession) {
	buf := make([]byte, c.readBuf)
	for {
		n, remoteAddr, err := sess.upstreamConn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			select {
			case <-sess.closed:
				return
			case <-c.done:
				return
			default:
			}
			if isTransientReadErr(err) {
				c.logger.Debug("udpclient transient upstream read error", "module", c.name, "client", sess.clientAddr, "err", err)
				continue
			}
			c.logger.Error("udpclient upstream read error", "module", c.name, "client", sess.clientAddr, "err", err)
			return
		}

		remote := netutil.NormalizeAddrPort(remoteAddr)
		if sess.expectedRemote.IsValid() && remote != sess.expectedRemote {
			continue
		}

		sess.touch(c.epoch)
		payload := make([]byte, n)
		copy(payload, buf[:n])

		pkt := &packet.Packet{
			Src:     remote,
			Dst:     sess.clientAddr,
			Proto:   proto.UDP,
			Payload: payload,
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

			for _, sess := range expired {
				sess.close()
			}
		}
	}
}

type replyInput struct {
	client *Client
}

func (r replyInput) Name() string {
	return r.client.name + "-replies"
}

func (r replyInput) Close() error {
	return r.client.Close()
}

func (r replyInput) Run(ctx context.Context, emit module.EmitFunc) error {
	if !r.client.bidirectional {
		return fmt.Errorf("udpclient %q: ReplyInput requires Bidirectional: true", r.client.name)
	}
	if emit == nil {
		return fmt.Errorf("udpclient %q: emit function must not be nil", r.client.name)
	}

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-r.client.done:
			return nil
		case pkt := <-r.client.replies:
			if err := emit(ctx, pkt); err != nil && ctx.Err() == nil {
				r.client.logger.Error("udpclient reply emit error", "module", r.client.name, "err", err)
			}
		}
	}
}
