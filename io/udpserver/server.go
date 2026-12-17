// Package udpserver provides a UDP listener Input I/O module for darkoob, plus
// an optional ReplyOutput sharing the listener socket for bidirectional flows.
package udpserver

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

	"github.com/mazdakn/darkoob/hook"
	"github.com/mazdakn/darkoob/internal/clone"
	"github.com/mazdakn/darkoob/internal/netutil"
	"github.com/mazdakn/darkoob/module"
	"github.com/mazdakn/darkoob/net/packet"
	"github.com/mazdakn/darkoob/net/proto"
)

const (
	defaultReadBufferSize = 64 * 1024
	defaultClientTimeout  = 60 * time.Second
	defaultMaxClients     = 65536

	// EventClientAccept is invoked when a datagram arrives from a previously
	// unseen (or expired) client address. Context fields provided:
	//   - client_addr (string): "ip:port" of the client
	//   - client_ip (string): client IP address
	//   - client_port (int): client UDP port
	//   - local_addr (string): "ip:port" of the listening socket
	//   - local_ip (string): local IP address
	//   - local_port (int): local UDP port
	//   - proto (string): "udp"
	//   - payload ([]byte): initial datagram payload
	//   - size (int): initial datagram payload length
	//
	// Returning hook.Deny drops the datagram without admitting the client.
	// Any metadata written via Context.SetMeta is stored with the client
	// session and attached to emitted packets from that client.
	EventClientAccept = "client_accept"
)

// ClientAcceptSpec declares the capabilities granted to EventClientAccept hooks.
// Hooks may inspect client/datagram fields and metadata (CapRead), attach
// session metadata (CapMeta), and deny client admission (CapVerdict), but
// cannot mutate event fields.
var ClientAcceptSpec = hook.EventSpec{
	Name:         EventClientAccept,
	Capabilities: hook.CapRead | hook.CapMeta | hook.CapVerdict,
}

// Option configures a Server.
type Option func(*config) error

type config struct {
	name          string
	listenAddr    string
	readBuf       int
	workers       int
	clientTimeout time.Duration
	maxClients    int
	hooks         []hook.Registration
	logger        *slog.Logger
}

// WithName sets the module name returned by Server.Name.
func WithName(name string) Option {
	return func(c *config) error {
		if name == "" {
			return fmt.Errorf("udpserver name must not be empty")
		}
		c.name = name
		return nil
	}
}

// WithListenAddr configures the UDP address to listen on (e.g. "0.0.0.0:9000"
// or "127.0.0.1:0").
func WithListenAddr(addr string) Option {
	return func(c *config) error {
		if addr == "" {
			return fmt.Errorf("listen address must not be empty")
		}
		c.listenAddr = addr
		return nil
	}
}

// WithReadBufferSize sets the per-read datagram buffer size in bytes.
func WithReadBufferSize(n int) Option {
	return func(c *config) error {
		if n <= 0 {
			return fmt.Errorf("read buffer size must be positive, got %d", n)
		}
		c.readBuf = n
		return nil
	}
}

// WithWorkers sets the number of concurrent UDP reader worker goroutines.
// On Unix systems with WithListenAddr and workers > 1, each worker binds its
// own SO_REUSEPORT socket to the same address so the kernel hashes flows across
// workers for multi-core run-to-completion scaling. Defaults to 1.
func WithWorkers(n int) Option {
	return func(c *config) error {
		if n <= 0 {
			return fmt.Errorf("workers must be positive, got %d", n)
		}
		c.workers = n
		return nil
	}
}

// WithClientTimeout sets how long an accepted client remains tracked before
// expiring and re-triggering client_accept hooks on subsequent datagrams.
// Defaults to 60s.
func WithClientTimeout(d time.Duration) Option {
	return func(c *config) error {
		if d <= 0 {
			return fmt.Errorf("client timeout must be positive, got %v", d)
		}
		c.clientTimeout = d
		return nil
	}
}

// WithMaxClients caps the number of tracked client sessions when client_accept
// hooks are registered. Defaults to 65536. Pass 0 to disable the limit.
func WithMaxClients(n int) Option {
	return func(c *config) error {
		if n < 0 {
			return fmt.Errorf("max clients must be non-negative, got %d", n)
		}
		c.maxClients = n
		return nil
	}
}

// WithHook registers a generic hook.Hook for the named event on the server.
// Supported events: EventClientAccept ("client_accept").
func WithHook(event string, h hook.Hook) Option {
	return func(c *config) error {
		if event == "" {
			return fmt.Errorf("udpserver hook event must not be empty")
		}
		if h == nil {
			return fmt.Errorf("udpserver hook for event %q must not be nil", event)
		}
		c.hooks = append(c.hooks, hook.Registration{Event: event, Hook: h})
		return nil
	}
}

// WithLogger sets the structured logger for the Server.
func WithLogger(logger *slog.Logger) Option {
	return func(c *config) error {
		if logger != nil {
			c.logger = logger
		}
		return nil
	}
}

type clientSession struct {
	lastActive time.Time
	meta       map[string]any
}

type acceptCall struct {
	done    chan struct{}
	allowed bool
	meta    map[string]any
	err     error
}

// Server is a UDP Input I/O module that reads datagrams and emits darkoob
// Packets. It also exposes ReplyOutput for sending reverse-chain packets back
// to clients from the same bound UDP socket(s).
type Server struct {
	name          string
	conns         []*net.UDPConn
	localAddr     netip.AddrPort
	readBuf       int
	workers       int
	clientTimeout time.Duration
	maxClients    int
	hooks         *hook.Runner
	logger        *slog.Logger
	closeOnce     sync.Once
	replyIdx      atomic.Uint64

	clientsMu sync.Mutex
	clients   map[netip.AddrPort]*clientSession
	accepting map[netip.AddrPort]*acceptCall
}

var (
	_ module.Input       = (*Server)(nil)
	_ module.OutputPorts = (*Server)(nil)
	_ io.Closer          = (*Server)(nil)
)

// New binds a UDP listener and returns a ready-to-run Server.
func New(opts ...Option) (*Server, error) {
	cfg := config{
		name:          "udp-server",
		readBuf:       defaultReadBufferSize,
		workers:       1,
		clientTimeout: defaultClientTimeout,
		maxClients:    defaultMaxClients,
		logger:        slog.Default(),
	}
	for _, opt := range opts {
		if opt == nil {
			return nil, fmt.Errorf("udpserver option must not be nil")
		}
		if err := opt(&cfg); err != nil {
			return nil, err
		}
	}

	runner, err := hook.NewRunnerWith([]hook.EventSpec{ClientAcceptSpec}, cfg.hooks)
	if err != nil {
		return nil, fmt.Errorf("udpserver %q: %w", cfg.name, err)
	}

	if cfg.listenAddr == "" {
		return nil, fmt.Errorf("udpserver requires WithListenAddr")
	}
	conns, err := listenUDPConns(cfg.listenAddr, cfg.workers)
	if err != nil {
		return nil, err
	}

	localAP := netutil.NormalizeAddrPort(conns[0].LocalAddr().(*net.UDPAddr).AddrPort())

	return &Server{
		name:          cfg.name,
		conns:         conns,
		localAddr:     localAP,
		readBuf:       cfg.readBuf,
		workers:       cfg.workers,
		clientTimeout: cfg.clientTimeout,
		maxClients:    cfg.maxClients,
		hooks:         runner,
		logger:        cfg.logger,
		clients:       make(map[netip.AddrPort]*clientSession),
		accepting:     make(map[netip.AddrPort]*acceptCall),
	}, nil
}

// Name returns the module name.
func (s *Server) Name() string {
	return s.name
}

// Addr returns the local UDP address the server is bound to.
func (s *Server) Addr() netip.AddrPort {
	return s.localAddr
}

// Run reads UDP datagrams until ctx is canceled or the socket is closed.
func (s *Server) Run(ctx context.Context, emit module.EmitFunc) error {
	if emit == nil {
		return fmt.Errorf("udpserver %q: emit function must not be nil", s.name)
	}

	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()

	// Clear any prior read deadline so Run can be restarted cleanly after a
	// previous context cancellation without spinning on timeout errors.
	for _, c := range s.conns {
		_ = c.SetReadDeadline(time.Time{})
	}

	// Wake ReadFromUDPAddrPort immediately upon ctx cancellation without
	// closing sockets yet so ReplyOutput can still flush in-flight packets.
	stopWake := context.AfterFunc(runCtx, func() {
		now := time.Now()
		for _, c := range s.conns {
			_ = c.SetReadDeadline(now)
		}
	})
	defer stopWake()

	hasAcceptHooks := s.hooks.Has(EventClientAccept)
	if hasAcceptHooks {
		reaperCtx, cancelReaper := context.WithCancel(runCtx)
		var reaperWG sync.WaitGroup
		reaperWG.Go(func() {
			s.reapLoop(reaperCtx)
		})
		defer func() {
			cancelReaper()
			reaperWG.Wait()
		}()
	}

	if s.workers <= 1 {
		return s.readLoop(runCtx, s.conns[0], emit, hasAcceptHooks)
	}

	var (
		wg       sync.WaitGroup
		errOnce  sync.Once
		firstErr error
	)
	for i := range s.workers {
		conn := s.conns[i%len(s.conns)]
		wg.Go(func() {
			if err := s.readLoop(runCtx, conn, emit, hasAcceptHooks); err != nil {
				errOnce.Do(func() {
					firstErr = err
					cancelRun()
				})
			}
		})
	}
	wg.Wait()
	return firstErr
}

func (s *Server) readLoop(ctx context.Context, conn *net.UDPConn, emit module.EmitFunc, hasAcceptHooks bool) error {
	buf := make([]byte, s.readBuf)
	for {
		if ctx.Err() != nil {
			return nil
		}

		n, clientAddr, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				continue
			}
			if errors.Is(err, syscall.EMSGSIZE) || errors.Is(err, syscall.ECONNRESET) {
				s.logger.Debug("udpserver transient read error", "module", s.name, "err", err)
				continue
			}
			return fmt.Errorf("udpserver %q read: %w", s.name, err)
		}

		src := netutil.NormalizeAddrPort(clientAddr)
		payload := make([]byte, n)
		copy(payload, buf[:n])

		var clientMeta map[string]any
		if hasAcceptHooks {
			allowed, meta, hookErr := s.acceptClient(ctx, src, payload)
			if hookErr != nil {
				if ctx.Err() != nil {
					return nil
				}
				s.logger.Error("udpserver hook error",
					"module", s.name,
					"event", EventClientAccept,
					"client", src.String(),
					"err", hookErr,
				)
				continue
			}
			if !allowed {
				s.logger.Debug("udpserver client rejected by hook",
					"module", s.name,
					"event", EventClientAccept,
					"client", src.String(),
				)
				continue
			}
			clientMeta = meta
		}

		pkt := &packet.Packet{
			Src:     src,
			Dst:     s.localAddr,
			Proto:   proto.UDP,
			Payload: payload,
			Size:    uint32(n),
			Meta:    clone.Map(clientMeta),
		}

		if err := emit(ctx, pkt); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			s.logger.Error("udpserver emit error", "module", s.name, "err", err)
		}
	}
}

func (s *Server) evictExpiredClientsLocked(now time.Time) {
	for addr, sess := range s.clients {
		if now.Sub(sess.lastActive) > s.clientTimeout {
			delete(s.clients, addr)
		}
	}
}

func (s *Server) acceptClient(ctx context.Context, src netip.AddrPort, payload []byte) (bool, map[string]any, error) {
	now := time.Now()
	s.clientsMu.Lock()
	if sess, ok := s.clients[src]; ok {
		if now.Sub(sess.lastActive) <= s.clientTimeout {
			sess.lastActive = now
			meta := sess.meta
			s.clientsMu.Unlock()
			return true, meta, nil
		}
		delete(s.clients, src)
	}
	if inflight, ok := s.accepting[src]; ok {
		s.clientsMu.Unlock()
		select {
		case <-inflight.done:
			return inflight.allowed, inflight.meta, inflight.err
		case <-ctx.Done():
			return false, nil, ctx.Err()
		}
	}
	if s.maxClients > 0 && len(s.clients) >= s.maxClients {
		s.evictExpiredClientsLocked(now)
		if len(s.clients) >= s.maxClients {
			s.clientsMu.Unlock()
			return false, nil, fmt.Errorf("udpserver %q: max tracked clients limit (%d) reached", s.name, s.maxClients)
		}
	}
	call := &acceptCall{done: make(chan struct{})}
	s.accepting[src] = call
	s.clientsMu.Unlock()

	allowed, meta, err := s.runClientAcceptHooks(ctx, src, payload)
	if err == nil && allowed {
		acceptedAt := time.Now()
		s.clientsMu.Lock()
		if _, exists := s.clients[src]; !exists && s.maxClients > 0 && len(s.clients) >= s.maxClients {
			s.evictExpiredClientsLocked(acceptedAt)
			if len(s.clients) >= s.maxClients {
				delete(s.accepting, src)
				call.err = fmt.Errorf("udpserver %q: max tracked clients limit (%d) reached", s.name, s.maxClients)
				close(call.done)
				s.clientsMu.Unlock()
				return false, nil, call.err
			}
		}
		s.clients[src] = &clientSession{
			lastActive: acceptedAt,
			meta:       meta,
		}
		delete(s.accepting, src)
		call.allowed = true
		call.meta = meta
		close(call.done)
		s.clientsMu.Unlock()
		return true, meta, nil
	}

	s.clientsMu.Lock()
	delete(s.accepting, src)
	call.allowed = allowed
	call.meta = meta
	call.err = err
	close(call.done)
	s.clientsMu.Unlock()
	return allowed, meta, err
}

func (s *Server) runClientAcceptHooks(ctx context.Context, src netip.AddrPort, payload []byte) (bool, map[string]any, error) {
	ev, err := s.hooks.NewEvent(EventClientAccept, s.name)
	if err != nil {
		return false, nil, err
	}
	ev.WithField("client_addr", src.String()).
		WithField("client_ip", src.Addr().String()).
		WithField("client_port", int(src.Port())).
		WithField("local_addr", s.localAddr.String()).
		WithField("local_ip", s.localAddr.Addr().String()).
		WithField("local_port", int(s.localAddr.Port())).
		WithField("proto", proto.UDP.String()).
		WithField("payload", payload).
		WithField("size", len(payload))

	act, err := s.hooks.Run(ctx, ev)
	if err != nil {
		return false, nil, err
	}
	if act == hook.Deny {
		return false, nil, nil
	}
	return true, ev.Meta(), nil
}

func (s *Server) reapLoop(ctx context.Context) {
	interval := s.clientTimeout / 2
	if interval < 50*time.Millisecond {
		interval = 50 * time.Millisecond
	}
	if interval > 30*time.Second {
		interval = 30 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			s.clientsMu.Lock()
			for addr, sess := range s.clients {
				if now.Sub(sess.lastActive) > s.clientTimeout {
					delete(s.clients, addr)
				}
			}
			s.clientsMu.Unlock()
		}
	}
}

// ReplyOutput returns a module.Output backed by the server's UDP socket. It
// writes each packet's Payload to pkt.Dst, enabling bidirectional UDP proxies
// via a reverse Chain.
func (s *Server) ReplyOutput() module.Output {
	return &replyOutput{server: s}
}

// OutputPort resolves a named secondary Output endpoint on the server.
// Supported ports: "reply".
func (s *Server) OutputPort(name string) (module.Output, error) {
	switch name {
	case "reply":
		return s.ReplyOutput(), nil
	default:
		return nil, fmt.Errorf("udpserver %q: unknown output port %q (supported: reply)", s.name, name)
	}
}

// Close closes the underlying UDP socket(s) and any closable registered hooks.
// Safe to call multiple times.
func (s *Server) Close() error {
	var err error
	s.closeOnce.Do(func() {
		for _, c := range s.conns {
			if closeErr := c.Close(); closeErr != nil && err == nil {
				err = closeErr
			}
		}
		if hookErr := s.hooks.Close(); hookErr != nil && err == nil {
			err = hookErr
		}
	})
	return err
}

type replyOutput struct {
	server *Server
}

func (r *replyOutput) Name() string {
	return r.server.name + "-reply"
}

func (r *replyOutput) Write(ctx context.Context, pkt *packet.Packet) error {
	if pkt == nil {
		return fmt.Errorf("udpserver %q reply: nil packet", r.server.name)
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	if !pkt.Dst.IsValid() {
		return fmt.Errorf("udpserver %q reply: invalid destination address", r.server.name)
	}
	conn := r.server.conns[0]
	if len(r.server.conns) > 1 {
		idx := r.server.replyIdx.Add(1) % uint64(len(r.server.conns))
		conn = r.server.conns[idx]
	}
	_, err := conn.WriteToUDPAddrPort(pkt.Payload, netutil.NormalizeAddrPort(pkt.Dst))
	return err
}
