// Package tcp provides TCP I/O modules for darkoob:
//
//   - Server (module.Input): accepts TCP connections, emits stream chunks as
//     darkoob Packets, and exposes ReplyOutput() / OutputPort("reply") to write
//     reverse-chain packets back over each client's established connection.
//   - Client (module.Output): sends payloads over TCP in either one-way mode or
//     session-aware bidirectional mode with ReplyInput() / InputPort("reply")
//     emitting upstream stream chunks.
package tcp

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

	"github.com/mazdakn/darkoob/internal/netutil"
	"github.com/mazdakn/darkoob/module"
	"github.com/mazdakn/darkoob/net/packet"
	"github.com/mazdakn/darkoob/net/proto"
)

const (
	defaultReadBufferSize = 32 * 1024
	defaultMaxConnections = 1024
	defaultIdleTimeout    = 60 * time.Second
)

// UnlimitedConnections disables the concurrent connection cap in
// ServerConfig.MaxConnections. Leaving MaxConnections at its zero value applies
// the safe default cap (1024).
const UnlimitedConnections = -1

// ServerConfig configures a TCP Server. Zero values apply safe defaults.
type ServerConfig struct {
	Name           string
	ListenAddr     string
	ReadBufferSize int
	MaxConnections int
	IdleTimeout    time.Duration
	Logger         *slog.Logger
}

// Validate checks c for invalid field values without opening sockets.
func (c ServerConfig) Validate() error {
	if c.ListenAddr == "" {
		return fmt.Errorf("tcp server requires ListenAddr")
	}
	if err := netutil.ValidateHostPort(c.ListenAddr, true, true); err != nil {
		return fmt.Errorf("tcp server listen: %w", err)
	}
	if c.ReadBufferSize < 0 {
		return fmt.Errorf("read buffer size must be positive, got %d", c.ReadBufferSize)
	}
	if c.MaxConnections < UnlimitedConnections {
		return fmt.Errorf("max connections must be >= %d, got %d", UnlimitedConnections, c.MaxConnections)
	}
	if c.IdleTimeout < 0 {
		return fmt.Errorf("idle timeout must be positive, got %v", c.IdleTimeout)
	}
	return nil
}

type clientConn struct {
	addr       netip.AddrPort
	conn       *net.TCPConn
	writeMu    sync.Mutex
	lastActive atomic.Int64 // monotonic ns since Server.epoch
	readDone   atomic.Bool
	closeOnce  sync.Once
}

func (cc *clientConn) touch(epoch time.Time) {
	cc.lastActive.Store(int64(time.Since(epoch)))
}

func (cc *clientConn) close() {
	cc.closeOnce.Do(func() {
		_ = cc.conn.Close()
	})
}

// Server is a TCP Input I/O module that accepts connections, reads stream
// chunks, and emits darkoob Packets. It exposes ReplyOutput() /
// OutputPort("reply") for writing reverse-chain packets back to connected
// clients.
type Server struct {
	name        string
	ln          *net.TCPListener
	localAddr   netip.AddrPort
	readBuf     int
	maxConns    int
	idleTimeout time.Duration
	logger      *slog.Logger
	epoch       time.Time

	mu      sync.Mutex
	conns   map[netip.AddrPort]*clientConn
	closed  bool
	connWG  sync.WaitGroup
	done    chan struct{}
	onceCls sync.Once
}

var (
	_ module.Input          = (*Server)(nil)
	_ module.OutputPorts    = (*Server)(nil)
	_ module.StatusReporter = (*Server)(nil)
	_ io.Closer             = (*Server)(nil)
	_ module.Output         = replyOutput{}
	_ io.Closer             = replyOutput{}
)

// NewServer binds a TCP listener and returns a ready-to-run Server.
func NewServer(cfg ServerConfig) (*Server, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if cfg.Name == "" {
		cfg.Name = "tcp-server"
	}
	if cfg.ReadBufferSize == 0 {
		cfg.ReadBufferSize = defaultReadBufferSize
	}
	maxConns := cfg.MaxConnections
	switch maxConns {
	case 0:
		maxConns = defaultMaxConnections
	case UnlimitedConnections:
		maxConns = 0
	}
	if cfg.IdleTimeout == 0 {
		cfg.IdleTimeout = defaultIdleTimeout
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}

	tcpAddr, err := net.ResolveTCPAddr("tcp", cfg.ListenAddr)
	if err != nil {
		return nil, fmt.Errorf("resolve listen addr %q: %w", cfg.ListenAddr, err)
	}
	ln, err := net.ListenTCP("tcp", tcpAddr)
	if err != nil {
		return nil, fmt.Errorf("listen tcp %q: %w", cfg.ListenAddr, err)
	}

	localAP := netutil.NormalizeAddrPort(ln.Addr().(*net.TCPAddr).AddrPort())

	return &Server{
		name:        cfg.Name,
		ln:          ln,
		localAddr:   localAP,
		readBuf:     cfg.ReadBufferSize,
		maxConns:    maxConns,
		idleTimeout: cfg.IdleTimeout,
		logger:      cfg.Logger,
		epoch:       time.Now(),
		conns:       make(map[netip.AddrPort]*clientConn),
		done:        make(chan struct{}),
	}, nil
}

// Name returns the module name.
func (s *Server) Name() string { return s.name }

// Addr returns the local TCP address the server is bound to.
func (s *Server) Addr() netip.AddrPort { return s.localAddr }

// Status returns the server's startup log message and attributes.
func (s *Server) Status() (string, []slog.Attr) {
	return "tcp listener active", []slog.Attr{
		slog.String("listen", s.localAddr.String()),
	}
}

// Run accepts TCP connections and emits read chunks as darkoob Packets until
// ctx is canceled or the listener is closed.
func (s *Server) Run(ctx context.Context, emit module.EmitFunc) error {
	if emit == nil {
		return fmt.Errorf("tcp server %q: emit function must not be nil", s.name)
	}

	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()

	stopWake := netutil.WakeOnCancel(runCtx,
		func() { _ = s.ln.SetDeadline(time.Time{}) },
		func() { _ = s.ln.SetDeadline(time.Now()) },
	)
	defer stopWake()

	var reaperWG sync.WaitGroup
	reaperWG.Go(func() {
		s.reapIdleConns(runCtx)
	})
	defer func() {
		cancelRun()
		reaperWG.Wait()
		s.closeAllConns()
		s.connWG.Wait()
	}()

	for {
		if runCtx.Err() != nil {
			return nil
		}

		conn, err := s.ln.AcceptTCP()
		if err != nil {
			if runCtx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				_ = s.ln.SetDeadline(time.Time{})
				continue
			}
			return fmt.Errorf("tcp server %q accept: %w", s.name, err)
		}

		remoteAP := netutil.NormalizeAddrPort(conn.RemoteAddr().(*net.TCPAddr).AddrPort())
		cc := &clientConn{
			addr: remoteAP,
			conn: conn,
		}
		cc.touch(s.epoch)

		if !s.registerConn(cc) {
			cc.close()
			s.logger.Warn("tcp server max connections reached; rejecting client",
				"module", s.name, "client", remoteAP, "max_connections", s.maxConns)
			continue
		}

		s.connWG.Go(func() {
			s.readConnLoop(runCtx, cc, emit)
		})
	}
}

func (s *Server) registerConn(cc *clientConn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	if s.maxConns > 0 && len(s.conns) >= s.maxConns {
		return false
	}
	if prev, exists := s.conns[cc.addr]; exists {
		prev.close()
	}
	s.conns[cc.addr] = cc
	return true
}

func (s *Server) removeConn(cc *clientConn) {
	cc.close()
	s.mu.Lock()
	if cur, ok := s.conns[cc.addr]; ok && cur == cc {
		delete(s.conns, cc.addr)
	}
	s.mu.Unlock()
}

func (s *Server) closeAllConns() {
	s.mu.Lock()
	conns := make([]*clientConn, 0, len(s.conns))
	for k, cc := range s.conns {
		conns = append(conns, cc)
		delete(s.conns, k)
	}
	s.mu.Unlock()
	for _, cc := range conns {
		cc.close()
	}
}

func (s *Server) readConnLoop(ctx context.Context, cc *clientConn, emit module.EmitFunc) {
	buf := make([]byte, s.readBuf)
	for {
		if ctx.Err() != nil {
			s.removeConn(cc)
			return
		}
		_ = cc.conn.SetReadDeadline(time.Now().Add(s.idleTimeout))
		n, err := cc.conn.Read(buf)
		if n > 0 {
			cc.touch(s.epoch)
			pkt := &packet.Packet{
				Src:     cc.addr,
				Dst:     s.localAddr,
				Proto:   proto.TCP,
				Payload: bytes.Clone(buf[:n]),
				Size:    uint32(n),
			}
			if emitErr := emit(ctx, pkt); emitErr != nil && ctx.Err() == nil {
				s.logger.Error("tcp server emit error", "module", s.name, "client", cc.addr, "err", emitErr)
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				// Client half-closed its write side; keep the connection open
				// for reverse-chain replies until idle timeout or close.
				cc.readDone.Store(true)
				return
			}
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				if time.Since(s.epoch)-time.Duration(cc.lastActive.Load()) < s.idleTimeout {
					continue
				}
			}
			s.removeConn(cc)
			return
		}
	}
}

func (s *Server) reapIdleConns(ctx context.Context) {
	interval := max(s.idleTimeout/2, 20*time.Millisecond)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-s.done:
			return
		case <-ticker.C:
			cutoff := int64(time.Since(s.epoch) - s.idleTimeout)
			var expired []*clientConn
			s.mu.Lock()
			for addr, cc := range s.conns {
				if cc.lastActive.Load() < cutoff {
					expired = append(expired, cc)
					delete(s.conns, addr)
				}
			}
			s.mu.Unlock()
			for _, cc := range expired {
				cc.close()
			}
		}
	}
}

// ReplyOutput returns a module.Output that writes each packet's Payload back
// over the connected client's TCP socket identified by pkt.Dst.
func (s *Server) ReplyOutput() module.Output {
	return replyOutput{server: s}
}

// OutputPort resolves a named secondary Output endpoint on the server.
// Supported ports: "reply".
func (s *Server) OutputPort(name string) (module.Output, error) {
	switch name {
	case "reply":
		return s.ReplyOutput(), nil
	default:
		return nil, fmt.Errorf("tcp server %q: unknown output port %q (supported: reply)", s.name, name)
	}
}

// Close closes the TCP listener and all active client connections. Safe to
// call multiple times.
func (s *Server) Close() error {
	var closeErr error
	s.onceCls.Do(func() {
		close(s.done)
		s.mu.Lock()
		s.closed = true
		s.mu.Unlock()
		closeErr = s.ln.Close()
		s.closeAllConns()
		s.connWG.Wait()
	})
	return closeErr
}

type replyOutput struct {
	server *Server
}

func (r replyOutput) Name() string { return r.server.name + "-reply" }

func (r replyOutput) Close() error { return r.server.Close() }

func (r replyOutput) Write(ctx context.Context, pkt *packet.Packet) error {
	if pkt == nil {
		return fmt.Errorf("tcp server %q reply: nil packet", r.server.name)
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	if !pkt.Dst.IsValid() {
		return fmt.Errorf("tcp server %q reply: invalid destination address", r.server.name)
	}

	dst := netutil.NormalizeAddrPort(pkt.Dst)
	r.server.mu.Lock()
	cc, ok := r.server.conns[dst]
	r.server.mu.Unlock()
	if !ok {
		return fmt.Errorf("tcp server %q reply: no active connection for %s", r.server.name, dst)
	}

	if len(pkt.Payload) == 0 {
		return nil
	}

	cc.writeMu.Lock()
	_ = cc.conn.SetWriteDeadline(time.Now().Add(r.server.idleTimeout))
	_, err := cc.conn.Write(pkt.Payload)
	cc.writeMu.Unlock()
	if err != nil {
		r.server.removeConn(cc)
		return fmt.Errorf("tcp server %q reply write to %s: %w", r.server.name, dst, err)
	}
	cc.touch(r.server.epoch)
	return nil
}
