// Package tcp provides TCP I/O modules for darkoob:
//
//   - Server (engine.Input): accepts TCP connections, emits stream chunks as
//     darkoob Packets, and exposes ReplyOutput() to write reverse-chain packets
//     back over each client's established connection.
//   - Client (engine.Output): sends payloads over TCP in either one-way mode or
//     session-aware bidirectional mode with ReplyInput() emitting upstream
//     stream chunks.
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
	"time"

	"github.com/mazdakn/darkoob/engine"
	"github.com/mazdakn/darkoob/internal/netutil"
	"github.com/mazdakn/darkoob/internal/session"
	"github.com/mazdakn/darkoob/net/packet"
	"github.com/mazdakn/darkoob/net/proto"
)

const (
	defaultReadBufferSize = 32 * 1024
	defaultIdleTimeout    = 60 * time.Second

	// DefaultMaxConnections is the default concurrent connection cap applied by
	// Starlark io.tcp_server configurations when max_connections is omitted.
	DefaultMaxConnections = 1024
	// DefaultMaxSessions is the default concurrent session cap applied by
	// Starlark io.tcp_client configurations when max_sessions is omitted.
	DefaultMaxSessions = session.DefaultMaxSessions
)

// ServerConfig configures a TCP Server. Zero values apply safe defaults
// (MaxConnections: 0 means unlimited).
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
	if c.MaxConnections < 0 {
		return fmt.Errorf("max connections must be non-negative, got %d", c.MaxConnections)
	}
	if c.IdleTimeout < 0 {
		return fmt.Errorf("idle timeout must be positive, got %v", c.IdleTimeout)
	}
	return nil
}

// Server is a TCP Input I/O module that accepts connections, reads stream
// chunks, and emits darkoob Packets. It exposes ReplyOutput() for writing
// reverse-chain packets back to connected clients.
type Server struct {
	name        string
	ln          *net.TCPListener
	localAddr   netip.AddrPort
	readBuf     int
	maxConns    int
	idleTimeout time.Duration
	logger      *slog.Logger

	conns   *session.Table[*tcpConn]
	onceCls sync.Once
}

var (
	_ engine.Input          = (*Server)(nil)
	_ engine.StatusReporter = (*Server)(nil)
	_ io.Closer             = (*Server)(nil)
	_ netutil.ReplyWriter   = (*Server)(nil)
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
		maxConns:    cfg.MaxConnections,
		idleTimeout: cfg.IdleTimeout,
		logger:      cfg.Logger,
		conns: session.New[*tcpConn](session.Options{
			Label:          "tcp server",
			Name:           cfg.Name,
			Timeout:        cfg.IdleTimeout,
			MaxSessions:    cfg.MaxConnections,
			DisableReplies: true,
			Logger:         cfg.Logger,
		}),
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
func (s *Server) Run(ctx context.Context, emit engine.EmitFunc) error {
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

	var connWG sync.WaitGroup
	defer func() {
		cancelRun()
		s.conns.CloseAll()
		connWG.Wait()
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
		sess, err := s.conns.Add(remoteAP, s.localAddr, &tcpConn{conn: conn}, closeTCPConn)
		if err != nil {
			_ = conn.Close()
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			s.logger.Warn("tcp server max connections reached; rejecting client",
				"module", s.name, "client", remoteAP, "max_connections", s.maxConns)
			continue
		}

		connWG.Go(func() {
			s.readConnLoop(runCtx, sess, emit)
		})
	}
}

func readTCPStream(
	sess *session.Session[*tcpConn],
	bufSize int,
	timeout time.Duration,
	src, dst netip.AddrPort,
	onChunk func(*packet.Packet) bool,
	onErr func(error),
) (eof bool) {
	buf := make([]byte, bufSize)
	for {
		_ = sess.Value.conn.SetReadDeadline(time.Now().Add(timeout))
		n, err := sess.Value.conn.Read(buf)
		if n > 0 {
			sess.Touch()
			pkt := &packet.Packet{
				Src:     src,
				Dst:     dst,
				Proto:   proto.TCP,
				Payload: bytes.Clone(buf[:n]),
				Size:    uint32(n),
			}
			if !onChunk(pkt) {
				return false
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return true
			}
			if errors.Is(err, net.ErrClosed) {
				return false
			}
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				if sess.IdleFor() < timeout {
					continue
				}
				return false
			}
			if onErr != nil {
				onErr(err)
			}
			return false
		}
	}
}

func (s *Server) readConnLoop(ctx context.Context, sess *session.Session[*tcpConn], emit engine.EmitFunc) {
	if ctx.Err() != nil {
		s.conns.Remove(sess)
		return
	}
	eof := readTCPStream(
		sess,
		s.readBuf,
		s.idleTimeout,
		sess.Key,
		s.localAddr,
		func(pkt *packet.Packet) bool {
			if ctx.Err() != nil {
				return false
			}
			if emitErr := emit(ctx, pkt); emitErr != nil && ctx.Err() == nil {
				s.logger.Error("tcp server emit error", "module", s.name, "client", sess.Key, "err", emitErr)
			}
			return ctx.Err() == nil
		},
		nil,
	)
	if !eof {
		// On io.EOF (client half-close), keep the connection open for
		// reverse-chain replies until idle timeout or close.
		s.conns.Remove(sess)
	}
}

// ReplyOutput returns a engine.Output that writes each packet's Payload back
// over the connected client's TCP socket identified by pkt.Dst.
func (s *Server) ReplyOutput() engine.Output {
	return netutil.ReplyOutput[*Server]{Parent: s}
}

// Close closes the TCP listener and all active client connections. Safe to
// call multiple times.
func (s *Server) Close() error {
	var closeErr error
	s.onceCls.Do(func() {
		closeErr = s.ln.Close()
		_ = s.conns.Close()
	})
	return closeErr
}

// WriteReply writes pkt.Payload back over the connected client's TCP socket
// identified by pkt.Dst.
func (s *Server) WriteReply(ctx context.Context, pkt *packet.Packet) error {
	if pkt == nil {
		return fmt.Errorf("tcp server %q reply: nil packet", s.name)
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	if !pkt.Dst.IsValid() {
		return fmt.Errorf("tcp server %q reply: invalid destination address", s.name)
	}

	dst := netutil.NormalizeAddrPort(pkt.Dst)
	sess, ok := s.conns.Get(dst)
	if !ok {
		return fmt.Errorf("tcp server %q reply: no active connection for %s", s.name, dst)
	}

	if len(pkt.Payload) == 0 {
		return nil
	}

	if err := sess.Value.write(pkt.Payload, s.idleTimeout); err != nil {
		s.conns.Remove(sess)
		return fmt.Errorf("tcp server %q reply write to %s: %w", s.name, dst, err)
	}
	sess.Touch()
	return nil
}
