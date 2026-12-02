// Package udpserver provides a UDP listener Input I/O module for darkoob, plus
// an optional ReplyOutput sharing the listener socket for bidirectional flows.
package udpserver

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/mazdakn/darkoob/module"
	"github.com/mazdakn/darkoob/net/packet"
	"github.com/mazdakn/darkoob/net/proto"
)

const defaultReadBufferSize = 64 * 1024

// Option configures a Server.
type Option func(*config) error

type config struct {
	name       string
	listenAddr string
	conn       *net.UDPConn
	readBuf    int
	logger     *slog.Logger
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

// WithConn attaches an already-bound *net.UDPConn instead of binding a new one.
func WithConn(conn *net.UDPConn) Option {
	return func(c *config) error {
		if conn == nil {
			return fmt.Errorf("udp conn must not be nil")
		}
		c.conn = conn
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

// WithLogger sets the structured logger for the Server.
func WithLogger(logger *slog.Logger) Option {
	return func(c *config) error {
		if logger != nil {
			c.logger = logger
		}
		return nil
	}
}

// Server is a UDP Input I/O module that reads datagrams and emits darkoob
// Packets. It also exposes ReplyOutput for sending reverse-chain packets back
// to clients from the same bound UDP socket.
type Server struct {
	name      string
	conn      *net.UDPConn
	localAddr netip.AddrPort
	readBuf   int
	logger    *slog.Logger
	closeOnce sync.Once
}

var (
	_ module.Input       = (*Server)(nil)
	_ module.OutputPorts = (*Server)(nil)
)

// New binds a UDP listener (or adopts the conn supplied by WithConn) and
// returns a ready-to-run Server.
func New(opts ...Option) (*Server, error) {
	cfg := config{
		name:    "udp-server",
		readBuf: defaultReadBufferSize,
		logger:  slog.Default(),
	}
	for _, opt := range opts {
		if opt == nil {
			return nil, fmt.Errorf("udpserver option must not be nil")
		}
		if err := opt(&cfg); err != nil {
			return nil, err
		}
	}

	conn := cfg.conn
	if conn == nil {
		if cfg.listenAddr == "" {
			return nil, fmt.Errorf("udpserver requires WithListenAddr or WithConn")
		}
		udpAddr, err := net.ResolveUDPAddr("udp", cfg.listenAddr)
		if err != nil {
			return nil, fmt.Errorf("resolve listen addr %q: %w", cfg.listenAddr, err)
		}
		conn, err = net.ListenUDP("udp", udpAddr)
		if err != nil {
			return nil, fmt.Errorf("listen udp %q: %w", cfg.listenAddr, err)
		}
	}

	localAP := normalizeAddrPort(conn.LocalAddr().(*net.UDPAddr).AddrPort())

	return &Server{
		name:      cfg.name,
		conn:      conn,
		localAddr: localAP,
		readBuf:   cfg.readBuf,
		logger:    cfg.logger,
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

	// Wake ReadFromUDPAddrPort immediately upon ctx cancellation without
	// closing the socket yet so ReplyOutput can still flush in-flight packets.
	stopWake := context.AfterFunc(ctx, func() {
		_ = s.conn.SetReadDeadline(time.Now())
	})
	defer stopWake()

	buf := make([]byte, s.readBuf)
	for {
		if ctx.Err() != nil {
			return nil
		}

		n, clientAddr, err := s.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				continue
			}
			return fmt.Errorf("udpserver %q read: %w", s.name, err)
		}

		payload := make([]byte, n)
		copy(payload, buf[:n])

		pkt := &packet.Packet{
			Src:     normalizeAddrPort(clientAddr),
			Dst:     s.localAddr,
			Proto:   proto.UDP,
			Payload: payload,
			Size:    uint32(n),
		}

		if err := emit(ctx, pkt); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			s.logger.Error("udpserver emit error", "module", s.name, "err", err)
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

// Close closes the underlying UDP socket. Safe to call multiple times.
func (s *Server) Close() error {
	var err error
	s.closeOnce.Do(func() {
		err = s.conn.Close()
	})
	return err
}

type replyOutput struct {
	server *Server
}

func (r *replyOutput) Name() string {
	return r.server.name + "-reply"
}

func (r *replyOutput) Write(_ context.Context, pkt *packet.Packet) error {
	if pkt == nil {
		return fmt.Errorf("udpserver %q reply: nil packet", r.server.name)
	}
	if !pkt.Dst.IsValid() {
		return fmt.Errorf("udpserver %q reply: invalid destination address", r.server.name)
	}
	_, err := r.server.conn.WriteToUDPAddrPort(pkt.Payload, normalizeAddrPort(pkt.Dst))
	return err
}

func normalizeAddrPort(ap netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}
