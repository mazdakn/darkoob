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

	"github.com/mazdakn/darkoob/internal/netutil"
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
	readBuf    int
	workers    int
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
// to clients from the same bound UDP socket(s).
type Server struct {
	name      string
	conns     []*net.UDPConn
	localAddr netip.AddrPort
	readBuf   int
	workers   int
	logger    *slog.Logger
	closeOnce sync.Once
	replyIdx  atomic.Uint64
}

var (
	_ module.Input       = (*Server)(nil)
	_ module.OutputPorts = (*Server)(nil)
	_ io.Closer          = (*Server)(nil)
)

// New binds a UDP listener and returns a ready-to-run Server.
func New(opts ...Option) (*Server, error) {
	cfg := config{
		name:    "udp-server",
		readBuf: defaultReadBufferSize,
		workers: 1,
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

	if cfg.listenAddr == "" {
		return nil, fmt.Errorf("udpserver requires WithListenAddr")
	}
	conns, err := listenUDPConns(cfg.listenAddr, cfg.workers)
	if err != nil {
		return nil, err
	}

	localAP := netutil.NormalizeAddrPort(conns[0].LocalAddr().(*net.UDPAddr).AddrPort())

	return &Server{
		name:      cfg.name,
		conns:     conns,
		localAddr: localAP,
		readBuf:   cfg.readBuf,
		workers:   cfg.workers,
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

// Status returns the server's startup log message and attributes.
func (s *Server) Status() (string, []slog.Attr) {
	return "udp listener active", []slog.Attr{
		slog.String("listen", s.localAddr.String()),
	}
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

	if s.workers <= 1 {
		return s.readLoop(runCtx, s.conns[0], emit)
	}

	var (
		wg       sync.WaitGroup
		errOnce  sync.Once
		firstErr error
	)
	for i := range s.workers {
		conn := s.conns[i%len(s.conns)]
		wg.Go(func() {
			if err := s.readLoop(runCtx, conn, emit); err != nil {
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

func (s *Server) readLoop(ctx context.Context, conn *net.UDPConn, emit module.EmitFunc) error {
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

		pkt := &packet.Packet{
			Src:     src,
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

// Close closes the underlying UDP socket(s). Safe to call multiple times.
func (s *Server) Close() error {
	var err error
	s.closeOnce.Do(func() {
		for _, c := range s.conns {
			if closeErr := c.Close(); closeErr != nil && err == nil {
				err = closeErr
			}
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
