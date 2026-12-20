// Package udp provides UDP I/O modules for darkoob:
//
//   - Server (module.Input): listens for UDP datagrams, emits darkoob Packets,
//     and exposes ReplyOutput() / OutputPort("reply") sharing the listener
//     socket(s) for reverse-chain traffic.
//   - Client (module.Output): sends packets over UDP in either stateless
//     one-way mode or session-aware bidirectional mode with ReplyInput() /
//     InputPort("reply") emitting upstream responses.
package udp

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

// ServerConfig configures a UDP Server. Zero values apply safe defaults.
type ServerConfig struct {
	Name           string
	ListenAddr     string
	ReadBufferSize int
	Workers        int
	Logger         *slog.Logger
}

// Validate checks c for invalid field values without opening sockets.
func (c ServerConfig) Validate() error {
	if c.ListenAddr == "" {
		return fmt.Errorf("udp server requires ListenAddr")
	}
	if err := netutil.ValidateHostPort(c.ListenAddr, true, true); err != nil {
		return fmt.Errorf("udp server listen: %w", err)
	}
	if c.ReadBufferSize < 0 {
		return fmt.Errorf("read buffer size must be positive, got %d", c.ReadBufferSize)
	}
	if c.Workers < 0 {
		return fmt.Errorf("workers must be positive, got %d", c.Workers)
	}
	return nil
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
	_ module.Input          = (*Server)(nil)
	_ module.OutputPorts    = (*Server)(nil)
	_ module.StatusReporter = (*Server)(nil)
	_ io.Closer             = (*Server)(nil)
	_ module.Output         = replyOutput{}
	_ io.Closer             = replyOutput{}
)

// NewServer binds a UDP listener and returns a ready-to-run Server.
func NewServer(cfg ServerConfig) (*Server, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if cfg.Name == "" {
		cfg.Name = "udp-server"
	}
	if cfg.ReadBufferSize == 0 {
		cfg.ReadBufferSize = defaultReadBufferSize
	}
	if cfg.Workers == 0 {
		cfg.Workers = 1
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}

	conns, err := listenUDPConns(cfg.ListenAddr, cfg.Workers)
	if err != nil {
		return nil, err
	}

	localAP := netutil.NormalizeAddrPort(conns[0].LocalAddr().(*net.UDPAddr).AddrPort())

	return &Server{
		name:      cfg.Name,
		conns:     conns,
		localAddr: localAP,
		readBuf:   cfg.ReadBufferSize,
		workers:   cfg.Workers,
		logger:    cfg.Logger,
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
		return fmt.Errorf("udp server %q: emit function must not be nil", s.name)
	}

	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()

	// Clear any prior read deadline and wake ReadFromUDPAddrPort immediately
	// upon cancellation without closing sockets yet so ReplyOutput can flush.
	stopWake := netutil.WakeOnCancel(runCtx,
		func() {
			for _, c := range s.conns {
				_ = c.SetReadDeadline(time.Time{})
			}
		},
		func() {
			now := time.Now()
			for _, c := range s.conns {
				_ = c.SetReadDeadline(now)
			}
		},
	)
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
				_ = conn.SetReadDeadline(time.Time{})
				continue
			}
			if errors.Is(err, syscall.EMSGSIZE) || errors.Is(err, syscall.ECONNRESET) {
				s.logger.Debug("udp server transient read error", "module", s.name, "err", err)
				continue
			}
			return fmt.Errorf("udp server %q read: %w", s.name, err)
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
			s.logger.Error("udp server emit error", "module", s.name, "err", err)
		}
	}
}

// ReplyOutput returns a module.Output backed by the server's UDP socket. It
// writes each packet's Payload to pkt.Dst, enabling bidirectional UDP proxies
// via a reverse Chain.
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
		return nil, fmt.Errorf("udp server %q: unknown output port %q (supported: reply)", s.name, name)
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

func (r replyOutput) Name() string {
	return r.server.name + "-reply"
}

func (r replyOutput) Close() error {
	return r.server.Close()
}

func (r replyOutput) Write(ctx context.Context, pkt *packet.Packet) error {
	if pkt == nil {
		return fmt.Errorf("udp server %q reply: nil packet", r.server.name)
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	if !pkt.Dst.IsValid() {
		return fmt.Errorf("udp server %q reply: invalid destination address", r.server.name)
	}
	conn := r.server.conns[0]
	if len(r.server.conns) > 1 {
		idx := r.server.replyIdx.Add(1) % uint64(len(r.server.conns))
		conn = r.server.conns[idx]
	}
	_, err := conn.WriteToUDPAddrPort(pkt.Payload, netutil.NormalizeAddrPort(pkt.Dst))
	return err
}
