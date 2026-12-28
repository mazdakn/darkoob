// Package udp provides UDP I/O modules for darkoob:
//
//   - Server (engine.Input): listens for UDP datagrams, emits darkoob Packets,
//     and exposes ReplyOutput() sharing the listener socket(s) for
//     reverse-chain traffic.
//   - Client (engine.Output): sends packets over UDP in either stateless
//     one-way mode or session-aware bidirectional mode with ReplyInput()
//     emitting upstream responses.
package udp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"hash/maphash"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"

	"github.com/mazdakn/darkoob/engine"
	"github.com/mazdakn/darkoob/internal/netutil"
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
	if err := netutil.ValidateOptionalRange("", "read buffer size", c.ReadBufferSize, 1, netutil.MaxReadBufferSize); err != nil {
		return err
	}
	if err := netutil.ValidateOptionalRange("", "workers", c.Workers, 1, netutil.MaxWorkers); err != nil {
		return err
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
	hashSeed  maphash.Seed
}

var (
	_ engine.Input          = (*Server)(nil)
	_ engine.StatusReporter = (*Server)(nil)
	_ io.Closer             = (*Server)(nil)
	_ netutil.ReplyWriter   = (*Server)(nil)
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

	var (
		conns []*net.UDPConn
		err   error
	)
	if cfg.Workers <= 1 {
		conns, err = listenSingleUDP(cfg.ListenAddr)
	} else {
		conns, err = listenUDPConns(cfg.ListenAddr, cfg.Workers)
	}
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
		hashSeed:  maphash.MakeSeed(),
	}, nil
}

func listenSingleUDP(listenAddr string) ([]*net.UDPConn, error) {
	udpAddr, err := net.ResolveUDPAddr("udp", listenAddr)
	if err != nil {
		return nil, fmt.Errorf("resolve listen addr %q: %w", listenAddr, err)
	}
	conn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return nil, fmt.Errorf("listen udp %q: %w", listenAddr, err)
	}
	return []*net.UDPConn{conn}, nil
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
func (s *Server) Run(ctx context.Context, emit engine.EmitFunc) error {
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

func (s *Server) readLoop(ctx context.Context, conn *net.UDPConn, emit engine.EmitFunc) error {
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
			if netutil.IsReadTimeout(err) {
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

		pkt := &packet.Packet{
			Src:     src,
			Dst:     s.localAddr,
			Proto:   proto.UDP,
			Payload: bytes.Clone(buf[:n]),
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

// ReplyOutput returns a engine.Output backed by the server's UDP socket. It
// writes each packet's Payload to pkt.Dst, enabling bidirectional UDP proxies
// via a reverse Chain.
func (s *Server) ReplyOutput() engine.Output {
	return netutil.ReplyOutput[*Server]{Parent: s}
}

func closeUDPConns(conns []*net.UDPConn) error {
	var firstErr error
	for _, c := range conns {
		if err := c.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// Close closes the underlying UDP socket(s). Safe to call multiple times.
func (s *Server) Close() error {
	var err error
	s.closeOnce.Do(func() {
		err = closeUDPConns(s.conns)
	})
	return err
}

func pickUDPConn(conns []*net.UDPConn, seed maphash.Seed, pkt *packet.Packet, key netip.AddrPort) *net.UDPConn {
	if len(conns) <= 1 {
		return conns[0]
	}
	if pkt.Flow != nil {
		return conns[uint64(pkt.Flow.ID())%uint64(len(conns))]
	}
	if key.IsValid() {
		return conns[maphash.Comparable(seed, key)%uint64(len(conns))]
	}
	return conns[0]
}

// WriteReply sends pkt.Payload to pkt.Dst using the server's bound UDP socket.
func (s *Server) WriteReply(ctx context.Context, pkt *packet.Packet) error {
	dst, err := netutil.PrepareReplyDst("udp server", s.name, ctx, pkt)
	if err != nil {
		return err
	}
	conn := pickUDPConn(s.conns, s.hashSeed, pkt, dst)
	_, err = conn.WriteToUDPAddrPort(pkt.Payload, dst)
	return err
}
