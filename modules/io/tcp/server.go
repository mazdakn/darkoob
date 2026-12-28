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
	"syscall"
	"time"

	"github.com/mazdakn/darkoob/engine"
	"github.com/mazdakn/darkoob/internal/netutil"
	"github.com/mazdakn/darkoob/internal/session"
	"github.com/mazdakn/darkoob/internal/util"
	"github.com/mazdakn/darkoob/net/packet"
	"github.com/mazdakn/darkoob/net/proto"
)

const (
	defaultReadBufferSize      = 32 * 1024
	defaultIdleTimeout         = 60 * time.Second
	defaultReplyQueueSize      = 32
	defaultReplyEnqueueTimeout = 100 * time.Millisecond
	minAcceptBackoff           = 5 * time.Millisecond
	maxAcceptBackoff           = time.Second

	// DefaultMaxConnections is the default concurrent connection cap applied by
	// Starlark io.tcp_server configurations when max_connections is omitted.
	DefaultMaxConnections = 1024
	// DefaultMaxSessions is the default concurrent session cap applied by
	// Starlark io.tcp_client configurations when max_sessions is omitted.
	DefaultMaxSessions = session.DefaultMaxSessions
)

type replyItem struct {
	payload []byte
	eof     bool
}

type serverConn struct {
	*tcpConn
	replyMu sync.Mutex
	replyCh chan replyItem
}

func closeServerConn(sc *serverConn) {
	closeTCPConn(sc.tcpConn)
}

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

	conns        *session.Table[*serverConn]
	writeMu      sync.RWMutex
	writeStopped bool
	writeWG      sync.WaitGroup
	rejectLog    util.LogThrottle
	acceptErrLog util.LogThrottle
	onceCls      sync.Once
}

var (
	_ engine.Input               = (*Server)(nil)
	_ engine.StatusReporter      = (*Server)(nil)
	_ engine.MetricsReporter     = (*Server)(nil)
	_ io.Closer                  = (*Server)(nil)
	_ netutil.ControlReplyWriter = (*Server)(nil)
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
		conns: session.New(session.Options[*serverConn]{
			Label:          "tcp server",
			Name:           cfg.Name,
			Timeout:        cfg.IdleTimeout,
			MaxSessions:    cfg.MaxConnections,
			DisableReplies: true,
			OnClose:        closeServerConn,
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

// Metrics implements engine.MetricsReporter, exposing active client connection
// count.
func (s *Server) Metrics() []engine.Metric {
	return []engine.Metric{
		{
			Name:   "darkoob_tcp_server_connections_active",
			Help:   "Current number of active TCP server client connections.",
			Type:   "gauge",
			Labels: map[string]string{"server": s.name},
			Value:  float64(s.conns.Len()),
		},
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

	s.writeMu.Lock()
	s.writeStopped = false
	s.writeMu.Unlock()

	var connWG sync.WaitGroup
	defer func() {
		cancelRun()
		s.conns.CloseAll()
		connWG.Wait()
		s.writeMu.Lock()
		s.writeStopped = true
		s.writeMu.Unlock()
		s.writeWG.Wait()
	}()

	var backoff time.Duration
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
			if isTransientAcceptErr(err) {
				if backoff == 0 {
					backoff = minAcceptBackoff
				} else {
					backoff = min(backoff*2, maxAcceptBackoff)
				}
				if ok, suppressed := s.acceptErrLog.Allow(); ok {
					s.logger.Warn("tcp server transient accept error; backing off",
						"module", s.name, "backoff", backoff, "suppressed", suppressed, "err", err)
				}
				timer := time.NewTimer(backoff)
				select {
				case <-runCtx.Done():
					timer.Stop()
					return nil
				case <-timer.C:
				}
				continue
			}
			return fmt.Errorf("tcp server %q accept: %w", s.name, err)
		}
		backoff = 0

		remoteAP := netutil.NormalizeAddrPort(conn.RemoteAddr().(*net.TCPAddr).AddrPort())
		sc := &serverConn{
			tcpConn: &tcpConn{conn: conn},
		}
		sess, err := s.conns.Add(remoteAP, s.localAddr, sc)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			if ok, suppressed := s.rejectLog.Allow(); ok {
				s.logger.Warn("tcp server max connections reached; rejecting client",
					"module", s.name, "client", remoteAP, "max_connections", s.maxConns, "suppressed", suppressed)
			}
			continue
		}

		connWG.Go(func() {
			s.readConnLoop(runCtx, sess, emit)
		})
	}
}

type streamOutcome uint8

const (
	streamClosed streamOutcome = iota
	streamEOF
	streamErr
)

var tcpReadBufPool = session.NewBufferPool(defaultReadBufferSize)

func readTCPStream(
	tc *tcpConn,
	touch func(),
	bufSize int,
	src, dst netip.AddrPort,
	onChunk func(*packet.Packet) bool,
	onErr func(error),
) streamOutcome {
	buf, releaseBuf := tcpReadBufPool.Get(bufSize)
	defer releaseBuf()
	for {
		n, err := tc.conn.Read(buf)
		if n > 0 {
			touch()
			pkt := &packet.Packet{
				Src:     src,
				Dst:     dst,
				Proto:   proto.TCP,
				Payload: bytes.Clone(buf[:n]),
				Size:    uint32(n),
			}
			if !onChunk(pkt) {
				return streamClosed
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return streamEOF
			}
			if errors.Is(err, net.ErrClosed) {
				return streamClosed
			}
			if onErr != nil {
				onErr(err)
			}
			return streamErr
		}
	}
}

func (s *Server) readConnLoop(ctx context.Context, sess *session.Session[*serverConn], emit engine.EmitFunc) {
	if ctx.Err() != nil {
		s.conns.Remove(sess)
		return
	}
	outcome := readTCPStream(
		sess.Value.tcpConn,
		sess.Touch,
		s.readBuf,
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
	switch outcome {
	case streamEOF:
		if sess.Value.markReadClosed() {
			s.conns.Remove(sess)
		}
		s.emitEOF(ctx, sess, emit)
	case streamErr:
		wasClosed := false
		select {
		case <-sess.Closed():
			wasClosed = true
		default:
		}
		s.conns.Remove(sess)
		if !wasClosed {
			s.emitEOF(ctx, sess, emit)
		}
	default:
		s.conns.Remove(sess)
	}
}

func (s *Server) writeConnLoop(sess *session.Session[*serverConn], replyCh <-chan replyItem) {
	sc := sess.Value
	for {
		select {
		case <-sess.Closed():
			return
		case item := <-replyCh:
			if item.eof {
				bothClosed, err := sc.closeWrite()
				if bothClosed || err != nil {
					s.conns.Remove(sess)
				}
				return
			}
			if err := sc.write(item.payload, s.idleTimeout); err != nil {
				s.conns.Remove(sess)
				return
			}
			sess.Touch()
		}
	}
}

func (s *Server) emitEOF(ctx context.Context, sess *session.Session[*serverConn], emit engine.EmitFunc) {
	if ctx.Err() != nil {
		return
	}
	if emitErr := emit(ctx, &packet.Packet{
		Src:   sess.Key,
		Dst:   s.localAddr,
		Proto: proto.TCP,
		EOF:   true,
	}); emitErr != nil && ctx.Err() == nil {
		s.logger.Error("tcp server emit error", "module", s.name, "client", sess.Key, "err", emitErr)
	}
}

// ReplyOutput returns an engine.Output (and engine.ControlOutput) that writes
// each packet's Payload back over the connected client's TCP socket identified
// by pkt.Dst, and propagates stream EOF half-closes.
func (s *Server) ReplyOutput() engine.Output {
	return netutil.ControlReplyOutput[*Server]{
		ReplyOutput: netutil.ReplyOutput[*Server]{Parent: s},
	}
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

// WriteReply enqueues pkt.Payload onto the connected client's per-connection
// reply queue identified by pkt.Dst so a slow-reading client cannot stall
// reply delivery for other clients.
func (s *Server) WriteReply(ctx context.Context, pkt *packet.Packet) error {
	if pkt != nil && pkt.EOF {
		return s.WriteReplyControl(ctx, pkt)
	}
	dst, err := netutil.PrepareReplyDst("tcp server", s.name, ctx, pkt)
	if err != nil {
		return err
	}

	sess, ok := s.conns.Get(dst)
	if !ok {
		return fmt.Errorf("tcp server %q reply: no active connection for %s", s.name, dst)
	}

	if len(pkt.Payload) == 0 {
		return nil
	}

	return s.enqueueReply(ctx, sess, replyItem{payload: pkt.Payload})
}

func isTransientAcceptErr(err error) bool {
	return errors.Is(err, syscall.EMFILE) ||
		errors.Is(err, syscall.ENFILE) ||
		errors.Is(err, syscall.ECONNABORTED) ||
		errors.Is(err, syscall.ECONNRESET)
}

func lookupControlSession[T any](
	ctx context.Context,
	label, name string,
	pkt *packet.Packet,
	enabled bool,
	useSrc bool,
	tbl *session.Table[T],
) (*session.Session[T], error) {
	if pkt == nil {
		return nil, fmt.Errorf("%s %q: nil packet", label, name)
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	if !pkt.EOF || !enabled {
		return nil, nil
	}
	ap := pkt.Dst
	if useSrc {
		ap = pkt.Src
	}
	if !ap.IsValid() || (!useSrc && ap.Port() == 0) {
		return nil, nil
	}
	sess, ok := tbl.Get(netutil.NormalizeAddrPort(ap))
	if !ok {
		return nil, nil
	}
	return sess, nil
}

// WriteReplyControl handles reverse-chain transport control packets (such as
// pkt.EOF) by enqueuing a TCP half-close behind any pending reply data for the
// matching client connection.
func (s *Server) WriteReplyControl(ctx context.Context, pkt *packet.Packet) error {
	sess, err := lookupControlSession(ctx, "tcp server", s.name, pkt, true, false, s.conns)
	if err != nil || sess == nil {
		return err
	}
	sc := sess.Value
	if sc.writeClosed() {
		return nil
	}
	sc.replyMu.Lock()
	if sc.replyCh == nil {
		bothClosed, closeErr := sc.closeWrite()
		sc.replyMu.Unlock()
		if bothClosed || closeErr != nil {
			s.conns.Remove(sess)
		}
		return nil
	}
	sc.replyMu.Unlock()
	if err := s.enqueueReply(ctx, sess, replyItem{eof: true}); err != nil && ctx != nil && ctx.Err() != nil {
		return err
	}
	return nil
}

func (s *Server) ensureReplyCh(sess *session.Session[*serverConn]) (chan replyItem, error) {
	sc := sess.Value
	sc.replyMu.Lock()
	if sc.writeClosed() {
		sc.replyMu.Unlock()
		return nil, fmt.Errorf("tcp server %q reply: write half closed for %s", s.name, sess.Key)
	}
	if sc.replyCh != nil {
		ch := sc.replyCh
		sc.replyMu.Unlock()
		return ch, nil
	}
	s.writeMu.RLock()
	if s.writeStopped {
		s.writeMu.RUnlock()
		sc.replyMu.Unlock()
		return nil, fmt.Errorf("tcp server %q reply: connection %s closed", s.name, sess.Key)
	}
	select {
	case <-sess.Closed():
		s.writeMu.RUnlock()
		sc.replyMu.Unlock()
		return nil, fmt.Errorf("tcp server %q reply: connection %s closed", s.name, sess.Key)
	default:
	}
	ch := make(chan replyItem, defaultReplyQueueSize)
	sc.replyCh = ch
	s.writeWG.Go(func() {
		s.writeConnLoop(sess, ch)
	})
	s.writeMu.RUnlock()
	sc.replyMu.Unlock()
	return ch, nil
}

func (s *Server) enqueueReply(ctx context.Context, sess *session.Session[*serverConn], item replyItem) error {
	if sess.Value.writeClosed() {
		return fmt.Errorf("tcp server %q reply: write half closed for %s", s.name, sess.Key)
	}
	select {
	case <-sess.Closed():
		return fmt.Errorf("tcp server %q reply: connection %s closed", s.name, sess.Key)
	default:
	}
	replyCh, err := s.ensureReplyCh(sess)
	if err != nil {
		return err
	}
	if len(item.payload) > 0 {
		item.payload = bytes.Clone(item.payload)
	}
	select {
	case <-sess.Closed():
		return fmt.Errorf("tcp server %q reply: connection %s closed", s.name, sess.Key)
	case replyCh <- item:
		return nil
	default:
	}

	var ctxDone <-chan struct{}
	if ctx != nil {
		ctxDone = ctx.Done()
	}
	timer := time.NewTimer(min(defaultReplyEnqueueTimeout, s.idleTimeout))
	defer timer.Stop()

	select {
	case <-sess.Closed():
		return fmt.Errorf("tcp server %q reply: connection %s closed", s.name, sess.Key)
	case <-ctxDone:
		return ctx.Err()
	case replyCh <- item:
		return nil
	case <-timer.C:
		s.conns.Remove(sess)
		return fmt.Errorf("tcp server %q reply queue full for %s; closed slow client", s.name, sess.Key)
	}
}
