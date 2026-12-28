package tcp

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mazdakn/darkoob/engine"
	"github.com/mazdakn/darkoob/internal/netutil"
	"github.com/mazdakn/darkoob/internal/session"
	"github.com/mazdakn/darkoob/net/flow"
	"github.com/mazdakn/darkoob/net/packet"
	"github.com/mazdakn/darkoob/net/proto"
)

const defaultDialTimeout = 5 * time.Second

// ClientConfig configures a TCP Client. Zero values apply safe defaults.
type ClientConfig struct {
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
func (c ClientConfig) Validate() error {
	if err := session.ValidateClientConfig("tcp client", c.RemoteAddr, c.UsePacketDst, c.SessionTimeout, c.MaxSessions, c.ReadBufferSize, c.ReplyBufferSize); err != nil {
		return err
	}
	if c.DialTimeout < 0 {
		return fmt.Errorf("dial timeout must be non-negative, got %v", c.DialTimeout)
	}
	return nil
}

const (
	tcpReadClosed uint32 = 1 << iota
	tcpWriteClosed
)

type tcpConn struct {
	conn            *net.TCPConn
	writeMu         sync.Mutex
	writeDeadlineAt time.Time
	closed          atomic.Uint32
	eofOnce         sync.Once
}

const writeCancelPoll = 200 * time.Millisecond

func (tc *tcpConn) write(ctx context.Context, payload []byte, timeout time.Duration) error {
	tc.writeMu.Lock()
	defer tc.writeMu.Unlock()

	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}

	now := time.Now()
	totalDL := now.Add(timeout)
	hasCtx := ctx != nil && ctx.Done() != nil
	if ctx != nil {
		if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(totalDL) {
			totalDL = ctxDL
		}
	}

	step := timeout
	if hasCtx && step > writeCancelPoll {
		step = writeCancelPoll
	}

	remaining := payload
	for len(remaining) > 0 {
		dl := now.Add(step)
		if dl.After(totalDL) {
			dl = totalDL
		}
		if tc.writeDeadlineAt.IsZero() || tc.writeDeadlineAt.After(dl) || tc.writeDeadlineAt.Sub(now) < step/2 {
			_ = tc.conn.SetWriteDeadline(dl)
			tc.writeDeadlineAt = dl
		}

		n, err := tc.conn.Write(remaining)
		remaining = remaining[n:]
		if err == nil {
			return nil
		}
		if netutil.IsReadTimeout(err) {
			tc.writeDeadlineAt = time.Time{}
			if ctx != nil && ctx.Err() != nil {
				return ctx.Err()
			}
			now = time.Now()
			if now.Before(totalDL) {
				continue
			}
		}
		return err
	}
	return nil
}

// closeWrite sends a TCP FIN on the write half of the connection (at most
// once) and reports whether both read and write halves are now closed.
func (tc *tcpConn) closeWrite() (bothClosed bool, err error) {
	tc.writeMu.Lock()
	if tc.closed.Load()&tcpWriteClosed != 0 {
		tc.writeMu.Unlock()
		return tc.closed.Load()&tcpReadClosed != 0, nil
	}
	err = tc.conn.CloseWrite()
	old := tc.closed.Or(tcpWriteClosed)
	tc.writeMu.Unlock()
	return old&tcpReadClosed != 0, err
}

// markReadClosed records that the peer closed its write half (io.EOF) and
// reports whether both read and write halves are now closed.
func (tc *tcpConn) markReadClosed() bool {
	return tc.closed.Or(tcpReadClosed)&tcpWriteClosed != 0
}

func (tc *tcpConn) writeClosed() bool {
	return tc.closed.Load()&tcpWriteClosed != 0
}

func closeTCPConn(tc *tcpConn) {
	_ = tc.conn.Close()
}

// Client is a TCP Output I/O module. In one-way mode it forwards payloads over
// idle-reaped, dial-on-demand TCP connections keyed by target address. In
// bidirectional mode it maintains per-client upstream TCP connections and
// exposes ReplyInput() to feed upstream responses into a reverse Engine Chain.
type Client struct {
	name           string
	remoteAddr     netip.AddrPort
	usePacketDst   bool
	bidirectional  bool
	dialTimeout    time.Duration
	sessionTimeout time.Duration
	readBuf        int
	flows          *flow.Table
	logger         *slog.Logger

	sessions *session.Table[*tcpConn]
}

var (
	_ engine.Output          = (*Client)(nil)
	_ engine.ControlOutput   = (*Client)(nil)
	_ engine.StatusReporter  = (*Client)(nil)
	_ engine.MetricsReporter = (*Client)(nil)
	_ io.Closer              = (*Client)(nil)
)

// NewClient creates a TCP Client Output module.
func NewClient(cfg ClientConfig) (*Client, error) {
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
		cfg.SessionTimeout = session.DefaultSessionTimeout
	}
	if cfg.ReadBufferSize == 0 {
		cfg.ReadBufferSize = defaultReadBufferSize
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}

	remoteAP, err := session.ResolveRemoteAddr("tcp", cfg.RemoteAddr)
	if err != nil {
		return nil, err
	}

	c := &Client{
		name:           cfg.Name,
		remoteAddr:     remoteAP,
		usePacketDst:   cfg.UsePacketDst,
		bidirectional:  cfg.Bidirectional,
		dialTimeout:    cfg.DialTimeout,
		sessionTimeout: cfg.SessionTimeout,
		readBuf:        cfg.ReadBufferSize,
		flows:          cfg.Flows,
		logger:         cfg.Logger,
	}
	readLoop := c.drainOneWayLoop
	if cfg.Bidirectional {
		readLoop = c.readUpstreamLoop
	}
	c.sessions = session.New(session.Options[*tcpConn]{
		Label:          "tcp client",
		Name:           cfg.Name,
		Timeout:        cfg.SessionTimeout,
		MaxSessions:    cfg.MaxSessions,
		ReplyBuffer:    cfg.ReplyBufferSize,
		DisableReplies: !cfg.Bidirectional,
		MatchTarget:    cfg.Bidirectional,
		KeepOnReadExit: cfg.Bidirectional,
		OnClose:        closeTCPConn,
		ReadLoop:       readLoop,
	})
	return c, nil
}

// Name returns the module name.
func (c *Client) Name() string { return c.name }

// Status returns the client's startup log message and attributes.
func (c *Client) Status() (string, []slog.Attr) {
	return session.ClientStatus("tcp client active", c.remoteAddr, c.bidirectional)
}

// Metrics implements engine.MetricsReporter, exposing active upstream session
// count.
func (c *Client) Metrics() []engine.Metric {
	return []engine.Metric{
		{
			Name:   "darkoob_tcp_client_sessions_active",
			Help:   "Current number of active TCP client upstream sessions.",
			Type:   "gauge",
			Labels: map[string]string{"client": c.name},
			Value:  float64(c.sessions.Len()),
		},
	}
}

// Write sends pkt.Payload to the resolved upstream TCP address.
func (c *Client) Write(ctx context.Context, pkt *packet.Packet) error {
	if pkt != nil && pkt.EOF {
		return c.WriteControl(ctx, pkt)
	}
	target, err := session.PrepareClientWrite("tcp client", c.name, ctx, pkt, c.usePacketDst, c.remoteAddr)
	if err != nil {
		return err
	}

	if !c.bidirectional {
		return c.writeOneWay(ctx, target, pkt.Payload)
	}

	if !pkt.Src.IsValid() {
		return fmt.Errorf("tcp client %q: bidirectional mode requires valid pkt.Src", c.name)
	}

	clientAddr := netutil.NormalizeAddrPort(pkt.Src)
	sess, err := c.sessions.GetOrCreate(ctx, clientAddr, target, func() (*tcpConn, error) {
		return c.dialTCP(ctx, target)
	})
	if err != nil {
		return err
	}
	session.BindReplyFlow(c.flows, pkt, proto.TCP, target, clientAddr)

	if len(pkt.Payload) == 0 {
		return nil
	}

	if err := sess.Value.write(ctx, pkt.Payload, c.sessionTimeout); err != nil {
		c.emitReplyEOF(sess)
		c.sessions.Remove(sess)
		return fmt.Errorf("tcp client %q write to %s: %w", c.name, target, err)
	}
	sess.Touch()
	return nil
}

// WriteControl handles transport control packets (such as pkt.EOF) by
// half-closing the matching bidirectional upstream TCP session without dialing
// a new connection.
func (c *Client) WriteControl(ctx context.Context, pkt *packet.Packet) error {
	ok, err := validateControlPacket("tcp client", c.name, ctx, pkt)
	if err != nil || !ok || !c.bidirectional || !pkt.Src.IsValid() {
		return err
	}
	sess, found := c.sessions.Get(netutil.NormalizeAddrPort(pkt.Src))
	if !found {
		return nil
	}
	bothClosed, err := sess.Value.closeWrite()
	if bothClosed || err != nil {
		c.sessions.Remove(sess)
	}
	return nil
}

func (c *Client) dialTCP(ctx context.Context, target netip.AddrPort) (*tcpConn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	d := net.Dialer{Timeout: c.dialTimeout}
	conn, err := d.DialContext(ctx, "tcp", target.String())
	if err != nil {
		return nil, fmt.Errorf("tcp client %q dial %s: %w", c.name, target, err)
	}
	return &tcpConn{conn: conn.(*net.TCPConn)}, nil
}

func (c *Client) writeOneWay(ctx context.Context, target netip.AddrPort, payload []byte) error {
	if len(payload) == 0 {
		return nil
	}
	for retried := false; ; retried = true {
		dialed := false
		sess, err := c.sessions.GetOrCreate(ctx, target, target, func() (*tcpConn, error) {
			dialed = true
			return c.dialTCP(ctx, target)
		})
		if err != nil {
			return err
		}
		if err := sess.Value.write(ctx, payload, c.sessionTimeout); err != nil {
			c.sessions.Remove(sess)
			if !dialed && !retried && (ctx == nil || ctx.Err() == nil) {
				continue
			}
			return fmt.Errorf("tcp client %q write to %s: %w", c.name, target, err)
		}
		sess.Touch()
		return nil
	}
}

// ReplyInput returns a engine.Input that emits upstream TCP stream chunks in
// bidirectional mode.
func (c *Client) ReplyInput() engine.Input {
	return session.NewReplyInput("tcp client", c.name, c.sessions, c, c.logger)
}

// Close shuts down all TCP connections and waits for upstream reader
// goroutines to exit. Safe to call multiple times.
func (c *Client) Close() error {
	return c.sessions.Close()
}

func (c *Client) emitReplyEOF(sess *session.Session[*tcpConn]) {
	sess.Value.eofOnce.Do(func() {
		c.sessions.EmitReply(sess, &packet.Packet{
			Src:   sess.Target,
			Dst:   sess.Key,
			Proto: proto.TCP,
			EOF:   true,
		})
	})
}

func (c *Client) drainOneWayLoop(sess *session.Session[*tcpConn]) {
	var buf [512]byte
	for {
		if _, err := sess.Value.conn.Read(buf[:]); err != nil {
			return
		}
	}
}

func (c *Client) readUpstreamLoop(sess *session.Session[*tcpConn]) {
	outcome := readTCPStream(
		sess.Value,
		sess.Touch,
		c.readBuf,
		sess.Target,
		sess.Key,
		func(pkt *packet.Packet) bool {
			return c.sessions.EmitReply(sess, pkt)
		},
		func(err error) {
			select {
			case <-sess.Closed():
			case <-c.sessions.Done():
			default:
				c.logger.Debug("tcp client upstream read error", "module", c.name, "client", sess.Key, "err", err)
			}
		},
	)
	switch outcome {
	case streamEOF:
		c.emitReplyEOF(sess)
		if sess.Value.markReadClosed() {
			c.sessions.Remove(sess)
		}
	case streamErr:
		select {
		case <-sess.Closed():
		case <-c.sessions.Done():
		default:
			c.emitReplyEOF(sess)
		}
		c.sessions.Remove(sess)
	default:
		c.sessions.Remove(sess)
	}
}
