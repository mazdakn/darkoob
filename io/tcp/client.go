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

	"github.com/mazdakn/darkoob/flow"
	"github.com/mazdakn/darkoob/internal/netutil"
	"github.com/mazdakn/darkoob/internal/session"
	"github.com/mazdakn/darkoob/module"
	"github.com/mazdakn/darkoob/net/packet"
	"github.com/mazdakn/darkoob/net/proto"
)

const defaultDialTimeout = 5 * time.Second

// UnlimitedSessions disables the concurrent bidirectional session cap in
// ClientConfig.MaxSessions. Leaving MaxSessions at its zero value applies the
// safe default cap (512).
const UnlimitedSessions = session.Unlimited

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
		return fmt.Errorf("dial timeout must be positive, got %v", c.DialTimeout)
	}
	return nil
}

type tcpConn struct {
	conn    *net.TCPConn
	writeMu sync.Mutex
}

func (tc *tcpConn) write(payload []byte, timeout time.Duration) error {
	tc.writeMu.Lock()
	defer tc.writeMu.Unlock()
	_ = tc.conn.SetWriteDeadline(time.Now().Add(timeout))
	_, err := tc.conn.Write(payload)
	return err
}

func closeTCPConn(tc *tcpConn) {
	_ = tc.conn.Close()
}

// Client is a TCP Output I/O module. In one-way mode it forwards payloads over
// idle-reaped, dial-on-demand TCP connections keyed by target address. In
// bidirectional mode it maintains per-client upstream TCP connections and
// exposes ReplyInput() / InputPort("reply") to feed upstream responses into a
// reverse Engine Chain.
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

	sessions  *session.Table[*tcpConn]
	closeOnce sync.Once
}

var (
	_ module.Output         = (*Client)(nil)
	_ module.InputPorts     = (*Client)(nil)
	_ module.StatusReporter = (*Client)(nil)
	_ io.Closer             = (*Client)(nil)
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

	var remoteAP netip.AddrPort
	if cfg.RemoteAddr != "" {
		addr, err := net.ResolveTCPAddr("tcp", cfg.RemoteAddr)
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
		dialTimeout:    cfg.DialTimeout,
		sessionTimeout: cfg.SessionTimeout,
		readBuf:        cfg.ReadBufferSize,
		flows:          cfg.Flows,
		logger:         cfg.Logger,
		sessions: session.New[*tcpConn](session.Options{
			Label:          "tcp client",
			Name:           cfg.Name,
			Timeout:        cfg.SessionTimeout,
			MaxSessions:    cfg.MaxSessions,
			ReplyBuffer:    cfg.ReplyBufferSize,
			DisableReplies: !cfg.Bidirectional,
			MatchTarget:    cfg.Bidirectional,
			Logger:         cfg.Logger,
		}),
	}
	return c, nil
}

// Name returns the module name.
func (c *Client) Name() string { return c.name }

// RemoteAddr returns the configured static upstream address, or an invalid
// AddrPort when routing dynamically via pkt.Dst.
func (c *Client) RemoteAddr() netip.AddrPort { return c.remoteAddr }

// Bidirectional reports whether session-aware reply tracking is enabled.
func (c *Client) Bidirectional() bool { return c.bidirectional }

// Status returns the client's startup log message and attributes.
func (c *Client) Status() (string, []slog.Attr) {
	return session.ClientStatus("tcp client active", c.remoteAddr, c.bidirectional)
}

// Write sends pkt.Payload to the resolved upstream TCP address.
func (c *Client) Write(ctx context.Context, pkt *packet.Packet) error {
	if pkt == nil {
		return fmt.Errorf("tcp client %q: nil packet", c.name)
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}

	target, err := session.ResolveTarget("tcp client", c.name, c.usePacketDst, c.remoteAddr, pkt)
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
	sess, err := c.sessions.GetOrCreate(
		clientAddr,
		target,
		func() (*tcpConn, error) { return c.dialTCP(ctx, target) },
		closeTCPConn,
		c.readUpstreamLoop,
	)
	if err != nil {
		return err
	}

	if c.flows != nil && pkt.Flow != nil {
		c.flows.BindReplyTuple(pkt.Flow, flow.Tuple{
			Proto: proto.TCP,
			Src:   target,
			Dst:   clientAddr,
		})
	}

	if len(pkt.Payload) == 0 {
		return nil
	}

	if err := sess.Value.write(pkt.Payload, c.sessionTimeout); err != nil {
		c.sessions.Remove(sess)
		return fmt.Errorf("tcp client %q write to %s: %w", c.name, target, err)
	}
	sess.Touch()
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
	tc, ok := conn.(*net.TCPConn)
	if !ok {
		_ = conn.Close()
		return nil, fmt.Errorf("tcp client %q dial %s: unexpected conn type %T", c.name, target, conn)
	}
	return &tcpConn{conn: tc}, nil
}

func (c *Client) writeOneWay(ctx context.Context, target netip.AddrPort, payload []byte) error {
	for attempt := range 2 {
		dialed := false
		sess, err := c.sessions.GetOrCreate(
			target,
			target,
			func() (*tcpConn, error) {
				dialed = true
				return c.dialTCP(ctx, target)
			},
			closeTCPConn,
			nil,
		)
		if err != nil {
			return err
		}
		if err := sess.Value.write(payload, c.sessionTimeout); err != nil {
			c.sessions.Remove(sess)
			if !dialed && attempt == 0 {
				continue
			}
			return fmt.Errorf("tcp client %q write to %s: %w", c.name, target, err)
		}
		sess.Touch()
		return nil
	}
	return nil
}

// ReplyInput returns a module.Input that emits upstream TCP stream chunks in
// bidirectional mode.
func (c *Client) ReplyInput() module.Input {
	var tbl *session.Table[*tcpConn]
	if c.bidirectional {
		tbl = c.sessions
	}
	return session.NewReplyInput("tcp client", c.name, tbl, c, c.logger)
}

// InputPort resolves a named secondary Input endpoint on the client.
// Supported ports: "reply" (requires bidirectional mode).
func (c *Client) InputPort(name string) (module.Input, error) {
	return session.InputPort("tcp client", c.name, c.bidirectional, name, c.ReplyInput())
}

// Close shuts down all TCP connections and waits for upstream reader
// goroutines to exit. Safe to call multiple times.
func (c *Client) Close() error {
	c.closeOnce.Do(func() {
		_ = c.sessions.Close()
	})
	return nil
}

func (c *Client) readUpstreamLoop(sess *session.Session[*tcpConn]) {
	buf := make([]byte, c.readBuf)
	for {
		_ = sess.Value.conn.SetReadDeadline(time.Now().Add(c.sessionTimeout))
		n, err := sess.Value.conn.Read(buf)
		if n > 0 {
			sess.Touch()
			pkt := &packet.Packet{
				Src:     sess.Target,
				Dst:     sess.Key,
				Proto:   proto.TCP,
				Payload: bytes.Clone(buf[:n]),
				Size:    uint32(n),
			}
			if !c.sessions.EmitReply(sess, pkt) {
				return
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				return
			}
			select {
			case <-sess.Closed():
				return
			case <-c.sessions.Done():
				return
			default:
			}
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				if sess.IdleFor() < c.sessionTimeout {
					continue
				}
				return
			}
			c.logger.Debug("tcp client upstream read error", "module", c.name, "client", sess.Key, "err", err)
			return
		}
	}
}
