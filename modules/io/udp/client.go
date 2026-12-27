package udp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/mazdakn/darkoob/engine"
	"github.com/mazdakn/darkoob/internal/netutil"
	"github.com/mazdakn/darkoob/internal/session"
	"github.com/mazdakn/darkoob/net/flow"
	"github.com/mazdakn/darkoob/net/packet"
	"github.com/mazdakn/darkoob/net/proto"
)

// DefaultMaxSessions is the default concurrent session cap applied by Starlark
// io.udp_client configurations when max_sessions is omitted.
const (
	DefaultMaxSessions  = session.DefaultMaxSessions
	maxSessionTargets   = 64
	maxStatelessSockets = 8
)

// ClientConfig configures a UDP Client. Zero values apply safe defaults
// (MaxSessions: 0 means unlimited).
type ClientConfig struct {
	Name            string
	RemoteAddr      string
	UsePacketDst    bool
	Bidirectional   bool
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
	return session.ValidateClientConfig("udp client", c.RemoteAddr, c.UsePacketDst, c.SessionTimeout, c.MaxSessions, c.ReadBufferSize, c.ReplyBufferSize)
}

type udpConn struct {
	conn           *net.UDPConn
	expectedRemote netip.AddrPort

	targetsMu sync.RWMutex
	targets   map[netip.AddrPort]struct{}
	order     []netip.AddrPort
}

func (u *udpConn) addTarget(ap netip.AddrPort) {
	if u.expectedRemote.IsValid() || !ap.IsValid() {
		return
	}
	u.targetsMu.RLock()
	_, exists := u.targets[ap]
	u.targetsMu.RUnlock()
	if exists {
		return
	}
	u.targetsMu.Lock()
	defer u.targetsMu.Unlock()
	if u.targets == nil {
		u.targets = make(map[netip.AddrPort]struct{}, 4)
	}
	if _, exists := u.targets[ap]; exists {
		return
	}
	if len(u.order) >= maxSessionTargets {
		oldest := u.order[0]
		copy(u.order, u.order[1:])
		u.order[len(u.order)-1] = ap
		delete(u.targets, oldest)
	} else {
		u.order = append(u.order, ap)
	}
	u.targets[ap] = struct{}{}
}

func (u *udpConn) allowsRemote(remote netip.AddrPort) bool {
	if u.expectedRemote.IsValid() {
		return remote == u.expectedRemote
	}
	u.targetsMu.RLock()
	_, ok := u.targets[remote]
	u.targetsMu.RUnlock()
	return ok
}

// Client is a UDP Output I/O module. In stateless mode it forwards packets
// over a single UDP socket. In bidirectional mode it tracks per-client
// upstream sockets and exposes ReplyInput() to feed upstream responses into a
// reverse Engine Chain.
type Client struct {
	name          string
	remoteAddr    netip.AddrPort
	usePacketDst  bool
	bidirectional bool
	readBuf       int
	flows         *flow.Table
	logger        *slog.Logger

	// Stateless mode socket pool.
	conns   []*net.UDPConn
	sendIdx atomic.Uint64

	sessions  *session.Table[*udpConn]
	closeOnce sync.Once
}

var (
	_ engine.Output          = (*Client)(nil)
	_ engine.StatusReporter  = (*Client)(nil)
	_ engine.MetricsReporter = (*Client)(nil)
	_ io.Closer              = (*Client)(nil)
)

// NewClient creates a UDP Client Output module.
func NewClient(cfg ClientConfig) (*Client, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if cfg.Name == "" {
		cfg.Name = "udp-client"
	}
	if cfg.ReadBufferSize == 0 {
		cfg.ReadBufferSize = defaultReadBufferSize
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}

	remoteAP, err := session.ResolveRemoteAddr("udp", cfg.RemoteAddr)
	if err != nil {
		return nil, err
	}

	c := &Client{
		name:          cfg.Name,
		remoteAddr:    remoteAP,
		usePacketDst:  cfg.UsePacketDst,
		bidirectional: cfg.Bidirectional,
		readBuf:       cfg.ReadBufferSize,
		flows:         cfg.Flows,
		logger:        cfg.Logger,
	}

	if cfg.Bidirectional {
		c.sessions = session.New(session.Options[*udpConn]{
			Label:       "udp client",
			Name:        cfg.Name,
			Timeout:     cfg.SessionTimeout,
			MaxSessions: cfg.MaxSessions,
			ReplyBuffer: cfg.ReplyBufferSize,
			OnClose:     func(u *udpConn) { _ = u.conn.Close() },
			ReadLoop:    c.readUpstreamLoop,
		})
	} else {
		network := "udp"
		if remoteAP.IsValid() && !cfg.UsePacketDst {
			network = udpNetworkForAddr(remoteAP)
		}
		n := min(max(runtime.GOMAXPROCS(0), 1), maxStatelessSockets)
		conns := make([]*net.UDPConn, 0, n)
		for range n {
			conn, err := net.ListenUDP(network, nil)
			if err != nil {
				for _, prev := range conns {
					_ = prev.Close()
				}
				return nil, fmt.Errorf("open udp client socket: %w", err)
			}
			conns = append(conns, conn)
		}
		c.conns = conns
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
	return session.ClientStatus("udp client active", c.remoteAddr, c.bidirectional)
}

// Metrics implements engine.MetricsReporter, exposing active bidirectional
// upstream session count.
func (c *Client) Metrics() []engine.Metric {
	if !c.bidirectional {
		return nil
	}
	return []engine.Metric{
		{
			Name:   "darkoob_udp_client_sessions_active",
			Help:   "Current number of active bidirectional UDP client sessions.",
			Type:   "gauge",
			Labels: map[string]string{"client": c.name},
			Value:  float64(c.sessions.Len()),
		},
	}
}

// Write sends pkt.Payload to the resolved target UDP address.
func (c *Client) Write(ctx context.Context, pkt *packet.Packet) error {
	target, err := session.PrepareClientWrite("udp client", c.name, ctx, pkt, c.usePacketDst, c.remoteAddr)
	if err != nil {
		return err
	}

	if !c.bidirectional {
		conn := c.conns[0]
		if len(c.conns) > 1 {
			conn = c.conns[c.sendIdx.Add(1)%uint64(len(c.conns))]
		}
		_, err := conn.WriteToUDPAddrPort(pkt.Payload, target)
		return err
	}

	if !pkt.Src.IsValid() {
		return fmt.Errorf("udp client %q: bidirectional mode requires valid pkt.Src", c.name)
	}

	clientAddr := netutil.NormalizeAddrPort(pkt.Src)
	sess, err := c.sessions.GetOrCreate(clientAddr, target, func() (*udpConn, error) {
		network := "udp"
		var expectedRemote netip.AddrPort
		if !c.usePacketDst && target.IsValid() {
			network = udpNetworkForAddr(target)
			expectedRemote = target
		}
		conn, err := net.ListenUDP(network, nil)
		if err != nil {
			return nil, fmt.Errorf("open upstream udp socket for %s: %w", clientAddr, err)
		}
		u := &udpConn{conn: conn, expectedRemote: expectedRemote}
		u.addTarget(target)
		return u, nil
	})
	if err != nil {
		return err
	}

	sess.Value.addTarget(target)
	session.BindReplyFlow(c.flows, pkt, proto.UDP, target, clientAddr)

	_, err = sess.Value.conn.WriteToUDPAddrPort(pkt.Payload, target)
	return err
}

// ReplyInput returns a engine.Input that emits upstream reply datagrams in
// bidirectional mode.
func (c *Client) ReplyInput() engine.Input {
	return session.NewReplyInput("udp client", c.name, c.sessions, c, c.logger)
}

// Close shuts down the Client's socket(s) and waits for any upstream session
// reader goroutines to exit. Safe to call multiple times.
func (c *Client) Close() error {
	var closeErr error
	c.closeOnce.Do(func() {
		for _, conn := range c.conns {
			if err := conn.Close(); err != nil && closeErr == nil {
				closeErr = err
			}
		}
		if err := c.sessions.Close(); err != nil && closeErr == nil {
			closeErr = err
		}
	})
	return closeErr
}

func udpNetworkForAddr(ap netip.AddrPort) string {
	if ap.IsValid() {
		if ap.Addr().Is4() {
			return "udp4"
		}
		if ap.Addr().Is6() {
			return "udp6"
		}
	}
	return "udp"
}

func isTransientReadErr(err error) bool {
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	return errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.EMSGSIZE) ||
		errors.Is(err, syscall.EHOSTUNREACH) ||
		errors.Is(err, syscall.ENETUNREACH)
}

var udpReadBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, defaultReadBufferSize)
		return &b
	},
}

func (c *Client) readUpstreamLoop(sess *session.Session[*udpConn]) {
	var buf []byte
	if c.readBuf == defaultReadBufferSize {
		bp := udpReadBufPool.Get().(*[]byte)
		defer udpReadBufPool.Put(bp)
		buf = *bp
	} else {
		buf = make([]byte, c.readBuf)
	}
	for {
		n, remoteAddr, err := sess.Value.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			select {
			case <-sess.Closed():
				return
			case <-c.sessions.Done():
				return
			default:
			}
			if isTransientReadErr(err) {
				c.logger.Debug("udp client transient upstream read error", "module", c.name, "client", sess.Key, "err", err)
				continue
			}
			c.logger.Error("udp client upstream read error", "module", c.name, "client", sess.Key, "err", err)
			return
		}

		remote := netutil.NormalizeAddrPort(remoteAddr)
		if !sess.Value.allowsRemote(remote) {
			continue
		}

		sess.Touch()
		pkt := &packet.Packet{
			Src:     remote,
			Dst:     sess.Key,
			Proto:   proto.UDP,
			Payload: bytes.Clone(buf[:n]),
			Size:    uint32(n),
		}
		if !c.sessions.EmitReply(sess, pkt) {
			return
		}
	}
}
