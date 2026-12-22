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
	"sync"
	"syscall"
	"time"

	"github.com/mazdakn/darkoob/flow"
	"github.com/mazdakn/darkoob/internal/netutil"
	"github.com/mazdakn/darkoob/internal/session"
	"github.com/mazdakn/darkoob/module"
	"github.com/mazdakn/darkoob/net/packet"
	"github.com/mazdakn/darkoob/net/proto"
)

// UnlimitedSessions disables the concurrent bidirectional session cap in
// ClientConfig.MaxSessions. Leaving MaxSessions at its zero value applies the
// safe default cap (512).
const UnlimitedSessions = session.Unlimited

// ClientConfig configures a UDP Client. Zero values apply safe defaults.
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

	// Stateless mode socket.
	conn *net.UDPConn

	sessions  *session.Table[udpConn]
	closeOnce sync.Once
}

var (
	_ module.Output         = (*Client)(nil)
	_ module.InputPorts     = (*Client)(nil)
	_ module.StatusReporter = (*Client)(nil)
	_ io.Closer             = (*Client)(nil)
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

	var remoteAP netip.AddrPort
	if cfg.RemoteAddr != "" {
		addr, err := net.ResolveUDPAddr("udp", cfg.RemoteAddr)
		if err != nil {
			return nil, fmt.Errorf("resolve remote addr %q: %w", cfg.RemoteAddr, err)
		}
		remoteAP = netutil.NormalizeAddrPort(addr.AddrPort())
		if !remoteAP.IsValid() || remoteAP.Port() == 0 {
			return nil, fmt.Errorf("resolve remote addr %q: invalid destination %v", cfg.RemoteAddr, remoteAP)
		}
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
		c.sessions = session.New[udpConn](session.Options{
			Label:       "udp client",
			Name:        cfg.Name,
			Timeout:     cfg.SessionTimeout,
			MaxSessions: cfg.MaxSessions,
			ReplyBuffer: cfg.ReplyBufferSize,
			Logger:      cfg.Logger,
		})
	} else {
		network := "udp"
		if remoteAP.IsValid() && !cfg.UsePacketDst {
			network = udpNetworkForAddr(remoteAP)
		}
		conn, err := net.ListenUDP(network, nil)
		if err != nil {
			return nil, fmt.Errorf("open udp client socket: %w", err)
		}
		c.conn = conn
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

// Write sends pkt.Payload to the resolved target UDP address.
func (c *Client) Write(ctx context.Context, pkt *packet.Packet) error {
	if pkt == nil {
		return fmt.Errorf("udp client %q: nil packet", c.name)
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}

	target, err := session.ResolveTarget("udp client", c.name, c.usePacketDst, c.remoteAddr, pkt)
	if err != nil {
		return err
	}

	if !c.bidirectional {
		_, err := c.conn.WriteToUDPAddrPort(pkt.Payload, target)
		return err
	}

	if !pkt.Src.IsValid() {
		return fmt.Errorf("udp client %q: bidirectional mode requires valid pkt.Src", c.name)
	}

	clientAddr := netutil.NormalizeAddrPort(pkt.Src)
	sess, err := c.sessions.GetOrCreate(
		clientAddr,
		target,
		func() (udpConn, error) {
			network := "udp"
			var expectedRemote netip.AddrPort
			if !c.usePacketDst && target.IsValid() {
				network = udpNetworkForAddr(target)
				expectedRemote = target
			}
			conn, err := net.ListenUDP(network, nil)
			if err != nil {
				return udpConn{}, fmt.Errorf("open upstream udp socket for %s: %w", clientAddr, err)
			}
			return udpConn{conn: conn, expectedRemote: expectedRemote}, nil
		},
		func(u udpConn) { _ = u.conn.Close() },
		c.readUpstreamLoop,
	)
	if err != nil {
		return err
	}

	if c.flows != nil && pkt.Flow != nil {
		c.flows.BindReplyTuple(pkt.Flow, flow.Tuple{
			Proto: proto.UDP,
			Src:   target,
			Dst:   clientAddr,
		})
	}

	_, err = sess.Value.conn.WriteToUDPAddrPort(pkt.Payload, target)
	return err
}

// ReplyInput returns a module.Input that emits upstream reply datagrams in
// bidirectional mode.
func (c *Client) ReplyInput() module.Input {
	return session.NewReplyInput("udp client", c.name, c.sessions, c, c.logger)
}

// InputPort resolves a named secondary Input endpoint on the client.
// Supported ports: "reply" (requires bidirectional mode).
func (c *Client) InputPort(name string) (module.Input, error) {
	return session.InputPort("udp client", c.name, c.bidirectional, name, c.ReplyInput())
}

// Close shuts down the Client's socket(s) and waits for any upstream session
// reader goroutines to exit. Safe to call multiple times.
func (c *Client) Close() error {
	var closeErr error
	c.closeOnce.Do(func() {
		if !c.bidirectional {
			if c.conn != nil {
				closeErr = c.conn.Close()
			}
			return
		}
		closeErr = c.sessions.Close()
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

func (c *Client) readUpstreamLoop(sess *session.Session[udpConn]) {
	buf := make([]byte, c.readBuf)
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
		if sess.Value.expectedRemote.IsValid() && remote != sess.Value.expectedRemote {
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
