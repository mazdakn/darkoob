package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/mazdakn/darkoob/engine"
	"github.com/mazdakn/darkoob/io/udpclient"
	"github.com/mazdakn/darkoob/io/udpserver"
	"github.com/mazdakn/darkoob/transform/filter"
)

type cliConfig struct {
	listenAddr     string
	remoteAddr     string
	bidirectional  bool
	sessionTimeout time.Duration
	dropSrc        string
	dropPayload    string
	defaultAction  string
	logLevel       string
}

func main() {
	cfg := parseFlags()
	logger := newLogger(cfg.logLevel)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, cfg, logger); err != nil {
		logger.Error("darkoob exited with error", "err", err)
		os.Exit(1)
	}
}

func parseFlags() cliConfig {
	var cfg cliConfig
	flag.StringVar(&cfg.listenAddr, "listen", "127.0.0.1:9000", "Local UDP listen address")
	flag.StringVar(&cfg.remoteAddr, "remote", "", "Remote UDP destination address (required)")
	flag.BoolVar(&cfg.bidirectional, "bidirectional", true, "Enable session-backed reverse chain for upstream replies")
	flag.DurationVar(&cfg.sessionTimeout, "session-timeout", 60*time.Second, "Idle timeout for bidirectional UDP sessions")
	flag.StringVar(&cfg.dropSrc, "drop-src", "", "Comma-separated source IPs or CIDRs to drop")
	flag.StringVar(&cfg.dropPayload, "drop-payload", "", "Regex pattern of payloads to drop")
	flag.StringVar(&cfg.defaultAction, "default-action", "accept", "Default filter action when no rule matches (accept|drop)")
	flag.StringVar(&cfg.logLevel, "log-level", "info", "Log level (debug|info|warn|error)")
	flag.Parse()
	return cfg
}

func run(ctx context.Context, cfg cliConfig, logger *slog.Logger) error {
	if cfg.remoteAddr == "" {
		return fmt.Errorf("-remote address is required")
	}

	defaultAct, err := filter.ParseAction(cfg.defaultAction)
	if err != nil {
		return fmt.Errorf("invalid -default-action: %w", err)
	}

	fwdFilter, err := buildFilter("forward-filter", defaultAct, cfg.dropSrc, cfg.dropPayload)
	if err != nil {
		return err
	}

	srv, err := udpserver.New(
		udpserver.WithName("udp-in"),
		udpserver.WithListenAddr(cfg.listenAddr),
		udpserver.WithLogger(logger),
	)
	if err != nil {
		return err
	}

	cli, err := udpclient.New(
		udpclient.WithName("udp-out"),
		udpclient.WithRemoteAddr(cfg.remoteAddr),
		udpclient.WithBidirectional(cfg.bidirectional),
		udpclient.WithSessionTimeout(cfg.sessionTimeout),
		udpclient.WithLogger(logger),
	)
	if err != nil {
		_ = srv.Close()
		return err
	}

	fwdChain, err := engine.NewChain("forward",
		engine.WithTransformers(fwdFilter),
		engine.WithOutput(cli),
	)
	if err != nil {
		_ = srv.Close()
		_ = cli.Close()
		return err
	}

	eng := engine.New(engine.WithLogger(logger))
	if err := eng.AddChain(fwdChain); err != nil {
		_ = srv.Close()
		_ = cli.Close()
		return err
	}
	if err := eng.Bind(srv, "forward"); err != nil {
		_ = srv.Close()
		_ = cli.Close()
		return err
	}

	if cfg.bidirectional {
		revChain, err := engine.NewChain("reverse",
			engine.WithOutput(srv.ReplyOutput()),
		)
		if err != nil {
			_ = srv.Close()
			_ = cli.Close()
			return err
		}
		if err := eng.AddChain(revChain); err != nil {
			_ = srv.Close()
			_ = cli.Close()
			return err
		}
		if err := eng.Bind(cli.ReplyInput(), "reverse"); err != nil {
			_ = srv.Close()
			_ = cli.Close()
			return err
		}
	}

	logger.Info("darkoob started",
		"listen", srv.Addr().String(),
		"remote", cfg.remoteAddr,
		"bidirectional", cfg.bidirectional,
	)

	err = eng.Run(ctx)

	stats := eng.Stats()
	for name, cs := range stats.Chains {
		logger.Info("chain stats",
			"chain", name,
			"in", cs.PacketsIn,
			"out", cs.PacketsOut,
			"dropped", cs.PacketsDropped,
			"errors", cs.Errors,
		)
	}
	return err
}

func buildFilter(name string, defaultAction filter.Action, dropSrc, dropPayload string) (*filter.Filter, error) {
	f := filter.New(
		filter.WithFilterName(name),
		filter.WithDefaultAction(defaultAction),
	)

	if dropSrc != "" {
		opts := []filter.RuleOption{
			filter.WithName("drop-src"),
			filter.WithOrder(10),
			filter.WithAction(filter.Drop),
		}
		for raw := range strings.SplitSeq(dropSrc, ",") {
			cidr := strings.TrimSpace(raw)
			if cidr == "" {
				continue
			}
			opts = append(opts, filter.WithSrcNet(cidr))
		}
		rule, err := filter.NewRule(opts...)
		if err != nil {
			return nil, fmt.Errorf("invalid -drop-src rule: %w", err)
		}
		if err := f.AddRule(rule); err != nil {
			return nil, err
		}
	}

	if dropPayload != "" {
		rule, err := filter.NewRule(
			filter.WithName("drop-payload"),
			filter.WithOrder(20),
			filter.WithPayload(dropPayload),
			filter.WithAction(filter.Drop),
		)
		if err != nil {
			return nil, fmt.Errorf("invalid -drop-payload rule: %w", err)
		}
		if err := f.AddRule(rule); err != nil {
			return nil, err
		}
	}

	return f, nil
}

func newLogger(level string) *slog.Logger {
	var lvl slog.Level
	switch strings.ToLower(level) {
	case "debug":
		lvl = slog.LevelDebug
	case "warn":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		lvl = slog.LevelInfo
	}
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: lvl}))
}
