package main

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/mazdakn/darkoob/engine"
	"github.com/mazdakn/darkoob/io/udpclient"
	"github.com/mazdakn/darkoob/io/udpserver"
	"github.com/mazdakn/darkoob/transform/filter"
)

type runConfig struct {
	listenAddr     string
	remoteAddr     string
	bidirectional  bool
	sessionTimeout time.Duration
	dropSrc        []string
	dropPayload    []string
	defaultAction  string
}

func newRunCmd(logLevel *string) *cobra.Command {
	var cfg runConfig

	cmd := &cobra.Command{
		Use:   "run",
		Short: "Run the darkoob packet pipeline",
		RunE: func(cmd *cobra.Command, _ []string) error {
			logger := newLogger(*logLevel)
			return runPipeline(cmd.Context(), cfg, logger)
		},
	}

	f := cmd.Flags()
	f.StringVarP(&cfg.listenAddr, "listen", "l", "127.0.0.1:9000", "Local UDP listen address")
	f.StringVarP(&cfg.remoteAddr, "remote", "r", "", "Remote UDP destination address (required)")
	f.BoolVarP(&cfg.bidirectional, "bidirectional", "b", true, "Enable session-backed reverse chain for upstream replies")
	f.DurationVar(&cfg.sessionTimeout, "session-timeout", 60*time.Second, "Idle timeout for bidirectional UDP sessions")
	f.StringSliceVar(&cfg.dropSrc, "drop-src", nil, "Source IPs or CIDRs to drop (repeatable or comma-separated)")
	f.StringSliceVar(&cfg.dropPayload, "drop-payload", nil, "Regex patterns of payloads to drop (repeatable)")
	f.StringVar(&cfg.defaultAction, "default-action", "accept", "Default filter action when no rule matches (accept|drop)")

	_ = cmd.MarkFlagRequired("remote")

	return cmd
}

func runPipeline(ctx context.Context, cfg runConfig, logger *slog.Logger) error {
	if cfg.remoteAddr == "" {
		return fmt.Errorf("--remote address is required")
	}

	defaultAct, err := filter.ParseAction(cfg.defaultAction)
	if err != nil {
		return fmt.Errorf("invalid --default-action: %w", err)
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

func buildFilter(name string, defaultAction filter.Action, dropSrc, dropPayload []string) (*filter.Filter, error) {
	f := filter.New(
		filter.WithFilterName(name),
		filter.WithDefaultAction(defaultAction),
	)

	var cleanedSrc []string
	for _, raw := range dropSrc {
		if cidr := strings.TrimSpace(raw); cidr != "" {
			cleanedSrc = append(cleanedSrc, cidr)
		}
	}
	if len(cleanedSrc) > 0 {
		opts := []filter.RuleOption{
			filter.WithName("drop-src"),
			filter.WithOrder(10),
			filter.WithAction(filter.Drop),
		}
		for _, cidr := range cleanedSrc {
			opts = append(opts, filter.WithSrcNet(cidr))
		}
		rule, err := filter.NewRule(opts...)
		if err != nil {
			return nil, fmt.Errorf("invalid --drop-src rule: %w", err)
		}
		if err := f.AddRule(rule); err != nil {
			return nil, err
		}
	}

	for i, pattern := range dropPayload {
		if pattern == "" {
			continue
		}
		rule, err := filter.NewRule(
			filter.WithName(fmt.Sprintf("drop-payload-%d", i+1)),
			filter.WithOrder(uint64(20+i)),
			filter.WithPayload(pattern),
			filter.WithAction(filter.Drop),
		)
		if err != nil {
			return nil, fmt.Errorf("invalid --drop-payload rule %q: %w", pattern, err)
		}
		if err := f.AddRule(rule); err != nil {
			return nil, err
		}
	}

	return f, nil
}
