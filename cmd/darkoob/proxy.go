package main

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/mazdakn/darkoob/config"
	"github.com/mazdakn/darkoob/engine"
	"github.com/mazdakn/darkoob/io/udpclient"
	"github.com/mazdakn/darkoob/io/udpserver"
	"github.com/mazdakn/darkoob/module"
	"github.com/mazdakn/darkoob/transform/filter"
)

type proxyConfig struct {
	listenAddr     string
	remoteAddr     string
	bidirectional  bool
	sessionTimeout time.Duration
	dropSrc        []string
	dropPayload    []string
	defaultAction  string
	logLevel       string
}

func newProxyCmd(logLevel *string) *cobra.Command {
	var cfg proxyConfig

	cmd := &cobra.Command{
		Use:   "proxy",
		Short: "Run a quick UDP forwarding proxy with optional packet filtering",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg.logLevel = *logLevel
			return runProxy(cmd.Context(), cfg)
		},
	}

	f := cmd.Flags()
	f.StringVarP(&cfg.listenAddr, "listen", "l", "127.0.0.1:9000", "Local UDP listen address")
	f.StringVarP(&cfg.remoteAddr, "remote", "r", "", "Remote UDP destination address (required)")
	f.BoolVarP(&cfg.bidirectional, "bidirectional", "b", true, "Enable session-backed reverse chain for upstream replies")
	f.DurationVar(&cfg.sessionTimeout, "session-timeout", 60*time.Second, "Idle timeout for bidirectional UDP sessions")
	f.StringSliceVar(&cfg.dropSrc, "drop-src", nil, "Source IPs or CIDRs to drop (repeatable or comma-separated)")
	f.StringArrayVar(&cfg.dropPayload, "drop-payload", nil, "Regex patterns of payloads to drop (repeatable)")
	f.StringVar(&cfg.defaultAction, "default-action", "accept", "Default filter action when no rule matches (accept|drop)")

	_ = cmd.MarkFlagRequired("remote")

	return cmd
}

func runProxy(ctx context.Context, cfg proxyConfig) error {
	if cfg.remoteAddr == "" {
		return fmt.Errorf("--remote address is required")
	}
	logger, err := config.NewLogger(cfg.logLevel)
	if err != nil {
		return err
	}

	defAct, err := filter.ParseAction(cfg.defaultAction)
	if err != nil {
		return err
	}
	var rules []*filter.Rule
	var srcNets []string
	for _, raw := range cfg.dropSrc {
		if cidr := strings.TrimSpace(raw); cidr != "" {
			srcNets = append(srcNets, cidr)
		}
	}
	if len(srcNets) > 0 {
		r, err := filter.NewRule(filter.RuleConfig{
			Name:    "drop-src",
			Order:   10,
			Action:  filter.Drop,
			SrcNets: srcNets,
		})
		if err != nil {
			return err
		}
		rules = append(rules, r)
	}
	for i, pattern := range cfg.dropPayload {
		if pattern == "" {
			continue
		}
		r, err := filter.NewRule(filter.RuleConfig{
			Name:    fmt.Sprintf("drop-payload-%d", i+1),
			Order:   uint64(20 + i),
			Action:  filter.Drop,
			Payload: pattern,
		})
		if err != nil {
			return err
		}
		rules = append(rules, r)
	}

	flt, err := filter.New(filter.Config{
		Name:          "forward-filter",
		DefaultAction: defAct,
		Rules:         rules,
	})
	if err != nil {
		return err
	}

	srv, err := udpserver.New(udpserver.Config{
		Name:       "udp-in",
		ListenAddr: cfg.listenAddr,
		Logger:     logger,
	})
	if err != nil {
		return err
	}
	defer func() { _ = srv.Close() }()

	cli, err := udpclient.New(udpclient.Config{
		Name:           "udp-out",
		RemoteAddr:     cfg.remoteAddr,
		Bidirectional:  cfg.bidirectional,
		SessionTimeout: cfg.sessionTimeout,
		Logger:         logger,
	})
	if err != nil {
		return err
	}
	defer func() { _ = cli.Close() }()

	eng := engine.New(engine.Config{Logger: logger})
	fwd, err := engine.NewChain(engine.ChainConfig{
		Name:         "forward",
		Transformers: []module.Transformer{flt},
		Output:       cli,
	})
	if err != nil {
		return err
	}
	if err := eng.AddChain(fwd); err != nil {
		return err
	}
	if err := eng.Bind(srv, "forward"); err != nil {
		return err
	}

	if cfg.bidirectional {
		rev, err := engine.NewChain(engine.ChainConfig{
			Name:   "reverse",
			Output: srv.ReplyOutput(),
		})
		if err != nil {
			return err
		}
		if err := eng.AddChain(rev); err != nil {
			return err
		}
		replyIn, err := cli.InputPort("reply")
		if err != nil {
			return err
		}
		if err := eng.Bind(replyIn, "reverse"); err != nil {
			return err
		}
	}

	logger.Info("darkoob proxy started",
		"listen", srv.Addr().String(),
		"remote", cfg.remoteAddr,
		"bidirectional", cfg.bidirectional,
	)
	return runEngine(ctx, eng, logger)
}
