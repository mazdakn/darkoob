package main

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/mazdakn/darkoob/config"
	"github.com/mazdakn/darkoob/io/udpserver"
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

func buildProxySpec(cfg proxyConfig) (*config.Spec, error) {
	if cfg.remoteAddr == "" {
		return nil, fmt.Errorf("--remote address is required")
	}

	spec := config.NewSpec()
	spec.Engine.LogLevel = cfg.logLevel
	spec.IO["udp-in"] = config.ModuleSpec{
		Type:   "udp_server",
		Config: map[string]any{"listen": cfg.listenAddr},
	}
	spec.IO["udp-out"] = config.ModuleSpec{
		Type: "udp_client",
		Config: map[string]any{
			"remote":          cfg.remoteAddr,
			"bidirectional":   cfg.bidirectional,
			"session_timeout": cfg.sessionTimeout.String(),
		},
	}

	var rules []map[string]any
	var cleanedSrc []string
	for _, raw := range cfg.dropSrc {
		if cidr := strings.TrimSpace(raw); cidr != "" {
			cleanedSrc = append(cleanedSrc, cidr)
		}
	}
	if len(cleanedSrc) > 0 {
		rules = append(rules, map[string]any{
			"name":    "drop-src",
			"order":   10,
			"action":  "drop",
			"src_net": cleanedSrc,
		})
	}
	for i, pattern := range cfg.dropPayload {
		if pattern == "" {
			continue
		}
		rules = append(rules, map[string]any{
			"name":    fmt.Sprintf("drop-payload-%d", i+1),
			"order":   20 + i,
			"action":  "drop",
			"payload": pattern,
		})
	}

	filterCfg := map[string]any{
		"default_action": cfg.defaultAction,
	}
	if len(rules) > 0 {
		filterCfg["rules"] = rules
	}
	spec.Transforms["forward-filter"] = config.ModuleSpec{
		Type:   "filter",
		Config: filterCfg,
	}

	outRef := config.EndpointRef{Module: "udp-out"}
	spec.Chains["forward"] = config.ChainSpec{
		From:       []config.EndpointRef{{Module: "udp-in"}},
		Transforms: []config.ModuleRef{{Ref: "forward-filter"}},
		To:         &outRef,
	}

	if cfg.bidirectional {
		replyOut := config.EndpointRef{Module: "udp-in", Port: "reply"}
		spec.Chains["reverse"] = config.ChainSpec{
			From: []config.EndpointRef{{Module: "udp-out", Port: "reply"}},
			To:   &replyOut,
		}
	}

	return spec, nil
}

func runProxy(ctx context.Context, cfg proxyConfig) error {
	spec, err := buildProxySpec(cfg)
	if err != nil {
		return err
	}

	return runSpec(ctx, spec, func(res *config.BuildResult) {
		listen := cfg.listenAddr
		if srv, ok := res.IO["udp-in"].(*udpserver.Server); ok {
			listen = srv.Addr().String()
		}
		res.Logger.Info("darkoob proxy started",
			"listen", listen,
			"remote", cfg.remoteAddr,
			"bidirectional", cfg.bidirectional,
		)
	})
}
