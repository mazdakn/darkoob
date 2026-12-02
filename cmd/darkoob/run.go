package main

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/mazdakn/darkoob/config"
	darkoobstarlark "github.com/mazdakn/darkoob/config/starlark"
	"github.com/mazdakn/darkoob/io/udpserver"
)

type runConfig struct {
	configPath     string
	vars           []string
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
	f.StringVarP(&cfg.configPath, "config", "c", "", "Path to a Starlark pipeline configuration script")
	f.StringArrayVar(&cfg.vars, "var", nil, "Config script variable in key=value form (repeatable)")
	f.StringVarP(&cfg.listenAddr, "listen", "l", "127.0.0.1:9000", "Local UDP listen address")
	f.StringVarP(&cfg.remoteAddr, "remote", "r", "", "Remote UDP destination address (required without --config)")
	f.BoolVarP(&cfg.bidirectional, "bidirectional", "b", true, "Enable session-backed reverse chain for upstream replies")
	f.DurationVar(&cfg.sessionTimeout, "session-timeout", 60*time.Second, "Idle timeout for bidirectional UDP sessions")
	f.StringSliceVar(&cfg.dropSrc, "drop-src", nil, "Source IPs or CIDRs to drop (repeatable or comma-separated)")
	f.StringSliceVar(&cfg.dropPayload, "drop-payload", nil, "Regex patterns of payloads to drop (repeatable)")
	f.StringVar(&cfg.defaultAction, "default-action", "accept", "Default filter action when no rule matches (accept|drop)")

	return cmd
}

func runPipeline(ctx context.Context, cfg runConfig, logger *slog.Logger) error {
	var (
		spec *config.Spec
		err  error
	)

	if cfg.configPath != "" {
		vars, parseErr := parseVars(cfg.vars)
		if parseErr != nil {
			return parseErr
		}
		spec, err = darkoobstarlark.LoadFile(
			cfg.configPath,
			darkoobstarlark.WithVars(vars),
			darkoobstarlark.WithPrint(func(msg string) {
				logger.Debug("starlark print", "msg", msg)
			}),
		)
		if err != nil {
			return err
		}
	} else {
		spec, err = buildFlagSpec(cfg)
		if err != nil {
			return err
		}
	}

	return runSpec(ctx, spec, logger, func(res *config.BuildResult) {
		if cfg.configPath != "" {
			logger.Info("darkoob started",
				"config", cfg.configPath,
				"io_modules", len(res.IO),
				"chains", len(spec.Chains),
			)
			for _, name := range slices.Sorted(maps.Keys(res.IO)) {
				if srv, ok := res.IO[name].(*udpserver.Server); ok {
					logger.Info("udp listener active", "module", name, "listen", srv.Addr().String())
				}
			}
			return
		}

		listen := cfg.listenAddr
		if srv, ok := res.IO["udp-in"].(*udpserver.Server); ok {
			listen = srv.Addr().String()
		}
		logger.Info("darkoob started",
			"listen", listen,
			"remote", cfg.remoteAddr,
			"bidirectional", cfg.bidirectional,
		)
	})
}

func runSpec(ctx context.Context, spec *config.Spec, logger *slog.Logger, onBuilt func(*config.BuildResult)) error {
	res, err := config.Build(spec, config.WithLogger(logger))
	if err != nil {
		return err
	}

	if onBuilt != nil {
		onBuilt(res)
	}

	runErr := res.Engine.Run(ctx)

	stats := res.Engine.Stats()
	for _, name := range slices.Sorted(maps.Keys(stats.Chains)) {
		cs := stats.Chains[name]
		logger.Info("chain stats",
			"chain", name,
			"in", cs.PacketsIn,
			"out", cs.PacketsOut,
			"dropped", cs.PacketsDropped,
			"errors", cs.Errors,
		)
	}
	for _, name := range slices.Sorted(maps.Keys(stats.FanOuts)) {
		fs := stats.FanOuts[name]
		logger.Info("fanout stats",
			"fanout", name,
			"in", fs.PacketsIn,
			"dispatched", fs.Dispatched,
			"dropped", fs.Dropped,
			"errors", fs.Errors,
		)
	}
	return runErr
}

func buildFlagSpec(cfg runConfig) (*config.Spec, error) {
	if cfg.remoteAddr == "" {
		return nil, fmt.Errorf("either --config or --remote address is required")
	}

	spec := config.NewSpec()
	spec.IO["udp-in"] = config.ModuleSpec{
		Type:   "udp_server",
		Config: map[string]any{"listen": cfg.listenAddr},
	}
	spec.IO["udp-out"] = config.ModuleSpec{
		Type: "udp_client",
		Config: map[string]any{
			"remote":          cfg.remoteAddr,
			"bidirectional":   cfg.bidirectional,
			"session_timeout": cfg.sessionTimeout,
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
		Transforms: []config.TransformRef{{Ref: "forward-filter"}},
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

func parseVars(entries []string) (map[string]string, error) {
	if len(entries) == 0 {
		return nil, nil
	}
	out := make(map[string]string, len(entries))
	for _, entry := range entries {
		k, v, ok := strings.Cut(entry, "=")
		if !ok || k == "" {
			return nil, fmt.Errorf("invalid --var %q: expected key=value", entry)
		}
		out[k] = v
	}
	return out, nil
}
