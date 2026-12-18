package main

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/mazdakn/darkoob/config"
	"github.com/mazdakn/darkoob/engine"
	"github.com/mazdakn/darkoob/module"
)

type runConfig struct {
	configPath  string
	vars        []string
	logLevel    string
	logLevelSet bool
}

func newRunCmd(logLevel *string) *cobra.Command {
	var cfg runConfig

	cmd := &cobra.Command{
		Use:   "run [config.star]",
		Short: "Run a darkoob pipeline from a Starlark configuration script",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 1 {
				if cfg.configPath != "" {
					return fmt.Errorf("specify config path either via --config or positional argument, not both")
				}
				cfg.configPath = args[0]
			}
			if cfg.configPath == "" {
				return fmt.Errorf("--config (or a positional config path) is required")
			}
			cfg.logLevel = *logLevel
			cfg.logLevelSet = cmd.Flags().Changed("log-level")
			return runConfigFile(cmd.Context(), cfg)
		},
	}

	f := cmd.Flags()
	f.StringVarP(&cfg.configPath, "config", "c", "", "Path to a Starlark pipeline configuration script")
	f.StringArrayVar(&cfg.vars, "var", nil, "Config script variable in key=value form (repeatable)")

	return cmd
}

func runConfigFile(ctx context.Context, cfg runConfig) error {
	loadLogger, err := config.NewLogger(cfg.logLevel)
	if err != nil {
		return err
	}
	vars, err := parseVars(cfg.vars)
	if err != nil {
		return err
	}

	opts := []config.Option{
		config.WithVars(vars),
		config.WithPrint(func(msg string) {
			loadLogger.Debug("starlark print", "msg", msg)
		}),
	}
	if cfg.logLevelSet {
		opts = append(opts, config.WithLogLevel(cfg.logLevel))
	}

	res, err := config.LoadFile(cfg.configPath, opts...)
	if err != nil {
		return err
	}
	defer func() { _ = res.Close() }()

	res.Logger.Info("darkoob started",
		"config", cfg.configPath,
		"io_modules", len(res.IO),
		"chains", res.Chains,
	)
	for _, name := range slices.Sorted(maps.Keys(res.IO)) {
		if sr, ok := res.IO[name].(module.StatusReporter); ok {
			msg, attrs := sr.Status()
			all := make([]slog.Attr, 0, len(attrs)+1)
			all = append(all, slog.String("module", name))
			all = append(all, attrs...)
			res.Logger.LogAttrs(ctx, slog.LevelInfo, msg, all...)
		}
	}

	return runEngine(ctx, res.Engine, res.Logger)
}

func runEngine(ctx context.Context, eng *engine.Engine, logger *slog.Logger) error {
	runErr := eng.Run(ctx)

	stats := eng.Stats()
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
	if stats.Flows != nil {
		logger.Info("flow stats",
			"active", stats.Flows.Active,
			"created", stats.Flows.Created,
			"expired", stats.Flows.Expired,
			"denied", stats.Flows.Denied,
			"rejected", stats.Flows.Rejected,
		)
	}
	return runErr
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
