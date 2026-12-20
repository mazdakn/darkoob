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
	"github.com/mazdakn/darkoob/internal/admin"
	"github.com/mazdakn/darkoob/internal/logutil"
	"github.com/mazdakn/darkoob/module"
)

type runConfig struct {
	configPath  string
	vars        []string
	metricsAddr string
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
			path, err := resolveConfigPath(cfg.configPath, args)
			if err != nil {
				return err
			}
			cfg.configPath = path
			cfg.logLevel = *logLevel
			cfg.logLevelSet = cmd.Flags().Changed("log-level")
			return runConfigFile(cmd.Context(), cfg)
		},
	}

	addConfigFlags(cmd, &cfg.configPath, &cfg.vars)
	cmd.Flags().StringVar(&cfg.metricsAddr, "metrics-addr", "", "Optional HTTP listen address for /metrics, /debug/flows, and /healthz")
	return cmd
}

func newValidateCmd(logLevel *string) *cobra.Command {
	var cfg runConfig

	cmd := &cobra.Command{
		Use:   "validate [config.star]",
		Short: "Statically validate a Starlark configuration script without opening sockets or files",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			path, err := resolveConfigPath(cfg.configPath, args)
			if err != nil {
				return err
			}
			cfg.configPath = path
			cfg.logLevel = *logLevel
			cfg.logLevelSet = cmd.Flags().Changed("log-level")

			loadCfg, err := buildLoadConfig(cfg)
			if err != nil {
				return err
			}
			if err := config.ValidateFile(cfg.configPath, loadCfg); err != nil {
				return err
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s: ok\n", cfg.configPath)
			return nil
		},
	}

	addConfigFlags(cmd, &cfg.configPath, &cfg.vars)
	return cmd
}

func newGraphCmd(logLevel *string) *cobra.Command {
	var cfg runConfig
	var format string

	cmd := &cobra.Command{
		Use:   "graph [config.star]",
		Short: "Render a Starlark pipeline topology as a Mermaid or Graphviz DOT diagram",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			path, err := resolveConfigPath(cfg.configPath, args)
			if err != nil {
				return err
			}
			cfg.configPath = path
			cfg.logLevel = *logLevel
			cfg.logLevelSet = cmd.Flags().Changed("log-level")

			loadCfg, err := buildLoadConfig(cfg)
			if err != nil {
				return err
			}
			out, err := config.RenderGraphFile(cfg.configPath, loadCfg, format)
			if err != nil {
				return err
			}
			_, err = fmt.Fprint(cmd.OutOrStdout(), out)
			return err
		},
	}

	addConfigFlags(cmd, &cfg.configPath, &cfg.vars)
	cmd.Flags().StringVarP(&format, "format", "f", "mermaid", "Output diagram format (mermaid|dot)")
	return cmd
}

func addConfigFlags(cmd *cobra.Command, configPath *string, vars *[]string) {
	f := cmd.Flags()
	f.StringVarP(configPath, "config", "c", "", "Path to a Starlark pipeline configuration script")
	f.StringArrayVar(vars, "var", nil, "Config script variable in key=value form (repeatable)")
}

func resolveConfigPath(flagPath string, args []string) (string, error) {
	if len(args) == 1 {
		if flagPath != "" {
			return "", fmt.Errorf("specify config path either via --config or positional argument, not both")
		}
		flagPath = args[0]
	}
	if flagPath == "" {
		return "", fmt.Errorf("--config (or a positional config path) is required")
	}
	return flagPath, nil
}

func buildLoadConfig(cfg runConfig) (config.LoadConfig, error) {
	loadLogger, err := logutil.New(cfg.logLevel)
	if err != nil {
		return config.LoadConfig{}, err
	}
	vars, err := parseVars(cfg.vars)
	if err != nil {
		return config.LoadConfig{}, err
	}

	loadCfg := config.LoadConfig{
		Vars: vars,
		Print: func(msg string) {
			loadLogger.Debug("starlark print", "msg", msg)
		},
		MetricsAddr: cfg.metricsAddr,
	}
	if cfg.logLevelSet {
		loadCfg.LogLevel = cfg.logLevel
	}
	return loadCfg, nil
}

func runConfigFile(ctx context.Context, cfg runConfig) error {
	reloadCh, stopReload := notifyReload()
	defer stopReload()
	return runConfigFileWithReload(ctx, cfg, reloadCh, nil)
}

func runConfigFileWithReload(
	ctx context.Context,
	cfg runConfig,
	reloadCh <-chan struct{},
	onStart func(res *config.Result, metricsAddr string),
) error {
	loadCfg, err := buildLoadConfig(cfg)
	if err != nil {
		return err
	}

	for {
		res, err := config.LoadFile(cfg.configPath, loadCfg)
		if err != nil {
			return err
		}

		var adminSrv *admin.Server
		var boundMetricsAddr string
		if res.MetricsAddr != "" {
			adminSrv, err = admin.Start(res.MetricsAddr, res.Engine, res.Logger)
			if err != nil {
				_ = res.Close()
				return err
			}
			boundMetricsAddr = adminSrv.Addr()
			res.Logger.Info("admin metrics server active", "addr", boundMetricsAddr)
		}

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

		runCtx, cancelRun := context.WithCancel(ctx)
		doneCh := make(chan error, 1)
		go func() {
			doneCh <- runEngine(runCtx, res.Engine, res.Logger)
		}()

		if onStart != nil {
			onStart(res, boundMetricsAddr)
		}

		reloading := false
		var runErr error
	waitLoop:
		for {
			select {
			case runErr = <-doneCh:
				break waitLoop
			case <-reloadCh:
				if err := config.ValidateFile(cfg.configPath, loadCfg); err != nil {
					res.Logger.Error("reload failed; keeping active pipeline", "config", cfg.configPath, "err", err)
					continue
				}
				res.Logger.Info("reloading pipeline", "config", cfg.configPath)
				reloading = true
				cancelRun()
				if err := <-doneCh; err != nil {
					res.Logger.Warn("error stopping pipeline for reload", "err", err)
				}
				break waitLoop
			}
		}

		cancelRun()
		if adminSrv != nil {
			_ = adminSrv.Close()
		}
		_ = res.Close()

		if !reloading || ctx.Err() != nil {
			return runErr
		}
	}
}

type chainSpec struct {
	name         string
	input        module.Input
	transformers []module.Transformer
	output       module.Output
}

func buildEngine(logger *slog.Logger, chains ...chainSpec) (*engine.Engine, error) {
	eng := engine.New(engine.Config{Logger: logger})
	for _, cs := range chains {
		ch, err := engine.NewChain(engine.ChainConfig{
			Name:         cs.name,
			Transformers: cs.transformers,
			Output:       cs.output,
		})
		if err != nil {
			return nil, err
		}
		if err := eng.AddChain(ch); err != nil {
			return nil, err
		}
		if err := eng.Bind(cs.input, cs.name); err != nil {
			return nil, err
		}
	}
	return eng, nil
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
