package main

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/mazdakn/darkoob/engine"
	"github.com/mazdakn/darkoob/internal/admin"
	"github.com/mazdakn/darkoob/internal/util"
	dkstar "github.com/mazdakn/darkoob/starlark"
	"github.com/mazdakn/darkoob/starlark/config"
)

type runConfig struct {
	configPath  string
	vars        []string
	varFiles    []string
	metricsAddr string
}

func newRunCmd(logLevel *string) *cobra.Command {
	var cfg runConfig

	cmd := &cobra.Command{
		Use:   "run [config.star]",
		Short: "Run a darkoob pipeline from a Starlark configuration script",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			path, loadCfg, err := prepareLoadConfig(cmd, args, cfg, *logLevel)
			if err != nil {
				return err
			}
			reloadCh, stopReload := notifyReload()
			defer stopReload()
			return runConfigFileWithReload(cmd.Context(), path, loadCfg, reloadCh, nil)
		},
	}

	addConfigFlags(cmd, &cfg.configPath, &cfg.vars, &cfg.varFiles)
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
			path, loadCfg, err := prepareLoadConfig(cmd, args, cfg, *logLevel)
			if err != nil {
				return err
			}
			if err := config.ValidateFile(path, loadCfg); err != nil {
				return err
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s: ok\n", path)
			return nil
		},
	}

	addConfigFlags(cmd, &cfg.configPath, &cfg.vars, &cfg.varFiles)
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
			path, loadCfg, err := prepareLoadConfig(cmd, args, cfg, *logLevel)
			if err != nil {
				return err
			}
			out, err := config.RenderGraphFile(path, loadCfg, format)
			if err != nil {
				return err
			}
			_, err = fmt.Fprint(cmd.OutOrStdout(), out)
			return err
		},
	}

	addConfigFlags(cmd, &cfg.configPath, &cfg.vars, &cfg.varFiles)
	cmd.Flags().StringVarP(&format, "format", "f", "mermaid", "Output diagram format (mermaid|dot)")
	return cmd
}

func prepareLoadConfig(cmd *cobra.Command, args []string, cfg runConfig, logLevel string) (string, config.LoadConfig, error) {
	path, err := resolveConfigPath(cfg.configPath, args)
	if err != nil {
		return "", config.LoadConfig{}, err
	}
	lvl, err := util.ParseLogLevel(logLevel)
	if err != nil {
		return "", config.LoadConfig{}, err
	}
	vars, err := loadVars(cfg.varFiles, cfg.vars)
	if err != nil {
		return "", config.LoadConfig{}, err
	}
	loadLogger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: lvl}))
	loadCfg := config.LoadConfig{
		Vars: vars,
		Print: func(msg string) {
			loadLogger.Debug("starlark print", "msg", msg)
		},
		MetricsAddr: cfg.metricsAddr,
	}
	if cmd.Flags().Changed("log-level") {
		loadCfg.LogLevel = logLevel
	}
	return path, loadCfg, nil
}

func addConfigFlags(cmd *cobra.Command, configPath *string, vars, varFiles *[]string) {
	f := cmd.Flags()
	f.StringVarP(configPath, "config", "c", "", "Path to a Starlark pipeline configuration script")
	f.StringArrayVar(vars, "var", nil, "Config script variable in key=value form (repeatable)")
	f.StringArrayVar(varFiles, "var-file", nil, "Path to a file of key=value config variables (repeatable; safer than --var for secrets)")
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

type configSnapshot struct {
	absPath string
	data    []byte
	cfg     config.LoadConfig
}

func readConfigSnapshot(configPath string, baseCfg config.LoadConfig) (configSnapshot, error) {
	data, err := dkstar.ReadScriptFile(configPath, dkstar.MaxScriptBytes)
	if err != nil {
		return configSnapshot{}, fmt.Errorf("read starlark config %q: %w", configPath, err)
	}
	absPath, err := filepath.Abs(configPath)
	if err != nil {
		return configSnapshot{}, fmt.Errorf("resolve path %q: %w", configPath, err)
	}
	cfg := baseCfg
	if cfg.LoadDir == "" {
		cfg.LoadDir = filepath.Dir(absPath)
	}
	return configSnapshot{
		absPath: absPath,
		data:    data,
		cfg:     cfg,
	}, nil
}

func loadPipeline(snap configSnapshot) (*config.Result, *admin.Server, error) {
	res, err := config.Load(snap.absPath, snap.data, snap.cfg)
	if err != nil {
		return nil, nil, err
	}
	if res.MetricsAddr != "" {
		adminSrv, err := admin.Start(res.MetricsAddr, res.Engine, res.Logger)
		if err != nil {
			_ = res.Close()
			return nil, nil, err
		}
		return res, adminSrv, nil
	}
	return res, nil, nil
}

func runConfigFileWithReload(
	ctx context.Context,
	configPath string,
	loadCfg config.LoadConfig,
	reloadCh <-chan os.Signal,
	onStart func(res *config.Result, metricsAddr string),
) error {
	curSnap, err := readConfigSnapshot(configPath, loadCfg)
	if err != nil {
		return err
	}
	res, adminSrv, err := loadPipeline(curSnap)
	if err != nil {
		return err
	}

	for {
		logger := res.Logger
		nextSnap, reload, runErr := runLoadedPipeline(ctx, configPath, loadCfg, res, adminSrv, reloadCh, onStart)
		if !reload || ctx.Err() != nil {
			return runErr
		}

		res, adminSrv, err = loadPipeline(nextSnap)
		if err == nil {
			curSnap = nextSnap
			continue
		}

		logger.Error("reload failed during startup; rolling back to previous config", "config", configPath, "err", err)
		var rollbackErr error
		res, adminSrv, rollbackErr = loadPipeline(curSnap)
		if rollbackErr != nil {
			return fmt.Errorf("reload failed (%w) and rollback failed: %w", err, rollbackErr)
		}
		res.Logger.Info("rolled back to previous pipeline config", "config", configPath)
	}
}

func runLoadedPipeline(
	ctx context.Context,
	configPath string,
	loadCfg config.LoadConfig,
	res *config.Result,
	adminSrv *admin.Server,
	reloadCh <-chan os.Signal,
	onStart func(res *config.Result, metricsAddr string),
) (configSnapshot, bool, error) {
	defer func() { _ = res.Close() }()

	var boundMetricsAddr string
	if adminSrv != nil {
		defer func() { _ = adminSrv.Close() }()
		boundMetricsAddr = adminSrv.Addr()
		res.Logger.Info("admin metrics server active", "addr", boundMetricsAddr)
	}

	res.Logger.Info("darkoob started",
		"config", configPath,
		"io_modules", len(res.IO),
		"chains", res.Chains,
	)
	for _, name := range slices.Sorted(maps.Keys(res.IO)) {
		if sr, ok := res.IO[name].(engine.StatusReporter); ok {
			msg, attrs := sr.Status()
			all := make([]slog.Attr, 0, len(attrs)+1)
			all = append(all, slog.String("module", name))
			all = append(all, attrs...)
			res.Logger.LogAttrs(ctx, slog.LevelInfo, msg, all...)
		}
	}

	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()

	doneCh := make(chan error, 1)
	go func() {
		doneCh <- runEngine(runCtx, res.Engine, res.Logger)
	}()

	if onStart != nil {
		onStart(res, boundMetricsAddr)
	}

	for {
		select {
		case runErr := <-doneCh:
			return configSnapshot{}, false, runErr
		case <-reloadCh:
			snap, err := readConfigSnapshot(configPath, loadCfg)
			if err != nil {
				res.Logger.Error("reload failed; keeping active pipeline", "config", configPath, "err", err)
				continue
			}
			if err := config.Validate(snap.absPath, snap.data, snap.cfg); err != nil {
				res.Logger.Error("reload failed; keeping active pipeline", "config", configPath, "err", err)
				continue
			}
			res.Logger.Info("reloading pipeline", "config", configPath)
			cancelRun()
			if err := <-doneCh; err != nil {
				res.Logger.Warn("error stopping pipeline for reload", "err", err)
			}
			return snap, true, nil
		}
	}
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
	for _, name := range slices.Sorted(maps.Keys(stats.Routers)) {
		rs := stats.Routers[name]
		logger.Info("router stats",
			"router", name,
			"in", rs.PacketsIn,
			"dispatched", rs.Dispatched,
			"dropped", rs.Dropped,
			"errors", rs.Errors,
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

func loadVars(varFiles, entries []string) (map[string]string, error) {
	if len(varFiles) == 0 && len(entries) == 0 {
		return nil, nil
	}
	out := make(map[string]string, len(entries))
	for _, path := range varFiles {
		data, err := dkstar.ReadScriptFile(path, dkstar.MaxScriptBytes)
		if err != nil {
			return nil, fmt.Errorf("read --var-file %q: %w", path, err)
		}
		lineNum := 0
		for rawLine := range strings.SplitSeq(string(data), "\n") {
			lineNum++
			line := strings.TrimSuffix(rawLine, "\r")
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			k, v, ok := strings.Cut(line, "=")
			k = strings.TrimSpace(k)
			if !ok || k == "" {
				return nil, fmt.Errorf("--var-file %q line %d: expected key=value", path, lineNum)
			}
			out[k] = v
		}
	}
	for _, entry := range entries {
		k, v, ok := strings.Cut(entry, "=")
		if !ok || k == "" {
			return nil, fmt.Errorf("invalid --var %q: expected key=value", entry)
		}
		out[k] = v
	}
	return out, nil
}
