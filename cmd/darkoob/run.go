package main

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/mazdakn/darkoob/config"
	darkoobstarlark "github.com/mazdakn/darkoob/config/starlark"
	"github.com/mazdakn/darkoob/io/afpacket"
	"github.com/mazdakn/darkoob/io/file"
	"github.com/mazdakn/darkoob/io/pcap"
	"github.com/mazdakn/darkoob/io/tun"
	"github.com/mazdakn/darkoob/io/udpclient"
	"github.com/mazdakn/darkoob/io/udpserver"
	"github.com/mazdakn/darkoob/io/wireguard"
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

func loadStarlarkConfig(path string, varEntries []string, logLevel string, logLevelSet bool) (*config.Spec, error) {
	loadLogger, err := config.NewLogger(logLevel)
	if err != nil {
		return nil, err
	}
	vars, err := parseVars(varEntries)
	if err != nil {
		return nil, err
	}
	spec, err := darkoobstarlark.LoadFile(
		path,
		darkoobstarlark.WithVars(vars),
		darkoobstarlark.WithPrint(func(msg string) {
			loadLogger.Debug("starlark print", "msg", msg)
		}),
	)
	if err != nil {
		return nil, err
	}
	if logLevelSet {
		spec.Engine.LogLevel = strings.ToLower(logLevel)
		if err := spec.Validate(); err != nil {
			return nil, err
		}
	}
	return spec, nil
}

func runConfigFile(ctx context.Context, cfg runConfig) error {
	spec, err := loadStarlarkConfig(cfg.configPath, cfg.vars, cfg.logLevel, cfg.logLevelSet)
	if err != nil {
		return err
	}

	return runSpec(ctx, spec, func(res *config.BuildResult) {
		res.Logger.Info("darkoob started",
			"config", cfg.configPath,
			"io_modules", len(res.IO),
			"chains", len(spec.Chains),
		)
		for _, name := range slices.Sorted(maps.Keys(res.IO)) {
			switch mod := res.IO[name].(type) {
			case *udpserver.Server:
				res.Logger.Info("udp listener active", "module", name, "listen", mod.Addr().String())
			case *udpclient.Client:
				remote := "packet_dst"
				if mod.RemoteAddr().IsValid() {
					remote = mod.RemoteAddr().String()
				}
				res.Logger.Info("udp client active", "module", name, "remote", remote, "bidirectional", mod.Bidirectional())
			case *afpacket.Capture:
				res.Logger.Info("afpacket capture active", "module", name, "iface", mod.Interface(), "snaplen", mod.SnapLen())
			case *file.Writer:
				res.Logger.Info("file writer active", "module", name, "path", mod.Path())
			case *pcap.Writer:
				res.Logger.Info("pcap writer active", "module", name, "path", mod.Path(), "link_type", mod.LinkType())
			case *tun.Device:
				res.Logger.Info("tun interface active", "module", name, "iface", mod.Interface(), "mtu", mod.MTU(), "address", mod.Address())
			case *wireguard.Tunnel:
				res.Logger.Info("wireguard tunnel active", "module", name, "listen_port", mod.ListenPort(), "mtu", mod.MTU(), "uapi", mod.UAPI())
			}
		}
	})
}

func runSpec(ctx context.Context, spec *config.Spec, onBuilt func(*config.BuildResult)) error {
	res, err := config.Build(spec)
	if err != nil {
		return err
	}
	defer func() { _ = res.Close() }()

	if onBuilt != nil {
		onBuilt(res)
	}

	runErr := res.Engine.Run(ctx)

	stats := res.Engine.Stats()
	for _, name := range slices.Sorted(maps.Keys(stats.Chains)) {
		cs := stats.Chains[name]
		res.Logger.Info("chain stats",
			"chain", name,
			"in", cs.PacketsIn,
			"out", cs.PacketsOut,
			"dropped", cs.PacketsDropped,
			"errors", cs.Errors,
		)
	}
	for _, name := range slices.Sorted(maps.Keys(stats.FanOuts)) {
		fs := stats.FanOuts[name]
		res.Logger.Info("fanout stats",
			"fanout", name,
			"in", fs.PacketsIn,
			"dispatched", fs.Dispatched,
			"dropped", fs.Dropped,
			"errors", fs.Errors,
		)
	}
	if stats.Flows != nil {
		res.Logger.Info("flow stats",
			"active", stats.Flows.Active,
			"created", stats.Flows.Created,
			"expired", stats.Flows.Expired,
			"denied", stats.Flows.Denied,
			"rejected", stats.Flows.Rejected,
		)
	}
	for _, name := range slices.Sorted(maps.Keys(res.IO)) {
		if wg, ok := res.IO[name].(*wireguard.Tunnel); ok {
			if dropped := wg.DroppedReplies(); dropped > 0 {
				res.Logger.Warn("wireguard replies dropped", "module", name, "dropped_replies", dropped)
			}
		}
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
