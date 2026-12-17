package main

import (
	"context"

	"github.com/spf13/cobra"

	"github.com/mazdakn/darkoob/config"
	"github.com/mazdakn/darkoob/io/file"
	"github.com/mazdakn/darkoob/io/udpserver"
)

type catConfig struct {
	listenAddr string
	output     string
	appendMode bool
	delimiter  string
	sync       bool
	maxPackets int
	logLevel   string
}

func newCatCmd(logLevel *string) *cobra.Command {
	var cfg catConfig

	cmd := &cobra.Command{
		Use:   "cat",
		Short: "Listen for UDP packets and write payloads to stdout or a file",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg.logLevel = *logLevel
			return runCat(cmd.Context(), cfg)
		},
	}

	f := cmd.Flags()
	f.StringVarP(&cfg.listenAddr, "listen", "l", "127.0.0.1:9000", "Local UDP listen address")
	f.StringVarP(&cfg.output, "output", "o", file.PathStdout, "Output path (\"-\", \"stdout\", \"stderr\", or file path)")
	f.BoolVarP(&cfg.appendMode, "append", "a", false, "Append to output file instead of truncating")
	f.StringVarP(&cfg.delimiter, "delimiter", "d", "", "Optional delimiter appended after each packet payload")
	f.BoolVar(&cfg.sync, "sync", false, "Fsync output file after each packet write")
	f.IntVar(&cfg.maxPackets, "max-packets", 0, "Maximum number of packets to write (0 = unlimited)")

	return cmd
}

func buildCatSpec(cfg catConfig) *config.Spec {
	spec := config.NewSpec()
	spec.Engine.LogLevel = cfg.logLevel
	spec.IO["udp-in"] = config.ModuleSpec{
		Type:   "udp_server",
		Config: map[string]any{"listen": cfg.listenAddr},
	}

	fileCfg := map[string]any{}
	if cfg.output != "" {
		fileCfg["path"] = cfg.output
	}
	if cfg.appendMode {
		fileCfg["append"] = true
	}
	if cfg.delimiter != "" {
		fileCfg["delimiter"] = cfg.delimiter
	}
	if cfg.sync {
		fileCfg["sync"] = true
	}
	if cfg.maxPackets != 0 {
		fileCfg["max_packets"] = cfg.maxPackets
	}
	spec.IO["file-out"] = config.ModuleSpec{
		Type:   "file",
		Config: fileCfg,
	}

	outRef := config.EndpointRef{Module: "file-out"}
	spec.Chains["cat"] = config.ChainSpec{
		From: []config.EndpointRef{{Module: "udp-in"}},
		To:   &outRef,
	}

	return spec
}

func runCat(ctx context.Context, cfg catConfig) error {
	spec := buildCatSpec(cfg)
	return runSpec(ctx, spec, func(res *config.BuildResult) {
		listen := cfg.listenAddr
		if srv, ok := res.IO["udp-in"].(*udpserver.Server); ok {
			listen = srv.Addr().String()
		}
		output := cfg.output
		if fw, ok := res.IO["file-out"].(*file.Writer); ok {
			output = fw.Path()
		}
		res.Logger.Info("darkoob cat started",
			"listen", listen,
			"output", output,
		)
	})
}
