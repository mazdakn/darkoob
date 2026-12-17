package main

import (
	"context"

	"github.com/spf13/cobra"

	"github.com/mazdakn/darkoob/config"
	"github.com/mazdakn/darkoob/io/udpserver"
)

type echoConfig struct {
	listenAddr string
	prefix     string
	logLevel   string
}

func newEchoCmd(logLevel *string) *cobra.Command {
	var cfg echoConfig

	cmd := &cobra.Command{
		Use:   "echo",
		Short: "Run a UDP server that echoes packets back to senders",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg.logLevel = *logLevel
			return runEcho(cmd.Context(), cfg)
		},
	}

	f := cmd.Flags()
	f.StringVarP(&cfg.listenAddr, "listen", "l", "127.0.0.1:9000", "Local UDP listen address")
	f.StringVar(&cfg.prefix, "prefix", "", "Optional prefix prepended to echoed payloads")

	return cmd
}

func buildEchoSpec(cfg echoConfig) *config.Spec {
	spec := config.NewSpec()
	spec.Engine.LogLevel = cfg.logLevel
	spec.IO["udp-in"] = config.ModuleSpec{
		Type:   "udp_server",
		Config: map[string]any{"listen": cfg.listenAddr},
	}

	var echoCfg map[string]any
	if cfg.prefix != "" {
		echoCfg = map[string]any{"prefix": cfg.prefix}
	}
	spec.Transforms["echo"] = config.ModuleSpec{
		Type:   "echo",
		Config: echoCfg,
	}

	replyOut := config.EndpointRef{Module: "udp-in", Port: "reply"}
	spec.Chains["echo"] = config.ChainSpec{
		From:       []config.EndpointRef{{Module: "udp-in"}},
		Transforms: []config.ModuleRef{{Ref: "echo"}},
		To:         &replyOut,
	}

	return spec
}

func runEcho(ctx context.Context, cfg echoConfig) error {
	spec := buildEchoSpec(cfg)
	return runSpec(ctx, spec, func(res *config.BuildResult) {
		listen := cfg.listenAddr
		if srv, ok := res.IO["udp-in"].(*udpserver.Server); ok {
			listen = srv.Addr().String()
		}
		res.Logger.Info("darkoob echo started",
			"listen", listen,
			"prefix", cfg.prefix,
		)
	})
}
