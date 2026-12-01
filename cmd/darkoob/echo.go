package main

import (
	"context"
	"log/slog"

	"github.com/spf13/cobra"

	"github.com/mazdakn/darkoob/engine"
	"github.com/mazdakn/darkoob/io/udpserver"
	"github.com/mazdakn/darkoob/transform/echo"
)

type echoConfig struct {
	listenAddr string
	prefix     string
}

func newEchoCmd(logLevel *string) *cobra.Command {
	var cfg echoConfig

	cmd := &cobra.Command{
		Use:   "echo",
		Short: "Run a UDP server that echoes packets back to senders",
		RunE: func(cmd *cobra.Command, _ []string) error {
			logger := newLogger(*logLevel)
			return runEcho(cmd.Context(), cfg, logger)
		},
	}

	f := cmd.Flags()
	f.StringVarP(&cfg.listenAddr, "listen", "l", "127.0.0.1:9000", "Local UDP listen address")
	f.StringVar(&cfg.prefix, "prefix", "", "Optional prefix prepended to echoed payloads")

	return cmd
}

func runEcho(ctx context.Context, cfg echoConfig, logger *slog.Logger) error {
	srv, err := udpserver.New(
		udpserver.WithName("udp-in"),
		udpserver.WithListenAddr(cfg.listenAddr),
		udpserver.WithLogger(logger),
	)
	if err != nil {
		return err
	}

	var echoOpts []echo.Option
	if cfg.prefix != "" {
		echoOpts = append(echoOpts, echo.WithPrefix([]byte(cfg.prefix)))
	}
	echoTx := echo.New(echoOpts...)

	echoChain, err := engine.NewChain("echo",
		engine.WithTransformers(echoTx),
		engine.WithOutput(srv.ReplyOutput()),
	)
	if err != nil {
		_ = srv.Close()
		return err
	}

	eng := engine.New(engine.WithLogger(logger))
	if err := eng.AddChain(echoChain); err != nil {
		_ = srv.Close()
		return err
	}
	if err := eng.Bind(srv, "echo"); err != nil {
		_ = srv.Close()
		return err
	}

	logger.Info("darkoob echo started",
		"listen", srv.Addr().String(),
		"prefix", cfg.prefix,
	)

	err = eng.Run(ctx)

	if cs, ok := eng.Stats().Chains["echo"]; ok {
		logger.Info("chain stats",
			"chain", "echo",
			"in", cs.PacketsIn,
			"out", cs.PacketsOut,
			"dropped", cs.PacketsDropped,
			"errors", cs.Errors,
		)
	}
	return err
}
