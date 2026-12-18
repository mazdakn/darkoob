package main

import (
	"context"

	"github.com/spf13/cobra"

	"github.com/mazdakn/darkoob/config"
	"github.com/mazdakn/darkoob/engine"
	"github.com/mazdakn/darkoob/io/udpserver"
	"github.com/mazdakn/darkoob/transform/echo"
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

func runEcho(ctx context.Context, cfg echoConfig) error {
	logger, err := config.NewLogger(cfg.logLevel)
	if err != nil {
		return err
	}

	srv, err := udpserver.New(
		udpserver.WithName("udp-in"),
		udpserver.WithListenAddr(cfg.listenAddr),
		udpserver.WithLogger(logger),
	)
	if err != nil {
		return err
	}
	defer func() { _ = srv.Close() }()

	echoOpts := []echo.Option{echo.WithName("echo")}
	if cfg.prefix != "" {
		echoOpts = append(echoOpts, echo.WithPrefix([]byte(cfg.prefix)))
	}
	tx, err := echo.New(echoOpts...)
	if err != nil {
		return err
	}

	eng := engine.New(engine.WithLogger(logger))
	ch, err := engine.NewChain("echo", engine.WithTransformers(tx), engine.WithOutput(srv.ReplyOutput()))
	if err != nil {
		return err
	}
	if err := eng.AddChain(ch); err != nil {
		return err
	}
	if err := eng.Bind(srv, "echo"); err != nil {
		return err
	}

	logger.Info("darkoob echo started",
		"listen", srv.Addr().String(),
		"prefix", cfg.prefix,
	)
	return runEngine(ctx, eng, logger)
}
