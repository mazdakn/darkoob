package main

import (
	"context"
	"io"
	"log/slog"
	"net/netip"

	"github.com/spf13/cobra"

	"github.com/mazdakn/darkoob/internal/logutil"
	"github.com/mazdakn/darkoob/io/tcp"
	"github.com/mazdakn/darkoob/io/udp"
	"github.com/mazdakn/darkoob/module"
	"github.com/mazdakn/darkoob/transform/echo"
)

type listenerServer interface {
	module.Input
	io.Closer
	Addr() netip.AddrPort
	ReplyOutput() module.Output
}

func listenServer(listenAddr string, useUDP bool, logger *slog.Logger) (listenerServer, string, error) {
	if useUDP {
		srv, err := udp.NewServer(udp.ServerConfig{
			Name:       "udp-in",
			ListenAddr: listenAddr,
			Logger:     logger,
		})
		if err != nil {
			return nil, "", err
		}
		return srv, "udp", nil
	}
	srv, err := tcp.NewServer(tcp.ServerConfig{
		Name:       "tcp-in",
		ListenAddr: listenAddr,
		Logger:     logger,
	})
	if err != nil {
		return nil, "", err
	}
	return srv, "tcp", nil
}

type echoConfig struct {
	listenAddr string
	useUDP     bool
	prefix     string
	logLevel   string
}

func newEchoCmd(logLevel *string) *cobra.Command {
	var cfg echoConfig

	cmd := &cobra.Command{
		Use:   "echo",
		Short: "Run a TCP (or UDP) server that echoes packets back to senders",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg.logLevel = *logLevel
			return runEcho(cmd.Context(), cfg)
		},
	}

	f := cmd.Flags()
	f.StringVarP(&cfg.listenAddr, "listen", "l", "127.0.0.1:9000", "Local listen address")
	f.BoolVarP(&cfg.useUDP, "udp", "u", false, "Use UDP instead of TCP")
	f.StringVar(&cfg.prefix, "prefix", "", "Optional prefix prepended to echoed payloads")

	return cmd
}

func runEcho(ctx context.Context, cfg echoConfig) error {
	return runEchoWith(ctx, cfg, nil)
}

func runEchoWith(ctx context.Context, cfg echoConfig, onStart func(addr string)) error {
	logger, err := logutil.New(cfg.logLevel)
	if err != nil {
		return err
	}

	srv, protoName, err := listenServer(cfg.listenAddr, cfg.useUDP, logger)
	if err != nil {
		return err
	}
	defer func() { _ = srv.Close() }()

	tx := echo.New(echo.Config{
		Name:   "echo",
		Prefix: []byte(cfg.prefix),
	})

	eng, err := buildEngine(logger, chainSpec{
		name:         "echo",
		input:        srv,
		transformers: []module.Transformer{tx},
		output:       srv.ReplyOutput(),
	})
	if err != nil {
		return err
	}

	logger.Info("darkoob echo started",
		"proto", protoName,
		"listen", srv.Addr().String(),
		"prefix", cfg.prefix,
	)
	if onStart != nil {
		onStart(srv.Addr().String())
	}
	return runEngine(ctx, eng, logger)
}
