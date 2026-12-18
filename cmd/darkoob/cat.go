package main

import (
	"context"

	"github.com/spf13/cobra"

	"github.com/mazdakn/darkoob/config"
	"github.com/mazdakn/darkoob/engine"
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

func runCat(ctx context.Context, cfg catConfig) error {
	return runCatWith(ctx, cfg, nil)
}

func runCatWith(ctx context.Context, cfg catConfig, onStart func(addr string)) error {
	logger, err := config.NewLogger(cfg.logLevel)
	if err != nil {
		return err
	}

	fileOpts := []file.Option{
		file.WithName("file-out"),
		file.WithAppend(cfg.appendMode),
		file.WithSync(cfg.sync),
		file.WithMaxPackets(cfg.maxPackets),
		file.WithLogger(logger),
	}
	if cfg.output != "" {
		fileOpts = append(fileOpts, file.WithPath(cfg.output))
	}
	if cfg.delimiter != "" {
		fileOpts = append(fileOpts, file.WithDelimiter([]byte(cfg.delimiter)))
	}
	fw, err := file.New(fileOpts...)
	if err != nil {
		return err
	}
	defer func() { _ = fw.Close() }()

	srv, err := udpserver.New(
		udpserver.WithName("udp-in"),
		udpserver.WithListenAddr(cfg.listenAddr),
		udpserver.WithLogger(logger),
	)
	if err != nil {
		return err
	}
	defer func() { _ = srv.Close() }()

	eng := engine.New(engine.WithLogger(logger))
	ch, err := engine.NewChain("cat", engine.WithOutput(fw))
	if err != nil {
		return err
	}
	if err := eng.AddChain(ch); err != nil {
		return err
	}
	if err := eng.Bind(srv, "cat"); err != nil {
		return err
	}

	logger.Info("darkoob cat started",
		"listen", srv.Addr().String(),
		"output", fw.Path(),
	)
	if onStart != nil {
		onStart(srv.Addr().String())
	}
	return runEngine(ctx, eng, logger)
}
