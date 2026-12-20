package main

import (
	"context"

	"github.com/spf13/cobra"

	"github.com/mazdakn/darkoob/internal/logutil"
	"github.com/mazdakn/darkoob/io/file"
)

type catConfig struct {
	listenAddr string
	useUDP     bool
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
		Short: "Listen for TCP (or UDP) packets and write payloads to stdout or a file",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg.logLevel = *logLevel
			return runCat(cmd.Context(), cfg)
		},
	}

	f := cmd.Flags()
	f.StringVarP(&cfg.listenAddr, "listen", "l", "127.0.0.1:9000", "Local listen address")
	f.BoolVarP(&cfg.useUDP, "udp", "u", false, "Use UDP instead of TCP")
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
	logger, err := logutil.New(cfg.logLevel)
	if err != nil {
		return err
	}

	fileCfg := file.Config{
		Name:       "file-out",
		Path:       cfg.output,
		Append:     cfg.appendMode,
		Delimiter:  []byte(cfg.delimiter),
		Sync:       cfg.sync,
		MaxPackets: cfg.maxPackets,
	}
	if err := fileCfg.Validate(); err != nil {
		return err
	}

	srv, protoName, err := listenServer(cfg.listenAddr, cfg.useUDP, logger)
	if err != nil {
		return err
	}
	defer func() { _ = srv.Close() }()

	fw, err := file.New(fileCfg)
	if err != nil {
		return err
	}
	defer func() { _ = fw.Close() }()

	eng, err := buildEngine(logger, chainSpec{
		name:   "cat",
		input:  srv,
		output: fw,
	})
	if err != nil {
		return err
	}

	logger.Info("darkoob cat started",
		"proto", protoName,
		"listen", srv.Addr().String(),
		"output", fw.Path(),
	)
	if onStart != nil {
		onStart(srv.Addr().String())
	}
	return runEngine(ctx, eng, logger)
}
