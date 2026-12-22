package main

import (
	"context"
	"io"
	"log/slog"
	"maps"
	"net/netip"
	"os"
	"os/signal"
	"slices"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/mazdakn/darkoob/engine"
	"github.com/mazdakn/darkoob/io/tcp"
	"github.com/mazdakn/darkoob/io/udp"
	"github.com/mazdakn/darkoob/module"
)

var version = "dev"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		// Restore default OS signal handling after the first signal so a second
		// SIGINT/SIGTERM immediately aborts a hung shutdown.
		stop()
	}()

	cmd := newRootCmd()
	if err := cmd.ExecuteContext(ctx); err != nil {
		os.Exit(1)
	}
}

func newRootCmd() *cobra.Command {
	var logLevel string

	root := &cobra.Command{
		Use:           "darkoob",
		Short:         "Modular networking pipeline tool",
		SilenceUsage:  true,
		SilenceErrors: false,
	}

	root.PersistentFlags().StringVar(&logLevel, "log-level", "info", "Log level (debug|info|warn|error)")

	root.AddCommand(
		newRunCmd(&logLevel),
		newValidateCmd(&logLevel),
		newGraphCmd(&logLevel),
		newProxyCmd(&logLevel),
		newEchoCmd(&logLevel),
		newCatCmd(&logLevel),
		newWGCmd(),
		newVersionCmd(),
	)

	return root
}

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
