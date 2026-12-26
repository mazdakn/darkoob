package main

import (
	"context"
	"log/slog"
	"maps"
	"os"
	"os/signal"
	"slices"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/mazdakn/darkoob/engine"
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
		newWGCmd(),
		newVersionCmd(),
	)

	return root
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
