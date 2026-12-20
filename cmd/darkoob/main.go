package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"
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
