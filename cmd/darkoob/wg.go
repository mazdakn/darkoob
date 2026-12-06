package main

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/mazdakn/darkoob/io/wireguard"
)

func newWGCmd() *cobra.Command {
	wgCmd := &cobra.Command{
		Use:   "wg",
		Short: "Inspect WireGuard tunnels managed by darkoob",
	}

	var socketPath string
	statusCmd := &cobra.Command{
		Use:   "status [iface]",
		Short: "Query WireGuard UAPI status for an interface (defaults to wg0)",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var (
				out string
				err error
			)
			if socketPath != "" {
				out, err = wireguard.QueryUAPISocket(socketPath)
			} else {
				iface := "wg0"
				if len(args) == 1 {
					iface = args[0]
				}
				out, err = wireguard.QueryUAPI(iface)
			}
			if err != nil {
				return err
			}
			_, err = fmt.Fprint(cmd.OutOrStdout(), out)
			return err
		},
	}
	statusCmd.Flags().StringVar(&socketPath, "socket", "", "Explicit path to a WireGuard UAPI Unix socket")

	wgCmd.AddCommand(statusCmd)
	return wgCmd
}
