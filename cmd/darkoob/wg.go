package main

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/mazdakn/darkoob/modules/io/wireguard"
)

func newWGCmd() *cobra.Command {
	wgCmd := &cobra.Command{
		Use:   "wg",
		Short: "Inspect WireGuard tunnels managed by darkoob",
	}

	var socketPath string
	var showKeys bool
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
				if len(args) > 0 {
					return fmt.Errorf("specify either --socket or an interface name, not both")
				}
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
			if !showKeys {
				out = redactUAPIStatus(out)
			}
			_, err = fmt.Fprint(cmd.OutOrStdout(), out)
			return err
		},
	}
	statusCmd.Flags().StringVar(&socketPath, "socket", "", "Explicit path to a WireGuard UAPI Unix socket")
	statusCmd.Flags().BoolVar(&showKeys, "show-keys", false, "Include raw private_key and preshared_key values in output")

	genkeyCmd := &cobra.Command{
		Use:   "genkey",
		Short: "Generate a base64-encoded WireGuard X25519 private/public key pair",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			priv, pub, err := wireguard.GenerateKeyPair()
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "private_key=%s\npublic_key=%s\n", priv, pub)
			return err
		},
	}

	wgCmd.AddCommand(statusCmd, genkeyCmd)
	return wgCmd
}

func redactUAPIStatus(raw string) string {
	var b strings.Builder
	b.Grow(len(raw))
	for line := range strings.Lines(raw) {
		switch {
		case strings.HasPrefix(line, "private_key="):
			b.WriteString("private_key=[REDACTED]")
			if strings.HasSuffix(line, "\n") {
				b.WriteByte('\n')
			}
		case strings.HasPrefix(line, "preshared_key="):
			b.WriteString("preshared_key=[REDACTED]")
			if strings.HasSuffix(line, "\n") {
				b.WriteByte('\n')
			}
		default:
			b.WriteString(line)
		}
	}
	return b.String()
}
