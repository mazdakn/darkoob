package main

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/spf13/cobra"
)

func newInspectCmd(logLevel *string) *cobra.Command {
	var (
		configPath string
		format     string
		varEntries []string
	)

	cmd := &cobra.Command{
		Use:   "inspect [config.star]",
		Short: "Evaluate and validate a Starlark pipeline config and print its Graph IR",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 1 {
				if configPath != "" {
					return fmt.Errorf("specify config path either via --config or positional argument, not both")
				}
				configPath = args[0]
			}
			if configPath == "" {
				return fmt.Errorf("--config (or a positional config path) is required")
			}
			fmtLower := strings.ToLower(format)
			if fmtLower != "json" && fmtLower != "dot" {
				return fmt.Errorf("unknown --format %q (supported: json, dot)", format)
			}

			spec, err := loadStarlarkConfig(configPath, varEntries, *logLevel, cmd.Flags().Changed("log-level"))
			if err != nil {
				return err
			}

			out := cmd.OutOrStdout()
			switch fmtLower {
			case "json":
				data, err := json.MarshalIndent(spec, "", "  ")
				if err != nil {
					return err
				}
				_, err = fmt.Fprintln(out, string(data))
				return err
			case "dot":
				_, err := fmt.Fprint(out, spec.FormatDOT())
				return err
			default:
				return fmt.Errorf("unknown --format %q (supported: json, dot)", format)
			}
		},
	}

	f := cmd.Flags()
	f.StringVarP(&configPath, "config", "c", "", "Path to a Starlark pipeline configuration script")
	f.StringVarP(&format, "format", "f", "json", "Output format (json|dot)")
	f.StringArrayVar(&varEntries, "var", nil, "Config script variable in key=value form (repeatable)")

	return cmd
}
