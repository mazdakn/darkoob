package main

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	darkoobstarlark "github.com/mazdakn/darkoob/config/starlark"
)

func newInspectCmd(logLevel *string) *cobra.Command {
	var (
		configPath string
		format     string
		varEntries []string
	)

	cmd := &cobra.Command{
		Use:   "inspect",
		Short: "Evaluate and validate a Starlark pipeline config and print its Graph IR",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if configPath == "" {
				return fmt.Errorf("--config is required")
			}
			vars, err := parseVars(varEntries)
			if err != nil {
				return err
			}

			logger := newLogger(*logLevel)
			spec, err := darkoobstarlark.LoadFile(
				configPath,
				darkoobstarlark.WithVars(vars),
				darkoobstarlark.WithPrint(func(msg string) {
					logger.Debug("starlark print", "msg", msg)
				}),
			)
			if err != nil {
				return err
			}

			out := cmd.OutOrStdout()
			switch strings.ToLower(format) {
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
	f.StringVarP(&configPath, "config", "c", "", "Path to a Starlark pipeline configuration script (required)")
	f.StringVarP(&format, "format", "f", "json", "Output format (json|dot)")
	f.StringArrayVar(&varEntries, "var", nil, "Config script variable in key=value form (repeatable)")

	return cmd
}
