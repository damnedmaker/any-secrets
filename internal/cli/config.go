package cli

import (
	"fmt"
	"io"

	"github.com/spf13/cobra"

	"github.com/damnedmaker/any-secrets/internal/config"
)

// addRootFlags registers the global flags.
func addRootFlags(root *cobra.Command) {
	f := root.PersistentFlags()
	f.String("config", "", "path to the config file (default: $ANY_SECRETS_CONFIG)")
	f.String("log-level", "", "log level: debug, info, warn, error")
	f.String("log-format", "", "log format: text or json")
	f.String("database-url", "", "database URL")
	f.StringP("output", "o", formatText, "output format: text or json")
}

// configOptions are the config file and the overrides of the command line.
func configOptions(cmd *cobra.Command) config.Options {
	flags := map[string]string{}
	path, _ := cmd.Flags().GetString("config")
	for name := range config.FlagKeys {
		if f := cmd.Flags().Lookup(name); f != nil && f.Changed {
			flags[name] = f.Value.String()
		}
	}
	return config.Options{Path: path, Flags: flags}
}

// loadConfig builds the effective config from flags, ENV and the file; failures are ConfigErrors.
func loadConfig(cmd *cobra.Command) (*config.Config, error) {
	cfg, ignored, err := config.Load(configOptions(cmd))
	if err != nil {
		return nil, &ConfigError{Err: err}
	}
	logger := NewLogger(cmd.ErrOrStderr(), cfg.Log.Level, cfg.Log.Format)
	setDefaultLogger(logger)
	for _, name := range ignored {
		logger.Warn("ignoring ENV variable: config keys need a __ nesting separator, e.g. ANY_SECRETS_LOG__LEVEL", "name", name)
	}
	return cfg, nil
}

func newConfigCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "config", Short: "Inspect the effective configuration"}
	cmd.AddCommand(&cobra.Command{
		Use:   "validate",
		Short: "Load and validate the configuration (exit 78 when invalid)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if _, err := loadConfig(cmd); err != nil {
				return err
			}
			return printResult(cmd, map[string]bool{"ok": true}, func(w io.Writer) error {
				_, err := fmt.Fprintln(w, "config ok")
				return err
			})
		},
	}, &cobra.Command{
		Use:   "show",
		Short: "Print the effective configuration with secrets redacted",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := loadConfig(cmd)
			if err != nil {
				return err
			}
			_, err = fmt.Fprint(cmd.OutOrStdout(), cfg.Redacted().String())
			return err
		},
	})
	return cmd
}
