// Package cli holds the cobra command tree.
package cli

import (
	"errors"

	"github.com/spf13/cobra"
)

// Process exit codes.
const (
	ExitRuntime = 1
	ExitUsage   = 2
	ExitConfig  = 78
)

// ConfigError marks an error caused by invalid configuration (exit 78).
type ConfigError struct{ Err error }

func (e *ConfigError) Error() string { return e.Err.Error() }
func (e *ConfigError) Unwrap() error { return e.Err }

// UsageError marks an error caused by bad command-line usage (exit 2).
type UsageError struct{ Err error }

func (e *UsageError) Error() string { return e.Err.Error() }
func (e *UsageError) Unwrap() error { return e.Err }

// ExitCode maps an error to a process exit code; nil maps to 0.
func ExitCode(err error) int {
	var ce *ConfigError
	var ue *UsageError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &ce):
		return ExitConfig
	case errors.As(err, &ue):
		return ExitUsage
	default:
		return ExitRuntime
	}
}

// NewRootCmd builds the any-secrets root command.
func NewRootCmd() *cobra.Command { return newRootCmd(newUpdater()) }

// newRootCmd is NewRootCmd with u looking for and installing newer releases.
func newRootCmd(u updater) *cobra.Command {
	root := &cobra.Command{
		Use:           "any-secrets",
		Short:         "MCP server that puts stored secrets into SOPS files without showing them",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.PersistentPreRun = func(cmd *cobra.Command, _ []string) { updateNotice(cmd, u) }
	root.SetFlagErrorFunc(func(_ *cobra.Command, err error) error { return &UsageError{Err: err} })
	addRootFlags(root)
	root.AddCommand(newVersionCmd(), newConfigCmd(), newMigrateCmd(), newServeCmd(), newSelfUpdateCmd(u))
	return root
}
