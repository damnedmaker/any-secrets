package cli

import (
	"fmt"
	"io"

	"github.com/spf13/cobra"

	"github.com/szymonrychu/any-secrets/internal/store"
)

func newMigrateCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "migrate",
		Short: "Apply pending database migrations and exit",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := loadConfig(cmd)
			if err != nil {
				return err
			}
			s, err := store.Open(cmd.Context(), cfg.Database)
			if err != nil {
				return err
			}
			res := struct {
				Driver  string `json:"driver"`
				Version int64  `json:"version"`
			}{cfg.Database.Driver, s.Version()}
			if err := s.Close(); err != nil {
				return err
			}
			return printResult(cmd, res, func(w io.Writer) error {
				_, err := fmt.Fprintf(w, "migrated %s to version %d\n", res.Driver, res.Version)
				return err
			})
		},
	}
}
