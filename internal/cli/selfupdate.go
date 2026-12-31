package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"strconv"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/damnedmaker/any-secrets/internal/config"
	"github.com/damnedmaker/any-secrets/internal/selfupdate"
	"github.com/damnedmaker/any-secrets/internal/store"
	"github.com/damnedmaker/any-secrets/internal/version"
)

// updater is what the commands use of selfupdate.Updater.
type updater interface {
	Run(ctx context.Context, opts selfupdate.Options, w io.Writer) (selfupdate.Result, error)
	Notice(ctx context.Context, cacheDir string, enabled func() bool, w io.Writer)
}

func newUpdater() updater {
	return selfupdate.New(selfupdate.Tool{
		Name:        "any-secrets",
		Repo:        "damnedmaker/any-secrets",
		Package:     "github.com/damnedmaker/any-secrets/cmd/any-secrets",
		Version:     version.Version,
		Commit:      version.Commit,
		FirstSigned: "0.4.0",
		DowngradeHint: "An older release may not open a database that this one migrated: " +
			"stop the servers and run 'any-secrets migrate down <schema version>' with this release first",
	})
}

func newSelfUpdateCmd(u updater) *cobra.Command {
	var opts selfupdate.Options
	cmd := &cobra.Command{
		Use:   "self-update",
		Short: "Replace this program with the newest release, or the one of --version",
		Long: "Download a release from GitHub, check its signature and checksum, and replace this program with it, whatever installed it. " +
			"On a failure the program stays as it is.\n\n" +
			"After an update to a newer release the new program migrates the database of this configuration, " +
			"if there is one. Running servers keep the old release until they are restarted.\n\n" +
			"It refuses in a container (update the image), for a 'go install' build (it prints the command to run) and for a development build. " +
			"--check works in all of them.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			res, err := u.Run(cmd.Context(), opts, cmd.OutOrStdout())
			if errors.Is(err, selfupdate.ErrUsage) {
				return &UsageError{Err: err}
			}
			if err != nil || !res.Upgraded {
				return err
			}
			if err := migrateWith(cmd, res.Path); err != nil {
				return fmt.Errorf("any-secrets was updated to %s, but the database was not migrated; run 'any-secrets migrate': %w", res.Version, err)
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&opts.Version, "version", "", "release to install, X.Y.Z (default: the newest)")
	f.BoolVar(&opts.AllowDowngrade, "allow-downgrade", false, "install a release older than this one; run 'any-secrets migrate down' with this one first")
	f.BoolVar(&opts.SkipSignature, "skip-signature", false, "install an old release that has no signature, on its checksum alone; needs --version")
	f.BoolVar(&opts.Check, "check", false, "only print this version and the newest one")
	return cmd
}

// migrateWith runs 'migrate' of the program at path with the global flags of cmd,
// when they name a database that exists.
func migrateWith(cmd *cobra.Command, path string) error {
	if !config.NamesDatabase(configOptions(cmd)) {
		return nil
	}
	cfg, err := loadConfig(cmd)
	if err != nil {
		return err
	}
	if err := store.Exists(cfg.Database); errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	var args []string
	cmd.InheritedFlags().VisitAll(func(f *pflag.Flag) {
		if f.Changed {
			args = append(args, "--"+f.Name+"="+f.Value.String())
		}
	})
	c := exec.CommandContext(cmd.Context(), path, append(args, "migrate")...)
	c.Stdout, c.Stderr = cmd.OutOrStdout(), cmd.ErrOrStderr()
	return c.Run()
}

// updateNotice tells about a newer release before a command runs.
func updateNotice(cmd *cobra.Command, u updater) {
	top := cmd
	for top.HasParent() && top.Parent().HasParent() {
		top = top.Parent()
	}
	switch top.Name() {
	case "self-update", "completion", cobra.ShellCompRequestCmd, cobra.ShellCompNoDescRequestCmd:
		return
	}
	dir, err := os.UserCacheDir()
	if err != nil {
		return
	}
	u.Notice(cmd.Context(), dir, func() bool {
		opts := configOptions(cmd)
		// Without a config file the settings may not load: a bare binary is told too.
		if opts.Path == "" && os.Getenv("ANY_SECRETS_CONFIG") == "" {
			on, err := strconv.ParseBool(cmp.Or(os.Getenv("ANY_SECRETS_UPDATE__NOTICE"), "true"))
			return err == nil && on
		}
		cfg, _, err := config.Load(opts)
		return err == nil && cfg.Update.Notice
	}, cmd.ErrOrStderr())
}
