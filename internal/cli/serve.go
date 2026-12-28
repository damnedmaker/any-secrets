package cli

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"path/filepath"

	"filippo.io/age"
	"github.com/spf13/cobra"

	"github.com/szymonrychu/any-secrets/internal/api"
	"github.com/szymonrychu/any-secrets/internal/audit"
	"github.com/szymonrychu/any-secrets/internal/auth"
	"github.com/szymonrychu/any-secrets/internal/config"
	"github.com/szymonrychu/any-secrets/internal/crypt"
	"github.com/szymonrychu/any-secrets/internal/domain"
	"github.com/szymonrychu/any-secrets/internal/fileedit"
	"github.com/szymonrychu/any-secrets/internal/mcpserver"
	"github.com/szymonrychu/any-secrets/internal/sopsfile"
	"github.com/szymonrychu/any-secrets/internal/store"
	"github.com/szymonrychu/any-secrets/internal/vault"
)

func newServeCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "serve",
		Short: "Run the HTTP service: MCP and file uploads",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := loadConfig(cmd)
			if err != nil {
				return err
			}
			if err := cfg.ValidateServe(); err != nil {
				return &ConfigError{Err: err}
			}
			return serve(cmd.Context(), cmd, cfg)
		},
	}
}

// serve starts the service and runs it until ctx ends. It listens only when
// everything before has worked.
func serve(ctx context.Context, cmd *cobra.Command, cfg *config.Config) (err error) {
	log := NewLogger(cmd.ErrOrStderr(), cfg.Log.Level, cfg.Log.Format)
	// The audit lines are written whatever log.level says.
	auditLog := NewLogger(cmd.ErrOrStderr(), slog.LevelInfo.String(), cfg.Log.Format)
	record := func(e fileedit.Entry) { audit.Log(auditLog, e) }

	master, keys, tenants, err := readKeys(cfg)
	if err != nil {
		return &ConfigError{Err: err}
	}
	st, err := store.Open(ctx, cfg.Database)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, st.Close()) }()
	v, err := vault.Open(ctx, st, master, tenants)
	if err != nil {
		return err
	}
	dict, err := vault.ReadDict(cfg.Dict.File)
	if err != nil {
		return err
	}
	changes, err := v.Sync(ctx, dict)
	if err != nil {
		return fmt.Errorf("sync the dict: %w", err)
	}
	log.Info("dict synced", "created", changes.Created, "updated", changes.Updated, "deleted", changes.Deleted)
	login, err := auth.New(ctx, cfg.Auth, cfg.Tenancy)
	if err != nil {
		return err
	}
	files := fileedit.New(st, v, keys, cfg.Server.LinksURL, record)
	srv := api.New(api.Options{
		Auth:     login.Authenticate,
		Resource: api.NewProtectedResource(cfg.Server.PublicURL, cfg.Auth.OIDC.Issuer),
		MCP:      mcpserver.Handler(mcpserver.Options{Vault: v, Files: files, Principal: api.PrincipalFrom, Audit: record}),
		Files:    files,
		Ready:    st.Ping,
		Log:      log,
		// Written whatever log.level says, as every audit line.
		Forbidden: func(p domain.Principal) { audit.Refused(auditLog, p) },
	})
	ln, err := net.Listen("tcp", cfg.Server.Listen)
	if err != nil {
		return err
	}
	links, err := net.Listen("tcp", cfg.Server.LinksListen)
	if err != nil {
		return errors.Join(err, ln.Close())
	}
	fctx, stop := context.WithCancel(ctx)
	followed := make(chan struct{})
	// The store is closed only after the last sync.
	defer func() { <-followed }()
	defer stop()
	go func() {
		defer close(followed)
		v.Follow(fctx, cfg.Dict.File, cfg.Dict.Every, log)
	}()
	log.Info("serving", "addr", ln.Addr().String(), "links_addr", links.Addr().String())
	return srv.Serve(ctx, ln, links)
}

// readKeys reads the master key and the keys of every tenant. An age key must be
// that of the tenant's recipient, so that a returned file opens with it. No error
// holds a key.
func readKeys(cfg *config.Config) (*crypt.Master, map[domain.TenantID]sopsfile.Keys, []domain.TenantID, error) {
	raw, err := readKey(cfg, "master.key")
	if err != nil {
		return nil, nil, nil, err
	}
	master, err := crypt.ParseMaster(raw)
	if err != nil {
		return nil, nil, nil, err
	}
	var pgp []sopsfile.PGPKey
	for i, armored := range cfg.SOPS.PGPPublicKeys {
		k, err := sopsfile.ParsePGP(armored)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("sops.pgp_public_keys[%d]: %w", i, err)
		}
		pgp = append(pgp, k)
	}
	keys := map[domain.TenantID]sopsfile.Keys{}
	var tenants []domain.TenantID
	for _, t := range cfg.Tenancy.Tenants {
		raw, err := readKey(cfg, "age-"+t.Name+".key")
		if err != nil {
			return nil, nil, nil, fmt.Errorf("tenant %s: %w", t.Name, err)
		}
		id, err := sopsfile.ParseAge(string(raw))
		if err != nil {
			return nil, nil, nil, fmt.Errorf("tenant %s: %w", t.Name, err)
		}
		want, err := age.ParseX25519Recipient(t.AgeRecipient)
		if err != nil || want.String() != id.Recipient().String() {
			return nil, nil, nil, fmt.Errorf("tenant %s: the age key is not that of age_recipient", t.Name)
		}
		tenant := domain.TenantID(t.Name)
		keys[tenant] = sopsfile.Keys{Identity: id, PGP: pgp}
		tenants = append(tenants, tenant)
	}
	return master, keys, tenants, nil
}

func readKey(cfg *config.Config, name string) ([]byte, error) {
	b, err := os.ReadFile(filepath.Join(cfg.Keys.Dir, name))
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return nil, fmt.Errorf("read the key file %s: %w", name, pe.Err)
	}
	return b, err
}
