package vault

import (
	"context"
	"strings"
	"time"

	"github.com/damnedmaker/any-secrets/internal/domain"
	"github.com/damnedmaker/any-secrets/internal/store"
)

// Info is what a caller learns about a secret: never a value.
type Info struct {
	Name, Description string
	Keys              []string
	Origin            string
	Version           int
	UpdatedAt         time.Time
}

func info(s store.Secret) Info {
	return Info{Name: s.Name, Description: s.Description, Keys: s.Keys, Origin: string(s.Origin), Version: s.Version, UpdatedAt: s.UpdatedAt}
}

// Search lists, by name, the secrets of p's tenant whose name or description
// holds query, ignoring case. An empty query lists all.
func (v *Vault) Search(ctx context.Context, p domain.Principal, query string) ([]Info, error) {
	query = strings.ToLower(query)
	var out []Info
	err := v.store.Read(ctx, func(tx *store.Tx) error {
		all, err := tx.Secrets(ctx, p.TenantID)
		for _, s := range all {
			if strings.Contains(strings.ToLower(s.Name), query) || strings.Contains(strings.ToLower(s.Description), query) {
				out = append(out, info(s))
			}
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}
