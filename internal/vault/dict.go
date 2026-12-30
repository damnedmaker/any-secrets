package vault

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/damnedmaker/any-secrets/internal/crypt"
	"github.com/damnedmaker/any-secrets/internal/domain"
	"github.com/damnedmaker/any-secrets/internal/store"
)

// helmAuthor is the author of everything Sync writes.
const helmAuthor = "helm"

// The parser's own errors quote the file, so none of them is passed on.
var errNotYAML = errors.New("the dict is not valid YAML")

// Entry is one secret of the helm dict.
type Entry struct {
	Description string            `yaml:"description"`
	Keys        map[string]string `yaml:"keys"`
}

// Dict is the helm dict: the entries of each tenant by name.
type Dict map[domain.TenantID]map[string]Entry

// ReadDict reads the dict file. No path is the empty dict; a file that cannot
// be read is an error, never an empty dict.
func ReadDict(path string) (Dict, error) {
	if path == "" {
		return Dict{}, nil
	}
	content, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read the dict: %w", err)
	}
	return parseDict(content)
}

// parseDict parses the content of a dict file. It wants the key tenants, so that
// an empty or foreign file does not delete every entry.
func parseDict(content []byte) (Dict, error) {
	var file struct {
		Tenants Dict `yaml:"tenants"`
	}
	dec := yaml.NewDecoder(bytes.NewReader(content))
	dec.KnownFields(true)
	if err := dec.Decode(&file); err != nil && !errors.Is(err, io.EOF) {
		return nil, errNotYAML
	}
	// What follows a document separator would otherwise count as removed.
	if err := dec.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return nil, errors.New("the dict must be one document")
	}
	if file.Tenants == nil {
		return nil, errors.New("the dict has no tenants")
	}
	return file.Tenants, nil
}

// Changes are the secrets a sync touched, each as "tenant/name".
type Changes struct{ Created, Updated, Deleted []string }

// checkDict refuses a dict that cannot be stored as a whole. A name that is not
// valid is not repeated: after a slip in the YAML it can be a value.
func (v *Vault) checkDict(d Dict) error {
	for _, t := range slices.Sorted(maps.Keys(d)) {
		switch {
		case !domain.ValidName(string(t)):
			return errors.New("the dict has an unknown tenant")
		case !slices.Contains(v.tenants, t):
			return fmt.Errorf("the dict has the unknown tenant %s", t)
		}
		for _, name := range slices.Sorted(maps.Keys(d[t])) {
			if !domain.ValidName(name) {
				return fmt.Errorf("tenant %s: an entry name is not valid", t)
			}
			at := fmt.Sprintf("tenant %s, entry %s", t, name)
			e := d[t][name]
			switch {
			case !domain.ValidDescription(e.Description):
				return fmt.Errorf("%s: the description is not valid", at)
			case len(e.Keys) == 0:
				return fmt.Errorf("%s: no keys", at)
			}
			for _, key := range slices.Sorted(maps.Keys(e.Keys)) {
				if !domain.ValidName(key) {
					return fmt.Errorf("%s: a key name is not valid", at)
				}
				if e.Keys[key] == "" {
					return fmt.Errorf("%s, key %s: the value is empty", at, key)
				}
			}
		}
	}
	return nil
}

// Sync makes the helm entries of every tenant those of d, all or nothing. A name
// that a generated secret has refuses the whole dict.
func (v *Vault) Sync(ctx context.Context, d Dict) (Changes, error) {
	if err := v.checkDict(d); err != nil {
		return Changes{}, err
	}
	var out Changes
	err := v.store.Tx(ctx, func(tx *store.Tx) error {
		out = Changes{}
		var taken []string
		for _, t := range slices.Sorted(maps.Keys(v.keys)) {
			stored, err := tx.Secrets(ctx, t)
			if err != nil {
				return err
			}
			have := map[string]store.Secret{}
			for _, s := range stored {
				have[s.Name] = s
				if _, wanted := d[t][s.Name]; wanted || s.Origin != store.OriginHelm {
					continue
				}
				if err := tx.DeleteSecret(ctx, t, s.ID); err != nil {
					return err
				}
				out.Deleted = append(out.Deleted, string(t)+"/"+s.Name)
			}
			for _, name := range slices.Sorted(maps.Keys(d[t])) {
				full := string(t) + "/" + name
				s, known := have[name]
				switch {
				case !known:
					if err := v.create(ctx, tx, t, name, d[t][name]); err != nil {
						return err
					}
					out.Created = append(out.Created, full)
				case s.Origin != store.OriginHelm:
					taken = append(taken, full)
				default:
					changed, err := v.update(ctx, tx, t, s, d[t][name])
					if err != nil {
						return err
					}
					if changed {
						out.Updated = append(out.Updated, full)
					}
				}
			}
		}
		if len(taken) > 0 {
			return fmt.Errorf("the dict has names of generated secrets: %s", strings.Join(taken, ", "))
		}
		return nil
	})
	if err != nil {
		return Changes{}, err
	}
	return out, nil
}

// create stores a new helm entry.
func (v *Vault) create(ctx context.Context, tx *store.Tx, t domain.TenantID, name string, e Entry) error {
	s := store.Secret{ID: newID(), Name: name, Description: e.Description, Origin: store.OriginHelm, Version: 1, Author: helmAuthor}
	if err := tx.InsertSecret(ctx, t, s); err != nil {
		return err
	}
	for _, key := range slices.Sorted(maps.Keys(e.Keys)) {
		if err := v.put(ctx, tx, t, s, key, e.Keys[key]); err != nil {
			return err
		}
	}
	return nil
}

// update brings the stored helm entry s to e and reports whether it wrote. A key
// whose value is the same keeps its version and ciphertext.
func (v *Vault) update(ctx context.Context, tx *store.Tx, t domain.TenantID, s store.Secret, e Entry) (bool, error) {
	values, err := tx.Values(ctx, t, s.ID)
	if err != nil {
		return false, err
	}
	same := map[string]bool{}
	removed := false
	for _, val := range values {
		want, wanted := e.Keys[val.Key]
		if !wanted {
			if err := tx.DeleteValue(ctx, t, s.ID, val.Key); err != nil {
				return false, err
			}
			removed = true
			continue
		}
		plain, err := v.open(t, s, val)
		if err != nil {
			return false, err
		}
		same[val.Key] = string(plain) == want
	}
	next := s
	next.Description, next.Author = e.Description, helmAuthor
	if removed || slices.ContainsFunc(slices.Collect(maps.Keys(e.Keys)), func(k string) bool { return !same[k] }) {
		next.Version++
	}
	if next.Version == s.Version && next.Description == s.Description {
		return false, nil
	}
	for _, key := range slices.Sorted(maps.Keys(e.Keys)) {
		if same[key] {
			continue
		}
		if err := v.put(ctx, tx, t, next, key, e.Keys[key]); err != nil {
			return false, err
		}
	}
	return true, tx.UpdateSecret(ctx, t, next)
}

// put seals the value of key, written at the version of s.
func (v *Vault) put(ctx context.Context, tx *store.Tx, t domain.TenantID, s store.Secret, key, plain string) error {
	k, err := v.key(t)
	if err != nil {
		return err
	}
	sealed := k.Seal(crypt.Ref{Tenant: t, SecretID: s.ID, Key: key, Version: s.Version}, []byte(plain))
	return tx.PutValue(ctx, t, s.ID, store.Value{Key: key, Version: s.Version, Sealed: sealed})
}
