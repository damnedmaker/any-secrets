package vault_test

import (
	"bytes"
	"context"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/szymonrychu/any-secrets/internal/domain"
	"github.com/szymonrychu/any-secrets/internal/store"
	"github.com/szymonrychu/any-secrets/internal/vault"
)

func entry(description string, kv ...string) vault.Entry {
	e := vault.Entry{Description: description, Keys: map[string]string{}}
	for i := 0; i < len(kv); i += 2 {
		e.Keys[kv[i]] = kv[i+1]
	}
	return e
}

func syncDict(t *testing.T, v *vault.Vault, d vault.Dict) vault.Changes {
	t.Helper()
	ch, err := v.Sync(ctx, d)
	if err != nil {
		t.Fatal(err)
	}
	return ch
}

// stored is a secret of team-a with its sealed values.
func stored(t *testing.T, e env, name string) (store.Secret, map[string]store.Value) {
	t.Helper()
	var s store.Secret
	values := map[string]store.Value{}
	if err := e.store.Read(ctx, func(tx *store.Tx) (err error) {
		if s, err = tx.Secret(ctx, teamA, name); err != nil {
			return err
		}
		all, err := tx.Values(ctx, teamA, s.ID)
		for _, v := range all {
			values[v.Key] = v
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return s, values
}

func TestSync(t *testing.T) {
	e := setup(t)
	other := entry("", "token", "fake-token")
	for _, step := range []struct {
		name     string
		dict     map[string]vault.Entry
		changes  vault.Changes
		version  int
		versions map[string]int    // of the values of "relay"
		kept     []string          // keys whose ciphertext stays
		values   map[string]string // of "relay"
	}{
		{
			name:     "create",
			dict:     map[string]vault.Entry{"relay": entry("Relay", "host", "fake-host", "token", "fake-1"), "other": other},
			changes:  vault.Changes{Created: []string{"team-a/other", "team-a/relay"}},
			version:  1,
			versions: map[string]int{"host": 1, "token": 1},
			values:   map[string]string{"host": "fake-host", "token": "fake-1"},
		},
		{
			name:     "unchanged",
			dict:     map[string]vault.Entry{"relay": entry("Relay", "host", "fake-host", "token", "fake-1"), "other": other},
			version:  1,
			versions: map[string]int{"host": 1, "token": 1},
			kept:     []string{"host", "token"},
			values:   map[string]string{"host": "fake-host", "token": "fake-1"},
		},
		{
			name:     "description only",
			dict:     map[string]vault.Entry{"relay": entry("Mail relay", "host", "fake-host", "token", "fake-1"), "other": other},
			changes:  vault.Changes{Updated: []string{"team-a/relay"}},
			version:  1,
			versions: map[string]int{"host": 1, "token": 1},
			kept:     []string{"host", "token"},
			values:   map[string]string{"host": "fake-host", "token": "fake-1"},
		},
		{
			name:     "update one key",
			dict:     map[string]vault.Entry{"relay": entry("Mail relay", "host", "fake-host", "token", "fake-2"), "other": other},
			changes:  vault.Changes{Updated: []string{"team-a/relay"}},
			version:  2,
			versions: map[string]int{"host": 1, "token": 2},
			kept:     []string{"host"},
			values:   map[string]string{"host": "fake-host", "token": "fake-2"},
		},
		{
			name:     "remove a key",
			dict:     map[string]vault.Entry{"relay": entry("Mail relay", "token", "fake-2"), "other": other},
			changes:  vault.Changes{Updated: []string{"team-a/relay"}},
			version:  3,
			versions: map[string]int{"token": 2},
			kept:     []string{"token"},
			values:   map[string]string{"token": "fake-2"},
		},
		{
			name:     "delete",
			dict:     map[string]vault.Entry{"relay": entry("Mail relay", "token", "fake-2")},
			changes:  vault.Changes{Deleted: []string{"team-a/other"}},
			version:  3,
			versions: map[string]int{"token": 2},
			kept:     []string{"token"},
			values:   map[string]string{"token": "fake-2"},
		},
	} {
		var before map[string]store.Value
		if len(step.kept) > 0 {
			_, before = stored(t, e, "relay")
		}
		got := syncDict(t, e.vault, vault.Dict{teamA: step.dict})
		if !slices.Equal(got.Created, step.changes.Created) || !slices.Equal(got.Updated, step.changes.Updated) ||
			!slices.Equal(got.Deleted, step.changes.Deleted) {
			t.Errorf("%s: changes = %+v, want %+v", step.name, got, step.changes)
		}
		s, after := stored(t, e, "relay")
		if s.Version != step.version || s.Author != "helm" || s.Origin != store.OriginHelm || s.Description != step.dict["relay"].Description {
			t.Errorf("%s: secret = %+v", step.name, s)
		}
		versions := map[string]int{}
		for k, v := range after {
			versions[k] = v.Version
		}
		if !maps.Equal(versions, step.versions) {
			t.Errorf("%s: value versions = %v, want %v", step.name, versions, step.versions)
		}
		for _, k := range step.kept {
			if !bytes.Equal(before[k].Sealed, after[k].Sealed) {
				t.Errorf("%s: ciphertext of %s changed", step.name, k)
			}
		}
		if got := resolve(t, e.vault, teamA, "relay").Values; !maps.Equal(got, step.values) {
			t.Errorf("%s: values differ", step.name)
		}
	}
}

func TestNameConflictChangesNothing(t *testing.T) {
	e := setup(t)
	syncDict(t, e.vault, vault.Dict{teamA: {"old": entry("", "token", "fake-1")}})
	generate(t, e.vault, alice, "taken", "", map[string]vault.KeySpec{"token": {}})
	generate(t, e.vault, bob, "also-taken", "", map[string]vault.KeySpec{"token": {}})
	before := resolve(t, e.vault, teamA, "taken")

	_, err := e.vault.Sync(ctx, vault.Dict{
		teamA: {"new": entry("", "token", "fake-2"), "taken": entry("", "token", "fake-3")},
		teamB: {"also-taken": entry("", "token", "fake-4")},
	})
	if err == nil || !strings.Contains(err.Error(), "team-a/taken") || !strings.Contains(err.Error(), "team-b/also-taken") {
		t.Errorf("Sync = %v", err)
	}
	if got := names(t, e.vault, alice, ""); !slices.Equal(got, []string{"old", "taken"}) {
		t.Errorf("secrets = %v", got)
	}
	if got := resolve(t, e.vault, teamA, "taken"); !maps.Equal(got.Values, before.Values) {
		t.Error("the generated secret changed")
	}
}

func TestEmptyDictRemovesHelmEntriesAndMissingFileDoesNot(t *testing.T) {
	e := setup(t)
	syncDict(t, e.vault, vault.Dict{
		teamA: {"relay": entry("", "token", "fake-1")},
		teamB: {"relay": entry("", "token", "fake-2")},
	})
	generate(t, e.vault, alice, "mine", "", map[string]vault.KeySpec{"token": {}})
	missing := filepath.Join(t.TempDir(), "tenants.yaml")

	if _, err := vault.ReadDict(missing); err == nil {
		t.Error("a missing file was read")
	}
	log := follow(t, e.vault, missing)
	eventually(t, func() bool { return strings.Contains(log.String(), "dict") })
	time.Sleep(50 * time.Millisecond)
	if n := strings.Count(log.String(), "\n"); n != 1 {
		t.Errorf("%d log lines for one failure", n)
	}
	if got := names(t, e.vault, alice, ""); !slices.Equal(got, []string{"mine", "relay"}) {
		t.Errorf("secrets = %v", got)
	}

	// A tenant that left the config keeps its key, but the dict may not name it.
	v, err := vault.Open(ctx, e.store, master(t, "m"), []domain.TenantID{teamA})
	if err != nil {
		t.Fatal(err)
	}
	_, err = v.Sync(ctx, vault.Dict{teamB: {"relay": entry("", "token", "fake-3")}})
	if err == nil || !strings.Contains(err.Error(), "unknown tenant team-b") {
		t.Errorf("Sync with a removed tenant = %v", err)
	}

	d, err := vault.ReadDict("")
	if err != nil {
		t.Fatal(err)
	}
	got := syncDict(t, v, d)
	if !slices.Equal(got.Deleted, []string{"team-a/relay", "team-b/relay"}) {
		t.Errorf("deleted = %v", got.Deleted)
	}
	if got := names(t, e.vault, alice, ""); !slices.Equal(got, []string{"mine"}) {
		t.Errorf("secrets = %v", got)
	}
}

func TestAgentsCannotChangeHelmEntries(t *testing.T) {
	e := setup(t)
	syncDict(t, e.vault, vault.Dict{teamA: {"relay": entry("", "token", "fake-1")}})

	_, err := e.vault.Generate(ctx, alice, "relay", "", map[string]vault.KeySpec{"token": {}})
	wantCode(t, err, domain.CodeNameTaken)
	_, err = e.vault.Regenerate(ctx, alice, "relay", []string{"token"})
	wantCode(t, err, domain.CodeHelmOwned)
	_, err = e.vault.Delete(ctx, alice, "relay")
	wantCode(t, err, domain.CodeHelmOwned)
	if got := resolve(t, e.vault, teamA, "relay"); got.Values["token"] != "fake-1" || got.Version != 1 {
		t.Error("the helm entry changed")
	}
}

type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *logBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// follow runs Follow on path until the test ends and returns its log.
func follow(t *testing.T, v *vault.Vault, path string) *logBuffer {
	t.Helper()
	log := &logBuffer{}
	c, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		v.Follow(c, path, time.Millisecond, slog.New(slog.NewTextHandler(log, nil)))
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("Follow did not end with its context")
		}
	})
	return log
}

func eventually(t *testing.T, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); !ok(); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("timed out")
		}
	}
}

func TestFollowPicksUpAChange(t *testing.T) {
	e := setup(t)
	// Mounted the way Kubernetes does it: a link that is swapped to new content.
	dir := t.TempDir()
	path := filepath.Join(dir, "tenants.yaml")
	n := 0
	mount := func(content string) {
		t.Helper()
		n++
		target := filepath.Join(dir, strings.Repeat("v", n))
		if err := os.WriteFile(target, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, path+".new"); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(path+".new", path); err != nil {
			t.Fatal(err)
		}
	}
	token := func() string {
		r, err := e.vault.Resolve(ctx, teamA, "relay")
		if err != nil {
			return ""
		}
		return r.Values["token"]
	}
	dict := func(value string) string {
		return "tenants:\n  team-a:\n    relay:\n      keys:\n        token: " + value + "\n"
	}

	mount(dict("fake-1"))
	log := follow(t, e.vault, path)
	eventually(t, func() bool { return token() == "fake-1" })
	mount(dict("fake-2"))
	eventually(t, func() bool { return token() == "fake-2" })

	mount(dict("[fake-3"))
	eventually(t, func() bool { return strings.Contains(log.String(), "the dict is not valid YAML") })
	time.Sleep(50 * time.Millisecond)
	if got := strings.Count(log.String(), "the dict is not valid YAML"); got != 1 {
		t.Errorf("the failure was logged %d times", got)
	}
	if token() != "fake-2" || strings.Contains(log.String(), "fake-") {
		t.Errorf("after a broken file: log %q", log)
	}

	// A sync that fails is tried again, so it succeeds once the name is free.
	generate(t, e.vault, alice, "mine", "", map[string]vault.KeySpec{"token": {}})
	mount(dict("fake-4") + "    mine:\n      keys:\n        token: fake-5\n")
	eventually(t, func() bool { return strings.Contains(log.String(), "team-a/mine") })
	if _, err := e.vault.Delete(ctx, alice, "mine"); err != nil {
		t.Fatal(err)
	}
	eventually(t, func() bool { return token() == "fake-4" })
}

func TestSyncErrorsHoldNoValue(t *testing.T) {
	e := setup(t)
	syncDict(t, e.vault, vault.Dict{teamA: {"relay": entry("", "token", "fake-1")}})
	const value = "Zz9value"
	in := func(entry string) string { return "tenants:\n  team-a:\n" + entry }
	good := "    ok:\n      keys:\n        token: " + value + "\n"
	for name, c := range map[string]struct {
		file string
		want []string
	}{
		"broken":          {in("    a:\n      keys:\n        token: [" + value + "\n"), []string{"the dict is not valid YAML"}},
		"wrong type":      {in("    a:\n      keys: " + value + "\n"), []string{"the dict is not valid YAML"}},
		"unknown field":   {in("    a:\n      " + value + ": x\n"), []string{"the dict is not valid YAML"}},
		"value as a key":  {in("    a:\n      keys:\n        " + value + ": x\n        " + value + ": y\n"), []string{"the dict is not valid YAML"}},
		"two documents":   {in(good) + "---\ntenants: {}\n", []string{"one document"}},
		"no tenants":      {"", []string{"no tenants"}},
		"bad key name":    {in("    a:\n      keys: {token:" + value + "}\n"), []string{"team-a", "entry a", "key name"}},
		"bad entry name":  {in("    ? \"a " + value + "\"\n    : {keys: {token: x}}\n"), []string{"team-a", "entry name"}},
		"bad tenant name": {"tenants:\n  \"" + value + " x\": {}\n", []string{"unknown tenant"}},
		"unknown tenant":  {in(good) + "  team-z: {}\n", []string{"unknown tenant team-z"}},
		"bad description": {in("    a:\n      description: \"" + value + "\\t\"\n      keys: {token: x}\n"), []string{"team-a", "entry a", "description"}},
		"no keys":         {in(good + "    a:\n"), []string{"team-a", "entry a", "no keys"}},
		"empty value":     {in(good + "    a:\n      keys:\n        token:\n"), []string{"team-a", "entry a", "key token"}},
	} {
		path := filepath.Join(t.TempDir(), "tenants.yaml")
		if err := os.WriteFile(path, []byte(c.file), 0o600); err != nil {
			t.Fatal(err)
		}
		d, err := vault.ReadDict(path)
		if err == nil {
			_, err = e.vault.Sync(ctx, d)
		}
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if strings.Contains(err.Error(), value) {
			t.Errorf("%s: the error holds the value", name)
		}
		for _, w := range c.want {
			if !strings.Contains(err.Error(), w) {
				t.Errorf("%s: err = %v, want %q in it", name, err, w)
			}
		}
	}
	if got := names(t, e.vault, alice, ""); !slices.Equal(got, []string{"relay"}) {
		t.Errorf("a refused dict changed the secrets: %v", got)
	}
}
