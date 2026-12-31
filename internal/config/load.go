package config

import (
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/go-viper/mapstructure/v2"
	"github.com/knadh/koanf/providers/confmap"
	"github.com/knadh/koanf/providers/structs"
	"github.com/knadh/koanf/v2"
	"go.yaml.in/yaml/v3"
)

const (
	envPrefix = "ANY_SECRETS_"
	envPath   = "ANY_SECRETS_CONFIG"
	// envTestPostgres is read by tests only and is not a config key.
	envTestPostgres = "ANY_SECRETS_TEST_POSTGRES_URL"
)

// Options controls Load.
type Options struct {
	// Path is the config file (--config); empty means ANY_SECRETS_CONFIG, and none when that is empty too.
	Path string
	// Flags holds the command-line overrides keyed by flag name, see FlagKeys.
	Flags map[string]string
}

// FlagKeys maps override flag names to config key paths.
var FlagKeys = map[string]string{
	"log-level":    "log.level",
	"log-format":   "log.format",
	"database-url": "database.url",
}

// NamesDatabase reports whether opts or ENV can hold a database URL. There is no
// default one, so without it no command opens a database.
func NamesDatabase(opts Options) bool {
	return opts.Path != "" || opts.Flags["database-url"] != "" || os.Getenv(envPath) != "" || os.Getenv(envPrefix+"DATABASE__URL") != ""
}

// Load merges defaults, the config file, ENV and flags (later wins), decodes strictly and
// validates. It also returns the sorted names of ANY_SECRETS_* ENV variables that were
// ignored because they are not config keys (never their values); the caller reports them.
func Load(opts Options) (*Config, []string, error) {
	k := koanf.New(".")
	defaults, err := structs.Provider(Default(), "koanf").Read()
	if err != nil {
		return nil, nil, err
	}
	if err := k.Load(confmap.Provider(defaults, "."), nil); err != nil {
		return nil, nil, err
	}
	path := opts.Path
	if path == "" {
		path = os.Getenv(envPath)
	}
	// sources are the variable names the file's ${VAR} references use.
	sources := map[string]bool{}
	note := ""
	if path != "" {
		doc, err := readFile(path, sources)
		if err != nil {
			return nil, nil, err
		}
		if err := k.Load(confmap.Provider(doc, "."), nil); err != nil {
			return nil, nil, err
		}
		note = " (" + path + ")"
	}
	env, ignored := envOverrides(os.Environ(), sources)
	if err := k.Load(confmap.Provider(env, "."), nil); err != nil {
		return nil, nil, err
	}
	flags := map[string]any{}
	for name, v := range opts.Flags {
		if key, ok := FlagKeys[name]; ok {
			flags[key] = v
		}
	}
	if err := k.Load(confmap.Provider(flags, "."), nil); err != nil {
		return nil, nil, err
	}

	var cfg Config
	var md mapstructure.Metadata
	err = k.UnmarshalWithConf("", &cfg, koanf.UnmarshalConf{
		Tag: "koanf",
		DecoderConfig: &mapstructure.DecoderConfig{
			Result:     &cfg,
			TagName:    "koanf",
			Metadata:   &md,
			DecodeHook: mapstructure.ComposeDecodeHookFunc(mapstructure.StringToSliceHookFunc(","), mapstructure.StringToTimeDurationHookFunc(), mapstructure.StringToBoolHookFunc()),
		},
	})
	if err != nil {
		return nil, nil, fmt.Errorf("decode config%s: %w: %w", note, ErrInvalid, err)
	}
	if len(md.Unused) > 0 {
		unused := slices.Sorted(slices.Values(md.Unused))
		return nil, nil, fmt.Errorf("decode config%s: %w: unknown config key(s): %s", note, ErrInvalid, strings.Join(unused, ", "))
	}
	if err := cfg.Validate(); err != nil {
		return nil, nil, err
	}
	return &cfg, ignored, nil
}

// readFile parses one YAML file, records its ${VAR} names in sources and expands them.
func readFile(path string, sources map[string]bool) (map[string]any, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w: %w", ErrInvalid, err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse %s: %w: %w", path, ErrInvalid, err)
	}
	for _, m := range varRe.FindAllSubmatch(raw, -1) {
		sources[string(m[1])] = true
	}
	expandAll(doc)
	return doc, nil
}

// envOverrides turns ANY_SECRETS_A__B=v into a.b=v. Only names with a "__" nesting
// separator are config keys. Other ANY_SECRETS_* names are not keys when they are
// ANY_SECRETS_CONFIG, ANY_SECRETS_TEST_POSTGRES_URL or a ${VAR} source in the config file;
// the rest are returned as ignored (sorted), so typos can be reported.
func envOverrides(environ []string, sources map[string]bool) (map[string]any, []string) {
	out := map[string]any{}
	var ignored []string
	for _, kv := range environ {
		name, val, _ := strings.Cut(kv, "=")
		if !strings.HasPrefix(name, envPrefix) {
			continue
		}
		if !strings.Contains(name, "__") {
			if name != envPath && name != envTestPostgres && !sources[name] {
				ignored = append(ignored, name)
			}
			continue
		}
		key := strings.ReplaceAll(strings.ToLower(strings.TrimPrefix(name, envPrefix)), "__", ".")
		out[key] = val
	}
	slices.Sort(ignored)
	return out, ignored
}

// varOpen opens a ${VAR} reference.
const varOpen = "${"

var varRe = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}`)

// expand replaces ${VAR} and ${VAR:-default}; the default applies when VAR is unset or empty.
func expand(s string) string {
	return varRe.ReplaceAllStringFunc(s, func(m string) string {
		name, def, _ := strings.Cut(m[len(varOpen):len(m)-1], ":-")
		if v := os.Getenv(name); v != "" {
			return v
		}
		return def
	})
}

// expandAll expands strings in place inside maps and slices; it returns the
// expanded value, which differs from v only when v is a string.
func expandAll(v any) any {
	switch t := v.(type) {
	case string:
		return expand(t)
	case map[string]any:
		for k, e := range t {
			t[k] = expandAll(e)
		}
	case []any:
		for i, e := range t {
			t[i] = expandAll(e)
		}
	}
	return v
}
