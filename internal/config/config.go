// Package config defines the typed configuration, its loader and validation.
package config

import (
	"errors"
	"time"
)

// Config is the single source of truth for every setting.
type Config struct {
	Database Database `koanf:"database" yaml:"database"` // Store selection.
	Log      Log      `koanf:"log" yaml:"log"`           // Logging.
	Auth     Auth     `koanf:"auth" yaml:"auth"`         // Authentication.
	Tenancy  Tenancy  `koanf:"tenancy" yaml:"tenancy"`   // Tenants.
	Server   Server   `koanf:"server" yaml:"server"`     // HTTP server.
	SOPS     SOPS     `koanf:"sops" yaml:"sops"`         // Encryption of the files.
	Keys     Keys     `koanf:"keys" yaml:"keys"`         // Private keys of the server.
	Dict     Dict     `koanf:"dict" yaml:"dict"`         // Secrets declared by the deployment.
	Update   Update   `koanf:"update" yaml:"update"`     // Updates of the program.
}

// ErrInvalid marks an error caused by invalid configuration.
var ErrInvalid = errors.New("invalid config")

// Database selects the store: sqlite or postgres.
type Database struct {
	Driver string `koanf:"driver" yaml:"driver"` // Store backend: sqlite or postgres.
	URL    string `koanf:"url" yaml:"url"`       // Database URL; a sqlite file: URL or a postgres:// URL.

	UnsafeAllowNewerSchema bool `koanf:"unsafe_allow_newer_schema" yaml:"unsafe_allow_newer_schema"` // Unsafe: start on a database that a newer release has migrated, which may damage data. Off, such a start fails.
}

// Log configures the stderr logger.
type Log struct {
	Level  string `koanf:"level" yaml:"level"`   // Log level: debug, info, warn or error.
	Format string `koanf:"format" yaml:"format"` // Log format: text or json.
}

// Auth configures OIDC and claim mapping.
type Auth struct {
	OIDC   OIDC   `koanf:"oidc" yaml:"oidc"`     // OIDC identity provider.
	Claims Claims `koanf:"claims" yaml:"claims"` // Claim mapping.
}

// OIDC identifies the identity provider.
type OIDC struct {
	Issuer   string `koanf:"issuer" yaml:"issuer"`     // OIDC issuer URL (https, or http on a loopback host).
	Audience string `koanf:"audience" yaml:"audience"` // Expected token audience.

	TokenTypeCheck string `koanf:"token_type_check" yaml:"token_type_check"` // bearer requires the typ claim "Bearer" of a Keycloak access token; none also accepts a token without typ, for providers that send none (Dex), and then an ID token without typ with the audience is accepted as an access token; any other typ value stays refused. Issuer, audience, signature and times are verified either way.
}

// Values of auth.oidc.token_type_check.
const (
	TokenTypeBearer = "bearer"
	TokenTypeNone   = "none"
)

// Claims names the token claim that carries groups.
type Claims struct {
	Groups string `koanf:"groups" yaml:"groups"` // Token claim that carries the group names: a top-level claim name, else a dotted path such as realm_access.roles.
}

// Tenancy declares the tenants.
type Tenancy struct {
	Tenants []Tenant `koanf:"tenants" yaml:"tenants"` // Tenants; a caller selects one of those its groups admit.
}

// Tenant declares one tenant.
type Tenant struct {
	Name         string   `koanf:"name" yaml:"name"`                   // Tenant id: lowercase letters, digits, - and _, at most 64 characters; unique.
	Groups       []string `koanf:"groups" yaml:"groups"`               // Token groups admitted to the tenant; at least one.
	AgeRecipient string   `koanf:"age_recipient" yaml:"age_recipient"` // Public age key the tenant's files are encrypted to.
}

// Server configures the HTTP listeners.
type Server struct {
	Listen      string `koanf:"listen" yaml:"listen"`             // HTTP listen address of MCP and health.
	PublicURL   string `koanf:"public_url" yaml:"public_url"`     // Externally visible base URL, used in OAuth metadata.
	LinksListen string `koanf:"links_listen" yaml:"links_listen"` // HTTP listen address of the upload links, and nothing else.
	LinksURL    string `koanf:"links_url" yaml:"links_url"`       // Externally visible base URL of the upload links.
}

// SOPS configures who else can open the files.
type SOPS struct {
	PGPPublicKeys []string `koanf:"pgp_public_keys" yaml:"pgp_public_keys"` // Armored PGP public keys every file is encrypted to besides the tenant's age key.
}

// Keys locates the private keys of the server.
type Keys struct {
	Dir string `koanf:"dir" yaml:"dir"` // Directory of the master key and the age key of each tenant.
}

// Dict configures the file of secrets declared by the deployment.
type Dict struct {
	File  string        `koanf:"file" yaml:"file"`   // The file; empty means there are none.
	Every time.Duration `koanf:"every" yaml:"every"` // How often the file is read for changes, at least 1s.
}

// Update configures how the program tells about its own releases.
type Update struct {
	Notice bool `koanf:"notice" yaml:"notice"` // Look for a newer release on GitHub at most once a day and tell about it on stderr. Only release and go install builds look; nothing is sent but the request for the release page.
}

// Default returns the configuration used when nothing else is set.
func Default() Config {
	return Config{
		Database: Database{Driver: "sqlite"},
		Log:      Log{Level: "info", Format: "text"},
		Auth:     Auth{OIDC: OIDC{TokenTypeCheck: TokenTypeBearer}, Claims: Claims{Groups: "groups"}},
		Server:   Server{Listen: "127.0.0.1:8080", LinksListen: "127.0.0.1:8081"},
		Keys:     Keys{Dir: "/etc/any-secrets/keys"},
		Dict:     Dict{Every: 15 * time.Second},
		Update:   Update{Notice: true},
	}
}
