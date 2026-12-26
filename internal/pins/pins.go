// Package pins imports one package of every module the service will use, so
// that go.mod holds them all before the packages that use them exist. It is
// deleted when the service is wired together.
package pins

import (
	_ "filippo.io/age"
	_ "github.com/ProtonMail/go-crypto/openpgp"
	_ "github.com/coreos/go-oidc/v3/oidc"
	_ "github.com/getsops/sops/v3"
	_ "github.com/getsops/sops/v3/aes"
	_ "github.com/getsops/sops/v3/age"
	_ "github.com/getsops/sops/v3/config"
	_ "github.com/getsops/sops/v3/logging"
	_ "github.com/getsops/sops/v3/pgp"
	_ "github.com/getsops/sops/v3/stores/yaml"
	_ "github.com/go-jose/go-jose/v4"
	_ "github.com/go-jose/go-jose/v4/jwt"
	_ "github.com/google/jsonschema-go/jsonschema"
	_ "github.com/jackc/pgx/v5/stdlib"
	_ "github.com/modelcontextprotocol/go-sdk/mcp"
	_ "github.com/pressly/goose/v3"
	_ "go.yaml.in/yaml/v3"
	_ "golang.org/x/crypto/sha3"
	_ "google.golang.org/grpc"
	_ "modernc.org/sqlite"
)
