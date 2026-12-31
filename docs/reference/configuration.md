# Configuration and command line

One YAML file, named by `--config` or `ANY_SECRETS_CONFIG` ([example](../../examples/config.yaml)). Later wins: defaults, the file, environment, flags. Every key but `tenancy.tenants` (a list, set in the file only) can be set from the environment with `__` between levels, such as `ANY_SECRETS_LOG__LEVEL`; `${VAR}` and `${VAR:-default}` expand inside the file's strings. Unknown keys are refused.

| Key | Default | Meaning |
|---|---|---|
| `database.driver` | `sqlite` | `sqlite` or `postgres` |
| `database.url` | none, required | SQLite `file:` URL or `postgres://` URL |
| `database.unsafe_allow_newer_schema` | `false` | unsafe: start on a database that a newer release has migrated, which may damage data; off, such a start fails |
| `log.level` | `info` | `debug`, `info`, `warn` or `error` |
| `log.format` | `text` | `text` or `json` |
| `auth.oidc.issuer` | none, required | https URL; http only on a loopback host |
| `auth.oidc.audience` | none, to serve | expected token audience |
| `auth.oidc.token_type_check` | `bearer` | `bearer` requires the claim `typ` to be `Bearer`; `none` also accepts a token without `typ`, for providers that send none (Dex), and then an ID token without `typ` with the audience is accepted as an access token; any other `typ` stays refused; issuer, audience, signature and times are verified either way |
| `auth.claims.groups` | `groups` | claim with the group names, or a dotted path such as `realm_access.roles` |
| `tenancy.tenants[].name` | at least one tenant | 1 to 64 of `a-z 0-9 - _` |
| `tenancy.tenants[].groups` | required | token groups admitted to the tenant |
| `tenancy.tenants[].age_recipient` | to serve | public X25519 age key, one per tenant |
| `server.listen` | `127.0.0.1:8080` | listen address of MCP and health |
| `server.public_url` | none, to serve | https URL, used in OAuth metadata |
| `server.links_listen` | `127.0.0.1:8081` | listen address of the upload links, which serves nothing else |
| `server.links_url` | none, to serve | https URL, used in upload links |
| `sops.pgp_public_keys` | to serve, at least one | armored PGP public keys that can also open every file |
| `keys.dir` | `/etc/any-secrets/keys` | holds `master.key` (base64 of 32 random bytes) and `age-<tenant>.key` (one `AGE-SECRET-KEY` line) |
| `dict.file` | empty: no dict | file of declared secrets |
| `dict.every` | `15s` | how often it is read, at least `1s` |
| `update.notice` | `true` | look for a newer release on GitHub at most once a day and tell about it on stderr; only release and `go install` builds look, and nothing is sent but the request for the release page |

## The dict file

```yaml
tenants:
  team-a:
    mail-relay:
      description: Login of the example mail relay
      keys:
        username: example-user
        password: not-a-real-password
```

It must have the key `tenants`. Replace it atomically (write beside it and rename, as Kubernetes does). The server owns nothing else: an entry removed from the file is deleted, and a name that a generated secret already has refuses the whole dict.

## Command line

| Command | What |
|---|---|
| `any-secrets serve` | the service |
| `any-secrets config validate` | load and check the config (not what only `serve` needs); exit 78 when invalid |
| `any-secrets config show` | print the effective config, the database URL redacted |
| `any-secrets migrate` | apply database migrations and exit |
| `any-secrets migrate down <version>` | revert the migrations after `<version>` and exit, see [going back](../guides/migration.md#go-back-to-an-older-version) |
| `any-secrets self-update` | replace the binary with a signed release, see [update the binary](../guides/migration.md#update-the-binary); flags `--check`, `--version X.Y.Z`, `--allow-downgrade`, `--skip-signature` |
| `any-secrets version` | build information |

Flags: `--config`, `--log-level`, `--log-format`, `--database-url`, `-o text|json` (for `config validate`, `migrate` and `migrate down`). Exit codes: 1 runtime, 2 usage, 78 configuration.

## HTTP paths

Two listeners, with the same timeouts and limits. `/files/<token>` is served on `server.links_listen` only, every other path on `server.listen` only.

| Path | What | Login |
|---|---|---|
| `/mcp`, `/t/<tenant>/mcp` | MCP over streamable HTTP | OIDC bearer token |
| `/api/v1/version` | `GET`: `{"version":"X.Y.Z"}`, the release the server runs (`dev` for a build without one). A caller who belongs to several tenants must send the `X-Any-Secrets-Tenant` header | OIDC bearer token |
| `/files/<token>` | one upload of a file | the link |
| `/healthz`, `/readyz` | health and readiness | none |
| `/.well-known/oauth-protected-resource` | OAuth resource metadata | none |

The Helm chart is in [charts/any-secrets](../../charts/any-secrets); its values are commented in `values.yaml`.
