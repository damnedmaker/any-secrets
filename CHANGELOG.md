# Changelog

## v0.5.0 - 2026-12-31

- `any-secrets self-update` replaces the binary with the newest release, or the one of `--version`, after checking the Sigstore signature and the checksum; `--check` only prints the versions. After an update it migrates the database of the configuration if there is one. It refuses in a container, and for `go install` and development builds. [Update](docs/guides/migration.md#update-the-binary)
- Release and `go install` binaries look for a newer release on GitHub at most once a day and print one line on stderr. `update.notice: false` (env `ANY_SECRETS_UPDATE__NOTICE`) turns it off.
- Docs: step 4 makes an X25519 age key with `age-keygen -pq=false`; the post-quantum key of age 1.4 is rejected.

## v0.4.0 - 2026-12-30

- The image, the Helm chart and `checksums.txt` are signed with cosign (keyless); the README says how to check them. The image has the label `io.modelcontextprotocol.server.name`.
- CI: checkouts that push nothing keep no token.
- Docs: each need of a real install is marked required or optional.
- Go module path is now `github.com/damnedmaker/any-secrets`; `go install` with the new path works from this release on.

## v0.3.1 - 2026-12-29

- Images and chart are published to `ghcr.io/damnedmaker/any-secrets` and `ghcr.io/damnedmaker/charts/any-secrets`.

## v0.3.0 - 2026-12-29

- `GET /api/v1/version` (with a login) answers `{"version":"X.Y.Z"}`, the release the server runs.
- Docs: how to leave: SOPS files with your own key, database dump and master key.
- `auth.oidc.token_type_check`: `bearer` (default, as before) requires the claim `typ` to be `Bearer`; `none` also accepts a token without `typ`, for providers that send none, such as Dex, and still refuses every other value. With `none` an ID token without `typ` issued for the audience is accepted as an access token; issuer, audience, signature and times are still verified.

## v0.2.0 - 2026-12-29

- CI: a change that adds or edits a migration is tested as an upgrade from the previous release and back (`mise run test:upgrade`).
- `any-secrets migrate down <version>` takes the database down to a schema version. Every migration after 1 carries a Down section; schema 1 is forward-only.
- Breaking: upload links are served on a listener of their own (`server.links_listen`, chart `service.linksPort`, 8081) and are gone from the main one. `server.links_url` is required to serve and is the address in the link: route it to the new port.
- Docs: a migration guide for upgrades and for moving a local database to a shared deployment.
- Docs: the docs index shows a picture.

- Documentation: how it works and a reference under `docs/`.
- Documentation: a shorter README and a numbered path under `docs/`.
- Documentation: a local quickstart (`tools/any-secrets-demo`, for trying out only).
- Documentation: terminal pictures of the path, written by `mise run docs:screenshots`.

### Changed

- **Breaking:** a release refuses to start on a database that a newer release has migrated, naming both schema versions. `database.unsafe_allow_newer_schema` (chart value `database.unsafeAllowNewerSchema`) starts anyway and may damage data. On PostgreSQL, a pod of the older release that restarts in the middle of a rollout is refused.

### Fixed

- The warning that the database is newer, and other messages of packages without a logger of their own, follow `log.level` and `log.format`.

## v0.1.0 - 2026-12-26

First release: an MCP server that puts stored secrets into SOPS files without showing them.

- Five MCP tools: `secret_search`, `secret_generate`, `secret_regenerate`, `secret_delete` and `file_edit`. No tool returns a value or takes one.
- `file_edit` changes one SOPS YAML file and gives it back encrypted. Without the file content it answers with an upload link that works once, for 10 minutes.
- Secrets declared by the deployment (the helm dict) are synced at start and on change; tools cannot change them.
- OIDC login, one group per tenant.
- Values are sealed in the store, on SQLite or an external Postgres.
- One audit log line per tool call and upload, without values.
- Helm chart `oci://ghcr.io/szymonrychu/charts/any-secrets` and image `ghcr.io/szymonrychu/any-secrets` (linux amd64 and arm64).
- Read [the limits](docs/reference/limits.md) and [what it does not protect against](docs/how-it-works.md#what-it-does-not-protect-against) before use.
