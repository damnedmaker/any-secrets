# any-secrets agent instructions

MCP server that puts stored secrets into SOPS files without showing them. Single Go binary, Linux.
Read `MEMORY.md` (decisions, with dates and reasons) before working. `ROADMAP.md` is human-owned: do not edit it.

This repository is public: no real tenant, host, person, fingerprint, age recipient or secret, also not in commits and pull request texts. Use `team-a`, `team-b`, `example.test` and `example.com`. Keys for tests are made while the test runs. No directory named `secrets`.

## Layout

- `cmd/any-secrets`: main; maps errors to exit codes (78 config, 1 runtime, 2 usage)
- `internal/cli`: cobra commands (version, config, migrate, serve); `serve` wires the packages
- `internal/config`: typed config, loader, validation
- `internal/domain`: principal, refusal codes, name rules
- `internal/auth`: OIDC bearer verifier, tenant choice (`authtest`: in-test issuer)
- `internal/api`: HTTP front, mounts `/mcp` and `POST /files/{token}`
- `internal/mcpserver`: the MCP tools
- `internal/fileedit`: joins secrets, the register of returned files and `sopsfile`; upload links
- `internal/sopsfile`: edits one SOPS YAML file from an untrusted caller
- `internal/vault`: stored secrets and the helm dict
- `internal/store`, `internal/crypt`: tables and sealing
- `internal/audit`: the audit line
- `internal/migrations`: goose migrations for SQLite and Postgres
- `internal/selfupdate`: finds, verifies (Sigstore) and installs a release; nothing of any-secrets in it, the other any-* tools carry a copy
- `internal/version`: build info injected via ldflags
- `tools/any-secrets-demo`: quickstart helper (test keys, loopback issuer, one MCP call); never for a deployment
- `tools/any-secrets-same`: says by its exit code whether two SOPS files hold the same values, for `test:upgrade`
- `docs/`: `README.md` is the numbered path; `quickstart`, `guides`, `reference`, `how-it-works.md`; the `sh ci` blocks run in `check:hygiene`

## Rules

- No tool answer, error, log line or link holds a value, its hash or its length. No tool takes a plaintext value.
- All sops calls live in `internal/sopsfile`.

## Commands

    mise install
    mise run test
    mise run test:race       # cgo on, needs a C compiler
    mise run test:postgres   # needs ANY_SECRETS_TEST_POSTGRES_URL
    mise run test:dex        # sign-in through a real Dex (needs Docker; CI test job)
    mise run test:upgrade    # previous release tag -> this tree -> previous release, when a migration was added or changed
    mise run lint
    mise run fmt
    mise run licenses
    mise run vuln
    mise run check:hygiene
    mise run docs:screenshots   # pictures of docs/images

Build with `CGO_ENABLED=0`.

## Releasing

Every release of this CLI has `self-update`, and the binaries out there depend on it: keep the zip names, `checksums.txt`, `checksums.txt.sigstore.json`, the workflow name `release.yml` and the tags `vX.Y.Z` as they are, or older binaries cannot update.

## Conventions

- TDD; test observable behaviour only, one test per behaviour, table-driven variants. No tests of static config or wiring.
- Every new migration, SQLite and Postgres, carries a `-- +goose Down` section that reverts it (a test fails without one). `00001_init` stays as it is.
- No em dashes, smart quotes, arrows or decorative Unicode. Plain hyphens and straight quotes.
- Conventional commit titles. Update `CHANGELOG.md` under `## Unreleased` and `MEMORY.md` for non-obvious decisions.
- Before each commit: `gitleaks git --pre-commit --staged --redact --no-banner`. Never skip hooks.
- GitHub Actions are pinned by full commit SHA with a version comment.
