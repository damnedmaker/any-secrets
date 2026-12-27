# Memory

Decisions and dead ends, newest last, one dated entry each.

- 2026-12-26: the frame was cut from any-skills at 8b71463: web UI, CLI client, login, local mode, config discovery and roles are gone.
- 2026-12-26: `auth.oidc.issuer` is always required, since there is no mode without login; plain http is accepted on a loopback host only, for tests.
- 2026-12-26: the migration directories are embedded with `dir/*`, so the `.gitkeep` files let the package build before the first SQL file; the schema tests skip until then.
- 2026-12-26: `go.yaml.in/yaml/v3` is v3.0.6, not v3.0.4: goose requires it.
- 2026-12-26: go-jose v4.1.9 deprecates `ParseSigned`; `ParseSignedCompact` is used.
- 2026-12-26: the HTTP front sets no body size limit; the MCP and file handlers bound their own.
- 2026-12-26: the stored formats (HKDF info `any-secrets/1/<name>`, length-prefixed associated data) must never change. `PutTenantKey` and `PutFile` never replace a row. Secret ids are hex of 16 random bytes made by the caller, never used twice.
- 2026-12-26: `secrets.version` rises with each change of values or keys; a value carries the version it was written at, which is part of the associated data.
- 2026-12-26: the only checksum annotation of the chart is over the ConfigMap: one over the dict would be an unsalted hash of its values.
- 2026-12-26: the dict Secret is mounted as a directory (a subPath mount gets no updates); the config file uses subPath because a change rolls the pod and the mount sits beside the key directories.
- 2026-12-26: the dict file must have the key `tenants`; a missing, unreadable or empty file never counts as an empty dict.
- 2026-12-26: the dict file must be replaced atomically: `Follow` reads it at any moment, and a half written file that parses deletes entries.
- 2026-12-26: sops binds a comment to its place, so `Seal` encrypts again until the positions are stable. Reading in sops is quadratic in the keys of a map, hence 5,000 YAML nodes and comment lines per file.
- 2026-12-26: the register check of `fileedit` stays between `Load` and `Decrypt`; without it a guessed value is accepted.
- 2026-12-26: `mcpserver` registers tools with the low-level `AddTool` and decodes the arguments itself: the typed `AddTool` of the SDK answers a schema failure before the handler, with text that quotes the arguments and no audit line. The SDK gets a logger that discards, as it logs method errors.
- 2026-12-26: audit lines have their own logger at info, so `log.level` cannot turn them off.
- 2026-12-26: the lists of a tool call are refused over their limit before their entries are decoded, and 8 MCP requests are worked on at once: 1 MiB of empty edits, 8 at once, took over 1 GiB.
- 2026-12-26: `http.Server.ReadTimeout` is 30 s, since a request without a login had no body deadline. It does not end the context of a running call.
- 2026-12-26: one tenant can slow down another, as the 4 file slots are shared (a small edit waited 9 s behind 100 large ones). Left as it is.
- 2026-12-26: a generated secret whose name the dict declares later stops the dict of all tenants, and the next start ("the dict has names of generated secrets"). Left as the spec says; the owner deletes the secret.
- 2026-12-26: `http.Server.WriteTimeout` is 60 s: without it clients that do not read their answers keep all 8 places.
- 2026-12-26: a JSON-RPC batch is refused (it ran all its calls in one of the 8 places), a tenant has at most 16 requests in the MCP handler and generates at most 500 secrets (a search answers with all of them).
- 2026-12-27: the quickstart needs the helper `tools/any-secrets-demo` with its own test issuer: the server answers only callers with an OIDC token and has no command that edits a file.
