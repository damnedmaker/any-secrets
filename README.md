# any-secrets

An MCP server that puts stored secrets into SOPS files without showing them.

An agent names a secret, a key and a YAML path and hands over an encrypted file; it gets the file back with the value inside, still encrypted. No tool returns a value or takes one.

## Run it

`any-secrets serve --config config.yaml` serves on `server.listen`:

| Path | What | Login |
|---|---|---|
| `/mcp`, `/t/<tenant>/mcp` | MCP over streamable HTTP | OIDC bearer token |
| `/files/<token>` | one upload of a file | the link |
| `/healthz`, `/readyz` | health and readiness | none |

A caller belongs to the tenants whose `groups` its token holds, and picks one with the header `X-Any-Secrets-Tenant` or the path; with one tenant it needs neither. Tools have no tenant argument.

The directory `keys.dir` holds `master.key` (base64 of 32 random bytes) and one `age-<tenant>.key` per tenant (one `AGE-SECRET-KEY` line, the identity of the tenant's `age_recipient`). The dict file (`dict.file`) holds the secrets the deployment declares:

```yaml
tenants:
  team-a:
    mail-relay:
      description: Login of the example mail relay
      keys:
        username: example-user
        password: not-a-real-password
```

It is read at start and when it changes. Replace it atomically (write beside it and rename, as Kubernetes does): a half written file is read as it is. `helm` owns its entries: tools cannot change them, and an entry removed from the file is deleted.

## Tools

| Tool | What |
|---|---|
| `secret_search` | names, descriptions, key names, origin, version; an empty `query` lists all |
| `secret_generate` | stores random values made by the server: `keys` maps a name to `{length, charset}`, charsets `alnum` (default), `hex`, `base64`, length 16 to 128, default 32 |
| `secret_regenerate` | new values for keys of a generated secret |
| `secret_delete` | deletes a generated secret |
| `file_edit` | puts values into a SOPS encrypted YAML file |

Files already written keep the old value after a regenerate or delete, until `file_edit` runs again.

`file_edit` takes a list of edits, applied in one write:

```json
{
  "content": "<encrypted YAML, left out to get a link>",
  "create": false,
  "edits": [
    {"op": "set", "path": ["data", "password"], "secret": "demo-database", "key": "password", "base64": true},
    {"op": "set", "path": ["app", "databaseUrl"], "secret": "demo-database", "pattern": "postgres://app:{password}@db.example.test/app"},
    {"op": "remove", "path": ["app", "oldPassword"]}
  ]
}
```

`path` holds map keys (strings) and list indexes (numbers). `base64` is for the `data:` block of a Kubernetes Secret and applies after the pattern. With `create: true` the content is a plaintext YAML skeleton without secret values.

Every encrypted line changes with each edit, so a diff does not show which value changed; the audit line does. Comments are kept, with exceptions: some comments, for example after an empty map, are lost by the YAML library. The answer of a call with `content` then has a `note`.

### The link

Without `content` the answer is a command:

```sh
curl -sS --fail-with-body --data-binary @FILE https://secrets.example.test/files/EXAMPLE-TOKEN -o FILE.new && mv FILE.new FILE
```

Replace `FILE` with the path of your file. This is the safe way: long ciphertext copied by a model breaks. The link works once and for 10 minutes, a failed upload included; a failure leaves the error code in `FILE.new`. Links are kept in memory, so a restart ends them.

## Error codes

A tool error is a fixed code, at times with a place such as `edits[1]`; an upload answers `{"error": "<code>", "at": "<place>"}`.

| Code | Meaning |
|---|---|
| `forbidden` | no such tenant for this caller |
| `not_found` | no such secret or key in this tenant |
| `helm_owned` | the secret is declared by the deployment |
| `name_taken` | a secret of this name exists |
| `invalid_input` | an argument is wrong |
| `too_large` | the file, a value or the request is over a limit |
| `invalid_file` | not a YAML file that can be edited |
| `several_documents` | the file holds more than one YAML document |
| `rules_refused` | the file has encryption rules other than the default |
| `recipients_refused` | the file is not one of this tenant |
| `bad_path` | an edit cannot be applied at its path |
| `decrypt_failed` | the file does not decrypt or its MAC does not match |
| `file_changed` | somebody edited the encrypted file by hand: ask the owner to encrypt it again |
| `link_gone` | the link was used or has ended |
| `internal` | a fault of the server |

## Limits

- One request to `/mcp` is at most 1 MiB, one file at most 256 KiB.
- A call holds at most 64 edits, a path 32 parts, a `keys` argument 32 keys.
- 8 MCP requests are worked on at once; the others wait.
- A tenant has at most 16 MCP requests being read, waiting or worked on; the next one gets 503 at once.
- A JSON-RPC batch is refused with 400.
- A tenant generates at most 500 secrets, else `too_large` at `name`; the dict is not limited by this.
- A request must arrive within 30 s; this does not end a call that runs. Request and answer together end after 60 s, so a client that does not read its answer is cut off.
- A file holds at most 5,000 YAML nodes and comment lines together.
- 4 files are worked on at once; the others wait.
- 100 open links per tenant, the oldest is dropped; the request a link keeps is at most 64 KiB.
- An upload must send its body within 30 s.

## Audit

Every tool call and upload writes one `audit` log line with `tool`, `by`, `sub`, `tenant`, `secrets` (with version), `paths`, `link`, `result`, and `lost_comments` when there are any. An upload with an unknown link has no caller. A valid login refused for its tenant has a line too, with `by`, `sub`, the refused tenant and `forbidden`. Requests refused before a tool is reached (no login, unknown tool, broken JSON, a batch, the 503) have none. These lines are written whatever `log.level` says. They never hold a value, file content or a link token.

## What it does not protect against

- **A hostile agent that decides where a value goes.** One that puts a value into a ConfigMap, an environment variable or a pod it controls can read it after the deploy. The server cannot see what a path means. If a pipeline runs branch code beside the decryption keys, review does not stop it either. It protects against accidents, transcripts and careless handling: put into a tenant only what its agents may misuse, and read the audit log.
- Someone who reads the database together with the master key, or the Secrets of its namespace, reads everything.
- The length of a value can be seen in its ciphertext (part of the SOPS format).
- A file the server has not written yet can be probed for small facts (is a value a number, are two list items equal), never a value. Versions of a file from before the server's first write can always be probed, small facts only.
- A stolen link can be used up. It returns only ciphertext.
- A sibling service that receives an agent's token can replay it for as long as it lives.
- An old database row of a secret put back whole is not noticed.

The pod needs a memory limit: the chart sets none by default (`resources: {}`).

## Going back

Remove the MCP server from the agents, then the deployment. The files stay ordinary SOPS files and keep working with the PGP keys alone. Generated secrets are lost with the database or the master key; values already written stay in their files.

## Configuration

One YAML file, named by `--config` or `ANY_SECRETS_CONFIG`. See [examples/config.yaml](examples/config.yaml). Every key can also be set from the environment with `__` as the nesting separator, for example `ANY_SECRETS_LOG__LEVEL`, and `${VAR}` or `${VAR:-default}` expands inside the file's strings. `config show` prints the effective configuration with the database URL redacted. The Helm chart is in [charts/any-secrets](charts/any-secrets).

## License

Apache-2.0, see [LICENSE](LICENSE).
