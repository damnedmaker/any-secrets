# Tools

Served as MCP over streamable HTTP at `/mcp` and `/t/<tenant>/mcp`, with an OIDC bearer token. No tool returns a value or takes one. Arguments a tool does not have are refused. Limits and error codes: [limits](limits.md).

## secret_search

`query` (optional): part of a name or description, case ignored; empty lists all. Answers `secrets`, each with `name`, `description`, `keys`, `origin` (`generated` or `helm`), `version` and `updated_at`.

## secret_generate

Stores a new secret with random values made by the server. `name`: 1 to 128 of `A-Z a-z 0-9 _ . -`. `description` (optional): one line of at most 300 characters. `keys`: 1 to 32, each name (same form) mapped to `{length, charset}`: length 16 to 128, default 32; charset `alnum` (default), `hex` or `base64` (letters, digits, `+`, `/`). Answers `name`, `keys`, `origin`, `version`.

## secret_regenerate

`name`, `keys` (list of key names): new values of the same length and charset. For generated secrets only.

## secret_delete

`name`: deletes a generated secret.

Files already written keep the old value after a regenerate or delete, until `file_edit` runs again.

## file_edit

Puts values into a SOPS encrypted YAML file, all edits in one write.

| Argument | Meaning |
|---|---|
| `content` | the encrypted file; left out, the answer is a link |
| `create` | `true`: the content is a plaintext YAML skeleton without secret values |
| `edits` | 1 to 64 edits |

Each edit has `op` (`set` or `remove`) and `path` (map keys as strings, list indexes as numbers, the first a key). A `set` takes `secret` and either `key` or `pattern`, text around `{key}` placeholders of that secret, such as `postgres://app:{password}@db.example.test/app`. `base64: true` encodes the result, for the `data:` block of a Kubernetes Secret. A missing map on the way is made; a list item must exist.

```json
{"edits": [
  {"op": "set", "path": ["data", "password"], "secret": "demo-database", "key": "password", "base64": true},
  {"op": "remove", "path": ["app", "oldPassword"]}
]}
```

The answer is `content`, or without it `command` and `expires_at`:

```sh
curl -sS --fail-with-body --data-binary @FILE https://secrets.example.test/files/EXAMPLE-TOKEN -o FILE.new && mv FILE.new FILE
```

Replace `FILE` with the path of the file. Prefer this: long ciphertext copied by a model breaks. The link needs no login, works once and for 10 minutes, a failed upload included; a failure leaves the error code in `FILE.new`. Links are kept in memory, so a restart ends them.

Comments are kept, with exceptions: some, for example after an empty map, are lost by the YAML library. A call with `content` then answers with a `note`.
