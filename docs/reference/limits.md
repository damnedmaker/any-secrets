# Limits and error codes

## Limits

- One request to `/mcp` is at most 1 MiB, one file at most 256 KiB, read or written.
- A call holds at most 64 edits, a path 32 parts, a `keys` argument 32 keys, a pattern 4096 characters.
- A file is one YAML document with a map at its root, at most 32 levels deep, without anchors, and holds at most 5,000 YAML nodes and comment lines together.
- No map key may end in `_unencrypted`, and only the default SOPS encryption rules are accepted.
- 8 MCP requests are worked on at once; the others wait.
- A tenant has at most 16 MCP requests being read, waiting or worked on; the next one gets 503 at once.
- A JSON-RPC batch is refused with 400.
- A tenant generates at most 500 secrets, else `too_large` at `name`; the dict is not limited by this.
- A request must arrive within 30 s; this does not end a call that runs. Request and answer together end after 60 s.
- 4 files are worked on at once; the others wait.
- 100 open links per tenant, the oldest is dropped; the request a link keeps is at most 64 KiB.
- An upload must send its body within 30 s.
- A token's `exp` and `nbf` are read with 30 s of leeway; signing keys of the issuer are fetched at most every 30 s.

## Error codes

A tool error is a fixed code, at times with a place such as `edits[1]`; an upload answers `{"error": "<code>", "at": "<place>"}`.

| Code | Meaning |
|---|---|
| `forbidden` | no such tenant for this caller |
| `not_found` | no such secret or key in this tenant |
| `helm_owned` | the secret is declared in the dict |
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
