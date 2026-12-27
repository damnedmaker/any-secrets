# How it works

An agent names a secret, a key and a YAML path and hands over an encrypted file. It gets the file back with the value inside, still encrypted. No tool returns a value or takes one.

## Secrets and tenants

A **secret** is a name with one or more keys. Its values are sealed in the database (SQLite or PostgreSQL) under a key of the tenant, which is wrapped by the master key. It is either `generated` (the server made random values) or `helm` (declared in the dict file by a person).

A **tenant** is a separate set of secrets with its own age key. A caller belongs to the tenants whose `groups` its token holds, and picks one with the header `X-Any-Secrets-Tenant` or the path `/t/<tenant>/mcp`; with one such tenant it needs neither. Tools have no tenant argument.

## The file

[SOPS](https://github.com/getsops/sops) encrypts the values of a YAML file and leaves the keys readable. any-secrets writes each file for the tenant's age key and every `sops.pgp_public_keys` key, under a new data key on every edit. So every encrypted line changes, and the diff does not show which value did.

Before it decrypts a file it has written before, it compares it with what it remembers of it. A file whose encrypted parts were changed by hand is refused with `file_changed`.

## Audit

Every tool call and upload writes one `audit` log line with `tool`, `by`, `sub`, `tenant`, `secrets` (with version), `paths`, `link`, `result`, and `lost_comments` when there are any. An upload with an unknown link has no caller. A valid login refused for its tenant has a line too, with `by`, `sub`, the refused tenant and `forbidden`. Requests refused before a tool is reached (no login, unknown tool, broken JSON, a batch, the 503) have none. The lines never hold a value, file content or a link token.

## What it does not protect against

- **A hostile agent that decides where a value goes.** One that puts a value into a ConfigMap, an environment variable or a pod it controls can read it after the deploy. The server cannot see what a path means. If a pipeline runs branch code beside the decryption keys, review does not stop it either. It protects against accidents, transcripts and careless handling: put into a tenant only what its agents may misuse, and read the audit log.
- Someone who reads the database together with the master key, or the Secrets of its namespace, reads everything.
- The length of a value can be seen in its ciphertext (part of the SOPS format).
- A file the server has not written yet can be probed for small facts (is a value a number, are two list items equal), never a value. Versions of a file from before the server's first write can always be probed, small facts only.
- A stolen link can be used up. It returns only ciphertext.
- A sibling service that receives an agent's token can replay it for as long as it lives.
- An old database row of a secret put back whole is not noticed.

It edits SOPS YAML files with one document only. The pod needs a memory limit: the chart sets none by default (`resources: {}`). See also the [limits](reference/limits.md).
