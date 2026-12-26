# Changelog

## Unreleased

- Repository frame: configuration, shared types, migrations runner, CI.
- Sealed secret store on SQLite or Postgres, and the `migrate` command.
- OIDC login, tenant choice by header or path, and the HTTP front.
- Helm chart, container image and tag-driven release.
- Stored secrets can be searched, generated (`alnum`, `hex`, `base64`, 16 to 128 characters), regenerated per key and deleted; a wrong master key stops the start.
- Secrets from helm are synced into the store at start and when the mounted file changes.
- Added: editing of one SOPS YAML file (`internal/sopsfile`).
- File edit service with upload links.
- The `serve` command with the MCP tools and one audit line per call and upload.
