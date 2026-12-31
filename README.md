# any-secrets

**Let an agent put a password into an encrypted file in git without ever seeing it.**

## Why

An agent that edits your deployment repository needs to put passwords into it, and whatever it reads lands in its transcript. any-secrets is an MCP server that keeps the values: the agent names a secret and a YAML path, hands over a [SOPS](https://github.com/getsops/sops) file and gets it back with the value inside, still encrypted. It protects against accidents and leaks into transcripts, **not against a hostile agent that decides where a value goes**: [what it does not protect against](docs/how-it-works.md#what-it-does-not-protect-against).

```mermaid
flowchart LR
  P[person] -- dict file --> S
  A[agent] -- "name, path, encrypted file" --> S[any-secrets]
  S -- encrypted file --> A
  A -- commit --> G[(git)]
  S --> D[(database, sealed values)]
  S -- one line per call --> L[audit log]
```

## What you get

- [Random values made by the server](docs/reference/tools.md#secret_generate), and [no tool that returns or takes one](docs/reference/tools.md)
- [Edits of one SOPS YAML file](docs/reference/tools.md#file_edit), inline or through a one-time upload link
- [Secrets a person declares](docs/quickstart/3-known-value.md) in a file of the deployment
- [One audit line per call](docs/how-it-works.md#audit)
- [Tenants](docs/how-it-works.md#secrets-and-tenants) by OIDC group, each with its own keys
- A [Helm chart](docs/quickstart/4-run-for-real.md), on SQLite or PostgreSQL

## Quick start

With Go and a clone of this repository, no cluster and no real key:

```sh
CGO_ENABLED=0 go build -o bin/ ./cmd/any-secrets ./tools/any-secrets-demo
export PATH="$PWD/bin:$PATH"
```

This block is not run in CI as written: CI builds into a temporary folder. `init` below fails when `try` already exists: if you ran these commands before, skip them, or start over: stop the server (`kill %1`) and `rm -rf try`.

```sh ci
any-secrets-demo init try
any-secrets-demo serve try 2>try/server.log &
any-secrets-demo call try secret_generate '{"name":"demo-database","keys":{"password":{}}}'
any-secrets-demo call try file_edit '{"create":true,"content":"app:\n  name: demo\n","edits":[{"op":"set","path":["app","password"],"secret":"demo-database","key":"password"}]}' try/app.yaml
grep 'password: ENC' try/app.yaml | cut -c1-44
```

![Terminal: the password line of the file, encrypted](docs/images/local-file.svg)

```text
$ grep 'password: ENC' try/app.yaml | cut -c1-44
    password: ENC[AES256_GCM,data:F0nTtJVjf+
```

What this does: [step 1](docs/quickstart/1-local-file.md). Then: [step 2, an agent does the same](docs/quickstart/2-agent.md).

### What a real install needs

Required: an OIDC issuer, TLS in front, a database (SQLite or PostgreSQL), a master key, an age key per tenant and a PGP public key. Optional: Kubernetes and Helm, PostgreSQL, declared secrets. Details: [step 4](docs/quickstart/4-run-for-real.md).

### Check a release

From v0.4.0 the image, the Helm chart and the release files are signed by this repository's release workflow. With cosign 3, set the version you use; each command fails unless the signature matches:

```sh
version=0.4.0
signer="--certificate-identity=https://github.com/damnedmaker/any-secrets/.github/workflows/release.yml@refs/tags/v$version"
issuer="--certificate-oidc-issuer=https://token.actions.githubusercontent.com"

cosign verify "$signer" "$issuer" "ghcr.io/damnedmaker/any-secrets:$version"
cosign verify "$signer" "$issuer" "ghcr.io/damnedmaker/charts/any-secrets:$version"

base="https://github.com/damnedmaker/any-secrets/releases/download/v$version"
curl -fsSLO "$base/checksums.txt" -O "$base/checksums.txt.sigstore.json"
cosign verify-blob "$signer" "$issuer" --bundle checksums.txt.sigstore.json checksums.txt
```

Then `sha256sum --check --ignore-missing checksums.txt` checks the zips and software lists (`*.sbom.json`) you downloaded. The image carries its software list as a BuildKit SBOM attestation.

### Update

From v0.5.0 `any-secrets self-update` replaces a release binary with the newest one, after checking its signature. Once a day the program looks for a newer release and says so on stderr; `update.notice: false` turns that off. [Update the binary](docs/guides/migration.md#update-the-binary)

## When not to use it

- Your agents are hostile, or run code beside the decryption keys: [why](docs/how-it-works.md#what-it-does-not-protect-against).
- Your secrets are not in SOPS YAML files with one document: [limits](docs/reference/limits.md).
- You have no OIDC issuer, or a person should type a value into a tool: [there is none](docs/quickstart/3-known-value.md).
- You want a general secret manager that applications read from at run time.

## Documentation

[The numbered path](docs/README.md): local file, agent, known value, real run. Then [how it works](docs/how-it-works.md), [tools](docs/reference/tools.md), [configuration](docs/reference/configuration.md), [limits](docs/reference/limits.md).

## Other any projects

- [any-rag](https://github.com/damnedmaker/any-rag): shared document memory and search for agents
- [any-sdd](https://github.com/damnedmaker/any-sdd): specs, decisions and tasks that agents and people share
- [any-agents-session-operator](https://github.com/damnedmaker/any-agents-session-operator): Claude Code sessions as Kubernetes objects
- [any-agents-matrix-connector](https://github.com/damnedmaker/any-agents-matrix-connector): talk to an agent from a Matrix room
- [any-skills](https://github.com/damnedmaker/any-skills): serves skills to agents over MCP

## Development

`mise install`, then `mise run test`, `lint` and `check:hygiene`. See [AGENTS.md](AGENTS.md).

## License

Apache-2.0, see [LICENSE](LICENSE).
