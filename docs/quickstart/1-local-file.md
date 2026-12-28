# Step 1: a test key and a made-up value in a local file

Builds on: nothing

New here: a secret is stored under a name, and a file gets its value without anyone seeing it.

You need Linux, Go (the version in [go.mod](../../go.mod)), a clone of this repository and the free loopback ports 7894, 7895 and 7896. No cluster, no login provider and no real key.

Install: build the server and the quickstart helper, from the root of the clone:

```sh
CGO_ENABLED=0 go build -o bin/ ./cmd/any-secrets ./tools/any-secrets-demo
export PATH="$PWD/bin:$PATH"
```

This block is not run in CI as written: CI builds into a temporary folder.

any-secrets only answers callers with a token of an OIDC issuer (a login server that signs tokens, such as Keycloak), and has no command that edits a file by itself. So the helper `any-secrets-demo` makes test keys, runs a throwaway issuer on your machine and makes the MCP calls. It is for this quickstart, never for a deployment.

`init` fails when `try` already exists. If you ran these commands before, skip to [step 2](2-agent.md), or start over: stop the server (`kill %1`) and `rm -rf try`.

```sh ci
any-secrets-demo init try
any-secrets-demo serve try 2>try/server.log &
any-secrets-demo call try secret_generate '{"name":"demo-database","keys":{"password":{}}}'
any-secrets-demo call try file_edit '{"create":true,"content":"app:\n  name: demo\n","edits":[{"op":"set","path":["app","password"],"secret":"demo-database","key":"password"}]}' try/app.yaml
grep 'password: ENC' try/app.yaml | cut -c1-44
```

The server made the value: `secret_generate` answers with the name, the key names and the version, never the value. The file holds it encrypted:

![Terminal: the password line of the file, encrypted](../images/local-file.svg)

```text
$ grep 'password: ENC' try/app.yaml | cut -c1-44
    password: ENC[AES256_GCM,data:F0nTtJVjf+
```

The file is an ordinary [SOPS](../how-it-works.md#the-file) file. Before you use any of this, read [what it does not protect against](../how-it-works.md#what-it-does-not-protect-against).

Next: [step 2, an agent does the same over MCP](2-agent.md). Leave the server running.
