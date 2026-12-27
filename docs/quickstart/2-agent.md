# Step 2: an agent does the same over MCP

Builds on: [step 1](1-local-file.md)

New here: an agent makes the calls, over MCP.

MCP is the protocol by which an agent calls tools. To give the server of step 1 to Claude Code, in the folder you ran step 1 in:

```sh
claude mcp add --transport http any-secrets http://127.0.0.1:7895/mcp --header "Authorization: Bearer $(cat try/token)"
```

This command is not run in CI: it needs Claude Code.

The test token lasts one hour. Then ask it: "Put the key password of demo-database into try/app.yaml at app.secondPassword. In the upload command, replace https://secrets.example.test with http://127.0.0.1:7895."

The agent calls `file_edit` without `content` and gets back a `curl` command that uploads the file and writes the answer over it. One thing differs from a deployment: links are built from `server.public_url`, which must be https, and this local try has no TLS, hence the last sentence of the request. The link keeps long ciphertext out of the model.

The same without an agent:

```sh ci
any-secrets-demo call try file_edit '{"edits":[{"op":"set","path":["app","secondPassword"],"secret":"demo-database","key":"password"}]}' >try/link.json
sed -n 's/.*"command": "\(.*\)",*$/\1/p' try/link.json |
  sed -e 's#https://secrets.example.test#http://127.0.0.1:7895#' -e 's#FILE#try/app.yaml#g' | bash
grep 'secondPassword: ENC' try/app.yaml | cut -c1-50
```

![Terminal: the answer of file_edit, a curl command with a one-time link](../images/agent.svg)

```text
$ any-secrets-demo call try file_edit '{"edits":[{"op":"set","path":["app","secondPassword"],"secret":"demo-database","key":"password"}]}' |
  sed 's#/files/[^ ]*#/files/...#'
{
  "command": "curl -sS --fail-with-body --data-binary @FILE https://secrets.example.test/files/... -o FILE.new && mv FILE.new FILE",
  "expires_at": "2026-12-27T08:39:36Z"
}
```

The link works once, for 10 minutes. See [the file_edit reference](../reference/tools.md#file_edit).

Next: [step 3, a value a person knows](3-known-value.md).
