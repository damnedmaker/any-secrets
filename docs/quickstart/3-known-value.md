# Step 3: a value a person knows

Builds on: [step 2](2-agent.md)

New here: the dict, the file of secrets that a person writes.

Some values cannot be generated: a password another system gave you. **No tool and no command takes a value.** A person writes it into the dict file (`dict.file`), which the server reads at start and when it changes. Here it is `try/tenants.yaml`, with a made-up value for `team-a`, the [tenant](../how-it-works.md#secrets-and-tenants) (a separate set of secrets) of this try; replace the file in one move, as a half written one is read as it is:

```sh ci
cat >try/tenants.new <<'DICT'
tenants:
  team-a:
    mail-relay:
      description: Login of the example mail relay
      keys:
        password: not-a-real-password
DICT
mv try/tenants.new try/tenants.yaml
sleep 3
any-secrets-demo call try secret_search '{"query":"mail"}'
```

![Terminal: the search finds the dict entry, without a value](../images/known-value.svg)

```text
$ any-secrets-demo call try secret_search '{"query":"mail"}' |
  grep -E '"(name|origin|version)"'
      "name": "mail-relay",
      "origin": "helm",
      "version": 1
```

The search shows the entry with `"origin": "helm"` (the name of dict entries, whether Helm wrote the file or you did) and no value. It goes into a file like any other secret:

```sh ci
any-secrets-demo call try file_edit "{\"create\":true,\"content\":\"mail: {}\\n\",\"edits\":[{\"op\":\"set\",\"path\":[\"mail\",\"password\"],\"secret\":\"mail-relay\",\"key\":\"password\"}]}" try/mail.yaml
```

The dict file holds the values in plain text, so keep it where only the server and the person can read it. Tools cannot change or delete its entries; removing an entry from the file deletes it.

Next: [step 4, running it for real](4-run-for-real.md). Stop the local server with `kill %1`.
