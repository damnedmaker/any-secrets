# Leaving: getting your secrets out

There is no export command. You leave with SOPS files in git, which your own key opens. A database dump and the master key only let you run any-secrets again.

Run the commands on this page yourself, not through an agent: several of them handle plain values or keys.

## 1. SOPS files in git, with your own key

Every file that `file_edit` wrote is an ordinary [SOPS](https://github.com/getsops/sops) file, encrypted to the tenant's age key and to every `sops.pgp_public_keys` key. You need neither the server, its database nor the master key to read it, only `sops` and one of those private keys:

```sh
sops decrypt app.yaml                                    # your PGP private key, in your GnuPG home
SOPS_AGE_KEY_FILE=age-team-a.key sops decrypt app.yaml   # or the tenant's age key
```

To drop the tenant's age key later: `sops rotate --in-place --rm-age <age_recipient> app.yaml`. any-secrets refuses the file after that.

## 2. Before you stop the server: put everything into files

A secret that no file holds, or holds with an old value, is only in the database. So, for each tenant:

1. Call [`secret_search`](../reference/tools.md#secret_search) without a `query`: it lists every secret with its key names.
2. Call [`file_edit`](../reference/tools.md#file_edit) with `"create": true` to write them into a new file, at most 64 keys in one call:

   ```json
   {"create": true, "content": "leaving: {}\n", "edits": [
     {"op": "set", "path": ["leaving", "demo-database", "password"], "secret": "demo-database", "key": "password"}
   ]}
   ```

3. Run `sops decrypt` on the file with your own key, check that no key is missing, and commit the encrypted file.

Dict entries need none of this: the dict file (`dict.file`) already holds them in plain text.

## 3. Database dump and master key

These bring back the whole store, with every value still sealed. Only any-secrets opens it: keep the release you run, or a newer one. A dump restores into the same `database.driver` only.

SQLite: stop the server, then copy the database file, and `any-secrets.db-wal` if there is one.

PostgreSQL (connection from `PGHOST`, `PGUSER` and `~/.pgpass`, so no password is on the command line):

```sh
pg_dump --format=custom --file=any-secrets.dump any_secrets
createdb any_secrets_restored                        # to restore: into an empty database
pg_restore --exit-on-error --no-owner --dbname=any_secrets_restored any-secrets.dump
```

The master key and the tenants' age keys are not in the dump. With the chart they are in the Secret you made in [step 4](../quickstart/4-run-for-real.md#keys):

```sh
umask 077
kubectl get secret any-secrets-keys -o jsonpath='{.data.master\.key}' | base64 -d >master.key
kubectl get secret any-secrets-keys -o jsonpath='{.data.age-team-a\.key}' | base64 -d >age-team-a.key
```

Keep them apart from the dump: both together read everything. Without the master key the dump is useless.

To run the restored store, give the server the same `master.key`, the same tenant names, each tenant's age key and your dict file.
