# Leaving: getting your secrets out

There is no export command. You leave with SOPS files in git, which your own key opens. A database dump and the master key only let you run any-secrets again.

Run the shell commands on this page yourself, not through an agent: several of them handle plain values or keys. An agent may make the tool calls of step 2 and run the upload command they answer with: neither shows a value.

## 1. SOPS files in git, with your own key

Every file that `file_edit` wrote is an ordinary [SOPS](https://github.com/getsops/sops) file, encrypted to the tenant's age key and to the `sops.pgp_public_keys` of that time. You need neither the server, its database nor the master key to read it, only `sops` and one of those private keys.

Older files may have other PGP recipients. So before you stop the server, try every file with your own key alone, with no tenant key within reach of `sops`:

```sh
for f in app.yaml other.yaml; do sops decrypt "$f" >/dev/null && echo "ok $f" || echo "FAILED $f"; done
```

Add your key to a file that fails: `SOPS_AGE_KEY_FILE=age-team-a.key sops rotate --in-place --add-pgp <fingerprint> app.yaml`. This needs the public key of every PGP recipient of the file in your keyring. any-secrets accepts the file afterwards only if its PGP keys are then exactly those of `sops.pgp_public_keys`.

To drop the tenant's age key later: `sops rotate --in-place --rm-age <age_recipient> app.yaml`, with every remaining PGP public key in your keyring. any-secrets refuses the file after that. Git history does not change: the tenant's key still opens the old commits, so if it may have leaked, change the values themselves.

## 2. Before you stop the server: put everything into files

A secret that no file holds, or holds with an old value, is only in the database. So, for each tenant:

1. Call [`secret_search`](../reference/tools.md#secret_search) without a `query`: it lists every secret with its key names.
2. Write a new file that holds only `leaving: {}`, and call [`file_edit`](../reference/tools.md#file_edit) with `"create": true` and no `content`. Run the upload command of the answer on that file: long ciphertext breaks when a model copies it.

   ```json
   {"create": true, "edits": [
     {"op": "set", "path": ["leaving", "demo-database", "password"], "secret": "demo-database", "key": "password"}
   ]}
   ```

   A call takes at most 64 edits. For more, call again without `create` and run the new command on the file you got. A file also has [size limits](../reference/limits.md): start another one when you reach them.

3. Run `sops decrypt` on each file with your own key, check that no key is missing, and commit the encrypted file.

Dict entries need none of this, but keep their source. The dict Secret that the chart makes from `tenantSecrets.tenants` is removed with the release: keep your encrypted values file, or the Secret you named in `tenantSecrets.existingSecret`.

## 3. Database and master key

These bring back the whole store, with every value still sealed. Only any-secrets opens it: keep the release you run, or a newer one. A copy restores into the same `database.driver` only.

SQLite, run locally: stop the server, then copy the database file, and `any-secrets.db-wal` if there is one.

SQLite on the chart: **removing the release deletes the volume claim, and the database with it**, so copy and check first. The image has no shell, so stop the server and copy through a helper pod. This needs `persistence.enabled` (the default): without it, scaling down already deletes the database. With release name `any-secrets`, one command at a time: if the first `kubectl wait` fails, do not go on, as a copy of a running server's database may be broken.

```sh
ns=example    # the namespace of the release
db=$(mktemp -d "$HOME/any-secrets-db.XXXXXX")    # new and empty, outside any git checkout
kubectl scale deployment/any-secrets --replicas=0 -n "$ns"
kubectl wait --for=delete pod -l app.kubernetes.io/instance=any-secrets -n "$ns" --timeout=5m    # stop here if this fails
kubectl apply -n "$ns" -f - <<'END'
apiVersion: v1
kind: Pod
metadata: {name: any-secrets-copy}
spec:
  securityContext: {runAsNonRoot: true, runAsUser: 65532, runAsGroup: 65532, fsGroup: 65532, seccompProfile: {type: RuntimeDefault}}
  containers:
    - name: copy
      image: busybox
      command: [sleep, "3600"]
      securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
      volumeMounts: [{name: data, mountPath: /data}]
  volumes:
    - {name: data, persistentVolumeClaim: {claimName: any-secrets}}
END
kubectl wait --for=condition=Ready pod/any-secrets-copy -n "$ns" --timeout=5m
kubectl cp -n "$ns" any-secrets-copy:/data "$db"
kubectl exec -n "$ns" any-secrets-copy -- ls -l /data
ls -l "$db"    # check: the same files with the same sizes
kubectl delete pod any-secrets-copy -n "$ns"
```

PostgreSQL (connection from `PGHOST`, `PGUSER` and `~/.pgpass`, so no password is on the command line):

```sh
pg_dump --format=custom --file=any-secrets.dump any_secrets
createdb any_secrets_restored                        # to restore: into an empty database
pg_restore --exit-on-error --no-owner --dbname=any_secrets_restored any-secrets.dump
```

The master key and the tenants' age keys are not in the database. With the chart they are in the Secret you made in [step 4](../quickstart/4-run-for-real.md#keys):

```sh
umask 077
ns=example
keys=$(mktemp -d "$HOME/any-secrets-keys.XXXXXX")    # new and empty, outside any git checkout
kubectl get secret any-secrets-keys -n "$ns" -o jsonpath='{.data.master\.key}' | base64 -d >"$keys/master.key"
kubectl get secret any-secrets-keys -n "$ns" -o jsonpath='{.data.age-team-a\.key}' | base64 -d >"$keys/age-team-a.key"
test -s "$keys/master.key" && test -s "$keys/age-team-a.key" && echo ok || echo "a key is missing"
```

Keep them apart from the database copy: both together read everything. Without the master key the copy is useless.

To run the restored store, give the server the same `master.key`, the same tenant names, each tenant's age key, your dict and the same `sops.pgp_public_keys`: it refuses files with other recipients.
