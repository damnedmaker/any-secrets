# Migration

Two moves: a newer version of any-secrets, and a local database going to a shared deployment.

## What to keep

The database holds the stored secrets, sealed. `master.key` opens them and is not in the database. Back up both, apart from each other: either one alone is of no use. Keep the `age-<tenant>.key` files and the dict file too.

## Upgrade to a newer version

What the code does:

- The database migrations are embedded in the binary. Schema 1 is forward-only; every later migration can be reverted with `migrate down` ([below](#go-back-to-an-older-version)).
- `serve` applies the pending ones at start; `any-secrets migrate` applies them and exits.
- A binary refuses a database that a newer one has migrated: `serve`, `migrate` and the chart's initContainer fail with both schema versions, so a rollback fails at start until the schema is taken down or the backup is restored. The check runs at start only. Releases up to 0.1 have no such check and start on it.
- [`database.unsafe_allow_newer_schema`](../reference/configuration.md) (chart value `database.unsafeAllowNewerSchema`) starts anyway. The older release does not know the newer schema and may damage data, so back up first and turn it off afterwards.

So:

1. Read the [changelog](../../CHANGELOG.md) from your version to the new one.
2. Back up: `pg_dump` for PostgreSQL, or a copy of the SQLite file taken while the server is stopped. Record the schema version: `any-secrets migrate` of the version you run now prints it.
3. Run `helm upgrade` with the new `--version` and your [values file](../quickstart/4-run-for-real.md#install). On a checkout with a pinned `image.tag`, change the tag as well.
4. Check `GET /readyz`.

With SQLite the chart stops the old pod before it starts the new one. With PostgreSQL it rolls: the new pod's `migrate` initContainer changes the schema while the old pod still serves, so scale the Deployment to 0 first if that is not acceptable. A pod of the older release that restarts after the new one has migrated a PostgreSQL database is refused until the rollout finishes.

### Update the binary

For a release binary that you run yourself, from v0.5.0:

```sh
any-secrets self-update --check          # print this version and the newest one
any-secrets self-update                  # install the newest release
any-secrets self-update --version X.Y.Z  # install this one
```

It downloads the zip from GitHub, checks that this repository's release workflow signed `checksums.txt` at that version's tag and that the zip matches, and only then replaces the binary. On any failure the old binary stays. It needs to write to the directory of the binary, reach `github.com`, its download host and `tuf-repo-cdn.sigstore.dev` (the Sigstore keys), and uses no GitHub token. It replaces the file whatever installed it, so mise or Homebrew go on showing the version they installed.

After an update to a newer release the new binary runs `migrate` with the same `--config`, `--database-url` and other global flags, so back up first. It does so for PostgreSQL, or for a SQLite file that exists; it creates no database, and does nothing when no config file and no database URL is given. If the migration fails, the command exits non-zero and the new binary stays. Restart running servers: they keep the old release until then.

- **Container:** refused; update the image. A container is recognised by `/.dockerenv`, `/run/.containerenv`, `/var/run/secrets/kubernetes.io/serviceaccount`, or the variable `container` or `KUBERNETES_SERVICE_HOST`. One where none of these is visible (sudo drops variables) is not detected, and the update is lost with the container.
- **`go install`:** refused; it prints the `go install` command to run.
- **Older release:** refused without `--allow-downgrade`, since it may not open a database that a newer release migrated. Run [`migrate down`](#go-back-to-an-older-version) with the newer binary first. Releases before v0.5.0 have no `self-update` to come back with.
- **Before v0.4.0:** those releases are not signed. `--version X.Y.Z --allow-downgrade --skip-signature` installs one on its checksum alone.

Release and `go install` binaries look for a newer release at most once a day, when a command starts, and print one line on stderr if there is one. With a config file (`--config` or `ANY_SECRETS_CONFIG`) that does not load there is no check. The day is kept in the user cache directory; without a writable one there is no check. Turn it off with `update.notice: false` or `ANY_SECRETS_UPDATE__NOTICE=false`.

### Go back to an older version

Two ways:

- Keep the data written since the upgrade: take the schema down with `any-secrets migrate down <version>`, then install the old version.
- Get the data as it was: install the old version and restore the backup taken before the upgrade in place of the migrated database (for SQLite, remove leftover `-wal` and `-shm` files).

`<version>` is the schema version of the release you go back to. Take it from the record you made before the upgrade, or run `migrate` of the old release on a new, empty database and read what it prints. Never run the old release's `migrate` on the upgraded database: it refuses it, or up to 0.1 only prints the newer version.

1. Back up the database.
2. Stop the servers (scale the Deployment to 0).
3. Run `any-secrets migrate down <version> --config <file>` with the newer release, which alone holds the undo steps. On the chart, the image has no shell: run a one-off pod of the newer image with these arguments, the release's configuration and, for SQLite, its volume.
4. Install the old release. Any `serve` or `migrate` of the newer one would migrate the database up again.

Data held only by the reverted schema is lost. The command refuses a version below 1 or one it cannot reach, and a SQLite database file that does not exist.

## Move from a local database to a shared deployment

There is no export or import command. What can and cannot move:

| From | To | How |
|---|---|---|
| dict entries | any deployment | declare them again in [`tenantSecrets`](../quickstart/4-run-for-real.md#install); the file is their source |
| SQLite database | SQLite deployment | copy the database file, with the same `master.key` and tenant names |
| SQLite database | PostgreSQL | not possible: generate the secrets again |
| two databases | one | not possible: they do not merge |

Do not move the data of a quickstart try (`any-secrets-demo`): its keys are test keys.

To copy a SQLite database:

1. Stop the local server, so the file is complete.
2. [Install](../quickstart/4-run-for-real.md) the same release with `database.driver: sqlite`, with your local `master.key` in the keys Secret and every tenant under the name it had. A different master key stops the server with `the master key does not fit this database`.
3. Scale the Deployment to 0 and put the file on the release's volume as `/data/any-secrets.db`, owned or writable by user and group 65532. The image has no shell, so use a helper pod that mounts the volume. Remove any `any-secrets.db-wal` and `any-secrets.db-shm` there.
4. Scale back to 1.

Secrets that the dict declares must be in the dict of the deployment: the server deletes the ones it no longer finds there. Keep the tenant's age key as well, so the files already in git stay accepted.
