# Step 4: running it for real, with audit

Builds on: [step 3](3-known-value.md)

New here: a deployment of your own, in place of the local try.

The commands of this page are not run in CI: they need a cluster, a login provider and your keys.

You need:

- Optional: a Kubernetes cluster and Helm. This page uses them; the Linux binary and the container image run without them.
- Required: an OIDC issuer (https) whose access tokens have the audience you configure, a claim `typ` with the value `Bearer` (Keycloak sets it; a token without it is refused, see below) and a groups claim.
  - A provider whose access tokens carry no `typ`, such as Dex, needs `auth.oidc.token_type_check: none`. A token without `typ` is then accepted, any value other than `Bearer` is still refused. any-secrets then cannot tell an ID token without `typ` from an access token, so such an ID token issued for the audience is accepted too: use an audience of its own for any-secrets where the provider allows it, and keep the default with a provider that sends the claim.
  - Dex puts groups in a token only when the `groups` scope is requested, and without them a caller gets no tenant. It issues a refresh token only with `offline_access`. any-secrets tells clients to request `openid profile` only, so set your client to request `[groups, offline_access]` as well.
- Required: TLS in front of the service. The chart makes no Ingress, and `server.public_url` and `server.links_url` must be https. Route the first to the Service port `http` (MCP) and the second to the port `links` (`service.linksPort`), which serves only the upload links and so can be open to whoever uploads.
- Required: a database, either PostgreSQL or a SQLite file (with the chart, a volume). PostgreSQL itself is optional, though it is the chart's default.
- Required: a PGP public key of the people or pipeline that must open the files too.
- Required: a master key and one age key per tenant, made [below](#keys).
- Optional: secrets a person declares ([step 3](3-known-value.md)).

## Keys

The server reads `master.key` and one `age-<tenant>.key` per tenant, each holding only the key (the comment lines of `age-keygen` must go). The age key must be a classic X25519 one. `-pq=false` asks for that: age 1.4 makes a post-quantum key without it, which any-secrets rejects. age 1.2 and older do not know the flag and make X25519 keys anyway, so leave it out there.

```sh
umask 077
openssl rand -base64 32 >master.key
age-keygen -pq=false | grep AGE-SECRET-KEY >age-team-a.key
age-keygen -y age-team-a.key    # the public age_recipient for the config
kubectl create secret generic any-secrets-keys --from-file=master.key --from-file=age-team-a.key
```

Keep a copy of both somewhere safe: without the master key the stored secrets are lost.

## Install

`values.yaml`, with SQLite; see [every key](../reference/configuration.md):

```yaml
keys:
  secretName: any-secrets-keys
database:
  driver: sqlite
resources:
  limits:
    memory: 512Mi
config:
  server:
    public_url: https://secrets.example.com
    links_url: https://links.example.com
  auth:
    oidc:
      issuer: https://auth.example.com/realms/example
      audience: any-secrets
  sops:
    pgp_public_keys:
      - |
        -----BEGIN PGP PUBLIC KEY BLOCK-----
        (your key)
        -----END PGP PUBLIC KEY BLOCK-----
  tenancy:
    tenants:
      - name: team-a
        groups: [any-secrets-team-a]
        age_recipient: age1example
```

```sh
helm install any-secrets oci://ghcr.io/damnedmaker/charts/any-secrets --version 0.4.0 -f values.yaml
```

The chart sets no memory limit by itself; choose one for your load (512Mi above is a starting point, not a measurement). For Postgres set `database.driver: postgres` and `secretEnv.databaseUrl.secretName`. Dict entries go in `tenantSecrets.tenants` (in an encrypted values file) or in a Secret named by `tenantSecrets.existingSecret`.

An agent connects to `https://secrets.example.com/mcp` with a token of your issuer.

## Read the audit log

Every tool call and upload writes one `audit` line to the log, whatever `log.level` says:

```sh
kubectl logs deployment/any-secrets | grep 'msg=audit'
```

Two such lines, here from the local try of steps 1 to 3:

![Terminal: two audit lines, with caller, tenant, secret, path and result](../images/audit.svg)

```text
$ grep 'msg=audit' try/server.log | head -2 |
  sed -e 's/.*msg=audit //' -e 's/ link=/\n  link=/'
tool=secret_generate by=demo sub=demo tenant=team-a secrets=[demo-database@1] paths=[]
  link=false result=ok
tool=file_edit by=demo sub=demo tenant=team-a secrets=[demo-database@1] paths="[[\"app\",\"password\"]]"
  link=false result=ok
```

It names who, which tenant, which secrets and paths, and the result, never a value. Every encrypted line of a file changes with each edit, so this line, not the diff, says what changed. [Its fields](../how-it-works.md#audit). Keep the logs as long as you need the history: any-secrets stores none.

## Going back

Read [leaving](../guides/leaving.md) first: with SQLite, removing the release deletes the volume claim and the database. Then remove the MCP server from the agents, then the release. The files stay ordinary SOPS files and keep working with the PGP keys alone. Generated secrets are lost with the database or the master key; values already written stay in their files.
