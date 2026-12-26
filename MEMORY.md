# Memory

Decisions and dead ends, newest last, one dated entry each.

- 2026-12-26: the frame was cut from any-skills at 8b71463: web UI, CLI client, login, local mode, config discovery and roles are gone.
- 2026-12-26: `auth.oidc.issuer` is always required, since there is no mode without login; plain http is accepted on a loopback host only, for tests.
- 2026-12-26: the migration directories are embedded with `dir/*`, so the `.gitkeep` files let the package build before the first SQL file; the schema tests skip until then.
