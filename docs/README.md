# any-secrets documentation

## The path

Read in this order. Each step adds one idea to the one before.

1. [A test key and a made-up value in a local file](quickstart/1-local-file.md)
2. [An agent does the same over MCP](quickstart/2-agent.md)
3. [A value a person knows](quickstart/3-known-value.md)
4. [Running it for real, with audit](quickstart/4-run-for-real.md)

![Terminal: the password line of the file, encrypted](images/local-file.svg)

```text
$ grep 'password: ENC' try/app.yaml | cut -c1-44
    password: ENC[AES256_GCM,data:F0nTtJVjf+
```

## Further

- [How it works](how-it-works.md)
- [Migration: upgrades, and moving local data to a shared deployment](guides/migration.md)
- [Leaving: getting your secrets out](guides/leaving.md)
- [The example config file](../examples/config.yaml)

Reference:

- [Configuration and command line](reference/configuration.md)
- [Limits and error codes](reference/limits.md)
- [Tools](reference/tools.md)
