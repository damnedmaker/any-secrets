# any-secrets

An MCP server that puts stored secrets into SOPS files without showing them.

An agent names a secret, a key and a YAML path and hands over an encrypted file; it gets the file back with the value inside, still encrypted. No tool returns a value.

The service is under construction: this repository holds the frame (configuration, shared types, build). It does not serve anything yet.

## Try it

```sh
go run ./cmd/any-secrets config validate --config examples/config.yaml
```

## Configuration

One YAML file, named by `--config` or `ANY_SECRETS_CONFIG`. See [examples/config.yaml](examples/config.yaml). Every key can also be set from the environment with `__` as the nesting separator, for example `ANY_SECRETS_LOG__LEVEL`, and `${VAR}` or `${VAR:-default}` expands inside the file's strings. `config show` prints the effective configuration with the database URL redacted.

## License

Apache-2.0, see [LICENSE](LICENSE).
