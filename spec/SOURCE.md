# Vendored spec

`cybersource-rest-spec.json` is Cybersource's merged REST spec (Swagger 2.0), copied from
the official Python SDK so the spec and the auth vectors come from the same release.

| | |
|---|---|
| Repository | `CyberSource/cybersource-rest-client-python` |
| Tag | `0.0.82` |
| Path | `generator/cybersource-rest-spec.json` |
| URL | <https://raw.githubusercontent.com/CyberSource/cybersource-rest-client-python/0.0.82/generator/cybersource-rest-spec.json> |
| Bytes | 22020777 |
| SHA-256 | `9454d85968496f15b060ed17d5ad756c6d5eb7e8f41d98f4b3972b3578bef293` |

Update with `cargo xtask update-spec <tag>`, then `cargo xtask codegen`, and review the diff.
The spec's own `info.version` is always `0.0.1`, so the SDK tag is the version.
