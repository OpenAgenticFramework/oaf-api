# oaf-api

The control plane of [OpenAgenticFramework](https://openagenticframework.github.io/OpenAgenticFramework/):
the public `/v1/` REST API and its gateway, identity and sign-in, tenancy, the vault, providers,
audit and email, and the first-run setup. It is also the database authority (the `oaf` schema, the
roles, the row-level-security tenant wall and the guard). One image,
`ghcr.io/openagenticframework/oaf-api`, runs as several processes: the API, the sign-in service
`oaf-auth`, the internal listener, the migrate step and `oaf-admin`.

## Where it fits

```mermaid
flowchart LR
  UI[oaf-ui] -->|public /v1| API[oaf-api<br/>api, auth, api-internal]
  API -->|proxy_fetch, egress allowlist| RUN[oaf-runner]
  RUN -->|internal listener :9000| API
  API --> PG[(Postgres 16)]
  KERNEL[[oaf-kernel library]] -.-> API
```

## Status

The API serves identity, tenancy, providers, connections, agents, workflows, run APIs, audit,
files and first-run setup. The platform release manifest pins the API image by digest.

**Testing the platform?** You do not build this repository. Install the whole platform from a
release with the [install guide](https://openagenticframework.github.io/OpenAgenticFramework/operations/install.html), and report problems on the
[main repository](https://github.com/OpenAgenticFramework/OpenAgenticFramework/issues) if you are not sure which component is at fault.

## Quick start

To work on it you need uv, Python 3.12 and an SSH key registered with GitHub: the `oaf-kernel`
dependency is fetched over SSH.

```bash
uv sync
uv run pytest -q --ignore=tests/db --ignore=tests/contract --ignore=tests/m03 --ignore=tests/m01 --ignore=tests/m13 --ignore=tests/m02 --ignore=tests/m04 --ignore=tests/m17 --ignore=tests/isolation --ignore=tests/m12/test_rate_limit_db.py
docker build --ssh default --build-arg BUILD_COMMIT=$(git rev-parse HEAD) -t oaf-api:dev .
```

To run the whole platform, use the glue repository's
[getting started](https://openagenticframework.github.io/OpenAgenticFramework/getting-started.html).

## Documentation

- This component: <https://openagenticframework.github.io/oaf-api/>
  ([how it works](https://openagenticframework.github.io/oaf-api/how-it-works.html),
  [in the platform](https://openagenticframework.github.io/oaf-api/platform.html),
  [development](https://openagenticframework.github.io/oaf-api/development.html))
- The platform: <https://openagenticframework.github.io/OpenAgenticFramework/>
- Design slice for this repository: [`docs/SPEC.md`](docs/SPEC.md)

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

## License

Apache License 2.0. Copyright (c) 2026 AInvirion LLC.
