---
title: Home
nav_order: 1
---

# oaf-api

`oaf-api` is the control plane of [OpenAgenticFramework](https://openagenticframework.github.io/OpenAgenticFramework/).
It serves the public REST API under `/v1/` for everything that is not a run, and it is the
database authority: it owns the `oaf` schema, the database roles, the row-level-security tenant
wall and the guard that checks all of it after every migration. It is also the **only** place the
vault (M03) runs and the master key is held.

It ships as **one image**, `ghcr.io/openagenticframework/oaf-api`, started under several entry
points: the API with its gateway, the sign-in service `oaf-auth`, the internal listener on port
9000, the migrate step, and the operator command `oaf-admin` (`first-boot` and `setup-link`). The
[How it works](how-it-works.md) page describes each one.

## Where it sits

```mermaid
flowchart LR
  UI[oaf-ui<br/>browser app] -->|public /v1| API
  SDK[scripts and SDKs] -->|public /v1| API
  subgraph IMG[oaf-api image]
    API[api<br/>M12 gateway + modules]
    AUTH[auth<br/>oaf-auth]
    INT[api-internal<br/>:9000]
    ONE[bootstrap, migrate-api,<br/>first-boot]
  end
  API -->|/v1/auth/* forwarded| AUTH
  AUTH -->|vault, audit, email| INT
  RUN[oaf-runner M10] -->|installation audit| INT
  API -->|proxy_fetch, egress allowlist| RUN
  API --> PG[(Postgres 16)]
  AUTH --> PG
  INT --> PG
  ONE --> PG
  KERNEL[[oaf-kernel library]] -.imported by.-> IMG
  classDef me fill:#2980b9,stroke:#1a5276,color:#fff;
  class API,AUTH,INT,ONE me;
```

The blue boxes are processes started from this image. `oaf-kernel` is a Python library the image
is built with, not a service.

## Status

The API serves identity, tenancy, providers, connections, agents, workflows, run APIs, audit,
files and first-run setup. The platform release manifest pins the API image by digest.

## Where to go next

- [How it works](how-it-works.md): entry points, packages, request and setup flows, data, security
  boundaries.
- [In the platform](platform.md): the modules this repository implements, who calls it, what it
  calls, the phase roadmap.
- [Development](development.md): repository layout, setup, tests, lint, image build, releases.
- [Specification slice](SPEC.md): this repository's part of the design, in detail.
- [Bootstrap operations](operations/bootstrap.md): first boot, and a first boot that failed half-way.
- [Backup and restore](operations/backup-restore.md): the operator's commands, and the restore procedure.
- Platform: [overview](https://openagenticframework.github.io/OpenAgenticFramework/),
  [how the platform works](https://openagenticframework.github.io/OpenAgenticFramework/how-it-works.html),
  [all components](https://openagenticframework.github.io/OpenAgenticFramework/components.html),
  [getting started](https://openagenticframework.github.io/OpenAgenticFramework/getting-started.html).
