---
title: In the platform
nav_order: 3
---

# In the platform

`oaf-api` is the centre of the OpenAgenticFramework control plane. This page lists the modules it
implements, the components that talk to it and how, and where its work sits in the phase roadmap.
For the platform as a whole, see
[how the platform works](https://openagenticframework.github.io/OpenAgenticFramework/how-it-works.html)
and [all components](https://openagenticframework.github.io/OpenAgenticFramework/components.html).

## Modules it implements

| Module | Contract | Built on `main` (v0.3.2) | Still planned |
|---|---|---|---|
| M01 Identity & access | [M01](https://openagenticframework.github.io/OpenAgenticFramework/architecture/contracts/M01-identity.html) | Accounts, sign-in, sessions (in `oaf-auth`), two-factor, members, roles, teams, sharing, API keys, operator, resolver | Run credentials (phase 2), assistant scopes (3), approval links (4), key scopes (5), runner-bound credentials (6) |
| M02 Tenancy | [M02](https://openagenticframework.github.io/OpenAgenticFramework/architecture/contracts/M02-tenancy.html) | Workspaces, suspension, deletion and restore, buyers, support grants, delegations | Tenant export contents (phases 2 to 4), installs (5) |
| M03 Vault | [M03](https://openagenticframework.github.io/OpenAgenticFramework/architecture/contracts/M03-vault.html) | Master key, tenant and installation keys, secrets, sealed backup, destroy gate, sign-up key worker | Master-key rotation (phase 1); file keys and broker (2); minted credentials (3); publisher keys (5); runner CA (6) |
| M04 Providers | [M04](https://openagenticframework.github.io/OpenAgenticFramework/architecture/contracts/M04-providers.html) | Providers, catalogue, defaults, key tests, usage, spend limits | Embedding default (phase 3) |
| M05 Tools & connections | [M05](https://openagenticframework.github.io/OpenAgenticFramework/architecture/contracts/M05-tools.html) | Nothing yet | Phase 3 (OpenAPI import 4, per-buyer apps 5) |
| M06 Agents | [M06](https://openagenticframework.github.io/OpenAgenticFramework/architecture/contracts/M06-agents.html) | Nothing yet | Phase 3 |
| M08 Workflows | [M08](https://openagenticframework.github.io/OpenAgenticFramework/architecture/contracts/M08-workflows.html) | Nothing yet | Phase 4 |
| M12 Outside doors | [M12](https://openagenticframework.github.io/OpenAgenticFramework/architecture/contracts/M12-outside-doors.html) | Gateway, forwarding, rate limits, stream guard, `openapi/v1.json` and its drift and breaking-change checks | Gateway routes for runs and triggers (phase 2); outbound webhooks and the MCP server (5) |
| M13 Audit, observability & notifications | [M13](https://openagenticframework.github.io/OpenAgenticFramework/architecture/contracts/M13-observability.html) | Audit log, installation audit, email, usage, platform health | OpenTelemetry export and alert rules (phase 2), later consumers (2 to 5) |
| M14 Templates & installations | [M14](https://openagenticframework.github.io/OpenAgenticFramework/architecture/contracts/M14-templates.html) | Nothing yet | Phase 5 |
| M15 Meta assistant (platform side) | [M15](https://openagenticframework.github.io/OpenAgenticFramework/architecture/contracts/M15-meta-assistant.html) | Nothing yet | Phase 3 (workflow modes 4) |
| M17 Install & setup | [M17](https://openagenticframework.github.io/OpenAgenticFramework/architecture/contracts/M17-install-setup.html) | First-run steps, origins, operator settings, `oaf-admin first-boot` and `setup-link` | The other `oaf-admin` commands (phase 1); runner check as step 6 (2) |
| M18 Files & artifacts | [M18](https://openagenticframework.github.io/OpenAgenticFramework/architecture/contracts/M18-files.html) | Tombstones | Storage, encryption, links, sweeps, tenant purge (phase 2) |

The database authority (the `oaf` schema, the role roster and the guard) is also this repository's,
and so is the M04 providers service. The provider adapters themselves are in `oaf-kernel`.

## Who calls it, and what it calls

```mermaid
flowchart TB
  UI[oaf-ui] -->|HTTP, public /v1| API
  subgraph IMG[oaf-api]
    API[api :8000]
    AUTH[auth :8001]
    INT[api-internal :9000]
  end
  API -->|HTTP forward /v1/auth/| AUTH
  AUTH -->|internal listener| INT
  RUN[oaf-runner] -->|internal listener| INT
  API -->|internal listener: proxy_fetch| RUN
  API -->|HTTP forward /v1/operator/egress-allowlist| RUN
  API --> PG[(Postgres: oaf database)]
  AUTH --> PG
  INT --> PG
  RUN --> PG
  KERNEL[[oaf-kernel]] -.library import.-> IMG
  classDef me fill:#2980b9,stroke:#1a5276,color:#fff;
  class API,AUTH,INT me;
```

| Component | Direction | Through what | What for |
|---|---|---|---|
| [oaf-ui](https://openagenticframework.github.io/oaf-ui/) | calls oaf-api | HTTP, the public `/v1/` API on port 8000 | Every screen: setup, sign-in, members, providers, operator settings. The UI uses only what `openapi/v1.json` lists. |
| [oaf-runner](https://openagenticframework.github.io/oaf-runner/) | both | Internal listeners. The runner calls `api-internal:9000`; the API calls the runner's listener at its fixed address on the internal network | The runner records installation audit through M13. The API sends every fetch of a tenant-supplied address through the runner's `proxy_fetch`, and forwards the operator's egress-allowlist routes to it. |
| [oaf-runner](https://openagenticframework.github.io/oaf-runner/) | shares | Database | The runner's `m10_runner` schema lives in the same `oaf` database. Its migrations ship in the runner image, and this repository's guard knows that module as external. |
| [oaf-kernel](https://openagenticframework.github.io/oaf-kernel/) | used by oaf-api | Library import, pinned by commit in `pyproject.toml` | Contract types, fakes, `scoped_transaction`, the internal-call client and server, error messages in `en` and `es`, and `oaf-migrate`. |
| [OpenAgenticFramework](https://openagenticframework.github.io/OpenAgenticFramework/) (glue) | runs oaf-api | `compose.yaml` and `release.yaml` | Pins the image by digest and starts its entry points as the `bootstrap`, `migrate-api`, `first-boot`, `api`, `auth` and `api-internal` services. |

**On the network.** In the compose install, `api` is on both the `internal` network and the `edge`
network, and publishes port 8000; it is the only way in from outside. `auth` and `api-internal` are
on `internal` only and publish no port. `internal` has no route out, so a process reaches the outside
only by being on `edge` too.

**Planned callers and callees.** From phase 2 the gateway forwards `/v1/runs...`, pending actions and
the run event stream to `oaf-orchestrator` (M09), and `/v1/triggers` and `/v1/hooks` to
`oaf-triggers` (M11). Both, and `oaf-runner` for brokered credentials and usage, will call this
repository's internal listener. `oaf-engines` (M07) is consulted for engine descriptors from phase 3.
The SDKs (phase 5) will call the public API like the UI does. None of this is built today.

## Place in the roadmap

The platform is built in phases; see the
[platform overview](https://openagenticframework.github.io/OpenAgenticFramework/) for the roadmap.

- **Phase 0, architecture**: done. This repository shipped its skeleton.
- **Phase 1, foundation** (identity, tenancy, vault, providers, audit, API, setup): **in progress**.
  Enough of it is built for the first install: platform release `v0.1.0` pins oaf-api 0.3.2 and passed
  the first-run test. Still open in this repository for phase 1: master-key rotation, the event worker,
  the scheduled jobs, and the remaining `oaf-admin` commands.
- **Phase 2, run engine**: files (M18), run credentials, gateway routes for runs and triggers,
  OpenTelemetry and alerts.
- **Phase 3, agents**: tools and connections (M05), agents (M06), the meta assistant (M15).
- **Phase 4, workflows**: M08.
- **Phase 5, outside doors**: templates and installations (M14), outbound webhooks, the MCP server,
  the app runtime.
- **Phase 6, software factory**: runner-bound credentials, the runner CA and remote-runner routes.
