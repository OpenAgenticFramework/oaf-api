---
title: How it works
nav_order: 2
---

# How it works

This page describes `oaf-api` as it is on `main` at tag `v0.3.2`. Where something is planned rather
than built, it says so. The exact shape of every operation is in the module contracts linked at the
end; this page explains how the pieces fit.

## Entry points

One image, `ghcr.io/openagenticframework/oaf-api`, several processes. Each one starts with its own
database login, and each login holds only the grants that process needs.

| Process (compose service) | How it starts | Database login | What it does |
|---|---|---|---|
| API (`api`) | `uvicorn oaf_api.app:create_app --factory`, port 8000 (the image's default command) | `oaf_app` | The public `/v1/` API through the M12 gateway, and the modules' routes. The only process published to the outside. |
| Sign-in service (`auth`) | `uvicorn oaf_api.auth_app:create_auth_app --factory`, port 8001 | `oaf_auth` | M01 sign-up, sign-in, sessions, refresh and two-factor enrolment. The gateway forwards `/v1/auth/` and `/v1/me/two-factor` here. It holds no vault code and no master key. |
| Internal listener (`api-internal`) | `uvicorn oaf_api.app:create_internal_app --factory`, port 9000 | `oaf_app` | Serves `/internal/<module>/v1/...` to the other services: M03's vault operations (for `oaf-auth`) and M13's audit and email operations. No public route. |
| Migrate step (`bootstrap`, `migrate-api`) | `oaf-migrate bootstrap`, then `oaf-migrate upgrade` per module | Postgres administrator, then `oaf_owner` | `bootstrap` creates the roles, the database and one password file per login. `upgrade` runs each module's migrations, then the guard. `oaf-migrate` comes from `oaf-kernel`; this package supplies its `bootstrap` and `guard` hooks. |
| First boot (`first-boot`) | `oaf-admin first-boot` | `oaf_firstboot` | Writes one service token per mounted token directory, registers each token's hash, and prints the one-time setup link. |
| Recovery link (run by the operator) | `oaf-admin setup-link` | `oaf_maint` (held by the operator, never on the secrets volume) | Prints a new setup link, replacing any unused one. After setup is finished it is a recovery link for the installation operator. |
| Move to a new address (run by the operator) | `oaf-admin set-origins` | `oaf_maint` | Replaces the recorded API and UI origins, for example after a restore onto another host. The environment never replaces them. |

Every process starts through the image's entry point, `oaf-entrypoint`. It makes the master-key
directory usable by the unprivileged `oaf` user (uid 10001) when one is configured, then runs the
container's command as that user.

**Planned entry points.** `oaf-worker` (module event jobs) and `oaf-sweeper` (scheduled jobs such as
the grace-end purge and the key-worker schedule) are phase 1 work not built yet. Until the sweeper
exists, M03's sign-up key worker runs one pass when the API starts and right after `createFirstAdmin`,
and is not otherwise scheduled. `oaf-files-maintenance` is phase 2 and `oaf-app-runtime` phase 5.
The remaining `oaf-admin` commands (`backup`, `restore`, `restore-drill`, `upgrade-check`, `upgrade`,
`rollback`) are planned.

> The [specification slice](SPEC.md) describes the internal listener as part of the API process.
> In the code and in the platform's `compose.yaml` it is a second process, `api-internal`, over the
> same image and login.

## Packages

```text
src/oaf_api/
  app.py              create_app() (API) and create_internal_app() (internal listener)
  auth_app.py         create_auth_app(): the oaf-auth process
  internal_app.py     the internal listener's shared wiring (idempotency, caller resolution)
  entrypoint.py       oaf-entrypoint: prepares the master-key directory, drops to the oaf user
  health.py           /healthz and /readyz
  settings.py         OAF_* settings
  process_logging.py  masking of secret values in every log record
  db/                 bootstrap (role roster), migrations of the oaf schema, the guard, module edges
  m01_identity/       accounts, sessions, two-factor, OIDC, members, roles, API keys, operator, resolver
  m02_tenancy/        workspaces, lifecycle, purge, buyers, support grants, outbox
  m03_vault/          master key, keys, secrets, sealed backup, key worker, internal operations
  m04_providers/      providers, catalogue, model table, key tests through the egress proxy
  m12_outside_doors/  gateway, forwarding, rate limits, stream guard, OpenAPI document and gate
  m13_observability/  audit, email (en and es templates), usage, platform health
  m17_setup/          first-run steps, origins, operator settings, oaf-admin commands
  m18_files/          tombstones (migrations only in phase 1)
```

Each `mNN_*` package owns one database schema with its own migration chain. A module never reads
another module's tables; it calls that module's service or contract. The contract types, fakes,
`scoped_transaction` and `oaf-migrate` come from the `oaf-kernel` library.

## A request through the gateway

Every public route is mounted through the M12 gateway, which applies the error shape, a request id,
CORS, the `Origin` / `X-OAF-Auth` check on cookie-guarded operations, rate limits and version headers
before a handler runs.

```mermaid
sequenceDiagram
  participant C as Browser or client
  participant G as M12 gateway (api)
  participant R as M01 ContextResolver
  participant M as Module handler
  participant DB as Postgres (row-level security)
  C->>G: /v1/... with a bearer credential
  G->>G: CORS, auth-origin check, rate limit
  G->>R: resolve the credential
  R->>DB: scoped transaction
  DB-->>R: tenant only if a live credential row agrees
  R-->>G: TenantContext, or 401
  G->>M: handler(ctx)
  M->>M: M01 authorize(ctx, action)
  M->>DB: reads and writes in scoped_transaction(engine, ctx)
  M->>DB: audit row in the same transaction
  M-->>C: response, or the kernel error envelope (en / es)
```

Some paths are not served by the API process at all. The gateway applies the same checks, then
forwards them over the internal network:

- `/v1/auth/` and `/v1/me/two-factor` to `oaf-auth` (`OAF_AUTH_URL`, `http://auth:8001` in compose);
- `/v1/operator/egress-allowlist` to `oaf-runner` (`OAF_RUNNER_URL`, the runner's fixed address on
  the internal network, port 8002).

## First run: from `docker compose up` to Home

This is the flow the platform's first-run end-to-end test covers.

```mermaid
sequenceDiagram
  participant BS as bootstrap / migrate-api
  participant FB as first-boot (oaf-admin)
  participant DB as Postgres
  participant O as Operator's browser (oaf-ui)
  participant API as api
  BS->>DB: create roles, database, password files
  BS->>DB: migrate every module, then run the guard
  FB->>DB: register one service token hash per service
  FB->>DB: store the setup link's sha256, record setup step 1
  FB-->>O: setup link printed once in the first-boot log
  O->>API: GET /v1/setup (status of the seven steps)
  O->>API: POST /v1/setup/admin with the link (createFirstAdmin)
  API->>DB: master key and installation key if absent, first admin, first workspace
  API->>DB: one pass of the key worker: the workspace's tenant key
  O->>API: sign in through /v1/auth/ (forwarded to oaf-auth)
  O->>API: complete the remaining steps, POST /v1/setup/finish
  O-->>O: Home
```

The setup link is one-use, valid for 24 hours and stored only as a hash. `oaf-admin setup-link`
replaces it.

## Internal calls

Services call each other only through typed internal operations on a listener, never through each
other's tables (ADR 0020). `oaf-api`'s listener is `api-internal:9000`. A caller presents its own
service token, written by `first-boot`; the listener checks it against the registered hash. Mutating
operations are deduplicated by an idempotency key.

| Caller | Operations it uses on `api-internal:9000` today |
|---|---|
| `oaf-auth` | M03: the sign-up tenant key, sealing and opening a two-factor seed, reading a sign-in provider's client secret. M13: audit and email. |
| `oaf-runner` | M13: installation audit. |

In the other direction, the API calls `oaf-runner`'s internal listener for `proxy_fetch`. Every fetch
of a tenant-supplied address, such as an M04 provider key test, goes through it (rule R18). This
process never opens a socket to such an address itself.

## Data it owns

One Postgres 16 database, `oaf`. The migrate step applies these schemas in this order: `oaf` (the
authority schema: roles, credentials, definers, idempotency), `m01_identity`, `m18_files`,
`m02_tenancy`, `m03_vault`, `m13_observability`, `m04_providers`, `m12_outside_doors`, `m17_setup`.
`m10_runner` lives in the same database but its migrations ship in `oaf-runner`.

Outside the database it holds:

- the **master-key directory** (`OAF_MASTER_KEY_DIR`), mounted by `api` and `api-internal`, and by
  the one-shot `secrets-init`, which only sets its owner and mode;
- the **public API document**, `openapi/v1.json`, generated from the code and checked in.

## Security boundaries

- **The tenant wall.** Every tenant table has row-level security enabled and forced, with one pinned,
  fail-closed policy on `oaf.current_tenant()`. Every transaction opens through the kernel's
  `scoped_transaction`. `oaf-lint` fails code that sets the tenant any other way.
- **Definers are the only way across the wall.** Credentials and jobs are created only by
  `SECURITY DEFINER` functions that read the tenant from database state. Each one is pinned in
  `db/guard/manifest.py` by signature, body, owner and settings.
- **The guard runs after every migration.** An unpinned table, policy, role or definer, or a change to
  a pinned one, fails the migrate step, and the install does not start.
- **One schema per module.** No foreign key, view or function crosses module schemas
  (`db/module_edges.py`).
- **Secrets stay in M03.** Secrets are write-only through the API. No secret value is logged, returned
  or put in an error; every log record passes through a masking filter.
- **Vault code runs only in the API image's `oaf_app` processes.** `oaf-auth` has no master key and
  no grant on any M03 function. It reaches the vault through the internal listener. Only `oaf_auth`
  can mint a session.
- **Narrow logins for one-shots.** `oaf_firstboot` can only register service identities and mint the
  first-run link while setup is open. `oaf_maint` is printed once to the operator and stored nowhere.
- **No tenant id in public operations**, except a fixed allowlist in the contracts README.
  `openapi.yml` checks it.

## Contracts for exact interfaces

- [M01 Identity & access](https://openagenticframework.github.io/OpenAgenticFramework/architecture/contracts/M01-identity.html)
- [M02 Tenancy](https://openagenticframework.github.io/OpenAgenticFramework/architecture/contracts/M02-tenancy.html)
- [M03 Vault](https://openagenticframework.github.io/OpenAgenticFramework/architecture/contracts/M03-vault.html)
- [M04 Providers](https://openagenticframework.github.io/OpenAgenticFramework/architecture/contracts/M04-providers.html)
- [M12 Outside doors](https://openagenticframework.github.io/OpenAgenticFramework/architecture/contracts/M12-outside-doors.html)
- [M13 Audit, observability & notifications](https://openagenticframework.github.io/OpenAgenticFramework/architecture/contracts/M13-observability.html)
- [M17 Install & setup](https://openagenticframework.github.io/OpenAgenticFramework/architecture/contracts/M17-install-setup.html)
- [M18 Files & artifacts](https://openagenticframework.github.io/OpenAgenticFramework/architecture/contracts/M18-files.html)
- ADRs that bind this repository most:
  [0009 sessions](https://openagenticframework.github.io/OpenAgenticFramework/architecture/adr/0009-session-mechanism.html),
  [0010 database access and migrations](https://openagenticframework.github.io/OpenAgenticFramework/architecture/adr/0010-database-access-and-migrations.html),
  [0014 tenant isolation](https://openagenticframework.github.io/OpenAgenticFramework/architecture/adr/0014-tenant-isolation.html),
  [0016 vault scheme](https://openagenticframework.github.io/OpenAgenticFramework/architecture/adr/0016-vault-scheme.html),
  [0020 internal service calls](https://openagenticframework.github.io/OpenAgenticFramework/architecture/adr/0020-internal-service-calls.html).
- [Shared rules](https://openagenticframework.github.io/OpenAgenticFramework/architecture/rules.html)
  and [rulings](https://openagenticframework.github.io/OpenAgenticFramework/architecture/rulings.html).
