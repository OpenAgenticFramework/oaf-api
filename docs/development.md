---
title: Development
nav_order: 4
---

# Development

How to set up, test, lint and build `oaf-api`. These are the same commands CI runs. For the whole
platform (all repositories, running the install locally) see the glue repository's
[getting started](https://openagenticframework.github.io/OpenAgenticFramework/getting-started.html).

## Repository layout

```text
src/oaf_api/            the package (see How it works for each module)
tests/                  unit tests at the top level; per-module and database tests in
                        tests/db, tests/m01 ... tests/m17, tests/contract, tests/isolation,
                        tests/commands (oaf-admin, including the docker-compose install tests)
openapi/v1.json         the public API document, generated from the code and checked in
openapi/versions.json   the released API versions the breaking-change check compares against
scripts/                export_openapi.py, openapi_gate.py, install_oasdiff.sh and CI helpers
measurements/           database measurement scripts and their recorded results
docs/                   this site, SPEC.md (the design slice) and operations notes
Dockerfile              the one image, with every entry point
pyproject.toml, uv.lock dependencies; the console scripts oaf-entrypoint and oaf-admin
.github/workflows/      test.yml, openapi.yml, image.yml, kernel-contract.yml, install.yml, ci.yml
```

## Set up

You need [uv](https://docs.astral.sh/uv/) and Python 3.12 (`.python-version`). The `oaf-kernel`
dependency is fetched over SSH, so you need an SSH key registered with a GitHub account.

```bash
uv sync            # CI uses: uv sync --frozen
```

## Lint and type-check

```bash
uv run ruff check .
uv run ruff format --check .
uv run mypy src
uv run oaf-lint src     # no set_config('app. ...) or bare session.begin() outside the kernel
```

## Test

Unit tests need no database:

```bash
uv run pytest -q --ignore=tests/db --ignore=tests/contract --ignore=tests/m03 --ignore=tests/m01 \
  --ignore=tests/m13 --ignore=tests/m02 --ignore=tests/m04 --ignore=tests/m17 \
  --ignore=tests/isolation --ignore=tests/m12/test_rate_limit_db.py
```

The database tests, the contract suites and the tenant isolation suite need a Postgres 16 that is
yours alone, reached as a superuser: the tests create and drop roles across the whole cluster.
Without `OAF_TEST_DATABASE_URL` they skip; with `CI=true` set they fail instead, which is how CI runs
them.

```bash
docker run -d --name oaf-test-pg -e POSTGRES_PASSWORD=postgres -p 127.0.0.1::5432 postgres:16
docker port oaf-test-pg 5432        # gives the <port> below
export OAF_TEST_DATABASE_URL=postgresql://postgres:postgres@localhost:<port>/postgres
CI=true uv run pytest -q tests/db tests/contract tests/m03 tests/m01 tests/m13 tests/m02 tests/m04 \
  tests/m17 tests/m12/test_rate_limit_db.py
CI=true uv run pytest -q tests/isolation
docker rm -f oaf-test-pg            # when done
```

In parallel, the way CI runs them: one cluster **per worker**, named in `OAF_TEST_DATABASE_URLS`
(comma-separated). Worker `gwK` takes the K-th URL, and a worker without one refuses to start, so
two workers never share a cluster's roles. A `tmpfs` data directory is what makes the per-test
template copy cheap; nothing in it needs to survive.

```bash
urls=
for i in 0 1 2 3; do
  docker run -d --name oaf-test-pg$i -e POSTGRES_PASSWORD=postgres -p 127.0.0.1::5432 \
    --tmpfs /var/lib/postgresql/data:rw postgres:16
  port=$(docker port oaf-test-pg$i 5432 | head -1 | sed 's/.*://')
  urls="$urls${urls:+,}postgresql://postgres:postgres@localhost:$port/postgres"
done
OAF_TEST_DATABASE_URLS=$urls CI=true uv run pytest -q -n 4 tests/db tests/isolation
docker rm -f oaf-test-pg0 oaf-test-pg1 oaf-test-pg2 oaf-test-pg3
```

## Run it locally

Against the test Postgres above: bootstrap the roles, migrate every module, then start the
processes. The bootstrap writes one password file per login into the directory you name, and prints
the `oaf_maint` password once.

```bash
OAF_BOOTSTRAP_ADMIN_URL=postgresql://postgres:postgres@localhost:<port>/postgres \
  uv run oaf-migrate bootstrap --secrets-dir <dir>
# every module in MIGRATION_ORDER, then the guard (what the CI guard job runs)
uv run python -m oaf_api.db.guard.coverage migrate \
  --database-url postgresql://oaf_owner:<password from <dir>/oaf_owner.password>@localhost:<port>/oaf
```

Each process reads its own login from `OAF_DATABASE_HOST`, `OAF_DATABASE_PORT`, `OAF_DATABASE_NAME`,
`OAF_DATABASE_USER` and `OAF_DATABASE_PASSWORD_FILE`. The host defaults to `postgres`, so set it
for a local database:

```bash
export OAF_DATABASE_HOST=localhost OAF_DATABASE_PORT=<port>
OAF_DATABASE_PASSWORD_FILE=<dir>/oaf_app.password \
  uv run uvicorn oaf_api.app:create_app --factory --port 8000
OAF_DATABASE_PASSWORD_FILE=<dir>/oaf_app.password \
  uv run uvicorn oaf_api.app:create_internal_app --factory --port 9000
OAF_DATABASE_USER=oaf_auth OAF_DATABASE_PASSWORD_FILE=<dir>/oaf_auth.password \
  uv run uvicorn oaf_api.auth_app:create_auth_app --factory --port 8001
```

`OAF_DATABASE_URL` is accepted too, but a URL that carries the password, or comes without
`OAF_DATABASE_PASSWORD_FILE`, is refused unless `OAF_ENV=dev`. Without `OAF_MASTER_KEY_DIR` and the
vault service login's password file, the processes start with no vault and the vault operations
answer `vault.unavailable`. All settings are in `src/oaf_api/settings.py`. The
[bootstrap operations note](operations/bootstrap.md) covers a first boot that failed half-way.

## The OpenAPI document

`openapi/v1.json` is the API. After any change to a public route, regenerate it and commit the result:

```bash
uv run python scripts/export_openapi.py --write
uv run python scripts/export_openapi.py --check    # what CI runs: fails on drift
```

`openapi.yml` also checks the tenant-naming and schema-name rules, and runs `oasdiff breaking`
against every released API version listed in `openapi/versions.json` (none yet). `oasdiff` is
installed by `scripts/install_oasdiff.sh`, pinned and checksummed.

## Build the image

The build fetches `oaf-kernel` through the BuildKit SSH mount; no key is copied into a layer.

```bash
docker build --ssh default --build-arg BUILD_COMMIT=$(git rev-parse HEAD) -t oaf-api:dev .
```

The Dockerfile checks at build time that every entry point exists: the `oaf-migrate` hooks, the
`oaf-auth` factory, `oaf-entrypoint` and `oaf-admin`.

## CI

- `test.yml`: `test` (lint, format, mypy, `oaf-lint`, unit tests), `db-tests`, `isolation` (the tenant
  isolation suite) and `guard` (bootstrap, then every migration on an empty Postgres 16; any guard
  finding fails the job). On a pull request `db-tests` and `isolation` run only the test files the
  change can reach (`scripts/ci_select.py`, read from the base revision; its docstring has the
  rules), and the `changes` job prints why each was chosen. A shared or untraced path, and every push
  to `main`, runs everything. `db-tests` is the verdict over the `db-shard` jobs and always reports.
  A `REACH-ERROR` line means a test ran code the selector says it cannot: fix `ci_select.py`.
- `openapi.yml`: the document drift check and the breaking-change gate.
- `image.yml`: builds the image on every pull request; pushes to the GitHub container registry only
  for a tag.
- `kernel-contract.yml`: the kernel contract suites against `oaf-kernel`'s `main`, nightly, or against
  a named kernel commit on dispatch.
- `install.yml`: the `-m install` tests that bring up a whole install with docker compose; manual
  dispatch only.
- `merge-result.yml`: the `merge-result` check — the branch head merged with `main` **as it is now**,
  then the route-registry walks and the static analysis on that tree. See below.
- `main-red.yml`: opens and maintains one issue, labelled `main-red`, while `main` is not green, and
  closes it when `main` is green again.

## Why a green pull request is not a green `main`

`main`'s protection has `required_status_checks.strict: false`, so **a branch does not have to be up
to date to merge.** Branch CI measures your branch against the `main` it was cut from. Two pull
requests can each be green against their own base, merge in either order, and leave a required check
failing on `main` — and neither branch was wrong.

It is not hypothetical. A tripwire that walks `production_app()`'s routes landed in one pull request;
a route taking a path id with no registry entry landed in another. Each was green. `main` went red,
and the lane that found it was debugging something else.

Any required check that walks a **registry** — routes, definers, policies, pinned objects, migration
chains — is breakable this way, because the defect exists only in the tree holding both changes.

### What `merge-result` does about it

`merge-result.yml` merges `origin/main`, read at job start, into the branch head and runs on that
tree:

- the two route-registry walks from `tests/isolation/test_write_isolation.py`
  (`test_every_id_taking_write_route_has_a_case` and
  `test_the_walk_sees_every_id_taking_write_of_the_document`). These need **no database** —
  `production_app()` opens no connection — so they cost under a second, and the first of them is
  the tripwire whose breakage was the first recorded instance of this class;
- the **whole unit suite**, the same selection the `test` job runs — 28 s for 336 tests. An earlier
  draft ran only the two walks above, which is not enough: *any* required test that needs no
  database can break on a merged tree, not only a registry walk;
- `ruff check`, `ruff format --check`, `mypy src`, `oaf-lint src`, which catch the other half of the
  class: `main` moves a signature or a rule while a branch adds a caller satisfying the old one.

So the rule is simple: **`merge-result` runs everything the required checks run that does not need a
live Postgres.**

**It runs again on every push to `main`.** The moment `main` moves, every earlier result describes a
tree that will not land, so the push marks every open pull request's `merge-result` **pending** and
asks each one's own run to measure again. Nothing is ever pushed to your branch, and you are not
knocked into a rebase the way `strict: true` would do — it marks a branch stale whether or not
merging would actually break anything, while this goes red only when the merged tree really fails.

Two consequences worth knowing:

- **A branch with no previous `merge-result` run cannot be re-measured**, because there is no run to
  repeat — a branch cut before this workflow existed, for instance. It stays `pending` with a status
  saying so, and merging `main` into it once is what fixes that. That is a one-time cost per such
  branch, not a cost per merge.
- **There are windows this does not close**, and no non-strict design can. Between `main` moving and
  the pending status being written, an earlier success is still the current status, so a merge in
  that window merges against a `main` nothing measured. The invalidating job writes pending for
  every open pull request first and only then goes looking for runs to repeat, so the wait is a
  status write per pull request rather than a lookup per pull request — shorter, not zero. And a
  measurement already running when `main` moves finishes afterwards; it re-reads `main` before
  reporting and posts **pending** rather than success if `main` moved under it, so a stale pass is
  never published. What is claimed is that a stale success never becomes the status, not that the
  status is correct at every instant. Removing the windows entirely means `strict: true` or a merge
  queue, which is the trade #249 decided against.

The measurement always runs under the pull request's own event, never under the push to `main`. That
is deliberate: a workflow triggered by a push to `main` is privileged, and checking out another
branch's code and running its tests under that trigger would hand branch-controlled code a
credential it should never see.

**What it does not cover.** Anything needing a live Postgres. The second known instance of this class
was a migration granting `EXECUTE` to nobody, surfacing only when a later definer owner read those
tables; that is reachable only by `guard` or `db-tests` against a real database, and `merge-result`
does not run those. Running them per open pull request per merge costs a Postgres service each time,
which is why it is not done. **So `merge-result` green does not mean the merge is safe — it means the
cheap half of the class is clear.** Before merging anything touching migrations, policies or grants,
take the trial merge yourself and run `guard` and `db-tests` on it.

### The trial merge, by hand

No force-push, nothing published, nobody else's branch touched:

```bash
git fetch origin
git switch -c trial-$(date +%s) <your-branch>
git merge origin/main
# run what the change touches, e.g.
OAF_TEST_DATABASE_URL=… CI=true uv run pytest -q tests/db tests/isolation
git switch - && git branch -D trial-*
```

Use `git diff origin/main...HEAD` (**three** dots) to see what your branch touches. Two dots reports
differences in both directions and counts your own new files as `main`'s.

## When `main` is red

Nothing here is a reason to weaken a check. This repository's design holds: a guard,
negative-control or isolation finding is a defect to fix, never an assertion to relax.

1. **Do not assume it is your branch.** Take a clean-`main` control first — check out `origin/main`
   with nothing of yours on it and run the failing job. If it fails there too, the failure is
   inherited and is not yours.
2. **Then either stop or carry on, and say which.** If the red check is one your change touches,
   stop: you cannot tell your own defect from the inherited one. If it is unrelated, carry on and
   **quote the inherited failure in the pull request body**, naming the job, the `main` sha you
   reproduced it on, and the issue tracking it — so a reviewer is not asked to work out whether your
   branch caused it.
3. **Check there is an issue.** `main-red.yml` should have opened one, labelled `main-red`. If `main`
   is red and no such issue exists, that is a second defect: say so, because the alarm not firing is
   worse than the red itself.
4. **A check that never ran is not a check that passed.** If `main`'s head carries no run for a
   required context, the newest run in the list is about an older tree. Name the sha a run is about
   before quoting it as evidence about `main`.

## Releases and tags

A release is a `v*` git tag on `main` (`v0.1.0` to `v0.3.2` so far). Pushing the tag makes
`image.yml` build and push `ghcr.io/openagenticframework/oaf-api` tagged with that version. The
platform then pins the image by digest in the glue repository's `release.yaml`, from which its
`compose.yaml` is generated. Contributors do not tag releases.

The `version` field in `pyproject.toml` (which `/healthz` reports) is not updated with each tag:
it reads `0.2.0` at tag `v0.3.2`. The tag and the image digest are what identify a release.

## Design rules

These hold for every change in this repository. A change that cannot keep one of them is a design question, not a patch.

These are the invariants a change here must never break. `docs/SPEC.md` has the reasons and sources.

1. **The tenant wall.** Every tenant table has row-level security `ENABLE` and `FORCE` with one pinned
   fail-closed `FOR ALL` policy on `oaf.current_tenant()`, and — only where a credential kind may read
   rows it may not write — one further pinned `FOR SELECT` policy and no other. Every transaction
   opens through the kernel's `scoped_transaction(engine, ctx)`; nothing else calls
   `set_config('app.` or a bare `session.begin()` (`oaf-lint` fails it).
2. **No operation takes a tenant id** except the operationIds on the contracts README *Tenant-naming
   operationId allowlist* (thirteen today; fourteen from phase 5). `buyer_id`, `workspace_id` and
   `admitted_tenants` count as tenant names. `check_openapi` enforces it.
3. **Definers are the only way across the wall.** Credentials and jobs are created only by definer
   functions that take the tenant from database state, never from an argument. Every definer is
   `plpgsql`, `SET search_path = pg_catalog`, `EXECUTE` revoked from `PUBLIC`, and **pinned in
   `db/guard/manifest.py`** by full signature, body, owner, `proconfig`, volatility and phase. A new
   definer, table, policy or role without a manifest entry fails the guard. Each definer is created by
   exactly one migration in one task.
4. **One schema per module; no foreign key, view or function body crosses module schemas**
   (`test_module_edges`). A module's SQL names only its own schema and allowlisted `oaf` definers. A
   module never reads another module's tables; it calls that module's contract.
5. **The guard and the isolation suite are required checks.** Never weaken a guard check, a negative
   control or an isolation assertion to make a pull request pass; a finding is a defect to fix.
6. **Secrets stay in M3.** No secret value is logged, returned, stored outside M3, or put in an error.
   Secrets are write-only through the API. A credential hash is a bearer value at the database layer:
   never logged, traced or copied out. Use the kernel masking filter.
7. **M3 code runs only in the API process** (R23). `oaf-auth` holds no M3 code, no master key and no
   database grant on any M3 function; it reaches M3 only through the internal listener. Only `oaf_auth`
   can call `oaf.mint_session`.
8. **Every outbound fetch of a tenant-supplied or builder-allowed address goes through
   `M10.proxy_fetch`** (R18). Never open a socket to such an address from this process. The
   installation's own SMTP, object store, KMS and sign-in providers are the only direct calls.
9. **Background work is a job.** Tenant work is dequeued through a definer and runs under a `job`
   credential; outboxes are read only through each module's own reader definer (R38). Installation
   maintenance runs as maintenance, never with a borrowed user credential.
10. **Events are written in the transaction of the change**, to the module's own `outbox`.
11. **Every user-facing string and error code has `en` and `es`** messages (error messages live in the
    kernel's `messages/{en,es}.json`; email templates in `m13_observability/templates/{en,es}/`).
12. **The OpenAPI document is the API.** `openapi/v1.json` is generated and drift-checked; a breaking
    change against a released version fails `oasdiff`. The UI and SDKs use only what it lists.
13. **Contracts are design.** If a contract in `oaf-kernel` lacks what you need, stop and say so on the
    issue; never add a local workaround or change a contract inside a feature pull request.
