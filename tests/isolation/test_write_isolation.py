# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Every write route of ``create_app`` that takes an id, called as A naming B's id (oaf-api#198).

``test_api_isolation`` covers the ``GET`` routes. This module covers ``POST``, ``PUT``, ``PATCH``
and ``DELETE``: oaf-api#181 made M01's member, invitation, team and sharing writes reachable in
production, and they sit beside M2's buyer and operator writes and M4's provider writes.

**Two properties per route**, asserted with each of the caller's two credentials:

* **Same answer as nothing.** Tenant A naming tenant B's real id gets exactly the status and error
  object an id that names nothing gets -- a well-formed unused id, a malformed one, and B's own
  workspace id -- so a write is not an existence oracle either.
* **Nothing of B changed.** Every row of B's in every tenant table of the manifest (M3's secrets
  with their ciphertext, every outbox, M13's audit entries, M4's model defaults and usage records
  among them), for B and for each buyer B publishes, plus B's memberships, credentials, refresh
  tokens, authority, lifecycle and job rows, plus every row of any tenant that references one of
  B's teams or members, is read as the cluster administrator before and after and must be
  identical (``snapshot``).

**A positive control per route**, so a route that refuses everybody cannot pass: the same call on
one of A's own ids succeeds and changes A's row. **Where that is not true today, said plainly:**

* **The three operator routes were vacuous and no longer are.** ``create_app`` served them
  through a placeholder that refused every caller, so "B's workspace answers as a missing one"
  held for a reason that had nothing to do with the wall. M01's real check landed with
  oaf-api#16 and the control now passes: it makes the caller's owner an operator, records an
  enrolment and a presentation (``seed_operator_step_up`` -- the identity alone is no longer
  enough), and requires a 200 that changes the other workspace.
* **``deleteBuyerTenant`` with the API key is vacuous.** ``tenancy.delete`` is an owner's action
  and the seeded key is an admin's, so the key is refused before any id is read; only the session
  half of that route tests the wall.
* **``replaceProviderKey``, ``testProvider`` and ``refreshProviderModels``** need the egress proxy,
  which this process holds no service token for. Their control is that A's own provider passes
  every refusal and reaches that step: a 2xx or exactly ``503 platform.unavailable``.

**Walked, not listed.** ``test_every_id_taking_write_route_has_a_case`` walks the routes of the
production ``create_app`` -- every included router, with its prefix -- and fails when a write route
with a path parameter has neither a case in ``CASES`` nor a reasoned entry in ``NOT_A_TENANT_ID``.
``test_the_walk_sees_every_id_taking_write_of_the_document`` reconciles the walk against
``openapi/v1.json``, so a walk that stopped descending into a router cannot pass for a clean one.

Ids carried in a request **body** (``createInvitation``'s ``team_ids``, ``setResourceAccess``'s
share targets) are not path parameters and are not walked here.
"""

import json
import uuid
from collections.abc import Awaitable, Callable, Iterable, Iterator
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any

import httpx2 as httpx
import pytest
from fastapi import FastAPI
from oaf_kernel.ids import from_uuid, new_id, to_uuid
from pydantic import SecretStr
from starlette.routing import BaseRoute, Route

from oaf_api.app import create_app
from oaf_api.m13_observability.notify import code_hash
from oaf_api.settings import Settings
from tests.isolation.conftest import Tenant, World, tenant_tables
from tests.isolation.test_api_isolation import (
    Answer,
    Reply,
    _connection_of,
    _mcp_server_of,
    _merged_parameters,
    _openapi_import_of,
    _plant_buyer,
    _provider_of,
    _scannable,
    _team_of,
    app_for,
    document,
)
from tests.m08.harness import StubTriggers

WRITE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})

Key = tuple[str, str]  # (method, path template as the app serves it)


# ------------------------------------------------------------------------------------ the walk


def production_app() -> FastAPI:
    """The API process exactly as it is built in production, forwards included. No database is
    reached: building the app opens no connection."""
    return create_app(
        Settings(env="dev", database_url=SecretStr("postgresql://oaf_app@127.0.0.1:1/none"))
    )


def _walk(routes: Iterable[BaseRoute], prefix: str = "") -> Iterator[tuple[str, Route]]:
    """Every route under ``routes``, with the full path it is served at.

    ``app.routes`` is not flat in this FastAPI version: ``include_router`` leaves an
    ``_IncludedRouter`` with no path of its own, whose routes carry paths without the prefix it was
    included under. A route of any other shape fails the walk rather than being skipped, because a
    skipped route is exactly the write this module would then never call.
    """
    for route in routes:
        inner = getattr(route, "original_router", None)
        if inner is not None:
            context = getattr(route, "include_context", None)
            included = getattr(context, "prefix", None)
            assert isinstance(included, str), f"cannot read the prefix of {route!r}"
            yield from _walk(inner.routes, prefix + included)
        elif isinstance(route, Route):
            yield prefix + route.path, route
        else:
            raise AssertionError(f"a route of a shape this walk does not know: {route!r}")


def id_taking_write_routes(app: FastAPI) -> set[Key]:
    """``(method, path)`` for every write route of ``app`` with a path parameter.

    Read from the **full** path -- the router prefixes included -- as well as from the route's own
    convertors, which see only its own ``path``: a parameter declared in an ``include_router``
    prefix would otherwise make an id-taking route look as though it took none."""
    found: set[Key] = set()
    for path, route in _walk(app.router.routes):
        if route.param_convertors or "{" in path:
            found.update((method, path) for method in (route.methods or set()) & WRITE_METHODS)
    return found


# Write routes with a path parameter that names no tenant's row. Adding one here is a deliberate
# act with the reason beside it.
NOT_A_TENANT_ID: dict[Key, str] = {
    ("POST", "/v1/api-catalogue/{slug}/import"): (
        "an API catalogue entry (m05_tools.api_catalogue, installation scope, no tenant column); "
        "the import it creates or extends is the caller's own workspace's, written behind the "
        "wall (OpenAgenticFramework#598)"
    ),
    ("PUT", "/v1/api-catalogue/{slug}/settings"): (
        "an API catalogue entry (m05_tools.api_catalogue, installation scope, no tenant column); "
        "the setting it writes is the caller's own workspace's row, behind the wall, admin "
        "session only (OpenAgenticFramework#598)"
    ),
    ("POST", "/v1/starters/{slug}/use"): (
        "a starter the platform ships, the same for every tenant; the drafts it creates are the "
        "caller's own workspace's, through M6 and M8 behind the wall (oaf-api#92)"
    ),
    ("DELETE", "/v1/operator/approved-publishers/{publisher}"): (
        "a publisher slug of the installation's trust policy (m05_tools.approved_publishers, no "
        "tenant column); operator-only, and the definer refuses any other credential (oaf-api#41)"
    ),
    ("DELETE", "/v1/operator/trust-roots/{fingerprint}"): (
        "a root fingerprint of the installation's trust policy (m05_tools.trust_roots, no tenant "
        "column); operator-only, and the definer refuses any other credential (oaf-api#41)"
    ),
    (
        "POST",
        "/v1/operator/vault/master-keys/{key_id}/sealed-backup",
    ): "the installation's master key (mk- + 12 hex), no tenant's; operator-only",
    **{
        (method, "/v1/auth/{forwarded_path:path}"): (
            "forwarded to oaf-auth, which serves and isolates it; "
            "the parameter is a path, not an id"
        )
        for method in sorted(WRITE_METHODS)
    },
    **{
        (method, "/v1/runs/{forwarded_path:path}"): (
            "forwarded to oaf-orchestrator, which serves and isolates it (ruling R11, "
            "oaf-api#291); the parameter is a path, not an id. A run is tenant-scoped, so this is "
            "NOT the 'not a tenant id' reading -- there is no runs table in this release and no "
            "way to name the other tenant's run; oaf-orchestrator#21 owns that assertion"
        )
        for method in sorted(WRITE_METHODS)
    },
    **{
        (method, "/v1/pending-actions/{forwarded_path:path}"): (
            "forwarded to oaf-orchestrator, which serves and isolates it (ruling R11, "
            "oaf-api#32); the parameter is a path, not an id. A pending action is tenant-scoped, "
            "so this is NOT the 'not a tenant id' reading -- there is no pending_actions table in "
            "this repository; oaf-orchestrator's suite owns that assertion"
        )
        for method in sorted(WRITE_METHODS)
    },
    **{
        (method, "/v1/triggers/{forwarded_path:path}"): (
            "forwarded to oaf-triggers, which serves and isolates it (P2-G5, oaf-api#32); the "
            "parameter is a path, not an id. A trigger is tenant-scoped, so this is NOT the 'not a "
            "tenant id' reading -- m11_triggers is oaf-triggers' schema, with no table or service "
            "in this process; oaf-triggers' test_another_tenants_trigger_answers_not_found_"
            "everywhere (tests/db/test_admin.py) owns that assertion"
        )
        for method in sorted(WRITE_METHODS)
    },
    # oaf-api#32: the webhook ingress takes **no credential at all** -- the gateway resolves nobody
    # and withholds any bearer or cookie (asserted in tests/m12/test_forward_triggers.py) -- so
    # "tenant A's credential naming tenant B's id" is not a request it can receive. What a hook
    # token reaches (one endpoint, one answer alike for unknown and another tenant's) is
    # oaf-triggers' A79 and its tests/db/test_webhooks.py.
    ("POST", "/v1/hooks/{forwarded_path:path}"): (
        "the webhook ingress, forwarded to oaf-triggers with no credential read or passed on, so "
        "no tenant credential can name another tenant's row here; the hook token is resolved and "
        "isolated by oaf-triggers (A79, tests/db/test_webhooks.py)"
    ),
    # oaf-api#29: `{file_id}` here IS a tenant's file, but this route takes **no bearer**: it is
    # reached with a signed upload link, redeemed for a `file_link` credential bound to one file and
    # one method, so "tenant A's credential naming tenant B's id" is not a request it can receive.
    # What a link reaches -- its own file and nothing else, by path, by its secret and by the
    # walls -- is asserted in tests/m18 (test_routes, test_link_walls) and M18FilesSuite; the GET
    # half has its own case in test_api_isolation (`downloadFileContent`).
    ("PUT", "/v1/files/{file_id}/content"): (
        "a signed link's upload: no bearer credential is read, so no tenant credential can name "
        "another tenant's file here; the link's one-file binding is asserted in tests/m18"
    ),
    # `{workspace_id}` here IS a tenant id: `setWorkspaceRunCap` names the tenant it caps as the
    # operator's object (ruling R9, on the kernel's tenant-naming allowlist). It has no case
    # because no tenant credential can reach it: the gateway runs
    # `require_operator(recent_second_factor=True)` before forwarding (asserted in
    # tests/m12/test_forward.py), and the cap itself is a row of oaf-orchestrator's, which this
    # repository has no table for.
    ("PUT", "/v1/operator/workspaces/{workspace_id}/run-cap"): (
        "the tenant an operator caps (R9, allow-listed); admitted only by the installation "
        "operator with a recent second factor, never by a tenant credential; the row is "
        "oaf-orchestrator's (oaf-api#32)"
    ),
    # `{step}` is a step **number** -- `Annotated[int, Path(ge=1, le=7)]` of contract M17 section
    # 3 -- and the three things that make it exempt were each read rather than assumed, because a
    # wrong exemption here hides an isolation gap on a write route, which is worse than the red
    # check it replaces:
    #
    # * **there is no tenant row to reach.** `m17_setup` has no `tenant_id` column in any of its
    #   three tables -- its own module docstring says so, and they are outside row-level security
    #   for that reason -- and A34 (`oaf.record_setup_step`) reads and writes
    #   `m17_setup.setup_state WHERE s.id = 1`, the installation's singleton. A case asking "does
    #   tenant A see tenant B's row through this" has no second row to ask about.
    # * **its admission is not a tenant credential.** The route is
    #   `operators.require_operator(ctx, recent_second_factor=True)`, the installation operator
    #   with a second factor inside the step-up window -- which neither tenant credential in this
    #   suite is or can become by naming another tenant's id. (An earlier version of this comment
    #   said "the setup link", which is what admits M17's *token* routes. It was wrong, and a
    #   reviewer asking for the evidence is what found it. A later one said the production check
    #   was `RefusesOperator()`; that placeholder is gone, and the reason this route has no case
    #   is the two bullets around this one, not a stub.)
    # * **it cannot be reopened.** A34 raises `setup.already_completed` once
    #   `setup_state.completed_at` is set, so no step can be recorded after the installation
    #   finishes -- which is the window in which a second tenant can exist at all.
    #
    # A `CASES` entry would be the tempting fix and the wrong one: it would assert tenant isolation
    # of a route that has no tenant, pass for a reason unrelated to any wall, and read afterwards
    # as coverage.
    ("POST", "/v1/setup/steps/{step}"): (
        "a step number of the first-run sequence; m17_setup has no tenant_id in any table and "
        "A34 writes the installation's singleton row, so no tenant's row is reachable; admitted "
        "by the installation operator, not by a tenant credential"
    ),
    # `{provider}` is a sign-in provider's **kind** (oaf-api#226), and the four things that make
    # it exempt were each read rather than assumed, as the entry above requires:
    #
    # * **it cannot hold an id.** The parameter is
    #   `Annotated[SignInProviderKind, Path(...)]` with `SignInProviderKind` a three-value
    #   `Literal["google", "microsoft", "oidc"]`, so FastAPI answers 422 for anything else before
    #   the handler runs. There is no value of this parameter that names a tenant.
    # * **there is no tenant row to reach.** Both tables written are in `GLOBAL_TABLES`'s sense:
    #   `m01_identity.installation_auth_settings` is `id boolean PRIMARY KEY CHECK (id)` with no
    #   `tenant_id` column (and so no row-level security), and A134 writes `WHERE id` -- that one
    #   row; `m03_vault.installation_secrets` has no `tenant_id` column either. A case asking
    #   "does tenant A see tenant B's row through this" has no second row to ask about.
    # * **its admission is not a tenant credential.** `_admit` refuses every kind but `session`
    #   and then runs `require_operator(recent_second_factor=True)`, the installation operator;
    #   A134 refuses a non-operator from inside its own body as well, and so does M3's
    #   `oaf.write_installation_secret` on the secret.
    # * **the value it writes is not a tenant's.** The client secret is an *installation* secret
    #   (ruling R4): one provider configuration for the whole install, which every tenant's
    #   sign-in reads and no tenant owns.
    #
    # A `CASES` entry would assert tenant isolation of a route that has no tenant, pass for a
    # reason unrelated to any wall, and read afterwards as coverage.
    ("PUT", "/v1/operator/sign-in/{provider}"): (
        "a sign-in provider's kind, a three-value Literal that cannot hold an id; both tables it "
        "writes are installation-scope with no tenant_id, A134 writes the singleton row, and it "
        "is admitted by the installation operator rather than by a tenant credential"
    ),
    # `{key_id}` is a master key id (oaf-api#118), the sibling of the `sealed-backup` entry at the
    # top of this table on the same parameter of the same resource. Four things make it exempt,
    # each read rather than assumed, as the two entries above require:
    #
    # * **it cannot hold a tenant id.** `destroy_retired_master_key` refuses anything but `mk-`
    #   plus 12 lowercase hex (`valid_key_id`) before it reads a row, and A121 refuses it again
    #   from inside its own body (`p_key_id !~ '^mk-[0-9a-f]{12}$'`). A tenant id answers
    #   `vault.key_not_found`, identically to an unknown key id, so it is not an existence oracle
    #   either -- asserted in tests/m03/test_lifecycle.py.
    # * **there is no tenant row to reach.** `m03_vault.master_keys` has no `tenant_id` column
    #   (`m03_vault/0001_vault`): it is the installation's key table, outside row-level security
    #   for that reason. A121 writes that table and one `m03_vault.outbox` row whose `tenant_id`
    #   is NULL. A case asking "does tenant A see tenant B's row through this" has no second row
    #   to ask about.
    # * **its admission is not a tenant credential.** The handler calls
    #   `require_operator(recent_second_factor=True)`; `MasterKeys` then reads A125 through the
    #   caller's own scoped transaction, which refuses every credential kind but `session` and
    #   every session that is not an operator; and A121 re-checks `session_user = 'oaf_app'` with
    #   `oaf.current_credential_is_operator()` before it reads anything.
    # * **the thing it destroys is the installation's.** One master key for the whole install
    #   (ADR 0016 point 3a). No tenant owns it, and no tenant's key or secret row is touched --
    #   the gate refuses while any row still references it.
    #
    # A `CASES` entry would assert tenant isolation of a route that has no tenant, pass for a
    # reason unrelated to any wall, and read afterwards as coverage.
    ("POST", "/v1/operator/vault/master-keys/{key_id}/destruction"): (
        "the installation's master key (mk- + 12 hex), no tenant's; master_keys has no tenant_id "
        "column and the outbox row it writes has none, and it is admitted by the installation "
        "operator rather than by a tenant credential"
    ),
}


# ------------------------------------------------------------------------- one case, and its run


@dataclass(frozen=True)
class Target:
    """One way of naming the other tenant in a route, and the ids that name nothing beside it.

    ``params`` and each ``absent`` entry override the caller's own ids (``Setup.mine``), so a route
    with two ids is asked about each one with the other left valid."""

    label: str
    params: dict[str, str]
    absent: tuple[tuple[str, dict[str, str]], ...]
    # One answer for both credentials, or one per credential where a credential is refused before
    # any id is read (an API key on an owner-only or operator-only route).
    refusal: tuple[int, str] | dict[str, tuple[int, str]]

    def refusal_for(self, credential: str) -> tuple[int, str]:
        return self.refusal[credential] if isinstance(self.refusal, dict) else self.refusal


Control = Callable[[httpx.AsyncClient, str, str], Awaitable[None]]


@dataclass
class Setup:
    mine: dict[str, str]
    targets: tuple[Target, ...]
    body: dict[str, Any] | None
    control: Control
    secrets: dict[str, str] = field(default_factory=dict)


Prepare = Callable[["World", Tenant, Tenant, str, str], Awaitable[Setup]]


@dataclass(frozen=True)
class Case:
    operation_id: str
    prepare: Prepare


def fill(template: str, params: dict[str, str]) -> str:
    path = template
    for name, value in params.items():
        path = path.replace("{" + name + "}", value)
    assert "{" not in path, (template, sorted(params))
    return path


async def send(
    client: httpx.AsyncClient, method: str, bearer: str, path: str, body: dict[str, Any] | None
) -> Answer:
    reply = await client.request(
        method, path, headers={"Authorization": f"Bearer {bearer}"}, json=body
    )
    error: tuple[tuple[str, str], ...] | None = None
    if reply.status_code >= 400:
        payload = reply.json()["error"]
        error = tuple(
            sorted(
                (str(k), json.dumps(v, sort_keys=True))
                for k, v in payload.items()
                if k != "request_id"
            )
        )
    return Answer(status=reply.status_code, error=error, text=_scannable(reply))


def credentials(tenant: Tenant) -> tuple[tuple[str, str], ...]:
    return (("session", tenant.session_bearer), ("api_key", tenant.api_key_bearer))


# The authority and session tables outside the manifest's tenant tables, each with the predicate
# that finds the victim's rows in it. ``%(scope)s`` is the victim and every buyer it publishes;
# ``%(users)s`` the users holding a membership in one of them.
_AUTHORITY: dict[str, str] = {
    "oaf.memberships": "tenant_id = ANY (%(scope)s)",
    # A removed member's sessions end with it (A5): the credential rows carry that.
    "oaf.credentials": "tenant_id = ANY (%(scope)s)",
    "oaf.credential_grants": (
        "credential_hash IN (SELECT hash FROM oaf.credentials WHERE tenant_id = ANY (%(scope)s))"
    ),
    "oaf.tenant_links": "tenant_id = ANY (%(scope)s) OR parent_id = ANY (%(scope)s)",
    "oaf.lifecycle_ops": "target_tenant_id = ANY (%(scope)s)",
    # A support grant's authority copy, which A69 changes with the grant row (oaf-api#138).
    "oaf.support_grant_links": "buyer_id = ANY (%(scope)s) OR publisher_id = ANY (%(scope)s)",
    "oaf.jobs": "tenant_id = ANY (%(scope)s)",
    # The refresh families behind the members' sessions (oaf-auth's), revoked with a membership.
    "m01_identity.refresh_tokens": (
        "user_id = ANY (%(users)s) OR last_tenant_id = ANY (%(scope)s)"
    ),
    # Rows of ANY tenant that point at one of the victim's teams or members: a cross-tenant
    # reference written into the caller's own tenant is a change to the victim's world as well.
    "m01_identity.team_members (cross references)": (
        "team_id IN (SELECT id FROM m01_identity.teams WHERE tenant_id = ANY (%(scope)s)) "
        "OR membership_id IN (SELECT id FROM oaf.memberships WHERE tenant_id = ANY (%(scope)s))"
    ),
    "m01_identity.shares (cross references)": (
        "team_id IN (SELECT id FROM m01_identity.teams WHERE tenant_id = ANY (%(scope)s)) "
        "OR user_id = ANY (%(users)s)"
    ),
}


# Tables the snapshot must find populated for the victim before the calls, or "unchanged" would be
# true of an empty table.
INVENTORY = (
    "oaf.memberships",
    "oaf.credentials",
    "m01_identity.refresh_tokens",
    "m03_vault.secrets",
    "m13_observability.audit_entries",
    "m01_identity.outbox",
    "m04_providers.providers",
    "m04_providers.model_defaults",
    "m04_providers.usage_records",
)


def snapshot(world: World, victim: Tenant) -> dict[str, list[str]]:
    """Every row of ``victim``'s, read with the wall bypassed, as one digest per row.

    **Every** tenant table of the manifest, on the column its policy walls (so a table a module
    adds is read without anybody remembering to add it here): M3's secrets with their ciphertext,
    each module's outbox, M13's audit entries, M4's model defaults and usage records, and the rest.
    Read for the victim and for every buyer it publishes, because a buyer route writes the buyer's
    rows. Then the authority and session tables in ``_AUTHORITY``.

    Digests rather than the rows: a failure names the tables that changed, and a credential hash,
    a token hash or a ciphertext never reaches an assertion message."""
    buyers = [
        row[0]
        for row in world.su.execute(
            "SELECT tenant_id FROM oaf.tenant_links WHERE parent_id = %s", (victim.uuid,)
        ).fetchall()
    ]
    scope = [victim.uuid, *buyers]
    users = [
        row[0]
        for row in world.su.execute(
            "SELECT user_id FROM oaf.memberships WHERE tenant_id = ANY (%s)", (scope,)
        ).fetchall()
    ]
    params = {"scope": scope, "users": users}
    predicates = {
        qualified: f"{column} = ANY (%(scope)s)" for qualified, column in tenant_tables().items()
    }
    predicates.update(_AUTHORITY)
    out: dict[str, list[str]] = {}
    for name, predicate in predicates.items():
        table = name.split(" ", 1)[0]
        rows = world.su.execute(
            f"SELECT md5(to_jsonb(x)::text) FROM {table} x WHERE {predicate}",  # noqa: S608
            params,
        ).fetchall()
        out[name] = sorted(str(row[0]) for row in rows)
    return out


# --------------------------------------------------------------------------- rows to aim at


def _row(world: World, sql: str, params: tuple[Any, ...]) -> Any:
    row = world.su.execute(sql, params).fetchone()
    assert row is not None, sql
    return row[0]


async def _member(world: World, owner: Tenant, role: str = "viewer") -> str:
    email = f"member-{owner.label}-{uuid.uuid4().hex[:10]}@example.test"
    return str(await world.observability.m01.member(email, owner.label, role))


def _uuid_of(public: str) -> uuid.UUID:
    """The row id behind a public id this module minted (``team_…``, ``mbr_…`` and so on)."""
    return to_uuid(public, public.split("_", 1)[0])


def _team(world: World, owner: Tenant) -> str:
    team = _row(
        world,
        "INSERT INTO m01_identity.teams (tenant_id, name) VALUES (%s, %s) RETURNING id",
        (owner.uuid, f"{owner.marker}-team-{uuid.uuid4().hex[:8]}"),
    )
    return from_uuid(team, "team")


def _in_team(world: World, owner: Tenant, team: str, membership: str) -> None:
    world.su.execute(
        "INSERT INTO m01_identity.team_members (tenant_id, team_id, membership_id) "
        "VALUES (%s, %s, %s)",
        (owner.uuid, _uuid_of(team), _uuid_of(membership)),
    )


def _is_in_team(world: World, team: str, membership: str) -> bool:
    return bool(
        _row(
            world,
            "SELECT count(*) FROM m01_identity.team_members "
            "WHERE team_id = %s AND membership_id = %s",
            (_uuid_of(team), _uuid_of(membership)),
        )
    )


def _invitation(world: World, owner: Tenant) -> str:
    invitation = _row(
        world,
        "INSERT INTO m01_identity.invitations (tenant_id, email, role, token_hash, invited_by) "
        "VALUES (%s, %s, 'viewer', %s, 'usr_planted') RETURNING id",
        (
            owner.uuid,
            f"invited-{owner.label}-{uuid.uuid4().hex[:10]}@example.test",
            uuid.uuid4().hex + uuid.uuid4().hex,
        ),
    )
    return from_uuid(invitation, "inv")


def _resource(world: World, owner: Tenant) -> str:
    """A resource of ``owner``'s (kind ``agent``), shared with ``owner``'s planted team, so a
    ``setResourceAccess`` that clears its shares has something to clear."""
    target = f"{owner.marker}-res-{uuid.uuid4().hex[:8]}"
    world.su.execute(
        "INSERT INTO m01_identity.resources (tenant_id, kind, id, created_by) "
        "VALUES (%s, 'agent', %s, 'usr_planted')",
        (owner.uuid, target),
    )
    world.su.execute(
        "INSERT INTO m01_identity.shares (tenant_id, id, target_kind, target_id, actions, "
        "team_id) VALUES (%s, %s, 'agent', %s, ARRAY['definitions.read'], %s)",
        (owner.uuid, uuid.uuid4(), target, _uuid_of(_team_of(world, owner)[0])),
    )
    return target


def _shares_of(world: World, owner: Tenant, target: str) -> int:
    return int(
        _row(
            world,
            "SELECT count(*) FROM m01_identity.shares WHERE tenant_id = %s "
            "AND target_kind = 'agent' AND target_id = %s",
            (owner.uuid, target),
        )
    )


def _suspended_buyer(world: World, publisher: Tenant) -> str:
    buyer, _ = _plant_buyer(world, publisher)
    world.su.execute(
        "UPDATE m02_tenancy.tenants SET state = 'suspended', suspended_at = now(), "
        "suspended_by = 'publisher' WHERE id = %s",
        (_uuid_of(buyer),),
    )
    world.su.execute(
        "UPDATE oaf.tenant_links SET state = 'suspended', suspended_by = 'publisher' "
        "WHERE tenant_id = %s",
        (_uuid_of(buyer),),
    )
    return buyer


def _tenant_state(world: World, tenant: str) -> str:
    return str(
        _row(world, "SELECT state FROM m02_tenancy.tenants WHERE id = %s", (_uuid_of(tenant),))
    )


def _provider(world: World, owner: Tenant) -> str:
    """A provider of ``owner``'s that no model default names, so it can be deleted."""
    provider = uuid.uuid4()
    world.su.execute(
        "INSERT INTO m04_providers.providers (tenant_id, id, kind, protocol, name, status, "
        "created_by) VALUES (%s, %s, 'openai', 'openai_chat', %s, 'untested', 'usr_planted')",
        (owner.uuid, provider, f"{owner.marker}-prv-{provider.hex[:8]}"),
    )
    return from_uuid(provider, "prv")


def _count(world: World, sql: str, value: Any) -> int:
    return int(_row(world, sql, (value,)))


# --------------------------------------------------------------------------------- the controls


def _expect(
    method: str,
    template: str,
    status: int,
    own: Callable[[], Awaitable[dict[str, str]] | dict[str, str]],
    body: dict[str, Any] | None,
    effect: Callable[[dict[str, str]], bool],
    refused: dict[str, tuple[int, str]] | None = None,
) -> Control:
    """The same call, on a fresh id of the caller's own, succeeds and changes the caller's row.

    ``refused`` names a credential the route turns away before it reads any id; for it the control
    is that the caller's own id gets that same refusal, so the refusal is about the credential and
    the equality the test asserted for it is not an existence oracle either."""

    async def control(client: httpx.AsyncClient, credential: str, bearer: str) -> None:
        made = own()
        params = await made if not isinstance(made, dict) else made
        answer = await send(client, method, bearer, fill(template, params), body)
        if refused and credential in refused:
            assert (answer.status, answer.code) == refused[credential], (
                template,
                credential,
                answer.status,
                answer.code,
            )
            return
        assert answer.status == status, (template, credential, answer.status, answer.code)
        assert effect(params), (template, credential, "answered success and changed nothing")

    return control


# Codes that are a refusal of the caller or of the id. A "found" control answered with one of them
# is a route refusing everybody, which is exactly what the control exists to rule out.
_REFUSAL_PREFIXES = ("auth.", "tenant.")
_REFUSAL_CODES = frozenset({"request.validation"})


def _found(
    method: str, template: str, mine: dict[str, str], body: dict[str, Any] | None
) -> Control:
    """For a route whose success needs the egress proxy, which this process cannot reach (it holds
    no service token, so M4's key test answers ``503 platform.unavailable``).

    The control is that the caller's own provider gets past every refusal to that step: the answer
    is a 2xx, or exactly ``503 platform.unavailable`` from the egress step. A not-found, an
    ``auth.*`` or ``tenant.*`` refusal, or a validation error fails it."""

    async def control(client: httpx.AsyncClient, credential: str, bearer: str) -> None:
        answer = await send(client, method, bearer, fill(template, mine), body)
        code = answer.code or ""
        assert not (
            code.startswith(_REFUSAL_PREFIXES)
            or code.endswith(".not_found")
            or code in _REFUSAL_CODES
        ), (template, credential, answer.status, code)
        assert 200 <= answer.status < 300 or (answer.status, code) == (
            503,
            "platform.unavailable",
        ), (template, credential, answer.status, code)

    return control


# ------------------------------------------------------------------------------- M1's routes


def _absent_ids(prefix: str, them: Tenant) -> tuple[tuple[str, str], ...]:
    return (
        ("missing", new_id(prefix)),
        ("malformed", f"not-a-{prefix}-id"),
        ("their workspace", them.tenant_id),
    )


def _single(
    param: str,
    theirs: str,
    prefix: str,
    them: Tenant,
    refusal: tuple[int, str] | dict[str, tuple[int, str]],
) -> tuple[Target, ...]:
    return (
        Target(
            f"their {param}",
            {param: theirs},
            tuple((label, {param: value}) for label, value in _absent_ids(prefix, them)),
            refusal,
        ),
    )


MEMBER = "/v1/members/{membership_id}"
MEMBER_RESET_LINK = "/v1/members/{membership_id}/password-reset-link"
INVITATION = "/v1/invitations/{invitation_id}"
TEAM = "/v1/teams/{team_id}"
TEAM_MEMBER = "/v1/teams/{team_id}/members/{membership_id}"
ACCESS = "/v1/access/{target_kind}/{target_id}"


def _role_is(world: World, membership: str, role: str) -> bool:
    found = world.su.execute(
        "SELECT role FROM oaf.memberships WHERE id = %s", (_uuid_of(membership),)
    ).fetchone()
    return found is not None and found[0] == role


def _gone(world: World, membership: str) -> bool:
    return not _count(
        world, "SELECT count(*) FROM oaf.memberships WHERE id = %s", _uuid_of(membership)
    )


async def prepare_update_member_role(
    world: World, me: Tenant, them: Tenant, method: str, template: str
) -> Setup:
    theirs = await _member(world, them)
    body = {"role": "builder"}  # not the victim's current role, so a leak would change the row

    async def own() -> dict[str, str]:
        return {"membership_id": await _member(world, me)}

    return Setup(
        mine={},
        targets=_single("membership_id", theirs, "mbr", them, (404, "auth.membership_not_found")),
        body=body,
        control=_expect(
            method,
            template,
            200,
            own,
            body,
            lambda p: _role_is(world, p["membership_id"], "builder"),
        ),
        secrets={"membership id": theirs},
    )


async def prepare_remove_member(
    world: World, me: Tenant, them: Tenant, method: str, template: str
) -> Setup:
    theirs = await _member(world, them)

    async def own() -> dict[str, str]:
        return {"membership_id": await _member(world, me)}

    return Setup(
        mine={},
        targets=_single("membership_id", theirs, "mbr", them, (404, "auth.membership_not_found")),
        body=None,
        control=_expect(
            method, template, 204, own, None, lambda p: _gone(world, p["membership_id"])
        ),
        secrets={"membership id": theirs},
    )


def _has_live_reset_token(world: World, membership: str) -> bool:
    """Whether the user behind ``membership`` has an unused ``password_reset`` token.

    Read as the cluster administrator, so the wall hides nothing from the reader checking what the
    wall let through, and through the membership rather than the address: the control makes a fresh
    member each time and the address is the only other way to name them.
    """
    return bool(
        _row(
            world,
            "SELECT EXISTS (SELECT 1 FROM m01_identity.email_tokens t "
            "JOIN oaf.memberships m ON m.user_id = t.user_id "
            "WHERE m.id = %s AND t.purpose = 'password_reset' AND t.used_at IS NULL)",
            (_uuid_of(membership),),
        )
    )


async def prepare_create_password_reset_link(
    world: World, me: Tenant, them: Tenant, method: str, template: str
) -> Setup:
    """The other tenant's member answers as a membership that does not exist, and gets no token.

    The refusal that matters here is the **tenant** one, and it is the definer's: the membership
    lookup in ``m01_identity.issue_member_reset_token`` is bounded to ``oaf.current_tenant()``, so
    another tenant's id, an unknown one and a workspace id are one answer.

    A session only, so an API key is turned away before any id is read; for that credential the
    equality this sweep asserts would be an existence oracle, and ``refused`` makes the control
    assert the caller's **own** id gets that same refusal instead.
    """
    theirs = await _member(world, them)
    missing = (404, "auth.membership_not_found")
    by_kind = (403, "auth.credential_kind_not_accepted")

    async def own() -> dict[str, str]:
        return {"membership_id": await _member(world, me)}

    return Setup(
        mine={},
        targets=_single(
            "membership_id", theirs, "mbr", them, {"session": missing, "api_key": by_kind}
        ),
        body=None,
        control=_expect(
            method,
            template,
            201,
            own,
            None,
            lambda p: _has_live_reset_token(world, p["membership_id"]),
            refused={"api_key": by_kind},
        ),
        secrets={"membership id": theirs},
    )


async def prepare_revoke_invitation(
    world: World, me: Tenant, them: Tenant, method: str, template: str
) -> Setup:
    theirs = _invitation(world, them)

    def revoked(params: dict[str, str]) -> bool:
        return bool(
            _row(
                world,
                "SELECT revoked_at IS NOT NULL FROM m01_identity.invitations WHERE id = %s",
                (_uuid_of(params["invitation_id"]),),
            )
        )

    return Setup(
        mine={},
        targets=_single("invitation_id", theirs, "inv", them, (404, "auth.invitation_invalid")),
        body=None,
        control=_expect(
            method, template, 204, lambda: {"invitation_id": _invitation(world, me)}, None, revoked
        ),
        secrets={"invitation id": theirs},
    )


async def prepare_update_team(
    world: World, me: Tenant, them: Tenant, method: str, template: str
) -> Setup:
    theirs, their_name = _team_of(world, them)
    new_name = f"renamed-{uuid.uuid4().hex[:10]}"
    body = {"name": new_name}

    def renamed(params: dict[str, str]) -> bool:
        return (
            _row(
                world,
                "SELECT name FROM m01_identity.teams WHERE id = %s",
                (_uuid_of(params["team_id"]),),
            )
            == new_name
        )

    def own() -> dict[str, str]:
        return {"team_id": _team(world, me)}

    async def control(client: httpx.AsyncClient, credential: str, bearer: str) -> None:
        await _expect(method, template, 200, own, body, renamed)(client, credential, bearer)
        # A team name is unique within a tenant: free it for the next credential's control.
        world.su.execute(
            "UPDATE m01_identity.teams SET name = name || '-' || %s "
            "WHERE tenant_id = %s AND name = %s",
            (credential, me.uuid, new_name),
        )

    return Setup(
        mine={},
        targets=_single("team_id", theirs, "team", them, (404, "auth.team_not_found")),
        body=body,
        control=control,
        secrets={"team id": theirs, "team name": their_name},
    )


async def prepare_delete_team(
    world: World, me: Tenant, them: Tenant, method: str, template: str
) -> Setup:
    theirs, their_name = _team_of(world, them)

    def deleted(params: dict[str, str]) -> bool:
        return not _count(
            world,
            "SELECT count(*) FROM m01_identity.teams WHERE id = %s",
            _uuid_of(params["team_id"]),
        )

    return Setup(
        mine={},
        targets=_single("team_id", theirs, "team", them, (404, "auth.team_not_found")),
        body=None,
        control=_expect(
            method, template, 204, lambda: {"team_id": _team(world, me)}, None, deleted
        ),
        secrets={"team id": theirs, "team name": their_name},
    )


async def _team_member_targets(
    world: World, me: Tenant, them: Tenant, *, in_their_team: bool
) -> tuple[dict[str, str], tuple[Target, ...], dict[str, str]]:
    """The caller's own team and member, and three ways of naming the other tenant: its team, its
    member, and both. ``in_their_team`` puts the victim member in the victim team first, so a
    removal that crossed the wall would have a row to remove."""
    my_team, their_team = _team(world, me), _team(world, them)
    my_member, their_member = await _member(world, me), await _member(world, them)
    if in_their_team:
        _in_team(world, them, their_team, their_member)
    team_missing = (404, "auth.team_not_found")
    member_missing = (404, "auth.membership_not_found")
    targets = (
        Target(
            "their team",
            {"team_id": their_team},
            tuple((label, {"team_id": value}) for label, value in _absent_ids("team", them)),
            team_missing,
        ),
        Target(
            "their member, in my team",
            {"membership_id": their_member},
            tuple((label, {"membership_id": value}) for label, value in _absent_ids("mbr", them)),
            member_missing,
        ),
        Target(
            "their member, in their team",
            {"team_id": their_team, "membership_id": their_member},
            tuple(
                (label, {"team_id": value, "membership_id": their_member})
                for label, value in _absent_ids("team", them)
            ),
            team_missing,
        ),
    )
    return (
        {"team_id": my_team, "membership_id": my_member},
        targets,
        {"team id": their_team, "membership id": their_member},
    )


async def prepare_add_team_member(
    world: World, me: Tenant, them: Tenant, method: str, template: str
) -> Setup:
    mine, targets, secrets = await _team_member_targets(world, me, them, in_their_team=False)

    async def own() -> dict[str, str]:
        return {"team_id": mine["team_id"], "membership_id": await _member(world, me)}

    return Setup(
        mine=mine,
        targets=targets,
        body=None,
        control=_expect(
            method,
            template,
            204,
            own,
            None,
            lambda p: _is_in_team(world, p["team_id"], p["membership_id"]),
        ),
        secrets=secrets,
    )


async def prepare_remove_team_member(
    world: World, me: Tenant, them: Tenant, method: str, template: str
) -> Setup:
    mine, targets, secrets = await _team_member_targets(world, me, them, in_their_team=True)

    async def own() -> dict[str, str]:
        member = await _member(world, me)
        _in_team(world, me, mine["team_id"], member)
        return {"team_id": mine["team_id"], "membership_id": member}

    return Setup(
        mine=mine,
        targets=targets,
        body=None,
        control=_expect(
            method,
            template,
            204,
            own,
            None,
            lambda p: not _is_in_team(world, p["team_id"], p["membership_id"]),
        ),
        secrets=secrets,
    )


async def prepare_set_resource_access(
    world: World, me: Tenant, them: Tenant, method: str, template: str
) -> Setup:
    theirs = _resource(world, them)
    body: dict[str, Any] = {"shares": []}  # clears every share: a leak empties the victim's
    missing = (404, "auth.resource_not_found")
    return Setup(
        mine={"target_kind": "agent"},
        targets=(
            Target(
                "their resource",
                {"target_id": theirs},
                (
                    ("missing", {"target_id": f"absent-{uuid.uuid4().hex[:12]}"}),
                    ("their workspace", {"target_id": them.tenant_id}),
                ),
                missing,
            ),
        ),
        body=body,
        control=_expect(
            method,
            template,
            200,
            lambda: {"target_kind": "agent", "target_id": _resource(world, me)},
            body,
            lambda p: _shares_of(world, me, p["target_id"]) == 0,
        ),
        secrets={"resource id": theirs},
    )


# ------------------------------------------------------------------------------- M2's routes


def _buyer_targets(
    theirs: str, them: Tenant, refusal: tuple[int, str] | dict[str, tuple[int, str]]
) -> tuple[Target, ...]:
    return _single("buyer_id", theirs, "ten", them, refusal)


async def prepare_suspend_buyer(
    world: World, me: Tenant, them: Tenant, method: str, template: str
) -> Setup:
    theirs, name = _plant_buyer(world, them)
    body = {"reason": "isolation"}
    return Setup(
        mine={},
        targets=_buyer_targets(theirs, them, (403, "tenant.not_parent")),
        body=body,
        control=_expect(
            method,
            template,
            200,
            lambda: {"buyer_id": _plant_buyer(world, me)[0]},
            body,
            lambda p: _tenant_state(world, p["buyer_id"]) == "suspended",
        ),
        secrets={"buyer id": theirs, "buyer name": name},
    )


async def prepare_reactivate_buyer(
    world: World, me: Tenant, them: Tenant, method: str, template: str
) -> Setup:
    theirs = _suspended_buyer(world, them)
    return Setup(
        mine={},
        targets=_buyer_targets(theirs, them, (403, "tenant.not_parent")),
        body=None,
        control=_expect(
            method,
            template,
            200,
            lambda: {"buyer_id": _suspended_buyer(world, me)},
            None,
            lambda p: _tenant_state(world, p["buyer_id"]) == "active",
        ),
        secrets={"buyer id": theirs},
    )


async def prepare_delete_buyer(
    world: World, me: Tenant, them: Tenant, method: str, template: str
) -> Setup:
    # The API-key half is vacuous: ``tenancy.delete`` is an owner's action and the seeded key is an
    # admin's, so the key is refused (``auth.forbidden``) before any id is read, for B's id and a
    # missing one alike. Only the session half tests the wall on this route.
    by_role = (403, "auth.forbidden")
    theirs, name = _plant_buyer(world, them)
    return Setup(
        mine={},
        targets=_buyer_targets(
            theirs, them, {"session": (404, "tenant.not_found"), "api_key": by_role}
        ),
        body=None,
        control=_expect(
            method,
            template,
            200,
            lambda: {"buyer_id": _plant_buyer(world, me)[0]},
            None,
            lambda p: _tenant_state(world, p["buyer_id"]) == "deleted",
            refused={"api_key": by_role},
        ),
        secrets={"buyer id": theirs, "buyer name": name},
    )


# --- support grants (oaf-api#138) --------------------------------------------------------------


def _grant(world: World, buyer: uuid.UUID, publisher: uuid.UUID) -> str:
    """A requested support grant, written where A67 writes one: the buyer's row and its
    authority copy. Planted as the cluster administrator, as the buyers above are."""
    grant = uuid.uuid4()
    world.su.execute(
        "INSERT INTO m02_tenancy.support_grants (tenant_id, id, publisher_tenant_id, actions, "
        "reason, requested_by, state, duration) VALUES (%s, %s, %s, ARRAY['definitions.read'], "
        "'isolation', 'planted', 'requested', interval '1 hour')",
        (buyer, grant, publisher),
    )
    world.su.execute(
        "INSERT INTO oaf.support_grant_links (grant_id, buyer_id, publisher_id, state) "
        "VALUES (%s, %s, %s, 'requested')",
        (grant, buyer, publisher),
    )
    return from_uuid(grant, "sgr")


def _their_grant(world: World, them: Tenant) -> str:
    """A grant between the other tenant and its own buyer."""
    buyer, _ = _plant_buyer(world, them)
    return _grant(world, _uuid_of(buyer), them.uuid)


def _own_grant(world: World, me: Tenant) -> str:
    """A grant the caller can decide: one asked of the caller by a publisher that is its parent.
    The parent link is the authority row A69 reads, so the caller becomes that publisher's buyer
    there -- after the isolation calls and the snapshot, since controls run last."""
    publisher = uuid.uuid4()
    world.su.execute(
        "INSERT INTO oaf.tenant_links (tenant_id, state) VALUES (%s, 'active') "
        "ON CONFLICT DO NOTHING",
        (publisher,),
    )
    world.su.execute(
        "UPDATE oaf.tenant_links SET parent_id = %s WHERE tenant_id = %s", (publisher, me.uuid)
    )
    return _grant(world, me.uuid, publisher)


def _grant_state(world: World, grant: str) -> str:
    return str(
        _row(
            world,
            "SELECT state FROM oaf.support_grant_links WHERE grant_id = %s",
            (_uuid_of(grant),),
        )
    )


async def prepare_request_support_grant(
    world: World, me: Tenant, them: Tenant, method: str, template: str
) -> Setup:
    theirs, name = _plant_buyer(world, them)
    body = {"actions": ["definitions.read"], "duration_hours": 1, "reason": "isolation"}
    return Setup(
        mine={},
        targets=_buyer_targets(theirs, them, (403, "tenant.not_parent")),
        body=body,
        control=_expect(
            method,
            template,
            200,
            lambda: {"buyer_id": _plant_buyer(world, me)[0]},
            body,
            lambda p: (
                _count(
                    world,
                    "SELECT count(*) FROM m02_tenancy.support_grants WHERE tenant_id = %s",
                    _uuid_of(p["buyer_id"]),
                )
                == 1
            ),
        ),
        secrets={"buyer id": theirs, "buyer name": name},
    )


def _decision_case(state: str, session_only: bool) -> Prepare:
    """Approve, reject or revoke the other tenant's grant: ``tenant.grant_not_found``, as for a
    grant that does not exist. Approve and reject admit a session only, so an API key is turned
    away before any id is read."""

    async def prepare(world: World, me: Tenant, them: Tenant, method: str, template: str) -> Setup:
        theirs = _their_grant(world, them)
        missing = (404, "tenant.grant_not_found")
        by_kind = (403, "auth.credential_kind_not_accepted")
        refusal: tuple[int, str] | dict[str, tuple[int, str]] = (
            {"session": missing, "api_key": by_kind} if session_only else missing
        )
        return Setup(
            mine={},
            targets=_single("grant_id", theirs, "sgr", them, refusal),
            body=None,
            control=_expect(
                method,
                template,
                200,
                lambda: {"grant_id": _own_grant(world, me)},
                None,
                lambda p: _grant_state(world, p["grant_id"]) == state,
                refused={"api_key": by_kind} if session_only else None,
            ),
            secrets={"grant id": theirs},
        )

    return prepare


def _operator_case(body: dict[str, Any] | None) -> Prepare:
    """The operator's workspace routes. A tenant that is not the operator naming the other
    tenant's workspace answers as it does for a workspace that does not exist, and changes nothing.

    **No longer vacuous: the real check landed with oaf-api#16 and the positive control now
    passes.** This paragraph used to say the equality below held because nobody got in rather than
    because of the wall, and that the day M01's real check landed the control *must* be a 200 that
    changed the other workspace. That day is this one, and the ``RefusesOperator`` escape hatch is
    gone.

    It took one thing that paragraph could not have known: the real gate asks for a **recent second
    factor** as well as for the operator identity (A129), so making the caller's owner an operator
    is no longer enough. The control enrols them and records a presentation --
    ``seed_operator_step_up``, the same two writes M1's harness uses -- and then the 200 is
    required. Without that it answered ``401 auth.step_up_required``, which is the
    gate working rather than the wall, and accepting it here would have put the control straight
    back to vacuous.

    **And reactivation needs its target suspended**, which no caller had ever reached far enough to
    discover: it answered ``409 tenant.invalid_state`` on a workspace that was never suspended. The
    control puts the target in the state the route under test requires, which is the other thing a
    vacuous positive control never has to get right.

    An API key is never an operator's credential (``auth.credential_kind_not_accepted``).
    """

    async def prepare(world: World, me: Tenant, them: Tenant, method: str, template: str) -> Setup:
        targets = (
            Target(
                "their workspace",
                {"workspace_id": them.tenant_id},
                (
                    ("missing", {"workspace_id": new_id("ten")}),
                    ("malformed", {"workspace_id": "not-a-ten-id"}),
                    ("my workspace", {"workspace_id": me.tenant_id}),
                ),
                {
                    "session": (403, "auth.operator_required"),
                    "api_key": (403, "auth.credential_kind_not_accepted"),
                },
            ),
        )

        async def control(client: httpx.AsyncClient, credential: str, bearer: str) -> None:
            path = fill(template, {"workspace_id": them.tenant_id})
            if credential == "api_key":
                answer = await send(client, method, bearer, path, body)
                assert (answer.status, answer.code) == (
                    403,
                    "auth.credential_kind_not_accepted",
                ), (template, answer.status, answer.code)
                return
            world.su.execute(
                "INSERT INTO m01_identity.operators (user_id) SELECT id FROM m01_identity.users "
                "WHERE lower(email) = lower(%s) ON CONFLICT DO NOTHING",
                (me.owner_email,),
            )
            # The operator identity is half the gate; the other half is a recent second factor.
            world.observability.m01.seed_operator_step_up(me.owner_email)
            # Reactivation requires a suspended workspace; suspension requires a live one.
            if "reactivation" in template:
                world.su.execute(
                    "UPDATE m02_tenancy.tenants SET state = 'suspended', suspended_at = now(), "
                    "suspended_by = 'operator' WHERE id = %s",
                    (them.uuid,),
                )
                world.su.execute(
                    "UPDATE oaf.tenant_links SET state = 'suspended', suspended_by = 'operator' "
                    "WHERE tenant_id = %s",
                    (them.uuid,),
                )
            before = snapshot(world, them)
            answer = await send(client, method, bearer, path, body)
            assert answer.status == 200, (template, answer.status, answer.code)
            assert snapshot(world, them) != before, (template, "answered 200, changed nothing")

        return Setup(mine={}, targets=targets, body=body, control=control)

    return prepare


# ------------------------------------------------------------------------------- M4's routes


def _provider_case(
    body: dict[str, Any] | None,
    status: int | None,
    effect: Callable[[World, dict[str, str]], bool] | None,
    *,
    fresh: bool,
) -> Prepare:
    """M4's provider writes. ``status`` and ``effect`` are the positive control; ``None`` for the
    three routes whose success needs the egress proxy, where the control is that the caller's own
    provider is found (see ``_found``)."""

    async def prepare(world: World, me: Tenant, them: Tenant, method: str, template: str) -> Setup:
        theirs, name = _provider_of(world, them)
        # The victim's provider holds the victim's real sealed secret as its key, so a write that
        # crossed the wall on ``replaceProviderKey`` or ``deleteProvider`` would reach M3's row too.
        world.su.execute(
            "UPDATE m04_providers.providers SET secret_id = %s WHERE id = %s",
            (_uuid_of(them.ids[2]), _uuid_of(theirs)),
        )
        mine = {"provider_id": _provider(world, me)}
        if status is None or effect is None:
            control = _found(method, template, mine, body)
        else:
            check = effect

            def own() -> dict[str, str]:
                return {"provider_id": _provider(world, me)} if fresh else mine

            control = _expect(method, template, status, own, body, lambda p: check(world, p))
        return Setup(
            mine={},
            targets=_single("provider_id", theirs, "prv", them, (404, "provider.not_found")),
            body=body,
            control=control,
            secrets={"provider id": theirs, "provider name": name},
        )

    return prepare


def _provider_named(name: str) -> Callable[[World, dict[str, str]], bool]:
    def check(world: World, params: dict[str, str]) -> bool:
        return (
            _row(
                world,
                "SELECT name FROM m04_providers.providers WHERE id = %s",
                (_uuid_of(params["provider_id"]),),
            )
            == name
        )

    return check


def _provider_gone(world: World, params: dict[str, str]) -> bool:
    return not _count(
        world,
        "SELECT count(*) FROM m04_providers.providers WHERE id = %s",
        _uuid_of(params["provider_id"]),
    )


_RENAMED_PROVIDER = f"renamed-provider-{uuid.uuid4().hex[:8]}"


# ---------------------------------------------------------------------------------- the registry


# Every id-taking write route of ``create_app``, keyed as the walk reports it. A route missing here
# fails ``test_every_id_taking_write_route_has_a_case``.

# ----------------------------------------------------------------- M1's API-key writes (oaf-api#16)

API_KEY = "/v1/api-keys/{api_key_id}"
API_KEY_REVOCATION = "/v1/api-keys/{api_key_id}/revocation"


async def _a_key_of(world: World, owner: Tenant) -> str:
    """A fresh API key of ``owner``'s, minted through M1 rather than planted.

    Minted so the credential row and the ``api_keys`` row agree, which is the thing A94 and A130
    are about: a planted row with no credential would make ``revokeApiKey`` answer 404 for a reason
    that has nothing to do with the wall.
    """
    ctx = await world.observability.m01.member_context(owner.owner_email, owner.label)
    info, _ = await world.observability.m01.create_api_key(
        ctx, "viewer", world.observability.m01.now() + timedelta(days=1)
    )
    return info.api_key_id


def _key_role_is(world: World, key_id: str, role: str) -> bool:
    found = world.su.execute(
        "SELECT role FROM m01_identity.api_keys WHERE id = %s", (_uuid_of(key_id),)
    ).fetchone()
    return found is not None and found[0] == role


def _key_revoked(world: World, key_id: str) -> bool:
    return bool(
        _row(
            world,
            "SELECT revoked_at IS NOT NULL FROM m01_identity.api_keys WHERE id = %s",
            (_uuid_of(key_id),),
        )
    )


async def prepare_update_api_key(
    world: World, me: Tenant, them: Tenant, method: str, template: str
) -> Setup:
    """Lowering the role of the other tenant's key answers as a key that does not exist.

    ``tenant_wall`` is what makes that true rather than the statement: the UPDATE carries no tenant
    predicate at all, so the row is invisible rather than merely unmatched, and the route cannot
    tell it from an id that was never minted.
    """
    theirs = them.ids[1]
    body = {"role": "viewer"}

    async def mine() -> dict[str, str]:
        return {"api_key_id": await _a_key_of(world, me)}

    return Setup(
        mine={},
        targets=_single("api_key_id", theirs, "key", them, (404, "auth.api_key_not_found")),
        body=body,
        control=_expect(
            method,
            template,
            200,
            mine,
            body,
            lambda params: _key_role_is(world, params["api_key_id"], "viewer"),
        ),
        secrets={"their api key id": theirs},
    )


async def prepare_revoke_api_key(
    world: World, me: Tenant, them: Tenant, method: str, template: str
) -> Setup:
    """Revoking the other tenant's key answers as a key that does not exist, and leaves it live.

    A130 returns ``false`` for unknown, already revoked and another tenant's key alike -- its owner
    is ``NOBYPASSRLS``, so the wall hides the row from the definer too -- and the route turns that
    one ``false`` into one 404. Measured on oaf-api#16 by mutation: drop the definer's own tenant
    predicate and this still refuses; drop it **and** make the owner bypassing and the definer
    revokes another tenant's key.
    """
    theirs = them.ids[1]

    async def mine() -> dict[str, str]:
        return {"api_key_id": await _a_key_of(world, me)}

    return Setup(
        mine={},
        targets=_single("api_key_id", theirs, "key", them, (404, "auth.api_key_not_found")),
        body=None,
        control=_expect(
            method,
            template,
            204,
            mine,
            None,
            lambda params: _key_revoked(world, params["api_key_id"]),
        ),
        secrets={"their api key id": theirs},
    )


# ---------------------------------------------------------------------------- M6's agent writes


def _agent_of(world: World, owner: Tenant) -> tuple[str, str]:
    """``owner``'s planted agent (``PLANTS``): its public id and its name, the row marker."""
    row = world.su.execute(
        "SELECT id, name FROM m06_agents.agents WHERE tenant_id = %s ORDER BY id LIMIT 1",
        (owner.uuid,),
    ).fetchone()
    assert row is not None, f"no agent planted for {owner.label}"
    return from_uuid(row[0], "agt"), str(row[1])


def _planted_test(world: World, owner: Tenant, agent: str) -> str:
    """A saved test of ``owner``'s agent, planted as the cluster administrator."""
    test = uuid.uuid4()
    world.su.execute(
        "INSERT INTO m06_agents.agent_tests (tenant_id, id, agent_id, name, test_case, created_by) "
        "VALUES (%s, %s, %s, %s, %s::jsonb, 'usr_planted')",
        (
            owner.uuid,
            test,
            _uuid_of(agent),
            f"{owner.marker}-test-{test.hex[:8]}",
            '{"input": {"message": "hi"}, "assertions": '
            '[{"type": "contains", "path": "answer", "text": "yes"}]}',
        ),
    )
    return from_uuid(test, "atst")


def _hand_lock(world: World, me: Tenant, credential: str, agent: str) -> None:
    holder = (me.session if credential == "session" else me.api_key).actor.id
    world.su.execute(
        "UPDATE m06_agents.edit_locks SET holder_user_id = %s, last_renewed_at = now(), "
        "released_at = NULL WHERE agent_id = %s",
        (holder, _uuid_of(agent)),
    )


_SAYS_YES = {
    "input": {"message": "hi"},
    "assertions": [{"type": "contains", "path": "answer", "text": "yes"}],
}


def _agent_test_case(kind: str) -> Prepare:
    """M6's agent-test writes (oaf-api#51). The victim's agent is ``agent.not_found``, exactly as
    one that names nothing. The control is the caller's own agent: ``create`` makes a test (201,
    after the caller is handed the lock), and ``from_run``, ``run`` and ``test_run`` get past
    every refusal of the caller and the id to M9, which this process cannot reach (no service
    token: ``503 platform.unavailable``)."""

    async def prepare(world: World, me: Tenant, them: Tenant, method: str, template: str) -> Setup:
        theirs, name = _agent_of(world, them)
        mine, _ = _agent_of(world, me)
        body: dict[str, Any] = {
            "create": _SAYS_YES,
            "from_run": {"run_id": new_id("run")},
            "run": {},
            "test_run": {"input": {"message": "hi"}},
        }[kind]

        async def control(client: httpx.AsyncClient, credential: str, bearer: str) -> None:
            _hand_lock(world, me, credential, mine)
            answer = await send(client, method, bearer, fill(template, {"agent_id": mine}), body)
            want = (201, None) if kind == "create" else (503, "platform.unavailable")
            assert (answer.status, answer.code) == want, (template, credential, answer.code)

        return Setup(
            mine={},
            targets=_single("agent_id", theirs, "agt", them, (404, "agent.not_found")),
            body=body,
            control=control,
            secrets={"agent id": theirs, "agent name": name},
        )

    return prepare


def _one_test_case(kind: str) -> Prepare:
    """``updateAgentTest`` and ``deleteAgentTest`` (oaf-api#51): two ids, each asked about with
    the other the caller's own. The victim's agent is ``agent.not_found``; the victim's test under
    the caller's agent is ``agent_test.not_found``, as a missing one. The control edits or deletes
    the caller's own test (after the caller is handed the lock)."""

    async def prepare(world: World, me: Tenant, them: Tenant, method: str, template: str) -> Setup:
        their_agent, name = _agent_of(world, them)
        mine, _ = _agent_of(world, me)
        their_test = _planted_test(world, them, their_agent)
        my_test = _planted_test(world, me, mine)
        body: dict[str, Any] | None = (
            {"name": "renamed-by-the-isolation-suite"} if (kind == "update") else None
        )

        async def control(client: httpx.AsyncClient, credential: str, bearer: str) -> None:
            _hand_lock(world, me, credential, mine)
            fresh = _planted_test(world, me, mine)
            path = fill(template, {"agent_id": mine, "test_id": fresh})
            answer = await send(client, method, bearer, path, body)
            want = 200 if kind == "update" else 204
            assert answer.status == want, (template, credential, answer.status, answer.code)

        absent_agents = tuple(
            (label, {"agent_id": value}) for label, value in _absent_ids("agt", them)
        )
        absent_tests = tuple(
            (label, {"test_id": value}) for label, value in _absent_ids("atst", them)
        )
        return Setup(
            mine={"agent_id": mine, "test_id": my_test},
            targets=(
                Target(
                    "their agent_id",
                    {"agent_id": their_agent},
                    absent_agents,
                    (404, "agent.not_found"),
                ),
                Target(
                    "their test_id",
                    {"test_id": their_test},
                    absent_tests,
                    (404, "agent_test.not_found"),
                ),
            ),
            body=body,
            control=control,
            secrets={"agent id": their_agent, "agent name": name, "test id": their_test},
        )

    return prepare


def _agent_case(body: dict[str, Any] | None, extra: dict[str, str] | None = None) -> Prepare:
    """M6's two draft writes (oaf-api#291).

    **The control is reduced, and here is exactly why.** Both routes require ``If-Match`` and
    ``send`` has no way to set a header, so the caller's own agent cannot be *successfully*
    written through this harness. What it can prove is the half that matters to this suite: the
    caller's own id gets **all the way past the lookup and the lock** and is refused only by the
    precondition (``agent.stale_draft``, 412), while the victim's id is refused as an id that
    names nothing (``agent.not_found``, 404). Those two answers differ, and that difference is
    the wall -- a route that answered 404 for both would fail the control, and one that answered
    412 for both would fail the target.

    So the control hands the caller the lock first. The planted row is held by ``usr_planted``,
    which would stop every caller at ``agent.locked`` (409) -- a refusal that also proves the row
    was found, but one that stops **before** the precondition and so measures less. Handing over
    the lock moves the control one step further in, and it touches the **caller's own** agent,
    never the victim's, which is why it runs after the unchanged-rows snapshot.

    This is the same shape as ``_found`` for M4's three proxy-dependent routes: a control that
    reaches the step rather than completing it, said out loud rather than quietly weakened. The
    successful write and its effect on the row are measured against the database in
    ``tests/m06/test_agents.py``, which can set the header.
    """

    async def prepare(world: World, me: Tenant, them: Tenant, method: str, template: str) -> Setup:
        theirs, name = _agent_of(world, them)
        mine, _ = _agent_of(world, me)

        async def control(client: httpx.AsyncClient, credential: str, bearer: str) -> None:
            holder = (me.session if credential == "session" else me.api_key).actor.id
            world.su.execute(
                "UPDATE m06_agents.edit_locks SET holder_user_id = %s WHERE agent_id = %s",
                (holder, _uuid_of(mine)),
            )
            path = fill(template, {"agent_id": mine, **(extra or {})})
            answer = await send(client, method, bearer, path, body)
            assert (answer.status, answer.code) == (412, "agent.stale_draft"), (
                template,
                credential,
                answer.status,
                answer.code,
            )

        return Setup(
            mine=dict(extra or {}),
            targets=_single("agent_id", theirs, "agt", them, (404, "agent.not_found")),
            body=body,
            control=control,
            secrets={"agent id": theirs, "agent name": name},
        )

    return prepare


# ----------------------------------------------- M6's lifecycle and edit-lock writes (oaf-api#47)

AGENT = "/v1/agents/{agent_id}"
AGENT_LOCK = "/v1/agents/{agent_id}/lock"

# The four lock operations admit a person at a screen and nothing else (section 3 *Edit lock*), so
# the admin key is refused by its kind before any id is read: only the session half of those four
# tests the wall, and the control for the key is that the caller's own agent gets the same 403.
_LOCK_REFUSAL: dict[str, tuple[int, str]] = {
    "session": (404, "agent.not_found"),
    "api_key": (403, "auth.credential_kind_not_accepted"),
}


def _set_lock(world: World, owner: Tenant, agent_id: str, holder: str, age_s: int) -> None:
    """``owner``'s agent locked by ``holder``, last renewed ``age_s`` seconds ago (120 s is the
    lease, so 0 is live and 600 has run out)."""
    world.su.execute(
        "INSERT INTO m06_agents.edit_locks (tenant_id, agent_id, holder_user_id, acquired_at, "
        "last_renewed_at) VALUES (%s, %s, %s, now() - make_interval(secs => %s), "
        "now() - make_interval(secs => %s)) ON CONFLICT (tenant_id, agent_id) DO UPDATE SET "
        "holder_user_id = EXCLUDED.holder_user_id, acquired_at = EXCLUDED.acquired_at, "
        "last_renewed_at = EXCLUDED.last_renewed_at, released_at = NULL, "
        "version = m06_agents.edit_locks.version + 1",
        (owner.uuid, _uuid_of(agent_id), holder, age_s, age_s),
    )


def _lock_row(world: World, agent_id: str) -> Any:
    return world.su.execute(
        "SELECT holder_user_id, last_renewed_at > now() - interval '30 seconds' "
        "FROM m06_agents.edit_locks WHERE agent_id = %s",
        (_uuid_of(agent_id),),
    ).fetchone()


def _released(world: World, agent_id: str) -> bool:
    row = world.su.execute(
        "SELECT released_at IS NOT NULL FROM m06_agents.edit_locks WHERE agent_id = %s",
        (_uuid_of(agent_id),),
    ).fetchone()
    return bool(row is not None and row[0])


def _fresh_agent(world: World, owner: Tenant) -> str:
    """A new draft of ``owner``'s that nothing references, so a delete of it can succeed."""
    agent = uuid.uuid4()
    world.su.execute(
        "INSERT INTO m06_agents.agents (tenant_id, id, name, prompt, created_by) "
        "VALUES (%s, %s, %s, 'control', 'usr_planted')",
        (owner.uuid, agent, f"{owner.marker}-agent-{agent.hex[:8]}"),
    )
    return from_uuid(agent, "agt")


def _agent_state(world: World, agent_id: str) -> tuple[str, int | None]:
    row = world.su.execute(
        "SELECT state, current_version FROM m06_agents.agents WHERE id = %s",
        (_uuid_of(agent_id),),
    ).fetchone()
    assert row is not None
    return str(row[0]), row[1]


def _publish_planted(world: World, owner: Tenant, agent_id: str) -> None:
    """``owner``'s planted agent as published at its planted version 1."""
    world.su.execute(
        "UPDATE m06_agents.agents SET state = 'published', current_version = 1 "
        "WHERE tenant_id = %s AND id = %s",
        (owner.uuid, _uuid_of(agent_id)),
    )


def _agent_lifecycle_case(kind: str) -> Prepare:
    """M6's id-taking writes of oaf-api#47: the four lock operations, stop, copy and delete.

    **The victim's row is set up so that a call which crossed the wall would succeed**, and so
    would change the victim's rows: before ``acquire`` its lock has run out; before ``renew`` and
    ``release`` it is held, live, by the caller's own session user; before ``stop`` it is
    published. ``takeover`` and ``copy`` succeed on the planted row as it is, and the planted
    agent is pinned by a workflow version, so a ``delete`` that crossed would answer
    ``agent.referenced`` rather than the missing id's ``agent.not_found``.

    **The control is a real success on the caller's own agent** that changes the caller's row:
    the lock is the caller's (acquire, takeover), renewed (renew) or gone (release); the agent is
    a draft again (stop), copied (copy) or deleted (delete).
    """

    async def prepare(world: World, me: Tenant, them: Tenant, method: str, template: str) -> Setup:
        theirs, name = _agent_of(world, them)
        mine, my_name = _agent_of(world, me)
        user = me.session.actor.id
        refusal: tuple[int, str] | dict[str, tuple[int, str]] = (404, "agent.not_found")
        refused: dict[str, tuple[int, str]] | None = None
        body: dict[str, Any] | None = None
        if kind in ("acquire", "renew", "release", "takeover"):
            refusal = _LOCK_REFUSAL
            refused = {"api_key": _LOCK_REFUSAL["api_key"]}

        own: Callable[[], dict[str, str]]
        effect: Callable[[dict[str, str]], bool]
        status = 200
        if kind == "acquire":
            _set_lock(world, them, theirs, "usr_planted", 600)

            def own() -> dict[str, str]:
                world.su.execute(
                    "DELETE FROM m06_agents.edit_locks WHERE agent_id = %s", (_uuid_of(mine),)
                )
                return {"agent_id": mine}

            def effect(p: dict[str, str]) -> bool:
                return bool(_lock_row(world, p["agent_id"]) == (user, True))

        elif kind == "renew":
            _set_lock(world, them, theirs, user, 0)

            def own() -> dict[str, str]:
                _set_lock(world, me, mine, user, 60)
                return {"agent_id": mine}

            def effect(p: dict[str, str]) -> bool:
                return bool(_lock_row(world, p["agent_id"]) == (user, True))

        elif kind == "release":
            _set_lock(world, them, theirs, user, 0)
            status = 204

            def own() -> dict[str, str]:
                _set_lock(world, me, mine, user, 0)
                return {"agent_id": mine}

            def effect(p: dict[str, str]) -> bool:
                # A released lock keeps its row (its version must never restart), marked released.
                return _released(world, p["agent_id"])

        elif kind == "takeover":

            def own() -> dict[str, str]:
                _set_lock(world, me, mine, "usr_planted", 0)
                return {"agent_id": mine}

            def effect(p: dict[str, str]) -> bool:
                return bool(_lock_row(world, p["agent_id"]) == (user, True))

        elif kind == "stop":
            _publish_planted(world, them, theirs)
            body = {}

            def own() -> dict[str, str]:
                _publish_planted(world, me, mine)
                return {"agent_id": mine}

            def effect(p: dict[str, str]) -> bool:
                return _agent_state(world, p["agent_id"]) == ("draft", None)

        elif kind == "rollback":
            # OpenAgenticFramework#597: the victim is published at version 1, so a roll back to
            # it that crossed the wall would answer 200 (and move its entry points) rather than
            # the missing id's 404. The control makes the caller's own version 1 live.
            _publish_planted(world, them, theirs)
            body = {"version": 1}

            def own() -> dict[str, str]:
                _publish_planted(world, me, mine)
                return {"agent_id": mine}

            def effect(p: dict[str, str]) -> bool:
                return _agent_state(world, p["agent_id"]) == ("published", 1)

        elif kind == "copy":
            body = {}
            status = 201
            copies = f"{my_name} (copy)"

            def count() -> int:
                return _count(
                    world,
                    "SELECT count(*) FROM m06_agents.agents WHERE name = %s",
                    copies,
                )

            seen: list[int] = []

            def own() -> dict[str, str]:
                seen.append(count())
                return {"agent_id": mine}

            def effect(p: dict[str, str]) -> bool:
                return count() == seen[-1] + 1

        else:
            assert kind == "delete", kind
            status = 204

            def own() -> dict[str, str]:
                return {"agent_id": _fresh_agent(world, me)}

            def effect(p: dict[str, str]) -> bool:
                return _agent_state(world, p["agent_id"])[0] == "deleted"

        return Setup(
            mine={},
            targets=_single("agent_id", theirs, "agt", them, refusal),
            body=body,
            control=_expect(method, template, status, own, body, effect, refused),
            secrets={"agent id": theirs, "agent name": name},
        )

    return prepare


# ------------------------------------------------------------------------- M6's memory (oaf-api#50)

THREAD_MESSAGES = "/v1/threads/{thread_id}/messages"
AGENT_NOTES = "/v1/agents/{agent_id}/notes"
AGENT_NOTE = "/v1/agents/{agent_id}/notes/{note_id}"
# appendThreadMessages and saveAgentNote are a run's alone (contract M06 section 3): a session and
# an API key are refused by their kind before any id is read, so the wall behind them is measured
# in tests/m06/test_memory.py with run credentials, and here the control is that the caller's own
# id gets that same refusal -- so it is no existence oracle either.
_RUN_ONLY: dict[str, tuple[int, str]] = {
    "session": (403, "auth.credential_kind_not_accepted"),
    "api_key": (403, "auth.credential_kind_not_accepted"),
}


def _thread_row_of(world: World, owner: Tenant) -> str:
    row = world.su.execute(
        "SELECT id FROM m06_agents.threads WHERE tenant_id = %s ORDER BY id LIMIT 1",
        (owner.uuid,),
    ).fetchone()
    assert row is not None, f"no thread planted for {owner.label}"
    return from_uuid(row[0], "thr")


def _note(world: World, owner: Tenant, agent_id: str) -> str:
    """A fresh agent-wide note of ``owner``'s agent, carrying the marker."""
    return from_uuid(
        _row(
            world,
            "INSERT INTO m06_agents.notes (tenant_id, agent_id, text, run_id) "
            "VALUES (%s, %s, %s, %s) RETURNING id",
            (owner.uuid, _uuid_of(agent_id), owner.marker, new_id("run")),
        ),
        "note",
    )


def _note_gone(world: World, params: dict[str, str]) -> bool:
    return not _count(
        world, "SELECT count(*) FROM m06_agents.notes WHERE id = %s", _uuid_of(params["note_id"])
    )


async def _create_thread(
    world: World, me: Tenant, them: Tenant, method: str, template: str
) -> Setup:
    """``createThread`` is a session's (a UI chat). The victim's agent answers
    ``agent.not_found``; the caller's own planted agent, a draft with no published version, gets
    past the lookup to ``agent.memory_off`` (409) -- a reduced control, for the reason
    ``_agent_case`` gives: the difference between the two answers is the wall. A thread actually
    created, and its owner, are measured in tests/m06/test_memory.py."""
    theirs, name = _agent_of(world, them)
    mine, _ = _agent_of(world, me)

    async def control(client: httpx.AsyncClient, credential: str, bearer: str) -> None:
        answer = await send(client, method, bearer, fill(template, {"agent_id": mine}), None)
        expected = (
            (409, "agent.memory_off")
            if credential == "session"
            else (403, "auth.credential_kind_not_accepted")
        )
        assert (answer.status, answer.code) == expected, (template, credential, answer.code)

    return Setup(
        mine={},
        targets=_single(
            "agent_id",
            theirs,
            "agt",
            them,
            {"session": (404, "agent.not_found"), "api_key": _RUN_ONLY["api_key"]},
        ),
        body=None,
        control=control,
        secrets={"agent id": theirs, "agent name": name},
    )


async def _append_thread_messages(
    world: World, me: Tenant, them: Tenant, method: str, template: str
) -> Setup:
    theirs = _thread_row_of(world, them)
    mine = _thread_row_of(world, me)
    body = {"messages": [{"role": "user", "parts": [{"type": "text", "text": "crossed"}]}]}
    return Setup(
        mine={},
        targets=_single("thread_id", theirs, "thr", them, _RUN_ONLY),
        body=body,
        control=_expect(
            method, template, 204, lambda: {"thread_id": mine}, body, lambda p: False, _RUN_ONLY
        ),
        secrets={"thread id": theirs},
    )


async def _save_agent_note(
    world: World, me: Tenant, them: Tenant, method: str, template: str
) -> Setup:
    theirs, name = _agent_of(world, them)
    mine, _ = _agent_of(world, me)
    body = {"text": "crossed"}
    return Setup(
        mine={},
        targets=_single("agent_id", theirs, "agt", them, _RUN_ONLY),
        body=body,
        control=_expect(
            method, template, 201, lambda: {"agent_id": mine}, body, lambda p: False, _RUN_ONLY
        ),
        secrets={"agent id": theirs, "agent name": name},
    )


async def _delete_agent_note(
    world: World, me: Tenant, them: Tenant, method: str, template: str
) -> Setup:
    """The victim's agent answers ``agent.not_found``; the victim's note under the caller's own
    agent ``note.not_found``, the same as a note that does not exist. The control deletes a fresh
    note of the caller's own agent."""
    theirs, name = _agent_of(world, them)
    mine, _ = _agent_of(world, me)
    their_note = _note(world, them, theirs)
    return Setup(
        mine={"agent_id": mine, "note_id": _note(world, me, mine)},
        targets=(
            Target(
                "their agent_id",
                {"agent_id": theirs, "note_id": their_note},
                tuple((label, {"agent_id": value}) for label, value in _absent_ids("agt", them)),
                (404, "agent.not_found"),
            ),
            Target(
                "their note_id",
                {"note_id": their_note},
                tuple((label, {"note_id": value}) for label, value in _absent_ids("note", them)),
                (404, "note.not_found"),
            ),
        ),
        body=None,
        control=_expect(
            method,
            template,
            204,
            lambda: {"agent_id": mine, "note_id": _note(world, me, mine)},
            None,
            lambda p: _note_gone(world, p),
        ),
        secrets={"agent id": theirs, "agent name": name, "note id": their_note},
    )


# ------------------------------------------------------- M6's host grants (OpenAgenticFramework#55)

AGENT_HOST_GRANT = "/v1/agents/{agent_id}/host-grants/{host}"


def _host_grant(world: World, owner: Tenant, agent_id: str) -> str:
    """A fresh grant of ``owner``'s agent, planted as the cluster administrator; its host."""
    host = f"g{uuid.uuid4().hex[:12]}.example.test"
    world.su.execute(
        "INSERT INTO m06_agents.host_grants (tenant_id, agent_id, host, granted_by, from_run_id) "
        "VALUES (%s, %s, %s, 'usr_' || md5('planted'), 'run_planted')",
        (owner.uuid, _uuid_of(agent_id), host),
    )
    return host


def _host_granted(world: World, agent_id: str, host: str) -> bool:
    row = world.su.execute(
        "SELECT count(*) FROM m06_agents.host_grants WHERE agent_id = %s AND host = %s",
        (_uuid_of(agent_id), host),
    ).fetchone()
    return bool(row and row[0])


async def _revoke_host_grant(
    world: World, me: Tenant, them: Tenant, method: str, template: str
) -> Setup:
    """The victim's agent, with a grant of the host asked for, answers ``agent.not_found`` and
    keeps the grant. ``host`` is a site name, not an id, so it is no second target. The control
    revokes a fresh grant of the caller's own agent."""
    theirs, name = _agent_of(world, them)
    mine, _ = _agent_of(world, me)
    their_host = _host_grant(world, them, theirs)

    def own() -> dict[str, str]:
        return {"agent_id": mine, "host": _host_grant(world, me, mine)}

    return Setup(
        mine={"agent_id": mine, "host": their_host},
        targets=(
            Target(
                "their agent_id",
                {"agent_id": theirs, "host": their_host},
                tuple((label, {"agent_id": value}) for label, value in _absent_ids("agt", them)),
                (404, "agent.not_found"),
            ),
        ),
        body=None,
        control=_expect(
            method,
            template,
            204,
            own,
            None,
            lambda p: not _host_granted(world, p["agent_id"], p["host"]),
        ),
        secrets={"agent id": theirs, "agent name": name},
    )


# ----------------------------------------------------------- M6's knowledge writes (oaf-api#49)

KNOWLEDGE_SOURCES = AGENT + "/knowledge/sources"
KNOWLEDGE_SOURCE = KNOWLEDGE_SOURCES + "/{source_id}"
KNOWLEDGE_SET = "/v1/knowledge-sets/{knowledge_set_id}"
_KNOWLEDGE_RUN_ONLY = (403, "auth.credential_kind_not_accepted")


def _knowledge_source(world: World, owner: Tenant, agent_id: str, text: str) -> str:
    """A new text source of ``owner``'s agent ``agent_id``."""
    source = uuid.uuid4()
    world.su.execute(
        "INSERT INTO m06_agents.knowledge_sources (tenant_id, id, agent_id, kind, name, body, "
        "created_by) VALUES (%s, %s, %s, 'text', %s, %s, 'usr_planted')",
        (owner.uuid, source, _uuid_of(agent_id), text, text),
    )
    return from_uuid(source, "ksrc")


def _knowledge_set(world: World, owner: Tenant, agent_id: str, *, ready: bool) -> str:
    """A new set of ``owner``'s agent, built from one new source, holding one chunk whose text is
    the tenant's marker, ``ready`` or still building."""
    source = _knowledge_source(world, owner, agent_id, owner.marker)
    kset = uuid.uuid4()
    world.su.execute(
        "INSERT INTO m06_agents.knowledge_sets (tenant_id, id, agent_id, source_digest, mode) "
        "VALUES (%s, %s, %s, %s, 'prompt')",
        (owner.uuid, kset, _uuid_of(agent_id), kset.hex),
    )
    world.su.execute(
        "INSERT INTO m06_agents.knowledge_set_sources (tenant_id, knowledge_set_id, source_id, "
        "source_name) VALUES (%s, %s, %s, %s)",
        (owner.uuid, kset, _uuid_of(source), owner.marker),
    )
    world.su.execute(
        "INSERT INTO m06_agents.knowledge_chunks (tenant_id, knowledge_set_id, source_id, "
        "chunk_no, text, tokens, tsv) VALUES (%s, %s, %s, 0, %s, 1, to_tsvector('simple', %s))",
        (owner.uuid, kset, _uuid_of(source), owner.marker, owner.marker),
    )
    if ready:
        world.su.execute(
            "UPDATE m06_agents.knowledge_sets SET status = 'ready', finished_at = now() "
            "WHERE id = %s",
            (kset,),
        )
    return from_uuid(kset, "kset")


def _knowledge_case(kind: str) -> Prepare:
    """M6's knowledge writes: the two source changes, search and the two ingestion writes.

    **The victim's row is set up so that a call which crossed the wall would succeed.** Before
    ``add`` and ``remove`` the victim's agent is locked, live, by the caller's own session user;
    before ``search`` the victim holds a ready set whose one chunk is its marker; before the two
    ingestion writes the victim holds a building set.

    **The controls, and where they stop short, said plainly:**

    * ``addKnowledgeSource``: this process holds no service token, so no ingestion run can start
      and the caller's own add answers ``503 platform.unavailable`` -- the step after the agent was
      found, locked by the caller and its sources read, and before anything is written. The API
      key is never a lock holder (its actor is the key, not a user), so its control is the
      caller's own agent answering ``409 agent.locked``, which is also only reachable once the
      agent row was found.
    * ``removeKnowledgeSource``: the caller's own agent (a fresh one, locked by the session user)
      loses its only source, which needs no ingestion: 204, and the source is gone. Named with the
      victim's source on the caller's own agent the session gets ``knowledge.source_not_found``;
      the key stops at the lock first, as above, for the victim's source and the missing ones alike.
    * ``searchKnowledge`` admits a session and a run, never an API key: the session's control is
      a 200 on its own ready set (a search writes nothing, so there is no row to see change; the
      leak check is the reply, scanned for the victim's marker), the key's the same 403.
    * ``writeKnowledgeChunks`` and ``completeKnowledgeSet`` admit only a run credential, which
      this suite does not hold through the API: both credentials are refused by kind on the
      caller's own set and the victim's alike, so these two cases are vacuous for the wall. The
      run's half is ``tests/m06/test_search.py``'s ``*_never_reaches_another_tenants_set``.
    """

    async def prepare(world: World, me: Tenant, them: Tenant, method: str, template: str) -> Setup:
        theirs, name = _agent_of(world, them)
        mine, _ = _agent_of(world, me)
        user = me.session.actor.id
        secrets = {"agent id": theirs, "agent name": name}
        if kind == "add":
            _set_lock(world, them, theirs, user, 0)
            body: dict[str, Any] = {"text": "added-by-the-isolation-suite"}

            def own_add() -> dict[str, str]:
                _set_lock(world, me, mine, user, 0)
                return {"agent_id": mine}

            return Setup(
                mine={},
                targets=_single("agent_id", theirs, "agt", them, (404, "agent.not_found")),
                body=body,
                control=_expect(
                    method,
                    template,
                    201,
                    own_add,
                    body,
                    lambda p: False,
                    {"session": (503, "platform.unavailable"), "api_key": (409, "agent.locked")},
                ),
                secrets=secrets,
            )
        if kind == "remove":
            _set_lock(world, them, theirs, user, 0)
            _set_lock(world, me, mine, user, 0)
            their_source = _knowledge_source(world, them, theirs, them.marker)
            per_credential = {
                "session": (404, "agent.not_found"),
                "api_key": (404, "agent.not_found"),
            }
            source_refusal = {
                "session": (404, "knowledge.source_not_found"),
                "api_key": (409, "agent.locked"),
            }

            def own_remove() -> dict[str, str]:
                fresh = _fresh_agent(world, me)
                _set_lock(world, me, fresh, user, 0)
                return {"agent_id": fresh, "source_id": _knowledge_source(world, me, fresh, "x")}

            def gone(p: dict[str, str]) -> bool:
                return not _count(
                    world,
                    "SELECT count(*) FROM m06_agents.knowledge_sources WHERE id = %s",
                    _uuid_of(p["source_id"]),
                )

            return Setup(
                mine={"agent_id": mine, "source_id": _knowledge_source(world, me, mine, "mine")},
                targets=(
                    Target(
                        "their agent and source",
                        {"agent_id": theirs, "source_id": their_source},
                        tuple(
                            (label, {"agent_id": value, "source_id": their_source})
                            for label, value in _absent_ids("agt", them)
                        ),
                        per_credential,
                    ),
                    Target(
                        "their source on my agent",
                        {"source_id": their_source},
                        tuple(
                            (label, {"source_id": value})
                            for label, value in _absent_ids("ksrc", them)
                        ),
                        source_refusal,
                    ),
                ),
                body=None,
                control=_expect(
                    method,
                    template,
                    204,
                    own_remove,
                    None,
                    gone,
                    {"api_key": (409, "agent.locked")},
                ),
                secrets={**secrets, "source id": their_source},
            )
        ready = kind == "search"
        their_set = _knowledge_set(world, them, theirs, ready=ready)
        if kind == "search":
            body = {"query": them.marker}
            refusal: dict[str, tuple[int, str]] = {
                "session": (404, "knowledge.set_not_found"),
                "api_key": _KNOWLEDGE_RUN_ONLY,
            }
            refused = {"api_key": _KNOWLEDGE_RUN_ONLY}
            status = 200
        else:
            body = (
                {"chunks": [{"source_id": new_id("ksrc"), "chunk_no": 0, "text": "x", "tokens": 1}]}
                if kind == "chunks"
                else {"ok": True}
            )
            refusal = {"session": _KNOWLEDGE_RUN_ONLY, "api_key": _KNOWLEDGE_RUN_ONLY}
            refused = dict(refusal)
            status = 204 if kind == "chunks" else 200

        def own_set() -> dict[str, str]:
            return {"knowledge_set_id": _knowledge_set(world, me, mine, ready=ready)}

        return Setup(
            mine={},
            targets=_single("knowledge_set_id", their_set, "kset", them, refusal),
            body=body,
            # A search changes nothing; the two ingestion writes are refused to both credentials.
            control=_expect(method, template, status, own_set, body, lambda p: True, refused),
            secrets={**secrets, "knowledge set id": their_set},
        )

    return prepare


# ------------------------------------------------------------- M8's workflow writes (oaf-api#57)


def _workflow_of(world: World, owner: Tenant) -> tuple[str, str]:
    """``owner``'s planted workflow (``PLANTS``): its public id and its name, the row marker."""
    row = world.su.execute(
        "SELECT id, name FROM m08_workflows.workflows WHERE tenant_id = %s ORDER BY id LIMIT 1",
        (owner.uuid,),
    ).fetchone()
    assert row is not None, f"no workflow planted for {owner.label}"
    return from_uuid(row[0], "wf"), str(row[1])


def _workflow_case(body: dict[str, Any] | None, extra: dict[str, str] | None = None) -> Prepare:
    """M6's two draft writes (oaf-api#57, as M6's oaf-api#291).

    **The control is reduced, and here is exactly why.** Both routes require ``If-Match`` and
    ``send`` has no way to set a header, so the caller's own workflow cannot be *successfully*
    written through this harness. What it can prove is the half that matters to this suite: the
    caller's own id gets **all the way past the lookup and the lock** and is refused only by the
    precondition (``workflow.stale_draft``, 412), while the victim's id is refused as an id that
    names nothing (``workflow.not_found``, 404). Those two answers differ, and that difference is
    the wall -- a route that answered 404 for both would fail the control, and one that answered
    412 for both would fail the target.

    So the control hands the caller the lock first. The planted row is held by ``usr_planted``,
    which would stop every caller at ``workflow.locked`` (409) -- a refusal that also proves the row
    was found, but one that stops **before** the precondition and so measures less. Handing over
    the lock moves the control one step further in, and it touches the **caller's own** workflow,
    never the victim's, which is why it runs after the unchanged-rows snapshot.

    This is the same shape as ``_found`` for M4's three proxy-dependent routes: a control that
    reaches the step rather than completing it, said out loud rather than quietly weakened. The
    successful write and its effect on the row are measured against the database in
    ``tests/m08/test_drafts.py``, which can set the header.
    """

    async def prepare(world: World, me: Tenant, them: Tenant, method: str, template: str) -> Setup:
        theirs, name = _workflow_of(world, them)
        mine, _ = _workflow_of(world, me)

        async def control(client: httpx.AsyncClient, credential: str, bearer: str) -> None:
            holder = (me.session if credential == "session" else me.api_key).actor.id
            world.su.execute(
                "UPDATE m08_workflows.edit_locks SET holder_user_id = %s WHERE workflow_id = %s",
                (holder, _uuid_of(mine)),
            )
            path = fill(template, {"workflow_id": mine, **(extra or {})})
            answer = await send(client, method, bearer, path, body)
            assert (answer.status, answer.code) == (412, "workflow.stale_draft"), (
                template,
                credential,
                answer.status,
                answer.code,
            )

        return Setup(
            mine=dict(extra or {}),
            targets=_single("workflow_id", theirs, "wf", them, (404, "workflow.not_found")),
            body=body,
            control=control,
            secrets={"workflow id": theirs, "workflow name": name},
        )

    return prepare


# ----------------------------------------------- M8's pinned samples (oaf-api#59)


def _planted_sample(world: World, owner: Tenant, workflow: str) -> str:
    """A pinned sample of ``owner``'s workflow, planted as the cluster administrator."""
    sample = uuid.uuid4()
    world.su.execute(
        "INSERT INTO m08_workflows.pinned_samples (tenant_id, id, workflow_id, node_id, "
        "source_run_id, item_count, items, created_by, source_run_scope, source_run_input) "
        "VALUES (%s, %s, %s, 'keep', 'run_planted', 1, "
        "jsonb_build_array(jsonb_build_object('marker', %s::text)), 'usr_planted', "
        "jsonb_build_object('id', 'run_planted', 'workflow_version', 1, "
        "'started_at', '2026-11-19T12:00:00Z'), "
        "jsonb_build_object('q', 1))",
        (owner.uuid, sample, _uuid_of(workflow), owner.marker),
    )
    return from_uuid(sample, "smp")


def _pin_sample_case() -> Prepare:
    """``pinSampleData``: the victim's workflow is ``workflow.not_found``. **The control is
    reduced**: this app has no service token, so the caller's own workflow gets past the
    permission check and the workflow lookup and is refused only where M9 would be asked for the
    run (``platform.unavailable``, 503) -- a different answer from the victim's 404, which is the
    wall. The successful pin is measured in ``tests/m08/test_samples.py``."""

    async def prepare(world: World, me: Tenant, them: Tenant, method: str, template: str) -> Setup:
        theirs, name = _workflow_of(world, them)
        mine, _ = _workflow_of(world, me)
        body = {"run_id": "run_" + "0" * 32, "node_id": "keep"}

        async def control(client: httpx.AsyncClient, credential: str, bearer: str) -> None:
            answer = await send(client, method, bearer, fill(template, {"workflow_id": mine}), body)
            assert (answer.status, answer.code) == (503, "platform.unavailable"), (
                template,
                credential,
                answer.status,
                answer.code,
            )

        return Setup(
            mine={},
            targets=_single("workflow_id", theirs, "wf", them, (404, "workflow.not_found")),
            body=body,
            control=control,
            secrets={"workflow id": theirs, "workflow name": name},
        )

    return prepare


def _unpin_sample_case() -> Prepare:
    """``unpinSampleData``: two ids, each asked about with the other the caller's own; section 3's
    one error, ``sample.not_found``, for the victim's workflow and for the victim's sample under
    the caller's workflow. The control unpins a sample of the caller's own (204)."""

    async def prepare(world: World, me: Tenant, them: Tenant, method: str, template: str) -> Setup:
        their_wf, name = _workflow_of(world, them)
        mine, _ = _workflow_of(world, me)
        their_sample = _planted_sample(world, them, their_wf)
        my_sample = _planted_sample(world, me, mine)

        async def control(client: httpx.AsyncClient, credential: str, bearer: str) -> None:
            fresh = _planted_sample(world, me, mine)
            path = fill(template, {"workflow_id": mine, "sample_id": fresh})
            answer = await send(client, method, bearer, path, None)
            assert answer.status == 204, (template, credential, answer.status, answer.code)

        absent_workflows = tuple(
            (label, {"workflow_id": value}) for label, value in _absent_ids("wf", them)
        )
        absent_samples = tuple(
            (label, {"sample_id": value}) for label, value in _absent_ids("smp", them)
        )
        return Setup(
            mine={"workflow_id": mine, "sample_id": my_sample},
            targets=(
                Target(
                    "their workflow_id",
                    {"workflow_id": their_wf},
                    absent_workflows,
                    (404, "sample.not_found"),
                ),
                Target(
                    "their sample_id",
                    {"sample_id": their_sample},
                    absent_samples,
                    (404, "sample.not_found"),
                ),
            ),
            body=None,
            control=control,
            secrets={"workflow id": their_wf, "workflow name": name, "sample id": their_sample},
        )

    return prepare


def _sample_to_test_case() -> Prepare:
    """``createWorkflowTestFromSample`` (oaf-api#520): two ids, each asked about with the other the
    caller's own. The victim's workflow is ``workflow.not_found`` (the test gate reads the
    workflow first); the victim's sample under the caller's workflow is ``sample.not_found``, as a
    missing one. The control makes a test from a sample of the caller's own (201, after the
    caller is handed the lock)."""

    async def prepare(world: World, me: Tenant, them: Tenant, method: str, template: str) -> Setup:
        their_wf, name = _workflow_of(world, them)
        mine, _ = _workflow_of(world, me)
        their_sample = _planted_sample(world, them, their_wf)
        my_sample = _planted_sample(world, me, mine)

        async def control(client: httpx.AsyncClient, credential: str, bearer: str) -> None:
            _wf_hand_lock(world, me, credential, mine)
            path = fill(template, {"workflow_id": mine, "sample_id": my_sample})
            answer = await send(client, method, bearer, path, None)
            assert answer.status == 201, (template, credential, answer.status, answer.code)

        absent_workflows = tuple(
            (label, {"workflow_id": value}) for label, value in _absent_ids("wf", them)
        )
        absent_samples = tuple(
            (label, {"sample_id": value}) for label, value in _absent_ids("smp", them)
        )
        return Setup(
            mine={"workflow_id": mine, "sample_id": my_sample},
            targets=(
                Target(
                    "their workflow_id",
                    {"workflow_id": their_wf},
                    absent_workflows,
                    (404, "workflow.not_found"),
                ),
                Target(
                    "their sample_id",
                    {"sample_id": their_sample},
                    absent_samples,
                    (404, "sample.not_found"),
                ),
            ),
            body=None,
            control=control,
            secrets={"workflow id": their_wf, "workflow name": name, "sample id": their_sample},
        )

    return prepare


# ----------------------------------------------- M8's lock, copy and delete writes (oaf-api#57)

WORKFLOW = "/v1/workflows/{workflow_id}"
WORKFLOW_LOCK = "/v1/workflows/{workflow_id}/lock"

# The four lock operations admit a person at a screen and nothing else (section 3 *Edit lock*), so
# the admin key is refused by its kind before any id is read: only the session half of those four
# tests the wall, and the control for the key is that the caller's own workflow gets the same 403.
_WF_LOCK_REFUSAL: dict[str, tuple[int, str]] = {
    "session": (404, "workflow.not_found"),
    "api_key": (403, "auth.credential_kind_not_accepted"),
}


def _wf_set_lock(world: World, owner: Tenant, workflow_id: str, holder: str, age_s: int) -> None:
    """``owner``'s workflow locked by ``holder``, last renewed ``age_s`` seconds ago (120 s is the
    lease, so 0 is live and 600 has run out)."""
    world.su.execute(
        "INSERT INTO m08_workflows.edit_locks (tenant_id, workflow_id, holder_user_id, "
        "acquired_at, last_renewed_at) VALUES (%s, %s, %s, now() - make_interval(secs => %s), "
        "now() - make_interval(secs => %s)) ON CONFLICT (tenant_id, workflow_id) DO UPDATE SET "
        "holder_user_id = EXCLUDED.holder_user_id, acquired_at = EXCLUDED.acquired_at, "
        "last_renewed_at = EXCLUDED.last_renewed_at, released_at = NULL, "
        "version = m08_workflows.edit_locks.version + 1",
        (owner.uuid, _uuid_of(workflow_id), holder, age_s, age_s),
    )


def _wf_lock_row(world: World, workflow_id: str) -> Any:
    return world.su.execute(
        "SELECT holder_user_id, last_renewed_at > now() - interval '30 seconds' "
        "FROM m08_workflows.edit_locks WHERE workflow_id = %s",
        (_uuid_of(workflow_id),),
    ).fetchone()


def _wf_released(world: World, workflow_id: str) -> bool:
    row = world.su.execute(
        "SELECT released_at IS NOT NULL FROM m08_workflows.edit_locks WHERE workflow_id = %s",
        (_uuid_of(workflow_id),),
    ).fetchone()
    return bool(row is not None and row[0])


def _fresh_workflow(world: World, owner: Tenant) -> str:
    """A new draft of ``owner``'s that nothing references, so a delete of it can succeed."""
    workflow = uuid.uuid4()
    world.su.execute(
        "INSERT INTO m08_workflows.workflows (tenant_id, id, name, created_by) "
        "VALUES (%s, %s, %s, 'usr_planted')",
        (owner.uuid, workflow, f"{owner.marker}-workflow-{workflow.hex[:8]}"),
    )
    return from_uuid(workflow, "wf")


def _workflow_state(world: World, workflow_id: str) -> tuple[str, int | None]:
    row = world.su.execute(
        "SELECT state, current_version FROM m08_workflows.workflows WHERE id = %s",
        (_uuid_of(workflow_id),),
    ).fetchone()
    assert row is not None
    return str(row[0]), row[1]


_WF_TEST_BODY = {
    "name": "isolation",
    "input": {"q": 1},
    "assertions": [{"type": "contains", "path": "answer", "text": "yes"}],
}


def _planted_workflow_test(world: World, owner: Tenant, workflow_id: str) -> str:
    """A saved test of ``owner``'s workflow, planted as the cluster administrator."""
    test = uuid.uuid4()
    world.su.execute(
        "INSERT INTO m08_workflows.workflow_tests (tenant_id, id, workflow_id, name, test_case, "
        "created_by) VALUES (%s, %s, %s, %s, %s::jsonb, 'usr_planted')",
        (
            owner.uuid,
            test,
            _uuid_of(workflow_id),
            f"{owner.marker}-wtest-{test.hex[:8]}",
            '{"input": {"q": 1}, "assertions": '
            '[{"type": "contains", "path": "answer", "text": "yes"}]}',
        ),
    )
    return from_uuid(test, "wtst")


def _wf_hand_lock(world: World, me: Tenant, credential: str, workflow_id: str) -> None:
    holder = (me.session if credential == "session" else me.api_key).actor.id
    _wf_set_lock(world, me, workflow_id, holder, 0)


def _workflow_test_case(kind: str) -> Prepare:
    """M8's test writes that name one workflow (oaf-api#60). The victim's workflow is
    ``workflow.not_found``, exactly as one that names nothing. The control is the caller's own
    workflow: ``create`` makes a test (201, after the caller is handed the lock), and ``run`` and
    ``test_run`` get past every refusal of the caller and the id to M9, which this process cannot
    reach (no service token: ``503 platform.unavailable``)."""

    async def prepare(world: World, me: Tenant, them: Tenant, method: str, template: str) -> Setup:
        theirs, name = _workflow_of(world, them)
        mine, _ = _workflow_of(world, me)
        body: dict[str, Any] | None = {
            "create": _WF_TEST_BODY,
            "run": None,
            "test_run": {"input": {"q": 1}},
        }[kind]

        async def control(client: httpx.AsyncClient, credential: str, bearer: str) -> None:
            _wf_hand_lock(world, me, credential, mine)
            answer = await send(client, method, bearer, fill(template, {"workflow_id": mine}), body)
            want = (201, None) if kind == "create" else (503, "platform.unavailable")
            assert (answer.status, answer.code) == want, (template, credential, answer.code)

        return Setup(
            mine={},
            targets=_single("workflow_id", theirs, "wf", them, (404, "workflow.not_found")),
            body=body,
            control=control,
            secrets={"workflow id": theirs, "workflow name": name},
        )

    return prepare


def _one_workflow_test_case(kind: str) -> Prepare:
    """``updateWorkflowTest`` and ``deleteWorkflowTest`` (oaf-api#60): two ids, each asked about
    with the other the caller's own. The victim's workflow is ``workflow.not_found``; the victim's
    test under the caller's workflow is ``workflow_test.not_found``, as a missing one. The control
    edits or deletes the caller's own test (after the caller is handed the lock)."""

    async def prepare(world: World, me: Tenant, them: Tenant, method: str, template: str) -> Setup:
        their_wf, name = _workflow_of(world, them)
        mine, _ = _workflow_of(world, me)
        their_test = _planted_workflow_test(world, them, their_wf)
        my_test = _planted_workflow_test(world, me, mine)
        body: dict[str, Any] | None = (
            {"name": "renamed-by-the-isolation-suite"} if kind == "update" else None
        )

        async def control(client: httpx.AsyncClient, credential: str, bearer: str) -> None:
            _wf_hand_lock(world, me, credential, mine)
            fresh = _planted_workflow_test(world, me, mine)
            path = fill(template, {"workflow_id": mine, "test_id": fresh})
            answer = await send(client, method, bearer, path, body)
            want = 200 if kind == "update" else 204
            assert answer.status == want, (template, credential, answer.status, answer.code)

        absent_wfs = tuple(
            (label, {"workflow_id": value}) for label, value in _absent_ids("wf", them)
        )
        absent_tests = tuple(
            (label, {"test_id": value}) for label, value in _absent_ids("wtst", them)
        )
        return Setup(
            mine={"workflow_id": mine, "test_id": my_test},
            targets=(
                Target(
                    "their workflow_id",
                    {"workflow_id": their_wf},
                    absent_wfs,
                    (404, "workflow.not_found"),
                ),
                Target(
                    "their test_id",
                    {"test_id": their_test},
                    absent_tests,
                    (404, "workflow_test.not_found"),
                ),
            ),
            body=body,
            control=control,
            secrets={"workflow id": their_wf, "workflow name": name, "test id": their_test},
        )

    return prepare


#: M11 as the two trigger operations reach it: which workflows it was asked about.
_TRIGGERS = StubTriggers()


def _wf_remember(world: World, owner: Tenant, workflow_id: str) -> None:
    world.su.execute(
        "INSERT INTO m06_agents.notes (tenant_id, workflow_id, key, text, run_id) "
        "VALUES (%s, %s, 'planted', 'kept', 'run_planted') ON CONFLICT DO NOTHING",
        (owner.uuid, _uuid_of(workflow_id)),
    )


def _wf_remembers(world: World, workflow_id: str) -> int:
    return _count(
        world,
        "SELECT count(*) FROM m06_agents.notes WHERE workflow_id = %s",
        _uuid_of(workflow_id),
    )


def _workflow_lifecycle_case(kind: str) -> Prepare:
    """M8's id-taking writes (oaf-api#57), as M6's (oaf-api#47): the four lock operations, copy
    and delete.

    **The victim's row is set up so that a call which crossed the wall would succeed**, and so
    would change the victim's rows: before ``acquire`` its lock has run out; before ``renew`` and
    ``release`` it is held, live, by the caller's own session user; ``takeover`` and ``copy``
    succeed on the planted row as it is, and the planted workflow is pinned by another workflow's
    version, so a ``delete`` that crossed would answer ``workflow.referenced`` rather than the
    missing id's ``workflow.not_found``.

    **The control is a real success on the caller's own workflow** that changes the caller's row:
    the lock is the caller's (acquire, takeover), renewed (renew) or gone (release); the workflow
    is copied (copy) or deleted (delete).

    ``stop`` (oaf-api#58): the victim's workflow is published (its planted version 1 made live),
    so a stop that crossed would answer 200 and make it a draft; the control stops a fresh
    published workflow of the caller's.
    """

    async def prepare(world: World, me: Tenant, them: Tenant, method: str, template: str) -> Setup:
        theirs, name = _workflow_of(world, them)
        mine, my_name = _workflow_of(world, me)
        user = me.session.actor.id
        refusal: tuple[int, str] | dict[str, tuple[int, str]] = (404, "workflow.not_found")
        refused: dict[str, tuple[int, str]] | None = None
        body: dict[str, Any] | None = None
        if kind in ("acquire", "renew", "release", "takeover"):
            refusal = _WF_LOCK_REFUSAL
            refused = {"api_key": _WF_LOCK_REFUSAL["api_key"]}

        own: Callable[[], dict[str, str]]
        effect: Callable[[dict[str, str]], bool]
        status = 200
        if kind == "acquire":
            _wf_set_lock(world, them, theirs, "usr_planted", 600)

            def own() -> dict[str, str]:
                world.su.execute(
                    "DELETE FROM m08_workflows.edit_locks WHERE workflow_id = %s", (_uuid_of(mine),)
                )
                return {"workflow_id": mine}

            def effect(p: dict[str, str]) -> bool:
                return bool(_wf_lock_row(world, p["workflow_id"]) == (user, True))

        elif kind == "renew":
            _wf_set_lock(world, them, theirs, user, 0)

            def own() -> dict[str, str]:
                _wf_set_lock(world, me, mine, user, 60)
                return {"workflow_id": mine}

            def effect(p: dict[str, str]) -> bool:
                return bool(_wf_lock_row(world, p["workflow_id"]) == (user, True))

        elif kind == "release":
            _wf_set_lock(world, them, theirs, user, 0)
            status = 204

            def own() -> dict[str, str]:
                _wf_set_lock(world, me, mine, user, 0)
                return {"workflow_id": mine}

            def effect(p: dict[str, str]) -> bool:
                # A released lock keeps its row (its version must never restart), marked released.
                return _wf_released(world, p["workflow_id"])

        elif kind == "takeover":

            def own() -> dict[str, str]:
                _wf_set_lock(world, me, mine, "usr_planted", 0)
                return {"workflow_id": mine}

            def effect(p: dict[str, str]) -> bool:
                return bool(_wf_lock_row(world, p["workflow_id"]) == (user, True))

        elif kind == "copy":
            body = {}
            status = 201
            copies = f"{my_name} (copy)"

            def count() -> int:
                return _count(
                    world,
                    "SELECT count(*) FROM m08_workflows.workflows WHERE name = %s",
                    copies,
                )

            seen: list[int] = []

            def own() -> dict[str, str]:
                seen.append(count())
                return {"workflow_id": mine}

            def effect(p: dict[str, str]) -> bool:
                return count() == seen[-1] + 1

        elif kind == "stop":
            body = {}
            world.su.execute(
                "UPDATE m08_workflows.workflows SET state = 'published', current_version = 1 "
                "WHERE id = %s",
                (_uuid_of(theirs),),
            )

            def own() -> dict[str, str]:
                fresh = _fresh_workflow(world, me)
                world.su.execute(
                    "UPDATE m08_workflows.workflows SET state = 'published', current_version = 1 "
                    "WHERE id = %s",
                    (_uuid_of(fresh),),
                )
                return {"workflow_id": fresh}

            def effect(p: dict[str, str]) -> bool:
                return _workflow_state(world, p["workflow_id"]) == ("draft", None)

        elif kind in ("triggers/start", "triggers/stop"):
            # OpenAgenticFramework#657: both workflows' planted version 1 is live and named, so a
            # call that crossed the wall would answer 200 and change the victim's triggers, not
            # the missing id's 404. The control is the same call succeeding on the caller's own;
            # ``_TRIGGERS`` records which workflow M11 was asked about.
            body = {"version": 1}
            _TRIGGERS.toggles.clear()
            for target in (theirs, mine):
                world.su.execute(
                    "UPDATE m08_workflows.workflows SET state = 'published', current_version = 1 "
                    "WHERE id = %s",
                    (_uuid_of(target),),
                )

            def own() -> dict[str, str]:
                return {"workflow_id": mine}

            def effect(p: dict[str, str]) -> bool:
                asked = [wf for wf, _, _ in _TRIGGERS.toggles]
                return p["workflow_id"] in asked and theirs not in asked

        elif kind == "rollback":
            # OpenAgenticFramework#597: the victim's planted version 1 is live, so a roll back to
            # it that crossed the wall would answer 200 (and move its triggers) rather than the
            # missing id's 404. The control makes the caller's own planted version 1 live.
            body = {"version": 1}
            for target in (theirs, mine):
                world.su.execute(
                    "UPDATE m08_workflows.workflows SET state = 'published', current_version = 1 "
                    "WHERE id = %s",
                    (_uuid_of(target),),
                )

            def own() -> dict[str, str]:
                return {"workflow_id": mine}

            def effect(p: dict[str, str]) -> bool:
                return _workflow_state(world, p["workflow_id"]) == ("published", 1)

        elif kind == "memory":
            # oaf-api#112: the victim's workflow remembers something, which a clear that crossed
            # the wall would delete; the control clears the caller's own.
            status = 204
            _wf_remember(world, them, theirs)

            def own() -> dict[str, str]:
                _wf_remember(world, me, mine)
                return {"workflow_id": mine}

            def effect(p: dict[str, str]) -> bool:
                return (_wf_remembers(world, mine), _wf_remembers(world, theirs)) == (0, 1)

        else:
            assert kind == "delete", kind
            status = 204

            def own() -> dict[str, str]:
                fresh = _fresh_workflow(world, me)
                _wf_remember(world, me, fresh)
                return {"workflow_id": fresh}

            def effect(p: dict[str, str]) -> bool:
                # What it remembered goes with it (oaf-api#112).
                gone = _wf_remembers(world, p["workflow_id"]) == 0
                return gone and _workflow_state(world, p["workflow_id"])[0] == "deleted"

        return Setup(
            mine={},
            targets=_single("workflow_id", theirs, "wf", them, refusal),
            body=body,
            control=_expect(method, template, status, own, body, effect, refused),
            secrets={"workflow id": theirs, "workflow name": name},
        )

    return prepare


# ------------------------------------------------------------------------- M5's connection writes


def _connection(world: World, owner: Tenant) -> str:
    """A fresh connection of ``owner``'s with **no** secret handle, for the positive control.

    This process holds no vault (``app_for`` configures no master-key volume), and deleting a
    connection removes its secret first; a connection without one is deleted with no vault call,
    so the control is a real 204 that removes the caller's row rather than a 503 that proves only
    that the route was reached. The victim's planted connection does carry its real sealed secret,
    so a delete that crossed the wall would reach M3 and answer differently from a missing id.
    """
    connection = uuid.uuid4()
    world.su.execute(
        "INSERT INTO m05_tools.connections (tenant_id, id, name, kind, repository, created_by) "
        "VALUES (%s, %s, %s, 'github_token', 'acme/control', 'usr_planted')",
        (owner.uuid, connection, f"{owner.marker}-conn-{connection.hex[:8]}"),
    )
    return from_uuid(connection, "conn")


def _connection_gone(world: World, params: dict[str, str]) -> bool:
    return not _count(
        world,
        "SELECT count(*) FROM m05_tools.connections WHERE id = %s",
        _uuid_of(params["connection_id"]),
    )


async def _delete_connection(
    world: World, me: Tenant, them: Tenant, method: str, template: str
) -> Setup:
    theirs, name = _connection_of(world, them)
    control = _expect(
        method,
        template,
        204,
        lambda: {"connection_id": _connection(world, me)},
        None,
        lambda params: _connection_gone(world, params),
    )
    return Setup(
        mine={},
        targets=_single("connection_id", theirs, "conn", them, (404, "connection.not_found")),
        body=None,
        control=control,
        secrets={"connection id": theirs, "connection name": name},
    )


def _connection_with_secret(world: World, owner: Tenant) -> str:
    """A connection of ``owner``'s naming a secret handle and the kind's hosts, so the test and
    the replace get past every refusal of the caller and the id to the step this process cannot
    take (no egress proxy, no vault)."""
    connection = uuid.uuid4()
    world.su.execute(
        "INSERT INTO m05_tools.connections (tenant_id, id, name, kind, repository, secret_id, "
        "secret_hosts, created_by) VALUES (%s, %s, %s, 'github_token', 'acme/control', %s, "
        "ARRAY['api.github.com', 'github.com'], 'usr_planted')",
        (owner.uuid, connection, f"{owner.marker}-conn-{connection.hex[:8]}", uuid.uuid4()),
    )
    return from_uuid(connection, "conn")


def _connection_named(world: World, params: dict[str, str], name: str) -> bool:
    sql = "SELECT count(*) FROM m05_tools.connections WHERE id = %s AND name = %s"
    return bool(int(_row(world, sql, (_uuid_of(params["connection_id"]), name))))


def _unavailable(
    method: str, template: str, mine: dict[str, str], body: dict[str, Any] | None, code: str
) -> Control:
    """The caller's own connection reaches exactly ``503 <code>``: the step after every refusal
    of the caller and the id, which this process cannot take."""

    async def control(client: httpx.AsyncClient, credential: str, bearer: str) -> None:
        answer = await send(client, method, bearer, fill(template, mine), body)
        assert (answer.status, answer.code) == (503, code), (template, credential, answer.code)

    return control


def _connection_case(kind: str) -> Prepare:
    """M5's id-taking connection writes of oaf-api#42: ``update`` renames (a real 200 that changes
    the caller's row); ``test`` and ``replace`` reach the egress proxy and the vault, which this
    process does not hold, so their control is the caller's own connection reaching that step."""

    async def prepare(world: World, me: Tenant, them: Tenant, method: str, template: str) -> Setup:
        theirs, name = _connection_of(world, them)
        if kind == "update":
            new_name = "renamed-by-the-isolation-suite"
            body: dict[str, Any] | None = {"name": new_name}
            control = _expect(
                method,
                template,
                200,
                lambda: {"connection_id": _connection(world, me)},
                body,
                lambda params: _connection_named(world, params, new_name),
            )
        else:
            mine = {"connection_id": _connection_with_secret(world, me)}
            if kind == "replace":
                body = {"secret": {"token": "isolation-suite-token"}}
                control = _unavailable(method, template, mine, body, "vault.unavailable")
            else:
                body = None
                control = _found(method, template, mine, body)
        return Setup(
            mine={},
            targets=_single("connection_id", theirs, "conn", them, (404, "connection.not_found")),
            body=body,
            control=control,
            secrets={"connection id": theirs, "connection name": name},
        )

    return prepare


# ------------------------------------------------------- M5's secret assignments (release 2)


def _restricted_connection(world: World, owner: Tenant) -> str:
    """A fresh restricted connection of ``owner``'s, created by its owner's session, so that
    session may assign it (OpenAgenticFramework#671 slice 1c)."""
    connection = uuid.uuid4()
    world.su.execute(
        "INSERT INTO m05_tools.connections (tenant_id, id, name, kind, created_by, "
        "assignment_required) VALUES (%s, %s, %s, 'http_bearer', %s, true)",
        (
            owner.uuid,
            connection,
            f"{owner.marker}-key-{connection.hex[:8]}",
            owner.session.actor.id,
        ),
    )
    return from_uuid(connection, "conn")


def _assignments_of(world: World, params: dict[str, str]) -> int:
    sql = (
        "SELECT count(*) FROM m05_tools.connection_assignments WHERE connection_id = %s "
        "AND target_kind = 'agent' AND target_id = %s"
    )
    return int(_row(world, sql, (_uuid_of(params["connection_id"]), params["target_id"])))


def _assignment_case(kind: str) -> Prepare:
    """``assignConnection`` and ``unassignConnection``: a signed-in person's only, so an API key is
    refused on its kind for every id, its own included. The other tenant's connection is not found;
    for ``assign`` the other tenant's agent, named on the caller's own connection, is not found
    either (``connection.assign_target_not_found``: M6's read, under the caller's credential).
    ``unassign`` reads no target, so only its connection is asked about. The control is the caller's
    own connection and agent: a real 200 that writes the row, or a real 204 that removes it."""

    async def prepare(world: World, me: Tenant, them: Tenant, method: str, template: str) -> Setup:
        theirs, name = _connection_of(world, them)
        their_agent, their_agent_name = _agent_of(world, them)
        my_agent, _ = _agent_of(world, me)
        by_kind = (403, "auth.credential_kind_not_accepted")
        mine = {
            "connection_id": _restricted_connection(world, me),
            "target_kind": "agent",
            "target_id": my_agent,
        }
        targets = _single(
            "connection_id",
            theirs,
            "conn",
            them,
            {"session": (404, "connection.not_found"), "api_key": by_kind},
        )
        if kind == "assign":
            targets += _single(
                "target_id",
                their_agent,
                "agt",
                them,
                {"session": (404, "connection.assign_target_not_found"), "api_key": by_kind},
            )

        def own() -> dict[str, str]:
            params = {**mine, "connection_id": _restricted_connection(world, me)}
            if kind == "unassign":
                world.su.execute(
                    "INSERT INTO m05_tools.connection_assignments (tenant_id, connection_id, "
                    "target_kind, target_id, assigned_by) VALUES (%s, %s, 'agent', %s, "
                    "'usr_planted')",
                    (me.uuid, _uuid_of(params["connection_id"]), my_agent),
                )
            return params

        if kind == "assign":
            effect = lambda params: _assignments_of(world, params) == 1  # noqa: E731
            status = 200
        else:
            effect = lambda params: _assignments_of(world, params) == 0  # noqa: E731
            status = 204
        return Setup(
            mine=mine,
            targets=targets,
            body=None,
            control=_expect(
                method, template, status, own, None, effect, refused={"api_key": by_kind}
            ),
            secrets={
                "connection id": theirs,
                "connection name": name,
                "agent id": their_agent,
                "agent name": their_agent_name,
            },
        )

    return prepare


# ------------------------------------------------------------------------ M5's MCP servers


def _mcp_server(world: World, owner: Tenant) -> str:
    """A fresh MCP server of ``owner``'s with no connection, for the positive controls."""
    server = uuid.uuid4()
    world.su.execute(
        "INSERT INTO m05_tools.mcp_servers (tenant_id, id, name, url, status, created_by) "
        "VALUES (%s, %s, %s, 'https://control.example.test/mcp', 'ok', 'usr_planted')",
        (owner.uuid, server, f"{owner.marker}-mcp-{server.hex[:8]}"),
    )
    return from_uuid(server, "mcps")


def _mcp_server_withdrawn(world: World, params: dict[str, str]) -> bool:
    return bool(
        _count(
            world,
            "SELECT count(*) FROM m05_tools.mcp_servers WHERE id = %s AND deleted_at IS NOT NULL",
            to_uuid(params["mcp_server_id"], "mcps"),
        )
    )


def _mcp_server_case(kind: str) -> Prepare:
    """``deleteMcpServer`` withdraws the caller's own server (a real 204 that changes its row);
    ``refreshMcpServer`` reaches the egress proxy, which this process cannot (no service token),
    so its control is the caller's own server passing every refusal to that step."""

    async def prepare(world: World, me: Tenant, them: Tenant, method: str, template: str) -> Setup:
        theirs, name, _ = _mcp_server_of(world, them)
        if kind == "delete":
            control = _expect(
                method,
                template,
                204,
                lambda: {"mcp_server_id": _mcp_server(world, me)},
                None,
                lambda params: _mcp_server_withdrawn(world, params),
            )
        else:
            control = _found(method, template, {"mcp_server_id": _mcp_server(world, me)}, None)
        return Setup(
            mine={},
            targets=_single("mcp_server_id", theirs, "mcps", them, (404, "mcp_server.not_found")),
            body=None,
            control=control,
            secrets={"mcp server id": theirs, "mcp server name": name},
        )

    return prepare


# ------------------------------------------------------------------------- M5's OAuth (oaf-api#43)


def _oauth_app(world: World, owner: Tenant, provider: str = "google") -> tuple[str, str]:
    """An OAuth app of ``owner``'s, planted with a client-secret handle: its id and client id."""
    app = uuid.uuid4()
    client = f"{owner.marker}-client-{app.hex[:8]}"
    world.su.execute(
        "INSERT INTO m05_tools.oauth_apps (tenant_id, id, provider, client_id, client_secret_id, "
        "created_by) VALUES (%s, %s, %s, %s, %s, 'usr_planted')",
        (owner.uuid, app, provider, client, uuid.uuid4()),
    )
    return from_uuid(app, "oapp"), client


def _oauth_app_gone(world: World, params: dict[str, str]) -> bool:
    return not _count(
        world,
        "SELECT count(*) FROM m05_tools.oauth_apps WHERE id = %s",
        _uuid_of(params["oauth_app_id"]),
    )


async def _delete_oauth_app(
    world: World, me: Tenant, them: Tenant, method: str, template: str
) -> Setup:
    """The victim's app answers ``oauth_app.not_found``; the caller's own is deleted (204: the
    client secret's removal from a vault this process does not hold is logged, never answered)."""
    theirs, client = _oauth_app(world, them)
    control = _expect(
        method,
        template,
        204,
        lambda: {"oauth_app_id": _oauth_app(world, me)[0]},
        None,
        lambda params: _oauth_app_gone(world, params),
    )
    return Setup(
        mine={},
        targets=_single("oauth_app_id", theirs, "oapp", them, (404, "oauth_app.not_found")),
        body=None,
        control=control,
        secrets={"oauth app id": theirs, "oauth app client id": client},
    )


def _oauth_connection(world: World, owner: Tenant) -> str:
    connection = uuid.uuid4()
    world.su.execute(
        "INSERT INTO m05_tools.connections (tenant_id, id, name, kind, secret_hosts, created_by) "
        "VALUES (%s, %s, %s, 'gmail', ARRAY['gmail.googleapis.com'], 'usr_planted')",
        (owner.uuid, connection, f"{owner.marker}-mail-{connection.hex[:8]}"),
    )
    return from_uuid(connection, "conn")


async def _start_oauth(world: World, me: Tenant, them: Tenant, method: str, template: str) -> Setup:
    """The victim's connection answers ``connection.not_found``; the caller's own OAuth connection,
    on its own app, gets past every refusal to creating its empty token set, which this process
    cannot do (no vault: ``503 vault.unavailable``)."""
    theirs = _oauth_connection(world, them)
    _oauth_app(world, me)
    mine = {"connection_id": _oauth_connection(world, me)}
    body = {"oauth_app": "tenant", "redirect_after": "http://localhost:8080/connections"}
    return Setup(
        mine={},
        targets=_single("connection_id", theirs, "conn", them, (404, "connection.not_found")),
        body=body,
        control=_unavailable(method, template, mine, body, "vault.unavailable"),
        secrets={"connection id": theirs},
    )


# ------------------------------------------------------------------- M15's conversation writes

CONVERSATION = "/v1/assistant/conversations/{conversation_id}"
_KIND = (403, "auth.credential_kind_not_accepted")
_NO_CONVERSATION = (404, "assistant.conversation_not_found")


def _their_conversation(world: World, owner: Tenant) -> str:
    """``owner``'s planted conversation (``PLANTS``), as the API names it."""
    row = world.su.execute(
        "SELECT id FROM m15_assistant.conversations WHERE tenant_id = %s ORDER BY id LIMIT 1",
        (owner.uuid,),
    ).fetchone()
    assert row is not None, f"no conversation planted for {owner.label}"
    return from_uuid(row[0], "asc")


def _own_conversation(world: World, owner: Tenant, run_id: str | None = None) -> str:
    """A fresh conversation of ``owner``'s owner (the session's user), on ``run_id`` or a run of
    its own, planted as the cluster administrator."""
    conversation = uuid.uuid4()
    world.su.execute(
        "INSERT INTO m15_assistant.conversations (tenant_id, id, user_id, mode, run_id) "
        "VALUES (%s, %s, %s, 'build_agent', %s)",
        (owner.uuid, conversation, owner.session.actor.id, run_id or f"run_{conversation.hex}"),
    )
    return from_uuid(conversation, "asc")


async def _send_message(
    world: World, me: Tenant, them: Tenant, method: str, template: str
) -> Setup:
    """The victim's conversation answers as a missing one to the caller's session; the caller's
    own gets past every refusal to M9, which this process has no service token for (``503
    platform.unavailable``). An API key is refused its kind before any id is read."""
    theirs = _their_conversation(world, them)
    mine = {"conversation_id": _own_conversation(world, me)}
    body = {"text": "hello from the isolation suite"}
    unavailable = _unavailable(method, template, mine, body, "platform.unavailable")

    async def control(client: httpx.AsyncClient, credential: str, bearer: str) -> None:
        if credential == "api_key":
            answer = await send(client, method, bearer, fill(template, mine), body)
            assert (answer.status, answer.code) == _KIND, answer.code
            return
        await unavailable(client, credential, bearer)

    return Setup(
        mine={},
        targets=_single(
            "conversation_id", theirs, "asc", them, {"session": _NO_CONVERSATION, "api_key": _KIND}
        ),
        body=body,
        control=control,
        secrets={"conversation id": theirs},
    )


def _run_only(body: dict[str, Any]) -> Prepare:
    """``appendAssistantTurns`` and ``recordAssistantChange`` admit the conversation's own run
    alone, so both of a person's credentials are refused their kind before any id is read: the
    same answer for the victim's id and the caller's own. The run's half, which is the one the
    wall decides, is ``test_a_run_naming_the_other_tenants_conversation_writes_nothing``."""

    async def prepare(world: World, me: Tenant, them: Tenant, method: str, template: str) -> Setup:
        theirs = _their_conversation(world, them)
        mine = {"conversation_id": _own_conversation(world, me)}

        async def control(client: httpx.AsyncClient, credential: str, bearer: str) -> None:
            answer = await send(client, method, bearer, fill(template, mine), body)
            assert (answer.status, answer.code) == _KIND, (credential, answer.code)

        return Setup(
            mine={},
            targets=_single("conversation_id", theirs, "asc", them, _KIND),
            body=body,
            control=control,
            secrets={"conversation id": theirs},
        )

    return prepare


_NO_CHANGE = (404, "assistant.change_not_found")


def _their_change(world: World, owner: Tenant) -> str:
    """``owner``'s planted change record (``PLANTS``), as the API names it."""
    row = world.su.execute(
        "SELECT id FROM m15_assistant.changes WHERE tenant_id = %s ORDER BY id LIMIT 1",
        (owner.uuid,),
    ).fetchone()
    assert row is not None, f"no change planted for {owner.label}"
    return from_uuid(row[0], "ach")


def _change_state(world: World, change: str) -> str:
    row = world.su.execute(
        "SELECT state FROM m15_assistant.changes WHERE id = %s", (to_uuid(change, "ach"),)
    ).fetchone()
    assert row is not None
    return str(row[0])


async def _undo_change(world: World, me: Tenant, them: Tenant, method: str, template: str) -> Setup:
    """``undoAssistantChange`` (oaf-api#53): the victim's change answers as a missing one to the
    caller's session, and stays ``applied``; the caller's own (a change of its own conversation,
    with no reversal) gets past every refusal to ``assistant.change_not_undoable``. An API key is
    refused its kind before any id is read."""
    theirs = _their_change(world, them)
    conversation = to_uuid(_own_conversation(world, me), "asc")
    own = uuid.uuid4()
    world.su.execute(
        "INSERT INTO m15_assistant.changes (tenant_id, id, conversation_id, request_id, "
        "operation_id, target_kind, target_id, revision_after) VALUES (%s, %s, %s, %s, "
        "'publishAgent', 'agent', 'agt_control', 1)",
        (me.uuid, own, conversation, f"req_{own.hex}"),
    )
    mine = {"change_id": from_uuid(own, "ach")}

    async def control(client: httpx.AsyncClient, credential: str, bearer: str) -> None:
        answer = await send(client, method, bearer, fill(template, mine), None)
        if credential == "api_key":
            assert (answer.status, answer.code) == _KIND, answer.code
            return
        assert (answer.status, answer.code) == (409, "assistant.change_not_undoable"), answer.code
        assert _change_state(world, theirs) == "applied"

    return Setup(
        mine={},
        targets=_single(
            "change_id", theirs, "ach", them, {"session": _NO_CHANGE, "api_key": _KIND}
        ),
        body=None,
        control=control,
        secrets={"change id": theirs},
    )


async def _build_switch(
    world: World, me: Tenant, them: Tenant, method: str, template: str
) -> Setup:
    """``updateAssistantConversationSettings`` (OpenAgenticFramework#591): the victim's
    conversation answers as a missing one to the caller's session and its switch stays off; the
    caller's own build conversation is switched on. An API key is refused its kind before any id
    is read."""
    theirs = _their_conversation(world, them)
    mine = {"conversation_id": _own_conversation(world, me)}
    body = {"build_without_asking": True}

    def switched(conversation: str) -> bool:
        row = world.su.execute(
            "SELECT build_without_asking_at IS NOT NULL FROM m15_assistant.conversations "
            "WHERE id = %s",
            (to_uuid(conversation, "asc"),),
        ).fetchone()
        assert row is not None
        return bool(row[0])

    async def control(client: httpx.AsyncClient, credential: str, bearer: str) -> None:
        answer = await send(client, method, bearer, fill(template, mine), body)
        if credential == "api_key":
            assert (answer.status, answer.code) == _KIND, answer.code
            return
        assert answer.status == 200, answer.code
        assert switched(mine["conversation_id"]) is True
        assert switched(theirs) is False

    return Setup(
        mine={},
        targets=_single(
            "conversation_id", theirs, "asc", them, {"session": _NO_CONVERSATION, "api_key": _KIND}
        ),
        body=body,
        control=control,
        secrets={"conversation id": theirs},
    )


async def _discard(world: World, me: Tenant, them: Tenant, method: str, template: str) -> Setup:
    """``discardAssistantConversation`` (OpenAgenticFramework#664): the victim's conversation
    answers as a missing one to the caller's session and stays open; the caller's own is closed,
    and then its run's cancel meets no M9 (this process has no service token: ``503
    platform.unavailable``). An API key is refused its kind before any id is read."""
    theirs = _their_conversation(world, them)
    mine = {"conversation_id": _own_conversation(world, me)}

    def closed(conversation: str) -> tuple[str, str | None]:
        row = world.su.execute(
            "SELECT state, closed_reason FROM m15_assistant.conversations WHERE id = %s",
            (to_uuid(conversation, "asc"),),
        ).fetchone()
        assert row is not None
        return (row[0], row[1])

    async def control(client: httpx.AsyncClient, credential: str, bearer: str) -> None:
        answer = await send(client, method, bearer, fill(template, mine), None)
        if credential == "api_key":
            assert (answer.status, answer.code) == _KIND, answer.code
            return
        assert (answer.status, answer.code) == (503, "platform.unavailable"), answer.code
        assert closed(mine["conversation_id"]) == ("closed", "discarded")
        assert closed(theirs) == ("open", None)

    return Setup(
        mine={},
        targets=_single(
            "conversation_id", theirs, "asc", them, {"session": _NO_CONVERSATION, "api_key": _KIND}
        ),
        body=None,
        control=control,
        secrets={"conversation id": theirs},
    )


# ------------------------------------------------------------------- M5's OpenAPI imports


def _openapi_import(world: World, owner: Tenant) -> str:
    """A fresh OpenAPI import of ``owner``'s, its document named by URL, for the positive
    controls."""
    found = uuid.uuid4()
    world.su.execute(
        "INSERT INTO m05_tools.openapi_imports (tenant_id, id, name, document_url, operations, "
        "created_by) VALUES (%s, %s, %s, 'https://control.example.test/openapi.json', "
        "ARRAY['getPet'], 'usr_planted')",
        (owner.uuid, found, f"{owner.marker}-opi-{found.hex[:8]}"),
    )
    return from_uuid(found, "opi")


def _openapi_import_withdrawn(world: World, params: dict[str, str]) -> bool:
    return bool(
        _count(
            world,
            "SELECT count(*) FROM m05_tools.openapi_imports "
            "WHERE id = %s AND deleted_at IS NOT NULL",
            to_uuid(params["openapi_import_id"], "opi"),
        )
    )


def _openapi_import_case(kind: str) -> Prepare:
    """``deleteOpenApiImport`` withdraws the caller's own import (a real 204 that changes its
    row); ``setOpenApiImportOperations`` reads the document again through the egress proxy,
    which this process cannot reach (no service token), so its control is the caller's own import
    passing every refusal to that step."""

    async def prepare(world: World, me: Tenant, them: Tenant, method: str, template: str) -> Setup:
        theirs, name = _openapi_import_of(world, them)
        body = (
            None
            if kind == "delete"
            else {"operations": ["getPet"], "expected_digest": "sha256:" + "0" * 64}
        )
        if kind == "delete":
            control = _expect(
                method,
                template,
                204,
                lambda: {"openapi_import_id": _openapi_import(world, me)},
                None,
                lambda params: _openapi_import_withdrawn(world, params),
            )
        else:
            control = _found(
                method, template, {"openapi_import_id": _openapi_import(world, me)}, body
            )
        return Setup(
            mine={},
            targets=_single(
                "openapi_import_id", theirs, "opi", them, (404, "openapi_import.not_found")
            ),
            body=body,
            control=control,
            secrets={"openapi import id": theirs, "openapi import name": name},
        )

    return prepare


_TURNS_BODY: dict[str, Any] = {
    "turns": [{"role": "assistant", "parts": [{"type": "text", "text": "planted"}]}]
}
_CHANGE_BODY: dict[str, Any] = {
    "request_id": "req_isolation",
    "operation_id": "createAgent",
    "target_kind": "agent",
    "target_id": "agt_isolation",
    "revision_after": 1,
}


@pytest.mark.parametrize("caller", ["a", "b"])
async def test_a_run_naming_the_other_tenants_conversation_writes_nothing(
    world: World, caller: str
) -> None:
    """The caller's run credential (minted by M1's A13) naming the victim's conversation in both
    run-only writes is answered exactly as a missing or malformed id, and nothing of the victim's
    changes. Its own conversation (one on that run) takes the turn (204) and gets to the audit
    read (409 ``assistant.change_not_recorded``: no entry of that run names the call)."""
    me: Tenant = getattr(world, caller)
    them = world.other(me)
    theirs = _their_conversation(world, them)
    mine = _own_conversation(world, me, run_id=me.run_id)
    before = snapshot(world, them)
    app = app_for(world)
    transport = httpx.ASGITransport(app=app)
    try:
        async with httpx.AsyncClient(transport=transport, base_url="http://api.test") as client:
            for suffix, body in (("/turns", _TURNS_BODY), ("/changes", _CHANGE_BODY)):
                template = CONVERSATION + suffix
                victim = await send(
                    client, "POST", me.run_bearer, fill(template, {"conversation_id": theirs}), body
                )
                assert (victim.status, victim.code) == _NO_CONVERSATION, (suffix, victim.code)
                for label, other in _absent_ids("asc", them):
                    answer = await send(
                        client,
                        "POST",
                        me.run_bearer,
                        fill(template, {"conversation_id": other}),
                        body,
                    )
                    assert (answer.status, answer.error) == (victim.status, victim.error), (
                        suffix,
                        label,
                    )
                leaked = Reply(suffix, "run", victim.status, victim.text)
                assert leaked.carries({**them.planted_values, "conversation id": theirs}) == []
            after = snapshot(world, them)
            assert sorted(n for n in before if before[n] != after[n]) == []
            own_turns = await send(
                client,
                "POST",
                me.run_bearer,
                fill(CONVERSATION + "/turns", {"conversation_id": mine}),
                _TURNS_BODY,
            )
            assert own_turns.status == 204, own_turns.code
            own_change = await send(
                client,
                "POST",
                me.run_bearer,
                fill(CONVERSATION + "/changes", {"conversation_id": mine}),
                _CHANGE_BODY,
            )
            assert (own_change.status, own_change.code) == (409, "assistant.change_not_recorded")
    finally:
        await app.state.gateway.aclose()
        await app.state.gateway.identity.resolver._engine.dispose()


# ------------------------------------------------------- M13's notification channels (oaf-api#63)

# A channel is its member's own and its routes admit a session alone: the admin key is refused by
# its kind before any id is read, and its control is that the caller's own channel gets the same.
_CHANNEL_REFUSAL: dict[str, tuple[int, str]] = {
    "session": (404, "notify.channel_not_found"),
    "api_key": (403, "auth.credential_kind_not_accepted"),
}
_CHANNEL_CODE = "246802"


def _channel(world: World, owner: Tenant) -> str:
    """A Mattermost channel of ``owner``'s session user with a live code, planted as the cluster
    administrator; the code is ``_CHANNEL_CODE``."""
    channel = uuid.uuid4()
    world.su.execute(
        "INSERT INTO m13_observability.notification_channels (tenant_id, id, user_id, kind, "
        "address, verification_code_hash, verification_expires_at) "
        "VALUES (%s, %s, %s, 'mattermost', %s, %s, now() + interval '10 minutes')",
        (
            owner.uuid,
            channel,
            _uuid_of(owner.session.actor.id),
            f"m{channel.hex[:12]}",
            code_hash(channel, _CHANNEL_CODE),
        ),
    )
    return from_uuid(channel, "nch")


def _channel_case(status: int, body: dict[str, Any] | None, effect: Any) -> Prepare:
    async def prepare(world: World, me: Tenant, them: Tenant, method: str, template: str) -> Setup:
        theirs = _channel(world, them)
        control = _expect(
            method,
            template,
            status,
            lambda: {"channel_id": _channel(world, me)},
            body,
            lambda params: effect(world, params),
            refused={"api_key": _CHANNEL_REFUSAL["api_key"]},
        )
        return Setup(
            mine={},
            targets=_single("channel_id", theirs, "nch", them, _CHANNEL_REFUSAL),
            body=body,
            control=control,
        )

    return prepare


def _channel_gone(world: World, params: dict[str, str]) -> bool:
    return not _count(
        world,
        "SELECT count(*) FROM m13_observability.notification_channels WHERE id = %s",
        _uuid_of(params["channel_id"]),
    )


def _channel_verified(world: World, params: dict[str, str]) -> bool:
    return (
        _row(
            world,
            "SELECT verified_at IS NOT NULL FROM m13_observability.notification_channels "
            "WHERE id = %s",
            (_uuid_of(params["channel_id"]),),
        )
        is True
    )


# ------------------------------------------------------------------------- M13's alert rules


def _alert_rule(world: World, owner: Tenant) -> str:
    """An email rule of ``owner``'s, planted as the cluster administrator (oaf-api#37)."""
    rule = uuid.uuid4()
    world.su.execute(
        "INSERT INTO m13_observability.alert_rules (tenant_id, id, condition, channel, target) "
        "VALUES (%s, %s, 'watcher_stopped', 'email', ARRAY['admin'])",
        (owner.uuid, rule),
    )
    return from_uuid(rule, "alr")


def _alert_rule_column(world: World, params: dict[str, str], column: str) -> Any:
    return _row(
        world,
        f"SELECT {column} FROM m13_observability.alert_rules WHERE id = %s",
        (_uuid_of(params["alert_rule_id"]),),
    )


def _alert_rule_case(status: int, body: dict[str, Any] | None, effect: Any) -> Prepare:
    async def prepare(world: World, me: Tenant, them: Tenant, method: str, template: str) -> Setup:
        theirs = _alert_rule(world, them)
        control = _expect(
            method,
            template,
            status,
            lambda: {"alert_rule_id": _alert_rule(world, me)},
            body,
            lambda params: effect(world, params),
        )
        return Setup(
            mine={},
            targets=_single("alert_rule_id", theirs, "alr", them, (404, "alert.rule_not_found")),
            body=body,
            control=control,
        )

    return prepare


# ------------------------------------------------------------------------------ M18's files


def _file(world: World, owner: Tenant, *, state: str = "stored", pinned: bool = False) -> str:
    """A file of ``owner``'s, planted as the cluster administrator: this process holds no vault and
    no object store, and none of these five routes reads a byte (oaf-api#29)."""
    file = uuid.uuid4()
    stored = state == "stored"
    world.su.execute(
        "INSERT INTO m18_files.files (id, tenant_id, owner_kind, owner_id, name, content_type, "
        "max_size, size, digest, state, pinned, stored_at, object_salt) VALUES (%s, %s, 'agent', "
        "%s, %s, 'text/plain', 4, %s, %s, %s, %s, CASE WHEN %s THEN now() END, %s)",
        (
            file,
            owner.uuid,
            "agt_" + uuid.uuid5(uuid.NAMESPACE_URL, owner.marker).hex,
            f"{owner.marker}-file-{file.hex[:8]}",
            4 if stored else None,
            "0" * 64 if stored else None,
            state,
            pinned,
            stored,
            bytes(16) if stored else None,
        ),
    )
    return from_uuid(file, "fil")


def _file_column(world: World, params: dict[str, str], column: str) -> Any:
    return _row(
        world,
        f"SELECT {column} FROM m18_files.files WHERE id = %s",  # noqa: S608
        (_uuid_of(params["file_id"]),),
    )


def _unsigned(method: str, template: str, own: Callable[[], dict[str, str]]) -> Control:
    """For the two link-issuing routes: this process holds no vault, so it has no link-signing
    key (sealed by M3 under the installation key), and the caller's own file gets past every
    refusal to exactly ``503 file.storage_unavailable``. A not-found, an ``auth.*`` refusal or a
    validation error fails it; the other tenant's file is refused before the key is asked for."""

    async def control(client: httpx.AsyncClient, credential: str, bearer: str) -> None:
        answer = await send(client, method, bearer, fill(template, own()), None)
        assert (answer.status, answer.code) == (503, "file.storage_unavailable"), (
            template,
            credential,
            answer.status,
            answer.code,
        )

    return control


def _file_case(
    status: int | None,
    effect: Callable[[World, dict[str, str]], bool] | None,
    *,
    state: str = "stored",
    pinned: bool = False,
) -> Prepare:
    async def prepare(world: World, me: Tenant, them: Tenant, method: str, template: str) -> Setup:
        theirs = _file(world, them, state=state, pinned=pinned)

        def own() -> dict[str, str]:
            return {"file_id": _file(world, me, state=state, pinned=pinned)}

        if status is None or effect is None:
            control = _unsigned(method, template, own)
        else:
            check = effect
            control = _expect(method, template, status, own, None, lambda p: check(world, p))
        return Setup(
            mine={},
            targets=_single("file_id", theirs, "fil", them, (404, "file.not_found")),
            body=None,
            control=control,
            secrets={"file id": theirs},
        )

    return prepare


CASES: dict[Key, Case] = {
    ("PATCH", API_KEY): Case("updateApiKey", prepare_update_api_key),
    ("POST", API_KEY_REVOCATION): Case("revokeApiKey", prepare_revoke_api_key),
    ("PATCH", MEMBER): Case("updateMemberRole", prepare_update_member_role),
    ("DELETE", MEMBER): Case("removeMember", prepare_remove_member),
    ("POST", MEMBER_RESET_LINK): Case(
        "createPasswordResetLink", prepare_create_password_reset_link
    ),
    ("DELETE", INVITATION): Case("revokeInvitation", prepare_revoke_invitation),
    ("PATCH", TEAM): Case("updateTeam", prepare_update_team),
    ("DELETE", TEAM): Case("deleteTeam", prepare_delete_team),
    ("PUT", TEAM_MEMBER): Case("addTeamMember", prepare_add_team_member),
    ("DELETE", TEAM_MEMBER): Case("removeTeamMember", prepare_remove_team_member),
    ("PUT", ACCESS): Case("setResourceAccess", prepare_set_resource_access),
    ("POST", "/v1/buyer-tenants/{buyer_id}/suspension"): Case(
        "suspendBuyerTenant", prepare_suspend_buyer
    ),
    ("POST", "/v1/buyer-tenants/{buyer_id}/reactivation"): Case(
        "reactivateBuyerTenant", prepare_reactivate_buyer
    ),
    ("DELETE", "/v1/buyer-tenants/{buyer_id}"): Case("deleteBuyerTenant", prepare_delete_buyer),
    ("POST", "/v1/buyer-tenants/{buyer_id}/support-grants"): Case(
        "requestSupportGrant", prepare_request_support_grant
    ),
    ("POST", "/v1/support-grants/{grant_id}/approval"): Case(
        "approveSupportGrant", _decision_case("approved", session_only=True)
    ),
    ("POST", "/v1/support-grants/{grant_id}/rejection"): Case(
        "rejectSupportGrant", _decision_case("rejected", session_only=True)
    ),
    ("POST", "/v1/support-grants/{grant_id}/revocation"): Case(
        "revokeSupportGrant", _decision_case("revoked", session_only=False)
    ),
    ("POST", "/v1/operator/workspaces/{workspace_id}/suspension"): Case(
        "suspendWorkspaceAsOperator", _operator_case({"reason": "isolation"})
    ),
    ("POST", "/v1/operator/workspaces/{workspace_id}/reactivation"): Case(
        "reactivateWorkspaceAsOperator", _operator_case(None)
    ),
    ("PUT", "/v1/operator/workspaces/{workspace_id}/publisher-status"): Case(
        "setWorkspacePublisherStatus", _operator_case({"is_publisher": True})
    ),
    ("PATCH", "/v1/providers/{provider_id}"): Case(
        "updateProvider",
        _provider_case(
            {"name": _RENAMED_PROVIDER}, 200, _provider_named(_RENAMED_PROVIDER), fresh=True
        ),
    ),
    ("DELETE", "/v1/providers/{provider_id}"): Case(
        "deleteProvider", _provider_case(None, 204, _provider_gone, fresh=True)
    ),
    ("PUT", "/v1/providers/{provider_id}/key"): Case(
        "replaceProviderKey", _provider_case({"key": "sk-isolation"}, None, None, fresh=False)
    ),
    ("POST", "/v1/providers/{provider_id}/test"): Case(
        "testProvider", _provider_case(None, None, None, fresh=False)
    ),
    ("POST", "/v1/providers/{provider_id}/models/refresh"): Case(
        "refreshProviderModels", _provider_case(None, None, None, fresh=False)
    ),
    ("PATCH", "/v1/agents/{agent_id}"): Case(
        "updateAgentDraft", _agent_case({"name": "renamed-by-the-isolation-suite"})
    ),
    ("POST", "/v1/agents/{agent_id}/publish"): Case("publishAgent", _agent_case(None)),
    # OpenAgenticFramework#35: a published version moved to a newer release generation; the same
    # wall and precondition as publish (version 1 of the caller's own agent for the control).
    ("POST", "/v1/agents/{agent_id}/versions/{version}/migrate"): Case(
        "migrateAgentGeneration", _agent_case(None, {"version": "1"})
    ),
    ("POST", "/v1/agents/{agent_id}/tests"): Case("createAgentTest", _agent_test_case("create")),
    ("POST", "/v1/agents/{agent_id}/tests/from-run"): Case(
        "createAgentTestFromRun", _agent_test_case("from_run")
    ),
    ("POST", "/v1/agents/{agent_id}/tests/run"): Case("runAgentTests", _agent_test_case("run")),
    ("POST", "/v1/agents/{agent_id}/test-runs"): Case(
        "startAgentTestRun", _agent_test_case("test_run")
    ),
    ("PATCH", "/v1/agents/{agent_id}/tests/{test_id}"): Case(
        "updateAgentTest", _one_test_case("update")
    ),
    ("DELETE", "/v1/agents/{agent_id}/tests/{test_id}"): Case(
        "deleteAgentTest", _one_test_case("delete")
    ),
    ("POST", AGENT_LOCK): Case("acquireAgentLock", _agent_lifecycle_case("acquire")),
    ("PUT", AGENT_LOCK): Case("renewAgentLock", _agent_lifecycle_case("renew")),
    ("DELETE", AGENT_LOCK): Case("releaseAgentLock", _agent_lifecycle_case("release")),
    ("POST", AGENT_LOCK + "/takeover"): Case(
        "takeOverAgentLock", _agent_lifecycle_case("takeover")
    ),
    ("POST", AGENT + "/stop"): Case("stopAgent", _agent_lifecycle_case("stop")),
    ("POST", AGENT + "/rollback"): Case("rollbackAgent", _agent_lifecycle_case("rollback")),
    ("POST", AGENT + "/copy"): Case("copyAgent", _agent_lifecycle_case("copy")),
    ("DELETE", AGENT): Case("deleteAgent", _agent_lifecycle_case("delete")),
    ("POST", AGENT + "/threads"): Case("createThread", _create_thread),
    ("POST", THREAD_MESSAGES): Case("appendThreadMessages", _append_thread_messages),
    ("POST", AGENT_NOTES): Case("saveAgentNote", _save_agent_note),
    ("DELETE", AGENT_NOTE): Case("deleteAgentNote", _delete_agent_note),
    ("DELETE", AGENT_HOST_GRANT): Case("revokeAgentHostGrant", _revoke_host_grant),
    ("POST", KNOWLEDGE_SOURCES): Case("addKnowledgeSource", _knowledge_case("add")),
    ("DELETE", KNOWLEDGE_SOURCE): Case("removeKnowledgeSource", _knowledge_case("remove")),
    ("POST", KNOWLEDGE_SET + "/search"): Case("searchKnowledge", _knowledge_case("search")),
    ("POST", KNOWLEDGE_SET + "/chunks"): Case("writeKnowledgeChunks", _knowledge_case("chunks")),
    ("POST", KNOWLEDGE_SET + "/complete"): Case(
        "completeKnowledgeSet", _knowledge_case("complete")
    ),
    # M8 (oaf-api#57), as M6's: the draft write's control reaches the precondition, the lock,
    # copy and delete controls succeed on the caller's own workflow.
    ("PATCH", "/v1/workflows/{workflow_id}"): Case(
        "updateWorkflowDraft", _workflow_case({"name": "renamed-by-the-isolation-suite"})
    ),
    ("POST", WORKFLOW_LOCK): Case("acquireWorkflowLock", _workflow_lifecycle_case("acquire")),
    ("PUT", WORKFLOW_LOCK): Case("renewWorkflowLock", _workflow_lifecycle_case("renew")),
    ("DELETE", WORKFLOW_LOCK): Case("releaseWorkflowLock", _workflow_lifecycle_case("release")),
    ("POST", WORKFLOW_LOCK + "/takeover"): Case(
        "takeOverWorkflowLock", _workflow_lifecycle_case("takeover")
    ),
    ("POST", WORKFLOW + "/copy"): Case("copyWorkflow", _workflow_lifecycle_case("copy")),
    ("DELETE", WORKFLOW): Case("deleteWorkflow", _workflow_lifecycle_case("delete")),
    ("DELETE", WORKFLOW + "/memory"): Case(
        "clearWorkflowMemory", _workflow_lifecycle_case("memory")
    ),
    # oaf-api#58: publish requires If-Match as a draft write does, so its control reaches the
    # precondition (``_workflow_case``); stop's succeeds on a published workflow of the caller's.
    ("POST", WORKFLOW + "/publish"): Case("publishWorkflow", _workflow_case({})),
    # OpenAgenticFramework#35: as publish, on version 1 of the caller's own workflow.
    ("POST", WORKFLOW + "/versions/{version}/migrate"): Case(
        "migrateWorkflowGeneration", _workflow_case({}, {"version": "1"})
    ),
    ("POST", WORKFLOW + "/stop"): Case("stopWorkflow", _workflow_lifecycle_case("stop")),
    ("POST", WORKFLOW + "/rollback"): Case(
        "rollbackWorkflow", _workflow_lifecycle_case("rollback")
    ),
    # OpenAgenticFramework#657: the live version's triggers.
    ("POST", WORKFLOW + "/triggers/start"): Case(
        "startWorkflowTriggers", _workflow_lifecycle_case("triggers/start")
    ),
    ("POST", WORKFLOW + "/triggers/stop"): Case(
        "stopWorkflowTriggers", _workflow_lifecycle_case("triggers/stop")
    ),
    # oaf-api#60: the test writes, as M6's.
    ("POST", WORKFLOW + "/tests"): Case("createWorkflowTest", _workflow_test_case("create")),
    ("POST", WORKFLOW + "/tests/run"): Case("runWorkflowTests", _workflow_test_case("run")),
    ("POST", WORKFLOW + "/test-runs"): Case(
        "startWorkflowTestRun", _workflow_test_case("test_run")
    ),
    ("PATCH", WORKFLOW + "/tests/{test_id}"): Case(
        "updateWorkflowTest", _one_workflow_test_case("update")
    ),
    ("DELETE", WORKFLOW + "/tests/{test_id}"): Case(
        "deleteWorkflowTest", _one_workflow_test_case("delete")
    ),
    # oaf-api#59: pinned samples.
    ("POST", WORKFLOW + "/samples"): Case("pinSampleData", _pin_sample_case()),
    ("DELETE", WORKFLOW + "/samples/{sample_id}"): Case("unpinSampleData", _unpin_sample_case()),
    # oaf-api#520: a pinned sample made a test.
    ("POST", WORKFLOW + "/samples/{sample_id}/to-test"): Case(
        "createWorkflowTestFromSample", _sample_to_test_case()
    ),
    ("DELETE", "/v1/connections/{connection_id}"): Case("deleteConnection", _delete_connection),
    ("DELETE", "/v1/mcp-servers/{mcp_server_id}"): Case(
        "deleteMcpServer", _mcp_server_case("delete")
    ),
    ("POST", "/v1/mcp-servers/{mcp_server_id}/refresh"): Case(
        "refreshMcpServer", _mcp_server_case("refresh")
    ),
    ("DELETE", "/v1/openapi-imports/{openapi_import_id}"): Case(
        "deleteOpenApiImport", _openapi_import_case("delete")
    ),
    ("PUT", "/v1/openapi-imports/{openapi_import_id}/operations"): Case(
        "setOpenApiImportOperations", _openapi_import_case("set")
    ),
    ("PATCH", "/v1/connections/{connection_id}"): Case(
        "updateConnection", _connection_case("update")
    ),
    ("PUT", "/v1/connections/{connection_id}/secret"): Case(
        "replaceConnectionSecret", _connection_case("replace")
    ),
    ("POST", "/v1/connections/{connection_id}/test"): Case(
        "testConnection", _connection_case("test")
    ),
    ("PUT", "/v1/connections/{connection_id}/assignments/{target_kind}/{target_id}"): Case(
        "assignConnection", _assignment_case("assign")
    ),
    ("DELETE", "/v1/connections/{connection_id}/assignments/{target_kind}/{target_id}"): Case(
        "unassignConnection", _assignment_case("unassign")
    ),
    ("DELETE", "/v1/oauth-apps/{oauth_app_id}"): Case("deleteOAuthApp", _delete_oauth_app),
    ("POST", "/v1/connections/{connection_id}/oauth/start"): Case(
        "startConnectionOAuth", _start_oauth
    ),
    ("PATCH", "/v1/alert-rules/{alert_rule_id}"): Case(
        "updateAlertRule",
        _alert_rule_case(
            200, {"enabled": False}, lambda w, p: _alert_rule_column(w, p, "enabled") is False
        ),
    ),
    ("DELETE", "/v1/alert-rules/{alert_rule_id}"): Case(
        "deleteAlertRule",
        _alert_rule_case(
            204,
            None,
            lambda w, p: (
                not _count(
                    w,
                    "SELECT count(*) FROM m13_observability.alert_rules WHERE id = %s",
                    _uuid_of(p["alert_rule_id"]),
                )
            ),
        ),
    ),
    ("DELETE", "/v1/me/notification-channels/{channel_id}"): Case(
        "removeMyNotificationChannel", _channel_case(204, None, _channel_gone)
    ),
    ("POST", "/v1/me/notification-channels/{channel_id}/verify"): Case(
        "verifyMyNotificationChannel",
        _channel_case(200, {"code": _CHANNEL_CODE}, _channel_verified),
    ),
    ("DELETE", "/v1/files/{file_id}"): Case(
        "deleteFile",
        _file_case(204, lambda w, p: _file_column(w, p, "state") == "tombstoned"),
    ),
    ("POST", "/v1/files/{file_id}/pin"): Case(
        "pinFile", _file_case(200, lambda w, p: _file_column(w, p, "pinned") is True)
    ),
    ("DELETE", "/v1/files/{file_id}/pin"): Case(
        "unpinFile",
        _file_case(200, lambda w, p: _file_column(w, p, "pinned") is False, pinned=True),
    ),
    ("POST", "/v1/files/{file_id}/download-link"): Case(
        "createDownloadLink", _file_case(None, None)
    ),
    ("POST", "/v1/files/{file_id}/upload-link"): Case(
        "createUploadLink",
        _file_case(None, None, state="pending"),
    ),
    # M15 (oaf-api#52).
    ("POST", CONVERSATION + "/messages"): Case("sendAssistantMessage", _send_message),
    ("POST", CONVERSATION + "/turns"): Case("appendAssistantTurns", _run_only(_TURNS_BODY)),
    ("POST", CONVERSATION + "/changes"): Case("recordAssistantChange", _run_only(_CHANGE_BODY)),
    ("POST", "/v1/assistant/changes/{change_id}/undo"): Case("undoAssistantChange", _undo_change),
    ("PUT", "/v1/assistant/conversations/{conversation_id}/settings"): Case(
        "updateAssistantConversationSettings", _build_switch
    ),
    ("POST", CONVERSATION + "/discard"): Case("discardAssistantConversation", _discard),
}


# ------------------------------------------------------------------------------------ the tests


def test_every_id_taking_write_route_has_a_case() -> None:
    """The tripwire: a write route with a path parameter, added to ``create_app`` without a case
    here or a reasoned exemption, fails this."""
    walked = id_taking_write_routes(production_app())
    covered = set(CASES) | set(NOT_A_TENANT_ID)
    assert walked - covered == set(), (
        f"{sorted(walked - covered)} take an id and have no isolation case. Add one to CASES "
        "(the other tenant's id answered as a missing one, its rows unchanged, and a positive "
        "control on the caller's own id), or a reasoned entry in NOT_A_TENANT_ID."
    )
    # And nothing here names a route the app no longer serves, so neither list can go stale.
    assert covered - walked == set(), sorted(covered - walked)


def test_the_walk_sees_every_id_taking_write_of_the_document() -> None:
    """The walk is an instrument, so it is measured: every write operation of the checked-in
    document that takes a path parameter is one the walk found. A walk that stopped descending
    into included routers would find nothing, and the tripwire above would pass on an empty set."""
    documented = {
        (verb.upper(), template)
        for template, item in document()["paths"].items()
        for verb, op in item.items()
        if verb.upper() in WRITE_METHODS
        # Path-item parameters too: OpenAPI lets a path item declare one every operation under it
        # inherits, and reading only the operation's own list would miss it.
        and (any(p.get("in") == "path" for p in _merged_parameters(item, op)) or "{" in template)
    }
    walked = id_taking_write_routes(production_app())
    assert documented, "the document has no id-taking write: the reconciliation proves nothing"
    # A documented write under a forwarded prefix is served by the catch-all route the walk found
    # (``/v1/runs/{forwarded_path:path}``), not by a route of its own, so it has no template of
    # its own to match. ``POST /v1/runs/{run_id}/events`` is the first such operation: the auth
    # forwards declare no write with a path parameter (oaf-api#291).
    #
    # Resolved against the **walked** forward routes rather than a checked-in prefix list, so this
    # stays an instrument: if the walk stopped descending and found no forward either, nothing is
    # excused here and the assertion below still fails.
    forwards = {(method, path) for method, path in walked if "{forwarded_path:path}" in path}
    prefixes = {(method, path.split("{")[0]) for method, path in forwards}
    served_by_a_forward = {
        (method, template)
        for method, template in documented
        if any(m == method and template.startswith(prefix) for m, prefix in prefixes)
    }
    assert documented - served_by_a_forward <= walked, sorted(
        documented - served_by_a_forward - walked
    )
    # The forward is not a documented operation; everything else the walk found is.
    undocumented = {key for key in walked - documented if "{forwarded_path:path}" not in key[1]}
    assert undocumented == set(), sorted(undocumented)
    # The case names match the document's operationIds, so a case cannot sit on the wrong route.
    ids = {
        (verb.upper(), template): str(op["operationId"])
        for template, item in document()["paths"].items()
        for verb, op in item.items()
        if verb.upper() in WRITE_METHODS
    }
    assert {k: c.operation_id for k, c in CASES.items()} == {k: ids[k] for k in CASES}


@pytest.mark.parametrize("route", sorted(CASES), ids=lambda key: CASES[key].operation_id)
@pytest.mark.parametrize("caller", ["a", "b"])
async def test_naming_the_other_tenants_id_answers_as_a_missing_id_and_changes_nothing(
    world: World, caller: str, route: Key
) -> None:
    method, template = route
    case = CASES[route]
    me: Tenant = getattr(world, caller)
    them = world.other(me)
    setup = await case.prepare(world, me, them, method, template)
    secrets = {**them.planted_values, **setup.secrets}
    before = snapshot(world, them)
    # The tables the reviewers named are really populated for the victim, so "unchanged" is a
    # statement about rows and not about empty tables.
    empty = [name for name in INVENTORY if not before[name]]
    assert empty == [], f"nothing of the victim's to protect in {empty}"

    app = app_for(world)
    if case.operation_id in ("startWorkflowTriggers", "stopWorkflowTriggers"):
        # oaf-triggers does not run here; without it these two refuse before doing anything.
        app.state.workflows._triggers = _TRIGGERS
    transport = httpx.ASGITransport(app=app)
    try:
        async with httpx.AsyncClient(transport=transport, base_url="http://api.test") as client:
            for credential, bearer in credentials(me):
                for target in setup.targets:
                    path = fill(template, {**setup.mine, **target.params})
                    victim = await send(client, method, bearer, path, setup.body)
                    assert (victim.status, victim.code) == target.refusal_for(credential), (
                        case.operation_id,
                        credential,
                        target.label,
                        victim.status,
                        victim.code,
                    )
                    for label, params in target.absent:
                        other = fill(template, {**setup.mine, **params})
                        answer = await send(client, method, bearer, other, setup.body)
                        assert (answer.status, answer.error) == (victim.status, victim.error), (
                            case.operation_id,
                            credential,
                            target.label,
                            label,
                            answer.status,
                            answer.code,
                        )
                    leaked = Reply(case.operation_id, credential, victim.status, victim.text)
                    assert leaked.carries(secrets) == [], (credential, target.label)

            after = snapshot(world, them)
            changed = sorted(name for name in before if before[name] != after[name])
            assert changed == [], (case.operation_id, "changed the other tenant's", changed)
            assert before == after

            # The positive control, last: the same call on the caller's own id goes through.
            for credential, bearer in credentials(me):
                await setup.control(client, credential, bearer)
    finally:
        await app.state.gateway.aclose()
        await app.state.gateway.identity.resolver._engine.dispose()
