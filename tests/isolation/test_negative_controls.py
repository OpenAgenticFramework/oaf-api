# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The controls: each one makes the suite above fail, or names what it cannot see.

A suite of isolation assertions is the easiest kind of green there is — every one of them passes
over an empty database, a mistyped column, a route nobody called. So every claim the other two
files make has a control here that defeats it deliberately and watches it fail.

* ``test_the_wall_is_what_hides_the_other_tenants_rows`` drops one policy and shows the sweep's own
  query returning the other tenant's row. Without it the sweep's green says nothing about RLS.
* ``test_a_route_that_reads_across_the_wall_is_caught_by_the_response_scan`` is step 1 of the
  ticket, kept rather than run once: a mounted route that reads every tenant's teams as the cluster
  administrator, and the scanner reporting it.
* The definer controls enumerate what may cross the wall and assert the database agrees, so a new
  crossing cannot arrive unreviewed.
* The two gate tests say plainly what the ADR 0014 phase 1 gate still waits on.
"""

import uuid

import psycopg
import pytest
from fastapi import APIRouter
from oaf_kernel.db import scoped_transaction
from sqlalchemy import text
from sqlalchemy.engine import Connection
from sqlalchemy.exc import DBAPIError

from oaf_api.db.guard.check import _NOT_SYSTEM as NOT_SYSTEM
from oaf_api.db.guard.check import check, pending_pins
from oaf_api.db.guard.manifest import CURRENT_PHASE, DEFINERS, MANIFEST, ROLES
from tests.isolation.conftest import Tenant, World, tenant_tables
from tests.isolation.test_api_isolation import Reply, app_for

# ---------------------------------------------------------------- the wall, defeated on purpose


@pytest.mark.parametrize("table", ["m01_identity.teams", "m18_files.files"])
@pytest.mark.parametrize("credential", ["session", "run"])
async def test_the_wall_is_what_hides_the_other_tenants_rows(
    world: World, credential: str, table: str
) -> None:
    """Loosen one table's policy and the sweep's own query returns the other tenant's row.

    The control for every assertion in ``test_db_layer``: that they count zero because the wall
    stops them, and not because the query is wrong, the table is empty or the column is misread.

    **Loosened, not dropped.** Dropping the policy was the first thing tried and it produces a
    blackout rather than a leak: row-level security stays ``ENABLE``d and ``FORCE``d, and a table
    with no policy at all denies every row to everybody. So a dropped policy is indistinguishable
    from a wall working perfectly, which is exactly the confusion this control exists to remove.
    The policy's own name is used, so a renamed policy fails here instead of leaving the control
    quietly inert. Under a run credential too, and on a phase 2 wall as well as a phase 1 one
    (oaf-api#38), so the sweep's zeros under a run and on M18's tables are shown to be the wall's.
    """
    ctx = getattr(world.a, credential)
    assert ctx is not None
    column = tenant_tables()[table]
    query = text(f"SELECT count(*) FROM {table} WHERE {column} = :t")  # noqa: S608

    async with scoped_transaction(world.observability.engine, ctx) as conn:
        before = (await conn.execute(query, {"t": world.b.uuid})).scalar_one()
    assert before == 0, "the wall is already not holding; the rest of this suite is meaningless"

    world.su.execute(f"ALTER POLICY tenant_wall ON {table} USING (true) WITH CHECK (true)")
    async with scoped_transaction(world.observability.engine, ctx) as conn:
        after = (await conn.execute(query, {"t": world.b.uuid})).scalar_one()
    assert after > 0, (
        f"with the wall loosened to USING (true), tenant a still saw none of b's rows in {table} "
        "— so the sweep's zero is not evidence about row-level security"
    )


# ------------------------------------------------------------------- the planted leaking route


LEAK_PATH = "/v1/planted-leak"


def _leaking_router(world: World) -> APIRouter:
    """Step 1 of the ticket: a route that reads every tenant's teams and returns them.

    It reads as the cluster administrator, which is the only way to get across the wall at all,
    and that is the point: the question this control answers is whether the response scan would
    notice. A route that leaked through a missing filter would read exactly like this one from
    outside.
    """
    router = APIRouter()

    @router.get(LEAK_PATH, operation_id="plantedLeak")
    async def planted_leak() -> dict[str, list[str]]:
        rows = world.su.execute("SELECT name FROM m01_identity.teams ORDER BY name").fetchall()
        return {"teams": [r[0] for r in rows]}

    return router


async def test_a_route_that_reads_across_the_wall_is_caught_by_the_response_scan(
    world: World,
) -> None:
    """The scanner, shown catching a real leak before it is trusted to report its absence."""
    import httpx2 as httpx

    app = app_for(world)
    app.include_router(_leaking_router(world))
    transport = httpx.ASGITransport(app=app)
    try:
        async with httpx.AsyncClient(transport=transport, base_url="http://api.test") as client:
            answer = await client.get(
                LEAK_PATH, headers={"Authorization": f"Bearer {world.a.session_bearer}"}
            )
    finally:
        await app.state.gateway.aclose()
        await app.state.gateway.identity.resolver._engine.dispose()

    # The body is deliberately not in this message: it is the output of a route that read every
    # tenant's rows, so printing it on an unexpected status would disclose exactly what the suite
    # exists to keep apart.
    assert answer.status_code == 200, f"the planted route answered {answer.status_code}"
    reply = Reply(
        operation_id="plantedLeak",
        credential="session",
        status=answer.status_code,
        text=answer.text,
    )
    # Computed before the assertion, both of them: pytest's own introspection prints the operands
    # of the comparison it evaluated, and ``planted_values`` is a mapping that holds a secret
    # value. Reduced to labels first, nothing printable carries one (rules 6).
    reported_of_b = reply.carries(world.b.planted_values)
    reported_of_a = reply.carries(world.a.planted_values)
    assert reported_of_b == ["row marker"], (
        "the planted route returned every tenant's teams and the scan did not report b's planted "
        "value; the scan in test_api_isolation is therefore not evidence of anything"
    )
    # The mirror: the same answer reports the caller's own planted value too, so the scan is
    # matching what is really in the body rather than everything or nothing.
    assert reported_of_a == ["row marker"]


# -------------------------------------------------------------------------- the definer crossings


def bypassrls_roles(su: psycopg.Connection) -> frozenset[str]:
    """The roles the **database** says may bypass row-level security.

    Read live rather than taken from the manifest's ``ROLES``. A definer moved to a newly created
    ``BYPASSRLS`` role that the manifest does not list would otherwise drop out of the crossings
    set *and* out of its complement at the same time, leaving both assertions green over a
    crossing nobody reviewed. The manifest's own list is compared against this one below, so the
    two cannot disagree silently either.
    """
    rows = su.execute("SELECT rolname FROM pg_roles WHERE rolbypassrls OR rolsuper").fetchall()
    return frozenset(r[0] for r in rows if not r[0].startswith("pg_"))


def test_the_manifest_lists_the_roles_the_database_says_can_bypass_the_wall(
    world: World,
) -> None:
    """The two lists of bypassing roles, compared.

    The sweeps below derive from the live one; the manifest's is what was reviewed. A role that is
    in one and not the other is either an unreviewed way across the wall or a pin describing
    something that is not there.
    """
    live = bypassrls_roles(world.su)
    pinned = {r.name for r in ROLES if r.bypassrls}
    # The cluster administrator this suite plants rows with is a superuser and is nobody's pin.
    administrators = {r for r in live if r not in pinned and r in {"postgres"}}
    # The direction that decides whether the sweeps below are complete: a role bypassing the wall
    # that nothing pinned is a crossing nobody reviewed.
    assert live - administrators - pinned == set(), sorted(live - administrators - pinned)
    # The other direction is phase-dependent, so it is asserted against this phase's pins only: a
    # later phase's reader role is pinned and not yet created, which is correct, not a finding.
    due = {r.name for r in ROLES if r.bypassrls and r.phase <= CURRENT_PHASE}
    assert live - administrators == due, (
        f"bypassing but not due at phase {CURRENT_PHASE}: "
        f"{sorted(live - administrators - due)}; due but not bypassing: {sorted(due - live)}"
    )


# Every definer owned by a ``BYPASSRLS`` role that the tenant-facing login may execute: the
# enumerated crossings of the wall, each with what it crosses for. The wall's design is not that
# nothing crosses it — it is that every crossing is pinned, reviewed and named (rules 3). So the
# control is this list against the database: a crossing that arrives without a line here fails.
CROSSINGS: dict[str, str] = {
    # oaf-api#460: no A76 or A77 is the API login's. Every A77 and most A76s are the event
    # worker's alone; M1's and M2's A76 are also the admission cache's own login's
    # (``tests/isolation/test_event_definers.py``). So none of them is a crossing.
    "m01_identity.write_membership_events(uuid)": "one membership's events, by membership id",
    "m02_tenancy.create_buyer_tenant(text,text)": "creates a tenant, so it predates having one",
    "m02_tenancy.create_my_workspace(text,text)": (
        "a signed-in person creates a workspace of their own: a new tenant the session's subject "
        "owns; the user is the subject, never an argument"
    ),
    "m02_tenancy.create_personal_tenant(text,text,uuid,text)": (
        "sign-up: creates the tenant the caller will belong to"
    ),
    "m02_tenancy.delete_buyer_tenant(uuid)": (
        "a publisher deletes its own buyer (A61, R21): the target from the verified parent link, "
        "keys, tombstone and credentials keyed on the delete row"
    ),
    "m02_tenancy.delete_current_tenant(text)": (
        "an owner's session deletes its own tenant (A62); it writes the authority copy and the "
        "purge schedule, which no tenant credential can reach"
    ),
    "m02_tenancy.get_buyer_tenant(uuid)": "a publisher reads its own buyer (M02 section 1)",
    "m02_tenancy.list_buyer_tenants(text,integer,text)": "a publisher lists its own buyers",
    "m02_tenancy.list_workspaces_for_operator(text,integer,text)": (
        "the installation operator's console, gated by require_operator"
    ),
    "m02_tenancy.operator_workspace_directory(uuid,integer,text,uuid[])": (
        "the installation operator's workspace directory, gated by require_operator and by the "
        "operator check in its body: each workspace's lifecycle row, member count and owner ids; "
        "reads no workspace data"
    ),
    "m02_tenancy.my_workspaces(uuid,integer)": (
        "listMyMemberships (A141, oaf-api#131): the session's own user's memberships, which sit "
        "in other tenants; the user is the subject, never an argument, and no row carries a "
        "tenant id"
    ),
    "m02_tenancy.restore_current_tenant()": (
        "an owner's session undoes its own deletion within the grace (A63), and tells the "
        "publisher in the publisher's tenant when it undoes the publisher's deletion (R39)"
    ),
    "m02_tenancy.set_buyer_suspended(uuid,boolean,text)": "a publisher suspends its own buyer",
    "m02_tenancy.set_workspace_publisher_status(uuid,boolean)": "the operator's console",
    "m02_tenancy.set_workspace_suspended_as_operator(uuid,boolean,text)": "the operator's console",
    # A113, A117 (oaf-api#117): the operator's rotation routes. Each moves only installation rows
    # and writes NULL-tenant events; the re-wrap of tenant keys is oaf_vault_service's alone.
    "m03_vault.activate_master_key(text,interval)": "the installation's master key rotation",
    "m03_vault.begin_installation_key_rotation(integer,bytea,text)": (
        "the installation key, not a tenant's"
    ),
    "m03_vault.confirm_master_key_backup(text)": "the installation's master key, not a tenant's",
    "m03_vault.create_initial_master_key(text,text,bytea,interval,boolean,bytea)": (
        "the installation's first master key (M17 first run)"
    ),
    "m03_vault.create_file_key_for_link(integer,bytea,bytea)": (
        "a PUT link's one file key (A103, oaf-api#28): the tenant and file from the credential "
        "through oaf.current_file_link(), never an argument; refused for any other credential"
    ),
    "m03_vault.current_key_for_link(integer)": (
        "a PUT link's read of its tenant's current key and its encryption count (A168, "
        "oaf-api#405), which both key tables' walls refuse that credential; the tenant and the "
        "link from oaf.current_tenant() and oaf.current_file_link(), never an argument"
    ),
    "m03_vault.file_key_for_link()": (
        "a file link's one wrapped file key (A99, oaf-api#28), which file_keys' wall refuses that "
        "credential; the file from oaf.current_file_link(), nothing else readable"
    ),
    "m03_vault.read_webhook_signing_secret(uuid,uuid,uuid)": (
        "an inbound webhook's signature check before any credential exists (A91, R24, "
        "oaf-api#429): one webhook_signing secret, only when its bound_ref is the endpoint named, "
        "in the endpoint row's tenant, with its access record written in the same statement; M3's "
        "own tables only"
    ),
    "m03_vault.create_tenant_key_for(uuid,bytea,text)": (
        "a tenant's first key, inside M2's own transaction (R21)"
    ),
    "m03_vault.destroy_retired_master_key(text,interval,interval)": "the installation's key",
    # A124 (oaf-api#137): a retired installation-key version, gated on the owners' reports.
    "m03_vault.destroy_retired_installation_key(integer)": "the installation key, not a tenant's",
    "m03_vault.master_key_status(text)": "the installation's key, read for first run",
    "m03_vault.register_master_key(text,bytea)": "the installation's next master key (A112)",
    # A123 (oaf-api#137): counts per installation-key version; no tenant and no key.
    "m03_vault.report_sealed_values(text,jsonb,integer)": (
        "counts of sealed installation values per key version, not a tenant's"
    ),
    "m03_vault.rotation_counts()": "installation-wide counts for the operator's health page",
    # oaf-api#39: the OAuth callback (A39, R28), which arrives with no
    # credential: the flow is found by the hash of its state, single use, and answers the bound
    # job credential and no tenant id.
    "m05_tools.consume_oauth_flow(text)": (
        "the OAuth callback before any credential exists (A39, R28): the flow row found by the "
        "sha256 of its state, consumed once, answered with its bound job credential from A95 and "
        "never a tenant id; reads M5's flows, connections and OAuth apps by column only"
    ),
    # oaf-api#43: the OAuth refresh loop runs in the API process, beside the vault.
    "oaf.enqueue_due_oauth_refreshes()": (
        "the refresh loop's due scan with no credential (A82, R6): reads four columns of every "
        "OAuth connection and whether its tenant is active, and inserts one refresh job's three "
        "columns per connection expiring within 10 minutes; answers a count, never a row"
    ),
    # oaf-api#554: the on-use refresh, queued by the internal listener after the broker's ask,
    # which M5 has already scoped to a connection the asking run is bound to.
    "oaf.enqueue_oauth_refresh(uuid)": (
        "one OAuth connection's refresh job with no credential (A19, R6): reads four columns of "
        "the named connection and whether its tenant is active, inserts one refresh job's three "
        "columns (at most one live per connection) and answers a boolean, never a row; the API "
        "login calls it only after request_token_refresh has checked the run's own scope"
    ),
    "m18_files.purge_health()": (
        "two installation-wide counts of overdue purges for platform health (M18 section 2, "
        "oaf-api#36); no argument and no tenant id leaves it"
    ),
    # oaf-api#29 (A84, Ruling T9): a signed link is presented with no credential, so its row is
    # found before any tenant is known. The secret is checked inside the definer before anything
    # else, it reads file_links only and writes nothing, and it hands M1 the row's own tenant.
    "oaf.redeem_file_link(uuid,text)": (
        "redeeming a signed file link: the link row is found by its id before any tenant is "
        "known, and only with its secret, for M1's one-file one-method credential"
    ),
    "oaf.add_membership(text)": (
        "accepting an invitation: the tenant comes from the invitation row, which is in another "
        "tenant by definition"
    ),
    # oaf-api#128 (A137, A138): oaf_auth only, and each body refuses any other login.
    "oaf.accept_invitation_at_signup(uuid,text)": (
        "confirming an invited sign-up: the tenant, role and teams come from the invitation row, "
        "which no credential of the new user can see"
    ),
    "oaf.check_signup_invitation(text,text)": (
        "an invited sign-up's check of the invitation row; reads, writes nothing"
    ),
    # oaf-ui#28: oaf_auth only, and the body refuses any other login, as A137's and A138's do.
    "oaf.take_invitation_code_guess(uuid,text)": (
        "an invitation code on an install with no email delivery: the invitee's own unverified "
        "account, named by its verify token, reads that invitation's code hash and counts one "
        "guess of five on the row; accepts nothing"
    ),
    # oaf-api#228 (coordinator ruling, 2026-11-05): oaf_auth only. Reads the target tenant's
    # tenant_auth_policy row past FORCE row-level security, for the presenting session's own user
    # and only where that user holds a membership in an active tenant of that id; writes nothing.
    "oaf.tenant_two_factor_policy(uuid)": (
        "a switch's two-factor gate: the target tenant's require_two_factor and whether the "
        "presenting session's own user owns it as a publisher; reads, writes nothing"
    ),
    # oaf-api#265: the same owner and the same column reads, for removeTwoFactor. Any tenant
    # state, because the refusal is "always" for an owner of a publisher tenant.
    "oaf.owns_a_publisher_tenant()": (
        "removeTwoFactor's refusal: whether the presenting session's own user owns a publisher "
        "tenant in any state; reads, writes nothing"
    ),
    # oaf-api#91: the same owner again, and the only crossing of the three granted to oaf_app --
    # the resolver's gate is asked of a bearer. It reads the tenant_auth_policy row of the tenant
    # the transaction is **already** scoped to, so the wall it bypasses would have admitted that
    # row anyway; the bypass is the owner's, inherited from the two definers above, not a reach
    # this body needs. Writes nothing.
    "oaf.current_session_enrolment_required()": (
        "the enrolment gate: whether the presenting session's own workspace requires two-factor "
        "of a user who has not enrolled, and whether that session predates the setting being "
        "turned on; reads, writes nothing"
    ),
    "oaf.buyer_health()": "installation-wide buyer health for the operator's page",
    "oaf.provider_error_rates()": (
        "installation-wide error rate per provider *kind* over the last hour, for the operator's "
        "health page: counts only, no tenant id, no provider id and no model (README A31)"
    ),
    # oaf-api#126 (A67-A70, ruling R21). A109 is owned by oaf_owner, which does not bypass the wall.
    "m02_tenancy.request_support_grant(uuid,text[],interval,text)": (
        "a publisher asks its own buyer for support access: the grant row and its authority copy "
        "are written in the buyer's tenant, the buyer read from the verified parent link"
    ),
    "m02_tenancy.list_requested_support_grants(integer,text)": (
        "a publisher lists the grants it asked for, which are rows in its buyers' tenants"
    ),
    "m02_tenancy.set_support_grant_state(uuid,text)": (
        "the buyer's admin approves or rejects, the buyer or the requesting publisher revokes; "
        "the party read from the grant's authority copy, never from an argument"
    ),
    # oaf-api#138: A70 replaced to tie the row to the credential it describes, and the reads
    # rulings S1 and S4 and a worker ruling add.
    "m02_tenancy.record_delegation(uuid,uuid,uuid,text[],text)": (
        "a publisher records the delegation it minted in this transaction, in the buyer's "
        "tenant, tied to that credential and narrowed to what the grant or the installation allows"
    ),
    "m02_tenancy.delegation_buyer(uuid,uuid)": (
        "a publisher learns the buyer of its own installation or live grant, its own child, to "
        "build the delegation value that names it"
    ),
    "m02_tenancy.parent_workspace_name()": (
        "a buyer reads its own parent's name, shown on its support grants (S4)"
    ),
    "oaf.current_delegation_actions()": (
        "the presented delegation reads its own metadata row's actions, which the "
        "no-delegation wall otherwise hides from it (S1)"
    ),
    # oaf-api#415: a file_link's admission needs its workspace's state, and 0024's wall hides the
    # tenants row from that kind.
    "oaf.link_tenant_state()": (
        "a redeemed file_link reads its own workspace's lifecycle state, and nothing else, from "
        "the authority copy; it refuses every other credential kind"
    ),
    "oaf.mint_buyer_api_key(uuid)": "a publisher mints its own buyer's first key",
    "oaf.tenant_id_tombstoned(uuid)": "answers whether an id was ever used, for any tenant",
}


def _secdef_rows(su: psycopg.Connection) -> list[tuple[str, str, bool, bool]]:
    """Every ``SECURITY DEFINER`` function in the database outside the system schemas.

    Deliberately **not** filtered to ``oaf`` and the module schemas. A definer created in
    ``public`` — or in any schema a later migration adds — and owned by a ``BYPASSRLS`` role would
    be a crossing of the wall that neither the allowlist below nor its complement would examine,
    because a set cannot recover what the query that built it left out. The guard uses the same
    predicate, ``check.py``'s ``_NOT_SYSTEM``, which is imported here rather than retyped so the
    two cannot drift apart.
    """
    # ``search_path`` is narrowed to ``pg_catalog`` for the query, as ``check()`` does and for the
    # same reason: ``oid::regprocedure::text`` omits the schema of anything already on the search
    # path, so a definer in ``public`` prints as ``planted_crossing()`` and matches no pin, which
    # is a second way for a crossing to go unexamined even once the query returns its row.
    before = su.execute("SHOW search_path").fetchone()
    assert before is not None
    su.execute("SET search_path = pg_catalog")
    try:
        return su.execute(
            "SELECT p.oid::regprocedure::text, pg_get_userbyid(p.proowner), "
            "has_function_privilege('oaf_app', p.oid, 'EXECUTE'), "
            "has_function_privilege('oaf_auth', p.oid, 'EXECUTE') "
            "FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace "
            f"WHERE p.prosecdef AND {NOT_SYSTEM} ORDER BY 1"
        ).fetchall()
    finally:
        su.execute(f"SET search_path = {before[0]}")


def test_the_definer_sweep_looks_outside_the_module_schemas(world: World) -> None:
    """A definer planted in ``public`` is seen, and named as an unreviewed crossing.

    The control for ``_secdef_rows``: a set built by a query cannot recover what the query filtered
    out, so a schema-restricted sweep would leave a whole class of crossing unexamined while every
    assertion over it still passed.

    It also pins the ``search_path`` half: with ``public`` on the path, ``regprocedure`` prints the
    function **unqualified**, so the row comes back and still matches nothing. That was measured
    here, not reasoned about — the first version of this control failed on it.
    """
    before = {signature for signature, *_ in _secdef_rows(world.su)}
    assert "public.planted_crossing()" not in before

    world.su.execute(
        "CREATE FUNCTION public.planted_crossing() RETURNS bigint "
        "LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS "
        "$$ BEGIN RETURN (SELECT count(*) FROM m01_identity.teams); END $$"
    )
    world.su.execute("ALTER FUNCTION public.planted_crossing() OWNER TO oaf_tenancy")
    world.su.execute("GRANT EXECUTE ON FUNCTION public.planted_crossing() TO oaf_app")

    bypass = bypassrls_roles(world.su)
    rows = _secdef_rows(world.su)
    planted = [r for r in rows if r[0] == "public.planted_crossing()"]
    assert planted, "a definer outside the module schemas was not seen by the sweep"
    assert planted[0][1] == "oaf_tenancy"
    assert planted[0][2] is True

    # And the two assertions over that set now report it, rather than passing over it.
    reachable = {
        signature for signature, owner, app, auth in rows if owner in bypass and (app or auth)
    }
    assert "public.planted_crossing()" in reachable - set(CROSSINGS)


def test_every_crossing_of_the_wall_reachable_from_the_api_is_named(world: World) -> None:
    """The enumerated crossings, measured against the database rather than listed from memory.

    One entry per ``BYPASSRLS``-owned definer the API's own login can execute. A migration that
    grants one to ``oaf_app`` fails here until somebody writes down what it crosses the wall for —
    which is the review this list exists to force.
    """
    bypass = bypassrls_roles(world.su)
    rows = _secdef_rows(world.su)
    assert rows, "the definer sweep returned nothing, so this assertion cannot fail"
    reachable = {
        signature for signature, owner, app, auth in rows if owner in bypass and (app or auth)
    }
    assert reachable == set(CROSSINGS), (
        f"unnamed crossings: {sorted(reachable - set(CROSSINGS))}; "
        f"named but no longer reachable: {sorted(set(CROSSINGS) - reachable)}"
    )
    assert all(reason.strip() for reason in CROSSINGS.values())


def test_the_other_bypassrls_definers_are_out_of_the_apis_reach_entirely(world: World) -> None:
    """The complement, asserted rather than assumed.

    Every other definer owned by a ``BYPASSRLS`` role — the purges, the lifecycle readers, the
    event-job owners, the fleet reads — is unreachable from both logins that answer a request. The
    two sets together are every such definer in the database, so nothing falls between them.
    """
    bypass = bypassrls_roles(world.su)
    rows = _secdef_rows(world.su)
    assert rows, "the definer sweep returned nothing, so this assertion cannot fail"
    owned = {signature for signature, owner, _, _ in rows if owner in bypass}
    reachable = {
        signature for signature, owner, app, auth in rows if owner in bypass and (app or auth)
    }
    out_of_reach = owned - reachable
    assert out_of_reach, "no BYPASSRLS definer is out of reach, which cannot be right"
    assert owned == out_of_reach | set(CROSSINGS)
    for signature in sorted(out_of_reach):
        assert signature not in CROSSINGS


def test_the_definers_the_api_can_reach_are_exactly_what_the_manifest_pins(world: World) -> None:
    """Grants against pins, for every definer and not only the ``BYPASSRLS``-owned ones.

    The guard makes this comparison too, over the roles it calls application roles. Repeating it
    here, from the other direction, is deliberate: this suite's claim is that the wall holds for
    the logins that answer requests, and that claim rests on exactly this grant set. A suite whose
    premise is checked only in another suite's file is a suite that can be green while its premise
    is false.
    """
    pins = {d.signature: d for d in DEFINERS}
    rows = _secdef_rows(world.su)
    # A floor: this loop only examines what the sweep returned, so an empty sweep would leave
    # ``wrong`` empty and the assertion green over nothing at all.
    assert len(rows) > 50, f"the definer sweep returned only {len(rows)} functions"
    wrong: list[str] = []
    for signature, _owner, app, auth in rows:
        pin = pins.get(signature)
        if pin is None:
            wrong.append(f"{signature}: not in the manifest")
            continue
        for role, granted in (("oaf_app", app), ("oaf_auth", auth)):
            if granted != (role in pin.executable_by):
                wrong.append(
                    f"{signature}: {role} "
                    f"{'can' if granted else 'cannot'} execute it, pinned "
                    f"{'allowed' if role in pin.executable_by else 'not allowed'}"
                )
    assert wrong == []


# ----------------------------------------------------------- what the crossings refuse, in fact


# The payload keys ``m01_identity.read_outbox`` may hand across the wall, copied from the
# allowlist in its own migration text (A76, rulings R33 and R38) rather than read back out of it:
# a test that reads its expectation from the thing it is testing cannot disagree with it.
M1_EVENT_ID_FIELDS = frozenset(
    {"user_id", "membership_id", "invitation_id", "team_id", "api_key_id", "run_id"}
)

READERS = (
    "m01_identity.read_outbox",
    "m02_tenancy.read_outbox",
    "m03_vault.read_outbox",
    "m04_providers.read_outbox",
    "m05_tools.read_outbox",
    "m06_agents.read_outbox",
    "m13_observability.read_outbox",
    "m18_files.read_outbox",
)


def _worker(world: World) -> psycopg.Connection:
    """The event worker's login, with no credential: the one caller every A76 and A77 serves
    (oaf-api#460). A tenant's API session is refused all of them; that is
    ``tests/isolation/test_event_definers.py``."""
    return psycopg.connect(world.install.url("oaf_worker", world.database))


@pytest.mark.parametrize("arguments", ["0, 0", "0, 1001", "NULL, 10", "0, NULL"])
async def test_m1s_outbox_reader_refuses_an_argument_outside_its_bounds(
    world: World, arguments: str
) -> None:
    """The row M1's fan-out reader must refuse: a page it was never meant to be able to serve.

    One connection per argument, because the first refusal aborts the transaction and every
    later statement on it then fails with the connection's own complaint rather than the
    definer's — which would make this control pass on the wrong error.

    M1's reader is the only one that refuses; the others clamp instead
    (``LEAST(GREATEST(COALESCE(p_limit, 100), 1), 1000)``). That is a real difference between
    functions written for one purpose, and it is recorded here rather than smoothed over:
    clamping cannot be asserted meaningfully against an outbox holding two rows, so what the
    others are held to is the test below. Read as the event worker, the caller it is for: a
    tenant's session is refused before the arguments are looked at (oaf-api#460).
    """
    with _worker(world) as conn, pytest.raises(psycopg.errors.InvalidParameterValue) as refused:
        conn.execute(f"SELECT * FROM m01_identity.read_outbox({arguments})")  # noqa: S608
    assert "invalid argument" in str(refused.value), arguments


@pytest.mark.parametrize("reader", READERS)
async def test_an_outbox_reader_returns_no_payload_column_at_all(world: World, reader: str) -> None:
    """What every reader confines: ids and types leave, an event body never does (A76, R33).

    These are *meant* to see every tenant — the event fan-out is installation-wide — for the one
    login they serve, the event worker's. So the control is not "does it refuse another tenant"
    (``tests/isolation/test_event_definers.py`` holds that, for the API's sessions), it is what it
    refuses to hand over about one. Asserted on the returned columns, which is the shape of the
    promise, rather than on one payload that happens not to contain anything interesting.
    """
    with _worker(world) as conn:
        cursor = conn.execute(f"SELECT * FROM {reader}(0, 100) LIMIT 1")  # noqa: S608
        columns = {column.name for column in cursor.description or ()}
    assert columns, reader
    assert "payload" not in columns, (reader, sorted(columns))
    assert not columns & {"actor", "actor_id", "actor_kind", "before", "after"}, sorted(columns)


async def test_m6s_event_definers_are_out_of_the_apis_reach(world: World) -> None:
    """M6's A76 reads every tenant's outbox, ids and types, with no tenant filter, and its A77 finds
    any tenant's event by id (oaf-api#45). Neither is a crossing the API may reach.

    So neither tenant's API session may call A76 at all -- not even to see its own events, since
    the same call would hand it the other tenant's -- nor A77, whose answer for the other tenant's
    event, for its own and for an id that does not exist is the same refusal: no job queued under
    another tenant's event, and no oracle for which event ids exist. The event worker's login reads
    both tenants' events through A76: the control that there is something there to leak, and that
    the reader still serves the one login it is for.
    """
    planted = {
        tenant.uuid: world.su.execute(
            "SELECT id FROM m06_agents.outbox WHERE tenant_id = %s", (tenant.uuid,)
        ).fetchall()
        for tenant in (world.a, world.b)
    }
    assert all(planted.values()), "both tenants need an M6 event for this control to mean anything"
    for tenant in (world.a, world.b):
        async with scoped_transaction(world.observability.engine, tenant.session) as conn:
            with pytest.raises(DBAPIError) as refused:
                await conn.execute(text("SELECT * FROM m06_agents.read_outbox(0, 1000)"))
        assert isinstance(refused.value.orig, psycopg.errors.InsufficientPrivilege), tenant.label
        other = world.other(tenant)
        answers = []
        for event in (planted[other.uuid][0][0], planted[tenant.uuid][0][0], uuid.uuid4()):
            async with scoped_transaction(world.observability.engine, tenant.session) as conn:
                with pytest.raises(DBAPIError) as refused:
                    await conn.execute(
                        text("SELECT m06_agents.enqueue_event_job(:e, 'm13')"), {"e": event}
                    )
            answers.append((type(refused.value.orig), refused.value.orig.sqlstate))
        assert answers == [(psycopg.errors.InsufficientPrivilege, "42501")] * 3, tenant.label
    queued = world.su.execute(
        "SELECT count(*) FROM oaf.jobs WHERE event_id = ANY(%s)",
        ([r[0] for rows in planted.values() for r in rows],),
    ).fetchone()
    assert queued == (0,)
    with psycopg.connect(world.install.url("oaf_worker", world.database)) as worker:
        read = {
            r[0] for r in worker.execute("SELECT event_id FROM m06_agents.read_outbox(0, 1000)")
        }
    for tenant in (world.a, world.b):
        assert {r[0] for r in planted[tenant.uuid]} <= read, tenant.label


async def test_m1s_outbox_reader_hands_over_ids_without_the_event_body(world: World) -> None:
    """The one reader that does return part of a payload, held to the allowlist it declares.

    M1's ``ids`` column is ``jsonb`` built from an allowlist of id fields, so unlike the others
    it carries payload-derived data across the wall. The seeded events put a ``marker`` key in
    their payload, which is not on that allowlist; a reader that returned the body would hand
    whoever reads it another tenant's event contents.
    """
    with _worker(world) as conn:
        rows = conn.execute("SELECT tenant_id, type, ids FROM m01_identity.read_outbox(0, 100)")
        found = rows.fetchall()
    assert found, "no events to read, so this test asserts nothing"
    assert {str(r[0]) for r in found} >= {str(world.a.uuid), str(world.b.uuid)}, (
        "the fan-out reader is installation-wide by design; with only one tenant's rows in it "
        "this test would pass without reading across anything"
    )
    # The declared allowlist, asserted as an allowlist rather than as "these two strings are
    # absent": a reader that returned the whole payload with the planted key renamed would pass a
    # denylist, and the promise A76 makes is about which keys may leave, not which may not.
    keys = {key for row in found for key in (row[2] or {})}
    assert keys <= M1_EVENT_ID_FIELDS, sorted(keys - M1_EVENT_ID_FIELDS)


# Every written ``enqueue_event_job``, with the column each module's outbox names its event by.
# Parametrized rather than asserted on M1 alone: these are separate function bodies, and a change
# to M3's that took its tenant from anywhere but the event row would leave an M1-only control
# green. Since oaf-api#460 each is the event worker's alone, so the caller here is that login, with
# no credential; the API's refusal is ``tests/isolation/test_event_definers.py``.
EVENT_JOB_DEFINERS = {
    "m01_identity": "event_id",
    "m02_tenancy": "id",
    "m03_vault": "id",
    "m04_providers": "id",
    "m05_tools": "id",
    "m06_agents": "id",
    "m13_observability": "id",
}


@pytest.mark.parametrize("module", sorted(EVENT_JOB_DEFINERS))
@pytest.mark.parametrize("owner", ["a", "b"])
async def test_an_event_job_takes_its_tenant_from_the_event(
    world: World, module: str, owner: str
) -> None:
    """Each ``enqueue_event_job``'s tenant is its event row's (ADR 0014's event fan-out row).

    The worker holds no credential and names no tenant, so the only tenant the job can have is
    the one the definer reads from the event: each tenant's event, in turn, must land in that
    tenant and never in the other.
    """
    them: Tenant = getattr(world, owner)
    column = EVENT_JOB_DEFINERS[module]
    row = world.su.execute(
        f"SELECT {column} FROM {module}.outbox WHERE tenant_id = %s LIMIT 1",  # noqa: S608
        (them.uuid,),
    ).fetchone()
    assert row is not None, f"{them.label} has no {module} event to name"

    with _worker(world) as conn:
        job = conn.execute(
            f"SELECT {module}.enqueue_event_job(%s, 'm13')",  # noqa: S608
            (row[0],),
        ).fetchone()
    assert job is not None

    landed = world.su.execute("SELECT tenant_id FROM oaf.jobs WHERE id = %s", (job[0],)).fetchone()
    assert landed is not None
    assert landed[0] == them.uuid, f"{module}: {them.label}'s event queued in another tenant"
    assert landed[0] != world.other(them).uuid


@pytest.mark.parametrize("module", sorted(EVENT_JOB_DEFINERS))
async def test_an_event_job_cannot_be_queued_for_an_event_that_does_not_exist(
    world: World, module: str
) -> None:
    """The control for the test above: the definer reads a real row, it does not trust the id.

    Without this, a definer that ignored its argument would still pass — it would simply create a
    job for nothing.

    Until oaf-api#186 this path was the only one of the two that worked for M3 and M13: it raises
    ``no such event`` *before* reaching ``oaf.enqueue_event_job_row``, so the missing schema
    ``USAGE`` never came into it.
    """
    with _worker(world) as conn, pytest.raises(psycopg.errors.NoDataFound) as refused:
        conn.execute(
            f"SELECT {module}.enqueue_event_job(%s, 'm13')",  # noqa: S608
            (uuid.uuid4(),),
        )
    assert "no such event" in str(refused.value)


# -------------------------------------------------------------------- the ADR 0014 phase 1 gate

# The phase 1 pins whose migration has not run. Each belongs to a task that has not merged; the
# gate below is met when this is empty. Listed rather than counted so that a *new* pin going
# pending — a migration withdrawn, a definer pinned before its task lands — fails here and names
# itself, instead of hiding inside a number that happened not to change.
PENDING_AT_PHASE_1 = frozenset(
    {
        # M17's nine (A32-A35, A51-A55) left this list when Task 25 shipped
        # m17_setup/0001_setup (oaf-api#18), which is the whole of that module's phase 1 schema,
        # as M2's four support grants left it with oaf-api#239. **And A94
        # oaf.rotate_api_key() leaves it here** (oaf-api#16): this branch creates it, so a pin
        # whose migration had not run now has one that has. Only oaf-runner's two remain, and
        # those wait on another repository's chain rather than on a ticket here.
        # A143 and A144, pinned by oaf-api#191 against oaf-runner's own 0002: pending here until
        # that repository's chain has run, which is oaf-runner#18.
        "m10_runner.replace_egress_allowlist(jsonb)",
        "m10_runner.egress_allowlist_entries()",
        # A12, A20, A21 and A74, pinned against oaf-orchestrator's own 0002 (A12 and A74 at 0003b
        # since oaf-orchestrator#1): pending here for the same reason, this database never runs
        # that repository's chain.
        "oaf.claim_run()",
        "oaf.claim_is_current(uuid,bigint)",
        "oaf.claim_expired_runs()",
        "oaf.renew_run_lease(uuid,bigint)",
        # A85, the module's purge and A30, pinned at phase 1 against its 0003c
        # (oaf-orchestrator#1 part 3): pending here for the same reason.
        "m09_orchestrator.on_tenant_lifecycle(uuid)",
        "m09_orchestrator.purge_tenant_rows(uuid)",
        "oaf.queue_depth()",
        # A15, pinned at phase 1 against its 0003d (oaf-orchestrator#3): the same reason.
        "oaf.enqueue_due_waits()",
        # Pinned at phase 1 against its 0004e (OpenAgenticFramework#35): the same reason.
        "oaf.generations_in_use()",
    }
)


def test_the_guard_reports_nothing_on_the_database_this_suite_measures(
    owner_conn: Connection,
) -> None:
    """The gate's first half, on this suite's own database and not on another suite's.

    Every assertion in this suite is about a wall the guard is the inventory of. If the guard has
    a finding here, the isolation result describes a database nobody reviewed.
    """
    findings = check(owner_conn, MANIFEST, phase=CURRENT_PHASE)
    owner_conn.rollback()
    assert findings == []


def test_the_pending_phase_1_pins_are_the_ones_this_task_knows_about(
    owner_conn: Connection,
) -> None:
    """Which phase 1 pins are still waiting, by name."""
    pending = set(pending_pins(owner_conn, MANIFEST, phase=1))
    owner_conn.rollback()
    assert pending == set(PENDING_AT_PHASE_1), (
        f"newly pending: {sorted(pending - PENDING_AT_PHASE_1)}; "
        f"now migrated, remove from the list: {sorted(PENDING_AT_PHASE_1 - pending)}"
    )


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason=(
        "the ADR 0014 phase 1 gate is met when every phase 1 pin has been migrated; 3 are still "
        "waiting on the tasks named in PENDING_AT_PHASE_1. Strict, so the day the last one lands "
        "this passes unexpectedly, the suite fails, and the gate is turned into a plain assertion "
        "rather than being forgotten in a marker. ``raises`` is narrowed so that an "
        "unrelated failure in this test — an import error, a guard that cannot run — is reported "
        "rather than counted as the expected failure."
    ),
)
def test_the_phase_1_gate_is_met_when_every_phase_1_pin_is_migrated(
    owner_conn: Connection,
) -> None:
    pending = pending_pins(owner_conn, MANIFEST, phase=1)
    owner_conn.rollback()
    assert pending == []
