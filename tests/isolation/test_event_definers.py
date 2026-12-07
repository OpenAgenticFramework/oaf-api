# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The event definers, out of a tenant session's reach (oaf-api#460).

Each emitting module's ``read_outbox`` (A76) and ``enqueue_event_job`` (A77) is a definer owned by
a role that bypasses the tenant wall, and neither filters by tenant: A76 hands over every tenant's
event ids and types, and A77 finds any tenant's event by id, queues a job in that event's tenant,
and says by refusing or not whether the event exists. Their caller is the event worker, which
reads across tenants by design (R33, R38). Granted to the API login as well, they let a tenant's
session read other tenants' events and queue work from them.

So the rule this file holds the database to: **no event definer is executable by ``oaf_app``.**
The one API-process caller that needs an A76 -- the admission cache, polling M1's and M2's -- has a
login of its own, ``oaf_admission``, which executes those two and nothing else.

The definers are found by querying ``pg_proc``, never from a list: by name, and by owner (every
``<schema>_outbox_reader``, ``<schema>_event_jobs`` and ``*_run_events_reader``), so a definer of
either kind that a later module adds is examined the day it arrives. Each one the API login can
execute is a finding, and is also called as each tenant, so the finding says what it answered.
"""

import uuid

import psycopg
import pytest
from oaf_kernel.db import no_tenant_transaction, scoped_transaction
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from tests.isolation.conftest import Tenant, World

EVENT_DEFINER_NAMES = ("read_outbox", "enqueue_event_job")

# Every event definer in the database, by name or by its owner's kind. ``regprocedure`` prints a
# schema-qualified name only for a schema off the search path, so the path is narrowed for the
# read (the sweep in ``test_negative_controls`` measured why).
_SWEEP = """
SELECT p.oid::regprocedure::text, n.nspname, p.proname, pg_get_userbyid(p.proowner),
       has_function_privilege('oaf_app', p.oid, 'EXECUTE'),
       has_function_privilege('oaf_worker', p.oid, 'EXECUTE')
  FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
 WHERE p.prosecdef
   AND n.nspname NOT IN ('pg_catalog', 'information_schema')
   AND (p.proname = ANY(%s)
        OR pg_get_userbyid(p.proowner) LIKE '%%\\_outbox\\_reader'
        OR pg_get_userbyid(p.proowner) LIKE '%%\\_event\\_jobs'
        OR pg_get_userbyid(p.proowner) LIKE '%%\\_run\\_events\\_reader')
 ORDER BY 1
"""


def _event_definers(world: World) -> list[tuple[str, str, str, str, bool, bool]]:
    before = world.su.execute("SHOW search_path").fetchone()
    assert before is not None
    world.su.execute("SET search_path = pg_catalog")
    try:
        return [
            (str(r[0]), str(r[1]), str(r[2]), str(r[3]), bool(r[4]), bool(r[5]))
            for r in world.su.execute(_SWEEP, (list(EVENT_DEFINER_NAMES),)).fetchall()
        ]
    finally:
        world.su.execute(f"SET search_path = {before[0]}")


def _event_column(world: World, module: str) -> str:
    """The column a module's outbox names its event by: M1's ``event_id``, the others' ``id``."""
    row = world.su.execute(
        "SELECT count(*) FROM information_schema.columns "
        "WHERE table_schema = %s AND table_name = 'outbox' AND column_name = 'event_id'",
        (module,),
    ).fetchone()
    assert row is not None
    return "event_id" if row[0] else "id"


def _events_of(world: World, module: str, tenant: Tenant) -> set[uuid.UUID]:
    column = _event_column(world, module)
    return {
        r[0]
        for r in world.su.execute(
            f"SELECT {column} FROM {module}.outbox WHERE tenant_id = %s",  # noqa: S608
            (tenant.uuid,),
        ).fetchall()
    }


def _call(signature: str, name: str) -> str:
    """A call of the definer with arguments it accepts: a cursor and a page, or an event id."""
    if name == "read_outbox" or signature.endswith("(bigint,integer)"):
        return f"SELECT * FROM {signature.split('(')[0]}(0, 1000)"
    if signature.endswith("(uuid,text)"):
        return f"SELECT {signature.split('(')[0]}('{uuid.uuid4()}'::uuid, 'm13')"
    if signature.endswith("(uuid)"):
        return f"SELECT * FROM {signature.split('(')[0]}('{uuid.uuid4()}'::uuid)"
    raise AssertionError(f"{signature}: no call shape for this signature; add one")


async def _refuses_every_tenant(world: World, signature: str, name: str) -> list[str]:
    """What each tenant's API session got from the definer that was not a refusal."""
    out: list[str] = []
    for tenant in (world.a, world.b):
        try:
            async with scoped_transaction(world.observability.engine, tenant.session) as conn:
                await conn.execute(text(_call(signature, name)))
        except DBAPIError as error:
            if not isinstance(error.orig, psycopg.errors.InsufficientPrivilege):
                out.append(f"{signature}: {tenant.label}'s session got {error.orig!r}")
            continue
        out.append(f"{signature}: {tenant.label}'s session was answered, not refused")
    return out


async def _api_reach_findings(world: World) -> list[str]:
    """Every event definer ``oaf_app`` can execute, with what each tenant's session got from it."""
    findings: list[str] = []
    for signature, _schema, name, _owner, app, _worker in _event_definers(world):
        if app:
            findings.append(f"{signature}: executable by oaf_app")
            findings += await _refuses_every_tenant(world, signature, name)
    return findings


async def test_no_event_definer_is_executable_by_the_api_login(world: World) -> None:
    """The rule, over every event definer the database holds (oaf-api#460).

    The floor is what this tree ships: nine modules' A76 and eight A77s. Without it an empty sweep
    would pass over nothing at all.
    """
    found = _event_definers(world)
    readers = {schema for _, schema, name, *_ in found if name == "read_outbox"}
    enqueuers = {schema for _, schema, name, *_ in found if name == "enqueue_event_job"}
    assert len(readers) >= 9, sorted(readers)
    assert len(enqueuers) >= 8, sorted(enqueuers)
    assert await _api_reach_findings(world) == []


async def test_the_admission_login_executes_m1s_and_m2s_reader_and_nothing_else(
    world: World,
) -> None:
    """``oaf_admission``'s whole reach, read from the catalogue: two definers, no table.

    Every function in the database it may execute, not only the event definers, so a grant of
    anything else to it is caught here; and no privilege on any table or column.
    """
    before = world.su.execute("SHOW search_path").fetchone()
    assert before is not None
    world.su.execute("SET search_path = pg_catalog")
    try:
        executable = {
            str(r[0])
            for r in world.su.execute(
                "SELECT p.oid::regprocedure::text FROM pg_proc p "
                "JOIN pg_namespace n ON n.oid = p.pronamespace "
                "WHERE n.nspname NOT IN ('pg_catalog', 'information_schema') "
                "AND has_function_privilege('oaf_admission', p.oid, 'EXECUTE') "
                "AND NOT has_function_privilege('public', p.oid, 'EXECUTE')"
            ).fetchall()
        }
    finally:
        world.su.execute(f"SET search_path = {before[0]}")
    assert executable == {
        "m01_identity.read_outbox(bigint,integer)",
        "m02_tenancy.read_outbox(bigint,integer)",
    }
    tables = world.su.execute(
        "SELECT table_schema, table_name, privilege_type FROM information_schema.role_table_grants "
        "WHERE grantee = 'oaf_admission' UNION ALL "
        "SELECT table_schema, table_name, privilege_type FROM information_schema.column_privileges "
        "WHERE grantee = 'oaf_admission'"
    ).fetchall()
    assert tables == []


async def test_the_rule_sees_a_grant_planted_back(world: World) -> None:
    """The control: put ``oaf_app``'s grant back on one A76 and one A77 and the rule reports both.

    Planted as each definer's owner (the grantor the migrations revoked as), on the database this
    test alone uses.
    """
    assert await _api_reach_findings(world) == []
    for signature, owner in (
        ("m01_identity.read_outbox(bigint, integer)", "m01_identity_outbox_reader"),
        ("m04_providers.enqueue_event_job(uuid, text)", "m04_providers_event_jobs"),
    ):
        world.su.execute(f"SET ROLE {owner}")
        try:
            world.su.execute(f"GRANT EXECUTE ON FUNCTION {signature} TO oaf_app")
        finally:
            world.su.execute("RESET ROLE")
    findings = await _api_reach_findings(world)
    assert "m01_identity.read_outbox(bigint,integer): executable by oaf_app" in findings, findings
    assert any(f.startswith("m01_identity.read_outbox(") and "answered" in f for f in findings)
    assert "m04_providers.enqueue_event_job(uuid,text): executable by oaf_app" in findings


# One per module that reads its outbox through A76 in this tree, each checked with both tenants.
# Listed so each module is its own test; ``test_the_module_list_is_every_reader_in_the_database``
# holds it to the database, so a module that adds a reader fails there until it is named here.
MODULES = (
    "m01_identity",
    "m02_tenancy",
    "m03_vault",
    "m04_providers",
    "m05_tools",
    "m06_agents",
    "m15_assistant",
    "m08_workflows",
    "m13_observability",
    "m18_files",
)


async def test_the_module_list_is_every_reader_in_the_database(world: World) -> None:
    readers = {schema for _, schema, name, *_ in _event_definers(world) if name == "read_outbox"}
    assert readers == set(MODULES)


@pytest.mark.parametrize("module", MODULES)
async def test_a_tenant_session_reaches_no_event_of_either_tenant(
    world: World, module: str
) -> None:
    """Two tenants, one module: neither tenant's API session reads an event or queues a job.

    Each session is refused A76 outright, its own events included, since the same call would hand
    it the other tenant's. A77, where the module has one, is refused alike for the other tenant's
    event, for its own, and for an event that does not exist: one answer, so it says nothing about
    whether an id is real. The event worker reads both tenants' events through the same A76: the
    control that there is something to leak, and that the reader still serves its login.
    """
    planted = {tenant.label: _events_of(world, module, tenant) for tenant in (world.a, world.b)}
    assert all(planted.values()), f"both tenants need a {module} event: {planted}"
    has_a77 = any(
        schema == module and name == "enqueue_event_job"
        for _, schema, name, *_ in _event_definers(world)
    )
    for me in (world.a, world.b):
        async with scoped_transaction(world.observability.engine, me.session) as conn:
            with pytest.raises(DBAPIError) as refused:
                await conn.execute(text(f"SELECT * FROM {module}.read_outbox(0, 1000)"))  # noqa: S608
        assert isinstance(refused.value.orig, psycopg.errors.InsufficientPrivilege), me.label
        if not has_a77:
            continue
        other = next(iter(planted[world.other(me).label]))
        own = next(iter(planted[me.label]))
        for event in (other, own, uuid.uuid4()):
            async with scoped_transaction(world.observability.engine, me.session) as conn:
                with pytest.raises(DBAPIError) as refused:
                    await conn.execute(
                        text(f"SELECT {module}.enqueue_event_job(:e, 'm13')"),  # noqa: S608
                        {"e": event},
                    )
            assert isinstance(refused.value.orig, psycopg.errors.InsufficientPrivilege), (
                me.label,
                event,
            )
    with psycopg.connect(world.install.url("oaf_worker", world.database)) as worker:
        read = {
            r[0]
            for r in worker.execute(f"SELECT event_id FROM {module}.read_outbox(0, 1000)")  # noqa: S608
        }
    for label, events in planted.items():
        assert events <= read, (module, label)


@pytest.mark.parametrize("module", MODULES)
async def test_with_no_credential_only_the_admission_login_reads_and_only_m1_and_m2(
    world: World, module: str
) -> None:
    """The admission cache's path, per module, with no credential at all.

    ``oaf_app`` with no credential is refused every A76 (its claim-less session is no different
    from a tenant session that cleared its settings). ``oaf_admission`` reads M1's and M2's, both
    tenants' events, which is what the cache needs, and is refused every other A76.
    """
    keeps = any(
        schema == module and name == "read_outbox" and app
        for _, schema, name, _o, app, _w in _event_definers(world)
    )
    assert not keeps, f"{module}: oaf_app executes its read_outbox"
    async with no_tenant_transaction(world.observability.engine) as conn:
        with pytest.raises(DBAPIError) as refused:
            await conn.execute(text(f"SELECT * FROM {module}.read_outbox(0, 1000)"))  # noqa: S608
    assert isinstance(refused.value.orig, psycopg.errors.InsufficientPrivilege)
    with psycopg.connect(world.install.url("oaf_admission", world.database)) as cache:
        if module not in {"m01_identity", "m02_tenancy"}:
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                cache.execute(f"SELECT * FROM {module}.read_outbox(0, 1000)")  # noqa: S608
            return
        read = {
            r[0]
            for r in cache.execute(f"SELECT event_id FROM {module}.read_outbox(0, 1000)")  # noqa: S608
        }
    for tenant in (world.a, world.b):
        assert _events_of(world, module, tenant) <= read, (module, tenant.label)


async def test_the_admission_login_queues_no_job(world: World) -> None:
    """``oaf_admission`` reads two outboxes and queues nothing: every A77 refuses it."""
    enqueuers = [
        signature
        for signature, _s, name, *_ in _event_definers(world)
        if name == "enqueue_event_job"
    ]
    assert enqueuers
    for signature in enqueuers:
        with psycopg.connect(world.install.url("oaf_admission", world.database)) as cache:
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                cache.execute(_call(signature, "enqueue_event_job"))


@pytest.mark.parametrize("module", ["m01_identity", "m02_tenancy"])
async def test_a_tenant_session_that_clears_its_settings_is_still_refused(
    world: World, module: str
) -> None:
    """The case a check on the session's settings could not hold (oaf-api#460 review).

    ``oaf_app`` can call ``set_config``, so a tenant's session can clear ``app.credential_hash``
    and ``app.tenant_id`` and look like the claim-less cache. Refused all the same: the boundary is
    the grant, which the API login does not hold, not anything the session says about itself.
    Planted on a raw ``oaf_app`` connection with tenant A's live session credential.
    """
    with psycopg.connect(world.install.url("oaf_app", world.database)) as app:
        app.execute(
            "SELECT set_config('app.credential_hash', %s, true), "
            "set_config('app.tenant_id', %s, true)",
            (world.a.session.credential_hash.get_secret_value(), str(world.a.uuid)),
        )
        tenant = app.execute("SELECT oaf.current_tenant()").fetchone()
        assert tenant is not None and tenant[0] == world.a.uuid, "the session is not tenant A's"
        app.execute(
            "SELECT set_config('app.credential_hash', '', true), "
            "set_config('app.tenant_id', '', true)"
        )
        with pytest.raises(psycopg.errors.InsufficientPrivilege) as refused:
            app.execute(f"SELECT * FROM {module}.read_outbox(0, 1000)")  # noqa: S608
    assert "permission denied" in str(refused.value)
