# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""An alert's workflow delivery job, between two tenants (oaf-api#64; glue#372, P4S-40).

``oaf.enqueue_alert_job``, ``oaf.dequeue_alert_job`` and ``oaf.finish_alert_job`` are definers
owned by the minting role, and the dequeue mints a ``job`` credential bound to one tenant's rule
and workflow. What this file holds them to:

* only the event worker's login executes them; the API login, ``PUBLIC`` and a role ``SET`` by
  another login are refused;
* another tenant's job credential queues no job from this tenant's alert, and an alert job's
  credential reads none of the other tenant's alerts, rules or jobs;
* another tenant's bound credential finishes none of this tenant's jobs;
* the bound credential reaches ``workflow.run`` on its own rule's workflow only, never on the other
  tenant's;
* the generic ``oaf.dequeue_job()`` never hands an alert job out.

Each refusal has its control (the same call for the tenant's own row) in the same test.
"""

import hashlib
from typing import Any

import pytest
from oaf_kernel.context import Actor, TenantContext
from oaf_kernel.contracts.m01_identity import Target, TargetRef
from oaf_kernel.contracts.m08_workflows import ACTIONS as M08_ACTIONS
from oaf_kernel.db import no_tenant_transaction, scoped_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid, new_id
from oaf_kernel.testing.m13_observability import DbRefused
from pydantic import SecretStr
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from tests.isolation.conftest import Tenant, World

DEFINERS = (
    "oaf.enqueue_alert_job(uuid)",
    "oaf.dequeue_alert_job()",
    "oaf.finish_alert_job(uuid, boolean)",
)


class _Refused(Exception):
    """The worker's login was refused (a missing privilege or the definer's own check)."""


async def _as_worker(
    world: World,
    statement: str,
    params: dict[str, Any] | None = None,
    ctx: TenantContext | None = None,
) -> list[tuple[Any, ...]]:
    """One statement over the event worker's own login (``session_user`` is ``oaf_worker``), under
    ``ctx``'s credential when given, committed."""
    engine = world.observability.worker_engine
    try:
        if ctx is None:
            async with no_tenant_transaction(engine) as conn:
                return [tuple(r) for r in (await conn.execute(text(statement), params or {})).all()]
        async with scoped_transaction(engine, ctx) as conn:
            return [tuple(r) for r in (await conn.execute(text(statement), params or {})).all()]
    except DBAPIError as exc:
        raise _Refused(str(exc.orig)) from None


async def _alert_of(world: World, tenant: Tenant, digit: str) -> tuple[Any, str]:
    """A pending alert of ``tenant``'s workflow rule (its job queued), and the rule's workflow."""
    obs = world.observability
    workflow = "wf_" + digit * 32
    obs.published_workflows[workflow] = 1
    await obs.create_alert_rule(tenant.session, "workflow_failed", "workflow", [workflow])
    await obs.raise_alert(tenant.label, "workflow_failed", "workflow", "wf_" + "e" * 32)
    row = world.su.execute(
        "SELECT a.id FROM m13_observability.alerts a JOIN m13_observability.alert_rules r "
        "ON r.id = a.rule_id WHERE a.tenant_id = %s AND r.target = ARRAY[%s]",
        (tenant.uuid, workflow),
    ).fetchone()
    assert row is not None
    return row[0], workflow


async def _take(world: World) -> tuple[Any, TenantContext]:
    """One due alert job and its bound credential, as the worker's delivery takes it."""
    [row] = await _as_worker(
        world,
        "SELECT job_id, job_tenant_id, alert_id, workflow_id, attempts, credential "
        "FROM oaf.dequeue_alert_job()",
    )
    ctx = TenantContext(
        tenant_id=from_uuid(row[1], "ten"),
        actor=Actor(kind="job", id=from_uuid(row[0], "job")),
        credential="job",
        credential_hash=SecretStr(hashlib.sha256(row[5].encode()).hexdigest()),
        source="system",
        request_id=new_id("req"),
    )
    return row, ctx


def _jobs_of(world: World, tenant: Tenant) -> list[tuple[Any, ...]]:
    return world.su.execute(
        "SELECT id, state FROM oaf.jobs WHERE kind = 'alert_workflow' AND tenant_id = %s",
        (tenant.uuid,),
    ).fetchall()


def test_only_the_worker_login_executes_the_alert_job_definers(world: World) -> None:
    for signature in DEFINERS:
        row = world.su.execute(
            "SELECT has_function_privilege('oaf_app', %s, 'EXECUTE'), "
            "has_function_privilege('oaf_admission', %s, 'EXECUTE'), "
            "has_function_privilege('oaf_worker', %s, 'EXECUTE'), "
            "EXISTS (SELECT 1 FROM pg_proc p, aclexplode(p.proacl) x "
            "WHERE p.oid = %s::regprocedure AND x.grantee = 0)",
            (signature,) * 4,
        ).fetchone()
        assert row == (False, False, True, False), signature


async def test_another_login_or_a_role_set_by_one_is_refused(world: World) -> None:
    """The API login is refused by the grant, and a role ``SET`` to the worker by another login
    by the definer's own ``session_user`` check; the control is the worker's login itself."""
    alert, _ = await _alert_of(world, world.a, "a")
    for call in (
        f"SELECT oaf.enqueue_alert_job('{alert}')",
        "SELECT * FROM oaf.dequeue_alert_job()",
    ):
        with pytest.raises(DbRefused):
            await world.observability.db("oaf_app", call, ctx=world.a.session)
        world.su.execute("SET ROLE oaf_worker")
        try:
            with pytest.raises(Exception, match="only the event worker"):
                world.su.execute(call)
        finally:
            world.su.rollback()
            world.su.execute("RESET ROLE")
    assert len(_jobs_of(world, world.a)) == 1
    taken, _ = await _take(world)
    assert taken[2] == alert


async def test_another_tenants_job_queues_nothing_from_this_tenants_alert(world: World) -> None:
    obs = world.observability
    theirs, _ = await _alert_of(world, world.a, "a")
    world.su.execute("DELETE FROM oaf.jobs WHERE kind = 'alert_workflow'")
    other = await obs.context(world.b.label, "job")
    with pytest.raises(_Refused, match="not a pending alert of a workflow rule"):
        await _as_worker(world, "SELECT oaf.enqueue_alert_job(:a)", {"a": theirs}, ctx=other)
    assert _jobs_of(world, world.a) == [] and _jobs_of(world, world.b) == []
    # Control: the alert's own tenant queues it.
    mine = await obs.context(world.a.label, "job")
    await _as_worker(world, "SELECT oaf.enqueue_alert_job(:a)", {"a": theirs}, ctx=mine)
    assert len(_jobs_of(world, world.a)) == 1


async def test_an_alert_jobs_credential_reads_nothing_of_the_other_tenant(world: World) -> None:
    await _alert_of(world, world.a, "a")
    await _alert_of(world, world.b, "b")
    row, ctx = await _take(world)
    me, them = (world.a, world.b) if row[1] == world.a.uuid else (world.b, world.a)
    for table in ("m13_observability.alerts", "m13_observability.alert_rules"):
        found = await _as_worker(world, f"SELECT tenant_id FROM {table}", ctx=ctx)
        assert {r[0] for r in found} == {me.uuid}, table
    # The job queue is no table of the worker's at all: only the definers touch it.
    with pytest.raises(_Refused, match="permission denied"):
        await _as_worker(world, "SELECT tenant_id FROM oaf.jobs", ctx=ctx)


async def test_another_tenants_bound_credential_finishes_none_of_this_tenants_jobs(
    world: World,
) -> None:
    await _alert_of(world, world.a, "a")
    await _alert_of(world, world.b, "b")
    first, first_ctx = await _take(world)
    second, second_ctx = await _take(world)
    assert first[1] != second[1]
    with pytest.raises(_Refused, match="not a job this credential holds"):
        await _as_worker(
            world, "SELECT oaf.finish_alert_job(:j, true)", {"j": first[0]}, ctx=second_ctx
        )
    states = world.su.execute("SELECT state FROM oaf.jobs WHERE id = %s", (first[0],)).fetchone()
    assert states == ("taken",)
    # Control: each finishes its own.
    for row, ctx in ((first, first_ctx), (second, second_ctx)):
        [(outcome,)] = await _as_worker(
            world, "SELECT oaf.finish_alert_job(:j, true)", {"j": row[0]}, ctx=ctx
        )
        assert outcome == "done"


async def test_the_bound_credential_runs_no_workflow_of_the_other_tenant(world: World) -> None:
    obs = world.observability
    obs.m01.registry.declare(tuple(s for s in M08_ACTIONS if s.name == "workflow.run"))
    _, wf_a = await _alert_of(world, world.a, "a")
    _, wf_b = await _alert_of(world, world.b, "b")
    row, ctx = await _take(world)
    mine, theirs = (wf_a, wf_b) if row[1] == world.a.uuid else (wf_b, wf_a)

    async def runs(workflow: str) -> bool:
        target = Target(ref=TargetRef(kind="workflow", id=workflow))
        try:
            await obs.authorizer.authorize(ctx, "workflow.run", target)
        except ApiError as refused:
            assert refused.code == "auth.forbidden", refused.code
            return False
        return True

    assert await runs(mine)
    assert not await runs(theirs)


async def test_the_generic_dequeue_never_hands_out_an_alert_job(world: World) -> None:
    await _alert_of(world, world.a, "a")
    world.su.execute(
        "UPDATE oaf.jobs SET state = 'done' WHERE kind <> 'alert_workflow' AND state = 'queued'"
    )
    taken = await _as_worker(world, "SELECT job_id FROM oaf.dequeue_job()")
    assert taken == []
    assert [s for _, s in _jobs_of(world, world.a)] == ["queued"]
