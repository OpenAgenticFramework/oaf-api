# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The fixes of oaf-api#490's review round 1, each measured on the real database.

1. Draft saves parse expressions with the kernel library (``expression_invalid`` warnings).
2. Lock decisions read the clock after the row waits (M6's oaf-api#479 fix, ported).
3. A takeover's audit is written in the lock change's transaction, naming the holder read under
   the row lock.
4. ``getWorkflow``'s ETag covers the lock, so a poller sees it change hands.
5. Deleting a workflow releases the references its versions hold (ruling reversing round 1's
   item 5: a deleted workflow's versions cannot be started, so they pin nothing).
"""

import asyncio
from collections.abc import AsyncIterator
from datetime import timedelta
from typing import Any

import httpx2 as httpx
import pytest
from fastapi import FastAPI
from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import TenantContext, current_context
from oaf_kernel.editlock import LOCK_LEASE
from oaf_kernel.errors import ApiError, install_error_handler
from oaf_kernel.testing.m08_workflows import graph, node

from oaf_api.m08_workflows.routes import workflows_router
from oaf_api.m08_workflows.service import PostgresWorkflows
from tests.dbsupport import Install, admin
from tests.m08.harness import RealWorkflowsHarness


@pytest.fixture
async def harness(install: Install, fresh_db: str) -> AsyncIterator[RealWorkflowsHarness]:
    h = RealWorkflowsHarness(install, fresh_db)
    await h.start()
    try:
        yield h
    finally:
        await h.close()


async def _code(awaitable: Any) -> str | None:
    try:
        await awaitable
    except ApiError as exc:
        return exc.code
    return None


async def _lock_waiters(harness: RealWorkflowsHarness, at_least: int) -> bool:
    """Whether ``at_least`` sessions of this database wait on a row lock (bounded: 5 s)."""
    for _ in range(100):
        row = harness.su.execute(
            "SELECT count(*) FROM pg_stat_activity "
            "WHERE datname = current_database() AND wait_event_type = 'Lock'"
        ).fetchone()
        if row is not None and row[0] >= at_least:
            return True
        await asyncio.sleep(0.05)
    return False


# --- 1. expressions on a draft save ----------------------------------------------------------


async def test_a_broken_expression_is_a_warning_on_the_save(harness: RealWorkflowsHarness) -> None:
    """The service as ``app.py`` builds it (``library=default_library()``): a draft whose filter
    expression does not parse is kept, with an ``expression_invalid`` problem naming the node."""
    assert harness.service.library is not None
    ana = await harness.context("t1", "session", "builder")
    g = graph(
        ["trigger.webhook:hook", node("data.filter:keep", keep="item.vip ==")], [("hook", "keep")]
    )
    created = await harness.service.create_workflow(ana, "wf", graph=g)
    found = [(p.reason, p.code, p.node_id) for p in created.problems]
    assert found == [("expression_invalid", "expression.syntax", "keep")]
    fixed = graph(
        ["trigger.webhook:hook", node("data.filter:keep", keep="item.vip == true")],
        [("hook", "keep")],
    )
    from oaf_api.m08_workflows.types import WorkflowDraftChange

    saved = await harness.service.update_workflow_draft(
        ana, created.id, created.revision, WorkflowDraftChange(graph=fixed)
    )
    assert saved.problems == []


# --- 2. the clock after the wait -------------------------------------------------------------


async def test_a_renewal_that_waited_past_its_lease_is_refused(
    harness: RealWorkflowsHarness,
) -> None:
    ana = await harness.context("t1", "session", "builder")
    wf = await harness.service.create_workflow(ana, "wf")
    await harness.advance(LOCK_LEASE - timedelta(seconds=1))
    blocker = admin(harness.database)
    try:
        blocker.execute("BEGIN")
        blocker.execute(
            "SELECT 1 FROM m08_workflows.edit_locks WHERE workflow_id = %s FOR UPDATE",
            (harness.row_id(wf.id),),
        )
        renew = asyncio.create_task(_code(harness.service.renew_lock(ana, wf.id)))
        waited = await _lock_waiters(harness, 1)
        await harness.advance(timedelta(seconds=1))  # the lease ends while the renewal waits
        blocker.execute("COMMIT")
    finally:
        blocker.close()
    assert await asyncio.wait_for(renew, 10) == "workflow.lock_not_held"
    assert waited, "the renewal did not wait for the lock row"


async def test_a_first_acquire_that_waited_on_a_rolled_back_insert_reads_the_clock_after(
    harness: RealWorkflowsHarness,
) -> None:
    ana = await harness.context("t1", "session", "builder")
    bo = await harness.context("t1", "session", "admin")
    wf = await harness.service.create_workflow(ana, "wf")
    row = harness.row_id(wf.id)
    harness.su.execute("DELETE FROM m08_workflows.edit_locks WHERE workflow_id = %s", (row,))
    blocker = admin(harness.database)
    try:
        blocker.execute("BEGIN")
        blocker.execute(
            "INSERT INTO m08_workflows.edit_locks (tenant_id, workflow_id, holder_user_id) "
            "SELECT tenant_id, id, 'usr_other' FROM m08_workflows.workflows WHERE id = %s",
            (row,),
        )
        acquire = asyncio.create_task(harness.service.acquire_lock(bo, wf.id))
        waited = await _lock_waiters(harness, 1)
        await harness.advance(timedelta(seconds=90))  # time passes while it waits
        after_wait = harness.now()
        blocker.execute("ROLLBACK")
    finally:
        blocker.close()
    lock = await asyncio.wait_for(acquire, 10)
    assert waited, "the acquire did not wait on the other insert"
    assert lock.holder == bo.actor.id
    assert lock.renewed_at >= after_wait, (lock.renewed_at, after_wait)


# --- 3. the takeover's audit -----------------------------------------------------------------


async def test_a_takeover_audits_the_holder_it_replaced_read_under_the_row_lock(
    harness: RealWorkflowsHarness,
) -> None:
    ana = await harness.context("t1", "session", "builder")
    bo = await harness.context("t1", "session", "builder")
    boss = await harness.context("t1", "session", "admin")
    wf = await harness.service.create_workflow(ana, "wf")
    blocker = admin(harness.database)
    try:
        blocker.execute("BEGIN")
        blocker.execute(
            "SELECT 1 FROM m08_workflows.edit_locks WHERE workflow_id = %s FOR UPDATE",
            (harness.row_id(wf.id),),
        )
        takeover = asyncio.create_task(harness.service.take_over_lock(boss, wf.id))
        waited = await _lock_waiters(harness, 1)
        blocker.execute(
            "UPDATE m08_workflows.edit_locks SET holder_user_id = %s, version = version + 1 "
            "WHERE workflow_id = %s",
            (bo.actor.id, harness.row_id(wf.id)),
        )
        blocker.execute("COMMIT")
    finally:
        blocker.close()
    assert (await asyncio.wait_for(takeover, 10)).holder == boss.actor.id
    assert waited, "the takeover did not wait for the lock row"
    before = harness.su.execute(
        "SELECT before FROM m13_observability.audit_entries "
        "WHERE target_id = %s AND action = 'workflows.lock.taken_over'",
        (wf.id,),
    ).fetchone()
    assert before is not None and before[0]["holder"] == bo.actor.id


class _AuditThenFail:
    """M13's audit log, which writes the entry and then fails: the takeover must roll back with
    it, entry and lock change together."""

    def __init__(self, real: Any) -> None:
        self._real = real

    async def record_audit(self, ctx: TenantContext, entry: AuditEntry) -> None:
        await self._real.record_audit(ctx, entry)
        raise ApiError("platform.unavailable", status=503)


async def test_a_takeover_and_its_audit_commit_together(harness: RealWorkflowsHarness) -> None:
    ana = await harness.context("t1", "session", "builder")
    boss = await harness.context("t1", "session", "admin")
    wf = await harness.service.create_workflow(ana, "wf")
    failing = PostgresWorkflows(
        harness.engine, _AuditThenFail(harness.audit), harness.m01.authorizer, clock=harness.now
    )
    assert await _code(failing.take_over_lock(boss, wf.id)) == "platform.unavailable"
    holder = harness.su.execute(
        "SELECT holder_user_id FROM m08_workflows.edit_locks WHERE workflow_id = %s",
        (harness.row_id(wf.id),),
    ).fetchone()
    assert holder == (ana.actor.id,)
    entries = harness.su.execute(
        "SELECT count(*) FROM m13_observability.audit_entries "
        "WHERE target_id = %s AND action = 'workflows.lock.taken_over'",
        (wf.id,),
    ).fetchone()
    assert entries == (0,)


# --- 4. the ETag covers the lock -------------------------------------------------------------


async def _get(service: PostgresWorkflows, ctx: TenantContext, wf: str, etag: str | None) -> Any:
    app = FastAPI()
    install_error_handler(app)
    app.include_router(workflows_router(service), prefix="/v1")
    app.dependency_overrides[current_context] = lambda: ctx
    headers = {} if etag is None else {"If-None-Match": etag}
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://api.test"
    ) as http:
        return await http.get(f"/v1/workflows/{wf}", headers=headers)


async def test_a_poller_sees_the_lock_change_hands(harness: RealWorkflowsHarness) -> None:
    ana = await harness.context("t1", "session", "builder")
    boss = await harness.context("t1", "session", "admin")
    wf = await harness.service.create_workflow(ana, "wf")
    first = await _get(harness.service, boss, wf.id, None)
    tag = first.headers["etag"]
    assert first.status_code == 200
    assert (await _get(harness.service, boss, wf.id, tag)).status_code == 304
    await harness.service.take_over_lock(boss, wf.id)  # the revision does not move
    moved = await _get(harness.service, boss, wf.id, tag)
    assert moved.status_code == 200 and moved.json()["revision"] == wf.revision
    assert moved.json()["lock"]["holder"] == boss.actor.id
    await harness.service.release_lock(boss, wf.id)
    released = await _get(harness.service, boss, wf.id, moved.headers["etag"])
    assert released.status_code == 200 and released.json()["lock"] is None
    # A write still reads only the revision from the tag sent back whole.
    from oaf_api.m08_workflows.types import WorkflowDraftChange

    await harness.service.acquire_lock(boss, wf.id)
    current = (await _get(harness.service, boss, wf.id, None)).headers["etag"]
    from oaf_api.m08_workflows.routes import _revision

    saved = await harness.service.update_workflow_draft(
        boss, wf.id, _revision(current), WorkflowDraftChange(name="renamed")
    )
    assert saved.revision == wf.revision + 1


# --- 5. delete releases its versions' references ---------------------------------------------


async def test_deleting_a_workflow_releases_the_references_its_versions_hold(
    harness: RealWorkflowsHarness,
) -> None:
    ana = await harness.context("t1", "session", "builder")
    child = (await harness.service.create_workflow(ana, "child")).id
    harness.plant_published(ana, child)
    parent = (await harness.service.create_workflow(ana, "parent")).id
    harness.plant_published(ana, parent)
    harness.plant_reference(ana, parent, child)
    assert await _code(harness.service.delete_workflow(ana, child)) == "workflow.referenced"
    await harness.service.delete_workflow(ana, parent)
    left = harness.su.execute(
        "SELECT count(*) FROM m08_workflows.version_references "
        "WHERE referrer_kind = 'workflow' AND referrer_id = %s",
        (parent,),
    ).fetchone()
    assert left == (0,)
    assert await _code(harness.service.delete_workflow(ana, child)) is None
