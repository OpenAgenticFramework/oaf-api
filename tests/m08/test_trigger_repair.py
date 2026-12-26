# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A workflow's publish that dies before it tells M11 (oaf-api#16), as ``tests/m06``'s file of
the same name: what M8 does of its own is M11's refusals reaching the publisher, and the start and
stop of a live version's triggers."""

import asyncio
from collections.abc import AsyncIterator
from typing import Any

import httpx2 as httpx
import pytest
from fastapi import FastAPI
from oaf_kernel.context import TenantContext, current_context
from oaf_kernel.contracts.m08_workflows import WorkflowVersionRef
from oaf_kernel.ids import to_uuid

from oaf_api.m08_workflows.routes import workflows_router
from oaf_api.m08_workflows.service import PostgresWorkflows
from tests.dbsupport import Install
from tests.m08.harness import RealWorkflowsHarness
from tests.m08.test_publish import _code, _create, _hook, _publish
from tests.trigger_moves import Firings, PinningTriggers, ProcessDied, age, pending

TABLE = "m08_workflows.workflows"


@pytest.fixture
async def harness(install: Install, fresh_db: str) -> AsyncIterator[RealWorkflowsHarness]:
    h = RealWorkflowsHarness(install, fresh_db)
    await h.start()
    try:
        yield h
    finally:
        await h.close()


async def _live(
    h: RealWorkflowsHarness,
) -> tuple[PinningTriggers, PostgresWorkflows, TenantContext, str, Firings]:
    m11 = PinningTriggers(h.su, TABLE, "wf")
    service = h.build(triggers=m11)
    ana = await h.context("t1", "session", "builder")
    wf = await _create(h, ana, _hook())
    firings = Firings(h.m01, h.su, "workflow", wf)
    await firings.job(1)
    assert (await _publish(h, ana, wf, service)).version == 1
    return m11, service, ana, wf, firings


async def _die_publishing(
    h: RealWorkflowsHarness, m11: PinningTriggers, ctx: TenantContext, wf: str
) -> None:
    service = h.build(triggers=m11)

    async def die() -> None:
        raise ProcessDied

    service._before_follow = die
    with pytest.raises(ProcessDied):
        await _publish(h, ctx, wf, service)


async def _fire(h: RealWorkflowsHarness, firings: Firings) -> int:
    async def frozen(job: TenantContext, version: int) -> Any:
        ref = WorkflowVersionRef(workflow_id=firings.target_id, version=version)
        return await h.service.get_frozen(job, ref)

    return await firings.fire(h.service.current_published, frozen)


async def test_a_publish_killed_before_m11_is_repaired_and_a_firing_starts_the_new_version(
    harness: RealWorkflowsHarness,
) -> None:
    m11, _, ana, wf, firings = await _live(harness)
    assert await _fire(harness, firings) == 1
    await _die_publishing(harness, m11, ana, wf)
    assert (await harness.service.current_published(ana, wf)).version == 2
    assert firings.pin() == 1
    assert await _code(_fire(harness, firings)) == "run.definition_not_published"

    restarted = harness.build(triggers=m11)
    age(harness.su, TABLE)
    assert await restarted.pending_moves.repair(ana) == 1
    assert await _fire(harness, firings) == 2
    assert not pending(harness.su, TABLE, to_uuid(wf, "wf"))
    assert "workflows.triggers.reconciled" in [a for a, _ in harness.audit_actions(wf)]


async def test_an_m11_that_is_away_leaves_the_move_owed(harness: RealWorkflowsHarness) -> None:
    m11, service, ana, wf, firings = await _live(harness)
    m11.down = True
    with pytest.raises(ConnectionError):
        await _publish(harness, ana, wf, service)
    age(harness.su, TABLE)
    assert await service.pending_moves.repair(ana) == 0
    assert pending(harness.su, TABLE, to_uuid(wf, "wf"))
    m11.down = False
    assert await service.pending_moves.repair(ana) == 0, "a move that failed waits its turn"
    age(harness.su, TABLE)
    assert await service.pending_moves.repair(ana) == 1
    assert await _fire(harness, firings) == 2


async def test_a_refusal_of_the_versions_own_triggers_is_not_sent_again(
    harness: RealWorkflowsHarness,
) -> None:
    """Told to the publisher when there is one, audited when the publish died; either way M11 has
    turned the triggers off and only a new publish helps."""
    m11, service, ana, wf, _ = await _live(harness)
    row = to_uuid(wf, "wf")
    m11.refuse = "trigger.schedule_invalid"
    assert await _code(_publish(harness, ana, wf, service)) == "trigger.schedule_invalid"
    assert not pending(harness.su, TABLE, row)

    await _die_publishing(harness, m11, ana, wf)
    age(harness.su, TABLE)
    assert await service.pending_moves.repair(ana) == 1
    assert not pending(harness.su, TABLE, row)
    entry = harness.su.execute(
        "SELECT after FROM m13_observability.audit_entries "
        "WHERE action = 'workflows.triggers.reconciled' AND target_id = %s",
        (wf,),
    ).fetchall()
    assert [(e["version"], e["refused"]) for (e,) in entry] == [(3, "trigger.schedule_invalid")]


async def test_stopping_the_triggers_by_hand_is_not_undone(harness: RealWorkflowsHarness) -> None:
    m11, service, ana, wf, _ = await _live(harness)
    await _die_publishing(harness, m11, ana, wf)
    await service.set_workflow_triggers(ana, wf, enabled=False, version=2)
    age(harness.su, TABLE)
    assert await service.pending_moves.repair(ana) == 0
    assert m11.calls[-1][1:3] == (2, False)


@pytest.mark.parametrize("path", ["/v1/workflows", "/v1/workflows/{id}"])
async def test_opening_the_workflows_starts_the_repair(
    harness: RealWorkflowsHarness, path: str
) -> None:
    m11, service, ana, wf, firings = await _live(harness)
    await _die_publishing(harness, m11, ana, wf)
    age(harness.su, TABLE)
    app = FastAPI()
    app.include_router(workflows_router(service), prefix="/v1")
    app.dependency_overrides[current_context] = lambda: ana
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://api.test"
    ) as http:
        assert (await http.get(path.format(id=wf))).status_code == 200
        await asyncio.wait_for(asyncio.gather(*service.pending_moves._running), timeout=10)
    assert await _fire(harness, firings) == 2
