# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A frozen workflow records the release generation it was frozen against (contract M08
*Amendments (2026-12-09, OpenAgenticFramework#34)* point 1), as M6's agents do
(``tests/m06/test_frozen_generation.py``), and the backfill covers M8's two tables.
"""

import json
from collections.abc import AsyncIterator
from typing import Any

import psycopg
import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m01_identity import CURRENT_OPERATION
from oaf_kernel.contracts.m07_engines import EngineDescriptor
from oaf_kernel.contracts.m08_workflows import WorkflowGraph, WorkflowVersionRef
from oaf_kernel.db import create_engine
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import to_uuid
from oaf_kernel.testing.m08_workflows import graph, node

from oaf_api.m05_tools.release_generations import (
    PostgresReleaseGenerations,
    backfill_frozen_generations,
)
from oaf_api.m08_workflows.export import export_workflows
from oaf_api.m08_workflows.service import PostgresWorkflows
from tests.dbsupport import Install
from tests.m06.harness import MINIMAL, STUB_MODEL, STUB_PROVIDER
from tests.m08.harness import RealWorkflowsHarness

OLD = "sha256:" + "a1" * 32
NEW = "sha256:" + "b2" * 32
#: A minimal-engine version only the generation ships; the descriptor file has ``MINIMAL``.
OTHER = MINIMAL.model_copy(update={"version": "9.9.9"})


@pytest.fixture
async def harness(install: Install, fresh_db: str) -> AsyncIterator[RealWorkflowsHarness]:
    h = RealWorkflowsHarness(install, fresh_db)
    await h.start()
    try:
        yield h
    finally:
        await h.close()


def _plant(harness: RealWorkflowsHarness, generation: str, *engines: EngineDescriptor) -> None:
    descriptors = {"engines": [e.model_dump(mode="json") for e in engines]}
    harness.su.execute(
        "UPDATE m05_tools.installation_release_generations SET is_current = false WHERE is_current"
    )
    harness.su.execute(
        "INSERT INTO m05_tools.installation_release_generations VALUES "
        "(%s, %s::jsonb, '[]'::jsonb, now(), true)",
        (generation, json.dumps(descriptors)),
    )


def _bound(harness: RealWorkflowsHarness) -> PostgresWorkflows:
    return harness.build(generations=PostgresReleaseGenerations(harness.engine))


def _quick() -> WorkflowGraph:
    model = {"provider_id": STUB_PROVIDER, "model_name": STUB_MODEL}
    summary = node("agent.quick:summary", quick_agent={"prompt": "Summarise", "model": model})
    return graph(["trigger.webhook:hook", summary], [("hook", "summary")])


async def _create(harness: RealWorkflowsHarness, ctx: TenantContext) -> str:
    return (await harness.service.create_workflow(ctx, "wf", graph=_quick())).id


async def _publish(
    harness: RealWorkflowsHarness, ctx: TenantContext, wf: str, service: PostgresWorkflows
) -> Any:
    token = CURRENT_OPERATION.set("publishWorkflow")
    try:
        return await service.publish_workflow(ctx, wf, harness.revision(wf))
    finally:
        CURRENT_OPERATION.reset(token)


async def _code(call: object) -> str:
    try:
        await call  # type: ignore[misc]
    except ApiError as refused:
        return refused.code
    raise AssertionError("the call was not refused")


def _column(harness: RealWorkflowsHarness, table: str, key: str, value: Any) -> Any:
    return harness.su.execute(
        f"SELECT release_generation FROM m08_workflows.{table} WHERE {key} = %s", (value,)
    ).fetchone()


async def test_publish_records_the_current_generation_on_the_workflow_version(
    harness: RealWorkflowsHarness,
) -> None:
    """Recorded, served, and the quick agent pinned to the generation's minimal engine: ``OTHER``
    is in the generation alone, so its version on the frozen node says which was read."""
    _plant(harness, NEW, OTHER)
    service = _bound(harness)
    ana = await harness.context("t1", "session", "builder")
    wf = await _create(harness, ana)
    v = await _publish(harness, ana, wf, service)
    frozen = await service.get_frozen(ana, WorkflowVersionRef(workflow_id=wf, version=v.version))
    assert frozen.release_generation == NEW
    assert dict(frozen.quick_agent_engines) == {"summary": OTHER.version}
    assert _column(harness, "workflow_versions", "workflow_id", to_uuid(wf, "wf")) == (NEW,)


async def test_a_workflow_test_snapshot_records_the_current_generation(
    harness: RealWorkflowsHarness,
) -> None:
    _plant(harness, NEW, MINIMAL)
    service = _bound(harness)
    ana = await harness.context("t1", "session", "builder")
    snapshot = await service.freeze_draft_for_test(ana, await _create(harness, ana))
    assert (await service.get_test_snapshot(ana, snapshot)).release_generation == NEW
    assert _column(harness, "workflow_test_snapshots", "id", to_uuid(snapshot, "wfs")) == (NEW,)


async def test_a_workflow_version_keeps_its_generation_after_an_upgrade(
    harness: RealWorkflowsHarness,
) -> None:
    _plant(harness, OLD, MINIMAL)
    service = _bound(harness)
    ana = await harness.context("t1", "session", "builder")
    wf = await _create(harness, ana)
    await _publish(harness, ana, wf, service)
    _plant(harness, NEW, MINIMAL)
    ref = WorkflowVersionRef(workflow_id=wf, version=1)
    assert (await service.get_frozen(ana, ref)).release_generation == OLD


async def test_a_frozen_workflow_without_a_generation_is_platform_internal_until_backfilled(
    harness: RealWorkflowsHarness,
) -> None:
    """Frozen by an unbound service, so recorded with none: refused once generations are bound,
    although one is current; the backfill then gives both rows the current one."""
    ana = await harness.context("t1", "session", "builder")
    wf = await _create(harness, ana)
    await _publish(harness, ana, wf, harness.service)
    snapshot = await harness.service.freeze_draft_for_test(ana, wf)
    ref = WorkflowVersionRef(workflow_id=wf, version=1)
    _plant(harness, NEW, MINIMAL)
    service = _bound(harness)
    assert await _code(service.get_frozen(ana, ref)) == "platform.internal"
    assert await _code(service.get_test_snapshot(ana, snapshot)) == "platform.internal"
    owner = create_engine(harness.install.url("oaf_owner", harness.database))
    try:
        assert await backfill_frozen_generations(owner) == (2, NEW)
        assert await backfill_frozen_generations(owner) == (0, NEW)
    finally:
        await owner.dispose()
    assert (await service.get_frozen(ana, ref)).release_generation == NEW
    assert (await service.get_test_snapshot(ana, snapshot)).release_generation == NEW
    assert (await service.get_version(ana, wf, 1)).frozen.release_generation == NEW
    docs = [d async for d in export_workflows(harness.engine, ana)]
    assert [v.release_generation for d in docs if d.workflow_id == wf for v in d.versions] == [NEW]
    # Past the tenant wall and still refused: a frozen workflow takes no other change.
    with pytest.raises(psycopg.errors.InsufficientPrivilege, match="immutable"):
        harness.su.execute(
            "UPDATE m08_workflows.workflow_versions SET release_generation = %s "
            "WHERE workflow_id = %s",
            (OLD, to_uuid(wf, "wf")),
        )
