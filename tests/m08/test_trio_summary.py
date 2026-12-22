# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A workflow's trio over the real database (``m08_workflows.trio``): publish stores it with the
version, in the version's own insert; ``listWorkflows`` shows the live version's while published
(draft changes or not) and the draft's otherwise; a version stored before the column is computed
from its frozen graph; and the list stays one statement for the rows, however many there are."""

import json
from collections.abc import AsyncIterator, Iterator
from contextlib import contextmanager
from typing import Any

import psycopg
import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m01_identity import CURRENT_OPERATION
from oaf_kernel.contracts.m08_workflows import WorkflowGraph
from oaf_kernel.pagination import PageParams
from oaf_kernel.testing.m08_workflows import graph
from sqlalchemy import event

from oaf_api.m08_workflows.trio import FIELD, Trio
from oaf_api.m08_workflows.types import WorkflowDraftChange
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


def _hook(*rest: str) -> WorkflowGraph:
    """A webhook trigger feeding each of ``rest`` in a line."""
    ids = ["hook", *(r.split(":")[1] for r in rest)]
    return graph(["trigger.webhook:hook", *rest], list(zip(ids, ids[1:], strict=False)))


def _trio(found: str, process: str, output: str) -> Trio:
    return Trio(input=found, process=process, output=output)  # type: ignore[arg-type]


async def _create(h: RealWorkflowsHarness, ctx: TenantContext, g: WorkflowGraph) -> str:
    return (await h.service.create_workflow(ctx, "wf", graph=g)).id


async def _publish(h: RealWorkflowsHarness, ctx: TenantContext, wf: str) -> int:
    token = CURRENT_OPERATION.set("publishWorkflow")
    try:
        return (await h.service.publish_workflow(ctx, wf, h.revision(wf))).version
    finally:
        CURRENT_OPERATION.reset(token)


async def _redraw(h: RealWorkflowsHarness, ctx: TenantContext, wf: str, g: WorkflowGraph) -> None:
    await h.service.acquire_lock(ctx, wf)
    change = WorkflowDraftChange(graph=g)
    await h.service.update_workflow_draft(ctx, wf, h.revision(wf), change)


async def _listed(h: RealWorkflowsHarness, ctx: TenantContext) -> dict[str, Trio | None]:
    page = await h.service.list_workflows(ctx, None, None, PageParams())
    return {w.id: w.trio for w in page.items}


def _stored(h: RealWorkflowsHarness, wf: str) -> list[Any]:
    rows = h.su.execute(
        "SELECT trio FROM m08_workflows.workflow_versions WHERE workflow_id = %s ORDER BY version",
        (h.row_id(wf),),
    ).fetchall()
    return [r[0] for r in rows]


# --- publish stores it; the list reads it -------------------------------------------------------


async def test_publish_stores_the_versions_trio_and_the_list_shows_it(
    harness: RealWorkflowsHarness,
) -> None:
    ana = await harness.context("t1", "session", "builder")
    wf = await _create(harness, ana, _hook("data.filter:keep"))
    assert await _publish(harness, ana, wf) == 1
    assert _stored(harness, wf) == [
        {"input": "api", "process": "transform", "output": "unclassified"}
    ]
    assert (await _listed(harness, ana))[wf] == _trio("api", "transform", "unclassified")
    # The document carries it under the field's name.
    page = await harness.service.list_workflows(ana, None, None, PageParams())
    (row,) = [w for w in page.model_dump(mode="json", by_alias=True)["items"] if w["id"] == wf]
    assert row[FIELD] == {"input": "api", "process": "transform", "output": "unclassified"}


async def test_published_workflow_lists_its_published_versions_trio(
    harness: RealWorkflowsHarness,
) -> None:
    """Contract M08 section 7 (OpenAgenticFramework#193): after a draft change that would change
    the trio, ``listWorkflows`` still answers the published version's; publishing it moves it."""
    ana = await harness.context("t1", "session", "builder")
    wf = await _create(harness, ana, _hook("data.filter:keep"))
    await _publish(harness, ana, wf)
    await _redraw(harness, ana, wf, _hook("data.filter:keep", "output.respond_webhook:answer"))
    found = await harness.service.get_workflow(ana, wf)
    assert found.unpublished_changes is True
    assert (await _listed(harness, ana))[wf] == _trio("api", "transform", "unclassified")

    await harness.service.acquire_lock(ana, wf)
    assert await _publish(harness, ana, wf) == 2
    assert (await _listed(harness, ana))[wf] == _trio("api", "transform", "api")
    assert [s["output"] for s in _stored(harness, wf)] == ["unclassified", "api"]


async def test_a_draft_is_computed_when_read_and_follows_its_edits(
    harness: RealWorkflowsHarness,
) -> None:
    ana = await harness.context("t1", "session", "builder")
    wf = await _create(harness, ana, _hook())
    assert (await _listed(harness, ana))[wf] == _trio("api", "unclassified", "unclassified")
    await _redraw(harness, ana, wf, _hook("data.filter:keep"))
    assert (await _listed(harness, ana))[wf] == _trio("api", "transform", "unclassified")
    assert _stored(harness, wf) == []


async def test_a_stopped_workflow_shows_its_drafts_trio(harness: RealWorkflowsHarness) -> None:
    ana = await harness.context("t1", "session", "builder")
    wf = await _create(harness, ana, _hook("data.filter:keep"))
    await _publish(harness, ana, wf)
    await _redraw(harness, ana, wf, _hook("output.respond_webhook:answer"))
    await harness.service.stop_workflow(ana, wf)
    assert (await _listed(harness, ana))[wf] == _trio("api", "unclassified", "api")


# --- versions stored before the column ------------------------------------------------------------


async def test_a_version_stored_without_a_trio_is_computed_from_its_frozen_graph(
    harness: RealWorkflowsHarness,
) -> None:
    """No backfill: a version published before the column keeps ``NULL`` and is read from its
    frozen graph, not from the draft that moved on."""
    ana = await harness.context("t1", "session", "builder")
    wf = await _create(harness, ana, _hook("data.filter:keep"))
    harness.plant_published(ana, wf)
    assert _stored(harness, wf) == [None]
    harness.su.execute(
        "UPDATE m08_workflows.workflows SET graph = %s::jsonb WHERE id = %s",
        (json.dumps(_hook().model_dump(mode="json")), harness.row_id(wf)),
    )
    assert (await _listed(harness, ana))[wf] == _trio("api", "transform", "unclassified")


async def test_the_stored_trio_is_what_the_list_reads(harness: RealWorkflowsHarness) -> None:
    """A stored trio is read as stored (not recomputed); one that no longer parses reads as
    ``null`` and the page is still answered."""
    ana = await harness.context("t1", "session", "builder")
    kept = await _create(harness, ana, _hook())
    odd = await _create(harness, ana, _hook())
    for wf, stored in (
        (kept, {"input": "schedule", "process": "approval", "output": "notify"}),
        (odd, {"input": "schedule", "process": "approval", "output": "renamed"}),
    ):
        harness.plant_published(ana, wf)
        _plant_version_with(harness, ana, wf, 2, stored)
    listed = await _listed(harness, ana)
    assert listed[kept] == _trio("schedule", "approval", "notify")
    assert listed[odd] is None


def _plant_version_with(
    h: RealWorkflowsHarness, ctx: TenantContext, wf: str, version: int, trio: dict[str, str]
) -> None:
    """Version ``version`` with the frozen document of version 1 and ``trio`` stored, made live."""
    h.su.execute(
        "INSERT INTO m08_workflows.workflow_versions (tenant_id, workflow_id, version, frozen, "
        "published_by, trio) SELECT tenant_id, workflow_id, %s, frozen, published_by, %s::jsonb "
        "FROM m08_workflows.workflow_versions WHERE workflow_id = %s AND version = 1",
        (version, json.dumps(trio), h.row_id(wf)),
    )
    h.su.execute(
        "UPDATE m08_workflows.workflows SET current_version = %s WHERE id = %s",
        (version, h.row_id(wf)),
    )


async def test_the_column_is_nullable_and_a_frozen_row_still_refuses_an_update(
    harness: RealWorkflowsHarness,
) -> None:
    """The migration added a nullable column and left the immutability trigger alone: the trio
    of a stored version cannot be written afterwards, by the owner either."""
    row = harness.su.execute(
        "SELECT is_nullable, data_type FROM information_schema.columns "
        "WHERE table_schema = 'm08_workflows' AND table_name = 'workflow_versions' "
        "AND column_name = 'trio'"
    ).fetchone()
    assert row == ("YES", "jsonb")
    ana = await harness.context("t1", "session", "builder")
    wf = await _create(harness, ana, _hook())
    harness.plant_published(ana, wf)
    with admin(harness.database) as su, pytest.raises(psycopg.errors.InsufficientPrivilege):
        su.execute(
            "UPDATE m08_workflows.workflow_versions SET trio = '{}'::jsonb WHERE workflow_id = %s",
            (harness.row_id(wf),),
        )


# --- one statement for the rows -------------------------------------------------------------------


@contextmanager
def _statements(h: RealWorkflowsHarness) -> Iterator[list[str]]:
    seen: list[str] = []

    def record(conn: Any, cursor: Any, statement: str, *args: Any) -> None:
        seen.append(statement)

    target = h.engine.sync_engine
    event.listen(target, "before_cursor_execute", record)
    try:
        yield seen
    finally:
        event.remove(target, "before_cursor_execute", record)


async def _statements_of_a_list(h: RealWorkflowsHarness, ctx: TenantContext) -> list[str]:
    with _statements(h) as seen:
        await h.service.list_workflows(ctx, None, None, PageParams())
    return [" ".join(statement.split()) for statement in seen]


def _m08_reads(seen: list[str]) -> list[str]:
    """M8's own statements, the lock reads aside (``_lock_of``, one per row before this change)."""
    return [s for s in seen if "m08_workflows." in s and "edit_locks" not in s]


async def test_the_list_reads_every_rows_trio_in_its_one_statement(
    harness: RealWorkflowsHarness,
) -> None:
    """``listWorkflows`` adds no query per row: the versions are joined into the page's one
    statement. The statements that grow with the rows are the ones that grew before this field:
    the lock read and M1's decision for each row."""
    ana = await harness.context("t1", "session", "builder")
    first = await _create(harness, ana, _hook("data.filter:keep"))
    await _publish(harness, ana, first)
    one = await _statements_of_a_list(harness, ana)

    # Three more rows: a published one with a stored trio, one with none stored, and a draft.
    second = await _create(harness, ana, _hook("data.filter:keep"))
    await _publish(harness, ana, second)
    third = await _create(harness, ana, _hook())
    harness.plant_published(ana, third)
    await _create(harness, ana, _hook())
    four = await _statements_of_a_list(harness, ana)

    # One statement reads the rows and their versions, for one row as for four.
    for seen in (one, four):
        (rows,) = _m08_reads(seen)
        assert "workflow_versions" in rows
    # What grows with the rows is what grew before: the lock read and M1's decision per row.
    assert set(four) == set(one)
    assert len(await _listed(harness, ana)) == 4
