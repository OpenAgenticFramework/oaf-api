# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A workflow's trio over the real database (``m08_workflows.trio``): publish stores it with the
version, in the version's own insert, with its tools' effects frozen; ``listWorkflows`` shows the
live version's while published (draft changes or not) and the draft's otherwise; a version stored
before the column is computed from its frozen graph; and the list stays one statement for the
rows, and one call to M5 for the drafts' tools, however many there are."""

import json
from collections.abc import AsyncIterator, Iterator
from contextlib import contextmanager
from datetime import timedelta
from typing import Any

import psycopg
import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m01_identity import CURRENT_OPERATION
from oaf_kernel.contracts.m08_workflows import WorkflowGraph
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import new_id, to_uuid
from oaf_kernel.pagination import PageParams
from oaf_kernel.testing.m08_workflows import graph, node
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


def _hook(*rest: Any) -> WorkflowGraph:
    """A webhook trigger feeding each of ``rest`` (``kind:id`` or a node) in a line."""
    ids = ["hook", *(r.split(":")[1] if isinstance(r, str) else r.id for r in rest)]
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
    assert _stored(harness, wf) == [{"input": "api", "process": "transform", "output": "record"}]
    assert (await _listed(harness, ana))[wf] == _trio("api", "transform", "record")
    # The document carries it under the field's name.
    page = await harness.service.list_workflows(ana, None, None, PageParams())
    (row,) = [w for w in page.model_dump(mode="json", by_alias=True)["items"] if w["id"] == wf]
    assert row[FIELD] == {"input": "api", "process": "transform", "output": "record"}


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
    assert (await _listed(harness, ana))[wf] == _trio("api", "transform", "record")

    await harness.service.acquire_lock(ana, wf)
    assert await _publish(harness, ana, wf) == 2
    assert (await _listed(harness, ana))[wf] == _trio("api", "transform", "api")
    assert [s["output"] for s in _stored(harness, wf)] == ["record", "api"]


async def test_a_draft_is_computed_when_read_and_follows_its_edits(
    harness: RealWorkflowsHarness,
) -> None:
    ana = await harness.context("t1", "session", "builder")
    wf = await _create(harness, ana, _hook())
    # A trigger alone: the fallbacks, never unclassified ('UX Test Blank Hooks').
    assert (await _listed(harness, ana))[wf] == _trio("api", "transform", "report")
    await _redraw(harness, ana, wf, _hook("data.filter:keep", "output.respond_webhook:answer"))
    assert (await _listed(harness, ana))[wf] == _trio("api", "transform", "api")
    assert _stored(harness, wf) == []


async def test_a_stopped_workflow_shows_its_drafts_trio(harness: RealWorkflowsHarness) -> None:
    ana = await harness.context("t1", "session", "builder")
    wf = await _create(harness, ana, _hook("data.filter:keep"))
    await _publish(harness, ana, wf)
    await _redraw(harness, ana, wf, _hook("output.respond_webhook:answer"))
    await harness.service.stop_workflow(ana, wf)
    assert (await _listed(harness, ana))[wf] == _trio("api", "transform", "api")


# --- the shapes found on a running instance -------------------------------------------------------


async def test_the_unclassified_drafts_found_on_an_instance_now_list_a_full_trio(
    harness: RealWorkflowsHarness,
) -> None:
    """The three drafts that showed unclassified symbols: an empty graph, a trigger alone, and
    one with no output node that ends at ``data.map``."""
    ana = await harness.context("t1", "session", "builder")
    empty = await _create(harness, ana, graph([]))
    hook = await _create(harness, ana, _hook())
    triage = await _create(harness, ana, _hook("data.filter:pick", "data.map:shape"))
    listed = await _listed(harness, ana)
    assert listed[empty] == _trio("manual", "transform", "report")
    assert listed[hook] == _trio("api", "transform", "report")
    assert listed[triage] == _trio("api", "transform", "record")
    page = await harness.service.list_workflows(ana, None, None, PageParams())
    for row in page.model_dump(mode="json", by_alias=True)["items"]:
        assert "unclassified" not in row[FIELD].values()


# --- a tool's effect ---------------------------------------------------------------------------


def _refund(version: int | None = 1) -> Any:
    tool: dict[str, Any] = {"tool_id": "payments.refund"}
    if version is not None:
        tool["schema_version"] = version
    return node("tool.call:refund", tool=tool)


async def test_published_trio_keeps_the_effect_pinned_at_publish(
    harness: RealWorkflowsHarness,
) -> None:
    """Contract M08 section 7 (OpenAgenticFramework#199 item 5): a ``tool.call`` whose tool
    declares ``write_act`` is an external output, and a newer schema version of the tool with
    another effect does not change the published version's trio. A draft follows the version its
    node names, or the tool's current one when it names none."""
    harness.tools.add("payments.refund", 1)
    harness.tools.effects["payments.refund"] = "write_act"
    ana = await harness.context("t1", "session", "builder")
    published = await _create(harness, ana, _hook(_refund()))
    named = await _create(harness, ana, _hook(_refund()))
    current = await _create(harness, ana, _hook(_refund(None)))
    assert await _publish(harness, ana, published) == 1
    assert _stored(harness, published) == [
        {"input": "api", "process": "transform", "output": "external"}
    ]
    listed = await _listed(harness, ana)
    assert listed[published] == listed[named] == listed[current]
    assert listed[published] == _trio("api", "transform", "external")

    # Schema version 2 reads.
    harness.tools.add("payments.refund", 2)
    harness.tools.effects[("payments.refund", 2)] = "read"
    listed = await _listed(harness, ana)
    assert listed[published] == listed[named] == _trio("api", "transform", "external")
    assert listed[current] == _trio("api", "tool", "record")


async def test_a_listing_never_fails_for_its_tools_effects(
    harness: RealWorkflowsHarness, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A tool M5 does not know, or the page's lookup failing: the effect counts as ``read``, for
    a draft and for a version with no stored trio, and the page still answers."""
    ana = await harness.context("t1", "session", "builder")
    draft = await _create(harness, ana, _hook(_refund()))
    old = await _create(harness, ana, _hook(_refund()))
    _plant_pinning_refund(harness, ana, old)
    listed = await _listed(harness, ana)
    assert listed[draft] == listed[old] == _trio("api", "tool", "record")

    harness.tools.add("payments.refund", 1)  # write_act
    assert (await _listed(harness, ana))[old] == _trio("api", "transform", "external")

    async def unavailable(*_: Any) -> Any:
        raise ApiError("platform.unavailable", status=503)

    monkeypatch.setattr(harness.tools, "describe_tools_or_current", unavailable)
    listed = await _listed(harness, ana)
    assert listed[draft] == listed[old] == _trio("api", "tool", "record")


async def test_the_callers_credential_reads_the_effects_and_a_delegation_counts_them_as_read(
    harness: RealWorkflowsHarness,
) -> None:
    """Contract M08 OpenAgenticFramework#199 item 3, *Which credential reads them*: the page's
    lookup goes to M5 with the caller's credential. A session reads the real effect; a delegation,
    which ``listWorkflows`` admits and M5 does not admit for reads, has every effect counted as
    ``read`` for a draft and a version with no stored trio. A stored trio is the same for both."""
    harness.tools.add("payments.refund", 1)  # write_act
    ana = await harness.context("t1", "session", "builder")
    delegated = await _delegation(harness, "workflow.read")
    draft = await _create(harness, ana, _hook(_refund()))
    old = await _create(harness, ana, _hook(_refund()))
    _plant_pinning_refund(harness, ana, old)
    stored = await _create(harness, ana, _hook(_refund()))
    await _publish(harness, ana, stored)

    harness.tools.described_many.clear()
    session = await _listed(harness, ana)
    assert session[draft] == session[old] == _trio("api", "transform", "external")
    assert session[stored] == _trio("api", "transform", "external")

    delegation = await _listed(harness, delegated)
    assert delegation[draft] == delegation[old] == _trio("api", "tool", "record")
    assert delegation[stored] == session[stored]
    assert [kind for kind, _ in harness.tools.described_many] == ["session", "delegation"]


async def _delegation(h: RealWorkflowsHarness, *actions: str) -> TenantContext:
    """A publisher's installation delegation on ``t1``, minted through M1, whose installation M2
    grants ``actions``."""
    m01 = h.m01
    email = f"{new_id('usr')}@example.com"
    await m01.member(email, "P", "admin")
    publisher = await m01.member_context(email, "P")
    m01.su.execute(
        "UPDATE oaf.tenant_links SET parent_id = %s WHERE tenant_id = %s",
        (to_uuid(m01.tenant("P"), "ten"), to_uuid(m01.tenant("t1"), "ten")),
    )
    installation = await m01.installation("t1", "P")
    await m01.delegation_actions(installation, actions)
    value = await m01.mint_delegation(
        publisher, installation_id=installation, expires_at=m01.now() + timedelta(minutes=5)
    )
    return await m01.resolve_bearer(value)


def _plant_pinning_refund(h: RealWorkflowsHarness, ctx: TenantContext, wf: str) -> None:
    """A live version with no stored trio (published before the column) whose frozen graph pins
    ``payments.refund`` 1 on its ``refund`` node."""
    h.plant_published(ctx, wf)
    pin = {
        "package": None,
        "package_version": None,
        "tool_id": "payments.refund",
        "schema_version": 1,
        "identity_digest": None,
    }
    h.su.execute(
        "INSERT INTO m08_workflows.workflow_versions (tenant_id, workflow_id, version, frozen, "
        "published_by) SELECT tenant_id, workflow_id, 2, jsonb_set(jsonb_set(frozen, "
        "'{version}', '2'), '{tool_pins}', %s::jsonb), published_by "
        "FROM m08_workflows.workflow_versions WHERE workflow_id = %s AND version = 1",
        (json.dumps({"refund": pin}), h.row_id(wf)),
    )
    h.su.execute(
        "UPDATE m08_workflows.workflows SET current_version = 2 WHERE id = %s", (h.row_id(wf),)
    )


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
    assert (await _listed(harness, ana))[wf] == _trio("api", "transform", "record")


async def test_a_version_stored_without_a_trio_reads_its_pinned_tools_effects(
    harness: RealWorkflowsHarness,
) -> None:
    """Contract M08 OpenAgenticFramework#199 item 3: such a row is derived with the effect of the
    tool version it pins, read in the page's one lookup, not the draft's tool."""
    harness.tools.add("payments.refund", 1)
    harness.tools.add("payments.refund", 2)
    harness.tools.effects[("payments.refund", 1)] = "write_act"
    harness.tools.effects[("payments.refund", 2)] = "read"
    ana = await harness.context("t1", "session", "builder")
    wf = await _create(harness, ana, _hook(_refund()))
    _plant_pinning_refund(harness, ana, wf)
    await _redraw(harness, ana, wf, _hook(_refund(2)))
    harness.tools.described_many.clear()
    assert (await _listed(harness, ana))[wf] == _trio("api", "transform", "external")
    assert [refs for _, refs in harness.tools.described_many] == [[("payments.refund", 1)]]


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


async def test_the_drafts_tools_effects_are_one_call_to_m5_for_the_page(
    harness: RealWorkflowsHarness,
) -> None:
    """The effects a page's computed trios need, its drafts' tools and its unstored versions'
    pins, are read in one ``describe_tools_or_current`` call, for one row as for four, and none
    for a page with no tool whose effect is read; a stored trio asks nothing. The SQL statements
    stay those of a page without tools."""
    harness.tools.add("payments.refund", 1)
    ana = await harness.context("t1", "session", "builder")
    await _create(harness, ana, _hook("data.filter:keep"))
    before = await _statements_of_a_list(harness, ana)
    assert harness.tools.described_many == []

    first = await _create(harness, ana, _hook(_refund()))
    await _listed(harness, ana)
    assert [refs for _, refs in harness.tools.described_many] == [[("payments.refund", 1)]]

    for _ in range(2):
        await _create(harness, ana, _hook(_refund()))
    published = await _create(harness, ana, _hook(_refund()))
    await _publish(harness, ana, published)
    unstored = await _create(harness, ana, _hook(_refund()))
    _plant_pinning_refund(harness, ana, unstored)
    harness.tools.described_many.clear()
    after = await _statements_of_a_list(harness, ana)
    # Three drafts and one version with no stored trio: one call; the stored trio asks nothing.
    assert [refs for _, refs in harness.tools.described_many] == [[("payments.refund", 1)] * 4]
    assert set(_m08_reads(after)) == set(_m08_reads(before))
    assert first in await _listed(harness, ana)
