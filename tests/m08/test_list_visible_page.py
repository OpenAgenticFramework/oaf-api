# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``listWorkflows`` pages over the workflows the caller may read, not over every row.

A caller who may read only a few of a workspace's workflows must find them on the first page:
a page cut by ``LIMIT`` before the per-workflow decision would come back short or empty, with a
cursor, while the caller's workflows sat further down.
"""

import random
from collections.abc import AsyncIterator
from typing import Any

import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.ids import from_uuid
from oaf_kernel.pagination import MAX_LIMIT, PageParams

from oaf_api.m08_workflows import service
from tests.dbsupport import Install
from tests.m08.harness import RealWorkflowsHarness


@pytest.fixture
async def harness(install: Install, fresh_db: str) -> AsyncIterator[RealWorkflowsHarness]:
    h = RealWorkflowsHarness(install, fresh_db)
    await h.start()
    try:
        yield h
    finally:
        await h.close()


async def test_the_first_page_holds_the_few_workflows_the_caller_may_read(
    harness: RealWorkflowsHarness,
) -> None:
    ana = await harness.context("t1", "session", "builder")
    bea = await harness.context("t1", "session", "builder")
    for i in range(60):
        await harness.service.create_workflow(ana, f"ana {i}")
    mine = [(await harness.service.create_workflow(bea, f"bea {i}")).id for i in range(5)]

    page = await harness.service.list_workflows(bea, None, None, PageParams(limit=50))

    assert [w.id for w in page.items] == mine
    assert page.next_cursor is None


async def test_a_full_page_of_readable_workflows_carries_a_cursor_to_the_rest(
    harness: RealWorkflowsHarness,
) -> None:
    ana = await harness.context("t1", "session", "builder")
    bea = await harness.context("t1", "session", "builder")
    mine: list[str] = []
    for i in range(6):
        await harness.service.create_workflow(ana, f"ana {i}")
        mine.append((await harness.service.create_workflow(bea, f"bea {i}")).id)

    first = await harness.service.list_workflows(bea, None, None, PageParams(limit=4))
    assert [w.id for w in first.items] == mine[:4] and first.next_cursor is not None
    rest = await harness.service.list_workflows(
        bea, None, None, PageParams(limit=4, cursor=first.next_cursor)
    )
    assert [w.id for w in rest.items] == mine[4:] and rest.next_cursor is None
    whole = await harness.service.list_workflows(ana, None, None, PageParams(limit=100))
    assert len(whole.items) == 6


def test_one_page_reads_at_most_one_maximum_page_of_rows() -> None:
    """M1 decides each row on its own, so the rows one page reads bound what it costs: no more
    than the single ``LIMIT`` read of a ``MAX_LIMIT`` page before the rounds."""
    assert service._LIST_SCAN == MAX_LIMIT + 1


async def _pages(
    h: RealWorkflowsHarness, ctx: TenantContext, state: str | None = None, q: str | None = None
) -> list[tuple[list[str], str | None]]:
    """Every page of one, as its ids and its cursor, following the cursors to the end."""
    pages: list[tuple[list[str], str | None]] = []
    cursor: str | None = None
    for _ in range(30):
        page = await h.service.list_workflows(ctx, state, q, PageParams(limit=1, cursor=cursor))
        cursor = page.next_cursor
        pages.append(([w.id for w in page.items], cursor))
        if cursor is None:
            return pages
    raise AssertionError("the cursors never end")


async def test_hidden_workflows_change_no_page_and_no_cursor(
    harness: RealWorkflowsHarness, monkeypatch: pytest.MonkeyPatch
) -> None:
    """However many workflows are hidden from the caller, past the scan bound too, its pages and
    cursors are what they were without them, and M1 decides only the caller's (oaf-api#186)."""
    monkeypatch.setattr(service, "_LIST_SCAN", 3)
    ana = await harness.context("t1", "session", "builder")
    bea = await harness.context("t1", "session", "builder")
    viewer = await harness.context("t1", "session", "viewer")
    mine = [(await harness.service.create_workflow(bea, f"flow {i}")).id for i in range(2)]
    filters: list[tuple[str | None, str | None]] = [(None, None), ("draft", None), (None, "flow")]
    before = [await _pages(harness, bea, *f) for f in filters]
    assert [ids for ids, _ in before[0]] == [[mine[0]], [mine[1]]]

    hidden = [(await harness.service.create_workflow(ana, f"flow a{i}")).id for i in range(8)]
    # Half of them before the caller's own.
    harness.su.execute("SET session_replication_role = replica")
    harness.su.execute(
        "UPDATE m08_workflows.workflows SET created_at = created_at - interval '1 day' "
        "WHERE id = ANY(%s)",
        ([harness.row_id(w) for w in hidden[:4]],),
    )
    harness.su.execute("SET session_replication_role = DEFAULT")
    decided: list[int] = []
    filter_authorized = harness.service._authorizer.filter_authorized

    async def counting(ctx: Any, action: str, targets: Any) -> Any:
        decided.append(len(targets))
        return await filter_authorized(ctx, action, targets)

    monkeypatch.setattr(harness.service._authorizer, "filter_authorized", counting)
    assert [await _pages(harness, bea, *f) for f in filters] == before
    assert max(decided) == 2
    assert await _pages(harness, viewer) == [([], None)]


async def test_past_the_scan_bound_a_short_page_carries_a_cursor_that_reaches_the_rest(
    harness: RealWorkflowsHarness, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Rows whose access ended after M1 named them are read past, ``_LIST_SCAN`` rows at most:
    then the page is answered short and its cursor, the last row read, still leads to the caller's
    workflow without skipping it."""
    monkeypatch.setattr(service, "_LIST_SCAN", 5)
    ana = await harness.context("t1", "session", "builder")
    bea = await harness.context("t1", "session", "builder")
    for i in range(7):
        await harness.service.create_workflow(ana, f"ana {i}")
    mine = (await harness.service.create_workflow(bea, "bea")).id
    decided: list[int] = []
    filter_authorized = harness.service._authorizer.filter_authorized

    async def counting(ctx: Any, action: str, targets: Any) -> Any:
        decided.append(len(targets))
        return await filter_authorized(ctx, action, targets)

    async def everything(ctx: Any, action: str, kind: str) -> None:
        return None

    monkeypatch.setattr(harness.service._authorizer, "filter_authorized", counting)
    monkeypatch.setattr(harness.service._authorizer, "reach", everything)

    first = await harness.service.list_workflows(bea, None, None, PageParams(limit=1))
    assert first.items == [] and first.next_cursor is not None
    assert decided == [2, 2, 1]
    rest = await harness.service.list_workflows(
        bea, None, None, PageParams(limit=1, cursor=first.next_cursor)
    )
    assert [w.id for w in rest.items] == [mine] and rest.next_cursor is None


@pytest.mark.parametrize("seed", range(4))
async def test_paging_over_random_visibility_shows_every_readable_workflow_once_in_order(
    harness: RealWorkflowsHarness, monkeypatch: pytest.MonkeyPatch, seed: int
) -> None:
    """Random owners, ties on ``created_at``, a random page size and scan bound: following the
    cursors yields exactly the caller's workflows, in ``(created_at, id)`` order, each once."""
    rng = random.Random(seed)
    monkeypatch.setattr(service, "_LIST_SCAN", rng.randint(1, 8))
    tenant = f"t{seed}"
    ana = await harness.context(tenant, "session", "builder")
    bea = await harness.context(tenant, "session", "builder")
    mine: set[str] = set()
    created: list[str] = []
    for i in range(rng.randint(8, 16)):
        if rng.random() < 0.3:
            wf = (await harness.service.create_workflow(bea, f"bea {i}")).id
            mine.add(wf)
        else:
            wf = (await harness.service.create_workflow(ana, f"ana {i}")).id
        created.append(wf)
    # Ties: give a few runs of neighbours one shared created_at, so the id decides their order.
    for start in range(0, len(created) - 2, 4):
        group = [harness.row_id(wf) for wf in created[start : start + rng.randint(2, 3)]]
        with harness.su.transaction():
            harness.su.execute("SET LOCAL session_replication_role = replica")
            harness.su.execute(
                "UPDATE m08_workflows.workflows SET created_at = "
                "(SELECT min(created_at) FROM m08_workflows.workflows WHERE id = ANY(%s)) "
                "WHERE id = ANY(%s)",
                (group, group),
            )
    ordered = [
        from_uuid(row[0], "wf")
        for row in harness.su.execute(
            "SELECT id FROM m08_workflows.workflows WHERE id = ANY(%s) ORDER BY created_at, id",
            ([harness.row_id(wf) for wf in created],),
        ).fetchall()
    ]
    limit = rng.randint(1, 4)

    seen: list[str] = []
    cursor: str | None = None
    for _ in range(len(created) + 2):
        page = await harness.service.list_workflows(
            bea, None, None, PageParams(limit=limit, cursor=cursor)
        )
        assert len(page.items) <= limit
        seen.extend(w.id for w in page.items)
        cursor = page.next_cursor
        if cursor is None:
            break
    assert cursor is None
    assert seen == [wf for wf in ordered if wf in mine]
