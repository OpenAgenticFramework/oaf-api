# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``listWorkflows`` pages over the workflows the caller may read, not over every row.

A caller who may read only a few of a workspace's workflows must find them on the first page:
a page cut by ``LIMIT`` before the per-workflow decision would come back short or empty, with a
cursor, while the caller's workflows sat further down.
"""

from collections.abc import AsyncIterator

import pytest
from oaf_kernel.pagination import PageParams

from oaf_api.m08_workflows.service import _LIST_ROUNDS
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


async def test_past_the_round_bound_a_short_page_carries_a_cursor_that_reaches_the_rest(
    harness: RealWorkflowsHarness,
) -> None:
    """``_LIST_ROUNDS`` rounds of ``limit + 1`` rows: past them the page is answered short and its
    cursor, the last row read, still leads to the caller's workflow without skipping it."""
    ana = await harness.context("t1", "session", "builder")
    bea = await harness.context("t1", "session", "builder")
    for i in range(2 * _LIST_ROUNDS + 3):
        await harness.service.create_workflow(ana, f"ana {i}")
    mine = (await harness.service.create_workflow(bea, "bea")).id

    first = await harness.service.list_workflows(bea, None, None, PageParams(limit=1))
    assert first.items == [] and first.next_cursor is not None
    rest = await harness.service.list_workflows(
        bea, None, None, PageParams(limit=1, cursor=first.next_cursor)
    )
    assert [w.id for w in rest.items] == [mine] and rest.next_cursor is None
