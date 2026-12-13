# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""What a workflow keeps between its runs, as a person sees and clears it (oaf-api#112)."""

from collections.abc import AsyncIterator, Awaitable
from typing import Any

import pytest
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import to_uuid

from oaf_api.m06_agents.types import MEMORY_PREVIEW_CHARS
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


async def _code(call: Awaitable[Any]) -> str:
    with pytest.raises(ApiError) as caught:
        await call
    return caught.value.code


def _remember(h: RealWorkflowsHarness, tenant: str, workflow: str, key: str, text: str) -> None:
    h.su.execute(
        "INSERT INTO m06_agents.notes (tenant_id, workflow_id, key, text, run_id) "
        "VALUES (%s, %s, %s, %s, 'run_1')",
        (to_uuid(tenant, "ten"), to_uuid(workflow, "wf"), key, text),
    )


async def test_a_person_sees_clears_and_deletes_what_a_workflow_remembers(
    harness: RealWorkflowsHarness,
) -> None:
    service = harness.service
    builder = await harness.context("t1", "session", "builder")
    made = [(await service.create_workflow(builder, name)).id for name in ("Watch", "Other")]
    watch, other = made
    _remember(harness, builder.tenant_id, watch, "page", "y" * (MEMORY_PREVIEW_CHARS + 5))
    _remember(harness, builder.tenant_id, watch, "b", "two")
    _remember(harness, builder.tenant_id, other, "page", "not this one's")

    shown = {e.key: e for e in (await service.list_workflow_memory(builder, watch)).items}
    assert set(shown) == {"page", "b"}
    assert shown["page"].characters == len(shown["page"].preview) + 5
    stranger = await harness.context("t2", "session", "builder")
    assert await _code(service.list_workflow_memory(stranger, watch)) == "workflow.not_found"
    assert await _code(service.clear_workflow_memory(stranger, watch, None)) == "workflow.not_found"

    await service.clear_workflow_memory(builder, watch, "page")
    await service.clear_workflow_memory(builder, watch, "page")  # already forgotten
    assert [e.key for e in (await service.list_workflow_memory(builder, watch)).items] == ["b"]
    await service.clear_workflow_memory(builder, watch, None)
    assert (await service.list_workflow_memory(builder, watch)).items == []
    assert len((await service.list_workflow_memory(builder, other)).items) == 1

    await service.delete_workflow(builder, other)
    assert harness.su.execute("SELECT count(*) FROM m06_agents.notes").fetchone() == (0,)
    assert await _code(service.list_workflow_memory(builder, other)) == "workflow.not_found"
