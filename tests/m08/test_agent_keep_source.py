# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""An agent step's ``keep_source`` (oaf-orchestrator#9) through this API: the catalogue the editor
and the assistant read offers it and declares the ``source`` it adds, and publish freezes it, which
is where the orchestrator reads it. Every expected answer is written out."""

from collections.abc import AsyncIterator

import pytest
from oaf_kernel.contracts.m01_identity import CURRENT_OPERATION
from oaf_kernel.contracts.m08_workflows import WorkflowVersionRef
from oaf_kernel.errors import ApiError
from oaf_kernel.pagination import PageParams
from oaf_kernel.testing.m08_workflows import graph, node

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


async def _published_settings(h: RealWorkflowsHarness, **settings: object) -> dict[str, object]:
    """The agent step's settings as the published version froze them."""
    ana = await h.context("t1", "session", "builder")
    agent = await h.published_agent(ana)
    g = graph(
        ["trigger.webhook:hook", node("agent.published:ask", agent_id=agent, **settings)],
        [("hook", "ask")],
    )
    wf = (await h.service.create_workflow(ana, "wf", graph=g)).id
    token = CURRENT_OPERATION.set("publishWorkflow")
    try:
        await h.service.publish_workflow(ana, wf, h.revision(wf))
    finally:
        CURRENT_OPERATION.reset(token)
    frozen = await h.service.get_frozen(ana, WorkflowVersionRef(workflow_id=wf, version=1))
    return {k: v for k, v in frozen.node("ask").settings.items() if k != "agent_id"}


async def test_the_catalogue_offers_keep_source_and_declares_what_it_adds(
    harness: RealWorkflowsHarness,
) -> None:
    ana = await harness.context("t1", "session", "viewer")
    page = await harness.service.list_node_kinds(ana, "agent", PageParams(limit=100))
    assert {k.slug for k in page.items} == {"agent.published", "agent.quick"}
    for kind in page.items:
        setting = kind.settings_schema["properties"]["keep_source"]
        assert (setting["type"], setting["default"]) == ("boolean", False)
        assert kind.output_shape is not None
        assert set(kind.output_shape["properties"]) == {"answer", "data", "files", "run"}
        [variant] = kind.output_shape_variants
        assert variant.when == {"keep_source": "true"}
        assert set(variant.shape["properties"]) == {"answer", "data", "files", "run", "source"}


async def test_publish_freezes_keep_source_for_the_orchestrator(
    harness: RealWorkflowsHarness,
) -> None:
    assert await _published_settings(harness, keep_source=True) == {"keep_source": True}


async def test_a_step_that_does_not_set_it_is_frozen_without_it(
    harness: RealWorkflowsHarness,
) -> None:
    assert await _published_settings(harness) == {}


async def test_keep_source_that_is_not_a_boolean_is_refused(harness: RealWorkflowsHarness) -> None:
    with pytest.raises(ApiError) as refused:
        await _published_settings(harness, keep_source="true")
    assert refused.value.code == "workflow.graph_invalid"
