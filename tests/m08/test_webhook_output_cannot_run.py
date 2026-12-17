# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``output.webhook`` cannot run yet (oaf-api#17): publish pins no tool for it, so every run of it
failed ``no_tool_pinned``. Until it can run it is hidden: ``listNodeKinds`` serves it as
deprecated (the palette leaves deprecated kinds out, a graph that holds one still loads), and
publish and the test snapshot refuse a graph that holds one, so nobody ends up with a workflow
that always fails. Every expected answer is written out.
"""

from collections.abc import AsyncIterator
from typing import Any

import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m01_identity import CURRENT_OPERATION
from oaf_kernel.errors import ApiError
from oaf_kernel.pagination import PageParams
from oaf_kernel.testing.m08_workflows import graph, node

from tests.dbsupport import Install
from tests.m08.harness import RealWorkflowsHarness

#: The one problem of an ``output.webhook`` step named ``out``.
CANNOT_RUN = {
    "code": "workflow.node_kind_not_found",
    "reason": "unknown_node_kind",
    "node_id": "out",
    "edge_index": None,
    "message_key": "graph.unknown_node_kind",
    "params": {"kind": "output.webhook", "recipe": "post-from-an-unattended-workflow"},
}


@pytest.fixture
async def harness(install: Install, fresh_db: str) -> AsyncIterator[RealWorkflowsHarness]:
    h = RealWorkflowsHarness(install, fresh_db)
    await h.start()
    try:
        yield h
    finally:
        await h.close()


async def _create(h: RealWorkflowsHarness, ctx: TenantContext, *nodes: Any) -> str:
    g = graph(["trigger.webhook:hook", *nodes], [("hook", n.id) for n in nodes])
    return (await h.service.create_workflow(ctx, "wf", graph=g)).id


async def _refused(h: RealWorkflowsHarness, operation: str, call: Any) -> ApiError:
    token = CURRENT_OPERATION.set(operation)
    try:
        await call
    except ApiError as exc:
        return exc
    finally:
        CURRENT_OPERATION.reset(token)
    raise AssertionError("expected a refusal")


def _versions_and_snapshots(h: RealWorkflowsHarness) -> tuple[int, int]:
    row = h.su.execute(
        "SELECT (SELECT count(*) FROM m08_workflows.workflow_versions), "
        "(SELECT count(*) FROM m08_workflows.workflow_test_snapshots)"
    ).fetchone()
    assert row is not None
    return int(row[0]), int(row[1])


async def test_the_catalogue_serves_output_webhook_as_deprecated(
    harness: RealWorkflowsHarness,
) -> None:
    ana = await harness.context("t1", "session", "viewer")
    page = await harness.service.list_node_kinds(ana, None, PageParams(limit=100))
    deprecated = {k.slug for k in page.items if k.deprecated}
    assert deprecated == {"output.webhook"}
    outputs = await harness.service.list_node_kinds(ana, "output", PageParams(limit=100))
    assert {k.slug for k in outputs.items if k.deprecated} == {"output.webhook"}


async def test_a_draft_that_holds_one_still_saves(harness: RealWorkflowsHarness) -> None:
    ana = await harness.context("t1", "session", "builder")
    created = await harness.service.create_workflow(
        ana,
        "wf",
        graph=graph(["trigger.webhook:hook", node("output.webhook:out")], [("hook", "out")]),
    )
    assert list(created.problems) == []


async def test_publish_refuses_a_graph_that_holds_one(harness: RealWorkflowsHarness) -> None:
    ana = await harness.context("t1", "session", "builder")
    wf = await _create(harness, ana, node("output.webhook:out"))
    exc = await _refused(
        harness,
        "publishWorkflow",
        harness.service.publish_workflow(ana, wf, harness.revision(wf)),
    )
    assert exc.code == "workflow.node_kind_not_found"
    assert exc.status == 400
    assert (exc.details or {})["problems"] == [CANNOT_RUN]
    assert _versions_and_snapshots(harness) == (0, 0)


async def test_a_test_run_refuses_a_graph_that_holds_one(harness: RealWorkflowsHarness) -> None:
    ana = await harness.context("t1", "session", "builder")
    wf = await _create(harness, ana, node("output.webhook:out"))
    exc = await _refused(
        harness, "startWorkflowTestRun", harness.service.freeze_draft_for_test(ana, wf)
    )
    assert exc.code == "workflow.node_kind_not_found"
    assert (exc.details or {})["problems"] == [CANNOT_RUN]
    assert _versions_and_snapshots(harness) == (0, 0)


async def test_another_problem_is_answered_first(harness: RealWorkflowsHarness) -> None:
    """``publish_refusal``'s order: any other graph problem is the code, and this one is still
    listed with it."""
    ana = await harness.context("t1", "session", "builder")
    wf = await _create(
        harness,
        ana,
        node("output.webhook:out"),
        node("human.approval:ask", deadline_outcome="approve"),
    )
    exc = await _refused(
        harness,
        "publishWorkflow",
        harness.service.publish_workflow(ana, wf, harness.revision(wf)),
    )
    assert exc.code == "workflow.graph_invalid"
    reasons = [p["reason"] for p in (exc.details or {})["problems"]]
    assert reasons == ["deadline_outcome_not_allowed", "unknown_node_kind"]


async def test_a_graph_without_one_still_publishes(harness: RealWorkflowsHarness) -> None:
    ana = await harness.context("t1", "session", "builder")
    wf = await _create(harness, ana, node("data.set:out"))
    token = CURRENT_OPERATION.set("publishWorkflow")
    try:
        published = await harness.service.publish_workflow(ana, wf, harness.revision(wf))
    finally:
        CURRENT_OPERATION.reset(token)
    assert published.version == 1
