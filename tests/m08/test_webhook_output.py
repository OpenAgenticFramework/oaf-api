# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``output.webhook`` (oaf-api#17): publish and the test freeze pin the platform's ``http.request``
for it, and the step reaches a site only through an HTTP connection and a path under it. A draft or
a version saved when the kind took a ``url`` still loads; publishing it is refused, naming the
settings. Every expected answer is written out.
"""

from collections.abc import AsyncIterator
from typing import Any

import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m01_identity import CURRENT_OPERATION
from oaf_kernel.contracts.m08_workflows import (
    Node,
    NodeKindRef,
    Position,
    WorkflowVersionRef,
)
from oaf_kernel.errors import ApiError
from oaf_kernel.pagination import PageParams
from oaf_kernel.testing.m08_workflows import graph
from oaf_kernel.workflows import node_kinds
from oaf_kernel.workflows.node_kinds import CATALOGUE_V1, NodeKindCatalogue

from oaf_api.m08_workflows import publish as publish_module
from tests.dbsupport import Install
from tests.m08.harness import RealWorkflowsHarness

URL = "https://hooks.example.com/in"
#: What a graph of the old form is refused with, at the step named ``out``.
OLD_FORM = {
    "code": "workflow.graph_invalid",
    "reason": "settings_invalid",
    "node_id": "out",
    "edge_index": None,
    "message_key": "graph.settings_invalid",
}
OLD_ERRORS = [
    "(settings): required property connection_id is missing",
    "(settings): required property path is missing",
    "url: not allowed (allowed here: connection_id, path, body, approval_off, "
    "safe_after_untrusted)",
]


@pytest.fixture
async def harness(install: Install, fresh_db: str) -> AsyncIterator[RealWorkflowsHarness]:
    h = RealWorkflowsHarness(install, fresh_db)
    await h.start()
    try:
        yield h
    finally:
        await h.close()


def _hook(**settings: Any) -> Node:
    """An ``output.webhook`` step with exactly these settings."""
    return Node(
        id="out",
        kind=NodeKindRef(slug="output.webhook", version=1),
        settings=settings,
        position=Position(x=0, y=0),
        mode="per_item",
    )


async def _create(h: RealWorkflowsHarness, ctx: TenantContext, step: Node) -> str:
    g = graph(["trigger.webhook:hook", step], [("hook", step.id)])
    return (await h.service.create_workflow(ctx, "wf", graph=g)).id


async def _publish(h: RealWorkflowsHarness, ctx: TenantContext, wf: str) -> Any:
    token = CURRENT_OPERATION.set("publishWorkflow")
    try:
        return await h.service.publish_workflow(ctx, wf, h.revision(wf))
    finally:
        CURRENT_OPERATION.reset(token)


async def _freeze(h: RealWorkflowsHarness, ctx: TenantContext, wf: str) -> str:
    token = CURRENT_OPERATION.set("startWorkflowTestRun")
    try:
        return await h.service.freeze_draft_for_test(ctx, wf)
    finally:
        CURRENT_OPERATION.reset(token)


async def _refused(call: Any) -> ApiError:
    try:
        await call
    except ApiError as exc:
        return exc
    raise AssertionError("expected a refusal")


def _frozen_rows(h: RealWorkflowsHarness) -> tuple[int, int]:
    row = h.su.execute(
        "SELECT (SELECT count(*) FROM m08_workflows.workflow_versions), "
        "(SELECT count(*) FROM m08_workflows.workflow_test_snapshots)"
    ).fetchone()
    assert row is not None
    return int(row[0]), int(row[1])


def _assert_old_form(problems: list[dict[str, Any]]) -> None:
    (problem,) = problems
    assert {k: v for k, v in problem.items() if k != "params"} == OLD_FORM
    assert sorted(problem["params"]["errors"]) == OLD_ERRORS


async def test_the_catalogue_offers_it(harness: RealWorkflowsHarness) -> None:
    ana = await harness.context("t1", "session", "viewer")
    page = await harness.service.list_node_kinds(ana, None, PageParams(limit=100))
    assert [k.slug for k in page.items if k.deprecated] == []
    (kind,) = [k for k in page.items if k.slug == "output.webhook"]
    assert kind.settings_schema["required"] == ["connection_id", "path"]


async def test_publish_and_the_test_freeze_pin_the_platforms_request_tool(
    harness: RealWorkflowsHarness,
) -> None:
    ana = await harness.context("t1", "session", "builder")
    harness.tools.add("http.request", 1)
    harness.tools.add("http.request", 2)
    harness.tools.packages["http.request"] = "oaf/builtin"
    conn = harness.connections.add(ana.actor.id)
    wf = await _create(harness, ana, _hook(connection_id=conn, path="/in"))
    snapshot = await _freeze(harness, ana, wf)
    published = await _publish(harness, ana, wf)
    frozen = await harness.service.get_frozen(
        ana, WorkflowVersionRef(workflow_id=wf, version=published.version)
    )
    assert {k: (p.package, p.tool_id, p.schema_version) for k, p in frozen.tool_pins.items()} == {
        "out": ("oaf/builtin", "http.request", 2)
    }
    assert frozen.bound_connections == [conn]
    row = harness.su.execute(
        "SELECT frozen -> 'tool_pins' -> 'out' ->> 'tool_id' "
        "FROM m08_workflows.workflow_test_snapshots"
    ).fetchall()
    assert snapshot.startswith("wfs_") and row == [("http.request",)]


async def test_another_packages_tool_of_the_same_name_is_never_pinned(
    harness: RealWorkflowsHarness,
) -> None:
    """One that declares an HTTP kind would fit the step's connection, so the fit rule alone does
    not keep it out."""
    ana = await harness.context("t1", "session", "builder")
    harness.tools.add("http.request", 2, connection_kind="http_bearer")
    conn = harness.connections.add(ana.actor.id)
    wf = await _create(harness, ana, _hook(connection_id=conn, path="/in"))
    harness.tools.packages["http.request"] = "acme/http"
    refused = await _refused(_publish(harness, ana, wf))
    assert (refused.code, (refused.details or {})["node_id"]) == ("tool.version_not_found", "out")
    assert _frozen_rows(harness) == (0, 0)
    harness.tools.packages["http.request"] = "oaf/builtin"  # the control
    assert (await _publish(harness, ana, wf)).version == 1


@pytest.mark.parametrize(
    ("settings", "said"),
    [
        ({"path": "/in"}, "(settings): required property connection_id is missing"),
        ({"connection_id": "", "path": "/in"}, "connection_id: minLength"),
        ({"connection_id": "CONN", "path": URL}, "path: pattern"),
        ({"connection_id": "CONN", "path": "{{item.url}}"}, "path: pattern"),
        ({"connection_id": "CONN"}, "(settings): required property path is missing"),
    ],
)
async def test_a_step_with_no_connection_or_no_path_under_one_is_refused(
    harness: RealWorkflowsHarness, settings: dict[str, Any], said: str
) -> None:
    ana = await harness.context("t1", "session", "builder")
    harness.tools.add("http.request", 2)
    conn = harness.connections.add(ana.actor.id)
    given = {k: conn if v == "CONN" else v for k, v in settings.items()}
    wf = await _create(harness, ana, _hook(**given))
    for refused in (
        await _refused(_publish(harness, ana, wf)),
        await _refused(_freeze(harness, ana, wf)),
    ):
        assert (refused.code, refused.status) == ("workflow.graph_invalid", 400)
        (problem,) = (refused.details or {})["problems"]
        assert (problem["node_id"], problem["params"]["errors"]) == ("out", [said])
    assert _frozen_rows(harness) == (0, 0)


async def test_a_connection_of_another_kind_or_of_another_person_is_refused(
    harness: RealWorkflowsHarness,
) -> None:
    ana = await harness.context("t1", "session", "builder")
    harness.tools.add("http.request", 2)
    mail = harness.connections.add(ana.actor.id, kind="imap_smtp")
    wf = await _create(harness, ana, _hook(connection_id=mail, path="/in"))
    refused = await _refused(_publish(harness, ana, wf))
    assert refused.code == "workflow.graph_invalid"
    assert [p["reason"] for p in (refused.details or {})["problems"]] == ["connection_does_not_fit"]
    theirs = harness.connections.add("usr_" + "9" * 32)
    wf = await _create(harness, ana, _hook(connection_id=theirs, path="/in"))
    assert (await _refused(_publish(harness, ana, wf))).code == "connection.use_forbidden"
    assert _frozen_rows(harness) == (0, 0)


async def test_an_old_draft_loads_with_its_problem_and_is_refused_at_publish_and_test(
    harness: RealWorkflowsHarness,
) -> None:
    ana = await harness.context("t1", "session", "builder")
    harness.tools.add("http.request", 2)
    wf = await _create(harness, ana, _hook(url=URL))
    read = await harness.service.get_workflow(ana, wf)
    assert read.graph.nodes[1].settings == {"url": URL}
    _assert_old_form([p.model_dump(mode="json") for p in read.problems])
    for refused in (
        await _refused(_publish(harness, ana, wf)),
        await _refused(_freeze(harness, ana, wf)),
    ):
        assert (refused.code, refused.status) == ("workflow.graph_invalid", 400)
        _assert_old_form((refused.details or {})["problems"])
    assert _frozen_rows(harness) == (0, 0)


async def test_an_old_published_version_still_loads_and_is_not_published_again(
    harness: RealWorkflowsHarness, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Releases before oaf-api#137 published the old form, so a version of it can exist. It was
    pinned no tool: every step of it fails in the box before any request, as it always did."""
    ana = await harness.context("t1", "session", "builder")
    new = CATALOGUE_V1.get("output.webhook", 1)
    assert new is not None
    old = new.model_copy(
        update={
            "settings_schema": {
                "type": "object",
                "required": ["url"],
                "additionalProperties": False,
                "properties": {"url": {"type": "string"}},
            },
            "expressions": (("url", "holed"),),
        }
    )
    kinds = NodeKindCatalogue(old if k.slug == old.slug else k for k in CATALOGUE_V1)
    with monkeypatch.context() as before:
        before.setattr(harness.service, "_catalogue", kinds)
        before.setattr(node_kinds, "_VALIDATORS", {})  # kept by slug and version for the process
        before.setattr(publish_module, "TOOL_KINDS", frozenset({"tool.call", "output.message"}))
        wf = await _create(harness, ana, _hook(url=URL))
        assert (await _publish(harness, ana, wf)).version == 1

    shown = await harness.service.get_version(ana, wf, 1)
    assert shown.frozen.nodes[1].settings == {"url": URL}
    ref = WorkflowVersionRef(workflow_id=wf, version=1)
    frozen = await harness.service.get_frozen(ana, ref)
    assert (frozen.nodes[1].settings, frozen.tool_pins) == ({"url": URL}, {})
    assert (await harness.service.get_workflow(ana, wf)).published_version == 1
    refused = await _refused(_publish(harness, ana, wf))
    assert refused.code == "workflow.graph_invalid"
    _assert_old_form((refused.details or {})["problems"])
    assert _frozen_rows(harness) == (1, 0)
