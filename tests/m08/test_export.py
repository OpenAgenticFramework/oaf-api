# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M8's owner export (oaf-api#61): ``export_for_tenant`` over the real database, and the lines it
adds to M2's archive.

The connection is M5's stand-in (``StubWorkflowConnections``), which holds no secret value at all:
M8 is given an id and nothing else, so what is measured is that the id is all that comes out, and
that the secret the suite plants does not appear in the archive M2 writes.
"""

import json
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from typing import Any

import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m01_identity import CURRENT_OPERATION
from oaf_kernel.contracts.m08_workflows import WorkflowDefinitionDoc, WorkflowGraph
from oaf_kernel.errors import ApiError
from oaf_kernel.testing.m08_workflows import graph, node

from oaf_api.m02_tenancy.export import ExportSources, build_archive
from tests.dbsupport import Install
from tests.m08.harness import RealWorkflowsHarness

PLANTED_SECRET = "planted-secret-0f9e8d7c6b5a"  # noqa: S105 - a sentinel, not a credential


@pytest.fixture
async def harness(install: Install, fresh_db: str) -> AsyncIterator[RealWorkflowsHarness]:
    h = RealWorkflowsHarness(install, fresh_db)
    await h.start()
    try:
        yield h
    finally:
        await h.close()


def _hook(*rest: Any) -> WorkflowGraph:
    ids = [n.split(":")[1] if isinstance(n, str) else n.id for n in rest]
    return graph(["trigger.webhook:hook", *rest], [("hook", i) for i in ids])


async def _publish(h: RealWorkflowsHarness, ctx: TenantContext, wf: str) -> None:
    token = CURRENT_OPERATION.set("publishWorkflow")
    try:
        await h.service.publish_workflow(ctx, wf, h.revision(wf))
    finally:
        CURRENT_OPERATION.reset(token)


async def _docs(h: RealWorkflowsHarness, ctx: TenantContext) -> list[WorkflowDefinitionDoc]:
    return [d async for d in h.service.export_for_tenant(ctx)]


class _NoRuns:
    async def export_runs_for_tenant(self, ctx: TenantContext) -> AsyncIterator[Any]:
        return
        yield


class _NoMembers:
    async def list_members_with_role(self, ctx: TenantContext, roles: Any) -> list[Any]:
        return []


async def test_export_for_tenant_contains_no_secret(harness: RealWorkflowsHarness) -> None:
    """A published workflow whose tool node uses a connection: the archive M2 writes carries the
    connection's id, in the draft and in the version, and never the secret."""
    builder = await harness.context("t1", "session", "builder")
    owner = await harness.context("t1", "session", "owner")
    harness.tools.add("http.request", 1)
    conn = harness.connections.add(builder.actor.id)
    wf = (
        await harness.service.create_workflow(
            builder, "calls out", graph=_hook(node("tool.call:call", connection_id=conn))
        )
    ).id
    await _publish(harness, builder, wf)

    archive = await build_archive(
        owner,
        ExportSources(
            runs=_NoRuns(),
            # build_archive stores nothing: no file store.
            files=None,  # type: ignore[arg-type]
            directory=_NoMembers(),
            workflows=harness.service,
        ),
        export_id="tex_0",
        made_at=datetime.now(UTC),
        settings={},
    )
    text = archive.decode()
    assert conn in text and PLANTED_SECRET not in text
    lines = [json.loads(line) for line in text.splitlines()]
    workflows = [line["workflow"] for line in lines if line["type"] == "workflow"]
    assert [w["workflow_id"] for w in workflows] == [wf]
    doc = WorkflowDefinitionDoc.model_validate(workflows[0])
    assert doc.draft.nodes[1].settings["connection_id"] == conn
    assert [v.version for v in doc.versions] == [1]
    assert doc.versions[0].bound_connections == [conn]


async def test_export_holds_drafts_and_every_version_of_the_tenant_only(
    harness: RealWorkflowsHarness,
) -> None:
    builder = await harness.context("t1", "session", "builder")
    owner = await harness.context("t1", "session", "owner")
    other = await harness.context("t2", "session", "builder")
    draft = (await harness.service.create_workflow(builder, "draft", graph=_hook())).id
    twice = (await harness.service.create_workflow(builder, "twice", graph=_hook())).id
    await _publish(harness, builder, twice)
    await harness.service.stop_workflow(builder, twice)
    await harness.service.acquire_lock(builder, twice)
    await _publish(harness, builder, twice)
    gone = (await harness.service.create_workflow(builder, "gone", graph=_hook())).id
    await harness.service.delete_workflow(builder, gone)
    elsewhere = (await harness.service.create_workflow(other, "theirs", graph=_hook())).id

    docs = await _docs(harness, owner)
    assert [d.workflow_id for d in docs] == [draft, twice]
    assert docs[0].versions == [] and docs[0].name == "draft"
    assert [v.version for v in docs[1].versions] == [1, 2]
    assert elsewhere not in {d.workflow_id for d in docs}


async def test_export_is_the_owners_alone(harness: RealWorkflowsHarness) -> None:
    """Section 2: ``session (owner)``. Another kind is refused before anything is read, an admin
    by role on the first read."""
    admin = await harness.context("t1", "session", "admin")
    key = await harness.context("t1", "api_key", "admin")
    with pytest.raises(ApiError) as kind:
        harness.service.export_for_tenant(key)
    assert kind.value.code == "auth.credential_kind_not_accepted"
    with pytest.raises(ApiError) as role:
        await _docs(harness, admin)
    assert role.value.code == "auth.forbidden"
