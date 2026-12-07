# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M8's draft side over the real database (oaf-api#57): what the kernel suite cannot yet reach.

The suite's ``test_published_workflow_is_read_only``, ``test_copy_leaves_original_untouched`` and
``test_delete_refused_while_referenced`` publish through the service, which is oaf-api#58's. Their
behaviour is measured here against a **planted** published version and reference, the rows
publish will write (``RealWorkflowsHarness.plant_published``); the suite names turn on with #58.
"""

from collections.abc import AsyncIterator
from datetime import timedelta

import psycopg
import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m01_identity import CURRENT_OPERATION
from oaf_kernel.contracts.m08_workflows import WorkflowSettings
from oaf_kernel.db import scoped_transaction
from oaf_kernel.editlock import LOCK_LEASE
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import to_uuid
from oaf_kernel.pagination import PageParams
from oaf_kernel.testing.m08_workflows import V1_SLUGS, graph, node
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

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


async def _code(awaitable: object) -> str | None:
    try:
        await awaitable  # type: ignore[misc]
    except ApiError as exc:
        return exc.code
    return None


def _hook(*rest: str) -> object:
    return graph(["trigger.webhook:hook", *rest], [("hook", r.split(":")[1]) for r in rest])


async def _created(h: RealWorkflowsHarness, ctx: TenantContext, *rest: str) -> str:
    return (await h.service.create_workflow(ctx, "wf", graph=_hook(*rest))).id  # type: ignore[arg-type]


async def _edit(
    h: RealWorkflowsHarness, ctx: TenantContext, wf: str, **fields: object
) -> str | None:
    change = WorkflowDraftChange(**fields)  # type: ignore[arg-type]
    return await _code(h.service.update_workflow_draft(ctx, wf, h.revision(wf), change))


# --- the lifecycle against a planted published version --------------------------------------


async def test_published_workflow_takes_edits_to_its_next_version(
    harness: RealWorkflowsHarness,
) -> None:
    """OpenAgenticFramework#597: a published workflow's draft is its next version's; its lock is
    taken and its draft written while the planted version stays live."""
    ana = await harness.context("t1", "session", "builder")
    wf = await _created(harness, ana)
    assert await _edit(harness, ana, wf, name="ok") is None
    harness.plant_published(ana, wf)
    assert await _code(harness.service.acquire_lock(ana, wf)) is None
    assert await _edit(harness, ana, wf, name="renamed") is None
    found = await harness.service.get_workflow(ana, wf)
    assert (found.state, found.published_version, found.name) == ("published", 1, "renamed")
    # The database's half: the API login holds no UPDATE on a version, and the trigger refuses
    # one from the owner too.
    with admin(harness.database) as su, pytest.raises(psycopg.errors.InsufficientPrivilege):
        su.execute("UPDATE m08_workflows.workflow_versions SET tests_overridden = true")


async def test_copy_leaves_original_untouched(harness: RealWorkflowsHarness) -> None:
    ana = await harness.context("t1", "session", "builder")
    bo = await harness.context("t1", "session", "builder")
    wf = await _created(harness, ana, "data.filter:keep")
    harness.plant_published(ana, wf)
    # The draft moves on behind the published version (as it would after a stop and edit).
    harness.su.execute(
        'UPDATE m08_workflows.workflows SET graph = \'{"nodes": [], "edges": []}\'::jsonb '
        "WHERE id = %s",
        (harness.row_id(wf),),
    )
    harness.share(ana, wf, bo)
    copied = await harness.service.copy_workflow(bo, wf, None)
    assert copied.id != wf and copied.name == "wf (copy)" and copied.state == "draft"
    assert [n.id for n in copied.graph.nodes] == ["hook", "keep"]  # from the published version
    assert copied.lock is not None and copied.lock.holder == bo.actor.id
    assert await _edit(harness, bo, copied.id, graph=_hook()) is None
    original = await harness.service.get_workflow(ana, wf)
    assert original.state == "published" and original.graph.nodes == []
    assert [
        v.version for v in (await harness.service.list_versions(ana, wf, PageParams())).items
    ] == [1]


async def test_delete_refused_while_referenced(harness: RealWorkflowsHarness) -> None:
    ana = await harness.context("t1", "session", "builder")
    child = await _created(harness, ana)
    harness.plant_published(ana, child)
    parent = await _created(harness, ana)
    harness.plant_reference(ana, parent, child)
    with pytest.raises(ApiError) as refused:
        await harness.service.delete_workflow(ana, child)
    assert refused.value.code == "workflow.referenced" and refused.value.status == 409
    assert refused.value.details == {
        "referrers": [{"kind": "workflow", "id": parent, "version": 1}]
    }
    # Deleting the referrer releases its own pins; then the child goes.
    await harness.service.delete_workflow(ana, parent)
    await harness.service.delete_workflow(ana, child)
    assert await _code(harness.service.get_workflow(ana, child)) == "workflow.not_found"
    # Its version stays: a published version is never deleted.
    row = harness.su.execute(
        "SELECT count(*) FROM m08_workflows.workflow_versions WHERE workflow_id = %s",
        (harness.row_id(child),),
    ).fetchone()
    assert row is not None and row[0] == 1
    assert [t for t, _ in harness.events(child)] == [
        "workflows.workflow.created",
        "workflows.workflow.deleted",
    ]


async def test_versions_read(harness: RealWorkflowsHarness) -> None:
    ana = await harness.context("t1", "session", "builder")
    wf = await _created(harness, ana)
    harness.plant_published(ana, wf)
    version = await harness.service.get_version(ana, wf, 1)
    assert version.frozen.version == 1 and version.published_by == ana.actor.id
    assert await _code(harness.service.get_version(ana, wf, 2)) == "workflow.version_not_found"


# --- events and audit -----------------------------------------------------------------------


async def test_every_draft_change_is_audited_and_only_create_and_delete_emit(
    harness: RealWorkflowsHarness,
) -> None:
    ana = await harness.context("t1", "session", "builder")
    admin_ctx = await harness.context("t1", "session", "admin")
    wf = await _created(harness, ana)
    assert await _edit(harness, ana, wf, name="x") is None
    await harness.service.take_over_lock(admin_ctx, wf)
    await harness.service.delete_workflow(ana, wf)
    actions = {a for a, _ in harness.audit_actions(wf)}
    assert {
        "workflows.workflow.created",
        "workflows.draft.updated",
        "workflows.lock.taken_over",
        "workflows.workflow.deleted",
    } <= actions
    # No event for a draft save (ADR 0008).
    assert [t for t, _ in harness.events(wf)] == [
        "workflows.workflow.created",
        "workflows.workflow.deleted",
    ]


# --- the lock and If-Match ------------------------------------------------------------------


async def test_lock_lease_runs_out_and_another_editor_takes_it(
    harness: RealWorkflowsHarness,
) -> None:
    ana = await harness.context("t1", "session", "builder")
    bo = await harness.context("t1", "session", "builder")
    wf = await _created(harness, ana)
    harness.share(ana, wf, bo)
    with pytest.raises(ApiError) as locked:
        await harness.service.acquire_lock(bo, wf)
    assert locked.value.code == "workflow.locked"
    assert locked.value.details == {"holder": ana.actor.id}
    await harness.advance(LOCK_LEASE + timedelta(seconds=1))
    assert await _edit(harness, ana, wf, name="late") == "workflow.lock_not_held"
    assert (await harness.service.acquire_lock(bo, wf)).holder == bo.actor.id
    assert await _edit(harness, bo, wf, name="mine") is None
    assert await _edit(harness, ana, wf, name="again") == "workflow.locked"


async def test_missing_if_match_is_a_stale_draft(harness: RealWorkflowsHarness) -> None:
    ana = await harness.context("t1", "session", "builder")
    wf = await _created(harness, ana)
    change = WorkflowDraftChange(name="x")
    with pytest.raises(ApiError) as stale:
        await harness.service.update_workflow_draft(ana, wf, None, change)
    assert (stale.value.code, stale.value.status) == ("workflow.stale_draft", 412)


async def test_allowed_host_first_filter_on_create_and_update(
    harness: RealWorkflowsHarness,
) -> None:
    ana = await harness.context("t1", "session", "builder")
    bad = WorkflowSettings(allowed_hosts=["169.254.169.254"])
    refused = harness.service.create_workflow(ana, "wf", settings=bad)
    assert await _code(refused) == "workflow.allowed_host_invalid"
    wf = await _created(harness, ana)
    assert await _edit(harness, ana, wf, settings=bad) == "workflow.allowed_host_invalid"
    ok = WorkflowSettings(allowed_hosts=["api.example.com"])
    assert await _edit(harness, ana, wf, settings=ok) is None


# --- who may reach it -----------------------------------------------------------------------


async def test_another_tenants_workflow_does_not_exist(harness: RealWorkflowsHarness) -> None:
    ana = await harness.context("t1", "session", "builder")
    other = await harness.context("t2", "session", "owner")
    wf = await _created(harness, ana)
    for call in (
        harness.service.get_workflow(other, wf),
        harness.service.update_workflow_draft(other, wf, 1, WorkflowDraftChange(name="x")),
        harness.service.acquire_lock(other, wf),
        harness.service.delete_workflow(other, wf),
        harness.service.copy_workflow(other, wf, None),
    ):
        assert await _code(call) == "workflow.not_found"
    listed = await harness.service.list_workflows(other, None, None, PageParams())
    assert wf not in {w.id for w in listed.items}


async def test_a_builder_without_a_share_cannot_see_it_and_a_viewer_cannot_edit(
    harness: RealWorkflowsHarness,
) -> None:
    ana = await harness.context("t1", "session", "builder")
    stranger = await harness.context("t1", "session", "builder")
    viewer = await harness.context("t1", "session", "viewer")
    wf = await _created(harness, ana)
    assert await _code(harness.service.get_workflow(stranger, wf)) == "workflow.not_found"
    assert await _edit(harness, stranger, wf, name="x") == "workflow.not_found"
    listed = await harness.service.list_workflows(stranger, None, None, PageParams())
    assert wf not in {w.id for w in listed.items}
    harness.share(ana, wf, viewer)
    assert (await harness.service.get_workflow(viewer, wf)).id == wf
    assert await _edit(harness, viewer, wf, name="x") == "auth.forbidden"
    assert await _code(harness.service.take_over_lock(ana, wf)) == "auth.forbidden"


async def test_kinds_each_operation_refuses(harness: RealWorkflowsHarness) -> None:
    job = await harness.context("t1", "job")
    assert await _code(harness.service.create_workflow(job, "wf")) == (
        "auth.credential_kind_not_accepted"
    )
    ana = await harness.context("t1", "session", "builder")
    wf = await _created(harness, ana)
    api_key = await harness.context("t1", "api_key", "builder")
    assert await _code(harness.service.acquire_lock(api_key, wf)) == (
        "auth.credential_kind_not_accepted"
    )


async def test_assistant_run_reaches_only_its_listed_operations(
    harness: RealWorkflowsHarness,
) -> None:
    ana = await harness.context("t1", "session", "builder")
    wf = await _created(harness, ana)
    narrow = await harness.assistant(ana, allowed=frozenset({"getWorkflow"}))
    token = CURRENT_OPERATION.set("updateWorkflowDraft")
    try:
        change = WorkflowDraftChange(name="by the assistant")
        refused = harness.service.update_workflow_draft(narrow, wf, harness.revision(wf), change)
        assert await _code(refused) == "workflow.not_found"
    finally:
        CURRENT_OPERATION.reset(token)


async def test_job_reads_but_never_writes_a_draft(harness: RealWorkflowsHarness) -> None:
    """Section 1: the job credential reads ``workflows`` (``current_published`` under a trigger
    firing) and writes none of the draft tables."""
    ana = await harness.context("t1", "session", "builder")
    wf = await _created(harness, ana)
    job = await harness.context("t1", "job")
    async with scoped_transaction(harness.engine, job) as conn:
        found = (
            await conn.execute(
                text("SELECT count(*) FROM m08_workflows.workflows WHERE id = :id"),
                {"id": harness.row_id(wf)},
            )
        ).scalar_one()
    assert found == 1
    with pytest.raises(DBAPIError, match="row-level security"):
        async with scoped_transaction(harness.engine, job) as conn:
            await conn.execute(
                text(
                    "INSERT INTO m08_workflows.workflows (tenant_id, name, created_by) "
                    "VALUES (CAST(:t AS uuid), 'by a job', 'job')"
                ),
                {"t": _tenant(job)},
            )


def _tenant(ctx: TenantContext) -> str:
    return str(to_uuid(ctx.tenant_id, "ten"))


async def test_purge_refuses_an_unclaimed_tenant_and_the_api_login_cannot_call_it(
    harness: RealWorkflowsHarness,
) -> None:
    ana = await harness.context("t1", "session", "builder")
    await _created(harness, ana)
    with admin(harness.database) as su:
        su.execute("SET ROLE oaf_maint")
        with pytest.raises(psycopg.errors.InsufficientPrivilege, match="not claimed"):
            su.execute("SELECT m08_workflows.purge_tenant_rows(%s)", (_tenant(ana),))
    with admin(harness.database) as su:
        su.execute("SET ROLE oaf_app")
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            su.execute("SELECT m08_workflows.purge_tenant_rows(%s)", (_tenant(ana),))


# --- the catalogue --------------------------------------------------------------------------


async def test_node_kinds_are_the_thirty_v1_kinds_with_their_schemas(
    harness: RealWorkflowsHarness,
) -> None:
    ana = await harness.context("t1", "session", "viewer")
    page = await harness.service.list_node_kinds(ana, None, PageParams(limit=100))
    assert {(k.slug, k.version) for k in page.items} == {(s, 1) for s in V1_SLUGS}
    assert all(k.settings_schema.get("type") == "object" for k in page.items)
    triggers = await harness.service.list_node_kinds(ana, "trigger", PageParams(limit=100))
    assert {k.slug for k in triggers.items} == {s for s in V1_SLUGS if s.startswith("trigger.")}
    first = await harness.service.list_node_kinds(ana, None, PageParams(limit=10))
    assert len(first.items) == 10 and first.next_cursor is not None
    rest = await harness.service.list_node_kinds(
        ana, None, PageParams(limit=100, cursor=first.next_cursor)
    )
    assert len(rest.items) == 20 and not {k.slug for k in first.items} & {
        k.slug for k in rest.items
    }


async def test_draft_problems_come_back_and_the_save_is_kept(harness: RealWorkflowsHarness) -> None:
    ana = await harness.context("t1", "session", "builder")
    created = await harness.service.create_workflow(
        ana, "wf", graph=graph([node("human.approval:ask", deadline_outcome="approve")])
    )
    assert [p.reason for p in created.problems] == [
        "no_entry_trigger",
        "deadline_outcome_not_allowed",
    ]
    again = await harness.service.get_workflow(ana, created.id)
    assert [n.id for n in again.graph.nodes] == ["ask"] and again.problems == created.problems


async def test_no_audit_entry_holds_the_graph_a_token_in_code_source_stays_out(
    harness: RealWorkflowsHarness,
) -> None:
    """oaf-api#504: create, copy and delete audit ids, name, revision and counts, never node
    settings. A token pasted into a code node's source must not outlive the workflow in M13."""
    token = "ghp_" + "Zx9" * 12
    ana = await harness.context("t1", "session", "builder")
    code = node("data.code:code", source=f"def run(item):\n    key = '{token}'\n    return item\n")
    wf = await harness.service.create_workflow(
        ana, "wf", graph=graph(["trigger.webhook:hook", code], [("hook", "code")])
    )
    copied = await harness.service.copy_workflow(ana, wf.id, None)
    await harness.service.delete_workflow(ana, wf.id)
    rows = harness.su.execute(
        "SELECT action, target_id, before, after FROM m13_observability.audit_entries "
        "WHERE target_id = ANY(%s) ORDER BY at, action",
        ([wf.id, copied.id],),
    ).fetchall()
    assert {(r[0], r[1]) for r in rows} >= {
        ("workflows.workflow.created", wf.id),
        ("workflows.workflow.created", copied.id),
        ("workflows.workflow.deleted", wf.id),
    }
    for action, target, before, after in rows:
        assert token not in str(before) + str(after), (action, target)
        for snapshot in (before, after):
            assert snapshot is None or not {"graph", "settings"} & snapshot.keys(), action
    created = {r[1]: r[3] for r in rows if r[0] == "workflows.workflow.created"}
    assert created[wf.id] == {
        "id": wf.id,
        "name": "wf",
        "state": "draft",
        "revision": wf.revision,
        "published_version": None,
        "node_count": 2,
        "edge_count": 1,
    }
    assert created[copied.id] == {
        "id": copied.id,
        "name": "wf (copy)",
        "state": "draft",
        "revision": copied.revision,
        "published_version": None,
        "node_count": 2,
        "edge_count": 1,
        "copied_from": wf.id,
    }
