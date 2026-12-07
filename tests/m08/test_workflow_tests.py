# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M8's workflow tests, test snapshots and test runs over the real database (oaf-api#60).

The suite's names run in ``tests/contract/test_m08_real.py``. These measure the issue's two Done
when items directly, and this ticket's rulings: an outcome is the event job's alone (a grant, not
a code path), the cases graded are the snapshot's revision's, a run that ends before its starter
wrote its run id is retried rather than lost, a start that fails leaves nothing pending, an
outcome of an older revision does not count for publish, and the assistant's approval is spent
inside the snapshot's transaction.
"""

import re
from collections.abc import AsyncIterator
from typing import Any

import psycopg
import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m01_identity import CURRENT_OPERATION
from oaf_kernel.contracts.m08_workflows import WorkflowGraph, WorkflowSettings
from oaf_kernel.contracts.m09_orchestrator import ConfirmedCall
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import new_id, to_uuid
from oaf_kernel.pagination import PageParams
from oaf_kernel.testformat import Contains, ExactFields
from oaf_kernel.testing.m08_workflows import graph, node
from oaf_kernel.undo import body_digest

from oaf_api.events.dispatch import M08, agent_run_id, workflow_run_id, workflow_tests
from oaf_api.m08_workflows.consumer import RunNotStartedYet, record_workflow_test_run
from oaf_api.m08_workflows.publish import content_hash
from oaf_api.m08_workflows.tests_runner import request_digest
from oaf_api.m08_workflows.types import (
    StartWorkflowTestRunRequest,
    WorkflowDraftChange,
    WorkflowTestCreate,
    WorkflowTestUpdate,
)
from tests.dbsupport import Install
from tests.m08.harness import RealWorkflowsHarness

OK = [ExactFields(fields={"ok": True})]


@pytest.fixture
async def harness(install: Install, fresh_db: str) -> AsyncIterator[RealWorkflowsHarness]:
    h = RealWorkflowsHarness(install, fresh_db)
    await h.start()
    try:
        yield h
    finally:
        await h.close()


async def _code(awaitable: Any) -> str | None:
    try:
        await awaitable
    except ApiError as exc:
        return exc.code
    return None


def _hook(*ids: str) -> Any:
    return graph(
        ["trigger.webhook:hook", *[f"data.code:{i}" for i in ids]], [("hook", i) for i in ids]
    )


async def _workflow(h: RealWorkflowsHarness, ctx: TenantContext, *ids: str) -> str:
    return (await h.service.create_workflow(ctx, "wf", graph=_hook(*ids))).id


async def _test(
    h: RealWorkflowsHarness, ctx: TenantContext, wf: str, node_id: str | None = None, **kw: Any
) -> str:
    body = WorkflowTestCreate(
        name="t", input={"q": 1}, node_id=node_id, assertions=kw.get("assertions", OK)
    )
    return (await h.tests.create_test(ctx, wf, body)).id


async def _publish(h: RealWorkflowsHarness, ctx: TenantContext, wf: str, **kw: Any) -> Any:
    return await h.service.publish_workflow(ctx, wf, h.revision(wf), **kw)


async def _results(h: RealWorkflowsHarness, ctx: TenantContext, wf: str) -> list[Any]:
    return (await h.tests.list_results(ctx, wf, None, PageParams(limit=50))).items


def _content_hash(h: RealWorkflowsHarness, wf: str) -> str:
    """The draft's content hash, as M9 recorded it at ``createPendingAction``."""
    row = h.su.execute(
        "SELECT name, description, graph, settings FROM m08_workflows.workflows WHERE id = %s",
        (h.row_id(wf),),
    ).fetchone()
    assert row is not None
    return content_hash(
        row[0],
        row[1],
        WorkflowGraph.model_validate(row[2]),
        WorkflowSettings.model_validate(row[3]),
    )


def _snapshots(h: RealWorkflowsHarness) -> int:
    row = h.su.execute("SELECT count(*) FROM m08_workflows.workflow_test_snapshots").fetchone()
    assert row is not None
    return int(row[0])


# --- Done when: a draft edited after a test run starts does not change what that run executes -----


async def test_a_draft_edited_after_a_test_run_starts_does_not_change_it_on_resume(
    harness: RealWorkflowsHarness,
) -> None:
    ctx = await harness.context("t1", "session", "builder")
    wf = await _workflow(harness, ctx, "as_tested")
    started = await harness.tests.start_test_run(ctx, wf, StartWorkflowTestRunRequest(input={}))
    await harness.service.update_workflow_draft(
        ctx, wf, harness.revision(wf), WorkflowDraftChange(graph=_hook("edited"), name="later")
    )
    run = await harness.test_run_context("t1", wf, started.test_snapshot_id)
    for _ in range(2):  # a claim, then a resume
        frozen = await harness.service.get_test_snapshot(run, started.test_snapshot_id)
        assert [n.id for n in frozen.nodes] == ["hook", "as_tested"]
        assert frozen.name == "wf" and frozen.version is None
    # And the row itself can never be rewritten, by anyone.
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        harness.su.execute("UPDATE m08_workflows.workflow_test_snapshots SET frozen = '{}'::jsonb")
    harness.su.rollback()
    # What M9 was asked to run names the snapshot, never a version.
    _, request = harness.m9.started[-1]
    assert request.test and request.definition.version is None
    assert request.definition.test_snapshot_id == started.test_snapshot_id


async def test_a_run_credential_reads_only_its_own_test_runs_snapshot(
    harness: RealWorkflowsHarness,
) -> None:
    ctx = await harness.context("t1", "session", "builder")
    wf = await _workflow(harness, ctx)
    mine = await harness.tests.start_test_run(ctx, wf, StartWorkflowTestRunRequest(input={}))
    other = await harness.tests.start_test_run(ctx, wf, StartWorkflowTestRunRequest(input={}))
    run = await harness.test_run_context("t1", wf, mine.test_snapshot_id)
    assert (await harness.service.get_test_snapshot(run, mine.test_snapshot_id)).nodes
    assert await _code(harness.service.get_test_snapshot(run, other.test_snapshot_id)) == (
        "workflow.snapshot_not_found"
    )
    stranger = await harness.context("t2", "session", "builder")
    assert await _code(harness.service.get_test_snapshot(stranger, mine.test_snapshot_id)) == (
        "workflow.snapshot_not_found"
    )


# --- Done when: publish with a failing test is refused; an override with a reason is audited ------


async def test_publishing_with_a_failing_test_is_refused_and_an_override_is_audited(
    harness: RealWorkflowsHarness,
) -> None:
    ctx = await harness.context("t1", "session", "builder")
    wf = await _workflow(harness, ctx)
    test_id = await _test(harness, ctx, wf)
    started = await harness.tests.run_tests(ctx, wf)
    await harness.end_test_run("t1", started.run_ids[0], output={"ok": False})
    with pytest.raises(ApiError) as refused:
        await _publish(harness, ctx, wf)
    assert refused.value.code == "workflow.tests_failed"
    assert (refused.value.details or {})["failing_tests"] == [test_id]
    assert harness.versions(wf) == []
    version = await _publish(harness, ctx, wf, override_reason="upstream fixed tomorrow")
    assert version.tests_overridden is True
    entry = harness.su.execute(
        "SELECT after FROM m13_observability.audit_entries "
        "WHERE target_id = %s AND action = 'workflows.tests.overridden'",
        (wf,),
    ).fetchone()
    assert entry is not None
    assert entry[0]["reason"] == "upstream fixed tomorrow"
    assert entry[0]["failing_tests"] == [test_id] and entry[0]["version"] == 1
    stored = harness.su.execute(
        "SELECT tests_overridden FROM m08_workflows.workflow_versions WHERE workflow_id = %s",
        (harness.row_id(wf),),
    ).fetchone()
    assert stored == (True,)


async def test_a_passing_outcome_counts_only_at_the_revision_it_was_recorded(
    harness: RealWorkflowsHarness,
) -> None:
    ctx = await harness.context("t1", "session", "builder")
    wf = await _workflow(harness, ctx)
    await _test(harness, ctx, wf)
    started = await harness.tests.run_tests(ctx, wf)
    await harness.end_test_run("t1", started.run_ids[0], output={"ok": True})
    # A draft edit after the passing run: the pass was of another revision.
    await harness.service.update_workflow_draft(
        ctx, wf, harness.revision(wf), WorkflowDraftChange(name="edited")
    )
    assert await _code(_publish(harness, ctx, wf)) == "workflow.tests_failed"
    started = await harness.tests.run_tests(ctx, wf)
    await harness.end_test_run("t1", started.run_ids[0], output={"ok": True})
    assert (await _publish(harness, ctx, wf)).version == 1


async def test_a_test_never_run_or_still_running_does_not_pass(
    harness: RealWorkflowsHarness,
) -> None:
    ctx = await harness.context("t1", "session", "builder")
    wf = await _workflow(harness, ctx)
    await _test(harness, ctx, wf)
    assert await _code(_publish(harness, ctx, wf)) == "workflow.tests_failed"
    await harness.tests.run_tests(ctx, wf)  # pending: no outcome yet
    assert await _code(_publish(harness, ctx, wf)) == "workflow.tests_failed"


# --- only the event job records an outcome --------------------------------------------------------


async def test_the_application_login_cannot_record_an_outcome(
    harness: RealWorkflowsHarness,
) -> None:
    """The grant of ``0002``: ``oaf_app`` may set a pending row's run id and nothing else of
    it, so no code path of the API process can write a pass."""
    ctx = await harness.context("t1", "session", "builder")
    wf = await _workflow(harness, ctx)
    await _test(harness, ctx, wf)
    await harness.tests.run_tests(ctx, wf)
    # Privileges are checked before any row policy, so no scope is needed to be refused.
    with psycopg.connect(harness.install.url("oaf_app", harness.database)) as app:
        for column, value in (("passed", "true"), ("completed_at", "now()"), ("failures", "'[]'")):
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                app.execute(f"UPDATE m08_workflows.workflow_test_results SET {column} = {value}")
            app.rollback()
        # The control: the one column it may set is admitted (and matches no row in scope).
        app.execute("UPDATE m08_workflows.workflow_test_results SET run_id = run_id")
    # And the job refuses any credential but its own, before it reads a row.
    run_id = harness.su.execute(
        "SELECT run_id FROM m08_workflows.workflow_test_results LIMIT 1"
    ).fetchone()
    assert run_id is not None
    with pytest.raises(ApiError) as refused:
        await harness.end_test_run("t1", run_id[0], output={"ok": True}, writer="session")
    assert refused.value.code == "auth.credential_kind_not_accepted"
    assert await _results(harness, ctx, wf) == []


async def test_an_outcome_is_recorded_once_against_the_case_as_it_ran(
    harness: RealWorkflowsHarness,
) -> None:
    ctx = await harness.context("t1", "session", "builder")
    wf = await _workflow(harness, ctx)
    test_id = await _test(harness, ctx, wf)
    started = await harness.tests.run_tests(ctx, wf)
    # The test is edited while its run is going: the run is judged against the case it ran.
    await harness.tests.update_test(
        ctx, wf, test_id, WorkflowTestUpdate(assertions=[ExactFields(fields={"ok": False})])
    )
    assert await harness.end_test_run("t1", started.run_ids[0], output={"ok": True}) == 1
    job = await harness.context("t1", "job")
    again = await record_workflow_test_run(harness.worker, job, harness.m9.runs[started.run_ids[0]])
    assert again == 0
    results = await _results(harness, ctx, wf)
    assert [(r.passed, r.failures) for r in results] == [(True, [])]
    completed = [p for t, p in harness.events(wf) if t == "workflows.test_run.completed"]
    assert completed == [{"workflow_id": wf, "passed": 1, "failed": 0}]


async def test_one_completed_event_per_call_once_every_run_has_ended(
    harness: RealWorkflowsHarness,
) -> None:
    ctx = await harness.context("t1", "session", "builder")
    wf = await _workflow(harness, ctx)
    await _test(harness, ctx, wf)
    await _test(harness, ctx, wf)
    started = await harness.tests.run_tests(ctx, wf)
    first, second = started.run_ids
    await harness.end_test_run("t1", first, output={"ok": True})
    assert [t for t, _ in harness.events(wf) if t == "workflows.test_run.completed"] == []
    await harness.end_test_run("t1", second, status="failed")
    completed = [p for t, p in harness.events(wf) if t == "workflows.test_run.completed"]
    assert completed == [{"workflow_id": wf, "passed": 1, "failed": 1}]
    failed = [r for r in await _results(harness, ctx, wf) if not r.passed]
    assert [r.failures for r in failed] == [["run.run.failed"]]


async def test_an_assertion_on_a_named_node_reads_that_nodes_items(
    harness: RealWorkflowsHarness,
) -> None:
    ctx = await harness.context("t1", "session", "builder")
    wf = await _workflow(harness, ctx, "keep")
    contains = [Contains(path="items.0.email", text="@example.com")]
    await _test(harness, ctx, wf, node_id="keep", assertions=contains)
    started = await harness.tests.run_tests(ctx, wf)
    await harness.end_test_run(
        "t1",
        started.run_ids[0],
        output={"items": [{"email": "nobody"}]},
        node_items={"keep": [{"email": "a@example.com"}]},
    )
    # A node whose items cannot be read fails its test with the refusal, never passes.
    started = await harness.tests.run_tests(ctx, wf)
    await harness.end_test_run("t1", started.run_ids[0], output={"ok": True}, node_items={})
    results = await _results(harness, ctx, wf)
    assert [(r.passed, r.failures) for r in reversed(results)] == [
        (True, []),
        (False, ["run.step_not_found"]),
    ]


async def test_a_run_that_ends_before_its_run_id_is_written_is_retried(
    harness: RealWorkflowsHarness,
) -> None:
    ctx = await harness.context("t1", "session", "builder")
    wf = await _workflow(harness, ctx)
    await _test(harness, ctx, wf)
    started = await harness.tests.run_tests(ctx, wf)
    run_id = started.run_ids[0]
    # As if the run ended between start_run's answer and the run id's write.
    harness.su.execute("UPDATE m08_workflows.workflow_test_results SET run_id = NULL")
    with pytest.raises(RunNotStartedYet):
        await harness.end_test_run("t1", run_id, output={"ok": True})
    harness.su.execute("UPDATE m08_workflows.workflow_test_results SET run_id = %s", (run_id,))
    assert await harness.end_test_run("t1", run_id, output={"ok": True}) == 1


async def test_a_start_that_fails_leaves_nothing_pending(harness: RealWorkflowsHarness) -> None:
    ctx = await harness.context("t1", "session", "builder")
    wf = await _workflow(harness, ctx)
    await _test(harness, ctx, wf)
    await _test(harness, ctx, wf)
    harness.m9.fail_after = 1  # the first run starts, the second does not
    assert await _code(harness.tests.run_tests(ctx, wf)) == "platform.unavailable"
    rows = harness.su.execute(
        "SELECT run_id IS NOT NULL FROM m08_workflows.workflow_test_results"
    ).fetchall()
    assert rows == [(True,)]
    # The started run still records, and the call's completed event is written with it.
    (run_id,) = harness.m9.runs
    assert await harness.end_test_run("t1", run_id, output={"ok": True}) == 1
    assert [p for t, p in harness.events(wf) if t == "workflows.test_run.completed"] == [
        {"workflow_id": wf, "passed": 1, "failed": 0}
    ]


# --- test writes are draft writes -----------------------------------------------------------------


async def test_a_test_write_needs_the_lock_and_moves_the_revision(
    harness: RealWorkflowsHarness,
) -> None:
    ana = await harness.context("t1", "session", "builder")
    wf = await _workflow(harness, ana)
    before = harness.revision(wf)
    test_id = await _test(harness, ana, wf)
    assert harness.revision(wf) == before + 1
    await harness.tests.update_test(ana, wf, test_id, WorkflowTestUpdate(name="renamed"))
    assert harness.revision(wf) == before + 2
    await harness.service.release_lock(ana, wf)
    assert await _code(_test(harness, ana, wf)) == "workflow.lock_not_held"
    assert await _code(harness.tests.delete_test(ana, wf, test_id)) == "workflow.lock_not_held"
    await harness.service.acquire_lock(ana, wf)
    await harness.tests.delete_test(ana, wf, test_id)
    assert (await harness.tests.list_tests(ana, wf, PageParams(limit=10))).items == []


async def test_another_tenants_workflow_is_not_found_before_m9_is_asked(
    harness: RealWorkflowsHarness,
) -> None:
    owner = await harness.context("t1", "session", "builder")
    wf = await _workflow(harness, owner)
    test_id = await _test(harness, owner, wf)
    stranger = await harness.context("t2", "session", "admin")
    body = StartWorkflowTestRunRequest(input={})
    for call in (
        harness.tests.list_tests(stranger, wf, PageParams(limit=10)),
        harness.tests.list_results(stranger, wf, None, PageParams(limit=10)),
        harness.tests.run_tests(stranger, wf),
        harness.tests.start_test_run(stranger, wf, body),
        harness.tests.delete_test(stranger, wf, test_id),
        harness.tests.update_test(stranger, wf, test_id, WorkflowTestUpdate(name="x")),
    ):
        assert await _code(call) == "workflow.not_found"
    assert harness.m9.started == []
    # A test of another of the caller's own workflows is not this workflow's.
    mine = await _workflow(harness, owner)
    assert await _code(harness.tests.delete_test(owner, mine, test_id)) == (
        "workflow_test.not_found"
    )


# --- the assistant's test run ---------------------------------------------------------------------


async def test_the_assistants_test_run_spends_its_approval_inside_the_snapshot(
    harness: RealWorkflowsHarness,
) -> None:
    ana = await harness.context("t1", "session", "builder")
    wf = await _workflow(harness, ana)
    assistant = await harness.assistant(ana)
    token = CURRENT_OPERATION.set("startWorkflowTestRun")
    try:
        body = StartWorkflowTestRunRequest(input={})
        assert await _code(harness.tests.start_test_run(assistant, wf, body)) == (
            "workflow.confirmation_required"
        )
        digest = _content_hash(harness, wf)
        call = ConfirmedCall(
            operation_id="startWorkflowTestRun",
            target_kind="workflow",
            target_id=wf,
            revision=harness.revision(wf),
        )
        stale = harness.orchestrator.approve(assistant, call, "0" * 64)
        refused = StartWorkflowTestRunRequest(input={}, approved_action_id=stale)
        assert await _code(harness.tests.start_test_run(assistant, wf, refused)) == (
            "pending_action.changed_since_approval"
        )
        assert _snapshots(harness) == 0, "a refused approval froze a snapshot"
        approved = harness.orchestrator.approve(assistant, call, digest)
        ok = StartWorkflowTestRunRequest(input={}, approved_action_id=approved)
        started = await harness.tests.start_test_run(assistant, wf, ok)
        assert harness.orchestrator.actions[approved]["used"]
        assert started.test_snapshot_id.startswith("wfs_")
        # Used once.
        assert await _code(harness.tests.start_test_run(assistant, wf, ok)) == (
            "pending_action.already_used"
        )
    finally:
        CURRENT_OPERATION.reset(token)


async def test_an_approved_test_run_is_bound_to_the_input_it_approved(
    harness: RealWorkflowsHarness,
) -> None:
    """The operation, the target and the revision are the same for every input of one draft, so
    an approval that binds no body lets one input be approved and another run (oaf-api#527)."""
    ana = await harness.context("t1", "session", "builder")
    wf = await _workflow(harness, ana)
    assistant = await harness.assistant(ana)
    token = CURRENT_OPERATION.set("startWorkflowTestRun")
    try:
        hash_now = _content_hash(harness, wf)
        approved_input = {"q": "the input a person saw"}
        bound = ConfirmedCall(
            operation_id="startWorkflowTestRun",
            target_kind="workflow",
            target_id=wf,
            revision=harness.revision(wf),
            request_digest=request_digest(StartWorkflowTestRunRequest(input=approved_input)),
        )
        # Another input, the same draft at the same revision: refused, and nothing is frozen or
        # started -- the approval is read inside the snapshot's transaction.
        action = harness.orchestrator.approve(assistant, bound, hash_now)
        other = StartWorkflowTestRunRequest(input={"q": "another input"}, approved_action_id=action)
        assert await _code(harness.tests.start_test_run(assistant, wf, other)) == (
            "pending_action.not_approved"
        )
        assert not harness.orchestrator.actions[action]["used"]
        assert harness.m9.started == []
        assert _snapshots(harness) == 0, "a refused approval froze a snapshot"
        # One field short of the approved input is still another input.
        assert (
            await _code(
                harness.tests.start_test_run(
                    assistant, wf, StartWorkflowTestRunRequest(input={}, approved_action_id=action)
                )
            )
            == "pending_action.not_approved"
        )
        assert _snapshots(harness) == 0
        # The input that was approved runs, and spends the approval once.
        ok = StartWorkflowTestRunRequest(input=approved_input, approved_action_id=action)
        started = await harness.tests.start_test_run(assistant, wf, ok)
        assert [request.input for _, request in harness.m9.started] == [approved_input]
        assert started.test_snapshot_id.startswith("wfs_")
        assert harness.orchestrator.actions[action]["used"]
        assert _snapshots(harness) == 1
    finally:
        CURRENT_OPERATION.reset(token)


async def test_an_approval_answered_by_the_act_without_asking_setting_runs(
    harness: RealWorkflowsHarness,
) -> None:
    """OpenAgenticFramework#572: with the workspace's *act without asking* setting on, M9 answers
    the assistant's ``assistant_change`` itself at creation (``answered_by_kind`` ``setting``) and
    lets the run use it. This module's early check refused it as ``pending_action.not_approved``
    before M9 was asked, because its copy of M9's rule listed only a person or an API caller. A
    deadline's answer is still refused, and nothing is frozen for it."""
    ana = await harness.context("t1", "session", "builder")
    wf = await _workflow(harness, ana)
    assistant = await harness.assistant(ana)
    token = CURRENT_OPERATION.set("startWorkflowTestRun")
    try:
        approved_input = {"name": "Avery"}
        bound = ConfirmedCall(
            operation_id="startWorkflowTestRun",
            target_kind="workflow",
            target_id=wf,
            revision=harness.revision(wf),
            request_digest=request_digest(StartWorkflowTestRunRequest(input=approved_input)),
        )
        hash_now = _content_hash(harness, wf)
        lapsed = harness.orchestrator.approve(
            assistant, bound, hash_now, answered_by_kind="deadline"
        )
        body = StartWorkflowTestRunRequest(input=approved_input, approved_action_id=lapsed)
        assert await _code(harness.tests.start_test_run(assistant, wf, body)) == (
            "pending_action.not_approved"
        )
        assert harness.m9.started == []
        assert _snapshots(harness) == 0, "a deadline's answer froze a snapshot"

        action = harness.orchestrator.approve(
            assistant, bound, hash_now, answered_by_kind="setting"
        )
        body = StartWorkflowTestRunRequest(input=approved_input, approved_action_id=action)
        started = await harness.tests.start_test_run(assistant, wf, body)
        assert started.test_snapshot_id.startswith("wfs_")
        assert [request.input for _, request in harness.m9.started] == [approved_input]
        assert harness.orchestrator.consumed == [action]
        assert _snapshots(harness) == 1
    finally:
        CURRENT_OPERATION.reset(token)


async def test_an_approval_that_binds_no_input_still_runs(
    harness: RealWorkflowsHarness,
) -> None:
    """``request_digest`` is additive (ADR 0021 point 8): an approval that carries none is not
    bound to a body, so the digest this module now sends is not compared and a producer that
    predates the field is not broken."""
    ana = await harness.context("t1", "session", "builder")
    wf = await _workflow(harness, ana)
    assistant = await harness.assistant(ana)
    token = CURRENT_OPERATION.set("startWorkflowTestRun")
    try:
        unbound = ConfirmedCall(
            operation_id="startWorkflowTestRun",
            target_kind="workflow",
            target_id=wf,
            revision=harness.revision(wf),
        )
        assert unbound.request_digest is None
        action = harness.orchestrator.approve(assistant, unbound, _content_hash(harness, wf))
        body = StartWorkflowTestRunRequest(input={"q": 1}, approved_action_id=action)
        started = await harness.tests.start_test_run(assistant, wf, body)
        assert started.test_snapshot_id.startswith("wfs_")
        assert harness.orchestrator.actions[action]["used"]
        # And what the module sent was a digest of this input, not nothing.
        sent = harness.orchestrator.consumed_calls[-1]
        assert sent.request_digest == request_digest(body)
    finally:
        CURRENT_OPERATION.reset(token)


async def test_a_refused_test_run_start_leaves_the_approval_usable(
    harness: RealWorkflowsHarness,
) -> None:
    """oaf-api#594: M9 refused the assistant's start ``run.child_not_pinned`` after the approval
    had been used inside the snapshot's transaction, so the person had to approve again for a run
    that never existed. The approval is now used only once M9 has started the run, and M9's key
    for that start is the approval's, so one approval starts at most one run."""
    ana = await harness.context("t1", "session", "builder")
    wf = await _workflow(harness, ana)
    assistant = await harness.assistant(ana)
    token = CURRENT_OPERATION.set("startWorkflowTestRun")
    try:
        call = ConfirmedCall(
            operation_id="startWorkflowTestRun",
            target_kind="workflow",
            target_id=wf,
            revision=harness.revision(wf),
        )
        action = harness.orchestrator.approve(assistant, call, _content_hash(harness, wf))
        body = StartWorkflowTestRunRequest(input={"q": 1}, approved_action_id=action)
        harness.m9.refuse_next = "run.child_not_pinned"
        assert await _code(harness.tests.start_test_run(assistant, wf, body)) == (
            "run.child_not_pinned"
        )
        assert not harness.orchestrator.actions[action]["used"], "a refused start spent it"
        assert harness.orchestrator.consumed_calls == []
        assert harness.m9.started == []
        # The retry with the same approval runs, and uses it once, at the snapshot's revision.
        started = await harness.tests.start_test_run(assistant, wf, body)
        assert harness.orchestrator.actions[action]["used"]
        assert harness.orchestrator.consumed == [action]
        assert harness.orchestrator.consumed_calls[-1].revision == harness.revision(wf)
        assert harness.orchestrator.consumed_calls[-1].request_digest == request_digest(body)
        assert [r.definition.test_snapshot_id for _, r in harness.m9.started] == [
            started.test_snapshot_id
        ]
        assert harness.m9.keys == [f"workflow-test-run:{action}"] * 2
        # A third request is refused before M9 is asked.
        assert await _code(harness.tests.start_test_run(assistant, wf, body)) == (
            "pending_action.already_used"
        )
        assert len(harness.m9.keys) == 2
    finally:
        CURRENT_OPERATION.reset(token)


async def test_an_unknown_or_unanswered_approval_is_refused_before_m9_is_asked(
    harness: RealWorkflowsHarness,
) -> None:
    """The check refuses as using it would, with one code: an id M9 cannot parse, one it does
    not have, another run's action, an action nobody answered, and an approval of another
    revision are all ``pending_action.not_approved``."""
    ana = await harness.context("t1", "session", "builder")
    wf = await _workflow(harness, ana)
    assistant = await harness.assistant(ana)
    token = CURRENT_OPERATION.set("startWorkflowTestRun")
    try:
        call = ConfirmedCall(
            operation_id="startWorkflowTestRun",
            target_kind="workflow",
            target_id=wf,
            revision=harness.revision(wf),
        )
        digest = _content_hash(harness, wf)
        another_run = await harness.assistant(ana)
        refused = [
            "malformed",
            new_id("pa"),
            harness.orchestrator.approve(another_run, call, digest),
            harness.orchestrator.approve(assistant, call, digest, answered=False),
            # Created on the run by a person, not by the run: consume would refuse it.
            harness.orchestrator.approve(assistant, call, digest, created_by_kind="session"),
        ]
        for action_id in refused:
            body = StartWorkflowTestRunRequest(input={}, approved_action_id=action_id)
            assert await _code(harness.tests.start_test_run(assistant, wf, body)) == (
                "pending_action.not_approved"
            ), action_id
        assert harness.orchestrator.read_actions == refused, "the check did not ask M9"
        # M9 away is not a refusal of the approval: it passes through as itself.
        usable = harness.orchestrator.approve(assistant, call, digest)
        harness.orchestrator.fail_next("get_pending_action", "platform.unavailable")
        away = StartWorkflowTestRunRequest(input={}, approved_action_id=usable)
        assert await _code(harness.tests.start_test_run(assistant, wf, away)) == (
            "platform.unavailable"
        )
        other_revision = ConfirmedCall(
            operation_id="startWorkflowTestRun",
            target_kind="workflow",
            target_id=wf,
            revision=harness.revision(wf) + 1,
        )
        action = harness.orchestrator.approve(assistant, other_revision, _content_hash(harness, wf))
        moved = StartWorkflowTestRunRequest(input={}, approved_action_id=action)
        assert await _code(harness.tests.start_test_run(assistant, wf, moved)) == (
            "pending_action.not_approved"
        )
        assert harness.m9.keys == []
        assert _snapshots(harness) == 0
        assert harness.orchestrator.consumed_calls == []
    finally:
        CURRENT_OPERATION.reset(token)


async def test_m9_reads_the_snapshot_under_the_assistants_run_only_for_a_workflow_its_user_edits(
    harness: RealWorkflowsHarness,
) -> None:
    """M9 reads the snapshot under the assistant's run credential to start the test run as a
    root run for its user (oaf-api#594). Admitted as ``startWorkflowTestRun`` is, for the user."""
    ana = await harness.context("t1", "session", "builder")
    wf = await _workflow(harness, ana)
    snap = (
        await harness.tests.start_test_run(ana, wf, StartWorkflowTestRunRequest(input={}))
    ).test_snapshot_id
    assistant = await harness.assistant(ana)
    frozen = await harness.service.get_test_snapshot(assistant, snap)
    assert frozen.workflow_id == wf
    assert frozen.test_snapshot_id == snap
    # A user who may not edit the workflow: their assistant reads nothing of it.
    viewer = await harness.context("t1", "session", "viewer")
    theirs = await harness.assistant(viewer)
    assert await _code(harness.service.get_test_snapshot(theirs, snap)) == (
        "workflow.snapshot_not_found"
    )


def test_the_request_digest_covers_the_input_and_not_the_action_id() -> None:
    """``approved_action_id`` cannot be digested: it does not exist when the action is created."""
    one = StartWorkflowTestRunRequest(input={"a": 1, "b": [2, 3]})
    again = StartWorkflowTestRunRequest(input={"b": [2, 3], "a": 1}, approved_action_id="pa_x")
    assert request_digest(one) == request_digest(again)
    assert request_digest(one) != request_digest(StartWorkflowTestRunRequest(input={"a": 2}))
    assert request_digest(one) == body_digest({"input": {"a": 1, "b": [2, 3]}})
    assert re.fullmatch(r"[0-9a-f]{64}", request_digest(one))


# --- the worker's consumer ------------------------------------------------------------------------


def test_the_m08_consumer_queues_jobs_for_workflow_runs_only() -> None:
    row = (1, "evt", "run.run.succeeded", None, "run_abc", "workflow")
    assert workflow_run_id(row) == "run_abc" and agent_run_id(row) is None
    assert workflow_run_id((1, "evt", "run.run.failed", None, "run_abc", "agent")) is None
    assert workflow_run_id((1, "evt", "run.run.failed", None)) is None

    async def handler(ctx: TenantContext, event: Any) -> None:
        return None

    dispatch = workflow_tests(handler)
    assert dispatch.consumer == M08 == "m08"
    (subscription,) = dispatch.subscriptions
    assert subscription.needs_subject and subscription.subject_of is workflow_run_id
    assert subscription.types == {
        "run.run.succeeded",
        "run.run.failed",
        "run.run.cancelled",
        "run.run.timed_out",
    }


# --- a test run's input from its trigger (OpenAgenticFramework#612) ------------------------------

FEED_URL = "https://feeds.example.com/news.xml"


def _feed_graph(*ids: str) -> Any:
    """A watcher on an RSS feed, then the given steps."""
    drawn = graph(
        ["trigger.watcher:feed", *[f"data.code:{i}" for i in ids]], [("feed", i) for i in ids]
    )
    nodes = [
        n.model_copy(update={"settings": {"source": "rss", "url": FEED_URL, "interval_s": 300}})
        if n.id == "feed"
        else n
        for n in drawn.nodes
    ]
    return drawn.model_copy(update={"nodes": nodes})


class _Sampler:
    """M11's ``sample_watcher``: the newest item, or the failure planted."""

    def __init__(self, fail: ApiError | None = None) -> None:
        self.fail = fail
        self.calls: list[tuple[str, Any]] = []

    async def sample_watcher(self, ctx: TenantContext, spec: Any) -> Any:
        from datetime import UTC, datetime

        from oaf_kernel.contracts.m11_triggers import TriggerSample

        self.calls.append((ctx.credential, spec))
        if self.fail is not None:
            raise self.fail
        item = {"watcher": {"source": "rss", "item_key": "k1"}, "item": {"title": "Newest post"}}
        return TriggerSample(
            item=item,
            item_key="k1",
            title="Newest post",
            fetched_at=datetime(2026, 11, 28, tzinfo=UTC),
            source="rss",
        )


async def test_test_run_of_a_feed_workflow_uses_the_newest_item(
    harness: RealWorkflowsHarness,
) -> None:
    ctx = await harness.context("t1", "session", "builder")
    wf = (await harness.service.create_workflow(ctx, "feed", graph=_feed_graph("tr"))).id
    sampler = _Sampler()
    harness.tests._triggers = sampler
    started = await harness.tests.start_test_run(ctx, wf, StartWorkflowTestRunRequest())
    # One fetch of the node's own feed, under the person's credential.
    ((kind, spec),) = sampler.calls
    assert (kind, spec.url) == ("session", FEED_URL)
    _, request = harness.m9.started[-1]
    assert request.input["item"]["title"] == "Newest post"
    # The answer names the sample it used.
    assert started.sample is not None
    assert (started.sample.source, started.sample.node_id, started.sample.title) == (
        "trigger",
        "feed",
        "Newest post",
    )


async def test_test_run_sample_fetch_failure_is_trigger_sample_failed_and_starts_nothing(
    harness: RealWorkflowsHarness,
) -> None:
    ctx = await harness.context("t1", "session", "builder")
    wf = (await harness.service.create_workflow(ctx, "feed", graph=_feed_graph("tr"))).id
    refused = ApiError("trigger.sample_failed", status=502, details={"reason": "http_404"})
    harness.tests._triggers = _Sampler(fail=refused)
    before, snapshots = len(harness.m9.started), _snapshots(harness)
    with pytest.raises(ApiError) as failed:
        await harness.tests.start_test_run(ctx, wf, StartWorkflowTestRunRequest())
    assert (failed.value.code, failed.value.status) == ("workflow.trigger_sample_failed", 502)
    assert failed.value.details == {"node_id": "feed", "reason": "http_404"}
    assert len(harness.m9.started) == before
    assert _snapshots(harness) == snapshots


async def test_test_run_with_an_explicit_empty_input_still_runs_it(
    harness: RealWorkflowsHarness,
) -> None:
    ctx = await harness.context("t1", "session", "builder")
    wf = (await harness.service.create_workflow(ctx, "feed", graph=_feed_graph("tr"))).id
    sampler = _Sampler()
    harness.tests._triggers = sampler
    started = await harness.tests.start_test_run(ctx, wf, StartWorkflowTestRunRequest(input={}))
    assert sampler.calls == []
    _, request = harness.m9.started[-1]
    assert request.input == {}
    assert started.sample is not None and started.sample.source == "given"


async def test_test_run_of_a_webhook_workflow_without_input_asks_for_one(
    harness: RealWorkflowsHarness,
) -> None:
    ctx = await harness.context("t1", "session", "builder")
    wf = await _workflow(harness, ctx, "tr")
    with pytest.raises(ApiError) as refused:
        await harness.tests.start_test_run(ctx, wf, StartWorkflowTestRunRequest())
    assert (refused.value.code, refused.value.status) == ("workflow.test_input_required", 422)
    assert refused.value.details == {"node_id": "hook", "kind": "trigger.webhook"}


def test_test_run_trigger_source_digest_binds_the_source_not_an_input() -> None:
    given = StartWorkflowTestRunRequest(input={"q": 1})
    trigger = StartWorkflowTestRunRequest(input_source="trigger")
    # A given input digests exactly as before the amendment.
    assert request_digest(given) == body_digest({"input": {"q": 1}})
    assert request_digest(trigger) == body_digest({"input_source": "trigger"})
    assert request_digest(StartWorkflowTestRunRequest()) == request_digest(trigger)
    # An approval of the trigger's sample never matches a given input, an empty one included.
    assert request_digest(trigger) != request_digest(StartWorkflowTestRunRequest(input={}))
    with pytest.raises(ApiError):
        StartWorkflowTestRunRequest(input={}, input_source="trigger").source()


async def _assistant_feed_test_run(
    harness: RealWorkflowsHarness, ana: TenantContext, wf: str
) -> Any:
    """The assistant's approved test run of ``wf`` from its feed's newest item, as the request
    tool makes it: ``input_source = "trigger"``, under the run serving ``startWorkflowTestRun``."""
    assistant = await harness.assistant(ana)
    body = StartWorkflowTestRunRequest(input_source="trigger")
    call = ConfirmedCall(
        operation_id="startWorkflowTestRun",
        target_kind="workflow",
        target_id=wf,
        revision=harness.revision(wf),
        request_digest=request_digest(body),
    )
    action = harness.orchestrator.approve(assistant, call, _content_hash(harness, wf))
    approved = StartWorkflowTestRunRequest(input_source="trigger", approved_action_id=action)
    token = CURRENT_OPERATION.set("startWorkflowTestRun")
    try:
        return await harness.tests.start_test_run(assistant, wf, approved)
    finally:
        CURRENT_OPERATION.reset(token)


async def test_the_assistants_feed_test_run_samples_the_trigger_and_starts(
    harness: RealWorkflowsHarness,
) -> None:
    """OpenAgenticFramework#627: the assistant's approved test run of a feed workflow, asked for
    from the trigger, was ``workflow.not_found`` three times for the workflow it had just built.
    The draft was read through ``getWorkflow``'s ``workflow.read``, which M1 does not admit to
    the run while it serves ``startWorkflowTestRun``. It must sample the feed and start."""
    ana = await harness.context("t1", "session", "builder")
    wf = (await harness.service.create_workflow(ana, "feed", graph=_feed_graph("tr"))).id
    sampler = _Sampler()
    harness.tests._triggers = sampler
    started = await _assistant_feed_test_run(harness, ana, wf)
    assert started.test_snapshot_id.startswith("wfs_")
    assert started.sample is not None and started.sample.source == "trigger"
    ((kind, _),) = sampler.calls
    assert kind == "run"
    _, request = harness.m9.started[-1]
    assert request.input["item"]["title"] == "Newest post"


async def test_the_assistants_test_run_of_a_published_workflow_runs_its_draft(
    harness: RealWorkflowsHarness,
) -> None:
    """A published workflow can be tested: the run is of its draft, which is the next version
    when it has changes and the published graph when it has none (OpenAgenticFramework#597)."""
    ana = await harness.context("t1", "session", "builder")
    wf = (await harness.service.create_workflow(ana, "feed", graph=_feed_graph("tr"))).id
    await _publish(harness, ana, wf)
    harness.tests._triggers = _Sampler()
    started = await _assistant_feed_test_run(harness, ana, wf)
    assert started.test_snapshot_id.startswith("wfs_")
    definition = harness.m9.started[-1][1].definition
    assert (definition.id, definition.version) == (wf, None)


class _RunWorkflows:
    """M15's ``run_workflows``: the conversation's workflows, as planted."""

    def __init__(self, *ids: str) -> None:
        self.ids = frozenset(ids)

    async def run_workflows(self, ctx: TenantContext) -> frozenset[str]:
        return self.ids if ctx.credential == "run" else frozenset()


@pytest.mark.parametrize("state", ["published", "published_with_changes", "stopped"])
async def test_classify_change_answers_for_the_assistants_target_in_every_state(
    harness: RealWorkflowsHarness, state: str
) -> None:
    """OpenAgenticFramework#627: M9's gate asks ``classify_change`` for every assistant change of
    its ``change_workflow`` target, published, published with a next-version draft, or stopped
    after a publish. It is read bound to the conversation's workflows; with that set unbound (as
    the internal listener had it) it is ``workflow.not_found`` in every state, which is the
    control, and with it bound it answers in every state."""
    ana = await harness.context("t1", "session", "builder")
    wf = await _workflow(harness, ana, "a")
    await _publish(harness, ana, wf)
    if state == "published_with_changes":
        await harness.service.update_workflow_draft(
            ana, wf, harness.revision(wf), WorkflowDraftChange(name="next")
        )
    elif state == "stopped":
        await harness.service.stop_workflow(ana, wf)
    # As the API process declares them: M15's secondary reads, ``getWorkflow`` among the
    # operations the assistant's run may serve.
    from oaf_kernel.contracts.m15_assistant import OPERATION_READS

    from oaf_api.m08_workflows.service import OPERATION_ACTIONS

    harness.m01.registry.declare_operation_reads(OPERATION_READS)
    assistant = await harness.assistant(ana, allowed=frozenset(OPERATION_ACTIONS) | {"getWorkflow"})
    body = {"name": "renamed"}
    harness.service.use_run_workflows(_RunWorkflows())
    assert await _code(
        harness.service.classify_change(assistant, wf, "updateWorkflowDraft", body)
    ) == ("workflow.not_found")
    harness.service.use_run_workflows(_RunWorkflows(wf))
    change = await harness.service.classify_change(assistant, wf, "updateWorkflowDraft", body)
    assert change.ever_published is True
    assert change.revision == harness.revision(wf)


# --- OpenAgenticFramework#649: a passing test reaches an output step ------------------------------


def _hook_to_reply() -> Any:
    return graph(
        ["trigger.webhook:hook", "data.code:keep", "output.respond_webhook:reply"],
        [("hook", "keep"), ("keep", "reply")],
    )


async def _ad_hoc_run(h: RealWorkflowsHarness, ctx: TenantContext, wf: str) -> str:
    started = await h.tests.start_test_run(ctx, wf, StartWorkflowTestRunRequest(input={"q": 1}))
    return started.run_id


def _outcome(h: RealWorkflowsHarness, run_id: str) -> Any:
    return h.su.execute(
        "SELECT outcome, output_nodes FROM m08_workflows.workflow_test_runs WHERE run_id = %s",
        (run_id,),
    ).fetchone()


async def test_a_succeeded_test_that_ran_no_output_step_does_not_unlock_publish(
    harness: RealWorkflowsHarness,
) -> None:
    """The run ended after ``keep`` and never reached ``reply``: ``no_output``, refused at publish
    as ``last_test_no_output`` and reported as a failed last test. A run that reached ``reply``
    passes, and so does one of a workflow with no output step at all."""
    harness.service.plant_before_publish = False  # type: ignore[attr-defined]
    ctx = await harness.context("t1", "session", "builder")
    wf = (await harness.service.create_workflow(ctx, "wf", graph=_hook_to_reply())).id
    empty = await _ad_hoc_run(harness, ctx, wf)
    await harness.end_test_run("t1", empty, output={"items": []}, node_items={"keep": [{}]})
    assert _outcome(harness, empty) == ("no_output", ["reply"])
    with pytest.raises(ApiError) as refused:
        await _publish(harness, ctx, wf)
    assert refused.value.code == "workflow.test_not_passed"
    assert refused.value.details == {"reason": "last_test_no_output", "run_id": empty}
    last = (await harness.service.get_workflow(ctx, wf)).last_test
    assert last is not None and (last.run_id, last.outcome) == (empty, "failed")

    reached = await _ad_hoc_run(harness, ctx, wf)
    await harness.end_test_run("t1", reached, output={"items": []}, node_items={"reply": []})
    assert _outcome(harness, reached) == ("passed", ["reply"])
    assert (await _publish(harness, ctx, wf)).version == 1

    plain = (await harness.service.create_workflow(ctx, "plain", graph=_hook("keep"))).id
    run_id = await _ad_hoc_run(harness, ctx, plain)
    await harness.end_test_run("t1", run_id, output={"items": []})
    assert _outcome(harness, run_id) == ("passed", [])


async def test_an_unreadable_output_step_retries_the_job_and_leaves_the_row_running(
    harness: RealWorkflowsHarness,
) -> None:
    """Nothing unavailable is ever a pass, and a transient refusal is not a verdict either."""
    ctx = await harness.context("t1", "session", "builder")
    wf = (await harness.service.create_workflow(ctx, "wf", graph=_hook_to_reply())).id
    run_id = await _ad_hoc_run(harness, ctx, wf)

    async def unavailable(*_: Any) -> list[Any]:
        raise ApiError("platform.unavailable", status=503)

    harness.m9.get_step_items = unavailable  # type: ignore[method-assign,assignment]
    with pytest.raises(ApiError):
        await harness.end_test_run("t1", run_id, output={"items": []}, node_items={"reply": []})
    assert _outcome(harness, run_id) == ("running", ["reply"])


# --- a test run checks its connections as publish does (OpenAgenticFramework#672 M08 item 1) ------


def _tool_graph(**settings: Any) -> Any:
    """A webhook into one ``tool.call`` node; its default tool is ``http.request`` version 1."""
    return graph(["trigger.webhook:hook", node("tool.call:call", **settings)], [("hook", "call")])


def _snapshot_tool_pins(h: RealWorkflowsHarness, snapshot_id: str) -> list[str]:
    """The node ids the stored snapshot pinned a tool for, read behind the wall."""
    row = h.su.execute(
        "SELECT frozen FROM m08_workflows.workflow_test_snapshots WHERE id = %s",
        (to_uuid(snapshot_id, "wfs"),),
    ).fetchone()
    assert row is not None
    return sorted(row[0]["tool_pins"])


async def test_a_test_run_needs_connection_use_as_publish_does(
    harness: RealWorkflowsHarness,
) -> None:
    """A test run binds a real connection and so uses a real secret, so the freeze asks M5's
    ``check_usable`` exactly as publish does. Measured before this change: it asked nothing, and
    a person without ``connection.use`` could test-run a draft naming someone else's
    connection."""
    ana = await harness.context("t1", "session", "builder")
    bob = await harness.context("t1", "session", "builder")
    harness.tools.add("http.request", 1)
    theirs = harness.connections.add(bob.actor.id)
    wf = (
        await harness.service.create_workflow(ana, "wf", graph=_tool_graph(connection_id=theirs))
    ).id
    body = StartWorkflowTestRunRequest(input={})
    assert await _code(harness.tests.start_test_run(ana, wf, body)) == "connection.use_forbidden"
    assert harness.connections.checked == [[theirs]]
    assert _snapshots(harness) == 0, "a refused connection froze a snapshot"
    assert harness.m9.started == []
    # ``runWorkflowTests`` goes through the same freeze, so it is refused the same way.
    await _test(harness, ana, wf)
    assert await _code(harness.tests.run_tests(ana, wf)) == "connection.use_forbidden"
    assert _snapshots(harness) == 0
    assert await _results(harness, ana, wf) == []

    # Her own connection: the same draft starts.
    mine = harness.connections.add(ana.actor.id)
    await harness.service.update_workflow_draft(
        ana,
        wf,
        harness.revision(wf),
        WorkflowDraftChange(graph=_tool_graph(connection_id=mine)),
    )
    started = await harness.tests.start_test_run(ana, wf, body)
    assert started.test_snapshot_id.startswith("wfs_")
    assert harness.connections.checked[-1] == [mine]
    assert len(harness.m9.started) == 1


async def test_a_test_run_refuses_an_unknown_connection_and_one_that_enters_the_box(
    harness: RealWorkflowsHarness,
) -> None:
    """The two other refusals, raised unchanged: a connection the tenant does not have, and one
    that enters the box on a draft with runner labels (ADR 0017 point 12). The same connection
    with no runner label has no remote runner to enter, so it freezes."""
    ana = await harness.context("t1", "session", "builder")
    harness.tools.add("http.request", 1)
    body = StartWorkflowTestRunRequest(input={})
    gone = (
        await harness.service.create_workflow(
            ana, "gone", graph=_tool_graph(connection_id=new_id("conn"))
        )
    ).id
    assert await _code(harness.tests.start_test_run(ana, gone, body)) == "connection.not_found"
    assert _snapshots(harness) == 0

    box = harness.connections.add(ana.actor.id, enters_box=True)
    remote = (
        await harness.service.create_workflow(
            ana,
            "remote",
            graph=_tool_graph(connection_id=box),
            settings=WorkflowSettings(runner_labels=["eu-west"]),
        )
    ).id
    assert await _code(harness.tests.start_test_run(ana, remote, body)) == (
        "connection.enters_box_on_remote_runner"
    )
    assert harness.connections.bindable_checked == [([box], True)]
    assert _snapshots(harness) == 0
    assert harness.m9.started == []

    local = (
        await harness.service.create_workflow(ana, "local", graph=_tool_graph(connection_id=box))
    ).id
    assert (await harness.tests.start_test_run(ana, local, body)).test_snapshot_id.startswith(
        "wfs_"
    )
    # No runner label, so no runner check was made for it at all.
    assert harness.connections.bindable_checked == [([box], True)]


async def test_without_m5_a_draft_that_binds_a_connection_cannot_be_test_run(
    harness: RealWorkflowsHarness,
) -> None:
    """No M5 port is ``platform.unavailable``, as publish answers it -- never a skipped check.
    A draft that binds no connection makes no M5 connection call at all and freezes without
    one."""
    ana = await harness.context("t1", "session", "builder")
    harness.tools.add("http.request", 1)
    mine = harness.connections.add(ana.actor.id)
    wf = (
        await harness.service.create_workflow(ana, "wf", graph=_tool_graph(connection_id=mine))
    ).id
    service = harness.build(connections=None)
    assert await _code(service.freeze_draft_for_test(ana, wf)) == "platform.unavailable"
    assert _snapshots(harness) == 0

    plain = (await harness.service.create_workflow(ana, "plain", graph=_hook("keep"))).id
    assert (await service.freeze_draft_for_test(ana, plain)).startswith("wfs_")
    started = await harness.tests.start_test_run(ana, plain, StartWorkflowTestRunRequest(input={}))
    assert started.test_snapshot_id.startswith("wfs_")
    assert harness.connections.checked == []


async def test_a_tool_version_that_does_not_exist_is_still_left_out_of_a_test_snapshot(
    harness: RealWorkflowsHarness,
) -> None:
    """The "left out" rule is a tool rule and it stays: a test run of a draft is how a builder
    finds out what is not ready yet, so a tool M5 does not have leaves its node unpinned and the
    run starts. Only ``tool.not_found`` and ``tool.version_not_found`` mean that now."""
    ana = await harness.context("t1", "session", "builder")
    wf = (await harness.service.create_workflow(ana, "wf", graph=_tool_graph())).id
    started = await harness.tests.start_test_run(ana, wf, StartWorkflowTestRunRequest(input={}))
    assert _snapshot_tool_pins(harness, started.test_snapshot_id) == []
    assert len(harness.m9.started) == 1

    harness.tools.add("http.request", 1)
    again = await harness.tests.start_test_run(ana, wf, StartWorkflowTestRunRequest(input={}))
    assert _snapshot_tool_pins(harness, again.test_snapshot_id) == ["call"]


async def test_any_other_tool_refusal_is_raised_rather_than_left_out(
    harness: RealWorkflowsHarness,
) -> None:
    """ "Left out" means those two codes and nothing else. Every other refusal M5 can make --
    a tool the caller may not pin, a credential kind it does not admit, M5 away -- is the freeze's
    answer, because a pin left out of a snapshot for one of those reads as "not built yet" and
    the run then fails at the node for a reason that was never the node's."""
    ana = await harness.context("t1", "session", "builder")
    wf = (await harness.service.create_workflow(ana, "wf", graph=_tool_graph())).id

    class _Refuses:
        def __init__(self, code: str, status: int) -> None:
            self.code, self.status = code, status

        async def pin_tools(self, ctx: TenantContext, refs: Any) -> Any:
            raise ApiError(self.code, status=self.status)

    for code, status in (
        ("auth.forbidden", 403),
        ("auth.credential_kind_not_accepted", 403),
        ("platform.unavailable", 503),
    ):
        service = harness.build(tools=_Refuses(code, status))
        assert await _code(service.freeze_draft_for_test(ana, wf)) == code
        assert _snapshots(harness) == 0


async def test_the_assistants_test_run_asks_m5_as_its_user(
    harness: RealWorkflowsHarness,
) -> None:
    """R20: M5's pins and connection checks are asked for the run's user, as a session, because
    M5 admits a person's credentials only on them. Measured before this change: the freeze sent
    the run's own credential, ``pin_tools`` answered ``auth.credential_kind_not_accepted``, the
    tool loop swallowed it and the snapshot pinned **no tool at all**, silently."""
    ana = await harness.context("t1", "session", "builder")
    bob = await harness.context("t1", "session", "builder")
    harness.tools.add("http.request", 1)
    mine = harness.connections.add(ana.actor.id)
    wf = (
        await harness.service.create_workflow(ana, "wf", graph=_tool_graph(connection_id=mine))
    ).id
    assistant = await harness.assistant(ana)
    token = CURRENT_OPERATION.set("startWorkflowTestRun")
    try:
        body = StartWorkflowTestRunRequest(input={})
        call = ConfirmedCall(
            operation_id="startWorkflowTestRun",
            target_kind="workflow",
            target_id=wf,
            revision=harness.revision(wf),
            request_digest=request_digest(body),
        )
        action = harness.orchestrator.approve(assistant, call, _content_hash(harness, wf))
        started = await harness.tests.start_test_run(
            assistant, wf, body.model_copy(update={"approved_action_id": action})
        )
        # The pin the run's own credential could never have asked for.
        assert _snapshot_tool_pins(harness, started.test_snapshot_id) == ["call"]
        assert harness.tools.pinned_as == ["session"]
        assert harness.connections.checked_as == ["session"]
        assert harness.connections.checked == [[mine]]

        # A connection its user may not use is refused for the assistant too.
        theirs = harness.connections.add(bob.actor.id)
        await harness.service.update_workflow_draft(
            ana,
            wf,
            harness.revision(wf),
            WorkflowDraftChange(graph=_tool_graph(connection_id=theirs)),
        )
        refused = ConfirmedCall(
            operation_id="startWorkflowTestRun",
            target_kind="workflow",
            target_id=wf,
            revision=harness.revision(wf),
            request_digest=request_digest(body),
        )
        second = harness.orchestrator.approve(assistant, refused, _content_hash(harness, wf))
        assert (
            await _code(
                harness.tests.start_test_run(
                    assistant, wf, body.model_copy(update={"approved_action_id": second})
                )
            )
            == "connection.use_forbidden"
        )
        assert not harness.orchestrator.actions[second]["used"]
        assert _snapshots(harness) == 1
    finally:
        CURRENT_OPERATION.reset(token)
