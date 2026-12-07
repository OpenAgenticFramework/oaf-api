# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M8's publish and stop over the real database (oaf-api#58): what the kernel suite cannot reach.

The suite's names run in ``tests/contract/test_m08_real.py``. These measure this ticket's rulings
and the parts that need the database or a stand-in told to refuse: the approval used **last**,
inside the version's transaction (P4S-27); M11 refusing after the commit; the lifecycle lock M11
shares; stop's cancel; references kept on delete; modules not bound failing closed; the
approval view; and the frozen graph's quick agent and code node.
"""

import asyncio
import uuid
from collections.abc import AsyncIterator
from typing import Any

import pytest
from oaf_kernel.context import Actor, CredentialKind, TenantContext
from oaf_kernel.contracts.m01_identity import CURRENT_OPERATION
from oaf_kernel.contracts.m08_workflows import (
    Edge,
    WorkflowGraph,
    WorkflowSettings,
    WorkflowVersionRef,
    triggers_card_diff,
    triggers_request_digest,
)
from oaf_kernel.contracts.m09_orchestrator import ConfirmedCall
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import to_uuid
from oaf_kernel.testing.m08_workflows import graph, node
from pydantic import SecretStr

from oaf_api.m06_agents.types import AgentDraftChange
from oaf_api.m08_workflows.service import PostgresWorkflows, _as_person
from oaf_api.m08_workflows.types import WorkflowDraftChange
from tests.dbsupport import Install, admin
from tests.m06.harness import MINIMAL, STUB_MODEL, STUB_PROVIDER, StubEngines, StubModels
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


async def _error(awaitable: object) -> ApiError:
    try:
        await awaitable  # type: ignore[misc]
    except ApiError as exc:
        return exc
    raise AssertionError("expected a refusal")


def _hook(*rest: Any, edges: Any = None) -> WorkflowGraph:
    nodes = ["trigger.webhook:hook", *rest]
    ids = [n.id if not isinstance(n, str) else n.split(":")[1] for n in rest]
    return graph(nodes, edges if edges is not None else [("hook", i) for i in ids])


async def _create(
    h: RealWorkflowsHarness,
    ctx: TenantContext,
    g: WorkflowGraph,
    settings: WorkflowSettings | None = None,
) -> str:
    return (await h.service.create_workflow(ctx, "wf", graph=g, settings=settings)).id


async def _publish(
    h: RealWorkflowsHarness,
    ctx: TenantContext,
    wf: str,
    service: PostgresWorkflows | None = None,
    **kw: Any,
) -> Any:
    token = CURRENT_OPERATION.set("publishWorkflow")
    try:
        return await (service or h.service).publish_workflow(ctx, wf, h.revision(wf), **kw)
    finally:
        CURRENT_OPERATION.reset(token)


async def _approve(
    h: RealWorkflowsHarness, run: TenantContext, wf: str, user: TenantContext
) -> str:
    """The approval view M9 records, then a person's approval (the stand-in holds both)."""
    revision = h.revision(wf)
    # Read as the run's user: the view of one revision is the same whoever asks, and M1 does not
    # yet admit the assistant's run to ``workflow.read`` (its run scope is ``pinned_child``; a
    # follow-up in the pull request).
    view = await h.service.approval_view(user, wf, revision)
    call = ConfirmedCall(
        operation_id="publishWorkflow", target_kind="workflow", target_id=wf, revision=revision
    )
    return h.orchestrator.approve(run, call, view.content_hash)


async def _parent_with_pins(h: RealWorkflowsHarness, ctx: TenantContext) -> tuple[str, str, str]:
    """A draft that pins an agent and a sub-workflow (both published): parent, agent, child."""
    agent = await h.published_agent(ctx)
    child = await _create(h, ctx, graph(["trigger.workflow:entry"]))
    await _publish(h, ctx, child)
    parent = await _create(
        h,
        ctx,
        _hook(
            node("agent.published:agent", agent_id=agent),
            node("logic.subworkflow:child", workflow_id=child),
            edges=[("hook", "agent"), ("agent", "child")],
        ),
    )
    return parent, agent, child


# --- the approval, used last inside the version's transaction (P4S-27) ----------------------------


class _AgentsReadAsPerson:
    """M6 with its ``current_published`` answered for ``person``: M1 admits the assistant's run
    only to ``workflow.publish`` while it serves ``publishWorkflow``, so its own read of an agent
    is refused (a follow-up in the pull request). Everything else is the real M6, under the
    run's credential -- the agent references are written in M8's transaction as the run."""

    def __init__(self, agents: Any, person: TenantContext) -> None:
        self._agents = agents
        self._person = person

    async def current_published(self, ctx: TenantContext, agent_id: str) -> Any:
        return await self._agents.current_published(self._person, agent_id)

    async def get_frozen(self, ctx: TenantContext, ref: Any) -> Any:
        return await self._agents.get_frozen(self._person, ref)

    async def add_references_in(self, *args: Any) -> None:
        await self._agents.add_references_in(*args)

    async def newer_versions(self, ctx: TenantContext, refs: Any) -> Any:
        return await self._agents.newer_versions(ctx, refs)


async def test_refused_approval_rolls_back_the_version_and_every_reference(
    harness: RealWorkflowsHarness,
) -> None:
    """M9 refusing the approved action -- the last call before the commit -- leaves no version,
    no agent reference in M6, no trigger call, no event and the workflow a draft; the same
    approval then publishes once M9 accepts it, because it was never used."""
    ana = await harness.context("t1", "session", "builder")
    agent = await harness.published_agent(ana)
    wf = await _create(harness, ana, _hook(node("agent.published:agent", agent_id=agent)))
    service = harness.build(agents=_AgentsReadAsPerson(harness.agents, ana))
    run = await harness.assistant(ana)
    action = await _approve(harness, run, wf, ana)
    revision = harness.revision(wf)

    harness.orchestrator.fail_next("consume_approved_action", "pending_action.already_used")
    refused = await _code(_publish(harness, run, wf, service, approved_action_id=action))
    assert refused == "pending_action.already_used"
    assert harness.versions(wf) == []
    assert harness.references(wf) == []
    assert harness.triggers.toggles == []
    assert [t for t, _ in harness.events(wf)] == ["workflows.workflow.created"]
    assert not harness.orchestrator.actions[action]["used"]
    assert (await harness.service.get_workflow(ana, wf)).state == "draft"
    assert harness.revision(wf) == revision

    published = await _publish(harness, run, wf, service, approved_action_id=action)
    assert published.version == 1
    assert harness.orchestrator.actions[action]["used"]
    assert harness.references(wf) == [(str(harness.agents_row(agent)), 1)]


async def test_approval_names_the_published_revision_and_the_whole_draft(
    harness: RealWorkflowsHarness,
) -> None:
    """The approval is consumed for ``publishWorkflow`` on this workflow at the revision being
    published, with the content hash ``approval_view`` gave; a different action, or one already
    used, is refused and publishes nothing."""
    ana = await harness.context("t1", "session", "builder")
    wf = await _create(harness, ana, _hook())
    run = await harness.assistant(ana)
    other = await _create(harness, ana, _hook())
    elsewhere = await _approve(harness, run, other, ana)
    assert await _code(_publish(harness, run, wf, approved_action_id=elsewhere)) == (
        "pending_action.not_approved"
    )
    assert await _code(_publish(harness, run, wf, approved_action_id="pa_unknown")) == (
        "pending_action.not_approved"
    )
    assert harness.versions(wf) == []
    action = await _approve(harness, run, wf, ana)
    assert (await _publish(harness, run, wf, approved_action_id=action)).version == 1
    assert harness.orchestrator.consumed == [action]


async def test_assistant_publish_needs_an_approval_and_m9(harness: RealWorkflowsHarness) -> None:
    """From the assistant's run: no approved action is ``workflow.confirmation_required``; with
    no M9 bound the publish is refused (503), never published unconfirmed."""
    ana = await harness.context("t1", "session", "builder")
    wf = await _create(harness, ana, _hook())
    run = await harness.assistant(ana)
    assert await _code(_publish(harness, run, wf)) == "workflow.confirmation_required"
    no_m9 = harness.build(approvals=None)
    assert await _code(_publish(harness, run, wf, no_m9, approved_action_id="pa_x")) == (
        "platform.unavailable"
    )
    assert harness.versions(wf) == []


# --- M11 after the commit -------------------------------------------------------------------------


async def test_m11_refusal_after_commit_answers_its_error_with_the_version(
    harness: RealWorkflowsHarness,
) -> None:
    """M11 refusing ``set_triggers_enabled_for`` after the commit: the answer is M11's code with
    ``version`` and ``triggers_inactive`` in its details, the version stays committed, and no
    published event is written. Stop and publish again repairs it."""
    ana = await harness.context("t1", "session", "builder")
    wf = await _create(harness, ana, _hook())
    harness.triggers.fail_next("trigger.target_not_published")
    exc = await _error(_publish(harness, ana, wf))
    assert exc.code == "trigger.target_not_published"
    assert exc.details == {"version": 1, "triggers_inactive": True}
    assert harness.versions(wf) == [1]
    assert (await harness.service.get_workflow(ana, wf)).state == "published"
    assert [t for t, _ in harness.events(wf)] == ["workflows.workflow.created"]

    await harness.service.stop_workflow(ana, wf)
    await harness.service.acquire_lock(ana, wf)
    assert (await _publish(harness, ana, wf)).version == 2
    assert [t for t, _ in harness.events(wf)][-1] == "workflows.version.published"
    assert [e for t, _, e in harness.triggers.toggles if t == wf] == [True, False, True]


async def test_no_m11_bound_publishes_and_stops_without_a_trigger_call(
    harness: RealWorkflowsHarness,
) -> None:
    ana = await harness.context("t1", "session", "builder")
    service = harness.build(triggers=None)
    wf = await _create(harness, ana, _hook())
    assert (await _publish(harness, ana, wf, service)).version == 1
    assert (await service.stop_workflow(ana, wf)).state == "draft"
    assert harness.triggers.toggles == []


# --- the lifecycle lock shared with M11 -----------------------------------------------------------

_M11_WORKFLOW_LOCK = (
    "SELECT pg_advisory_xact_lock(hashtextextended("
    "'oaf.workflow_lifecycle:' || %s || ':' || %s, 0))"
)


async def _waits_for_m11(
    h: RealWorkflowsHarness, ctx: TenantContext, wf: str, change: object
) -> None:
    """``change`` does not commit while M11 holds the workflow's lifecycle lock, and completes
    once M11's transaction ends. The key is written out as oaf-triggers takes it."""
    tenant = str(to_uuid(ctx.tenant_id, "ten"))
    with admin(h.database) as m11, m11.transaction():
        m11.execute(_M11_WORKFLOW_LOCK, (tenant, wf))
        task = asyncio.ensure_future(change)  # type: ignore[arg-type]
        await asyncio.sleep(1.0)
        assert not task.done(), "the change committed while M11 held the workflow's lock"
    await asyncio.wait_for(task, timeout=10)


async def test_publish_stop_and_delete_wait_for_m11s_hold_on_the_workflow(
    harness: RealWorkflowsHarness,
) -> None:
    ana = await harness.context("t1", "session", "builder")
    wf = await _create(harness, ana, _hook())
    await _waits_for_m11(harness, ana, wf, _publish(harness, ana, wf))
    assert (await harness.service.current_published(ana, wf)).version == 1
    await _waits_for_m11(harness, ana, wf, harness.service.stop_workflow(ana, wf))
    assert await _code(harness.service.current_published(ana, wf)) == "workflow.not_published"
    await _waits_for_m11(harness, ana, wf, harness.service.delete_workflow(ana, wf))
    assert await _code(harness.service.get_workflow(ana, wf)) == "workflow.not_found"

    # A hold keyed on another tenant is not this workflow's lock: the key carries the tenant.
    other = await _create(harness, ana, _hook())
    with admin(harness.database) as m11, m11.transaction():
        m11.execute(_M11_WORKFLOW_LOCK, (str(uuid.uuid4()), other))
        await asyncio.wait_for(_publish(harness, ana, other), timeout=10)


# --- stop -----------------------------------------------------------------------------------------


async def test_stop_with_cancel_running_asks_m9_and_without_m9_changes_nothing(
    harness: RealWorkflowsHarness,
) -> None:
    ana = await harness.context("t1", "session", "builder")
    wf = await _create(harness, ana, _hook())
    await _publish(harness, ana, wf)
    no_m9 = harness.build(runs=None)
    assert await _code(no_m9.stop_workflow(ana, wf, cancel_running=True)) == (
        "platform.unavailable"
    )
    assert (await harness.service.get_workflow(ana, wf)).state == "published"
    assert harness.events(wf)[-1][0] == "workflows.version.published"

    stopped = await harness.service.stop_workflow(ana, wf, cancel_running=True)
    assert stopped.state == "draft" and stopped.published_version is None
    assert harness.orchestrator.cancelled == [("workflow", wf)]
    assert harness.events(wf)[-1] == (
        "workflows.workflow.stopped",
        {"workflow_id": wf, "version": 1, "cancel_running": True},
    )
    # The version stays, readable and pinned where others pin it.
    frozen = await harness.service.get_frozen(ana, WorkflowVersionRef(workflow_id=wf, version=1))
    assert frozen.version == 1


async def test_stop_cancels_runs_even_when_m11_refuses(harness: RealWorkflowsHarness) -> None:
    """M11 refusing to switch the triggers off after the stop committed does not skip the
    cancel: M9 is still asked, and the answer is M11's code with ``stopped`` and the count."""
    ana = await harness.context("t1", "session", "builder")
    wf = await _create(harness, ana, _hook())
    await _publish(harness, ana, wf)
    harness.triggers.fail_next("trigger.unavailable")
    exc = await _error(harness.service.stop_workflow(ana, wf, cancel_running=True))
    assert exc.code == "trigger.unavailable"
    assert exc.details == {"stopped": True, "cancelled": 2}
    assert harness.orchestrator.cancelled == [("workflow", wf)]
    assert (await harness.service.get_workflow(ana, wf)).state == "draft"


async def test_stop_keeps_the_pins_of_the_stopped_version(harness: RealWorkflowsHarness) -> None:
    ana = await harness.context("t1", "session", "builder")
    parent, _, child = await _parent_with_pins(harness, ana)
    await _publish(harness, ana, parent)
    pins = harness.references(parent)
    await harness.service.stop_workflow(ana, parent)
    assert harness.references(parent) == pins
    await harness.service.stop_workflow(ana, child)
    assert await _code(harness.service.delete_workflow(ana, child)) == "workflow.referenced"


# --- references on delete (oaf-api#58 ruling) -----------------------------------------------------


async def test_delete_releases_the_references_of_its_published_versions(
    harness: RealWorkflowsHarness,
) -> None:
    """Deleting the parent releases its published versions' pins, in M8 and in M6, in the
    delete's transaction (coordinator ruling: the kernel suite wins, matching M06's
    deleteAgent). The child it pinned can then be deleted; stopping alone keeps the pins."""
    ana = await harness.context("t1", "session", "builder")
    parent, agent, child = await _parent_with_pins(harness, ana)
    await _publish(harness, ana, parent)
    assert len(harness.references(parent)) == 2
    await harness.service.stop_workflow(ana, child)
    assert await _code(harness.service.delete_workflow(ana, child)) == "workflow.referenced"
    await harness.service.delete_workflow(ana, parent)
    assert harness.references(parent) == []
    assert await _code(harness.service.delete_workflow(ana, child)) is None
    # The agent is no longer pinned either: M6 lets it go.
    await harness.agents.stop_agent(ana, agent)
    assert await _code(harness.agents.delete_agent(ana, agent)) is None


# --- modules not bound fail closed ----------------------------------------------------------------


async def test_a_graph_needing_an_unbound_module_is_refused_not_published(
    harness: RealWorkflowsHarness,
) -> None:
    ana = await harness.context("t1", "session", "builder")
    agent = await harness.published_agent(ana)
    harness.tools.add("http.request", 1)
    cases = [
        ({"agents": None}, _hook(node("agent.published:agent", agent_id=agent))),
        ({"tools": None}, _hook("tool.call:call")),
        (
            {"connections": None},
            _hook(node("tool.call:call", connection_id=harness.connections.add(ana.actor.id))),
        ),
        (
            {"models": None},
            _hook(
                node(
                    "agent.quick:quick",
                    quick_agent={
                        "prompt": "Summarise",
                        "model": {"provider_id": STUB_PROVIDER, "model_name": STUB_MODEL},
                    },
                )
            ),
        ),
    ]
    for unbound, g in cases:
        wf = await _create(harness, ana, g)
        service = harness.build(**unbound)
        assert await _code(_publish(harness, ana, wf, service)) == "platform.unavailable", unbound
        assert harness.versions(wf) == []


async def test_without_the_library_a_graph_with_an_expression_is_refused(
    harness: RealWorkflowsHarness,
) -> None:
    """A service built without the library refuses a graph holding an expression rather than
    freeze it unchecked; with it (as ``app.py`` builds it) the same graph publishes."""
    ana = await harness.context("t1", "session", "builder")
    wf = await _create(harness, ana, _hook(node("data.filter:keep", keep="item.vip")))
    exc = await _error(_publish(harness, ana, wf, harness.build(library=None)))
    assert exc.code == "workflow.graph_invalid"
    assert exc.details == {"cause": "expression.unavailable", "nodes": ["keep"]}
    assert harness.versions(wf) == []
    assert (await _publish(harness, ana, wf)).version == 1


# --- what the frozen graph carries ----------------------------------------------------------------


async def test_quick_agent_is_checked_and_frozen_in_its_node(harness: RealWorkflowsHarness) -> None:
    """``test_quick_agent_run_names_workflow_version_and_node``'s frozen half: the quick agent is
    in its node's settings of the version a ``DefinitionRef(kind="quick_agent", …)`` names. A model
    M4 does not have, or a setting the minimal engine does not take, is
    ``workflow.quick_agent_invalid`` with the node and the cause."""
    ana = await harness.context("t1", "session", "builder")
    model = {"provider_id": STUB_PROVIDER, "model_name": STUB_MODEL}
    # OpenAgenticFramework#769: each refusal names the step, the setting and the rule.
    for quick, named in (
        (
            {"prompt": "Summarise", "model": {**model, "model_name": "nope"}},
            {"cause": "model.not_found", "setting": "quick_agent.model", "reason": "not_found"},
        ),
        (
            {"prompt": "Summarise", "model": model, "settings": {"git": {}}},
            {
                "cause": "engine.setting_unsupported",
                "setting": "quick_agent.settings.git",
                "reason": "unsupported",
                "unsupported": ["git"],
                "supported": ["max_turns"],
            },
        ),
    ):
        bad = await _create(harness, ana, _hook(node("agent.quick:summary", quick_agent=quick)))
        exc = await _error(_publish(harness, ana, bad))
        assert (exc.code, exc.details) == (
            "workflow.quick_agent_invalid",
            {"node_id": "summary", **named},
        )
    wf = await _create(
        harness,
        ana,
        _hook(node("agent.quick:summary", quick_agent={"prompt": "Summarise", "model": model})),
    )
    v = await _publish(harness, ana, wf)
    frozen = await harness.service.get_frozen(
        ana, WorkflowVersionRef(workflow_id=wf, version=v.version)
    )
    assert frozen.node("summary").settings["quick_agent"]["prompt"] == "Summarise"


async def test_a_quick_agent_with_no_engine_to_check_it_on_names_the_rule(
    harness: RealWorkflowsHarness,
) -> None:
    """OpenAgenticFramework#769: a release that ships no minimal engine refuses the step, and the
    refusal says so by its rule rather than by the engine's code alone."""
    ana = await harness.context("t1", "session", "builder")
    model = {"provider_id": STUB_PROVIDER, "model_name": STUB_MODEL}
    wf = await _create(
        harness,
        ana,
        _hook(node("agent.quick:summary", quick_agent={"prompt": "Summarise", "model": model})),
    )
    exc = await _error(_publish(harness, ana, wf, harness.build(engines=StubEngines(()))))
    assert (exc.code, exc.details) == (
        "workflow.quick_agent_invalid",
        {
            "node_id": "summary",
            "cause": "engine.not_found",
            "setting": "quick_agent",
            "reason": "engine_not_found",
        },
    )
    assert harness.versions(wf) == []


async def test_publish_refuses_a_pin_a_snapshot_moved_mid_round(
    harness: RealWorkflowsHarness,
) -> None:
    """P4S-39: the engine pin publish reuses is the **latest** test snapshot's of this revision,
    and freezing a snapshot needs no edit lock -- so one can commit while publish is awaiting M6,
    M5 and M4 in steps 5 to 9, after the pin was read. The row lock in publish's write transaction
    is the first point at which no further snapshot can commit, so the pin is re-read there: a move
    means this round checked the settings against a descriptor that is no longer the one to pin,
    and the answer is ``workflow.stale_draft`` with nothing frozen."""
    ana = await harness.context("t1", "session", "builder")
    model = {"provider_id": STUB_PROVIDER, "model_name": STUB_MODEL}
    # Two minimal versions, so "the pin that was tested" and "the newest the release ships" are
    # different answers and the reuse at the end means something.
    harness.engines.add(MINIMAL.model_copy(update={"version": "2.0.0"}))
    wf = await _create(
        harness,
        ana,
        _hook(node("agent.quick:summary", quick_agent={"prompt": "Summarise", "model": model})),
    )

    class RacingModels(StubModels):
        """M4, and on its first answer a test snapshot of this same revision commits -- which is
        step 6, after the pin was read and before the write transaction."""

        def __init__(self) -> None:
            super().__init__()
            self.planted = 0

        async def get_model(self, ctx: TenantContext, provider_id: str, model_name: str) -> Any:
            if not self.planted:
                self.planted += 1
                harness.plant_test_snapshot(wf, {"summary": MINIMAL.version})
            return await super().get_model(ctx, provider_id, model_name)

    racing = RacingModels()
    exc = await _error(_publish(harness, ana, wf, harness.build(models=racing)))
    assert racing.planted == 1, "the snapshot must land inside the round, or this proves nothing"
    assert (exc.code, exc.status) == ("workflow.stale_draft", 412)
    assert harness.versions(wf) == []
    # Published again with nothing landing in between, it goes through -- and reuses that pin,
    # which is the half that says the re-read is a race check and not a refusal of every publish.
    v = await _publish(harness, ana, wf)
    frozen = await harness.service.get_frozen(
        ana, WorkflowVersionRef(workflow_id=wf, version=v.version)
    )
    assert frozen.quick_agent_engines == {"summary": MINIMAL.version}
    assert MINIMAL.version != "2.0.0", "the pin reused must not also be the newest version"


async def test_code_node_source_is_stored_not_run(harness: RealWorkflowsHarness) -> None:
    """The suite name's publish half (its test-run half is phase 4 Task 7b's): a code node's
    source is frozen as written and nothing runs it."""
    ana = await harness.context("t1", "session", "builder")
    source = "def run(item):\n    raise SystemExit('would stop the platform')\n"
    wf = await _create(harness, ana, _hook(node("data.code:code", source=source)))
    v = await _publish(harness, ana, wf)
    frozen = await harness.service.get_frozen(
        ana, WorkflowVersionRef(workflow_id=wf, version=v.version)
    )
    assert frozen.node("code").settings["source"] == source
    assert frozen.workflow_image_version == "oaf-box:1"


# --- the approval view (R26) ----------------------------------------------------------------------


async def test_approval_view_hashes_the_draft_and_refuses_a_moved_revision(
    harness: RealWorkflowsHarness,
) -> None:
    ana = await harness.context("t1", "session", "builder")
    wf = await _create(harness, ana, _hook("data.code:keep"))
    first = await harness.service.approval_view(ana, wf, 1)
    assert len(first.content_hash) == 64
    assert {(d.target, d.id, d.change) for d in first.diff} >= {
        ("node", "hook", "added"),
        ("node", "keep", "added"),
        ("edge", "hook.main->keep.main", "added"),
    }
    await harness.service.update_workflow_draft(ana, wf, 1, WorkflowDraftChange(name="renamed"))
    assert await _code(harness.service.approval_view(ana, wf, 1)) == (
        "pending_action.changed_since_approval"
    )
    second = await harness.service.approval_view(ana, wf, 2)
    assert second.content_hash != first.content_hash
    # Against the published version, only what changed.
    await _publish(harness, ana, wf)
    await harness.service.stop_workflow(ana, wf)
    await harness.service.acquire_lock(ana, wf)
    revision = harness.revision(wf)
    await harness.service.update_workflow_draft(
        ana, wf, revision, WorkflowDraftChange(graph=_hook())
    )
    third = await harness.service.approval_view(ana, wf, revision + 1)
    assert {(d.target, d.id, d.change) for d in third.diff} == {
        ("node", "keep", "removed"),
        ("edge", "hook.main->keep.main", "removed"),
    }


async def test_section_2_reads_never_cross_the_wall(harness: RealWorkflowsHarness) -> None:
    """Another tenant's workflow answers every section 2 read as one that does not exist."""
    ana = await harness.context("t1", "session", "builder")
    wf = await _create(harness, ana, _hook())
    await _publish(harness, ana, wf)
    ref = WorkflowVersionRef(workflow_id=wf, version=1)
    bo = await harness.context("t2", "session", "owner")
    assert await _code(harness.service.get_frozen(bo, ref)) == "workflow.version_not_found"
    assert await _code(harness.service.trigger_nodes(bo, ref)) == "workflow.version_not_found"
    assert await _code(harness.service.current_published(bo, wf)) == "workflow.not_found"
    assert await _code(harness.service.approval_view(bo, wf, 1)) == "workflow.not_found"
    assert await harness.service.newer_versions(bo, [ref]) == []
    assert await _code(harness.service.newer_versions_of(bo, wf)) == "workflow.not_found"
    assert [(t.node_id, t.kind) for t in await harness.service.trigger_nodes(ana, ref)] == [
        ("hook", "webhook")
    ]


async def test_publish_refuses_task_alone_into_an_agent_with_input_fields(
    harness: RealWorkflowsHarness,
) -> None:
    """OpenAgenticFramework#645, graph rule 12: an agent whose pinned version needs ``title``
    refuses a message, so a draft mapping only ``task`` into its node is refused at publish with
    ``agent_input_missing`` naming the node; mapping ``input`` publishes."""
    ana = await harness.context("t1", "session", "builder")
    agent = await harness.published_agent(ana)
    # ``OAF_AGENT_INPUT_SCHEMA=true``, as ``create_app`` passes it (tests/m06/test_input_schema.py).
    harness.agents._input_schemas = True
    await harness.agents.stop_agent(ana, agent)
    await harness.agents.acquire_lock(ana, agent)
    row = await harness.agents.get_agent(ana, agent)
    schema = {
        "type": "object",
        "properties": {"title": {"type": "string"}},
        "required": ["title"],
    }
    row = await harness.agents.update_agent_draft(
        ana, agent, row.revision, AgentDraftChange(input_schema=schema)
    )
    await harness.agents.publish_agent(ana, agent, row.revision)

    def mapped(field: str, expr: str) -> WorkflowGraph:
        g = _hook(node("agent.published:agent", agent_id=agent), edges=[])
        edge = Edge(
            from_node="hook",
            from_port="main",
            to_node="agent",
            to_port="main",
            mapping={"fields": {field: expr}},
        )
        return g.model_copy(update={"edges": [edge]})

    told = await _create(harness, ana, mapped("task", "item.question"))
    error = await _error(_publish(harness, ana, told))
    assert error.code == "workflow.graph_invalid"
    [problem] = error.details["problems"]
    assert (problem["reason"], problem["node_id"]) == ("agent_input_missing", "agent")
    assert harness.versions(told) == []

    structured = await _create(harness, ana, mapped("input", '{"title": item.title}'))
    assert (await _publish(harness, ana, structured)).version == 1


# --- starting and stopping the live version's triggers (OpenAgenticFramework#657) -----------------

OPERATION = {True: "startWorkflowTriggers", False: "stopWorkflowTriggers"}


async def _set(
    h: RealWorkflowsHarness,
    ctx: TenantContext,
    wf: str,
    enabled: bool,
    version: int = 1,
    service: PostgresWorkflows | None = None,
    **kw: Any,
) -> Any:
    token = CURRENT_OPERATION.set(OPERATION[enabled])
    try:
        return await (service or h.service).set_workflow_triggers(
            ctx, wf, enabled=enabled, version=version, **kw
        )
    finally:
        CURRENT_OPERATION.reset(token)


async def _triggers_card(
    h: RealWorkflowsHarness,
    run: TenantContext,
    wf: str,
    user: TenantContext,
    enabled: bool,
    digest: str | None,
    **kw: Any,
) -> str:
    revision = h.revision(wf)
    view = await h.service.approval_view(user, wf, revision)
    call = ConfirmedCall(
        operation_id=OPERATION[enabled],
        target_kind="workflow",
        target_id=wf,
        revision=revision,
        request_digest=digest,
    )
    return h.orchestrator.approve(run, call, view.content_hash, **kw)


async def test_a_person_stops_and_starts_a_published_workflows_triggers(
    harness: RealWorkflowsHarness,
) -> None:
    ana = await harness.context("t1", "session", "builder")
    wf = await _create(harness, ana, _hook())
    assert await _code(_set(harness, ana, wf, False)) == "workflow.not_published"
    await _publish(harness, ana, wf)
    revision = harness.revision(wf)
    stopped = await _set(harness, ana, wf, False)
    started = await _set(harness, ana, wf, True)
    assert (stopped.version, stopped.enabled, stopped.on) == (1, False, 0)
    assert (started.version, started.enabled, started.on) == (1, True, 1)
    assert harness.triggers.toggles[-2:] == [(wf, 1, False), (wf, 1, True)]
    assert harness.triggers.operations == [None, "stopWorkflowTriggers", "startWorkflowTriggers"]
    shown = await harness.service.get_workflow(ana, wf)
    assert (shown.state, shown.published_version) == ("published", 1)
    assert harness.revision(wf) == revision
    audited = harness.su.execute(
        "SELECT action FROM m13_observability.audit_entries WHERE target_id = %s ORDER BY seq",
        (wf,),
    ).fetchall()
    assert [a for (a,) in audited][-2:] == [
        "workflows.triggers.stopped",
        "workflows.triggers.started",
    ]
    exc = await _error(_set(harness, ana, wf, False, version=2))
    assert (exc.code, exc.details) == ("workflow.live_version_changed", {"version": 1})
    viewer = await harness.context("t1", "session", "viewer")
    harness.share(ana, wf, viewer)
    assert await _code(_set(harness, viewer, wf, False)) == "auth.forbidden"
    outsider = await harness.context("t2", "session", "builder")
    assert await _code(_set(harness, outsider, wf, False)) == "workflow.not_found"
    assert len(harness.triggers.toggles) == 3


@pytest.mark.parametrize("enabled", [True, False])
async def test_the_assistant_stops_triggers_only_with_an_approval_of_exactly_that(
    harness: RealWorkflowsHarness, enabled: bool
) -> None:
    """No approval; a publish's; the other direction's; another version's; one bound to no version
    (M9 alone would admit it); an unanswered one: each refused and left unused, M11 never asked.
    The right one is used once."""
    ana = await harness.context("t1", "session", "builder")
    wf = await _create(harness, ana, _hook())
    await _publish(harness, ana, wf)
    run = await harness.assistant(ana)
    assert await _code(_set(harness, run, wf, enabled)) == "workflow.confirmation_required"
    digest = triggers_request_digest(1)
    wrong = [
        await _approve(harness, run, wf, ana),
        await _triggers_card(harness, run, wf, ana, not enabled, digest),
        await _triggers_card(harness, run, wf, ana, enabled, triggers_request_digest(2)),
        await _triggers_card(harness, run, wf, ana, enabled, None),
        await _triggers_card(harness, run, wf, ana, enabled, digest, answered=False),
        await _triggers_card(harness, run, wf, ana, enabled, digest, answered_by_kind="deadline"),
    ]
    for action in wrong:
        refused = await _code(_set(harness, run, wf, enabled, approved_action_id=action))
        assert refused == "pending_action.not_approved"
        assert not harness.orchestrator.actions[action]["used"]
    assert len(harness.triggers.toggles) == 1  # the publish's
    good = await _triggers_card(harness, run, wf, ana, enabled, digest)
    done = await _set(harness, run, wf, enabled, approved_action_id=good)
    assert done.enabled is enabled and harness.orchestrator.actions[good]["used"]
    assert harness.triggers.operations[-1] == OPERATION[enabled]
    again = await _code(_set(harness, run, wf, enabled, approved_action_id=good))
    assert again == "pending_action.already_used"
    assert len(harness.triggers.toggles) == 2


async def test_an_assistant_without_the_operation_cannot_touch_triggers(
    harness: RealWorkflowsHarness,
) -> None:
    ana = await harness.context("t1", "session", "builder")
    wf = await _create(harness, ana, _hook())
    await _publish(harness, ana, wf)
    narrow = await harness.assistant(ana, allowed=frozenset({"publishWorkflow", "getWorkflow"}))
    card = await _triggers_card(harness, narrow, wf, ana, False, triggers_request_digest(1))
    refused = await _code(_set(harness, narrow, wf, False, approved_action_id=card))
    assert refused == "auth.forbidden"
    assert not harness.orchestrator.actions[card]["used"]


@pytest.mark.parametrize("enabled", [True, False])
async def test_a_publish_between_the_check_and_the_write_is_refused(
    harness: RealWorkflowsHarness, enabled: bool
) -> None:
    """M11 finds another version live when it writes: answered from a fresh read, nothing audited.
    A version that is still live (M11 could not read it) is not called changed."""
    ana = await harness.context("t1", "session", "builder")
    wf = await _create(harness, ana, _hook())
    await _publish(harness, ana, wf)

    publishing: list[asyncio.Task[Any]] = []

    async def publish_then_refuse() -> None:
        # v2 commits now; its own call to M11 waits for the move lock this call holds.
        publishing.append(asyncio.create_task(_publish(harness, ana, wf)))
        for _ in range(100):
            await asyncio.sleep(0.05)
            if harness.versions(wf) == [1, 2]:
                break
        assert harness.versions(wf) == [1, 2] and not publishing[0].done()
        harness.triggers.fail_next("trigger.target_not_published")

    harness.triggers.meanwhile = publish_then_refuse
    exc = await _error(_set(harness, ana, wf, enabled))
    assert (exc.code, exc.details) == ("workflow.live_version_changed", {"version": 2})
    await asyncio.wait_for(publishing[0], 10)
    assert harness.triggers.toggles[-1] == (wf, 2, True)
    harness.triggers.fail_next("trigger.target_not_published")
    assert await _code(_set(harness, ana, wf, enabled, version=2)) == "platform.unavailable"
    harness.triggers.fail_next("trigger.schedule_invalid")
    other = await _error(_set(harness, ana, wf, enabled, version=2))
    assert (other.code, other.details) == ("trigger.schedule_invalid", {"version": 2})
    audited = harness.su.execute(
        "SELECT count(*) FROM m13_observability.audit_entries "
        "WHERE target_id = %s AND action LIKE 'workflows.triggers.%%'",
        (wf,),
    ).fetchone()
    assert audited == (0,)


async def test_a_triggers_change_with_no_m11_uses_no_approval(
    harness: RealWorkflowsHarness,
) -> None:
    ana = await harness.context("t1", "session", "builder")
    wf = await _create(harness, ana, _hook())
    await _publish(harness, ana, wf)
    run = await harness.assistant(ana)
    card = await _triggers_card(harness, run, wf, ana, False, triggers_request_digest(1))
    no_m11 = harness.build(triggers=None)
    refused = await _code(_set(harness, run, wf, False, service=no_m11, approved_action_id=card))
    assert refused == "platform.unavailable"
    assert not harness.orchestrator.actions[card]["used"]


async def test_a_triggers_card_shows_the_published_version_and_is_refused_unbound(
    harness: RealWorkflowsHarness,
) -> None:
    ana = await harness.context("t1", "session", "builder")
    wf = await _create(harness, ana, _hook())

    async def view(operation: str, digest: str | None) -> Any:
        return await harness.service.approval_view(
            ana,
            wf,
            harness.revision(wf),
            confirmed_operation_id=operation,
            request_digest=digest,
        )

    stop, changed = "stopWorkflowTriggers", "pending_action.changed_since_approval"
    assert await _code(view(stop, triggers_request_digest(1))) == changed  # not published
    await _publish(harness, ana, wf)
    card = await view(stop, triggers_request_digest(1))
    assert card.diff == triggers_card_diff(stop, 1)
    plain = await harness.service.approval_view(ana, wf, harness.revision(wf))
    assert card.content_hash == plain.content_hash
    assert await _code(view(stop, None)) == changed
    assert await _code(view(stop, triggers_request_digest(2))) == changed
    refused = await _code(view("publishWorkflow", triggers_request_digest(1)))
    assert refused == "request.validation"
    await harness.service.stop_workflow(ana, wf)
    assert await _code(view(stop, triggers_request_digest(1))) == changed


async def test_a_trigger_stop_waits_for_a_publish_follow_in_flight(
    harness: RealWorkflowsHarness,
) -> None:
    """A publish's call to M11 that is being served finishes before a stop of the same version
    reaches M11, so the delayed follow cannot turn back on what was stopped."""
    ana = await harness.context("t1", "session", "builder")
    wf = await _create(harness, ana, _hook())
    stopping: list[asyncio.Task[Any]] = []

    async def stop_meanwhile() -> None:
        stopping.append(asyncio.create_task(_set(harness, ana, wf, False)))
        await asyncio.sleep(0.5)
        assert not stopping[0].done(), "the stop did not wait for the follow"
        assert harness.triggers.toggles == [(wf, 1, True)]

    harness.triggers.meanwhile = stop_meanwhile
    await _publish(harness, ana, wf)
    stopped = await asyncio.wait_for(stopping[0], 10)
    assert stopped.enabled is False
    assert harness.triggers.toggles == [(wf, 1, True), (wf, 1, False)]


async def test_a_trigger_change_that_cannot_get_the_move_lock_uses_no_approval(
    harness: RealWorkflowsHarness, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A follow that does not end: refused after the wait, M11 not asked, the approval unused."""
    monkeypatch.setattr("oaf_api.m08_workflows.service.TRIGGER_MOVE_WAIT_S", 0.5)
    ana = await harness.context("t1", "session", "builder")
    wf = await _create(harness, ana, _hook())
    await _publish(harness, ana, wf)
    run = await harness.assistant(ana)
    card = await _triggers_card(harness, run, wf, ana, False, triggers_request_digest(1))
    with harness.su.transaction():
        harness.su.execute(
            "SELECT pg_advisory_xact_lock(hashtextextended('oaf.workflow_trigger_move:' || "
            "%s || ':' || %s, 0))",
            (str(to_uuid(ana.tenant_id, "ten")), wf),
        )
        refused = await _code(_set(harness, run, wf, False, approved_action_id=card))
    assert refused == "platform.unavailable"
    assert not harness.orchestrator.actions[card]["used"]
    assert harness.triggers.toggles == [(wf, 1, True)]
    done = await _set(harness, run, wf, False, approved_action_id=card)
    assert done.enabled is False and harness.orchestrator.actions[card]["used"]


async def test_a_draft_edit_while_waiting_for_the_move_lock_makes_the_approval_stale(
    harness: RealWorkflowsHarness,
) -> None:
    """The draft is read again once the lock is held: an approval of the draft as it was before
    the wait is refused, unused, and M11 is not asked."""
    ana = await harness.context("t1", "session", "builder")
    wf = await _create(harness, ana, _hook())
    await _publish(harness, ana, wf)
    run = await harness.assistant(ana)
    card = await _triggers_card(harness, run, wf, ana, False, triggers_request_digest(1))
    with harness.su.transaction():
        harness.su.execute(
            "SELECT pg_advisory_xact_lock(hashtextextended('oaf.workflow_trigger_move:' || "
            "%s || ':' || %s, 0))",
            (str(to_uuid(ana.tenant_id, "ten")), wf),
        )
        waiting = asyncio.create_task(_code(_set(harness, run, wf, False, approved_action_id=card)))
        await asyncio.sleep(0.6)
        assert not waiting.done()
        # Committed with the lock's release.
        harness.su.execute(
            "UPDATE m08_workflows.workflows SET draft_revision = draft_revision + 1 WHERE id = %s",
            (harness.row_id(wf),),
        )
    assert await asyncio.wait_for(waiting, 10) == "pending_action.not_approved"
    assert not harness.orchestrator.actions[card]["used"]
    assert harness.triggers.toggles == [(wf, 1, True)]


# --- M5 is asked for the person the run acts for (OpenAgenticFramework#672 M08 item 1) ------------


async def test_the_assistants_publish_asks_m5_as_its_user(
    harness: RealWorkflowsHarness,
) -> None:
    """R20: ``pin_tools``, ``check_usable`` and ``check_bindable_on_runner`` are asked as the
    run's user, a session. M5 admits a person's credentials only on them, so forwarding the run's
    own credential refused every publish of a workflow with a tool step with
    ``auth.credential_kind_not_accepted``. A connection the user may not use is still refused."""
    ana = await harness.context("t1", "session", "builder")
    bob = await harness.context("t1", "session", "builder")
    harness.tools.add("http.request", 1)
    mine = harness.connections.add(ana.actor.id)
    wf = await _create(harness, ana, _hook(node("tool.call:call", connection_id=mine)))
    run = await harness.assistant(ana)
    action = await _approve(harness, run, wf, ana)
    published = await _publish(harness, run, wf, approved_action_id=action)
    assert published.version == 1
    assert harness.tools.pinned_as == ["session"]
    assert harness.connections.checked_as == ["session"]
    assert harness.connections.checked == [[mine]]

    theirs = harness.connections.add(bob.actor.id)
    other = await _create(harness, ana, _hook(node("tool.call:call", connection_id=theirs)))
    second = await _approve(harness, run, other, ana)
    assert await _code(_publish(harness, run, other, approved_action_id=second)) == (
        "connection.use_forbidden"
    )
    assert harness.versions(other) == []
    assert not harness.orchestrator.actions[second]["used"]


def _ctx(credential: CredentialKind, actor_kind: str) -> TenantContext:
    """A context built directly, to drive ``_as_person`` over kinds M1 does not hand out today."""
    return TenantContext(
        tenant_id="ten_p",
        actor=Actor(kind=actor_kind, id="act_p"),  # type: ignore[arg-type]
        credential=credential,
        credential_hash=SecretStr("planted"),
        source="assistant",
        request_id="req_p",
    )


def test_only_a_run_acting_as_a_user_is_sent_to_m5_as_a_person() -> None:
    """The direction the two tests above do not measure: a context that is **not** the meta
    assistant's ``run (on-behalf-of)`` reaches M5 **unchanged**.

    ``_as_person`` upgrades a ``run`` to ``session`` so M5 will admit it (``PIN_KINDS`` and
    ``KINDS_BY_OPERATION`` carry no ``run``). That upgrade is only ever right for the
    on-behalf-of run, whose actor is already the user it acts for. A ``run`` acting as anything
    else must keep its own credential and let M5 refuse it, rather than be handed a person's
    admission it was never given.

    No ``run`` with a non-user actor reaches M8 today -- M1's ``authorize`` admits a run only on
    behalf of a user -- so this is the local half of a guard whose other half lives in M1. It is
    written here because an upgrade keyed on the credential alone would serve every one of these
    as a person the moment that changes, and nothing else in this suite would notice.

    **Do not replace this with an end-to-end test, and do not delete it as "only a unit test".**
    It is deliberately a direct test of the function, and that is the stronger choice here, not a
    compromise. The claim being guarded is not "this is reachable today" -- it is not reachable,
    and the two tests above already cover every path that is. The claim is that the upgrade stays
    correct on its own terms rather than by reference to an invariant another module owns. A run
    with a non-user actor cannot be driven through the service at all, because ``authorize``
    refuses it before M8 is entered, so an end-to-end version of this case cannot be written and
    would quietly test nothing. Calling the function directly is the only thing that can fail on
    the day M1 widens, which is the day this matters.
    """
    # The one case the upgrade is for: the actor is already the user (R12, R20).
    on_behalf_of = _ctx("run", "user")
    person = _as_person(on_behalf_of)
    assert person.credential == "session"
    # Only the credential changes; the actor, tenant, bearer value and request id are the run's.
    assert person.actor == on_behalf_of.actor
    assert person.tenant_id == on_behalf_of.tenant_id
    assert person.credential_hash.get_secret_value() == "planted"
    assert person.request_id == on_behalf_of.request_id

    # Every other actor a run could carry: handed to M5 as it stands, for M5 to decide.
    for actor_kind in ("run", "assistant", "job", "system", "publisher", "api_key"):
        ctx = _ctx("run", actor_kind)
        assert _as_person(ctx) is ctx, actor_kind
        assert _as_person(ctx).credential == "run", actor_kind

    # And a person's own credential is already a person's: untouched, whatever the actor.
    for credential in ("session", "api_key", "delegation", "job"):
        ctx = _ctx(credential, "user")  # type: ignore[arg-type]
        assert _as_person(ctx) is ctx, credential
