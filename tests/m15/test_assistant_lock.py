# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The meta assistant's edit lock is its own, not its person's screen's (oaf-api#602).

Over the real M6, M8, M15, M1 and M13, with the assistant's real ``run (on-behalf-of)``
credential, each call serving its operation as M12's gateway binds it. What each test holds:

* the run renews and releases a lock it holds: ``renewAgentLock`` and ``releaseAgentLock``
  asked ``agent.read`` first, which the run is not admitted to while serving either, so both
  were refused ``agent.not_found`` -- and the shipped prompt tells it to release the lock when it
  is done;
* a person with the agent open (viewing takes no lock, oaf-ui#113) does not stop the assistant
  creating, editing after an approval wait longer than the 120 s lease, and publishing;
* its user's Edit then Done (acquire, release) -- the same lock holder -- no longer leaves the
  assistant's next write ``agent.lock_not_held``: the write takes the lock again;
* another person who is editing (holds a live lock) blocks the assistant's draft write and its
  confirmed publish with ``agent.locked`` naming that person, writes nothing, and the approval
  still works once they are done;
* the same for a workflow (M8's lock has the same shape).
"""

from datetime import timedelta
from typing import Any

from oaf_kernel.contracts.m01_identity import serving_operation
from oaf_kernel.editlock import LOCK_LEASE
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import new_id, to_uuid

from oaf_api.m06_agents.types import AgentDraftChange
from tests.m15.harness import _PUBLISHABLE, RealAssistantHarness, code_of
from tests.m15.test_agent_requests import _approved, _publish, _versions
from tests.m15.test_workflow_modes import HOOK, KEEP

#: Longer than the lease: an approval a person takes their time over.
APPROVAL_WAIT = timedelta(seconds=LOCK_LEASE.total_seconds() + 60)


async def _agent(h: RealAssistantHarness) -> tuple[str, str]:
    """A conversation of ``usr_ana`` and an agent its run created (holding its lock)."""
    ana = await h.person("usr_ana", "t1")
    conv = (await h.assistant.start_conversation(ana, "build_agent", None)).id
    agent = (await h.forward_call(conv, "createAgent")).target_id
    assert agent is not None
    return conv, agent


async def _assistant_edit(h: RealAssistantHarness, conv: str, agent: str, fields: Any) -> int:
    """The box's ``agents.update_draft``: ``updateAgentDraft`` at the revision it read, and no
    lock call before it."""
    run = await h._fresh_run(conv)
    revision = h.agent_revision(agent)
    with serving_operation("updateAgentDraft"):
        done = await h.service.update_agent_draft(
            run, agent, revision, AgentDraftChange.model_validate(fields)
        )
    return int(done.revision)


async def _lock_call(h: RealAssistantHarness, ctx: Any, operation: str, agent: str) -> Any:
    ctx = ctx.model_copy(update={"request_id": new_id("req")})
    with serving_operation(operation):
        match operation:
            case "acquireAgentLock":
                return await h.service.acquire_lock(ctx, agent)
            case "renewAgentLock":
                return await h.service.renew_lock(ctx, agent)
            case "releaseAgentLock":
                return await h.service.release_lock(ctx, agent)
    raise AssertionError(operation)


def _stored_holder(h: RealAssistantHarness, agent: str) -> tuple[str, bool]:
    row = h.su.execute(
        "SELECT holder_user_id, released_at IS NOT NULL FROM m06_agents.edit_locks "
        "WHERE agent_id = %s",
        (to_uuid(agent, "agt"),),
    ).fetchone()
    assert row is not None
    return str(row[0]), bool(row[1])


async def test_the_assistant_renews_and_releases_the_lock_it_holds(
    harness: RealAssistantHarness,
) -> None:
    """Every renewal and release by the assistant's run was ``agent.not_found``: both asked
    ``agent.read`` before ``agent.edit``, and the run serving either is admitted only to
    ``agent.edit``. The prompt told it to release the lock when done, so every build ended with a
    failed ``agents.lock``."""
    conv, agent = await _agent(harness)
    run = await harness._fresh_run(conv)
    acquired = await _lock_call(harness, run, "acquireAgentLock", agent)
    ana = await harness.person("usr_ana", "t1")
    # The run holds as its on-behalf-of user (M06 section 3).
    assert acquired.holder == ana.actor.id
    renewed = await _lock_call(harness, run, "renewAgentLock", agent)
    assert renewed.holder == ana.actor.id
    await _lock_call(harness, run, "releaseAgentLock", agent)
    assert _stored_holder(harness, agent)[1] is True
    assert (await harness.service.get_agent(ana, agent)).lock is None


async def test_a_person_viewing_the_agent_does_not_stop_the_assistant_editing_and_publishing(
    harness: RealAssistantHarness,
) -> None:
    """The issue's done-when: the builder open (a person reading the agent, no lock), the
    assistant creates, edits after an approval wait longer than the lease, and publishes, with no
    lock refusal. Before, the edit after the wait was ``agent.lock_not_held``: nothing renewed the
    lease the create took."""
    conv, agent = await _agent(harness)
    ana = await harness.person("usr_ana", "t1")
    await harness.service.get_agent(ana, agent)  # the page is open; viewing takes no lock
    test_run = await _approved(harness, conv, "agents.request_test_run", agent)
    assert test_run
    await harness.advance(APPROVAL_WAIT)
    await harness.service.get_agent(ana, agent)
    await _assistant_edit(harness, conv, agent, dict(_PUBLISHABLE))
    await harness.advance(APPROVAL_WAIT)
    publish = await _approved(harness, conv, "agents.request_publish", agent)
    await harness.advance(APPROVAL_WAIT)
    published = await _publish(harness, conv, agent, publish)
    assert published.version == 1 and _versions(harness, agent) == 1


async def test_the_users_done_no_longer_breaks_the_assistants_next_write(
    harness: RealAssistantHarness,
) -> None:
    """The assistant and its user are one lock holder (M06 section 3), so the user's Done
    (``releaseAgentLock``) freed the lock the assistant had just taken, and its next write was
    ``agent.lock_not_held``. Its write now takes the lock again."""
    conv, agent = await _agent(harness)
    ana = await harness.person("usr_ana", "t1")
    run = await harness._fresh_run(conv)
    await _lock_call(harness, run, "acquireAgentLock", agent)
    # The person presses Edit, saves, and presses Done.
    await harness.person_call("usr_ana", agent, {"prompt": "by hand"})
    await _lock_call(harness, ana, "releaseAgentLock", agent)
    taken = harness.audit_of(agent).count(("agents.lock.acquired", "assistant"))
    revision = await _assistant_edit(harness, conv, agent, {"guidelines": "by the assistant"})
    assert revision == harness.agent_revision(agent)
    assert _stored_holder(harness, agent) == (ana.actor.id, False)
    # The write itself took the lock, and audited it as an acquire.
    assert harness.audit_of(agent).count(("agents.lock.acquired", "assistant")) == taken + 1


async def test_another_person_editing_blocks_the_assistant_with_a_clear_refusal(
    harness: RealAssistantHarness,
) -> None:
    """Another person holds a live lock (they are editing): the assistant's draft write and its
    confirmed publish are ``agent.locked`` naming that person, nothing is written, and the same
    approval publishes once they are done. Taking the lock never takes a live one."""
    conv, agent = await _agent(harness)
    await harness._make_publishable(await harness._fresh_run(conv), agent)
    publish = await _approved(harness, conv, "agents.request_publish", agent)
    admin = await harness.person("usr_adm", "t1", role="admin")
    await harness.advance(APPROVAL_WAIT)
    with serving_operation("takeOverAgentLock"):
        await harness.service.take_over_lock(admin, agent)
    before = harness.agent_revision(agent)
    try:
        await _assistant_edit(harness, conv, agent, {"prompt": "over the person's edit"})
    except ApiError as exc:
        assert exc.code == "agent.locked"
        assert exc.details == {"holder": admin.actor.id}
    else:
        raise AssertionError("the assistant wrote while another person was editing")
    assert harness.agent_revision(agent) == before
    assert await code_of(_publish(harness, conv, agent, publish)) == "agent.locked"
    assert _versions(harness, agent) == 0
    assert harness.pending.state(publish) == "approved"
    assert _stored_holder(harness, agent) == (admin.actor.id, False)
    # Done: the approved publish goes through with the same approval.
    await _lock_call(harness, admin, "releaseAgentLock", agent)
    published = await _publish(harness, conv, agent, publish)
    assert published.version == 1


# --- workflows: M8's lock has the same shape ---------------------------------------------


async def _workflow(h: RealAssistantHarness) -> tuple[str, str, int]:
    await h.enable_workflows()
    ana = await h.person("usr_ana", "t1")
    conv = (await h.assistant.start_conversation(ana, "build_workflow", None)).id
    made = await h.tool(
        conv, "workflows.create", name="Leads", graph={"nodes": [HOOK], "edges": []}
    )
    assert made.error_code is None, made.error_code
    return conv, str(made.value["id"]), int(made.value["revision"])


async def test_a_workflow_edit_after_an_approval_wait_still_succeeds(
    harness: RealAssistantHarness,
) -> None:
    """The assistant's workflow edit after a wait longer than the lease takes the lock instead
    of being refused ``workflow.lock_not_held``."""
    conv, wf, revision = await _workflow(harness)
    await harness.read_workflow("usr_ana", wf)
    await harness.advance(APPROVAL_WAIT)
    done = await harness.tool(
        conv, "workflows.add_node", workflow_id=wf, if_match=revision, graph=_graph()
    )
    assert done.error_code is None, done.error_code
    assert (await harness.read_workflow("usr_ana", wf))["revision"] == revision + 1


async def test_another_person_editing_a_workflow_blocks_the_assistant(
    harness: RealAssistantHarness,
) -> None:
    conv, wf, revision = await _workflow(harness)
    admin = await harness.person("usr_adm", "t1", role="admin")
    with serving_operation("takeOverWorkflowLock"):
        await harness.workflows.take_over_lock(admin, wf)
    refused = await harness.tool(
        conv, "workflows.add_node", workflow_id=wf, if_match=revision, graph=_graph()
    )
    assert refused.error_code == "workflow.locked"
    assert harness.draft_revision(wf) == revision
    with serving_operation("releaseWorkflowLock"):
        await harness.workflows.release_lock(admin, wf)
    done = await harness.tool(
        conv, "workflows.add_node", workflow_id=wf, if_match=revision, graph=_graph()
    )
    assert done.error_code is None, done.error_code


def _graph() -> dict[str, Any]:
    return {"nodes": [HOOK, KEEP], "edges": []}
