# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The meta assistant's agent publish and test runs, only through an approved action (M06
section 3, R14, R26; oaf-api#52 with the box's request tools, oaf-box#6).

Over the real M6, M15, M1 and M13, with M9's pending actions as ``StubPendingActions``. What each
test holds:

* the run's ``startAgentTestRun`` with no approved action, or with one M9 does not admit for that
  call (another operation's, another agent's, one already used), freezes **no** snapshot and
  starts no run: the approval is checked in the snapshot's own transaction, and used up only once
  M9 has started the run, so a refused start leaves it usable (OpenAgenticFramework#76);
* an approved action is used once, and a robot-only change (metadata, no new revision) does not
  make it stale;
* a draft that moved after the approval is not what runs: a test run is refused and freezes
  nothing, and a publish at the approved revision is ``agent.stale_draft``;
* a refused publish writes no version;
* an approved publish takes its user's lock when the lease lapsed during the approval, and never
  another user's live lock (OpenAgenticFramework#76).
"""

from datetime import timedelta
from typing import Any

from oaf_kernel.contracts.m01_identity import serving_operation
from oaf_kernel.editlock import LOCK_LEASE
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import to_uuid

from oaf_api.m06_agents.types import StartAgentTestRunRequest
from tests.m15.harness import RealAssistantHarness, code_of


async def _agent(h: RealAssistantHarness) -> tuple[str, str]:
    """A conversation of ``usr_ana`` and an agent its run created and made publishable."""
    ana = await h.person("usr_ana", "t1")
    conv = (await h.assistant.start_conversation(ana, "build_agent", None)).id
    agent = (await h.forward_call(conv, "createAgent")).target_id
    run = await h._fresh_run(conv)
    await h._make_publishable(run, agent)
    return conv, agent


async def _approved(h: RealAssistantHarness, conv: str, tool: str, agent: str) -> str:
    asked = await h.tool(conv, tool, agent_id=agent)
    assert asked.error_code is None and asked.pending_action_id is not None, asked
    await h.person("usr_ana", "t1")
    h.pending.actions[asked.pending_action_id].approved_by = "usr_ana"
    return asked.pending_action_id


async def _test_run(h: RealAssistantHarness, conv: str, agent: str, action: str | None) -> Any:
    run = await h._fresh_run(conv)
    body = StartAgentTestRunRequest(input={"message": "hi"}, approved_action_id=action)
    with serving_operation("startAgentTestRun"):
        return await h.tests.start_test_run(run, agent, body)


def _snapshots(h: RealAssistantHarness, agent: str) -> int:
    row = h.su.execute(
        "SELECT count(*) FROM m06_agents.agent_test_snapshots WHERE agent_id = %s",
        (to_uuid(agent, "agt"),),
    ).fetchone()
    assert row is not None
    return int(row[0])


def _versions(h: RealAssistantHarness, agent: str) -> int:
    row = h.su.execute(
        "SELECT count(*) FROM m06_agents.agent_versions WHERE agent_id = %s",
        (to_uuid(agent, "agt"),),
    ).fetchone()
    assert row is not None
    return int(row[0])


async def test_test_run_without_an_approved_action_freezes_nothing(
    harness: RealAssistantHarness,
) -> None:
    conv, agent = await _agent(harness)
    refused = await code_of(_test_run(harness, conv, agent, None))
    assert refused == "agent.confirmation_required"
    invented = await code_of(_test_run(harness, conv, agent, "pa_01a1f7fc2ce77d0c9562bdf3b09a869a"))
    assert invented == "agent.confirmation_required"
    assert _snapshots(harness, agent) == 0
    assert harness.m9.runs == {}


async def test_approved_action_admits_only_its_operation_and_agent_and_only_once(
    harness: RealAssistantHarness,
) -> None:
    conv, agent = await _agent(harness)
    other = (await harness.forward_call(conv, "createAgent")).target_id
    await harness._make_publishable(await harness._fresh_run(conv), other)
    publish = await _approved(harness, conv, "agents.request_publish", agent)
    # A publish approval does not start a test run of the same agent.
    assert await code_of(_test_run(harness, conv, agent, publish)) == (
        "agent.confirmation_required"
    )
    test_run = await _approved(harness, conv, "agents.request_test_run", agent)
    # A test-run approval for one agent does not start a test run of another.
    assert await code_of(_test_run(harness, conv, other, test_run)) == (
        "agent.confirmation_required"
    )
    assert _snapshots(harness, agent) == 0 and _snapshots(harness, other) == 0
    started = await _test_run(harness, conv, agent, test_run)
    assert started in harness.m9.runs
    assert harness.pending.consumed == [test_run]
    # Used once.
    assert await code_of(_test_run(harness, conv, agent, test_run)) == (
        "agent.confirmation_required"
    )
    assert _snapshots(harness, agent) == 1


async def test_a_draft_that_moved_after_the_approval_does_not_run_or_publish(
    harness: RealAssistantHarness,
) -> None:
    conv, agent = await _agent(harness)
    test_run = await _approved(harness, conv, "agents.request_test_run", agent)
    publish = await _approved(harness, conv, "agents.request_publish", agent)
    approved_at = harness.agent_revision(agent)
    await harness.person_call("usr_ana", agent, {"prompt": "changed by hand"})
    assert await code_of(_test_run(harness, conv, agent, test_run)) == (
        "agent.confirmation_required"
    )
    assert _snapshots(harness, agent) == 0
    run = await harness._fresh_run(conv)
    with serving_operation("publishAgent"):
        stale = harness.service.publish_agent(run, agent, approved_at, approved_action_id=publish)
        assert await code_of(stale) == "agent.stale_draft"
    with serving_operation("publishAgent"):
        moved = harness.service.publish_agent(
            run, agent, harness.agent_revision(agent), approved_action_id=publish
        )
        assert await code_of(moved) == "agent.confirmation_required"
    assert _versions(harness, agent) == 0
    assert harness.pending.consumed == []


async def test_approved_publish_writes_one_version_and_uses_the_action(
    harness: RealAssistantHarness,
) -> None:
    conv, agent = await _agent(harness)
    publish = await _approved(harness, conv, "agents.request_publish", agent)
    done = await harness._confirmed_agent_call(publish)
    assert done.error_code is None, done
    assert _versions(harness, agent) == 1
    assert harness.pending.consumed == [publish]
    assert ("agents.version.published", "assistant") in harness.audit_of(agent)


async def test_a_robot_change_keeps_a_pending_publish_approval_valid(
    harness: RealAssistantHarness,
) -> None:
    """The robot is metadata. A person changing only the robot while a publish
    waits for approval moves no draft revision, so the approval (bound to the revision and the
    draft's content digest) still holds, is used up once and publishes one version. A content
    change instead makes it stale (``test_a_draft_that_moved_after_the_approval_...``)."""
    conv, agent = await _agent(harness)
    publish = await _approved(harness, conv, "agents.request_publish", agent)
    approved_at = harness.agent_revision(agent)
    changed = await harness.person_call("usr_ana", agent, {"avatar_seed": "rbt_" + "2" * 16})
    assert changed.revision_after == approved_at == harness.agent_revision(agent)
    done = await harness._confirmed_agent_call(publish)
    assert done.error_code is None, done
    assert _versions(harness, agent) == 1
    assert harness.pending.consumed == [publish]


class _RefusingStart:
    """M9 refusing to start the test run, as it refused the assistant's ``startAgentTestRun``
    with ``run.child_not_pinned`` (OpenAgenticFramework#76)."""

    def __init__(self, harness: RealAssistantHarness) -> None:
        self._h = harness
        self.refused = 0

    async def start_run(self, ctx: Any, request: Any) -> Any:
        self.refused += 1
        raise ApiError("run.child_not_pinned", status=403)

    async def get_run(self, ctx: Any, run_id: str) -> Any:
        return await self._h.m9.get_run(ctx, run_id)


async def test_an_approval_answered_by_the_act_without_asking_setting_runs(
    harness: RealAssistantHarness,
) -> None:
    """OpenAgenticFramework#572: with the workspace's *act without asking* setting on, M9 answers
    the run's ``assistant_change`` itself (``answered_by_kind`` ``setting``) and lets it be used.
    M6's early check refused it before M9 was asked, because its copy of M9's rule listed only a
    person or an API caller. A deadline's answer is still refused, and freezes nothing."""
    conv, agent = await _agent(harness)
    lapsed = await _approved(harness, conv, "agents.request_test_run", agent)
    harness.pending.actions[lapsed].answered_by_kind = "deadline"
    refused = await code_of(_test_run(harness, conv, agent, lapsed))
    assert refused == "agent.confirmation_required"
    assert _snapshots(harness, agent) == 0 and harness.m9.runs == {}

    test_run = await _approved(harness, conv, "agents.request_test_run", agent)
    harness.pending.actions[test_run].answered_by_kind = "setting"
    started = await _test_run(harness, conv, agent, test_run)
    assert started in harness.m9.runs
    assert harness.pending.consumed == [test_run]
    assert _snapshots(harness, agent) == 1


async def test_a_refused_test_run_start_leaves_the_approval_usable(
    harness: RealAssistantHarness,
) -> None:
    """OpenAgenticFramework#76: the approval was used up when the snapshot was frozen, before M9
    was asked, so every refused start spent it and the run had to ask the person again. It is
    used up only once M9 has started the run, and a retry with the same approval runs."""
    conv, agent = await _agent(harness)
    test_run = await _approved(harness, conv, "agents.request_test_run", agent)
    refusing = _RefusingStart(harness)
    harness.tests.use_runs(refusing)
    assert await code_of(_test_run(harness, conv, agent, test_run)) == "run.child_not_pinned"
    assert refusing.refused == 1
    assert harness.pending.consumed == [] and harness.pending.state(test_run) == "approved"

    harness.tests.use_runs(harness.m9)
    started = await _test_run(harness, conv, agent, test_run)
    assert started in harness.m9.runs
    assert harness.pending.consumed == [test_run]
    # M9's key is the approval's own: one approval is one run, however many requests carry it.
    assert harness.m9.started[-1][1].idempotency_key == f"agent-test-run:{test_run}"
    assert await code_of(_test_run(harness, conv, agent, test_run)) == (
        "agent.confirmation_required"
    )
    assert _snapshots(harness, agent) == 2  # the refused start's and the run's


async def test_an_unapproved_test_run_is_refused_before_m9_is_asked(
    harness: RealAssistantHarness,
) -> None:
    """Using the approval after the start must not start a run the approval would refuse: it is
    checked when the snapshot is frozen, so an open, another call's or a used approval freezes
    nothing and M9 is never asked."""
    conv, agent = await _agent(harness)
    before = len(harness.m9.started)
    asked = await harness.tool(conv, "agents.request_test_run", agent_id=agent)
    assert asked.pending_action_id is not None
    # Not yet answered by a person.
    assert await code_of(_test_run(harness, conv, agent, asked.pending_action_id)) == (
        "agent.confirmation_required"
    )
    publish = await _approved(harness, conv, "agents.request_publish", agent)
    assert await code_of(_test_run(harness, conv, agent, publish)) == (
        "agent.confirmation_required"
    )
    assert _snapshots(harness, agent) == 0 and len(harness.m9.started) == before
    assert harness.pending.consumed == []


def _lock(h: RealAssistantHarness, agent: str) -> tuple[str, bool] | None:
    """The agent's edit lock as stored: its holder and whether it was released."""
    row = h.su.execute(
        "SELECT holder_user_id, released_at IS NOT NULL FROM m06_agents.edit_locks "
        "WHERE agent_id = %s",
        (to_uuid(agent, "agt"),),
    ).fetchone()
    return None if row is None else (str(row[0]), bool(row[1]))


async def _publish(h: RealAssistantHarness, conv: str, agent: str, action: str) -> Any:
    run = await h._fresh_run(conv)
    with serving_operation("publishAgent"):
        return await h.service.publish_agent(
            run, agent, h.agent_revision(agent), approved_action_id=action
        )


async def test_an_approved_publish_takes_the_lock_its_lease_lost_during_the_approval(
    harness: RealAssistantHarness,
) -> None:
    """OpenAgenticFramework#76: nothing renews the 120 s lease while the person approves, so the
    confirmed publish was refused ``agent.lock_not_held`` after any approval round longer than the
    lease. The approval pins the revision and the content hash; the confirmed publish takes the
    lock for its user, as ``acquireAgentLock`` would, and publishes."""
    conv, agent = await _agent(harness)
    ana = await harness.person("usr_ana", "t1")
    publish = await _approved(harness, conv, "agents.request_publish", agent)
    await harness.advance(timedelta(seconds=LOCK_LEASE.total_seconds() + 60))
    acquired = harness.audit_of(agent).count(("agents.lock.acquired", "assistant"))
    published = await _publish(harness, conv, agent, publish)
    assert published.version == 1 and _versions(harness, agent) == 1
    assert harness.pending.consumed == [publish]
    assert _lock(harness, agent) == (ana.actor.id, False)
    assert harness.audit_of(agent).count(("agents.lock.acquired", "assistant")) == acquired + 1


async def test_an_approved_publish_never_takes_another_users_live_lock(
    harness: RealAssistantHarness,
) -> None:
    """Taking the lock keeps the lock's one rule: another user's live lock refuses the confirmed
    publish with ``agent.locked``, nothing is published, and the approval is still unused."""
    conv, agent = await _agent(harness)
    publish = await _approved(harness, conv, "agents.request_publish", agent)
    await harness.advance(timedelta(seconds=LOCK_LEASE.total_seconds() + 60))
    admin = await harness.person("usr_adm", "t1", role="admin")
    with serving_operation("takeOverAgentLock"):
        await harness.service.take_over_lock(admin, agent)
    assert await code_of(_publish(harness, conv, agent, publish)) == "agent.locked"
    assert _versions(harness, agent) == 0
    assert harness.pending.consumed == [] and harness.pending.state(publish) == "approved"
    assert _lock(harness, agent) == (admin.actor.id, False)


async def test_m9_reads_the_snapshot_under_the_assistants_run_only_for_a_test_its_user_may_run(
    harness: RealAssistantHarness,
) -> None:
    """M9 reads the snapshot under the assistant's run credential to start the test run M06
    asked for (OpenAgenticFramework#76; ``get_test_snapshot`` from oaf-orchestrator, with no
    operation served). Admitted as ``startAgentTestRun`` is, ``agent.test`` on the agent for the
    run's user: a snapshot of an agent that user cannot test is ``agent.version_not_found``."""
    conv, agent = await _agent(harness)
    test_run = await _approved(harness, conv, "agents.request_test_run", agent)
    await _test_run(harness, conv, agent, test_run)
    snapshot = harness.m9.started[-1][1].definition.test_snapshot_id
    assert snapshot is not None
    run = await harness._fresh_run(conv)
    assert run.credential == "run" and run.actor.kind == "user"
    frozen = await harness.service.get_test_snapshot(run, snapshot)
    assert frozen.engine_id

    bob = await harness.person("usr_bob", "t1")
    with serving_operation("createAgent"):
        theirs = (await harness.service.create_agent(bob, "Bob's own", None)).id
    await harness._make_publishable(bob, theirs)
    their_snapshot = await harness.service.freeze_draft_for_test(bob, theirs)
    refused = harness.service.get_test_snapshot(await harness._fresh_run(conv), their_snapshot)
    assert await code_of(refused) == "agent.version_not_found"
