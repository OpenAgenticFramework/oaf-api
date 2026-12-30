# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``undoAssistantChange`` (contract M15 rule 7, rulings R19 and R32; oaf-api#53).

Over the real M15, M6, M8, M1 and M13 (``RealAssistantHarness``). The forward calls are the run's
own M6 and M8 calls under its credential, so each audit entry records the run that wrote it and
M15 records the change from the real ``query_audit``. Undo makes the reversing call through M6's
or M8's own operation under M1's real undo context, bound to the call's body digest and
``If-Match``; ``harness.targets.reversals`` is every reversing call a module accepted.

Two sources of a reversal, and both are held here: an agent edit's comes from M6's audited
``before`` values (the kernel's undo table); a workflow edit's from M8's draft edit history
(``draft_edits``), because M8's audit names fields and never values.
"""

import asyncio
from datetime import timedelta
from typing import Any

import pytest
from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import Actor
from oaf_kernel.contracts.m01_identity import TargetRef, serving_operation
from oaf_kernel.contracts.m15_assistant import ChangeIn
from oaf_kernel.errors import ApiError, error_body
from oaf_kernel.ids import new_id, to_uuid
from oaf_kernel.pagination import PageParams
from oaf_kernel.undo import UNDO_TABLE

from oaf_api.m06_agents.types import AgentDraftChange
from oaf_api.m08_workflows.service import DRAFT_EDITS_KEPT
from oaf_api.m08_workflows.types import WorkflowDraftChange
from oaf_api.m15_assistant import undo
from tests.m15.harness import RealAssistantHarness, code_of
from tests.m15.test_workflow_modes import HOOK, KEEP

SUPERSEDED = "assistant.change_superseded"
NOT_UNDOABLE = "assistant.change_not_undoable"


async def _agent_conversation(h: RealAssistantHarness) -> tuple[Any, Any, Any]:
    ana = await h.person("usr_ana", "t1")
    conv = await h.assistant.start_conversation(ana, "build_agent", None)
    return ana, conv, await h.run_context_of(conv.id)


def _agent_row(h: RealAssistantHarness, agent: str) -> tuple[int, str, str]:
    row = h.su.execute(
        "SELECT draft_revision, state, prompt FROM m06_agents.agents WHERE id = %s",
        (h.row_id(agent),),
    ).fetchone()
    assert row is not None
    return int(row[0]), str(row[1]), str(row[2])


# --- the record ---------------------------------------------------------------------------------


async def test_change_is_recorded_with_reversing_call_derived_from_audit(
    harness: RealAssistantHarness,
) -> None:
    """The run's own create and edit, recorded from their real audit entries: the create reverses
    to a delete of that agent, the edit to exactly the audited ``before`` of what it changed."""
    _, conv, run = await _agent_conversation(harness)
    a = harness.assistant
    created = await harness.forward_call(conv.id, "createAgent")
    change = await a.record_change(run, conv.id, created)
    assert change.reversing_call is not None and change.undoable
    assert (change.reversing_call.operation_id, change.reversing_call.body) == ("deleteAgent", {})
    agent = created.target_id
    await harness.forward_call(conv.id, "updateAgentDraft", target_id=agent, fields={"prompt": "1"})
    edited = await harness.forward_call(
        conv.id, "updateAgentDraft", target_id=agent, fields={"prompt": "2"}
    )
    change = await a.record_change(run, conv.id, edited)
    assert change.reversing_call is not None
    assert change.reversing_call.body == {"prompt": "1"}
    assert change.reversing_call.if_match == edited.revision_after


async def test_record_change_carries_no_box_supplied_reverse(
    harness: RealAssistantHarness,
) -> None:
    """``ChangeIn`` has no reversal field, and the route's body refuses one."""
    assert "reversing_call" not in ChangeIn.model_fields
    _, conv, run = await _agent_conversation(harness)
    created = await harness.forward_call(conv.id, "createAgent")
    body = {**created.model_dump(), "reversing_call": {"operation_id": "deleteAgent"}}
    try:
        ChangeIn.model_validate(body)
    except ValueError:
        pass
    else:
        raise AssertionError("ChangeIn took a reversing call")
    change = await harness.assistant.record_change(run, conv.id, created)
    assert change.reversing_call is not None and change.reversing_call.target_id == (
        created.target_id
    )


async def test_record_change_refuses_request_not_made_by_this_run(
    harness: RealAssistantHarness,
) -> None:
    """Another conversation's run's call, the user's own call by hand and a request never made
    are each ``assistant.change_not_recorded``: the run reads only the entries it wrote."""
    a = harness.assistant
    ana, mine, run = await _agent_conversation(harness)
    other = await a.start_conversation(ana, "build_agent", None)
    by_other_run = await harness.forward_call(other.id, "createAgent")
    assert await code_of(a.record_change(run, mine.id, by_other_run)) == (
        "assistant.change_not_recorded"
    )
    by_hand_agent = (await harness.service.create_agent(ana, "By hand", None)).id
    by_person = await harness.person_call("usr_ana", by_hand_agent, {"prompt": "by hand"})
    assert await code_of(a.record_change(run, mine.id, by_person)) == (
        "assistant.change_not_recorded"
    )
    invented = by_person.model_copy(update={"request_id": new_id("req")})
    assert await code_of(a.record_change(run, mine.id, invented)) == (
        "assistant.change_not_recorded"
    )
    assert harness.su.execute("SELECT count(*) FROM m15_assistant.changes").fetchone() == (0,)


# --- what undo refuses --------------------------------------------------------------------------


async def test_undo_refuses_reverse_outside_reversible_table(
    harness: RealAssistantHarness,
) -> None:
    """A recorded call outside the undo table has no reversal, and undoing it is
    ``assistant.change_not_undoable``; nothing is reversed. (The run's real out-of-table calls --
    publish, a test run -- go through an approved action, oaf-box#6; here its audited call is
    recorded under an operation the table has no row for.)"""
    ana, conv, run = await _agent_conversation(harness)
    created = await harness.forward_call(conv.id, "createAgent")
    claimed = created.model_copy(update={"operation_id": "publishAgent"})
    change = await harness.assistant.record_change(run, conv.id, claimed)
    assert change.reversing_call is None and not change.undoable
    assert await code_of(harness.assistant.undo(ana, change.id)) == NOT_UNDOABLE
    assert harness.targets.reversals == []
    assert harness.agent_revision(created.target_id) is not None


async def test_undo_cannot_answer_a_pending_action(harness: RealAssistantHarness) -> None:
    """No reversal answers, or is derived from, a pending action: the table names none, and an
    entry of M9's answering one derives nothing whichever operation the box claims for it."""
    names = {"approvePendingAction", "rejectPendingAction", "createPendingAction"}
    assert names.isdisjoint(UNDO_TABLE)
    assert names.isdisjoint({r.reverse_operation for r in UNDO_TABLE.values()})
    _, conv, run = await _agent_conversation(harness)
    request = new_id("req")
    for action, claimed in (
        ("orchestrator.pending_action.approved", "approvePendingAction"),
        ("orchestrator.pending_action.approved", "updateAgentDraft"),
        ("orchestrator.pending_action.created", "createPendingAction"),
    ):
        entry = AuditEntry(
            tenant_id=run.tenant_id,
            actor=Actor(kind="user", id=run.actor.id),
            source="assistant",
            action=action,
            target_kind="pending_action",
            target_id="pact_" + "1" * 32,
            before={"revision": 1},
            after={"revision": 2},
            at=harness.now(),
            request_id=request,
        )
        change = ChangeIn(
            request_id=request,
            operation_id=claimed,
            target_kind="pending_action",
            target_id=entry.target_id,
            revision_after=2,
        )
        assert undo.derive(entry, change) is None, (action, claimed)


async def test_undo_never_publishes_connects_or_deletes_outside_its_own_creates(
    harness: RealAssistantHarness,
) -> None:
    """The run's edit of the person's own agent, claimed as a create, gets no delete; recorded
    honestly it is undone by an edit, and the person's agent is still there."""
    ana, conv, run = await _agent_conversation(harness)
    by_hand = (await harness.service.create_agent(ana, "By hand", None)).id
    edit = await harness.forward_call(
        conv.id, "updateAgentDraft", target_id=by_hand, fields={"prompt": "assistant's"}
    )
    lie = edit.model_copy(update={"operation_id": "createAgent"})
    assert await code_of(harness.assistant.record_change(run, conv.id, lie)) == (
        "assistant.change_not_recorded"
    )
    honest = await harness.assistant.record_change(run, conv.id, edit)
    assert (await harness.assistant.undo(ana, honest.id)).state == "undone"
    made = [(r.call.operation_id, r.call.target_id) for r in harness.targets.reversals]
    assert made == [("updateAgentDraft", by_hand)]
    assert harness.agent_revision(by_hand) is not None
    reverse_operations = {r.reverse_operation for r in UNDO_TABLE.values()}
    assert reverse_operations == {
        "deleteAgent",
        "updateAgentDraft",
        "deleteWorkflow",
        "updateWorkflowDraft",
    }


async def test_undo_only_by_the_conversations_user(harness: RealAssistantHarness) -> None:
    """Another user is told the change does not exist; an admin, who may read the conversation,
    is refused; the run itself is refused by kind. The user then undoes it."""
    ana, conv, run = await _agent_conversation(harness)
    change = await harness.assistant.record_change(
        run, conv.id, await harness.forward_call(conv.id, "createAgent")
    )
    bo = await harness.person("usr_bo", "t1")
    assert await code_of(harness.assistant.undo(bo, change.id)) == "assistant.change_not_found"
    admin = await harness.person("usr_admin", "t1", "admin")
    assert (await harness.assistant.list_turns(admin, conv.id, PageParams())).items == []
    assert await code_of(harness.assistant.undo(admin, change.id)) == "auth.forbidden"
    assert await code_of(harness.assistant.undo(run, change.id)) == (
        "auth.credential_kind_not_accepted"
    )
    assert await code_of(harness.assistant.undo(ana, "ach_" + "0" * 32)) == (
        "assistant.change_not_found"
    )
    assert await code_of(harness.assistant.undo(ana, "not-an-id")) == "assistant.change_not_found"
    assert harness.targets.reversals == []
    assert (await harness.assistant.undo(ana, change.id)).state == "undone"


async def test_undo_makes_reverse_under_on_behalf_of_scope_narrowed_to_one_call(
    harness: RealAssistantHarness,
) -> None:
    """The reversal runs under a context of the conversation run's user, source ``assistant``,
    admitting that one operation on that one target, bound to that body and revision: the same
    context cannot make any other call, even the same call again."""
    ana, conv, run = await _agent_conversation(harness)
    agent = (await harness.forward_call(conv.id, "createAgent")).target_id
    edited = await harness.forward_call(
        conv.id, "updateAgentDraft", target_id=agent, fields={"prompt": "new"}
    )
    change = await harness.assistant.record_change(run, conv.id, edited)
    await harness.assistant.undo(ana, change.id)
    (reversal,) = harness.targets.reversals
    assert reversal.call == change.reversing_call
    assert (reversal.source, reversal.on_behalf_of_user_id) == ("assistant", ana.actor.id)
    assert reversal.run_id == conv.run_id
    assert reversal.admitted == frozenset({("updateAgentDraft", agent)})
    assert harness.agent_revision(agent) == edited.revision_after + 1
    # The undo's own audit entry: source ``assistant``, actor the user, no run recorded.
    rows = harness.su.execute(
        "SELECT source, actor_id, run_id FROM m13_observability.audit_entries "
        "WHERE target_id = %s AND action = 'agents.agent.updated' ORDER BY seq",
        (agent,),
    ).fetchall()
    assert tuple(rows[-1]) == ("assistant", ana.actor.id, None)
    # The minted context is spent: it admits nothing more.
    (minted,) = harness.undo_contexts.minted.values()
    assert minted.target == TargetRef(kind="agent", id=agent)
    assert await code_of(
        harness.service.update_agent_draft(
            minted.context, agent, edited.revision_after + 1, AgentDraftChange(prompt="again")
        )
    ) in {"auth.forbidden", "agent.not_found"}


async def test_undo_of_create_refused_once_target_has_a_published_version(
    harness: RealAssistantHarness,
) -> None:
    ana, conv, run = await _agent_conversation(harness)
    created = await harness.forward_call(conv.id, "createAgent")
    change = await harness.assistant.record_change(run, conv.id, created)
    await harness.publish_by_person("usr_ana", created.target_id)
    assert await code_of(harness.assistant.undo(ana, change.id)) == SUPERSEDED
    assert harness.agent_revision(created.target_id) is not None
    assert harness.targets.reversals == []
    listed = (await harness.assistant.list_changes(ana, conv.id, None, PageParams())).items
    assert [(c.state, c.undoable) for c in listed] == [("superseded", False)]


async def test_undo_refused_when_target_changed_since(harness: RealAssistantHarness) -> None:
    ana, conv, run = await _agent_conversation(harness)
    agent = (await harness.forward_call(conv.id, "createAgent")).target_id
    edited = await harness.forward_call(
        conv.id, "updateAgentDraft", target_id=agent, fields={"prompt": "assistant's"}
    )
    change = await harness.assistant.record_change(run, conv.id, edited)
    await harness.person_call("usr_ana", agent, {"prompt": "by hand since"})
    before = _agent_row(harness, agent)
    assert await code_of(harness.assistant.undo(ana, change.id)) == SUPERSEDED
    assert _agent_row(harness, agent) == before
    assert harness.targets.reversals == []
    # Superseded stays superseded, even once the draft is somewhere else again.
    assert await code_of(harness.assistant.undo(ana, change.id)) == SUPERSEDED


def _seed(h: RealAssistantHarness, agent: str) -> str | None:
    row = h.su.execute(
        "SELECT avatar_seed FROM m06_agents.agents WHERE id = %s", (h.row_id(agent),)
    ).fetchone()
    return None if row is None else str(row[0])


async def test_undo_of_create_is_superseded_by_a_later_robot_change(
    harness: RealAssistantHarness,
) -> None:
    """oaf-api#209: a person's robot change alone moves no draft revision, so the undo compares
    the robot too. A created agent whose only later edit was its robot is kept: the undo is
    superseded, and listed as not undoable."""
    ana, conv, run = await _agent_conversation(harness)
    created = await harness.forward_call(conv.id, "createAgent")
    change = await harness.assistant.record_change(run, conv.id, created)
    assert change.undoable
    await harness.person_call("usr_ana", created.target_id, {"avatar_seed": "robot_by_person"})
    (listed,) = (await harness.assistant.list_changes(ana, conv.id, None, PageParams())).items
    assert not listed.undoable
    assert await code_of(harness.assistant.undo(ana, change.id)) == SUPERSEDED
    assert harness.agent_revision(created.target_id) is not None
    assert harness.targets.reversals == []


@pytest.mark.parametrize("extra", [{}, {"prompt": "assistant content"}], ids=["robot", "mixed"])
async def test_undo_of_a_robot_edit_is_superseded_by_a_later_robot_change(
    harness: RealAssistantHarness, extra: dict[str, str]
) -> None:
    """oaf-api#209: the assistant changes the robot (alone, or with content); a person then picks
    another robot. The undo is superseded and the person's robot stays. The control: with no later
    change the same undo puts back the robot from before."""
    ana, conv, run = await _agent_conversation(harness)
    agent = (await harness.forward_call(conv.id, "createAgent")).target_id
    fields = {"avatar_seed": "robot_by_assistant", **extra}
    edited = await harness.forward_call(conv.id, "updateAgentDraft", target_id=agent, fields=fields)
    change = await harness.assistant.record_change(run, conv.id, edited)
    assert change.undoable
    await harness.person_call("usr_ana", agent, {"avatar_seed": "robot_by_person"})
    listed = (await harness.assistant.list_changes(ana, conv.id, None, PageParams())).items
    assert [c.undoable for c in listed if c.id == change.id] == [False]
    assert await code_of(harness.assistant.undo(ana, change.id)) == SUPERSEDED
    assert _seed(harness, agent) == "robot_by_person"
    assert harness.targets.reversals == []
    # The control, on another agent: no later change, and the undo restores the robot it replaced.
    other = (await harness.forward_call(conv.id, "createAgent")).target_id
    before = _seed(harness, other)
    edited = await harness.forward_call(conv.id, "updateAgentDraft", target_id=other, fields=fields)
    change = await harness.assistant.record_change(run, conv.id, edited)
    assert _seed(harness, other) != before
    undone = await harness.assistant.undo(ana, change.id)
    assert undone.state == "undone" and _seed(harness, other) == before


async def test_undo_twice_is_refused(harness: RealAssistantHarness) -> None:
    ana, conv, run = await _agent_conversation(harness)
    created = await harness.forward_call(conv.id, "createAgent")
    change = await harness.assistant.record_change(run, conv.id, created)
    undone = await harness.assistant.undo(ana, change.id)
    assert undone.state == "undone" and not undone.undoable
    assert harness.agent_revision(created.target_id) is None
    assert await code_of(harness.assistant.undo(ana, change.id)) == NOT_UNDOABLE
    assert len(harness.targets.reversals) == 1
    undone_events = [p for t, p in harness.events() if t == "assistant.change.undone"]
    assert undone_events == [{"change_id": change.id, "target_id": created.target_id}]


async def test_undo_after_another_users_edit_is_superseded_and_writes_nothing(
    harness: RealAssistantHarness,
) -> None:
    """Review focus 4: the assistant sets ``prompt``; Bo, once Ana's lock has expired, edits
    ``prompt``; Ana's undo is ``assistant.change_superseded`` with the contract's exact ``en``
    and ``es`` text, and the draft's revision and prompt are Bo's, unchanged."""
    ana, conv, run = await _agent_conversation(harness)
    agent = (await harness.forward_call(conv.id, "createAgent")).target_id
    edited = await harness.forward_call(
        conv.id, "updateAgentDraft", target_id=agent, fields={"prompt": "the assistant's"}
    )
    change = await harness.assistant.record_change(run, conv.id, edited)
    assert change.undoable
    bo = await harness.person("usr_bo", "t1")
    await harness.m01.share(TargetRef(kind="agent", id=agent), bo.actor.id, ["agent.edit"])
    await harness.advance(timedelta(minutes=5))  # Ana's lease (120 s) has run out
    await harness.person_call("usr_bo", agent, {"prompt": "Bo's"})
    after_bo = _agent_row(harness, agent)
    assert after_bo[2] == "Bo's"
    try:
        await harness.assistant.undo(ana, change.id)
    except Exception as exc:  # noqa: BLE001 -- the code and its text are the assertion
        code = getattr(exc, "code", None)
    else:
        code = None
    assert code == SUPERSEDED
    en = error_body(SUPERSEDED, language="en", request_id="req_x")["error"]["message"]
    es = error_body(SUPERSEDED, language="es", request_id="req_x")["error"]["message"]
    assert en == "Changed since — can't undo. Ask the assistant for the change instead."
    assert es == "Cambió desde entonces: no se puede deshacer. Pide el cambio al asistente."
    assert _agent_row(harness, agent) == after_bo
    assert harness.targets.reversals == []
    assert [t for t, _ in harness.events()].count("assistant.change.undone") == 0


async def test_undo_refused_when_the_user_lost_the_role_since(
    harness: RealAssistantHarness,
) -> None:
    """R32: the undo context's ceiling is the user's role now."""
    ana, conv, run = await _agent_conversation(harness)
    agent = (await harness.forward_call(conv.id, "createAgent")).target_id
    edited = await harness.forward_call(
        conv.id, "updateAgentDraft", target_id=agent, fields={"prompt": "assistant's"}
    )
    change = await harness.assistant.record_change(run, conv.id, edited)
    await harness.set_role("usr_ana", "viewer")
    assert await code_of(harness.assistant.undo(ana, change.id)) == "auth.forbidden"
    assert harness.agent_revision(agent) == edited.revision_after
    await harness.set_role("usr_ana", "builder")
    assert (await harness.assistant.undo(ana, change.id)).state == "undone"


# --- workflows: undo from M8's draft edit history -----------------------------------------------


async def _workflow_conversation(h: RealAssistantHarness) -> tuple[Any, Any, Any]:
    await h.enable_workflows()
    ana = await h.person("usr_ana", "t1")
    conv = await h.assistant.start_conversation(ana, "build_workflow", None)
    return ana, conv, await h.run_context_of(conv.id)


def _graph(h: RealAssistantHarness, workflow: str) -> Any:
    row = h.su.execute(
        "SELECT graph FROM m08_workflows.workflows WHERE id = %s",
        (to_uuid(workflow, "wf"),),
    ).fetchone()
    assert row is not None
    return row[0]


async def test_a_workflow_edit_is_undone_from_the_draft_edit_m8_kept(
    harness: RealAssistantHarness,
) -> None:
    """The run replaces the graph; the change's reversal names M8's draft edit and carries no
    value; undo writes the graph back from that edit, under the undo context, with ``If-Match``
    on the revision the edit left. Neither the change record, the listed change nor any audit
    entry carries the code node's source."""
    ana, conv, run = await _workflow_conversation(harness)
    created = await harness.forward_call(conv.id, "createWorkflow")
    wf = created.target_id
    first = {"nodes": [HOOK], "edges": []}
    await harness.forward_call(
        conv.id, "updateWorkflowDraft", target_id=wf, fields={"graph": first}
    )
    kept_graph = _graph(harness, wf)
    second = {"nodes": [HOOK, KEEP], "edges": []}
    edited = await harness.forward_call(
        conv.id,
        "updateWorkflowDraft",
        target_id=wf,
        fields={"graph": second, "name": "Renamed by the assistant"},
    )
    change = await harness.assistant.record_change(run, conv.id, edited)
    assert change.undoable and change.reversing_call is not None
    assert change.reversing_call.body == {
        "restore_edit": {
            "revision_before": edited.revision_after - 1,
            "fields": ["graph", "name"],
        }
    }
    source = KEEP["settings"]["source"]
    listed = await harness.assistant.list_changes(ana, conv.id, None, PageParams())
    assert source not in listed.model_dump_json()
    undone = await harness.assistant.undo(ana, change.id)
    assert undone.state == "undone"
    revision, _ = harness.workflow_state(wf)
    assert revision == edited.revision_after + 1
    assert _graph(harness, wf) == kept_graph
    name = harness.su.execute(
        "SELECT name FROM m08_workflows.workflows WHERE id = %s",
        (to_uuid(wf, "wf"),),
    ).fetchone()
    assert name == ("Made by the assistant",)
    (reversal,) = harness.targets.reversals
    assert reversal.admitted == frozenset({("updateWorkflowDraft", wf)})
    assert harness.targets.bodies[0]["graph"] == kept_graph
    audit = harness.su.execute(
        "SELECT before::text, after::text FROM m13_observability.audit_entries "
        "WHERE target_id = %s",
        (wf,),
    ).fetchall()
    assert audit and all(source not in (b or "") + (a or "") for b, a in audit)
    stored = harness.su.execute("SELECT reversing_call::text FROM m15_assistant.changes").fetchall()
    assert all(source not in (r[0] or "") for r in stored)


async def test_a_workflow_edit_undo_after_the_users_edit_is_superseded(
    harness: RealAssistantHarness,
) -> None:
    """ "Changed since, can't undo": the user edits after the assistant; the undo writes nothing,
    and the draft keeps the user's revision and graph."""
    ana, conv, run = await _workflow_conversation(harness)
    wf = (await harness.forward_call(conv.id, "createWorkflow")).target_id
    edited = await harness.forward_call(
        conv.id, "updateWorkflowDraft", target_id=wf, fields={"graph": {"nodes": [HOOK]}}
    )
    change = await harness.assistant.record_change(run, conv.id, edited)
    revision, _ = harness.workflow_state(wf)
    with serving_operation("updateWorkflowDraft"):
        await harness.workflows.update_workflow_draft(
            ana,
            wf,
            revision,
            WorkflowDraftChange.model_validate({"graph": {"nodes": [HOOK, KEEP]}}),
        )
    users = (harness.workflow_state(wf), _graph(harness, wf))
    assert await code_of(harness.assistant.undo(ana, change.id)) == SUPERSEDED
    assert (harness.workflow_state(wf), _graph(harness, wf)) == users
    assert harness.targets.reversals == []
    listed = (await harness.assistant.list_changes(ana, conv.id, None, PageParams())).items
    assert [(c.state, c.undoable) for c in listed] == [("superseded", False)]


async def test_a_workflow_edit_m8_no_longer_keeps_is_not_undoable(
    harness: RealAssistantHarness,
) -> None:
    """Without the draft edit the reversal names, there are no values to restore: not undoable,
    and nothing is written."""
    ana, conv, run = await _workflow_conversation(harness)
    wf = (await harness.forward_call(conv.id, "createWorkflow")).target_id
    edited = await harness.forward_call(
        conv.id, "updateWorkflowDraft", target_id=wf, fields={"graph": {"nodes": [HOOK]}}
    )
    change = await harness.assistant.record_change(run, conv.id, edited)
    harness.su.execute("DELETE FROM m08_workflows.draft_edits")
    before = (harness.workflow_state(wf), _graph(harness, wf))
    assert await code_of(harness.assistant.undo(ana, change.id)) == NOT_UNDOABLE
    assert (harness.workflow_state(wf), _graph(harness, wf)) == before
    assert harness.targets.reversals == []


async def test_draft_edits_keep_the_replaced_values_and_only_the_latest(
    harness: RealAssistantHarness,
) -> None:
    """Each draft write keeps what it replaced, at the revision before it, in its transaction;
    older edits past ``DRAFT_EDITS_KEPT`` go."""
    _, conv, _ = await _workflow_conversation(harness)
    wf = (await harness.forward_call(conv.id, "createWorkflow")).target_id
    for n in range(DRAFT_EDITS_KEPT + 2):
        await harness.forward_call(
            conv.id, "updateWorkflowDraft", target_id=wf, fields={"description": f"d{n}"}
        )
    rows = harness.su.execute(
        "SELECT revision_before, revision_after, changed, before FROM m08_workflows.draft_edits "
        "ORDER BY revision_after"
    ).fetchall()
    assert len(rows) == DRAFT_EDITS_KEPT
    last = rows[-1]
    assert (last[1] - last[0], last[2], last[3]) == (
        1,
        ["description"],
        {"description": f"d{n - 1}"},
    )


# --- review round 1: the delete's own checks, the answer, one undo at a time ---------------------


async def test_an_undo_delete_is_refused_by_the_module_unless_locked_current_and_unpublished(
    harness: RealAssistantHarness,
) -> None:
    """The undo of a create deletes with ``If-Match`` on the checked revision, under the user's
    edit lock, and M6 decides all three in its delete's transaction: a moved draft is
    ``stale_draft``, a published agent ``published_read_only``, another holder's lock
    ``locked``. Each refusal deletes nothing."""
    ana = await harness.person("usr_ana", "t1")
    agent = (await harness.service.create_agent(ana, "Mine", None)).id
    revision = harness.agent_revision(agent)
    assert revision is not None
    with serving_operation("deleteAgent"):
        stale = harness.service.delete_agent(ana, agent, if_match=revision + 1)
        assert await code_of(stale) == "agent.stale_draft"
    admin = await harness.person("usr_admin", "t1", "admin")
    with serving_operation("takeOverAgentLock"):
        await harness.service.take_over_lock(admin, agent)
    with serving_operation("deleteAgent"):
        locked = harness.service.delete_agent(ana, agent, if_match=revision)
        assert await code_of(locked) == "agent.locked"
    assert harness.agent_revision(agent) == revision
    published = (await harness.service.create_agent(ana, "Published", None)).id
    await harness.publish_by_person("usr_ana", published)
    now = harness.agent_revision(published)
    assert now is not None
    with serving_operation("deleteAgent"):
        refused = harness.service.delete_agent(ana, published, if_match=now)
        assert await code_of(refused) == "agent.published_read_only"
    assert harness.agent_revision(published) == now
    with serving_operation("deleteAgent"):
        await harness.service.delete_agent(ana, agent)  # the public route: no If-Match
    assert harness.agent_revision(agent) is None


async def test_undo_of_create_takes_the_lock_and_writes_nothing_when_another_holds_it(
    harness: RealAssistantHarness,
) -> None:
    """An admin took the created agent's lock: Ana's undo of the create is refused
    ``agent.locked``, the agent stays, and the change is still applied."""
    ana, conv, run = await _agent_conversation(harness)
    created = await harness.forward_call(conv.id, "createAgent")
    change = await harness.assistant.record_change(run, conv.id, created)
    admin = await harness.person("usr_admin", "t1", "admin")
    with serving_operation("takeOverAgentLock"):
        await harness.service.take_over_lock(admin, created.target_id)
    assert await code_of(harness.assistant.undo(ana, change.id)) == "agent.locked"
    assert harness.agent_revision(created.target_id) == created.revision_after
    assert harness.targets.reversals == []
    listed = (await harness.assistant.list_changes(ana, conv.id, None, PageParams())).items
    assert [c.state for c in listed] == ["applied"]


async def test_an_undo_delete_of_a_workflow_is_refused_at_a_moved_revision(
    harness: RealAssistantHarness,
) -> None:
    ana, conv, _ = await _workflow_conversation(harness)
    wf = (await harness.forward_call(conv.id, "createWorkflow")).target_id
    revision, _ = harness.workflow_state(wf)
    with serving_operation("deleteWorkflow"):
        stale = harness.workflows.delete_workflow(ana, wf, if_match=revision + 1)
        assert await code_of(stale) == "workflow.stale_draft"
    assert harness.workflow_state(wf) == (revision, "draft")


async def test_the_undo_answer_carries_no_value(harness: RealAssistantHarness) -> None:
    """The undo's answer names the reversing call's operation, target and revision with an empty
    body: the audited ``before`` of an agent edit (a prompt) is not sent back."""
    ana, conv, run = await _agent_conversation(harness)
    agent = (await harness.forward_call(conv.id, "createAgent")).target_id
    secret = "prompt-before-" + new_id("req")
    await harness.forward_call(
        conv.id, "updateAgentDraft", target_id=agent, fields={"prompt": secret}
    )
    edited = await harness.forward_call(
        conv.id, "updateAgentDraft", target_id=agent, fields={"prompt": "later"}
    )
    change = await harness.assistant.record_change(run, conv.id, edited)
    undone = await harness.assistant.undo(ana, change.id)
    assert undone.state == "undone" and undone.reversing_call is not None
    call = undone.reversing_call
    assert (call.operation_id, call.target_id, call.if_match, call.body) == (
        "updateAgentDraft",
        agent,
        edited.revision_after,
        {},
    )
    assert secret not in undone.model_dump_json()
    assert _agent_row(harness, agent)[2] == secret  # and the reversal did restore it


async def test_two_undos_at_once_reverse_once_and_the_second_is_told_already_undone(
    harness: RealAssistantHarness,
) -> None:
    """The change row is locked for the whole undo and moves to ``undone`` with the reversal's
    outcome, so of two concurrent undos one reverses and the other waits and is refused."""
    ana, conv, run = await _agent_conversation(harness)
    created = await harness.forward_call(conv.id, "createAgent")
    change = await harness.assistant.record_change(run, conv.id, created)
    outcomes = await asyncio.gather(
        harness.assistant.undo(ana, change.id),
        harness.assistant.undo(ana, change.id),
        return_exceptions=True,
    )
    done = [o for o in outcomes if not isinstance(o, BaseException)]
    refused = [o for o in outcomes if isinstance(o, ApiError)]
    assert len(done) == 1 and done[0].state == "undone", outcomes
    assert len(refused) == 1, outcomes
    assert refused[0].code == NOT_UNDOABLE
    assert refused[0].details == {"reason": "already_undone"}
    assert len(harness.targets.reversals) == 1
    assert [t for t, _ in harness.events()].count("assistant.change.undone") == 1
