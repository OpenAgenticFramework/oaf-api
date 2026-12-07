# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M15's workflow modes (oaf-api#67, phase 4 Task 8) over the real M15, M8, M6, M1 and M13.

What each test holds:

* **the modes**: ``build_workflow`` and ``change_workflow`` start only where M8 is served, and
  ``change_workflow``'s target is a workflow its user can read -- not an agent, not somebody
  else's workflow, not one that does not exist;
* **the run's scope**: a workflow conversation's run holds exactly the tool list's operations
  (the ticket's done-when), M8's included and nothing else;
* **the tools**: each is one public M8 call under the run's own credential, so M8 decides it as
  it decides a person's -- the lock is the user's, ``If-Match`` loses a stale save, another
  user's workflow is not found, and an operation outside the run's list is refused;
* **the undo rows**: from the entries M8 really writes, ``createWorkflow`` reverses to
  ``deleteWorkflow`` and ``updateWorkflowDraft`` to ``updateWorkflowDraft`` naming the draft edit
  M8 kept (its audit names fields, never values; oaf-api#53);
* **the run's reads** (oaf-api#525): M1 admits the reads each operation names, bound to the
  targets the owning module resolves -- the run reads the workflow it was asked to change and the
  node-kind catalogue, and is refused any other workflow, even one its user can see; it re-reads
  one it created once its ``createWorkflow`` change is recorded (oaf-api#53);
* **publish and test runs**: only through a pending action, M9's in-process stand-in reading the
  approval view under the run's credential bound to the one target it confirms (over the
  internal listener that read stays refused, oaf-kernel#228); the confirmed call is made once,
  with the approval.
"""

from typing import Any, cast

import pytest
from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import Actor
from oaf_kernel.contracts.m01_identity import (
    CURRENT_OPERATION,
    AuthorizeRequest,
    RunScope,
    Target,
    TargetRef,
    serving_bound_targets,
    serving_operation,
)
from oaf_kernel.contracts.m08_workflows import WorkflowGraph
from oaf_kernel.contracts.m15_assistant import (
    ASSISTANT_ALLOWED_OPERATIONS,
    M08_OPERATIONS,
    PHASE_4_MODES,
    ChangeIn,
    ReversingCall,
)
from oaf_kernel.db.scope import current_tenant_context
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import new_id
from oaf_kernel.workflows.node_kinds import CATALOGUE_V1

from oaf_api.m01_identity.internal import IdentityInternal
from oaf_api.m08_workflows.preview import PreviewExpressionRequest
from oaf_api.m15_assistant.definition import allowed_operations
from oaf_api.m15_assistant.service import RunWorkflowsReader
from tests.dbsupport import Install
from tests.m15.harness import RealAssistantHarness, code_of
from tests.m15.test_changes import PlantedAuditReads

NEVER = {
    "createConnection",
    "deleteConnection",
    "approvePendingAction",
    "rejectPendingAction",
    "stopAgent",
    "deleteAgent",
}


def _node(node_id: str, slug: str) -> dict[str, Any]:
    kind = CATALOGUE_V1.get(slug, 1)
    assert kind is not None, slug
    settings = {"source": "def run(item):\n    return item\n"} if slug == "data.code" else {}
    return {
        "id": node_id,
        "kind": {"slug": slug, "version": 1},
        "settings": settings,
        "position": {"x": 0, "y": 0},
        "mode": kind.default_mode,
    }


HOOK = _node("hook", "trigger.webhook")
KEEP = _node("keep", "data.code")
HOOKED = WorkflowGraph.model_validate({"nodes": [HOOK], "edges": []})


async def _conversation(h: RealAssistantHarness, mode: str = "build_workflow") -> str:
    await h.enable_workflows()
    ana = await h.person("usr_ana", "t1")
    return (await h.assistant.start_conversation(ana, mode, None)).id


async def _made(h: RealAssistantHarness, conv: str) -> tuple[str, int]:
    made = await h.tool(
        conv, "workflows.create", name="Leads", graph={"nodes": [HOOK], "edges": []}
    )
    assert made.error_code is None, made.error_code
    return str(made.value["id"]), int(made.value["revision"])


# --- the modes --------------------------------------------------------------------------------


async def test_workflow_modes_start_only_where_m8_is_served(harness: RealAssistantHarness) -> None:
    ana = await harness.person("usr_ana", "t1")
    for mode in sorted(PHASE_4_MODES):
        refused = harness.assistant.start_conversation(ana, mode, None)
        assert await code_of(refused) == "assistant.mode_unavailable", mode
    await harness.enable_workflows()
    built = await harness.assistant.start_conversation(ana, "build_workflow", "wf_ignored")
    assert built.mode == "build_workflow" and built.target_id is None


async def test_change_workflow_targets_a_workflow_its_user_can_read(
    harness: RealAssistantHarness,
) -> None:
    await harness.enable_workflows()
    a = harness.assistant
    ana = await harness.person("usr_ana", "t1")
    bo = await harness.person("usr_bo", "t1")
    with serving_operation("createWorkflow"):
        mine = (await harness.workflows.create_workflow(ana, "Mine")).id
        theirs = (await harness.workflows.create_workflow(bo, "Theirs")).id
    agent = (await harness.service.create_agent(ana, "Leads", None)).id
    conv = await a.start_conversation(ana, "change_workflow", mine)
    assert (conv.mode, conv.target_id) == ("change_workflow", mine)
    missing = "wf_" + "0" * 32
    for target in (None, theirs, missing, agent):
        refused = a.start_conversation(ana, "change_workflow", target)
        assert await code_of(refused) == "assistant.target_not_found", target
    # Nor is a workflow an agent mode's target.
    assert await code_of(a.start_conversation(ana, "change_agent", mine)) == (
        "assistant.target_not_found"
    )
    assert await code_of(a.start_conversation(ana, "explain", mine)) == (
        "assistant.target_not_found"
    )


# --- the run's scope ----------------------------------------------------------------------------


@pytest.mark.parametrize("mode", ["workflows", "agents"])
async def test_allowed_operations_equal_the_tool_list(
    harness: RealAssistantHarness, mode: str
) -> None:
    """The done-when: a workflow conversation's run holds the tool list's operations and nothing
    else -- and so does an agent conversation's, because it is one list."""
    await harness.enable_workflows()
    ana = await harness.person("usr_ana", "t1")
    start = "build_workflow" if mode == "workflows" else "build_agent"
    conv = await harness.assistant.start_conversation(ana, start, None)
    recorded = await harness.recorded_allowed_operations(conv.id)
    assert recorded == allowed_operations() == ASSISTANT_ALLOWED_OPERATIONS
    assert M08_OPERATIONS <= recorded and not recorded & NEVER


# --- the tools ------------------------------------------------------------------------------


async def test_builds_workflow_through_public_api(harness: RealAssistantHarness) -> None:
    """The run creates and edits through M8 as its user: the user is the creator and the lock
    holder, the entries say ``assistant``, a stale save loses, and the person's edit wins."""
    conv = await _conversation(harness)
    ana = await harness.person("usr_ana", "t1")
    wf, revision = await _made(harness, conv)
    seen = await harness.read_workflow("usr_ana", wf)
    assert seen["created_by"] == ana.actor.id and seen["lock_holder"] == ana.actor.id
    graph = {"nodes": [HOOK, KEEP], "edges": []}
    done = await harness.tool(
        conv, "workflows.add_node", workflow_id=wf, if_match=revision, graph=graph
    )
    assert done.error_code is None, done.error_code
    assert [c.operation_id for c in done.calls] == ["updateWorkflowDraft"]
    assert (await harness.read_workflow("usr_ana", wf))["revision"] == revision + 1
    stale = await harness.tool(
        conv, "workflows.remove_node", workflow_id=wf, if_match=revision, graph={"nodes": [HOOK]}
    )
    assert stale.error_code == "workflow.stale_draft"
    audit = harness.audit_of(wf)
    assert ("workflows.workflow.created", "assistant") in audit
    assert ("workflows.draft.updated", "assistant") in audit
    assert {source for _, source in audit} == {"assistant"}


class RunCannotRecordItsCreate(Exception):
    """M15's ``record_change`` could not find the audit entry of the run's ``createWorkflow``."""


async def test_each_turn_rereads_the_workflow_through_get_workflow(
    harness: RealAssistantHarness,
) -> None:
    """The production path end to end: the run creates a workflow, records the change as the
    box does (``recordAssistantChange``, under the run's own credential), then re-reads it."""
    conv = await _conversation(harness)
    wf, revision = await _made(harness, conv)
    tool, request = harness.requests[-1]
    assert tool == "workflows.create"
    run = await harness.run_context_of(conv)
    change = ChangeIn(
        request_id=request,
        operation_id="createWorkflow",
        target_kind="workflow",
        target_id=wf,
        revision_after=revision,
    )
    try:
        await harness.assistant.record_change(run, conv, change)
    except ApiError as exc:
        if exc.code == "assistant.change_not_recorded":
            raise RunCannotRecordItsCreate(exc.code) from None
        raise
    read = await harness.tool(conv, "workflows.get", workflow_id=wf)
    assert [c.operation_id for c in read.calls] == ["getWorkflow"]
    assert read.error_code is None, read.error_code
    assert read.value["revision"] == revision


async def test_node_kinds_are_listed_through_list_node_kinds(
    harness: RealAssistantHarness,
) -> None:
    conv = await _conversation(harness)
    kinds = await harness.tool(conv, "node_kinds.list")
    assert [c.operation_id for c in kinds.calls] == ["listNodeKinds"]
    assert kinds.error_code is None, kinds.error_code
    assert kinds.value


async def test_the_catalogue_the_run_reads_says_a_code_node_is_python(
    harness: RealAssistantHarness,
) -> None:
    """OpenAgenticFramework#514: the catalogue is all the assistant reads about ``data.code``. As
    the run receives it, ``source`` names Python and the entry point for each mode, so a model
    that has never seen OAF does not write JavaScript."""
    conv = await _conversation(harness)
    kinds = await harness.tool(conv, "node_kinds.list")
    assert kinds.error_code is None, kinds.error_code
    (code,) = [k for k in kinds.value if k["slug"] == "data.code"]
    text = code["settings_schema"]["properties"]["source"]["description"]
    assert "Python" in text and "not JavaScript" in text
    assert "def run(item):" in text and "def run(items):" in text
    assert text.index("per_item") < text.index("def run(item):") < text.index("all_items")


async def test_the_run_reads_only_the_workflow_it_was_asked_to_change(
    harness: RealAssistantHarness,
) -> None:
    """``getWorkflow`` is bound to ``run_workflows``: a ``change_workflow`` conversation's run
    reads its target, and is refused another workflow its user can read, as is a
    ``build_workflow`` run that neither created nor was asked to change it."""
    ana = await harness.person("usr_ana", "t1")
    with serving_operation("createWorkflow"):
        hers = await harness.workflows.create_workflow(ana, "By hand")
        other = await harness.workflows.create_workflow(ana, "Another")
    assert (await harness.read_workflow("usr_ana", other.id))["id"] == other.id
    await harness.enable_workflows()
    change = (await harness.assistant.start_conversation(ana, "change_workflow", hers.id)).id
    target = await harness.tool(change, "workflows.get", workflow_id=hers.id)
    assert [c.operation_id for c in target.calls] == ["getWorkflow"]
    assert target.error_code is None and target.value["id"] == hers.id
    refused = await harness.tool(change, "workflows.get", workflow_id=other.id)
    assert refused.error_code == "workflow.not_found"
    build = await _conversation(harness)
    assert (await harness.tool(build, "workflows.get", workflow_id=hers.id)).error_code == (
        "workflow.not_found"
    )


async def test_the_run_checks_an_expression_through_check_expression(
    harness: RealAssistantHarness,
) -> None:
    conv = await _conversation(harness)
    shape = {"item": {"type": "object", "properties": {"score": {"type": "number"}}}}
    checked = await harness.tool(
        conv,
        "workflows.check_expression.check",
        body={"expression": "item.score > 5", "scope_shape": shape},
    )
    assert [c.operation_id for c in checked.calls] == ["checkExpression"]
    assert checked.error_code is None and list(checked.value["problems"]) == []


async def test_only_the_assistants_run_records_what_it_creates_and_for_its_user(
    harness: RealAssistantHarness,
) -> None:
    """M1's ``register_resource``: the assistant's run records the workflow it creates with its
    user as the creator (so it is the user's own, shared with nobody); a run acting for nobody
    records nothing."""
    conv = await _conversation(harness)
    ana = await harness.person("usr_ana", "t1")
    wf, _ = await _made(harness, conv)
    row = harness.su.execute(
        "SELECT created_by FROM m01_identity.resources WHERE kind = 'workflow' AND id = %s", (wf,)
    ).fetchone()
    assert row == (ana.actor.id,)
    plain = new_id("run")
    scope = RunScope(
        version_ref="wfv_planted",
        started_by=ana.actor.id,
        bound_connection_ids=frozenset(),
        providers=frozenset(),
        child_refs=frozenset(),
    )
    await harness.m01.record_run_scope(ana, plain, scope)
    run = (await harness.m01.claim_run("t1", plain)).ctx
    other = TargetRef(kind="workflow", id=new_id("wf"))
    refused = harness.m01.authorizer.register_resource(run, other)
    assert await code_of(refused) == "auth.credential_kind_not_accepted"
    assert harness.su.execute(
        "SELECT count(*) FROM m01_identity.resources WHERE id = %s", (other.id,)
    ).fetchone() == (0,)


async def test_another_users_workflow_is_not_found_to_the_run(
    harness: RealAssistantHarness,
) -> None:
    conv = await _conversation(harness)
    bo = await harness.person("usr_bo", "t1")
    with serving_operation("createWorkflow"):
        theirs = await harness.workflows.create_workflow(bo, "Theirs")
    edit = await harness.tool(
        conv,
        "workflows.add_node",
        workflow_id=theirs.id,
        if_match=theirs.revision,
        graph={"nodes": [HOOK], "edges": []},
    )
    assert edit.error_code == "workflow.not_found"
    assert (await harness.read_workflow("usr_bo", theirs.id))["revision"] == theirs.revision


async def test_the_run_reaches_only_its_listed_operations(harness: RealAssistantHarness) -> None:
    """M1 confines the run to its recorded list: with ``updateWorkflowDraft`` taken out of it,
    the editing tool is refused and the draft is untouched."""
    conv = await _conversation(harness)
    wf, revision = await _made(harness, conv)
    _, run, _ = harness.runs.runs[conv]
    harness.su.execute(
        "UPDATE m01_identity.run_scopes SET allowed_operations = "
        "array_remove(allowed_operations, 'updateWorkflowDraft') WHERE run_id = %s",
        (run,),
    )
    edit = await harness.tool(
        conv, "workflows.add_node", workflow_id=wf, if_match=revision, graph={"nodes": [HOOK]}
    )
    assert edit.error_code == "workflow.not_found"
    assert (await harness.read_workflow("usr_ana", wf))["revision"] == revision


# --- the undo rows ------------------------------------------------------------------------------


@pytest.fixture
async def planted(install: Install, fresh_db: str) -> Any:
    """The harness with M13's run read planted (``tests/m15/test_changes.py`` says why): the
    entries planted here are the ones M8 really wrote, read back from the audit table."""
    h = RealAssistantHarness(install, fresh_db)
    reads = PlantedAuditReads(None)
    h.audit_reads = reads
    await h.start()
    reads._real = h.audit
    try:
        yield h, reads
    finally:
        await h.close()


def _plant_written(
    h: RealAssistantHarness, reads: PlantedAuditReads, run: Any, request: str
) -> None:
    """M8's own entry for ``request``, read back from M13's table, as the run's read answers."""
    rows = h.su.execute(
        "SELECT actor_kind, actor_id, source, action, target_kind, target_id, before, after, at "
        "FROM m13_observability.audit_entries WHERE request_id = %s",
        (request,),
    ).fetchall()
    assert len(rows) == 1, rows
    r = rows[0]
    entry = AuditEntry(
        tenant_id=run.tenant_id,
        actor=Actor(kind=r[0], id=r[1]),
        source=r[2],
        action=r[3],
        target_kind=r[4],
        target_id=r[5],
        before=r[6],
        after=r[7],
        at=r[8],
        request_id=request,
    )
    reads.entries.setdefault(request, []).append((run.credential_hash.get_secret_value(), entry))


async def test_undo_rows_from_the_entries_m8_writes(planted: Any) -> None:
    """``createWorkflow`` reverses to ``deleteWorkflow`` from M8's real entry. A draft edit's
    entry names the changed fields and never their values, so its reversal names the draft edit
    M8 kept for it (oaf-api#53), and carries no value."""
    harness, reads = planted
    conv = await _conversation(harness)
    run = await harness.run_context_of(conv)
    wf, revision = await _made(harness, conv)
    created_request = harness.requests[-1][1]
    renamed = {"nodes": [HOOK, KEEP], "edges": []}
    edited = await harness.tool(
        conv, "workflows.add_node", workflow_id=wf, if_match=revision, graph=renamed
    )
    assert edited.error_code is None
    edit_request = harness.requests[-1][1]
    for request in (created_request, edit_request):
        _plant_written(harness, reads, run, request)

    def claim(request: str, operation: str, after: int) -> ChangeIn:
        return ChangeIn(
            request_id=request,
            operation_id=operation,
            target_kind="workflow",
            target_id=wf,
            revision_after=after,
        )

    created = await harness.assistant.record_change(
        run, conv, claim(created_request, "createWorkflow", revision)
    )
    assert created.reversing_call == ReversingCall(
        operation_id="deleteWorkflow",
        target_kind="workflow",
        target_id=wf,
        body={},
        if_match=revision,
    )
    changed = await harness.assistant.record_change(
        run, conv, claim(edit_request, "updateWorkflowDraft", revision + 1)
    )
    assert changed.reversing_call == ReversingCall(
        operation_id="updateWorkflowDraft",
        target_kind="workflow",
        target_id=wf,
        body={"restore_edit": {"revision_before": revision, "fields": ["graph"]}},
        if_match=revision + 1,
    )
    assert changed.undoable
    # A claim the entry does not describe is refused: another revision.
    refused = harness.assistant.record_change(
        run, conv, claim(new_id("req"), "updateWorkflowDraft", revision + 1)
    )
    assert await code_of(refused) == "assistant.change_not_recorded"


async def test_a_draft_edit_leaves_no_source_text_in_the_audit(
    harness: RealAssistantHarness,
) -> None:
    """A code node's source can hold a secret: an edit that puts a token in and one that takes
    it out again audit the changed field's name and the revisions, never the source."""
    token = "ghp_" + "Zx9" * 12
    conv = await _conversation(harness)
    wf, revision = await _made(harness, conv)
    leaky = {
        **KEEP,
        "settings": {"source": f"TOKEN = '{token}'\ndef run(item):\n    return item\n"},
    }
    for nodes in ([HOOK, leaky], [HOOK, KEEP]):
        done = await harness.tool(
            conv,
            "workflows.add_node",
            workflow_id=wf,
            if_match=revision,
            graph={"nodes": nodes, "edges": []},
        )
        assert done.error_code is None, done.error_code
        revision += 1
    rows = harness.su.execute(
        "SELECT action, before::text, after::text FROM m13_observability.audit_entries "
        "WHERE target_id = %s ORDER BY seq",
        (wf,),
    ).fetchall()
    edits = [r for r in rows if r[0] == "workflows.draft.updated"]
    assert len(edits) == 2
    assert not any(token in (r[1] or "") or token in (r[2] or "") for r in rows)
    assert all('"changed": ["graph"]' in r[1] for r in edits)


# --- publish only through a pending action ------------------------------------------------------


async def _publish_through_pending_action(harness: RealAssistantHarness) -> tuple[str, Any]:
    conv = await _conversation(harness)
    wf, revision = await _made(harness, conv)
    bare = await harness.tool(
        conv, "workflows.request_publish.confirmed", workflow_id=wf, if_match=revision
    )
    assert bare.error_code == "workflow.confirmation_required"
    asked = await harness.tool(conv, "workflows.request_publish", workflow_id=wf)
    assert asked.error_code is None, asked.error_code
    assert asked.pending_action_id is not None
    confirms = asked.calls[0].body["confirms"]
    assert confirms == {
        "operation_id": "publishWorkflow",
        "target_kind": "workflow",
        "target_id": wf,
        "revision": revision,
    }
    # Not approved yet: the confirmed call with the action is still refused, and nothing is used.
    early = await harness.tool(
        conv,
        "workflows.request_publish.confirmed",
        workflow_id=wf,
        if_match=revision,
        approved_action_id=asked.pending_action_id,
    )
    assert early.error_code == "pending_action.not_approved"
    after = await harness.approve("usr_ana", asked.pending_action_id)
    return wf, after


async def test_workflow_publish_goes_through_pending_action(harness: RealAssistantHarness) -> None:
    """The deployed path: M9 reads the approval view under the run's own credential, bound to
    the one workflow the ``assistant_change`` confirms."""
    wf, after = await _publish_through_pending_action(harness)
    assert after.error_code is None and after.value["version"] == 1
    assert (await harness.read_workflow("usr_ana", wf))["published_version"] == 1


async def test_workflow_publish_with_the_view_read_as_the_user(
    harness: RealAssistantHarness,
) -> None:
    """The same path with the view read as the user, as M8's own tests read it: the approved
    action is used once, by the confirmed call, and publishes version 1."""
    harness.pending.view_as_user = True
    wf, after = await _publish_through_pending_action(harness)
    assert after.error_code is None, after.error_code
    assert [c.operation_id for c in after.calls] == ["publishWorkflow"]
    assert after.calls[0].body["approved_action_id"] in harness.pending.consumed
    assert after.value["version"] == 1
    assert (await harness.read_workflow("usr_ana", wf))["published_version"] == 1
    # Used once: the same approval again is refused.
    action = after.calls[0].body["approved_action_id"]
    conv = harness.pending.actions[action].conversation_id
    again = await harness.tool(
        conv,
        "workflows.request_publish.confirmed",
        workflow_id=wf,
        if_match=harness.draft_revision(wf),
        approved_action_id=action,
    )
    assert again.error_code is not None


async def test_triggers_request_goes_through_pending_action(harness: RealAssistantHarness) -> None:
    """OpenAgenticFramework#657: "stop the watchers" and "start the watchers". Each is a card bound
    to the published version, and the approved call changes the triggers once."""
    wf, published = await _publish_through_pending_action(harness)
    assert published.value["version"] == 1
    conv = next(iter(harness.pending.actions.values())).conversation_id
    tool = "workflows.request_triggers"
    bare = await harness.tool(conv, f"{tool}.stop", workflow_id=wf, version=1)
    assert bare.error_code == "workflow.confirmation_required"
    unbound = await harness.tool(
        conv, tool, workflow_id=wf, enabled=False, version=1, request_digest="0" * 64
    )
    assert unbound.error_code == "pending_action.changed_since_approval"
    for enabled in (False, True):
        asked = await harness.tool(conv, tool, workflow_id=wf, enabled=enabled, version=1)
        assert asked.error_code is None and asked.pending_action_id is not None, asked
        step = "start" if enabled else "stop"
        early = await harness.tool(
            conv,
            f"{tool}.{step}",
            workflow_id=wf,
            version=1,
            approved_action_id=asked.pending_action_id,
        )
        assert early.error_code == "pending_action.not_approved"
        done = await harness.approve("usr_ana", asked.pending_action_id)
        assert done.error_code is None, done.error_code
        assert (done.value["version"], done.value["enabled"]) == (1, enabled)
        assert harness.workflow_triggers.toggles[-1] == (wf, 1, enabled)
    assert (await harness.read_workflow("usr_ana", wf))["state"] == "published"


# --- the expression reads (OpenAgenticFramework#370, oaf-api#533) -------------------------------


async def _recorded(h: RealAssistantHarness, conv: str) -> tuple[str, int]:
    """A workflow the run creates, with its ``createWorkflow`` change recorded as the box records
    it, which is what binds it to ``run_workflows``."""
    wf, revision = await _made(h, conv)
    tool, request = h.requests[-1]
    assert tool == "workflows.create"
    run = await h.run_context_of(conv)
    change = ChangeIn(
        request_id=request,
        operation_id="createWorkflow",
        target_kind="workflow",
        target_id=wf,
        revision_after=revision,
    )
    await h.assistant.record_change(run, conv, change)
    return wf, revision


def _preview(**source: Any) -> dict[str, Any]:
    return {"body": {"expression": "item.score > 5", "scope": "item", "item_index": 0, **source}}


def _check(**source: Any) -> dict[str, Any]:
    return {"body": {"expression": "item.score > 5", **source}}


async def test_the_run_previews_and_checks_only_sources_of_its_own_workflows(
    harness: RealAssistantHarness,
) -> None:
    """``previewExpression`` and ``checkExpression`` are bound to ``run_workflows``: a run or a
    pinned sample of the workflow the run created is admitted; the same of another workflow its
    user can read and edit is refused, worded as a source that does not exist."""
    conv = await _conversation(harness)
    ana = await harness.person("usr_ana", "t1")
    mine, _ = await _recorded(harness, conv)
    with serving_operation("createWorkflow"):
        other = (await harness.workflows.create_workflow(ana, "Hers", graph=HOOKED)).id
    items = [{"score": 7}, {"score": 2}]
    own_run = await harness.workflow_run(mine, "hook", items)
    other_run = await harness.workflow_run(other, "hook", items)
    with serving_operation("pinSampleData"):
        own_sample = (await harness.samples.pin_sample(ana, mine, own_run, "hook")).id
        other_sample = (await harness.samples.pin_sample(ana, other, other_run, "hook")).id

    by_run = await harness.tool(
        conv, "workflows.check_expression", **_preview(run_id=own_run, node_id="hook", item_index=0)
    )
    assert by_run.error_code is None and by_run.value["value"] is True, by_run.error_code
    by_sample = await harness.tool(
        conv, "workflows.check_expression", **_preview(sample_id=own_sample, item_index=1)
    )
    assert by_sample.error_code is None and by_sample.value["value"] is False
    # A check by run reads the run's items through M9's ``get_step_items``, which admits the
    # assistant's run only while ``previewExpression`` is served (M09 amendment 2026-11-19), so
    # even its own run answers as missing; a check against its own sample reads no M9 row.
    checked = await harness.tool(
        conv, "workflows.check_expression.check", **_check(run_id=own_run, node_id="hook")
    )
    assert checked.error_code == "run.not_found"
    sample_checked = await harness.tool(
        conv, "workflows.check_expression.check", **_check(sample_id=own_sample)
    )
    assert sample_checked.error_code is None

    # The user may read and edit ``other``; the run was neither its creator nor asked to change it.
    assert (await harness.read_workflow("usr_ana", other))["id"] == other
    refused = {
        "preview by run": await harness.tool(
            conv,
            "workflows.check_expression",
            **_preview(run_id=other_run, node_id="hook", item_index=0),
        ),
        "preview by sample": await harness.tool(
            conv, "workflows.check_expression", **_preview(sample_id=other_sample)
        ),
        "check by run": await harness.tool(
            conv, "workflows.check_expression.check", **_check(run_id=other_run, node_id="hook")
        ),
        "check by sample": await harness.tool(
            conv, "workflows.check_expression.check", **_check(sample_id=other_sample)
        ),
    }
    assert {k: v.error_code for k, v in refused.items()} == {
        "preview by run": "run.not_found",
        "preview by sample": "sample.not_found",
        "check by run": "run.not_found",
        "check by sample": "sample.not_found",
    }
    # The user's own session previews the same sources: the refusal is the binding, not access.
    with serving_operation("previewExpression"):
        mine_too = await harness.previews.preview(
            ana,
            PreviewExpressionRequest.model_validate(
                _preview(sample_id=other_sample, item_index=0)["body"]
            ),
        )
    assert mine_too.value is True


async def test_an_unresolved_source_is_refused_never_checked_without_one(
    harness: RealAssistantHarness,
) -> None:
    """A named run or sample that does not resolve is refused as missing, for preview and check
    alike, and never answered as a check with no source."""
    conv = await _conversation(harness)
    await _recorded(harness, conv)
    ghost_run, ghost_sample = new_id("run"), new_id("smp")
    outcomes = {
        "preview run": await harness.tool(
            conv, "workflows.check_expression", **_preview(run_id=ghost_run, node_id="hook")
        ),
        "preview sample": await harness.tool(
            conv, "workflows.check_expression", **_preview(sample_id=ghost_sample)
        ),
        "check run": await harness.tool(
            conv, "workflows.check_expression.check", **_check(run_id=ghost_run, node_id="hook")
        ),
        "check sample": await harness.tool(
            conv, "workflows.check_expression.check", **_check(sample_id=ghost_sample)
        ),
    }
    assert {k: v.error_code for k, v in outcomes.items()} == {
        "preview run": "run.not_found",
        "preview sample": "sample.not_found",
        "check run": "run.not_found",
        "check sample": "sample.not_found",
    }


async def test_a_targetless_workflow_read_is_admitted_only_for_a_source_free_check(
    harness: RealAssistantHarness,
) -> None:
    """M1's step 1 under ``run_workflows``: a ``workflow.read`` with no target is admitted to the
    assistant's run only while ``checkExpression`` is served. ``getWorkflow``,
    ``previewExpression`` and a ``target_pins`` operation admit none; a plain session is
    unaffected."""
    conv = await _conversation(harness)
    await _recorded(harness, conv)
    run = await harness.run_context_of(conv)
    authorizer = harness.m01.authorizer
    with serving_operation("checkExpression"):
        await authorizer.authorize(run, "workflow.read")
    for operation in ("getWorkflow", "previewExpression", "publishWorkflow"):
        with serving_operation(operation):
            refused = authorizer.authorize(run, "workflow.read")
            assert await code_of(refused) == "auth.forbidden", operation
    with serving_bound_targets("run_workflows", ()), serving_operation("previewExpression"):
        assert await code_of(authorizer.authorize(run, "workflow.read")) == "auth.forbidden"


async def test_step_items_reach_the_run_only_while_previewing_a_bound_run(
    harness: RealAssistantHarness,
) -> None:
    """M9's ``get_step_items`` for the assistant's run (glue#370): only while
    ``previewExpression`` is served, and only for a run of a workflow in ``run_workflows``, asked
    of M1 again rather than trusted from M8. A person's session is unaffected."""
    conv = await _conversation(harness)
    ana = await harness.person("usr_ana", "t1")
    mine, _ = await _recorded(harness, conv)
    with serving_operation("createWorkflow"):
        other = (await harness.workflows.create_workflow(ana, "Hers", graph=HOOKED)).id
    own_run = await harness.workflow_run(mine, "hook", [{"score": 1}])
    other_run = await harness.workflow_run(other, "hook", [{"score": 1}])
    run = await harness.run_context_of(conv)
    runs = harness.samples.runs
    bound = await harness.workflows.workflows_of_run(run)
    assert mine in bound and other not in bound

    with serving_bound_targets("run_workflows", bound), serving_operation("previewExpression"):
        assert await runs.get_step_items(run, own_run, "hook", None) == [{"score": 1}]
        unbound = runs.get_step_items(run, other_run, "hook", None)
        assert await code_of(unbound) == "auth.forbidden"
    with serving_bound_targets("run_workflows", bound):
        assert await code_of(runs.get_step_items(run, own_run, "hook", None)) == "auth.forbidden"
        for operation in ("checkExpression", "getWorkflow", "getRun"):
            with serving_operation(operation):
                outside = runs.get_step_items(run, own_run, "hook", None)
                assert await code_of(outside) == "auth.forbidden", operation
    assert await runs.get_step_items(ana, other_run, "hook", None) == [{"score": 1}]


async def test_a_check_tells_a_supplied_shape_from_a_source_that_did_not_resolve(
    harness: RealAssistantHarness, monkeypatch: pytest.MonkeyPatch
) -> None:
    """M8's guard end to end (oaf-kernel#241 review): M1 cannot tell a source-free
    ``checkExpression`` from one whose source did not resolve, so M8 must never ask the second as
    the first. A supplied shape is checked under the one targetless ``workflow.read``; an unknown
    run or sample is refused as missing, and M1 is never asked a targetless read for it."""
    conv = await _conversation(harness)
    await _recorded(harness, conv)
    authorizer = harness.m01.authorizer
    real = authorizer.authorize
    asked: list[tuple[str | None, str, str | None]] = []

    async def recording(ctx: Any, action: str, target: Target | None = None) -> None:
        asked.append((CURRENT_OPERATION.get(), action, None if target is None else target.ref.id))
        await real(ctx, action, target)

    monkeypatch.setattr(authorizer, "authorize", recording)
    targetless = ("checkExpression", "workflow.read", None)
    shape = {"item": {"type": "object", "properties": {"score": {"type": "number"}}}}
    supplied = await harness.tool(
        conv, "workflows.check_expression.check", **_check(scope_shape=shape)
    )
    assert supplied.error_code is None and list(supplied.value["problems"]) == []
    assert targetless in asked
    for name, source, missing in (
        ("run", {"run_id": new_id("run"), "node_id": "hook"}, "run.not_found"),
        ("sample", {"sample_id": new_id("smp")}, "sample.not_found"),
    ):
        asked.clear()
        ghost = await harness.tool(conv, "workflows.check_expression.check", **_check(**source))
        assert ghost.error_code == missing, name
        assert targetless not in asked, (name, asked)


async def test_m9s_bound_read_over_the_internal_listener_is_resolved_for_the_run(
    harness: RealAssistantHarness,
) -> None:
    """M9 re-asks the bound ``workflow.read`` itself before it hands the assistant's run a run's
    step items (oaf-kernel#241), over M1's internal listener, where nothing resolved
    ``run_workflows``. The listener resolves it for the calling run from M15's rows: the
    workflow the run created is admitted while ``previewExpression`` is served, another the user
    can read is not, and a listener given no resolver admits nothing bound. A session is decided
    as before."""
    conv = await _conversation(harness)
    ana = await harness.person("usr_ana", "t1")
    mine, _ = await _recorded(harness, conv)
    with serving_operation("createWorkflow"):
        other = (await harness.workflows.create_workflow(ana, "Hers", graph=HOOKED)).id
    run = await harness.run_context_of(conv)
    reader = RunWorkflowsReader(harness.engine, harness.m01.authorizer)
    assert await reader.run_workflows(run) == await harness.workflows.workflows_of_run(run)
    assert await reader.run_workflows(ana) == frozenset()

    def listener(**bound: Any) -> IdentityInternal:
        return IdentityInternal(
            credentials=harness.m01.credentials,
            directory=cast(Any, None),
            authorizer=harness.m01.authorizer,
            bound_targets=bound,
        )

    resolving = listener(run_workflows=reader.run_workflows)
    bare = listener()

    def read(workflow_id: str, operation: str | None) -> AuthorizeRequest:
        target = Target(ref=TargetRef(kind="workflow", id=workflow_id))
        return AuthorizeRequest(action="workflow.read", target=target, operation_id=operation)

    async def answer(internal: IdentityInternal, ctx: Any, request: AuthorizeRequest) -> str:
        token = current_tenant_context.set(ctx)
        try:
            await internal.authorize(request)
        except ApiError as exc:
            return exc.code
        finally:
            current_tenant_context.reset(token)
        return "admitted"

    assert await answer(resolving, run, read(mine, "previewExpression")) == "admitted"
    assert await answer(resolving, run, read(other, "previewExpression")) == "auth.forbidden"
    for operation in (None, "getRun", "listWorkflows"):
        assert await answer(resolving, run, read(mine, operation)) == "auth.forbidden", operation
    assert await answer(bare, run, read(mine, "previewExpression")) == "auth.forbidden"
    assert await answer(resolving, ana, read(other, "previewExpression")) == "admitted"
