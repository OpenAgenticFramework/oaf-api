# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Which builds are in progress, and discarding one (OpenAgenticFramework#664; contract M15
*Amendments (2026-11-29, OpenAgenticFramework#664)*), over the real database, M6 and M8.
"""

from typing import Any

import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import to_uuid
from oaf_kernel.providers.types import Message, TextPart, ToolCallPart

from oaf_api.m15_assistant.service import read_definition
from tests.m15.harness import RealAssistantHarness

pytestmark = pytest.mark.asyncio


async def code_of(awaitable: Any) -> str:
    with pytest.raises(ApiError) as caught:
        await awaitable
    return caught.value.code


async def _build(harness: RealAssistantHarness, who: TenantContext, *, create: bool) -> Any:
    conv = await harness.assistant.start_conversation(who, "build_agent", None)
    agent = None
    if create:
        made = await harness.forward_call(conv.id, "createAgent")
        run = await harness.run_context_of(conv.id)
        await harness.assistant.record_change(run, conv.id, made)
        agent = made.target_id
    return conv, agent


async def _says(harness: RealAssistantHarness, conv: Any, *messages: Message) -> None:
    run = await harness.run_context_of(conv.id)
    await harness.assistant.append_turns(run, conv.id, conv.run_id, list(messages))


def _user(text: str) -> Message:
    return Message(role="user", parts=[TextPart(text=text)])


def _assistant(text: str) -> Message:
    return Message(role="assistant", parts=[TextPart(text=text)])


def _closed(harness: RealAssistantHarness, conv: Any) -> tuple[str, str | None]:
    row = harness.su.execute(
        "SELECT state, closed_reason FROM m15_assistant.conversations WHERE id = %s",
        (to_uuid(conv.id, "asc"),),
    ).fetchone()
    assert row is not None
    return (row[0], row[1])


async def test_builds_in_progress_are_drafts_and_waiting_conversations(
    harness: RealAssistantHarness,
) -> None:
    a = harness.assistant
    ana = await harness.person("usr_ana", "t1")
    drafted, agent = await _build(harness, ana, create=True)
    asked, _ = await _build(harness, ana, create=False)
    await _says(harness, asked, _user("I need help"), _assistant("Which inbox **should it read?**"))
    carded, _ = await _build(harness, ana, create=False)
    harness.runs.waiting.add(carded.run_id)
    # The tester's rows: open conversations that created nothing and ask nothing.
    health, _ = await _build(harness, ana, create=False)
    await _says(
        harness, health, _user("Reply with the single word ready. Ready?"), _assistant("ready")
    )
    empty, _ = await _build(harness, ana, create=False)
    # A question the assistant asked before its own tool call is not waiting for an answer.
    calling, _ = await _build(harness, ana, create=False)
    await _says(
        harness,
        calling,
        Message(
            role="assistant",
            parts=[
                TextPart(text="Which tools are there?"),
                ToolCallPart(id="call_1", name="tools.find", arguments={}),
            ],
        ),
    )
    # A question the person has answered is not either.
    answered, _ = await _build(harness, ana, create=False)
    await _says(harness, answered, _assistant("Which inbox?"), _user("Support. Is that enough?"))

    builds = await a.list_builds(ana, None)
    assert [b.conversation.id for b in builds] == [carded.id, asked.id, drafted.id]
    assert [b.waiting for b in builds] == [True, True, False]
    assert builds[0].draft is None and builds[1].draft is None
    found = builds[2].draft
    now = await harness.service.get_agent(ana, agent)
    assert found is not None
    assert (found.kind, found.id, found.name) == ("agent", agent, now.name)
    assert found.updated_at == now.updated_at
    # The stored target is null in a build, and stays so.
    assert builds[2].conversation.target_id is None
    assert harness.runs.waiting_reads == 1
    # Every one of them is open: what is offered is decided by what they made.
    for conv in (drafted, asked, carded, health, empty, calling, answered):
        assert _closed(harness, conv) == ("open", None)
    assert await a.list_builds(ana, "build_workflow") == []
    # Another person's builds, an admin's reading included, are not the caller's.
    admin = await harness.person("usr_boss", "t1", "admin")
    assert await a.list_builds(admin, None) == []


async def test_a_published_build_is_not_in_progress(harness: RealAssistantHarness) -> None:
    a = harness.assistant
    ana = await harness.person("usr_ana", "t1")
    conv, agent = await _build(harness, ana, create=True)
    assert [b.conversation.id for b in await a.list_builds(ana, "build_agent")] == [conv.id]
    await harness.publish_by_person("usr_ana", agent)
    # Its last word is a question and a card is open: it made what it was for, so it is finished.
    await _says(harness, conv, _assistant("It is live. Anything else?"))
    harness.runs.waiting.add(conv.run_id)
    assert await a.list_builds(ana, "build_agent") == []
    # Published, then stopped: it has been published.
    await harness.service.stop_agent(ana, agent)
    assert await a.list_builds(ana, "build_agent") == []
    # A draft that was deleted, and a create that was undone, leave nothing to continue.
    gone, deleted = await _build(harness, ana, create=True)
    await harness.service.delete_agent(ana, deleted)
    undone, _ = await _build(harness, ana, create=True)
    harness.su.execute(
        "UPDATE m15_assistant.changes SET state = 'undone' WHERE conversation_id = %s",
        (to_uuid(undone.id, "asc"),),
    )
    await _says(harness, undone, _assistant("Undone. What next?"))
    harness.su.commit()
    assert await a.list_builds(ana, "build_agent") == []
    for conversation in (conv, gone, undone):
        assert _closed(harness, conversation) == ("open", None)


async def test_a_build_m9_cannot_answer_for_is_an_error_never_not_waiting(
    harness: RealAssistantHarness,
) -> None:
    ana = await harness.person("usr_ana", "t1")
    await _build(harness, ana, create=True)
    harness.runs.fail_next_waiting = ApiError("platform.unavailable", status=503)
    assert len(await harness.assistant.list_builds(ana, None)) == 1  # a draft needs no M9
    await _build(harness, ana, create=False)
    assert await code_of(harness.assistant.list_builds(ana, None)) == "platform.unavailable"


async def test_discard_closes_the_conversation_not_the_draft(
    harness: RealAssistantHarness,
) -> None:
    a = harness.assistant
    ana = await harness.person("usr_ana", "t1")
    conv, agent = await _build(harness, ana, create=True)
    before = await harness.service.get_agent(ana, agent)
    closed = await a.discard(ana, conv.id)
    assert closed.state == "closed" and _closed(harness, conv) == ("closed", "discarded")
    assert await a.list_builds(ana, None) == []
    after = await harness.service.get_agent(ana, agent)
    assert (after.revision, after.state) == (before.revision, before.state)
    assert await code_of(a.send_message(ana, conv.id, "hello")) == "assistant.conversation_closed"
    discarded = [a for a, _ in harness.audit_of(conv.id) if a.endswith(".discarded")]
    assert discarded == ["assistant.conversation.discarded"]
    # Again: answered as it is, nothing written.
    again = await a.discard(ana, conv.id)
    assert again.state == "closed"
    assert discarded == [a for a, _ in harness.audit_of(conv.id) if a.endswith(".discarded")]
    assert _closed(harness, conv) == ("closed", "discarded")


async def test_discard_is_the_conversations_user_alone(harness: RealAssistantHarness) -> None:
    a = harness.assistant
    ana = await harness.person("usr_ana", "t1")
    conv, _ = await _build(harness, ana, create=False)
    bea = await harness.person("usr_bea", "t1")
    admin = await harness.person("usr_boss", "t1", "admin")
    for other in (bea, admin):
        assert await code_of(a.discard(other, conv.id)) == "assistant.conversation_not_found"
    run = await harness.run_context_of(conv.id)
    assert await code_of(a.discard(run, conv.id)) == "auth.credential_kind_not_accepted"
    assert await code_of(a.list_builds(run, None)) == "auth.credential_kind_not_accepted"
    assert _closed(harness, conv) == ("open", None)


async def test_discard_of_a_closed_conversation_keeps_its_reason(
    harness: RealAssistantHarness,
) -> None:
    ana = await harness.person("usr_ana", "t1")
    conv, _ = await _build(harness, ana, create=False)
    harness.su.execute(
        "UPDATE m15_assistant.conversations SET state = 'closed', closed_at = now(), "
        "closed_reason = 'run_ended' WHERE id = %s",
        (to_uuid(conv.id, "asc"),),
    )
    harness.su.commit()
    assert (await harness.assistant.discard(ana, conv.id)).state == "closed"
    assert _closed(harness, conv) == ("closed", "run_ended")
    assert harness.runs.cancelled == []


async def test_assistant_definition_of_a_discarded_conversation_is_closed(
    harness: RealAssistantHarness,
) -> None:
    await harness.install_assistant_package("1.0.0")
    ana = await harness.person("usr_ana", "t1")
    conv, agent = await _build(harness, ana, create=True)
    run = await harness.run_context_of(conv.id)
    read = (harness.engine, harness.m01.authorizer, run, conv.run_id)
    assert (await read_definition(*read)).prompt  # the control: served while it is open
    await harness.assistant.discard(ana, conv.id)
    assert await code_of(read_definition(*read)) == "assistant.conversation_closed"
    # A turn already under way still records what it changed.
    made = await harness.forward_call(
        conv.id, "updateAgentDraft", target_id=agent, fields={"prompt": "Refunds"}
    )
    recorded = await harness.assistant.record_change(run, conv.id, made)
    assert recorded.state == "applied"


async def test_the_kind_a_build_builds_decides_its_draft(harness: RealAssistantHarness) -> None:
    """A workflow build is about its workflow: an agent it left unpublished is no draft of it, so
    it neither keeps the build in progress nor stops it waiting on the person."""
    await harness.enable_workflows()
    ana = await harness.person("usr_ana", "t1")
    conv = await harness.assistant.start_conversation(ana, "build_workflow", None)
    run = await harness.run_context_of(conv.id)
    agent = await harness.forward_call(conv.id, "createAgent")
    await harness.assistant.record_change(run, conv.id, agent)
    # Only the other kind: no draft, and nothing it waits for.
    assert await harness.assistant.list_builds(ana, None) == []
    harness.runs.waiting.add(conv.run_id)
    [waits] = await harness.assistant.list_builds(ana, None)
    assert waits.draft is None and waits.waiting is True
    workflow = await harness.forward_call(conv.id, "createWorkflow")
    await harness.assistant.record_change(run, conv.id, workflow)
    [build] = await harness.assistant.list_builds(ana, None)
    assert build.draft is not None and build.waiting is False
    assert (build.draft.kind, build.draft.id) == ("workflow", workflow.target_id)
    harness.su.execute(
        "UPDATE m15_assistant.changes SET state = 'undone' WHERE target_id = %s",
        (workflow.target_id,),
    )
    harness.su.commit()
    assert await harness.assistant.list_builds(ana, None) == []


async def test_discard_cancels_the_run_after_it_closes_the_conversation(
    harness: RealAssistantHarness,
) -> None:
    ana = await harness.person("usr_ana", "t1")
    for code in (None, "run.not_found", "run.not_cancellable", "auth.forbidden"):
        conv, _ = await _build(harness, ana, create=False)
        if code is not None:
            harness.runs.fail_next_cancel = ApiError(code, status=409)
        assert (await harness.assistant.discard(ana, conv.id)).state == "closed"
        # Committed as closed when M9 is asked, and asked for this conversation's run.
        assert harness.runs.cancelled[-1] == (conv.run_id, "closed")
        assert _closed(harness, conv) == ("closed", "discarded")


async def test_a_discard_repeated_retries_the_cancel(harness: RealAssistantHarness) -> None:
    ana = await harness.person("usr_ana", "t1")
    conv, _ = await _build(harness, ana, create=False)
    harness.runs.fail_next_cancel = ApiError("platform.unavailable", status=503)
    assert await code_of(harness.assistant.discard(ana, conv.id)) == "platform.unavailable"
    assert _closed(harness, conv) == ("closed", "discarded")
    assert (await harness.assistant.discard(ana, conv.id)).state == "closed"
    assert harness.runs.cancelled == [(conv.run_id, "closed")] * 2
    discarded = [a for a, _ in harness.audit_of(conv.id) if a.endswith(".discarded")]
    assert discarded == ["assistant.conversation.discarded"]
