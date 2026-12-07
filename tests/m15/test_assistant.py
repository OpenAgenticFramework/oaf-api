# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M15's walls around conversations, turns, the profile and the run-ended job (oaf-api#52).

Each test holds one rule the kernel suite does not reach in this slice: who reaches a conversation
(its user, an admin for reading, its own run, nobody else), which credential each operation
admits, the onboarding limit writing nothing, and the ``run.run.*`` job's one write.
"""

from typing import Any

import psycopg
import pytest
from oaf_kernel.contracts.m01_identity import serving_operation
from oaf_kernel.contracts.m15_assistant import (
    Message,
    OnboardingProfileIn,
    OnboardingSuggestion,
)
from oaf_kernel.db import scoped_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import new_id
from oaf_kernel.pagination import PageParams
from oaf_kernel.providers.types import TextPart
from sqlalchemy import text

from oaf_api.m15_assistant.service import ONBOARDING_KICKOFF, onboarding_kickoff
from tests.m15.harness import RealAssistantHarness, code_of

NOT_FOUND = "assistant.conversation_not_found"
KIND = "auth.credential_kind_not_accepted"


def _say(words: str) -> list[Message]:
    return [Message(role="user", parts=[TextPart(text=words)])]


async def test_a_run_reaches_only_its_own_conversation(harness: RealAssistantHarness) -> None:
    a = harness.assistant
    ana = await harness.person("usr_ana", "t1")
    mine = await a.start_conversation(ana, "build_agent", None)
    theirs = await a.start_conversation(ana, "build_agent", None)
    run = await harness.run_context_of(mine.id)
    await a.append_turns(run, mine.id, mine.run_id, _say("mine"))
    assert await code_of(a.append_turns(run, theirs.id, mine.run_id, _say("x"))) == NOT_FOUND
    assert await code_of(a.list_turns(run, theirs.id, PageParams())) == NOT_FOUND
    # The other conversation's own run does reach it: the refusal above is about whose run.
    other = await harness.run_context_of(theirs.id)
    await a.append_turns(other, theirs.id, theirs.run_id, _say("theirs"))
    texts = [
        t.message.parts[0].text for t in (await a.list_turns(ana, theirs.id, PageParams())).items
    ]
    assert texts == ["theirs"]


async def test_a_run_is_admitted_only_while_serving_an_operation_it_holds(
    harness: RealAssistantHarness,
) -> None:
    """M1 confines the assistant's run to its operation list (R12): the same call with no
    operation bound, or bound to one it does not hold, is refused and answered as not found."""
    ana = await harness.person("usr_ana", "t1")
    conv = await harness.assistant.start_conversation(ana, "build_agent", None)
    run = await harness.run_context_of(conv.id)
    real = harness.real_assistant
    assert await code_of(real.list_turns(run, conv.id, PageParams())) == NOT_FOUND
    with serving_operation("deleteAgent"):
        assert await code_of(real.list_turns(run, conv.id, PageParams())) == NOT_FOUND
    with serving_operation("listAssistantTurns"):
        assert (await real.list_turns(run, conv.id, PageParams())).items == []


async def test_run_user_names_the_conversations_user_in_the_callers_workspace_only(
    harness: RealAssistantHarness,
) -> None:
    """OpenAgenticFramework#667: whoever answers the run's form in the workspace, the user is the
    conversation's; another workspace and a run of no conversation name nobody."""
    real = harness.real_assistant
    ana = await harness.person("usr_ana", "t1")
    conv = await harness.assistant.start_conversation(ana, "build_agent", None)
    assert conv.run_id is not None
    bo = await harness.person("usr_bo", "t1")
    assert await real.run_user(ana, conv.run_id) == ana.actor.id
    assert await real.run_user(bo, conv.run_id) == ana.actor.id
    elsewhere = await harness.person("usr_ana", "t2")
    assert await real.run_user(elsewhere, conv.run_id) is None
    assert await real.run_user(ana, new_id("run")) is None


async def test_another_user_reaches_nothing_and_an_admin_reads_without_speaking(
    harness: RealAssistantHarness,
) -> None:
    a = harness.assistant
    ana = await harness.person("usr_ana", "t1")
    conv = await a.start_conversation(ana, "build_agent", None)
    await a.append_turns(await harness.run_context_of(conv.id), conv.id, conv.run_id, _say("hi"))
    bo = await harness.person("usr_bo", "t1")
    assert await code_of(a.get_conversation(bo, conv.id)) == NOT_FOUND
    assert await code_of(a.list_turns(bo, conv.id, PageParams())) == NOT_FOUND
    assert await code_of(a.send_message(bo, conv.id, "hello")) == NOT_FOUND
    assert (await a.list_conversations(bo, None, PageParams())).items == []
    admin = await harness.person("usr_admin", "t1", "admin")
    assert (await a.get_conversation(admin, conv.id)).id == conv.id
    assert len((await a.list_turns(admin, conv.id, PageParams())).items) == 1
    assert await code_of(a.send_message(admin, conv.id, "hello")) == NOT_FOUND
    # A conversation of another tenant is not found by its id, to its own user's other session.
    elsewhere = await harness.person("usr_ana", "t2")
    assert await code_of(a.get_conversation(elsewhere, conv.id)) == NOT_FOUND


async def test_each_operation_admits_only_its_credential_kinds(
    harness: RealAssistantHarness,
) -> None:
    a = harness.assistant
    ana = await harness.person("usr_ana", "t1")
    conv = await a.start_conversation(ana, "build_agent", None)
    run = await harness.run_context_of(conv.id)
    # A run cannot act as its user on the user's own operations.
    assert await code_of(a.status(run)) == KIND
    assert await code_of(a.start_conversation(run, "build_agent", None)) == KIND
    assert await code_of(a.send_message(run, conv.id, "x")) == KIND
    assert await code_of(a.get_profile(run)) == KIND
    # A person never writes the run's memory.
    assert await code_of(a.append_turns(ana, conv.id, conv.run_id, _say("x"))) == KIND


async def test_turns_are_stored_under_the_conversations_run_whatever_the_call_says(
    harness: RealAssistantHarness,
) -> None:
    a = harness.assistant
    ana = await harness.person("usr_ana", "t1")
    conv = await a.start_conversation(ana, "build_agent", None)
    run = await harness.run_context_of(conv.id)
    await a.append_turns(run, conv.id, "run_" + "0" * 32, _say("one"))
    await a.append_turns(run, conv.id, conv.run_id, _say("two"))
    page = await a.list_turns(ana, conv.id, PageParams())
    assert [t.seq for t in page.items] == [1, 2]
    assert {t.run_id for t in page.items} == {conv.run_id}


async def test_the_sixth_question_writes_nothing(harness: RealAssistantHarness) -> None:
    a = harness.assistant
    ana = await harness.person("usr_ana", "t1")
    conv = await a.start_conversation(ana, "onboarding", None)
    run = await harness.run_context_of(conv.id)
    for _ in range(5):
        await a.save_profile(run, OnboardingProfileIn(question_asked=True))
    sixth = a.save_profile(run, OnboardingProfileIn(question_asked=True, goals="planted"))
    assert await code_of(sixth) == "assistant.onboarding_question_limit"
    profile = await a.get_profile(ana)
    assert profile.questions_asked == 5 and profile.goals is None and not profile.completed
    # The database holds the same limit on its own (rule 3), whatever a service says.
    row = harness.su.execute(
        "SELECT count(*) FROM pg_constraint WHERE conrelid = "
        "'m15_assistant.onboarding_profiles'::regclass AND contype = 'c' "
        "AND pg_get_constraintdef(oid) LIKE '%questions_asked >= 0%' "
        "AND pg_get_constraintdef(oid) LIKE '%questions_asked <= 5%'"
    ).fetchone()
    assert row is not None and row[0] == 1


async def test_a_run_writes_only_its_own_users_profile(harness: RealAssistantHarness) -> None:
    a = harness.assistant
    ana = await harness.person("usr_ana", "t1")
    bo = await harness.person("usr_bo", "t1")
    conv = await a.start_conversation(bo, "onboarding", None)
    run = await harness.run_context_of(conv.id)
    saved = await a.save_profile(run, OnboardingProfileIn(goals="bo's"))
    assert saved.user_id == bo.actor.id
    assert (await a.get_profile(ana)).goals is None
    assert (await a.get_profile(bo)).goals == "bo's"
    completed = [p for t, p in harness.events() if t == "assistant.onboarding.completed"]
    assert completed == [{"user_id": bo.actor.id, "skipped": False, "questions_asked": 0}]


async def test_the_onboarding_save_keeps_the_suggestion_and_audits_only_its_name(
    harness: RealAssistantHarness,
) -> None:
    """OpenAgenticFramework#569: the final ``onboarding.save_profile`` from the run carries the
    answers and one suggestion; the person's own read answers it, the row holds it as JSON, the
    audit entry names the field and never its text, and the database refuses an unknown kind
    whatever a service sends."""
    a = harness.assistant
    ana = await harness.person("usr_ana", "t1")
    conv = await a.start_conversation(ana, "onboarding", None)
    run = await harness.run_context_of(conv.id)
    suggestion = OnboardingSuggestion(
        kind="agent",
        title="A support agent that answers order and shipping questions in Spanish",
        request="Build an agent that answers our customers' order and shipping questions.",
    )
    saved = await a.save_profile(
        run, OnboardingProfileIn(goals="answer shipping questions", suggestion=suggestion)
    )
    assert saved.completed and saved.suggestion == suggestion
    assert (await a.get_profile(ana)).suggestion == suggestion
    row = harness.su.execute(
        "SELECT suggestion FROM m15_assistant.onboarding_profiles WHERE user_id = %s",
        (saved.user_id,),
    ).fetchone()
    assert row is not None and row[0] == suggestion.model_dump()
    audited = harness.su.execute(
        "SELECT after::text FROM m13_observability.audit_entries "
        "WHERE action = 'assistant.profile.saved' ORDER BY seq DESC LIMIT 1"
    ).fetchone()
    assert audited is not None and '"suggestion"' in audited[0]
    assert "shipping questions in Spanish" not in audited[0]
    # A question counted carries none, and writes nothing.
    refused = a.save_profile(run, OnboardingProfileIn(question_asked=True, suggestion=suggestion))
    assert await code_of(refused) == "request.validation"
    assert (await a.get_profile(ana)).questions_asked == 0
    # The database holds the shape's floor on its own: no unknown kind, no object without one.
    for planted in ('{"kind": "app"}', "{}", '"text"'):
        with pytest.raises(psycopg.errors.CheckViolation):
            harness.su.execute(
                "UPDATE m15_assistant.onboarding_profiles SET suggestion = %s::jsonb "
                "WHERE user_id = %s",
                (planted, saved.user_id),
            )
    assert (await a.get_profile(ana)).suggestion == suggestion


async def test_a_skip_wins_over_a_counted_question_carrying_a_suggestion(
    harness: RealAssistantHarness,
) -> None:
    """OpenAgenticFramework#569: ``skipped`` with ``question_asked`` and a suggestion is never
    refused for them: the skip is recorded and an older suggestion is cleared."""
    a = harness.assistant
    ana = await harness.person("usr_ana", "t1")
    conv = await a.start_conversation(ana, "onboarding", None)
    run = await harness.run_context_of(conv.id)
    suggestion = OnboardingSuggestion(kind="agent", title="Lead finder", request="Find leads.")
    await a.save_profile(run, OnboardingProfileIn(goals="leads", suggestion=suggestion))
    assert (await a.get_profile(ana)).suggestion == suggestion
    both = await a.save_profile(
        run, OnboardingProfileIn(skipped=True, question_asked=True, suggestion=suggestion)
    )
    assert both.skipped and both.suggestion is None
    row = harness.su.execute(
        "SELECT skipped, suggestion FROM m15_assistant.onboarding_profiles WHERE user_id = %s",
        (both.user_id,),
    ).fetchone()
    assert row is not None and row[0] is True and row[1] is None


async def test_the_run_ended_job_closes_its_conversation_and_reads_no_turn(
    harness: RealAssistantHarness,
) -> None:
    a = harness.assistant
    ana = await harness.person("usr_ana", "t1")
    ended = await a.start_conversation(ana, "build_agent", None)
    kept = await a.start_conversation(ana, "build_agent", None)
    await a.append_turns(
        await harness.run_context_of(ended.id), ended.id, ended.run_id, _say("secret plan")
    )
    await harness.end_run(ended.id)
    assert (await a.get_conversation(ana, ended.id)).state == "closed"
    assert (await a.get_conversation(ana, kept.id)).state == "open"
    assert await code_of(a.send_message(ana, ended.id, "late")) == "assistant.conversation_closed"
    # Section 1 admits the job on conversations and the outbox only: under its credential the
    # wall shows it no turn, no change and no profile.
    job = await harness.m01.context("t1", "job")
    async with scoped_transaction(harness.engine, job) as conn:
        seen: dict[str, Any] = {
            table: (
                await conn.execute(text(f"SELECT count(*) FROM m15_assistant.{table}"))
            ).scalar()
            for table in ("turns", "changes", "onboarding_profiles", "conversations")
        }
    assert seen == {"turns": 0, "changes": 0, "onboarding_profiles": 0, "conversations": 2}
    # A second end of the same run closes nothing more.
    assert not await harness.real_assistant.close_for_run(job, ended.run_id)


async def test_a_conversation_is_started_under_the_users_session_and_announced(
    harness: RealAssistantHarness,
) -> None:
    a = harness.assistant
    ana = await harness.person("usr_ana", "t1")
    agent = (await harness.service.create_agent(ana, "Leads", None)).id
    conv = await a.start_conversation(ana, "change_agent", agent)
    assert conv.target_id == agent and conv.user_id == ana.actor.id
    started = [p for t, p in harness.events() if t == "assistant.conversation.started"]
    assert started == [
        {
            "conversation_id": conv.id,
            "mode": "change_agent",
            "target_id": agent,
            "run_id": conv.run_id,
        }
    ]
    # Another user's agent, which Bo cannot see, is not a target Bo can name.
    bo = await harness.person("usr_bo", "t1")
    refused = a.start_conversation(bo, "change_agent", agent)
    assert await code_of(refused) == "assistant.target_not_found"
    # A message is the run's next input, through M9.
    await a.send_message(ana, conv.id, "make it shorter")
    assert harness.runs.inputs[-1] == (conv.run_id, {"kind": "message", "text": "make it shorter"})


async def test_another_users_session_cannot_append_to_a_conversation(
    harness: RealAssistantHarness,
) -> None:
    """Only the conversation's own run writes its memory (section 3: ``appendAssistantTurns``
    admits ``run`` alone): Bo's session appending to Ana's conversation is refused, and so is
    Ana's own, and nothing is written."""
    a = harness.assistant
    ana = await harness.person("usr_ana", "t1")
    bo = await harness.person("usr_bo", "t1")
    conv = await a.start_conversation(ana, "build_agent", None)
    for person in (bo, ana):
        refused = a.append_turns(person, conv.id, conv.run_id, _say("planted"))
        assert await code_of(refused) == KIND
    assert harness.su.execute("SELECT count(*) FROM m15_assistant.turns").fetchone() == (0,)


async def test_the_row_is_committed_before_the_run_starts_and_a_failed_start_closes_it(
    harness: RealAssistantHarness,
) -> None:
    """The run M9 starts must find its conversation, so the row is committed first, open and with
    no run yet; when M9 refuses the start, the row is closed as a failed start and never shown."""
    a = harness.assistant
    ana = await harness.person("usr_ana", "t1")
    conv = await a.start_conversation(ana, "build_agent", None)
    assert harness.runs.row_at_start[-1] == ("open", None)
    assert (await a.get_conversation(ana, conv.id)).run_id == conv.run_id
    harness.runs.fail_next = ApiError("platform.unavailable", status=503)
    refused = a.start_conversation(ana, "onboarding", None)
    assert await code_of(refused) == "platform.unavailable"
    assert harness.runs.row_at_start[-1] == ("open", None)
    rows = harness.su.execute(
        "SELECT state, closed_reason, run_id FROM m15_assistant.conversations "
        "WHERE mode = 'onboarding'"
    ).fetchall()
    assert [tuple(r) for r in rows] == [("closed", "start_failed", None)]
    listed = (await a.list_conversations(ana, None, PageParams())).items
    assert [c.id for c in listed] == [conv.id]
    assert not [t for t, _ in harness.events() if t == "assistant.conversation.started"][1:]


async def test_the_api_login_moves_only_what_the_service_moves(
    harness: RealAssistantHarness,
) -> None:
    """``oaf_app`` may update a conversation's turn counter and its start's outcome, and never its
    user, mode or target; of a change record only its state moves, with undo (oaf-api#53)."""

    def may(table: str, column: str) -> bool:
        row = harness.su.execute(
            "SELECT has_column_privilege('oaf_app', %s, %s, 'UPDATE')",
            (f"m15_assistant.{table}", column),
        ).fetchone()
        assert row is not None
        return bool(row[0])

    movable = {"last_turn_seq", "run_id", "state", "closed_at", "closed_reason"}
    for column in ("id", "tenant_id", "user_id", "mode", "target_id", "created_at", *movable):
        assert may("conversations", column) == (column in movable), column
    assert may("changes", "state")
    for column in ("reversing_call", "revision_after", "target_id", "request_id", "created_at"):
        assert not may("changes", column), column


async def test_a_tool_results_recorded_verdict_is_kept_and_an_unrecorded_one_stays_absent(
    harness: RealAssistantHarness,
) -> None:
    """OpenAgenticFramework#456: the engine stores whether each tool result may be outside content,
    and a replay reads it back. The verdict comes back exactly as written, and a part written
    without one is stored without the key -- so it still reads as unrecorded (outside content),
    and an older reader still accepts it."""
    from oaf_kernel.providers.types import ToolCallPart, ToolResultPart

    from oaf_api.m15_assistant.service import _conversation_uuid

    a = harness.assistant
    ana = await harness.person("usr_ana", "t1")
    conv = await a.start_conversation(ana, "build_agent", None)
    run = await harness.run_context_of(conv.id)
    turns = [
        Message(role="assistant", parts=[ToolCallPart(id="c1", name="agents.get", arguments={})]),
        Message(
            role="tool",
            parts=[
                ToolResultPart(tool_call_id="c1", content="{}", untrusted=False),
                ToolResultPart(tool_call_id="c2", content="{}", untrusted=True),
                ToolResultPart(tool_call_id="c3", content="{}"),
            ],
        ),
    ]
    await a.append_turns(run, conv.id, conv.run_id, turns)
    page = await a.list_turns(ana, conv.id, PageParams())
    assert [t.message for t in page.items] == turns
    results = page.items[1].message.parts
    assert [getattr(p, "untrusted", "missing") for p in results] == [False, True, None]
    async with scoped_transaction(harness.engine, ana) as conn:
        stored = (
            await conn.execute(
                text(
                    "SELECT message FROM m15_assistant.turns WHERE conversation_id = :c AND seq = 2"
                ),
                {"c": _conversation_uuid(conv.id)},
            )
        ).scalar_one()
    assert ["untrusted" in p for p in stored["parts"]] == [True, True, False]


async def test_an_onboarding_conversation_queues_the_kickoff_and_no_other_mode_does(
    harness: RealAssistantHarness,
) -> None:
    """oaf-api#600: the wizard waits for the assistant's first question and the long-lived run
    waits for an input, so nothing ever happened. M17 step 7 has the assistant *start* the wizard:
    an onboarding conversation's run gets one first input from M15 at start. A build conversation,
    where the person speaks first, gets none."""
    a = harness.assistant
    ana = await harness.person("usr_ana", "t1")
    built = await a.start_conversation(ana, "build_agent", None)
    assert [p for r, p in harness.runs.inputs if r == built.run_id] == []
    onboarding = await a.start_conversation(ana, "onboarding", None)
    assert [p for r, p in harness.runs.inputs if r == onboarding.run_id] == [
        onboarding_kickoff("en")
    ]
    # Queued once the run id is committed: the box loads its memory through that row first.
    assert harness.runs.row_at_input == ["open"]


@pytest.mark.parametrize(("language", "named"), [("en", "English"), ("es", "Spanish")])
async def test_the_kickoff_names_the_persons_interface_language(
    harness: RealAssistantHarness, language: str, named: str
) -> None:
    """OpenAgenticFramework#611: on a fresh install with an English UI the onboarding assistant
    opened in Spanish. Before the person writes anything the prompt's "reply in the language they
    write in" has nothing to go on, so the first input names the language the UI shows itself in
    (M1's ``users.language``). Asserted on what the run is handed, not on a model's answer."""
    a = harness.assistant
    ana = await harness.person("usr_ana", "t1")
    harness.su.execute(
        "UPDATE m01_identity.users SET language = %s WHERE email = %s",
        (language, "usr_ana@example.com"),
    )
    conv = await a.start_conversation(ana, "onboarding", None)
    [sent] = [p for r, p in harness.runs.inputs if r == conv.run_id]
    assert sent["message"].startswith(ONBOARDING_KICKOFF["message"])
    assert f"Their interface language is {named}" in sent["message"]
    other = "Spanish" if named == "English" else "English"
    assert other not in sent["message"]


async def test_a_kickoff_that_cannot_be_queued_closes_the_conversation(
    harness: RealAssistantHarness,
) -> None:
    """A conversation whose kickoff never reached the run would wait forever, and the wizard picks
    up an open one on the next visit. So it is closed as a failed start and the error is raised."""
    a = harness.assistant
    ana = await harness.person("usr_ana", "t1")
    harness.runs.fail_next_input = ApiError("platform.unavailable", status=503)
    assert await code_of(a.start_conversation(ana, "onboarding", None)) == "platform.unavailable"
    rows = harness.su.execute(
        "SELECT state, closed_reason, run_id FROM m15_assistant.conversations "
        "WHERE mode = 'onboarding'"
    ).fetchall()
    assert [tuple(r) for r in rows] == [("closed", "start_failed", None)]
    assert (await a.list_conversations(ana, None, PageParams())).items == []
    assert not [t for t, _ in harness.events() if t == "assistant.conversation.started"]


async def test_the_kickoff_is_never_shown_as_something_the_person_said(
    harness: RealAssistantHarness,
) -> None:
    """The run stores the kickoff as the first user turn (with the run's own input in front of
    it, as the engine sends both). The person and an admin are not shown it; the run's own memory
    read keeps it, since a provider needs the thread to start with a user turn. A later message
    with the same words is the person's and is shown."""
    a = harness.assistant
    ana = await harness.person("usr_ana", "t1")
    conv = await a.start_conversation(ana, "onboarding", None)
    run = await harness.run_context_of(conv.id)
    first = Message(
        role="user",
        parts=[
            TextPart(text='{"mode": "onboarding", "target_id": null}'),
            TextPart(text=ONBOARDING_KICKOFF["message"]),
        ],
    )
    asked = Message(role="assistant", parts=[TextPart(text="What do you do?")])
    await a.append_turns(run, conv.id, conv.run_id, [first, asked])
    # The kickoff that names the language is left out just the same (OpenAgenticFramework#611).
    named = Message(role="user", parts=[TextPart(text=onboarding_kickoff("es")["message"])])
    second = await a.start_conversation(ana, "onboarding", None)
    second_run = await harness.run_context_of(second.id)
    await a.append_turns(second_run, second.id, second.run_id, [named, asked])
    assert (await a.list_turns(ana, second.id, PageParams())).items[0].seq == 2
    await a.append_turns(run, conv.id, conv.run_id, _say(ONBOARDING_KICKOFF["message"]))
    admin = await harness.person("usr_admin", "t1", "admin")
    for reader in (ana, admin):
        page = await a.list_turns(reader, conv.id, PageParams())
        assert [(t.seq, t.message.role) for t in page.items] == [(2, "assistant"), (3, "user")]
    own = await a.list_turns(run, conv.id, PageParams())
    assert [t.seq for t in own.items] == [1, 2, 3]
