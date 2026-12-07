# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M6's memory (oaf-api#50, phase 3 Task 4a): threads per agent and caller, conversation with tool
work in ADR 0001's neutral format, and notes -- over the real M6, the real M1 deciding who a
credential is, and a real database whose walls hold the owner rule too.

The test names the issue lists are here, modelled on the kernel's ``M06AgentsSuite`` memory cases
(the full suite needs the full agents harness, which is not built yet), plus Review Focus 3 and the
database's half of the rules.

**Thread keys are namespaced per owner** (coordinator ruling on oaf-api#481, superseding plan
Gaps 16's ``thread.not_found``): a second key naming a key another key already holds gets a new,
empty thread of its own -- no shared history and no signal that the key exists elsewhere -- as
the kernel's ``test_api_threads_with_different_keys_never_share_history`` expects. That kernel
test also runs, unmodified, against this module (``test_the_kernel_suites_different_keys_case``).
"""

from collections.abc import AsyncIterator
from typing import Any

import psycopg
import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m07_engines import EngineDescriptor
from oaf_kernel.db import scoped_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import new_id, to_uuid
from oaf_kernel.pagination import PageParams
from oaf_kernel.providers.types import (
    Message,
    OpaquePart,
    TextPart,
    ToolCallPart,
    ToolResultPart,
)
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from oaf_api.m06_agents.memory import PostgresMemory
from oaf_api.m06_agents.types import AgentDraftChange, AgentMemory, AgentModelChoice, EngineChoice
from tests.dbsupport import Install
from tests.m06.harness import (
    MINIMAL,
    MINIMAL_GIT,
    MINIMAL_MEMORY,
    STUB_MODEL,
    STUB_PROVIDER,
    RealThreadsHarness,
    StubEngines,
)

#: An engine that renders the conversation and reads and saves notes (``memory.notes``), the
#: descriptor setting ``publishAgent`` admits notes on.
MINIMAL_NOTES = EngineDescriptor(
    engine_id="minimal",
    version="0.4.0",
    image_digest="sha256:" + "d" * 64,
    supported_settings=frozenset({"memory.conversation", "memory.notes"}),
    supported_provider_protocols=frozenset({"openai_chat", "anthropic_messages"}),
)


class MemoryHarness(RealThreadsHarness):
    """``RealThreadsHarness`` with ``PostgresMemory`` beside the slices' threads, and run
    credentials whose scope is the one M9 records at start: the agent and version run, who started
    it, and its thread."""

    def __init__(self, install: Install, database: str) -> None:
        super().__init__(install, database)
        self.engines = StubEngines((MINIMAL, MINIMAL_GIT, MINIMAL_MEMORY, MINIMAL_NOTES))
        self.memory: PostgresMemory

    async def start(self) -> None:
        await super().start()
        self.memory = PostgresMemory(self.engine, self.m01.authorizer)

    async def api_key_context(self, creator: TenantContext) -> TenantContext:
        """A key minted by ``creator``'s user, holding the admin role so it may see every agent of
        the tenant (``agent.read``): what is measured is the thread rule, and a key never widens
        to another owner's threads whatever its role."""
        key = await super().api_key_context(creator)
        self.su.execute(
            "UPDATE m01_identity.api_keys SET role = 'admin' WHERE id = %s",
            (to_uuid(key.actor.id, "key"),),
        )
        return key

    async def agent(
        self,
        tenant: str = "t1",
        *,
        conversation: bool = True,
        notes: bool = False,
        notes_scope: str = "agent",
    ) -> tuple[str, TenantContext]:
        """A published agent of ``tenant`` and its owner's session (a tenant owner, so an admin)."""
        owner = await self.context(tenant, "session", "owner")
        agent = await self.service.create_agent(owner, "Helper", None)
        agent = await self.service.update_agent_draft(
            owner,
            agent.id,
            agent.revision,
            AgentDraftChange(
                prompt="Answer briefly.",
                model=AgentModelChoice(provider_id=STUB_PROVIDER, model_name=STUB_MODEL),
                engine=EngineChoice(
                    engine_id=MINIMAL_NOTES.engine_id, version=MINIMAL_NOTES.version
                ),
                memory=AgentMemory(
                    conversation=conversation,
                    notes=notes,
                    notes_scope=notes_scope,  # type: ignore[arg-type]
                ),
            ),
        )
        await self.service.publish_agent(owner, agent.id, agent.revision)
        return agent.id, owner

    async def run(
        self,
        agent_id: str | None,
        started_by: TenantContext,
        *,
        thread_id: str | None = None,
        version: int = 1,
        tenant: str = "t1",
    ) -> TenantContext:
        """A ``run`` credential of a new run of ``agent_id`` at ``version``, started by
        ``started_by``, whose scope names ``thread_id``. ``agent_id`` ``None``: a scope naming
        no agent."""
        run = await self.context(tenant, "run")
        ran = agent_id or new_id("agt")
        self.su.execute(
            "INSERT INTO m01_identity.run_scopes (tenant_id, run_id, version_ref, started_by, "
            "agent_id, thread_id) VALUES (%s, %s, %s, %s, %s, %s)",
            (
                to_uuid(run.tenant_id, "ten"),
                to_uuid(run.actor.id, "run"),
                f"agent:{ran}:{version}",
                started_by.actor.id,
                agent_id,
                thread_id,
            ),
        )
        return run


@pytest.fixture
async def mh(install: Install, fresh_db: str) -> AsyncIterator[MemoryHarness]:
    h = MemoryHarness(install, fresh_db)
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


def _said(words: str) -> list[Message]:
    return [Message(role="user", parts=[TextPart(text=words)])]


async def _open(h: MemoryHarness, agent: str, by: TenantContext, key: str | None) -> str:
    thread = await h.memory.open_thread(await h.run(agent, by), agent, key)
    assert thread is not None
    return thread


async def _say(h: MemoryHarness, agent: str, by: TenantContext, thread: str, words: str) -> None:
    run = await h.run(agent, by, thread_id=thread)
    await h.memory.append_messages(run, thread, run.actor.id, _said(words))


# ---------------------------------------------------------------- conversation, neutral format


async def test_conversation_memory_round_trips_tool_calls_and_results(mh: MemoryHarness) -> None:
    """A run's turns come back exactly as appended, tool call and tool result included, in order;
    the public read shows the same messages with their ``seq``, role and text."""
    agent, owner = await mh.agent()
    thread = await _open(mh, agent, owner, "chat-1")
    run = await mh.run(agent, owner, thread_id=thread)
    turns = [
        Message(role="user", parts=[TextPart(text="weather in Lima?")]),
        Message(
            role="assistant",
            parts=[ToolCallPart(id="call_1", name="weather.get", arguments={"city": "Lima"})],
        ),
        Message(role="tool", parts=[ToolResultPart(tool_call_id="call_1", content="19 C")]),
        Message(role="assistant", parts=[TextPart(text="It is 19 C.")]),
    ]
    await mh.memory.append_messages(run, thread, run.actor.id, turns)
    assert await mh.memory.load_conversation(run, thread) == turns
    assert await mh.memory.load_conversation(owner, thread) == turns
    page = await mh.memory.list_thread_messages(owner, thread, PageParams(limit=50))
    assert [(m.seq, m.role, m.text, m.run_id) for m in page.items] == [
        (1, "user", "weather in Lima?", run.actor.id),
        (2, "assistant", "", run.actor.id),
        (3, "tool", "", run.actor.id),
        (4, "assistant", "It is 19 C.", run.actor.id),
    ]
    assert [Message(role=m.role, parts=m.parts) for m in page.items] == turns
    # The next run of the thread appends after them, and the slices' text reader still reads the
    # thread -- user and assistant text, without the tool messages it has no shape for.
    after = await mh.run(agent, owner, thread_id=thread)
    await mh.memory.append_messages(after, thread, after.actor.id, _said("and tomorrow?"))
    assert (await mh.memory.load_conversation(after, thread))[-1] == _said("and tomorrow?")[0]
    slice_view = await mh.threads.list_thread_messages(owner, thread, PageParams(limit=50))
    assert [m.role for m in slice_view.items] == ["user", "assistant", "assistant", "user"]


async def test_opaque_provider_parts_keep_their_tag(mh: MemoryHarness) -> None:
    agent, owner = await mh.agent()
    thread = await _open(mh, agent, owner, "chat-1")
    run = await mh.run(agent, owner, thread_id=thread)
    part = OpaquePart(provider="anthropic_messages", model="model-x", data={"sig": "abc"})
    await mh.memory.append_messages(
        run, thread, run.actor.id, [Message(role="assistant", parts=[part])]
    )
    stored = (await mh.memory.load_conversation(run, thread))[0].parts[0]
    assert isinstance(stored, OpaquePart)
    assert (stored.provider, stored.model, stored.data) == (
        "anthropic_messages",
        "model-x",
        {"sig": "abc"},
    )


async def test_a_system_message_or_an_empty_one_is_not_stored(mh: MemoryHarness) -> None:
    """Memory stores the conversation, never the definition's system prompt, and nothing of a
    refused batch: the valid message beside the bad one is not written either."""
    agent, owner = await mh.agent()
    thread = await _open(mh, agent, owner, "chat-1")
    run = await mh.run(agent, owner, thread_id=thread)
    for bad in (
        Message(role="system", parts=[TextPart(text="you are")]),
        Message(role="user", parts=[]),
    ):
        refused = mh.memory.append_messages(run, thread, run.actor.id, [*_said("ok"), bad])
        assert await _code(refused) == "request.validation"
    assert await mh.memory.load_conversation(run, thread) == []


# ---------------------------------------------------------------- who reaches a thread


async def test_thread_visible_to_owner_creator_key_and_admins_only(mh: MemoryHarness) -> None:
    agent, admin = await mh.agent()
    ana = await mh.context("t1", "session", "operator")
    bo = await mh.context("t1", "session", "operator")
    for user in (ana, bo):
        mh.share_agent(user, agent)
    ui = await _open(mh, agent, ana, None)
    key = await mh.api_key_context(ana)
    other_key = await mh.api_key_context(ana)
    api = await _open(mh, agent, key, "order-17")
    await _say(mh, agent, ana, ui, "in the chat")
    await _say(mh, agent, key, api, "over the API")

    assert await mh.memory.load_conversation(ana, ui) == _said("in the chat")
    assert await mh.memory.load_conversation(admin, ui) == _said("in the chat")
    assert await _code(mh.memory.load_conversation(bo, ui)) == "thread.not_found"
    assert await mh.memory.load_conversation(key, api) == _said("over the API")
    assert await mh.memory.load_conversation(admin, api) == _said("over the API")
    for outsider in (other_key, bo, ana):
        assert await _code(mh.memory.load_conversation(outsider, api)) == "thread.not_found"
        refused = mh.memory.list_thread_messages(outsider, api, PageParams())
        assert await _code(refused) == "thread.not_found"
    # listThreads agrees: each caller's own, every one for the admin.
    listed = {
        name: {t.id for t in (await mh.memory.list_threads(who, agent, PageParams())).items}
        for name, who in (("ana", ana), ("bo", bo), ("key", key), ("admin", admin))
    }
    assert listed == {"ana": {ui}, "bo": set(), "key": {api}, "admin": {ui, api}}
    # A key reaches only threads it created, never its minting user's own UI threads.
    assert await _code(mh.memory.load_conversation(key, ui)) == "thread.not_found"
    assert await _code(mh.memory.list_thread_messages(key, ui, PageParams())) == "thread.not_found"
    # An admin reads; it writes nothing into another's thread, through the service or around it.
    assert await _code(mh.memory.append_messages(admin, api, new_id("run"), _said("x"))) == (
        "auth.credential_kind_not_accepted"
    )


async def test_api_threads_with_different_keys_never_share_history(mh: MemoryHarness) -> None:
    """Two keys of one user naming one thread key get two threads; each holds only its own turns,
    and neither reaches the other's."""
    agent, _owner = await mh.agent()
    ana = await mh.context("t1", "session", "operator")
    first_key = await mh.api_key_context(ana)
    second_key = await mh.api_key_context(ana)
    first = await _open(mh, agent, first_key, "same-key")
    second = await _open(mh, agent, second_key, "same-key")
    assert first != second
    await _say(mh, agent, first_key, first, "only for the first key")
    assert await mh.memory.load_conversation(second_key, second) == []
    assert await mh.memory.load_conversation(first_key, first) == _said("only for the first key")
    assert await _code(mh.memory.load_conversation(second_key, first)) == "thread.not_found"
    # Each key reopening the key finds its own thread again.
    assert await _open(mh, agent, first_key, "same-key") == first
    assert await _open(mh, agent, second_key, "same-key") == second


async def test_api_callers_never_share_or_reach_each_others_threads(mh: MemoryHarness) -> None:
    """Review Focus 3, under the per-owner ruling. Keys K1 and K2 run the same agent with thread
    keys ``cust-1`` and ``cust-2``; each history holds only its own turns. K2 starting a run with
    ``cust-1`` gets a new, empty thread of its own -- never K1's, and nothing that says K1's
    exists -- and K1's thread is unchanged. Reaching K1's thread by its id is
    ``thread.not_found``. An admin sees all three."""
    agent, admin = await mh.agent()
    k1 = await mh.api_key_context(await mh.context("t1", "session", "operator"))
    k2 = await mh.api_key_context(await mh.context("t1", "session", "operator"))
    cust1 = await _open(mh, agent, k1, "cust-1")
    cust2 = await _open(mh, agent, k2, "cust-2")
    await _say(mh, agent, k1, cust1, "K1 turn")
    await _say(mh, agent, k2, cust2, "K2 turn")
    assert await mh.memory.load_conversation(k1, cust1) == _said("K1 turn")
    assert await mh.memory.load_conversation(k2, cust2) == _said("K2 turn")

    guess = await _open(mh, agent, k2, "cust-1")
    assert guess not in (cust1, cust2)
    assert await mh.memory.load_conversation(k2, guess) == []
    for reach in (
        mh.memory.load_conversation(k2, cust1),
        mh.memory.list_thread_messages(k2, cust1, PageParams()),
    ):
        assert await _code(reach) == "thread.not_found"
    assert await mh.memory.load_conversation(k1, cust1) == _said("K1 turn")  # unchanged
    listed = {t.id for t in (await mh.memory.list_threads(k2, agent, PageParams())).items}
    assert listed == {cust2, guess}
    seen = {t.id for t in (await mh.memory.list_threads(admin, agent, PageParams())).items}
    assert seen == {cust1, cust2, guess}
    assert await mh.memory.load_conversation(admin, cust1) == _said("K1 turn")
    assert await mh.memory.load_conversation(admin, cust2) == _said("K2 turn")


async def test_opening_a_key_says_nothing_about_another_callers_use_of_it(
    mh: MemoryHarness,
) -> None:
    """Opening a key answers the same whether or not another caller already holds it: a new
    thread of the caller's own, with an empty history, the same fields, and nothing in its own
    listing but its own. K1 holds ``taken``; nobody holds ``fresh``."""
    agent, _owner = await mh.agent()
    k1 = await mh.api_key_context(await mh.context("t1", "session", "operator"))
    k2 = await mh.api_key_context(await mh.context("t1", "session", "operator"))
    held = await _open(mh, agent, k1, "taken")
    await _say(mh, agent, k1, held, "K1's history")

    async def opened(key: str) -> tuple[Any, ...]:
        thread = await _open(mh, agent, k2, key)
        listed = {t.id: t for t in (await mh.memory.list_threads(k2, agent, PageParams())).items}
        mine = listed[thread]
        return (
            thread,
            mine.thread_key == key,
            mine.creator_user_id,
            await mh.memory.load_conversation(k2, thread),
            (await mh.memory.list_thread_messages(k2, thread, PageParams())).items,
        )

    taken, fresh = await opened("taken"), await opened("fresh")
    assert taken[0] not in (held, fresh[0])
    assert taken[1:] == fresh[1:] == (True, k2.actor.id, [], [])


async def test_in_sql_a_run_selects_only_its_own_threads_turns(mh: MemoryHarness) -> None:
    """The database binds a run to the thread its scope names: as the application login with no
    service in front, run A selects none of thread B's turns -- and every turn of its own thread,
    an earlier run's included, which is the control."""
    agent, owner = await mh.agent()
    thread_a = await _open(mh, agent, owner, "a")
    thread_b = await _open(mh, agent, owner, "b")
    await _say(mh, agent, owner, thread_a, "earlier turn on a")
    await _say(mh, agent, owner, thread_b, "turn on b")
    run_a = await mh.run(agent, owner, thread_id=thread_a)
    seen = await _rows(mh, run_a, "SELECT text, thread_id FROM m06_agents.thread_messages")
    assert [r.text for r in seen] == ["earlier turn on a"]
    named_b = await _rows(
        mh,
        run_a,
        f"SELECT 1 FROM m06_agents.thread_messages WHERE thread_id = '{to_uuid(thread_b, 'thr')}'",
    )
    assert named_b == []
    # Nor may it write a turn into thread B under its own run id.
    with pytest.raises(DBAPIError, match="row-level security"):
        async with scoped_transaction(mh.engine, run_a) as conn:
            await conn.execute(
                text(
                    "INSERT INTO m06_agents.thread_messages (tenant_id, thread_id, seq, run_id, "
                    "role, text, parts) VALUES (:tenant, :t, 9, :r, 'user', 'x', '[]'::jsonb)"
                ),
                {
                    "tenant": to_uuid(run_a.tenant_id, "ten"),
                    "t": to_uuid(thread_b, "thr"),
                    "r": run_a.actor.id,
                },
            )
    # A run whose scope names no thread reads no turn at all.
    threadless = await mh.run(agent, owner)
    assert await _rows(mh, threadless, "SELECT 1 FROM m06_agents.thread_messages") == []


async def test_run_credential_reaches_only_its_own_thread(mh: MemoryHarness) -> None:
    agent, owner = await mh.agent()
    mine = await _open(mh, agent, owner, "mine")
    theirs = await _open(mh, agent, owner, "theirs")
    run = await mh.run(agent, owner, thread_id=mine)
    other = await mh.run(agent, owner, thread_id=theirs)
    said = _said("hello")
    await mh.memory.append_messages(run, mine, run.actor.id, said)  # the control
    assert await mh.memory.load_conversation(run, mine) == said
    assert [
        m.text for m in (await mh.memory.list_thread_messages(run, mine, PageParams())).items
    ] == ["hello"]
    for call in (
        mh.memory.load_conversation(run, theirs),
        mh.memory.list_thread_messages(run, theirs, PageParams()),
        mh.memory.append_messages(run, theirs, run.actor.id, said),
        mh.memory.append_messages(run, mine, other.actor.id, said),
        mh.memory.append_thread_messages(run, theirs, said),
    ):
        assert await _code(call) == "thread.not_found"
    assert await mh.memory.load_conversation(other, theirs) == []
    # A run of another agent whose scope names this thread reaches it neither.
    stranger, _ = await mh.agent()
    elsewhere = await mh.run(stranger, owner, thread_id=mine)
    assert await _code(mh.memory.load_conversation(elsewhere, mine)) == "thread.not_found"
    refused = mh.memory.append_messages(elsewhere, mine, elsewhere.actor.id, said)
    assert await _code(refused) == "thread.not_found"


async def test_a_run_scope_naming_no_agent_reaches_no_agent(mh: MemoryHarness) -> None:
    """R13 (M06 amendment 4): a run whose scope has no ``agent_id`` opens no thread and reads or
    saves no note of any agent; the run of the agent itself is the control."""
    agent, owner = await mh.agent(notes=True)
    agentless = await mh.run(None, owner)
    for call in (
        mh.memory.open_thread(agentless, agent, "k"),
        mh.memory.list_notes(agentless, agent, None),
        mh.memory.save_note(agentless, agent, None, "x"),
    ):
        assert await _code(call) == "agent.not_found"
    assert await mh.memory.open_thread(await mh.run(agent, owner), agent, "k") is not None


async def test_open_thread_returns_none_when_memory_off(mh: MemoryHarness) -> None:
    off, owner = await mh.agent(conversation=False)
    assert await mh.memory.open_thread(await mh.run(off, owner), off, "k") is None
    assert await mh.memory.open_thread(await mh.run(off, owner), off, None) is None
    assert await _code(mh.memory.create_thread(owner, off)) == "agent.memory_off"
    on, owner_on = await mh.agent()  # the control
    assert await mh.memory.open_thread(await mh.run(on, owner_on), on, "k") is not None
    created = await mh.memory.create_thread(owner_on, on)
    assert (created.agent_id, created.creator_user_id) == (on, owner_on.actor.id)


async def test_ui_threads_are_new_each_time_and_belong_to_the_starter(mh: MemoryHarness) -> None:
    agent, _owner = await mh.agent()
    ana = await mh.context("t1", "session", "operator")
    mh.share_agent(ana, agent)
    first = await _open(mh, agent, ana, None)
    second = await _open(mh, agent, ana, None)
    chat = (await mh.memory.create_thread(ana, agent)).id
    assert len({first, second, chat}) == 3
    owned = {
        t.id: t.creator_user_id
        for t in (await mh.memory.list_threads(ana, agent, PageParams())).items
    }
    assert owned == {first: ana.actor.id, second: ana.actor.id, chat: ana.actor.id}


# ---------------------------------------------------------------- notes


async def test_notes_agent_wide_by_default_and_per_thread_when_set(mh: MemoryHarness) -> None:
    for scope, seen_elsewhere in (("agent", True), ("thread", False)):
        agent, owner = await mh.agent(notes=True, notes_scope=scope)
        one = await _open(mh, agent, owner, "one")
        two = await _open(mh, agent, owner, "two")
        run_one = await mh.run(agent, owner, thread_id=one)
        run_two = await mh.run(agent, owner, thread_id=two)
        note = await mh.memory.save_note(run_one, agent, one, "prefers email")
        assert note.thread_id == (None if scope == "agent" else one)
        assert note.run_id == run_one.actor.id
        assert [n.text for n in await mh.memory.list_notes(run_one, agent, one)] == [
            "prefers email"
        ]
        elsewhere = await mh.memory.list_notes(run_two, agent, two)
        assert ([n.id for n in elsewhere] == [note.id]) is seen_elsewhere
        # A person who can see the agent sees its notes.
        assert [
            n.id for n in (await mh.memory.list_agent_notes(owner, agent, None, PageParams())).items
        ] == [note.id]
    off, owner = await mh.agent(notes=False)
    run = await mh.run(off, owner)
    assert await _code(mh.memory.save_note(run, off, None, "x")) == "agent.notes_off"
    assert await mh.memory.list_notes(run, off, None) == []


async def test_run_reads_only_its_own_threads_notes(mh: MemoryHarness) -> None:
    agent, owner = await mh.agent(notes=True, notes_scope="thread")
    one = await _open(mh, agent, owner, "one")
    two = await _open(mh, agent, owner, "two")
    run_one = await mh.run(agent, owner, thread_id=one)
    run_two = await mh.run(agent, owner, thread_id=two)
    await mh.memory.save_note(run_one, agent, one, "only for thread one")
    assert [n.text for n in await mh.memory.list_notes(run_one, agent, one)] == [
        "only for thread one"
    ]  # the control
    for call in (
        mh.memory.list_notes(run_two, agent, one),
        mh.memory.save_note(run_two, agent, one, "planted"),
        mh.memory.list_notes(run_two, agent, None),
    ):
        assert await _code(call) == "thread.not_found"
    # Another agent's notes are no run's but its own agent's.
    other, _ = await mh.agent(notes=True)
    assert await _code(mh.memory.list_notes(run_one, other, None)) == "agent.not_found"
    assert await _code(mh.memory.save_note(run_one, other, None, "x")) == "agent.not_found"


async def test_a_person_sees_agent_wide_notes_and_its_own_threads_notes_only(
    mh: MemoryHarness,
) -> None:
    """Never another caller's thread-scoped notes, nor their thread ids: K1 sees the agent-wide
    note and its own thread's; K2 sees the agent-wide note only, and naming K1's thread is
    ``thread.not_found``."""
    agent, owner = await mh.agent(notes=True, notes_scope="thread")
    k1 = await mh.api_key_context(await mh.context("t1", "session", "operator"))
    k2 = await mh.api_key_context(await mh.context("t1", "session", "operator"))
    hers = await _open(mh, agent, k1, "cust-1")
    per_thread = await mh.memory.save_note(
        await mh.run(agent, k1, thread_id=hers), agent, hers, "K1's customer prefers email"
    )
    mh.su.execute(
        "INSERT INTO m06_agents.notes (tenant_id, agent_id, text, run_id) VALUES (%s, %s, %s, %s)",
        (to_uuid(owner.tenant_id, "ten"), to_uuid(agent, "agt"), "agent-wide fact", new_id("run")),
    )

    async def seen(who: TenantContext, thread: str | None = None) -> list[tuple[str, Any]]:
        page = await mh.memory.list_agent_notes(who, agent, thread, PageParams())
        return [(n.text, n.thread_id) for n in page.items]

    assert sorted(await seen(k1)) == sorted(
        [("agent-wide fact", None), ("K1's customer prefers email", hers)]
    )
    assert await seen(k1, hers) == [("K1's customer prefers email", hers)]
    assert await seen(k2) == [("agent-wide fact", None)]
    assert await _code(mh.memory.list_agent_notes(k2, agent, hers, PageParams())) == (
        "thread.not_found"
    )
    assert per_thread.id not in {
        n.id for n in (await mh.memory.list_agent_notes(owner, agent, None, PageParams())).items
    }


async def test_a_runs_notes_page_by_cursor(mh: MemoryHarness) -> None:
    agent, owner = await mh.agent(notes=True)
    run = await mh.run(agent, owner)
    saved = [(await mh.memory.save_note(run, agent, None, f"fact {n}")).id for n in range(3)]
    first = await mh.memory.list_agent_notes(run, agent, None, PageParams(limit=2))
    assert [n.id for n in first.items] == saved[::-1][:2] and first.next_cursor is not None
    rest = await mh.memory.list_agent_notes(
        run, agent, None, PageParams(limit=2, cursor=first.next_cursor)
    )
    assert [n.id for n in rest.items] == [saved[0]] and rest.next_cursor is None


async def test_delete_note_needs_note_delete_on_the_agent_and_names_its_agent(
    mh: MemoryHarness,
) -> None:
    agent, owner = await mh.agent(notes=True)
    run = await mh.run(agent, owner)
    note = await mh.memory.save_note(run, agent, None, "remember me")
    other, _ = await mh.agent(notes=True)
    viewer = await mh.context("t1", "session", "viewer")
    mh.share_agent(viewer, agent)
    assert await _code(mh.memory.delete_agent_note(viewer, agent, note.id)) == "auth.forbidden"
    stranger = await mh.context("t1", "session", "builder")  # cannot see the agent at all
    assert await _code(mh.memory.delete_agent_note(stranger, agent, note.id)) == "agent.not_found"
    for agent_id, note_id in ((other, note.id), (agent, new_id("note")), (agent, "nope")):
        refused = mh.memory.delete_agent_note(owner, agent_id, note_id)
        assert await _code(refused) == "note.not_found"
    assert await _code(mh.memory.delete_agent_note(run, agent, note.id)) == (
        "auth.credential_kind_not_accepted"
    )
    await mh.memory.delete_agent_note(owner, agent, note.id)  # the control
    assert (await mh.memory.list_agent_notes(owner, agent, None, PageParams())).items == []


async def test_another_tenants_threads_and_notes_are_not_found(mh: MemoryHarness) -> None:
    agent, owner = await mh.agent("t1", notes=True)
    thread = await _open(mh, agent, owner, "k")
    await mh.memory.save_note(await mh.run(agent, owner), agent, None, "t1 fact")
    _, outsider = await mh.agent("t2")
    for call, code in (
        (mh.memory.load_conversation(outsider, thread), "thread.not_found"),
        (mh.memory.list_thread_messages(outsider, thread, PageParams()), "thread.not_found"),
        (mh.memory.list_threads(outsider, agent, PageParams()), "agent.not_found"),
        (mh.memory.list_agent_notes(outsider, agent, None, PageParams()), "agent.not_found"),
        (mh.memory.create_thread(outsider, agent), "agent.not_found"),
    ):
        assert await _code(call) == code


# ---------------------------------------------------------------- the database's half


async def _rows(h: MemoryHarness, ctx: TenantContext, sql: str) -> list[Any]:
    async with scoped_transaction(h.engine, ctx) as conn:
        return list((await conn.execute(text(sql))).all())


async def test_in_sql_a_key_reaches_only_the_threads_it_owns(mh: MemoryHarness) -> None:
    """Under another key of the same user, as the application login and with no service in front,
    the first key's thread and turns are invisible; the first key sees them the same way."""
    agent, _owner = await mh.agent()
    ana = await mh.context("t1", "session", "operator")
    k1 = await mh.api_key_context(ana)
    k2 = await mh.api_key_context(ana)
    thread = await _open(mh, agent, k1, "k1-only")
    await _say(mh, agent, k1, thread, "secret turn")
    for table in ("threads", "thread_messages"):
        assert len(await _rows(mh, k1, f"SELECT 1 FROM m06_agents.{table}")) == 1, table
        assert await _rows(mh, k2, f"SELECT 1 FROM m06_agents.{table}") == [], table
        assert await _rows(mh, ana, f"SELECT 1 FROM m06_agents.{table}") == [], table


async def test_in_sql_a_run_writes_turns_under_its_own_run_id_only(mh: MemoryHarness) -> None:
    agent, owner = await mh.agent()
    thread = await _open(mh, agent, owner, "k")
    run = await mh.run(agent, owner, thread_id=thread)
    statement = (
        "INSERT INTO m06_agents.thread_messages (tenant_id, thread_id, seq, run_id, role, text, "
        "parts) VALUES (:tenant, :t, :seq, :r, 'user', 'x', '[]'::jsonb)"
    )
    values = {"tenant": to_uuid(run.tenant_id, "ten"), "t": to_uuid(thread, "thr"), "seq": 7}
    with pytest.raises(DBAPIError, match="row-level security"):
        async with scoped_transaction(mh.engine, run) as conn:
            await conn.execute(text(statement), {**values, "r": new_id("run")})
    async with scoped_transaction(mh.engine, run) as conn:  # the control
        await conn.execute(text(statement), {**values, "r": run.actor.id})


async def test_a_note_is_never_rewritten(mh: MemoryHarness) -> None:
    agent, owner = await mh.agent(notes=True)
    await mh.memory.save_note(await mh.run(agent, owner), agent, None, "fixed")
    with pytest.raises(DBAPIError) as caught:
        async with scoped_transaction(mh.engine, owner) as conn:
            await conn.execute(text("UPDATE m06_agents.notes SET text = 'rewritten'"))
    assert isinstance(caught.value.orig, psycopg.errors.InsufficientPrivilege)


# ---------------------------------------------------------------- the kernel's own case, unmodified


class _KernelMemoryView:
    """The slice of ``M06Harness`` that the kernel's
    ``test_api_threads_with_different_keys_never_share_history`` uses, over this module's real
    memory. The full ``M06Harness`` is not built yet; this runs that one kernel case as written."""

    def __init__(self, h: MemoryHarness) -> None:
        self._h = h
        self.agents = h.memory
        self._users: dict[str, TenantContext] = {}
        self._owner: TenantContext | None = None

    async def create(self, name: str, **fields: Any) -> str:
        memory = fields.get("memory", {})
        agent, self._owner = await self._h.agent(
            conversation=memory.get("conversation", False),
            notes=memory.get("notes", False),
            notes_scope=memory.get("notes_scope", "agent"),
        )
        return agent

    async def publish(self, agent: str, **_: Any) -> Any:
        from oaf_kernel.testing.m06_agents import Outcome

        return Outcome()  # ``create`` above publishes, as the kernel case expects of this step

    async def api_key_context(self, user: str) -> TenantContext:
        if user not in self._users:
            self._users[user] = await self._h.context("t1", "session", "operator")
        return await self._h.api_key_context(self._users[user])

    async def run_context(
        self,
        agent: str,
        *,
        thread_id: str | None = None,
        started_by: TenantContext | None = None,
        **_: Any,
    ) -> TenantContext:
        assert self._owner is not None
        return await self._h.run(agent, started_by or self._owner, thread_id=thread_id)


async def test_the_kernel_suites_different_keys_case(mh: MemoryHarness) -> None:
    """The kernel's ``M06AgentsSuite.test_api_threads_with_different_keys_never_share_history``,
    called unmodified against ``PostgresMemory``."""
    from oaf_kernel.testing.m06_agents import M06AgentsSuite

    case = M06AgentsSuite.test_api_threads_with_different_keys_never_share_history
    await case(M06AgentsSuite(), _KernelMemoryView(mh))  # type: ignore[arg-type]
