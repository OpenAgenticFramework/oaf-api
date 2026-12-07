# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M6's threads in slices 3 and 4 (S32, oaf-api#326): the public reads, the database's half of the
rules, and conversation memory at publish.

The internal three (``open_thread``, ``load_conversation``, ``append_turns``) are measured by the
kernel's ``M06ThreadsSuite`` against this same service (``test_m06_threads_real.py`` under
``tests/contract``); what is here is what that suite cannot see: who may **read** a thread
through the public API, the wall and the grants in the database itself, and the publish rule that
lets an agent remember.
"""

import base64
import json

import psycopg
import pytest
from oaf_kernel.context import CredentialKind
from oaf_kernel.contracts.m06_agents import ConversationTurn
from oaf_kernel.db import scoped_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import new_id, to_uuid
from oaf_kernel.pagination import PageParams
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from oaf_api.m06_agents.types import AgentDraftChange, AgentMemory, AgentModelChoice, EngineChoice
from tests.m06.harness import (
    MINIMAL,
    MINIMAL_GIT,
    MINIMAL_MEMORY,
    STUB_MODEL,
    STUB_PROVIDER,
    RealThreadsHarness,
)


async def _code(awaitable: object) -> str | None:
    try:
        await awaitable  # type: ignore[misc]
    except ApiError as exc:
        return exc.code
    return None


def _pair(n: int) -> list[ConversationTurn]:
    return [
        ConversationTurn(role="user", text=f"question {n}"),
        ConversationTurn(role="assistant", text=f"answer {n}"),
    ]


async def _thread_with_turns(
    h: RealThreadsHarness, user: object, agent: str, key: str, runs: int = 1
) -> str:
    thread = await h.threads.open_thread(user, agent, key)  # type: ignore[arg-type]
    for n in range(runs):
        await h.threads.append_turns(user, thread, new_id("run"), _pair(n))  # type: ignore[arg-type]
    return thread


# ---------------------------------------------------------------- listThreads


async def test_list_threads_shows_a_user_their_own_and_an_admin_every_one(
    threads_harness: RealThreadsHarness,
) -> None:
    """Section 3 *Memory in slices 3 and 4*: a non-admin lists only the threads it created, a
    tenant admin every thread of the agent, newest first."""
    h = threads_harness
    alice = await h.context("t1", "session", "operator")
    bob = await h.context("t1", "session", "operator")
    admin = await h.context("t1", "session", "admin")
    agent = await h.memory_agent("t1")
    hers = await _thread_with_turns(h, alice, agent, "alice-1")
    his = await _thread_with_turns(h, bob, agent, "bob-1")
    hers_too = await _thread_with_turns(h, alice, agent, "alice-2")
    # Both may read the agent (``agent.read`` is shareable): what is measured is the thread rule.
    for user in (alice, bob):
        h.share_agent(user, agent)

    as_alice = await h.threads.list_threads(alice, agent, PageParams(limit=50))
    assert [t.id for t in as_alice.items] == [hers_too, hers]  # newest first, hers only
    assert {t.creator_user_id for t in as_alice.items} == {alice.actor.id}
    as_bob = await h.threads.list_threads(bob, agent, PageParams(limit=50))
    assert [t.id for t in as_bob.items] == [his]
    as_admin = await h.threads.list_threads(admin, agent, PageParams(limit=50))
    assert [t.id for t in as_admin.items] == [hers_too, his, hers]


async def test_list_threads_pages_newest_first(threads_harness: RealThreadsHarness) -> None:
    h = threads_harness
    user = await h.context("t1", "session", "admin")
    agent = await h.memory_agent("t1")
    made = [await h.threads.open_thread(user, agent, f"k{n}") for n in range(3)]
    first = await h.threads.list_threads(user, agent, PageParams(limit=2))
    assert [t.id for t in first.items] == made[::-1][:2] and first.next_cursor is not None
    second = await h.threads.list_threads(
        user, agent, PageParams(limit=2, cursor=first.next_cursor)
    )
    assert [t.id for t in second.items] == [made[0]] and second.next_cursor is None


async def test_list_threads_of_an_agent_the_caller_cannot_see_is_agent_not_found(
    threads_harness: RealThreadsHarness,
) -> None:
    """Another tenant's agent, one that does not exist, a malformed id, and an agent of this
    tenant the caller has no standing on are all one answer. The admin's own agent is the
    control."""
    h = threads_harness
    admin = await h.context("t1", "session", "admin")
    mine = await h.memory_agent("t1")
    theirs = await h.memory_agent("t2")
    stranger = await h.context("t1", "session", "operator")  # not shared, not the creator
    assert (await h.threads.list_threads(admin, mine, PageParams())).items == []
    for caller, agent in (
        (admin, theirs),
        (admin, new_id("agt")),
        (admin, "not-an-agent-id"),
        (stranger, mine),
    ):
        refused = h.threads.list_threads(caller, agent, PageParams())
        assert await _code(refused) == "agent.not_found", agent


# ---------------------------------------------------------------- listThreadMessages


async def test_thread_messages_are_read_by_their_creator_and_admins_only(
    threads_harness: RealThreadsHarness,
) -> None:
    """The creator reads its thread oldest first by ``seq``; a tenant admin reads it too, and
    still writes nothing into it; any other user is told it does not exist."""
    h = threads_harness
    owner = await h.context("t1", "session", "operator")
    other = await h.context("t1", "session", "builder")
    admin = await h.context("t1", "session", "admin")
    agent = await h.memory_agent("t1")
    thread = await _thread_with_turns(h, owner, agent, "chat", runs=2)

    as_owner = await h.threads.list_thread_messages(owner, thread, PageParams(limit=50))
    assert [(m.seq, m.role, m.text) for m in as_owner.items] == [
        (1, "user", "question 0"),
        (2, "assistant", "answer 0"),
        (3, "user", "question 1"),
        (4, "assistant", "answer 1"),
    ]
    as_admin = await h.threads.list_thread_messages(admin, thread, PageParams(limit=50))
    assert as_admin.items == as_owner.items
    assert await _code(h.threads.list_thread_messages(other, thread, PageParams())) == (
        "thread.not_found"
    )
    # An admin reads and never writes: the write path still refuses it.
    refused = h.threads.append_turns(admin, thread, new_id("run"), _pair(9))
    assert await _code(refused) == "thread.not_found"
    # Another tenant, a missing id and a malformed one are the same answer.
    elsewhere = await h.context("t2", "session", "owner")
    for caller, thread_id in (
        (elsewhere, thread),
        (owner, new_id("thr")),
        (owner, "not-a-thread-id"),
    ):
        missing = h.threads.list_thread_messages(caller, thread_id, PageParams())
        assert await _code(missing) == "thread.not_found", thread_id


async def test_thread_messages_page_in_seq_order(threads_harness: RealThreadsHarness) -> None:
    h = threads_harness
    owner = await h.context("t1", "session", "operator")
    thread = await _thread_with_turns(h, owner, await h.memory_agent("t1"), "paged", runs=2)
    first = await h.threads.list_thread_messages(owner, thread, PageParams(limit=3))
    assert [m.seq for m in first.items] == [1, 2, 3] and first.next_cursor is not None
    rest = await h.threads.list_thread_messages(
        owner, thread, PageParams(limit=3, cursor=first.next_cursor)
    )
    assert [m.seq for m in rest.items] == [4] and rest.next_cursor is None

    def cursor(position: dict[str, object]) -> str:
        raw = json.dumps(
            {"t": owner.tenant_id, "p": position}, separators=(",", ":"), sort_keys=True
        ).encode()
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()

    positions: list[dict[str, object]] = [{"seq": "1"}, {"seq": -1}, {"seq": True}, {}]
    for position in positions:
        bad = h.threads.list_thread_messages(owner, thread, PageParams(cursor=cursor(position)))
        assert await _code(bad) == "request.bad_cursor", position


async def test_the_public_reads_admit_a_session_and_an_api_key_only(
    threads_harness: RealThreadsHarness,
) -> None:
    h = threads_harness
    owner = await h.context("t1", "session", "admin")
    agent = await h.memory_agent("t1")
    thread = await _thread_with_turns(h, owner, agent, "kinds")
    run = await h.run_context("t1", thread)
    kinds: tuple[CredentialKind, ...] = ("delegation", "job")
    for kind in kinds:
        other = await h.context("t1", kind)
        for call in (
            h.threads.list_threads(other, agent, PageParams()),
            h.threads.list_thread_messages(other, thread, PageParams()),
        ):
            assert await _code(call) == "auth.credential_kind_not_accepted", kind
    for call in (
        h.threads.list_threads(run, agent, PageParams()),
        h.threads.list_thread_messages(run, thread, PageParams()),
    ):
        assert await _code(call) == "auth.credential_kind_not_accepted"


# ---------------------------------------------------------------- the database's half


async def test_the_wall_hides_another_tenants_threads_and_turns(
    threads_harness: RealThreadsHarness,
) -> None:
    """Under t2's own credential, as the application login, t1's thread and its turns are
    invisible and cannot be written to. The control: t1 sees its own rows the same way."""
    h = threads_harness
    owner = await h.context("t1", "session", "operator")
    await _thread_with_turns(h, owner, await h.memory_agent("t1"), "walled")
    other = await h.context("t2", "session", "owner")
    async with scoped_transaction(h.engine, other) as conn:
        seen = [
            (await conn.execute(text(f"SELECT count(*) FROM m06_agents.{t}"))).scalar()
            for t in ("threads", "thread_messages")
        ]
    assert seen == [0, 0]
    async with scoped_transaction(h.engine, owner) as conn:
        own = [
            (await conn.execute(text(f"SELECT count(*) FROM m06_agents.{t}"))).scalar()
            for t in ("threads", "thread_messages")
        ]
    assert own == [1, 2]


async def test_a_delegation_neither_reads_nor_writes_a_thread(
    threads_harness: RealThreadsHarness,
) -> None:
    """No read policy and a wall that refuses a delegation: unlike the agent tables, a delegation
    sees no thread at all, because section 3 admits it to no thread operation."""
    h = threads_harness
    owner = await h.context("t1", "session", "operator")
    agent = await h.memory_agent("t1")
    await _thread_with_turns(h, owner, agent, "private")
    delegation = await h.context("t1", "delegation")
    async with scoped_transaction(h.engine, delegation) as conn:
        seen = [
            (await conn.execute(text(f"SELECT count(*) FROM m06_agents.{t}"))).scalar()
            for t in ("threads", "thread_messages")
        ]
        agents = (await conn.execute(text("SELECT count(*) FROM m06_agents.agents"))).scalar()
    assert seen == [0, 0]
    assert agents and agents >= 1, "the control: the same delegation reads the agent table"
    with pytest.raises(DBAPIError, match="row-level security"):
        async with scoped_transaction(h.engine, delegation) as conn:
            await conn.execute(
                text(
                    "INSERT INTO m06_agents.threads (tenant_id, agent_id, creator_user_id, "
                    "thread_key) VALUES ((SELECT oaf.current_tenant()), :a, 'usr_x', 'k')"
                ),
                {"a": to_uuid(agent, "agt")},
            )


async def test_the_application_login_cannot_rewrite_or_delete_a_turn(
    threads_harness: RealThreadsHarness,
) -> None:
    """Append-only is the database's rule: the application login holds no UPDATE or DELETE on a
    stored turn, and may change nothing of a thread but its ``seq`` counter."""
    h = threads_harness
    owner = await h.context("t1", "session", "operator")
    await _thread_with_turns(h, owner, await h.memory_agent("t1"), "fixed")
    for statement in (
        "UPDATE m06_agents.thread_messages SET text = 'rewritten'",
        "DELETE FROM m06_agents.thread_messages",
        "UPDATE m06_agents.threads SET creator_user_id = 'usr_someone_else'",
        "UPDATE m06_agents.threads SET thread_key = 'moved'",
        "DELETE FROM m06_agents.threads",
    ):
        with pytest.raises(DBAPIError) as caught:
            async with scoped_transaction(h.engine, owner) as conn:
                await conn.execute(text(statement))
        assert isinstance(caught.value.orig, psycopg.errors.InsufficientPrivilege) or (
            "permission denied" in str(caught.value)
        ), statement
    # The control: the one column it may move, which is how an append numbers its turns.
    async with scoped_transaction(h.engine, owner) as conn:
        moved = (
            await conn.execute(
                text("UPDATE m06_agents.threads SET last_seq = last_seq RETURNING 1")
            )
        ).all()
    assert len(moved) == 1


# ---------------------------------------------------------------- conversation memory at publish


def _memory_draft(engine: object, *, conversation: bool = True) -> AgentDraftChange:
    return AgentDraftChange(
        prompt="Answer briefly.",
        model=AgentModelChoice(provider_id=STUB_PROVIDER, model_name=STUB_MODEL),
        engine=EngineChoice(engine_id=engine.engine_id, version=engine.version),  # type: ignore[attr-defined]
        memory=AgentMemory(conversation=conversation),
    )


async def test_publish_freezes_conversation_memory_on_an_engine_that_renders_it(
    threads_harness: RealThreadsHarness,
) -> None:
    h = threads_harness
    ctx = await h.context("t1", "session", "owner")
    agent = await h.service.create_agent(ctx, "Chat", None)
    agent = await h.service.update_agent_draft(
        ctx, agent.id, agent.revision, _memory_draft(MINIMAL_MEMORY)
    )
    assert agent.memory.conversation is True
    version = await h.service.publish_agent(ctx, agent.id, agent.revision)
    assert version.definition.memory.conversation is True
    stored = h.stored_definition(h.row_id(agent.id), version.version)
    assert stored["memory"] == {"conversation": True, "notes": False, "notes_scope": "agent"}


async def test_publish_refuses_conversation_memory_on_an_engine_before_minimal_0_3_0(
    threads_harness: RealThreadsHarness,
) -> None:
    """``minimal@0.2.0`` and the thin slice's descriptor list no ``memory.conversation``, so a
    draft asking for it is ``agent.setting_unsupported`` naming the setting, and nothing is
    frozen. The control: the same draft with memory off publishes on the same engine."""
    h = threads_harness
    for engine in (MINIMAL, MINIMAL_GIT):
        ctx = await h.context("t1", "session", "owner")
        agent = await h.service.create_agent(ctx, "Chat", None)
        agent = await h.service.update_agent_draft(
            ctx, agent.id, agent.revision, _memory_draft(engine)
        )
        with pytest.raises(ApiError) as caught:
            await h.service.publish_agent(ctx, agent.id, agent.revision)
        assert (caught.value.code, caught.value.details) == (
            "agent.setting_unsupported",
            {"setting": "memory.conversation"},
        ), engine.version
        assert h.version_count(h.row_id(agent.id)) == 0
        agent = await h.service.update_agent_draft(
            ctx, agent.id, agent.revision, AgentDraftChange(memory=None)
        )
        assert agent.memory.conversation is False
        published = await h.service.publish_agent(ctx, agent.id, agent.revision)
        assert published.definition.memory.conversation is False


async def test_publish_refuses_conversation_memory_on_a_summary_only_agent(
    threads_harness: RealThreadsHarness,
) -> None:
    """A summary-only agent's turns would otherwise be stored. No route sets ``summary_only`` in
    the slice, so the row is planted; the control is the same agent once it is unset."""
    h = threads_harness
    ctx = await h.context("t1", "session", "owner")
    agent = await h.service.create_agent(ctx, "Chat", None)
    agent = await h.service.update_agent_draft(
        ctx, agent.id, agent.revision, _memory_draft(MINIMAL_MEMORY)
    )
    h.su.execute(
        "UPDATE m06_agents.agents SET summary_only = true WHERE id = %s", (h.row_id(agent.id),)
    )
    with pytest.raises(ApiError) as caught:
        await h.service.publish_agent(ctx, agent.id, agent.revision)
    assert (caught.value.code, caught.value.details) == (
        "agent.setting_unsupported",
        {"setting": "memory.conversation"},
    )
    h.su.execute(
        "UPDATE m06_agents.agents SET summary_only = false WHERE id = %s", (h.row_id(agent.id),)
    )
    assert (await h.service.publish_agent(ctx, agent.id, agent.revision)).version == 1


async def test_publish_refuses_notes_on_an_engine_that_does_not_list_them(
    threads_harness: RealThreadsHarness,
) -> None:
    """Notes are admitted only on an engine whose descriptor lists ``memory.notes`` (oaf-api#50):
    a draft carrying them on ``minimal@0.3.0`` is refused, and is not frozen as an agent without
    them."""
    h = threads_harness
    ctx = await h.context("t1", "session", "owner")
    agent = await h.service.create_agent(ctx, "Chat", None)
    agent = await h.service.update_agent_draft(
        ctx, agent.id, agent.revision, _memory_draft(MINIMAL_MEMORY)
    )
    h.su.execute(
        "UPDATE m06_agents.agents SET memory_notes = true WHERE id = %s", (h.row_id(agent.id),)
    )
    with pytest.raises(ApiError) as caught:
        await h.service.publish_agent(ctx, agent.id, agent.revision)
    assert (caught.value.code, caught.value.details) == (
        "agent.setting_unsupported",
        {"setting": "memory.notes"},
    )


def test_a_draft_change_naming_an_unknown_memory_setting_is_refused_by_shape() -> None:
    """``memory`` takes ``conversation``, ``notes`` and ``notes_scope`` only, so a request naming
    anything else is a 422 rather than a draft that seems to have saved it."""
    for memory in ({"conversation": True, "facts": True}, {"notes_scope": "user"}):
        with pytest.raises(ValueError):
            AgentDraftChange.model_validate({"memory": memory})
    assert AgentDraftChange.model_validate(
        {"memory": {"notes": True, "notes_scope": "thread"}}
    ).changes() == {"memory": AgentMemory(notes=True, notes_scope="thread")}
    assert AgentDraftChange.model_validate({"memory": None}).changes() == {"memory": None}


# ---------------------------------------------------------------- ownership in SQL


async def _count(h: RealThreadsHarness, ctx: object, table: str) -> int:
    async with scoped_transaction(h.engine, ctx) as conn:  # type: ignore[arg-type]
        return int((await conn.execute(text(f"SELECT count(*) FROM m06_agents.{table}"))).scalar())


async def _refused(h: RealThreadsHarness, ctx: object, sql: str, **values: object) -> None:
    with pytest.raises(DBAPIError, match="row-level security"):
        async with scoped_transaction(h.engine, ctx) as conn:  # type: ignore[arg-type]
            await conn.execute(text(sql), values)


async def test_in_sql_a_user_reads_and_writes_only_their_own_threads(
    threads_harness: RealThreadsHarness,
) -> None:
    """The wall is the owner's: under another user's own session, as the application login and
    with no service in front, Alice's thread and turns are invisible and nothing can be written
    into them or in her name. The control: Alice sees and writes her own the same way."""
    h = threads_harness
    alice = await h.context("t1", "session", "operator")
    bob = await h.context("t1", "session", "operator")
    agent = await h.memory_agent("t1")
    hers = await _thread_with_turns(h, alice, agent, "hers")
    thread_uuid = to_uuid(hers, "thr")

    assert (await _count(h, alice, "threads"), await _count(h, alice, "thread_messages")) == (1, 2)
    assert (await _count(h, bob, "threads"), await _count(h, bob, "thread_messages")) == (0, 0)
    async with scoped_transaction(h.engine, bob) as conn:
        moved = (
            await conn.execute(
                text("UPDATE m06_agents.threads SET last_seq = 99 WHERE id = :t RETURNING 1"),
                {"t": thread_uuid},
            )
        ).all()
    assert moved == []
    # A turn into her thread, and a thread in her name, are both refused by the wall.
    await _refused(
        h,
        bob,
        "INSERT INTO m06_agents.thread_messages (tenant_id, thread_id, seq, run_id, role, text) "
        "VALUES ((SELECT oaf.current_tenant()), :t, 50, :r, 'user', 'planted')",
        t=thread_uuid,
        r=new_id("run"),
    )
    await _refused(
        h,
        bob,
        "INSERT INTO m06_agents.threads (tenant_id, agent_id, creator_user_id, thread_key) "
        "VALUES ((SELECT oaf.current_tenant()), :a, :u, 'in-her-name')",
        a=to_uuid(agent, "agt"),
        u=alice.actor.id,
    )
    # The control: the same insert in Alice's own name, by Alice, is admitted.
    async with scoped_transaction(h.engine, alice) as conn:
        await conn.execute(
            text(
                "INSERT INTO m06_agents.threads (tenant_id, agent_id, creator_user_id, "
                "thread_key) VALUES ((SELECT oaf.current_tenant()), :a, :u, 'own-name')"
            ),
            {"a": to_uuid(agent, "agt"), "u": alice.actor.id},
        )
    assert await _count(h, alice, "threads") == 2


async def test_in_sql_an_admin_reads_every_thread_and_writes_none_of_them(
    threads_harness: RealThreadsHarness,
) -> None:
    """``tenant_read`` widens reads alone: a workspace admin's session sees every thread and turn
    of the tenant, and a turn into another user's thread is still refused."""
    h = threads_harness
    owner = await h.context("t1", "session", "operator")
    admin = await h.context("t1", "session", "admin")
    thread = await _thread_with_turns(h, owner, await h.memory_agent("t1"), "read-only")
    assert (await _count(h, admin, "threads"), await _count(h, admin, "thread_messages")) == (1, 2)
    await _refused(
        h,
        admin,
        "INSERT INTO m06_agents.thread_messages (tenant_id, thread_id, seq, run_id, role, text) "
        "VALUES ((SELECT oaf.current_tenant()), :t, 50, :r, 'user', 'planted')",
        t=to_uuid(thread, "thr"),
        r=new_id("run"),
    )


async def test_in_sql_an_api_key_owns_as_the_user_who_minted_it(
    threads_harness: RealThreadsHarness,
) -> None:
    """An API key reaches its minting user's threads, and no other user's."""
    h = threads_harness
    alice = await h.context("t1", "session", "operator")
    bob = await h.context("t1", "session", "operator")
    agent = await h.memory_agent("t1")
    await _thread_with_turns(h, alice, agent, "hers")
    assert await _count(h, await h.api_key_context(alice), "thread_messages") == 2
    assert await _count(h, await h.api_key_context(bob), "thread_messages") == 0


async def test_in_sql_a_run_writes_only_under_its_own_run_id(
    threads_harness: RealThreadsHarness,
) -> None:
    """A run credential's turns are bound to its own run in SQL: another run's id is refused. It
    reads its thread's earlier turns (oaf-api#50: the full memory loads them for the run), which
    the read policy admits and the service binds to the thread its scope names."""
    h = threads_harness
    owner = await h.context("t1", "session", "operator")
    thread = await _thread_with_turns(h, owner, await h.memory_agent("t1"), "run-sql")
    run = await h.run_context("t1", thread)
    assert await _count(h, run, "thread_messages") == 2
    insert = (
        "INSERT INTO m06_agents.thread_messages (tenant_id, thread_id, seq, run_id, role, text) "
        "VALUES ((SELECT oaf.current_tenant()), :t, :seq, :r, 'user', 'x')"
    )
    await _refused(h, run, insert, t=to_uuid(thread, "thr"), seq=50, r=new_id("run"))
    async with scoped_transaction(h.engine, run) as conn:  # the control: its own run id
        await conn.execute(
            text(insert), {"t": to_uuid(thread, "thr"), "seq": 51, "r": run.actor.id}
        )
    assert await _count(h, run, "thread_messages") == 3


async def test_an_api_key_never_reads_another_users_thread_whoever_minted_it(
    threads_harness: RealThreadsHarness,
) -> None:
    """Admin authority is the credential's, not only its user's: an operator key minted by a
    workspace admin reads no other user's thread, in SQL or through the public reads. The control:
    the admin's own session reads it."""
    h = threads_harness
    owner = await h.context("t1", "session", "operator")
    admin = await h.context("t1", "session", "admin")
    agent = await h.memory_agent("t1")
    thread = await _thread_with_turns(h, owner, agent, "not-the-keys")
    key = await h.api_key_context(admin)  # an operator key whose subject is the admin
    assert (await _count(h, admin, "threads"), await _count(h, admin, "thread_messages")) == (1, 2)
    assert (await _count(h, key, "threads"), await _count(h, key, "thread_messages")) == (0, 0)
    missing = h.threads.list_thread_messages(key, thread, PageParams())
    assert await _code(missing) == "thread.not_found"
    listed = await h.threads.list_threads(admin, agent, PageParams())
    assert [t.id for t in listed.items] == [thread]
