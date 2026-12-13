# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``PostgresMemory``: M6's ``Memory`` (contract M06 section 2, *Memory (6.6)*; oaf-api#50).

Threads per agent and caller, conversation history in ADR 0001's neutral format with tool calls
and their results, and notes. Over the same ``threads`` and ``thread_messages`` the slices'
``PostgresThreads`` serves M9 through (``threads.py``), which stays as it is until M9 moves to
these operations; and over ``notes``.

**Who owns a thread** (6.6; plan Gaps 16). A UI thread belongs to the user whose session started
the chat; an API thread to the **API key** whose run opened it. The owner is stored in boundary form
in ``creator_user_id`` (``usr_…`` or ``key_…``). An API thread is named by ``(agent, thread_key)``
**per owner**: a second caller naming a key another caller already holds gets a new thread of its
own under that key, never the other's -- no shared history and no signal that the key exists
elsewhere. (This supersedes plan Gaps 16, which answered ``thread.not_found``; coordinator ruling on
oaf-api#481, matching the kernel's ``test_api_threads_with_different_keys_never_share_history``.)

**Who reaches a thread.** Its owner, and tenant admins (sessions) to read. An API key reaches only
the threads its own key id created, never its minting user's UI threads (review ruling on
oaf-api#481; the slices' database wall still admits those rows to a key, for M9's slice path, and
this service does not use that). A ``run``
credential reaches **only the thread its recorded scope names** (``RunScope.thread_id``, R13),
appends only under its own run id, and reads and saves only its own agent's notes. Everything else
is ``thread.not_found`` -- another owner's thread, another tenant's, a malformed id alike.

**Who the caller is comes from the credential, never from an argument**: M1's
``thread_principal`` answers a session's user, an API key's own id and minting user, and a run's
scope (agent, version, thread, starter). The database's walls on both thread tables read the same
credential and hold the owner rule in SQL (``0002_threads``, ``0010_memory``).

**Memory on or off is the frozen definition's.** For a run, the version it runs (its scope's
``version_ref``); for ``createThread``, the agent's current published version. Conversation off:
``open_thread`` answers ``None`` and ``createThread`` ``agent.memory_off``. Notes off:
``save_note`` is ``agent.notes_off`` and ``list_notes`` for a run is empty.

**Memory under a key** (oaf-api#112) is one text for each key of one owner, kept in ``notes`` too.
The owner is what the run runs, read from its scope: a workflow, whose quick-agent steps share it,
or an agent. No argument names an owner, so a run reaches no other's. A workflow's is shown to
whoever may read the workflow, cleared by whoever may edit it, and deleted with it. An agent's is
listed and deleted with its notes, and never given to it unasked (``list_notes`` leaves it out).
"""

import json
import uuid
from collections.abc import Sequence
from typing import Any, Protocol

from oaf_kernel.context import CredentialKind, TenantContext
from oaf_kernel.contracts.m01_identity import Target, TargetRef
from oaf_kernel.contracts.m06_agents import (
    MemorySettings,
    Note,
    Thread,
    check_thread_key,
)
from oaf_kernel.db import scoped_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid, to_uuid
from oaf_kernel.pagination import PageParams, decode_cursor, encode_cursor
from oaf_kernel.providers.types import Message, TextPart
from pydantic import ValidationError
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from oaf_api.m06_agents.service import READ, SCHEMA, _keyset, _target
from oaf_api.m06_agents.types import (
    MAX_APPEND_MESSAGES,
    MAX_MEMORY_CHARS,
    MAX_MEMORY_KEYS,
    MAX_NOTE_CHARS,
    MEMORY_PREVIEW_CHARS,
    NotePage,
    RememberedText,
    SavedMemory,
    ThreadMessage,
    ThreadMessagePage,
    ThreadPage,
    WorkflowMemory,
    WorkflowMemoryEntry,
)

__all__ = ["MEMORY_TURNS", "MemoryAuthorizes", "MemoryPrincipal", "PostgresMemory"]

#: ``load_conversation`` returns at most this many of a thread's latest messages, oldest first. A
#: run with tool work writes several messages per turn, so this is wider than the slices' 50 turns.
MEMORY_TURNS = 200

NOTE_DELETE = "note.delete"
WORKFLOW_READ = "workflow.read"
WORKFLOW_EDIT = "workflow.edit"

_PERSON: frozenset[CredentialKind] = frozenset({"session", "api_key"})
_PERSON_OR_RUN: frozenset[CredentialKind] = frozenset({"session", "api_key", "run"})
_RUN: frozenset[CredentialKind] = frozenset({"run"})
#: What memory stores: a system prompt is the definition's, never the conversation's.
_ROLES = frozenset({"user", "assistant", "tool"})

_THREAD_COLUMNS = "id, agent_id, thread_key, creator_user_id, created_at"


class MemoryPrincipal(Protocol):
    """M1's answer about the credential in scope (``thread_principal``), by shape for the reason
    ``Authorizes`` gives in ``service.py``."""

    @property
    def user_id(self) -> str | None: ...

    @property
    def admin(self) -> bool: ...

    @property
    def key_id(self) -> str | None: ...

    @property
    def run_id(self) -> str | None: ...

    @property
    def run_thread_id(self) -> str | None: ...

    @property
    def run_agent_id(self) -> str | None: ...

    @property
    def run_version_ref(self) -> str | None: ...

    @property
    def run_started_by(self) -> str | None: ...


class MemoryAuthorizes(Protocol):
    async def authorize(
        self, ctx: TenantContext, action: str, target: Target | None = None
    ) -> None: ...

    async def thread_principal(self, ctx: TenantContext) -> MemoryPrincipal: ...


def _thread_not_found() -> ApiError:
    return ApiError("thread.not_found", status=404)


def _agent_not_found() -> ApiError:
    return ApiError("agent.not_found", status=404)


def _admit(ctx: TenantContext, kinds: frozenset[CredentialKind]) -> None:
    if ctx.credential not in kinds:
        raise ApiError("auth.credential_kind_not_accepted", status=403)


def _thread_uuid(thread_id: str) -> uuid.UUID:
    try:
        return to_uuid(thread_id, "thr")
    except ApiError:
        raise _thread_not_found() from None


def _agent_uuid(agent_id: str) -> uuid.UUID:
    try:
        return to_uuid(agent_id, "agt")
    except ApiError:
        raise _agent_not_found() from None


def _owners(who: MemoryPrincipal) -> frozenset[str]:
    """The thread owner a person's credential speaks for: an API key its own key id **only** --
    never its minting user's UI threads -- and a session its user."""
    if who.key_id is not None:
        return frozenset({who.key_id})
    return frozenset({who.user_id}) if who.user_id is not None else frozenset()


def _run_version(who: MemoryPrincipal, agent_id: str) -> int:
    """The version of ``agent_id`` a run credential runs, from its scope. A run whose scope names
    no agent, or another agent, reaches no agent's memory (R13; M06 amendment 4)."""
    if who.run_agent_id is None or who.run_agent_id != agent_id:
        raise _agent_not_found()
    parts = (who.run_version_ref or "").split(":")
    if len(parts) != 3 or parts[0] != "agent" or parts[1] != agent_id or not parts[2].isdecimal():
        raise _agent_not_found()
    return int(parts[2])


def _memory_owner(who: MemoryPrincipal) -> tuple[str, uuid.UUID, str]:
    """Whose memory a run uses, from its scope's ``version_ref`` alone: the column that names the
    owner, the owner's id, and the run's."""
    kind, _, rest = (who.run_version_ref or "").partition(":")
    owner = rest.partition(":")[0]
    try:
        if who.run_id is not None and kind == "workflow":
            return "workflow_id", to_uuid(owner, "wf"), who.run_id
        if who.run_id is not None and kind == "agent" and owner == who.run_agent_id:
            return "agent_id", to_uuid(owner, "agt"), who.run_id
    except ApiError:
        pass  # a scope that names no owner has no memory
    raise ApiError("auth.forbidden", status=403)


def _thread(row: Any) -> Thread:
    return Thread(
        id=from_uuid(row.id, "thr"),
        agent_id=from_uuid(row.agent_id, "agt"),
        thread_key=row.thread_key,
        creator_user_id=row.creator_user_id,
        created_at=row.created_at,
    )


def _note(row: Any) -> Note:
    return Note(
        id=from_uuid(row.id, "note"),
        agent_id=from_uuid(row.agent_id, "agt"),
        thread_id=None if row.thread_id is None else from_uuid(row.thread_id, "thr"),
        text=row.text,
        run_id=row.run_id,
        created_at=row.created_at,
    )


def _message(row: Any) -> Message:
    """A stored row as the neutral message it was appended as; a slice row is one text part."""
    if row.parts is None:
        return Message(role=row.role, parts=[TextPart(text=row.text)])
    return Message.model_validate({"role": row.role, "parts": row.parts})


def _checked_messages(messages: Sequence[Message]) -> list[Message]:
    """The messages to store, validated as the neutral format: 1 to 100, user, assistant or tool,
    each with at least one part. Anything else is ``request.validation``, never a partial write."""
    batch = list(messages)
    if not 1 <= len(batch) <= MAX_APPEND_MESSAGES:
        raise ApiError("request.validation", status=400, details={"field": "messages"})
    checked: list[Message] = []
    for message in batch:
        try:
            one = Message.model_validate(
                message.model_dump(mode="json") if isinstance(message, Message) else message
            )
        except ValidationError:
            raise ApiError(
                "request.validation", status=400, details={"field": "messages"}
            ) from None
        if one.role not in _ROLES or not one.parts:
            raise ApiError("request.validation", status=400, details={"field": "messages"})
        checked.append(one)
    return checked


def _text_of(message: Message) -> str:
    return "\n".join(p.text for p in message.parts if isinstance(p, TextPart))


class PostgresMemory:
    """``Memory`` and its seven public operations, over ``m06_agents``."""

    def __init__(self, engine: AsyncEngine, authorizer: MemoryAuthorizes) -> None:
        self._engine = engine
        self._authorizer = authorizer

    # --- Memory (section 2) -------------------------------------------------------------------

    async def open_thread(
        self, ctx: TenantContext, agent_id: str, thread_key: str | None
    ) -> str | None:
        """The thread a run of ``agent_id`` uses, opened with the run's own credential at start
        (M9): the caller-named ``thread_key`` (API, MCP), or a new UI thread when it is ``None``.
        ``None`` when the version the run runs has conversation memory off.

        The thread's owner is the run's starter (``RunScope.started_by``); keys are namespaced
        per owner, so another owner's thread of the same key is never found.
        """
        _admit(ctx, _RUN)
        if thread_key is not None:
            check_thread_key(thread_key)
        agent = _agent_uuid(agent_id)
        who = await self._authorizer.thread_principal(ctx)
        version = _run_version(who, agent_id)
        owner = who.run_started_by
        if owner is None:
            raise _thread_not_found()
        async with scoped_transaction(self._engine, ctx) as conn:
            memory = await self._version_memory(conn, agent, version)
            if not memory.conversation:
                return None
            if thread_key is None:
                # A UI thread: a new chat, under a fresh key nobody else can name.
                return await self._insert_thread(conn, ctx, agent, owner, str(uuid.uuid4()))
            # Keys are namespaced per owner: the owner's own thread under this key, created if
            # absent. Another owner's thread of the same key is never found, so a key names
            # nothing outside its owner's namespace -- no shared history and no existence signal.
            values = {"t": to_uuid(ctx.tenant_id, "ten"), "a": agent, "u": owner, "k": thread_key}
            created = (
                await conn.execute(
                    text(
                        f"INSERT INTO {SCHEMA}.threads (tenant_id, agent_id, creator_user_id, "
                        "thread_key) VALUES (:t, :a, :u, :k) "
                        "ON CONFLICT (tenant_id, agent_id, creator_user_id, thread_key) "
                        "DO NOTHING RETURNING id"
                    ),
                    values,
                )
            ).first()
            if created is not None:
                return from_uuid(created.id, "thr")
            existing = (
                await conn.execute(
                    text(
                        f"SELECT id FROM {SCHEMA}.threads WHERE agent_id = :a "
                        "AND creator_user_id = :u AND thread_key = :k"
                    ),
                    values,
                )
            ).one()
            return from_uuid(existing.id, "thr")

    async def load_conversation(self, ctx: TenantContext, thread_id: str) -> list[Message]:
        """The latest messages of a thread the caller may read, oldest first by ``seq``, in the
        neutral format with tool work. History never starts with a tool result whose call was cut
        off: leading messages before the first ``user`` message of the window are dropped."""
        _admit(ctx, _PERSON_OR_RUN)
        thread = _thread_uuid(thread_id)
        who = await self._authorizer.thread_principal(ctx)
        async with scoped_transaction(self._engine, ctx) as conn:
            await self._readable(conn, ctx, who, thread, thread_id)
            rows = (
                await conn.execute(
                    text(
                        "SELECT role, text, parts FROM (SELECT seq, role, text, parts FROM "
                        f"{SCHEMA}.thread_messages WHERE thread_id = :t "
                        "ORDER BY seq DESC LIMIT :n) latest ORDER BY seq"
                    ),
                    {"t": thread, "n": MEMORY_TURNS},
                )
            ).all()
        messages = [_message(r) for r in rows]
        if len(rows) == MEMORY_TURNS:
            start = next((i for i, m in enumerate(messages) if m.role == "user"), len(messages))
            messages = messages[start:]
        return messages

    async def append_messages(
        self, ctx: TenantContext, thread_id: str, run_id: str, messages: list[Message]
    ) -> None:
        """Append a run's messages to its own thread, tool work included, contiguous by ``seq``.

        Only the run itself: its own credential, its own thread, its own run id. Two runs'
        appends at once serialise on the thread row's lock, so each run's batch stays together.
        """
        _admit(ctx, _RUN)
        thread = _thread_uuid(thread_id)
        batch = _checked_messages(messages)
        who = await self._authorizer.thread_principal(ctx)
        if who.run_id is None or who.run_id != run_id or who.run_thread_id != thread_id:
            raise _thread_not_found()
        async with scoped_transaction(self._engine, ctx) as conn:
            row = (
                await conn.execute(
                    text(
                        f"SELECT agent_id, last_seq FROM {SCHEMA}.threads WHERE id = :t FOR UPDATE"
                    ),
                    {"t": thread},
                )
            ).first()
            if row is None or from_uuid(row.agent_id, "agt") != who.run_agent_id:
                raise _thread_not_found()
            seq = int(row.last_seq)
            for message in batch:
                seq += 1
                await conn.execute(
                    text(
                        f"INSERT INTO {SCHEMA}.thread_messages (tenant_id, thread_id, seq, "
                        "run_id, role, text, parts) "
                        "VALUES (:tenant, :t, :seq, :r, :role, :text, CAST(:parts AS jsonb))"
                    ),
                    {
                        "tenant": to_uuid(ctx.tenant_id, "ten"),
                        "t": thread,
                        "seq": seq,
                        "r": run_id,
                        "role": message.role,
                        "text": _text_of(message),
                        "parts": json.dumps(message.model_dump(mode="json")["parts"]),
                    },
                )
            await conn.execute(
                text(f"UPDATE {SCHEMA}.threads SET last_seq = :seq WHERE id = :t"),
                {"seq": seq, "t": thread},
            )

    async def list_notes(
        self, ctx: TenantContext, agent_id: str, thread_id: str | None
    ) -> list[Note]:
        """A run's notes for its agent: agent-wide ones, or its own thread's when the version it
        runs keeps notes per thread. Another thread's notes are ``thread.not_found``."""
        _admit(ctx, _RUN)
        agent = _agent_uuid(agent_id)
        who = await self._authorizer.thread_principal(ctx)
        async with scoped_transaction(self._engine, ctx) as conn:
            scope = await self._run_note_scope(conn, who, agent, agent_id, thread_id)
            if scope is None:
                return []
            rows = (
                await conn.execute(
                    text(
                        f"SELECT id, agent_id, thread_id, text, run_id, created_at "
                        f"FROM {SCHEMA}.notes WHERE agent_id = :a AND key IS NULL AND thread_id "
                        + ("IS NULL" if scope[0] is None else "= :t")
                        + " ORDER BY created_at, id"
                    ),
                    {"a": agent, "t": scope[0]},
                )
            ).all()
        return [_note(r) for r in rows]

    async def _run_note_scope(
        self,
        conn: AsyncConnection,
        who: MemoryPrincipal,
        agent: uuid.UUID,
        agent_id: str,
        thread_id: str | None,
    ) -> tuple[uuid.UUID | None] | None:
        """Which notes a run reads: ``(None,)`` for agent-wide, ``(thread,)`` for its own thread's,
        ``None`` when the version it runs keeps no notes. Its own agent only (R13)."""
        version = _run_version(who, agent_id)
        memory = await self._version_memory(conn, agent, version)
        if memory.notes_scope == "thread":
            scoped: uuid.UUID | None = self._own_thread(who, thread_id)
        elif thread_id is not None and thread_id != who.run_thread_id:
            raise _thread_not_found()
        else:
            scoped = None
        if not memory.notes:
            return None
        return (scoped,)

    async def save_note(
        self, ctx: TenantContext, agent_id: str, thread_id: str | None, text_: str
    ) -> Note:
        """A fact the run chose to keep: agent-wide, or on its own thread when the version keeps
        notes per thread. ``agent.notes_off`` when the version keeps none."""
        _admit(ctx, _RUN)
        agent = _agent_uuid(agent_id)
        if not isinstance(text_, str) or not 1 <= len(text_) <= MAX_NOTE_CHARS:
            raise ApiError("request.validation", status=400, details={"field": "text"})
        who = await self._authorizer.thread_principal(ctx)
        version = _run_version(who, agent_id)
        async with scoped_transaction(self._engine, ctx) as conn:
            memory = await self._version_memory(conn, agent, version)
            if not memory.notes:
                raise ApiError("agent.notes_off", status=409)
            if memory.notes_scope == "thread":
                scoped: uuid.UUID | None = self._own_thread(who, thread_id)
            elif thread_id is not None and thread_id != who.run_thread_id:
                raise _thread_not_found()
            else:
                scoped = None
            row = (
                await conn.execute(
                    text(
                        f"INSERT INTO {SCHEMA}.notes "
                        "(tenant_id, agent_id, thread_id, text, run_id) "
                        "VALUES (:tenant, :a, :t, :text, :r) "
                        "RETURNING id, agent_id, thread_id, text, run_id, created_at"
                    ),
                    {
                        "tenant": to_uuid(ctx.tenant_id, "ten"),
                        "a": agent,
                        "t": scoped,
                        "text": text_,
                        "r": who.run_id,
                    },
                )
            ).one()
        return _note(row)

    # --- memory under a key (oaf-api#112) -----------------------------------------------------

    async def read_memory(self, ctx: TenantContext, key: str) -> RememberedText:
        """``readMemory``: what the run's own workflow or agent keeps under ``key``."""
        _admit(ctx, _RUN)
        column, owner, _ = _memory_owner(await self._authorizer.thread_principal(ctx))
        async with scoped_transaction(self._engine, ctx) as conn:
            row = (
                await conn.execute(
                    text(
                        f"SELECT text, created_at FROM {SCHEMA}.notes "
                        f"WHERE {column} = :o AND key = :k"
                    ),
                    {"o": owner, "k": key},
                )
            ).first()
        if row is None:
            return RememberedText(key=key, found=False, text="", saved_at=None)
        return RememberedText(key=key, found=True, text=row.text, saved_at=row.created_at)

    async def save_memory(self, ctx: TenantContext, key: str, text_: str) -> SavedMemory:
        """``saveMemory``: keep ``text_`` under ``key`` for the run's own workflow or agent, in
        place of what was there. Past ``MAX_MEMORY_KEYS`` keys a new one is refused."""
        _admit(ctx, _RUN)
        if "\x00" in key or "\x00" in text_ or len(text_) > MAX_MEMORY_CHARS:
            raise ApiError("request.validation", status=400, details={"field": "text"})
        column, owner, run_id = _memory_owner(await self._authorizer.thread_principal(ctx))
        async with scoped_transaction(self._engine, ctx) as conn:
            # One save at a time for each owner: two runs saving one key both succeed.
            await conn.execute(
                text("SELECT pg_advisory_xact_lock(hashtextextended(:o, 112))"), {"o": str(owner)}
            )
            await conn.execute(
                text(f"DELETE FROM {SCHEMA}.notes WHERE {column} = :o AND key = :k"),
                {"o": owner, "k": key},
            )
            held = await conn.scalar(
                text(
                    f"SELECT count(*) FROM {SCHEMA}.notes WHERE {column} = :o AND key IS NOT NULL"
                ),
                {"o": owner},
            )
            if held >= MAX_MEMORY_KEYS:
                raise ApiError(
                    "request.validation",
                    status=400,
                    details={"field": "key", "reason": "memory_full", "limit": MAX_MEMORY_KEYS},
                )
            saved_at = await conn.scalar(
                text(
                    f"INSERT INTO {SCHEMA}.notes (tenant_id, {column}, key, text, run_id) "
                    "VALUES (:tenant, :o, :k, :text, :r) RETURNING created_at"
                ),
                {
                    "tenant": to_uuid(ctx.tenant_id, "ten"),
                    "o": owner,
                    "k": key,
                    "text": text_,
                    "r": run_id,
                },
            )
        return SavedMemory(key=key, saved_at=saved_at)

    async def list_workflow_memory(self, ctx: TenantContext, workflow_id: str) -> WorkflowMemory:
        """``listWorkflowMemory``: for whoever may read the workflow."""
        _admit(ctx, _PERSON)
        workflow = await self._allowed_workflow(ctx, WORKFLOW_READ, workflow_id)
        async with scoped_transaction(self._engine, ctx) as conn:
            rows = (
                await conn.execute(
                    text(
                        f"SELECT key, left(text, {MEMORY_PREVIEW_CHARS}) AS preview, "
                        "length(text) AS characters, run_id, created_at "
                        f"FROM {SCHEMA}.notes WHERE workflow_id = :w ORDER BY created_at DESC, key"
                    ),
                    {"w": workflow},
                )
            ).all()
        return WorkflowMemory(
            items=[
                WorkflowMemoryEntry(
                    key=r.key,
                    preview=r.preview,
                    characters=r.characters,
                    run_id=r.run_id,
                    saved_at=r.created_at,
                )
                for r in rows
            ]
        )

    async def clear_workflow_memory(
        self, ctx: TenantContext, workflow_id: str, key: str | None
    ) -> None:
        """``clearWorkflowMemory``: one key, or all of them, for whoever may edit the workflow.
        A key that is not there is already cleared."""
        _admit(ctx, _PERSON)
        workflow = await self._allowed_workflow(ctx, WORKFLOW_EDIT, workflow_id)
        async with scoped_transaction(self._engine, ctx) as conn:
            await conn.execute(
                text(
                    f"DELETE FROM {SCHEMA}.notes WHERE workflow_id = :w"
                    + ("" if key is None else " AND key = :k")
                ),
                {"w": workflow} if key is None else {"w": workflow, "k": key},
            )

    async def _allowed_workflow(
        self, ctx: TenantContext, action: str, workflow_id: str
    ) -> uuid.UUID:
        """The workflow's id once the caller may do ``action`` to it, worded as M8 words it:
        ``workflow.not_found`` to whoever may not read it."""
        try:
            workflow = to_uuid(workflow_id, "wf")
        except ApiError:
            raise ApiError("workflow.not_found", status=404) from None
        target = Target(ref=TargetRef(kind="workflow", id=workflow_id))
        for asked in (WORKFLOW_READ, action):
            try:
                await self._authorizer.authorize(ctx, asked, target)
            except ApiError as exc:
                if exc.code == "auth.forbidden" and asked == WORKFLOW_READ:
                    raise ApiError("workflow.not_found", status=404) from None
                raise
        return workflow

    # --- section 3: the public operations -----------------------------------------------------

    async def create_thread(self, ctx: TenantContext, agent_id: str) -> Thread:
        """``createThread``: a new UI chat of the caller's with an agent it can see, whose
        current published version keeps conversation memory (``agent.memory_off`` otherwise)."""
        _admit(ctx, frozenset({"session"}))
        agent = await self._visible_agent(ctx, agent_id)
        who = await self._authorizer.thread_principal(ctx)
        if who.user_id is None:
            raise _agent_not_found()
        async with scoped_transaction(self._engine, ctx) as conn:
            current = (
                await conn.execute(
                    text(
                        f"SELECT state, current_version FROM {SCHEMA}.agents "
                        "WHERE id = :a AND state <> 'deleted'"
                    ),
                    {"a": agent},
                )
            ).first()
            if current is None:
                raise _agent_not_found()
            on = current.state == "published" and current.current_version is not None
            if (
                not on
                or not (
                    await self._version_memory(conn, agent, int(current.current_version))
                ).conversation
            ):
                raise ApiError("agent.memory_off", status=409)
            thread_id = await self._insert_thread(conn, ctx, agent, who.user_id, str(uuid.uuid4()))
            row = (
                await conn.execute(
                    text(f"SELECT {_THREAD_COLUMNS} FROM {SCHEMA}.threads WHERE id = :t"),
                    {"t": to_uuid(thread_id, "thr")},
                )
            ).one()
        return _thread(row)

    async def list_threads(
        self, ctx: TenantContext, agent_id: str, params: PageParams
    ) -> ThreadPage:
        """``listThreads``: one agent's threads, newest first -- the caller's own UI threads and
        the threads its key created; every one for a tenant admin's session. A caller who cannot
        see the agent gets ``agent.not_found``."""
        _admit(ctx, _PERSON)
        agent = await self._visible_agent(ctx, agent_id)
        who = await self._authorizer.thread_principal(ctx)
        owners = _owners(who)
        if not owners:
            raise _agent_not_found()
        after = _keyset(params, ctx)
        clauses = ["agent_id = :a"]
        values: dict[str, Any] = {"a": agent, "limit": params.limit + 1}
        if not who.admin:
            clauses.append("creator_user_id = ANY(:owners)")
            values["owners"] = sorted(owners)
        if after is not None:
            clauses.append("(created_at, id) < (:at, :id)")
            values["at"], values["id"] = after
        async with scoped_transaction(self._engine, ctx) as conn:
            await self._agent_exists(conn, agent)
            rows = (
                await conn.execute(
                    text(
                        f"SELECT {_THREAD_COLUMNS} FROM {SCHEMA}.threads "
                        f"WHERE {' AND '.join(clauses)} "
                        "ORDER BY created_at DESC, id DESC LIMIT :limit"
                    ),
                    values,
                )
            ).all()
        page = rows[: params.limit]
        cursor = None
        if len(rows) > params.limit and page:
            last = page[-1]
            cursor = encode_cursor({"at": last.created_at.isoformat(), "id": str(last.id)}, ctx)
        return ThreadPage(items=[_thread(r) for r in page], next_cursor=cursor)

    async def list_thread_messages(
        self, ctx: TenantContext, thread_id: str, params: PageParams
    ) -> ThreadMessagePage:
        """``listThreadMessages``: one thread's messages, oldest first by ``seq``, for its owner,
        a tenant admin to read, and the run whose scope names it."""
        _admit(ctx, _PERSON_OR_RUN)
        thread = _thread_uuid(thread_id)
        who = await self._authorizer.thread_principal(ctx)
        after = _seq_after(params, ctx)
        async with scoped_transaction(self._engine, ctx) as conn:
            await self._readable(conn, ctx, who, thread, thread_id)
            rows = (
                await conn.execute(
                    text(
                        "SELECT seq, role, text, parts, run_id, created_at FROM "
                        f"{SCHEMA}.thread_messages WHERE thread_id = :t AND seq > :after "
                        "ORDER BY seq LIMIT :limit"
                    ),
                    {"t": thread, "after": after, "limit": params.limit + 1},
                )
            ).all()
        page = rows[: params.limit]
        cursor = None
        if len(rows) > params.limit and page:
            cursor = encode_cursor({"seq": int(page[-1].seq)}, ctx)
        items = []
        for r in page:
            message = _message(r)
            items.append(
                ThreadMessage(
                    seq=int(r.seq),
                    role=message.role,  # type: ignore[arg-type]
                    text=r.text,
                    parts=message.parts,
                    run_id=r.run_id,
                    created_at=r.created_at,
                )
            )
        return ThreadMessagePage(items=items, next_cursor=cursor)

    async def append_thread_messages(
        self, ctx: TenantContext, thread_id: str, messages: list[Message]
    ) -> None:
        """``appendThreadMessages``: the run appends to its own thread under its own run id."""
        _admit(ctx, _RUN)
        who = await self._authorizer.thread_principal(ctx)
        if who.run_id is None:
            raise _thread_not_found()
        await self.append_messages(ctx, thread_id, who.run_id, messages)

    async def list_agent_notes(
        self, ctx: TenantContext, agent_id: str, thread_id: str | None, params: PageParams
    ) -> NotePage:
        """``listAgentNotes``: newest first, paged by cursor for every caller.

        A person who can see the agent sees its agent-wide notes and the notes of threads **it
        owns** -- never another caller's thread-scoped notes or their thread ids; ``thread_id``
        narrows to one of its own threads (another's is ``thread.not_found``). A run sees its own
        agent's notes under the rule of ``list_notes``.
        """
        _admit(ctx, _PERSON_OR_RUN)
        after = _keyset(params, ctx)
        values: dict[str, Any] = {"limit": params.limit + 1}
        who = await self._authorizer.thread_principal(ctx)
        if ctx.credential == "run":
            agent = _agent_uuid(agent_id)
        else:
            agent = await self._visible_agent(ctx, agent_id)
        values["a"] = agent
        clauses = ["agent_id = :a"]
        async with scoped_transaction(self._engine, ctx) as conn:
            if ctx.credential == "run":
                scope = await self._run_note_scope(conn, who, agent, agent_id, thread_id)
                if scope is None:
                    return NotePage(items=[])
                clauses.append("key IS NULL")
                if scope[0] is None:
                    clauses.append("thread_id IS NULL")
                else:
                    clauses.append("thread_id = :t")
                    values["t"] = scope[0]
            else:
                await self._agent_exists(conn, agent)
                owners = sorted(_owners(who))
                if not owners:
                    raise _agent_not_found()
                values["owners"] = owners
                own_threads = (
                    f"SELECT o.id FROM {SCHEMA}.threads o WHERE o.agent_id = :a "
                    "AND o.creator_user_id = ANY(:owners)"
                )
                if thread_id is None:
                    clauses.append(f"(thread_id IS NULL OR thread_id IN ({own_threads}))")
                else:
                    scoped = _thread_uuid(thread_id)
                    mine = (
                        await conn.execute(
                            text(f"{own_threads} AND o.id = :t"), {**values, "t": scoped}
                        )
                    ).first()
                    if mine is None:
                        raise _thread_not_found()
                    clauses.append("thread_id = :t")
                    values["t"] = scoped
            if after is not None:
                clauses.append("(created_at, id) < (:at, :id)")
                values["at"], values["id"] = after
            rows = (
                await conn.execute(
                    text(
                        f"SELECT id, agent_id, thread_id, left(text, {MEMORY_PREVIEW_CHARS}) "
                        "AS text, run_id, created_at "
                        f"FROM {SCHEMA}.notes WHERE {' AND '.join(clauses)} "
                        "ORDER BY created_at DESC, id DESC LIMIT :limit"
                    ),
                    values,
                )
            ).all()
        page = rows[: params.limit]
        cursor = None
        if len(rows) > params.limit and page:
            last = page[-1]
            cursor = encode_cursor({"at": last.created_at.isoformat(), "id": str(last.id)}, ctx)
        return NotePage(items=[_note(r) for r in page], next_cursor=cursor)

    async def save_agent_note(
        self, ctx: TenantContext, agent_id: str, thread_id: str | None, text_: str
    ) -> Note:
        """``saveAgentNote``: ``save_note`` for the run's own agent."""
        return await self.save_note(ctx, agent_id, thread_id, text_)

    async def delete_agent_note(self, ctx: TenantContext, agent_id: str, note_id: str) -> None:
        """``deleteAgentNote``: a person who may delete the agent's notes (``note.delete``)
        removes one. A note of another agent, another tenant's, or a malformed id is
        ``note.not_found``."""
        _admit(ctx, _PERSON)
        agent = _agent_uuid(agent_id)
        try:
            await self._authorizer.authorize(ctx, NOTE_DELETE, _target(agent_id))
        except ApiError as exc:
            if exc.code != "auth.forbidden":
                raise
            # Forbidden to a caller who can see the agent; not found to one who cannot.
            await self._visible_agent(ctx, agent_id)
            raise
        try:
            note = to_uuid(note_id, "note")
        except ApiError:
            raise ApiError("note.not_found", status=404) from None
        async with scoped_transaction(self._engine, ctx) as conn:
            await self._agent_exists(conn, agent)
            gone = (
                await conn.execute(
                    text(
                        f"DELETE FROM {SCHEMA}.notes WHERE id = :n AND agent_id = :a RETURNING id"
                    ),
                    {"n": note, "a": agent},
                )
            ).first()
        if gone is None:
            raise ApiError("note.not_found", status=404)

    # --- helpers ------------------------------------------------------------------------------

    async def _visible_agent(self, ctx: TenantContext, agent_id: str) -> uuid.UUID:
        """The agent's row id if the caller may see it; ``agent.not_found`` otherwise, the same
        answer as an agent that does not exist."""
        agent = _agent_uuid(agent_id)
        try:
            await self._authorizer.authorize(ctx, READ, _target(agent_id))
        except ApiError as exc:
            if exc.code == "auth.forbidden":
                raise _agent_not_found() from None
            raise
        return agent

    @staticmethod
    async def _agent_exists(conn: AsyncConnection, agent: uuid.UUID) -> None:
        found = (
            await conn.execute(
                text(f"SELECT 1 FROM {SCHEMA}.agents WHERE id = :a AND state <> 'deleted'"),
                {"a": agent},
            )
        ).first()
        if found is None:
            raise _agent_not_found()

    @staticmethod
    async def _version_memory(
        conn: AsyncConnection, agent: uuid.UUID, version: int
    ) -> MemorySettings:
        """The memory settings frozen in one version of an agent; a version that is not there
        is ``agent.not_found``."""
        row = (
            await conn.execute(
                text(
                    f"SELECT definition -> 'memory' AS memory FROM {SCHEMA}.agent_versions "
                    "WHERE agent_id = :a AND version = :v"
                ),
                {"a": agent, "v": version},
            )
        ).first()
        if row is None:
            raise _agent_not_found()
        return MemorySettings.model_validate(row.memory or {})

    @staticmethod
    def _own_thread(who: MemoryPrincipal, thread_id: str | None) -> uuid.UUID:
        """A run's own thread, named: per-thread notes need one, and only its own."""
        if thread_id is None or who.run_thread_id is None or thread_id != who.run_thread_id:
            raise _thread_not_found()
        return _thread_uuid(thread_id)

    @staticmethod
    async def _insert_thread(
        conn: AsyncConnection, ctx: TenantContext, agent: uuid.UUID, owner: str, key: str
    ) -> str:
        created = (
            await conn.execute(
                text(
                    f"INSERT INTO {SCHEMA}.threads (tenant_id, agent_id, creator_user_id, "
                    "thread_key) VALUES (:t, :a, :u, :k) RETURNING id"
                ),
                {"t": to_uuid(ctx.tenant_id, "ten"), "a": agent, "u": owner, "k": key},
            )
        ).one()
        return from_uuid(created.id, "thr")

    @staticmethod
    async def _readable(
        conn: AsyncConnection,
        ctx: TenantContext,
        who: MemoryPrincipal,
        thread: uuid.UUID,
        thread_id: str,
    ) -> None:
        """Whether the caller may read this thread: the run its scope names, the owner, or a
        tenant admin's session. ``thread.not_found`` otherwise, another tenant's row included
        (the wall hides it)."""
        row = (
            await conn.execute(
                text(f"SELECT agent_id, creator_user_id FROM {SCHEMA}.threads WHERE id = :t"),
                {"t": thread},
            )
        ).first()
        if row is None:
            raise _thread_not_found()
        if ctx.credential == "run":
            if (
                who.run_thread_id is None
                or who.run_thread_id != thread_id
                or from_uuid(row.agent_id, "agt") != who.run_agent_id
            ):
                raise _thread_not_found()
            return
        if who.admin:
            return
        if row.creator_user_id not in _owners(who):
            raise _thread_not_found()


def _seq_after(params: PageParams, ctx: TenantContext) -> int:
    """The ``seq`` a message cursor carries, or 0 for the first page; checked, a cursor is the
    client's."""
    if params.cursor is None:
        return 0
    seq = decode_cursor(params.cursor, ctx).get("seq")
    if not isinstance(seq, int) or isinstance(seq, bool) or not 0 <= seq < 2**31:
        raise ApiError("request.bad_cursor", status=400)
    return seq
