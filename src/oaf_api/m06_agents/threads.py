# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``PostgresThreads``: M6's threads as slices 3 and 4 serve them (contract M06 *Threads in slices 3
and 4* and *Memory in slices 3 and 4*, S30-1).

Two halves over the same two tables, ``m06_agents.threads`` and ``m06_agents.thread_messages``:

* **The internal three** -- ``open_thread``, ``load_conversation`` and ``append_turns`` -- which M9
  calls on the engine's behalf, through M6's internal listener, with the credential of the person
  it acts for forwarded (ADR 0020). They are the kernel's ``ThreadsInternal``.
* **The public two** -- ``listThreads`` and ``listThreadMessages`` -- which the UI's chat reads.

**Ownership comes from the credential, never from an argument.** M1 answers who the caller is as
an owner of threads (``thread_principal``): a session's user, or the user who minted an API key
(its credential's subject, ``api_keys.created_by``); for a ``run`` credential, its own run and
the thread its recorded scope names. The database's wall on both tables reads the same
credential and holds the same rule in SQL (migration ``0002_threads``). Then:

* ``open_thread`` finds or creates the **caller's own** thread of this agent under this key; two
  users who send one key get two threads, and so does one user on two agents.
* ``load_conversation`` and ``append_turns`` reach the caller's own thread only. Anything else is
  ``thread.not_found`` -- another user's thread, another tenant's, a malformed id, and a tenant
  admin's call alike: an admin may **read** another user's thread through ``listThreadMessages``,
  and no call writes a turn into a thread that is not the caller's own.
* A ``run`` credential is admitted on ``append_turns`` alone, for the thread in its own scope and
  its own run id.

**Append is idempotent per run and safe under concurrency.** It takes the thread row's lock
(``FOR UPDATE``), asks whether this run already appended, and only then takes the next two ``seq``
numbers from the row's ``last_seq``. Two runs' appends at once therefore serialise on the row: each
run's user turn is followed directly by its own assistant turn, and a repeat of a run adds nothing,
whatever text it carries. The unique ``(thread_id, run_id, role)`` stands behind the check.

**Every transaction opens through ``scoped_transaction``**, so the tenant is the database's wall;
the per-user rule is this service's, over the row's ``creator_user_id``.
"""

import uuid
from collections.abc import Sequence
from typing import Any, Protocol

from oaf_kernel.context import CredentialKind, TenantContext
from oaf_kernel.contracts.m01_identity import Target
from oaf_kernel.contracts.m06_agents import (
    LOAD_CONVERSATION_TURNS,
    ConversationTurn,
    Thread,
    ThreadMessage,
    check_thread_key,
)
from oaf_kernel.contracts.m07_engines import RUN_ID_PATTERN
from oaf_kernel.db import scoped_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid, to_uuid
from oaf_kernel.pagination import PageParams, decode_cursor, encode_cursor
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from oaf_api.m06_agents.service import READ, SCHEMA, _keyset, _target
from oaf_api.m06_agents.types import SliceThreadMessagePage, ThreadPage

__all__ = ["PostgresThreads", "ThreadAuthorizes", "ThreadOwner"]

#: Who may open a thread or read its turns for a run: a person's credential, forwarded by M9.
_OWNER_KINDS: frozenset[CredentialKind] = frozenset({"session", "api_key"})
#: ``append_turns`` also admits the run's own credential, for its own thread and run only.
_APPEND_KINDS: frozenset[CredentialKind] = frozenset({"session", "api_key", "run"})
#: The two public reads (section 3, *Memory in slices 3 and 4*).
_READ_KINDS: frozenset[CredentialKind] = frozenset({"session", "api_key"})

_THREAD_COLUMNS = "id, agent_id, thread_key, creator_user_id, created_at"
#: The slices' turns are user and assistant text. A thread the full memory also wrote to
#: (``memory.py``, oaf-api#50) holds tool messages too, which these text readers leave out.
_SLICE_ROLES = "role IN ('user', 'assistant')"


class ThreadOwner(Protocol):
    """M1's answer about the credential in scope (``thread_principal``). Named by shape rather than
    imported, for the reason ``Authorizes`` gives in ``service.py``: the database-access lint reads
    every name in this file."""

    @property
    def user_id(self) -> str | None: ...

    @property
    def admin(self) -> bool: ...

    @property
    def run_id(self) -> str | None: ...

    @property
    def run_thread_id(self) -> str | None: ...


class ThreadAuthorizes(Protocol):
    """What threads use of M1: ``authorize`` for ``agent.read`` on the agent a list names, and
    ``thread_principal`` for who the caller is as an owner of threads."""

    async def authorize(
        self, ctx: TenantContext, action: str, target: Target | None = None
    ) -> None: ...

    async def thread_principal(self, ctx: TenantContext) -> ThreadOwner: ...


def _not_found() -> ApiError:
    return ApiError("thread.not_found", status=404)


def _admit(ctx: TenantContext, kinds: frozenset[CredentialKind]) -> None:
    if ctx.credential not in kinds:
        raise ApiError("auth.credential_kind_not_accepted", status=403)


def _thread_uuid(thread_id: str) -> uuid.UUID:
    """The UUID inside a ``thr_`` id; a malformed id names no thread, so it is not found."""
    try:
        return to_uuid(thread_id, "thr")
    except ApiError:
        raise _not_found() from None


def _agent_uuid(agent_id: str) -> uuid.UUID:
    try:
        return to_uuid(agent_id, "agt")
    except ApiError:
        raise ApiError("agent.not_found", status=404) from None


def _thread(row: Any) -> Thread:
    return Thread(
        id=from_uuid(row.id, "thr"),
        agent_id=from_uuid(row.agent_id, "agt"),
        thread_key=row.thread_key,
        creator_user_id=row.creator_user_id,
        created_at=row.created_at,
    )


def _one_runs_turns(run_id: str, turns: Sequence[ConversationTurn]) -> None:
    """A run appends exactly its user turn, then its assistant turn, under a platform run id."""
    if [turn.role for turn in turns] != ["user", "assistant"]:
        raise ApiError("request.validation", status=400, details={"field": "turns"})
    if not isinstance(run_id, str) or RUN_ID_PATTERN.fullmatch(run_id) is None:
        raise ApiError("request.validation", status=400, details={"field": "run_id"})


class PostgresThreads:
    """``ThreadsInternal`` and the two public thread reads, over ``m06_agents``."""

    def __init__(self, engine: AsyncEngine, authorizer: ThreadAuthorizes) -> None:
        self._engine = engine
        self._authorizer = authorizer

    # --- ThreadsInternal (M9 only) ------------------------------------------------------------

    async def open_thread(self, ctx: TenantContext, agent_id: str, thread_key: str) -> str:
        """The caller's own thread of this agent with this key, created if absent; its id.

        The agent must be one of this tenant's (``agent.not_found`` otherwise). Whether the caller
        may run it, and whether the version run has conversation memory, are M9's checks at
        ``startRun``, made before it calls here.
        """
        _admit(ctx, _OWNER_KINDS)
        check_thread_key(thread_key)
        agent = _agent_uuid(agent_id)
        owner = (await self._authorizer.thread_principal(ctx)).user_id
        if owner is None:
            raise _not_found()
        async with scoped_transaction(self._engine, ctx) as conn:
            found = (
                await conn.execute(
                    text(f"SELECT 1 FROM {SCHEMA}.agents WHERE id = :a"), {"a": agent}
                )
            ).first()
            if found is None:
                raise ApiError("agent.not_found", status=404)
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
            # Already there, or created by a concurrent call that has since committed: the
            # conflict waited for it, and this statement's snapshot sees it.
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

    async def load_conversation(self, ctx: TenantContext, thread_id: str) -> list[ConversationTurn]:
        """The latest 50 turns of the caller's own thread, oldest first by ``seq``."""
        _admit(ctx, _OWNER_KINDS)
        thread = _thread_uuid(thread_id)
        owner = (await self._authorizer.thread_principal(ctx)).user_id
        if owner is None:
            raise _not_found()
        async with scoped_transaction(self._engine, ctx) as conn:
            await self._owned(conn, thread, owner)
            rows = (
                await conn.execute(
                    text(
                        "SELECT role, text FROM (SELECT seq, role, text FROM "
                        f"{SCHEMA}.thread_messages WHERE thread_id = :t AND {_SLICE_ROLES} "
                        "ORDER BY seq DESC LIMIT :n) latest ORDER BY seq"
                    ),
                    {"t": thread, "n": LOAD_CONVERSATION_TURNS},
                )
            ).all()
        return [ConversationTurn(role=r.role, text=r.text) for r in rows]

    async def append_turns(
        self,
        ctx: TenantContext,
        thread_id: str,
        run_id: str,
        turns: Sequence[ConversationTurn],
    ) -> None:
        """One succeeded run's ``[user, assistant]``, once per run, contiguous by ``seq``."""
        _admit(ctx, _APPEND_KINDS)
        thread = _thread_uuid(thread_id)
        pair = list(turns)
        _one_runs_turns(run_id, pair)
        who = await self._authorizer.thread_principal(ctx)
        owner: str | None = None
        if ctx.credential == "run":
            # Its own thread (``RunScope.thread_id``) and its own run, and nothing else.
            if who.run_id is None or who.run_id != run_id or who.run_thread_id != thread_id:
                raise _not_found()
        else:
            owner = who.user_id
            if owner is None:
                raise _not_found()
        async with scoped_transaction(self._engine, ctx) as conn:
            row = await self._owned(conn, thread, owner, lock=True)
            already = (
                await conn.execute(
                    text(
                        f"SELECT 1 FROM {SCHEMA}.thread_messages "
                        "WHERE thread_id = :t AND run_id = :r LIMIT 1"
                    ),
                    {"t": thread, "r": run_id},
                )
            ).first()
            if already is not None:
                return  # idempotent per run: the first append's turns stand
            seq = int(row.last_seq)
            for turn in pair:
                seq += 1
                await conn.execute(
                    text(
                        f"INSERT INTO {SCHEMA}.thread_messages (tenant_id, thread_id, seq, "
                        "run_id, role, text) VALUES (:tenant, :t, :seq, :r, :role, :text)"
                    ),
                    {
                        "tenant": to_uuid(ctx.tenant_id, "ten"),
                        "t": thread,
                        "seq": seq,
                        "r": run_id,
                        "role": turn.role,
                        "text": turn.text,
                    },
                )
            await conn.execute(
                text(f"UPDATE {SCHEMA}.threads SET last_seq = :seq WHERE id = :t"),
                {"seq": seq, "t": thread},
            )

    @staticmethod
    async def _owned(
        conn: AsyncConnection, thread: uuid.UUID, owner: str | None, *, lock: bool = False
    ) -> Any:
        """The thread row, if it is ``owner``'s (any owner's when ``owner`` is ``None``, which only
        a run credential already bound to this very thread reaches); ``thread.not_found``
        otherwise. Another tenant's row is hidden by the wall, so it is not found too."""
        row = (
            await conn.execute(
                text(
                    f"SELECT creator_user_id, last_seq FROM {SCHEMA}.threads WHERE id = :t"
                    + (" FOR UPDATE" if lock else "")
                ),
                {"t": thread},
            )
        ).first()
        if row is None or (owner is not None and row.creator_user_id != owner):
            raise _not_found()
        return row

    # --- section 3: the two public reads ------------------------------------------------------

    async def list_threads(
        self, ctx: TenantContext, agent_id: str, params: PageParams
    ) -> ThreadPage:
        """One agent's threads, newest first: the caller's own, or every one for a tenant admin.

        A caller who cannot see the agent gets ``agent.not_found``, the same answer as an agent
        that does not exist, so the list is no oracle for which agents a workspace has.
        """
        _admit(ctx, _READ_KINDS)
        agent = _agent_uuid(agent_id)
        try:
            await self._authorizer.authorize(ctx, READ, _target(agent_id))
        except ApiError as exc:
            if exc.code == "auth.forbidden":
                raise ApiError("agent.not_found", status=404) from None
            raise
        who = await self._authorizer.thread_principal(ctx)
        if who.user_id is None:
            raise ApiError("agent.not_found", status=404)
        after = _keyset(params, ctx)
        clauses = ["agent_id = :a"]
        values: dict[str, Any] = {"a": agent, "limit": params.limit + 1}
        if not who.admin:
            clauses.append("creator_user_id = :u")
            values["u"] = who.user_id
        if after is not None:
            clauses.append("(created_at, id) < (:at, :id)")
            values["at"], values["id"] = after
        async with scoped_transaction(self._engine, ctx) as conn:
            found = (
                await conn.execute(
                    text(f"SELECT 1 FROM {SCHEMA}.agents WHERE id = :a"), {"a": agent}
                )
            ).first()
            if found is None:
                raise ApiError("agent.not_found", status=404)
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
    ) -> SliceThreadMessagePage:
        """One thread's turns, oldest first by ``seq``: its creator's, or a tenant admin's to
        read. Anyone else gets ``thread.not_found``."""
        _admit(ctx, _READ_KINDS)
        thread = _thread_uuid(thread_id)
        who = await self._authorizer.thread_principal(ctx)
        if who.user_id is None:
            raise _not_found()
        after = _seq_after(params, ctx)
        async with scoped_transaction(self._engine, ctx) as conn:
            await self._owned(conn, thread, None if who.admin else who.user_id)
            rows = (
                await conn.execute(
                    text(
                        "SELECT seq, role, text, run_id, created_at FROM "
                        f"{SCHEMA}.thread_messages WHERE thread_id = :t AND seq > :after "
                        f"AND {_SLICE_ROLES} ORDER BY seq LIMIT :limit"
                    ),
                    {"t": thread, "after": after, "limit": params.limit + 1},
                )
            ).all()
        page = rows[: params.limit]
        cursor = None
        if len(rows) > params.limit and page:
            cursor = encode_cursor({"seq": int(page[-1].seq)}, ctx)
        return SliceThreadMessagePage(
            items=[
                ThreadMessage(
                    seq=int(r.seq),
                    role=r.role,
                    text=r.text,
                    run_id=r.run_id,
                    created_at=r.created_at,
                )
                for r in page
            ],
            next_cursor=cursor,
        )


def _seq_after(params: PageParams, ctx: TenantContext) -> int:
    """The ``seq`` a message cursor carries, or 0 for the first page. Its contents are the
    client's (``decode_cursor`` authenticates nothing), so a value that is not a non-negative
    integer is ``request.bad_cursor``, never a 500."""
    if params.cursor is None:
        return 0
    seq = decode_cursor(params.cursor, ctx).get("seq")
    if not isinstance(seq, int) or isinstance(seq, bool) or not 0 <= seq < 2**31:
        raise ApiError("request.bad_cursor", status=400)
    return seq
