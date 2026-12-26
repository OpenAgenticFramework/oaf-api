# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Trigger moves that a publish still owes M11 (oaf-api#16).

A publish or a roll back commits the new live version and only then tells M11
(``set_triggers_enabled_for``). A process that dies between the two, or an M11 that is away, leaves
the triggers pinned to the version before. M9 starts only the live version, so each firing of such
a trigger is refused and starts nothing.

**The marker.** ``trigger_move_pending_since`` on the agent's or workflow's row is written in the
transaction that makes the version live, so it exists exactly when the version does. It is cleared
once M11 has answered for the version that is still the live one.

**Who repairs.** M11 admits a ``session``, an ``api_key``, a ``delegation`` or a ``run`` and checks
that it may publish the target. A background job holds none of these, so this is not one of
``oaf-sweeper``'s schedules. The repair runs in the API process under the credential of a caller who
may publish the target, started by that caller's read of the agents or workflows and run beside the
answer. A target nobody with that right reads stays marked, never reported as repaired.

**It sees one tenant.** The pending rows are read under the caller's own scope, so the row policies
hold as for any read of theirs, and nothing found means nothing owed in that tenant.

**It fights no other change.** It holds the target's move lock (OpenAgenticFramework#597) from the
re-read of the live version until M11 answers, and skips a target whose lock is held: that is a
publish, a roll back or a stop making its own move. M11 also refuses any version but the live one.
"""

import asyncio
import logging
import time
import uuid
from collections.abc import Awaitable, Callable, Sequence
from typing import Any, Protocol

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m01_identity import Target, TargetRef
from oaf_kernel.db import scoped_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid, to_uuid
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

__all__ = ["MARK_PENDING", "REFUSED_FOR_GOOD", "PendingMoves"]

logger = logging.getLogger(__name__)

#: The assignment every ``UPDATE`` that makes a version live carries. Not ``now()``: the age is
#: counted from the write, not from the start of a transaction that waited on a lock.
MARK_PENDING = "trigger_move_pending_since = clock_timestamp()"

#: M11's answers about the version's own trigger settings. M11 has then turned the target's
#: triggers off, and the same version would be refused the same way: only a new publish helps.
REFUSED_FOR_GOOD = frozenset(
    {
        "request.validation",
        "trigger.kind_not_available",
        "trigger.schedule_invalid",
        "trigger.time_zone_invalid",
    }
)

#: The callers a repair may act as: a person or their key. Never a run, whose publish is one
#: approved call, nor a delegation, which reaches only what it was minted for.
_KINDS = frozenset({"session", "api_key"})
#: How old a marker is before it counts as left behind: a publish clears its own in a moment.
_LEFT_BEHIND_S = 30
#: How often one process looks for one tenant's markers, however often its people read.
_LOOK_EVERY_S = 30.0
#: The most targets one pass takes, oldest first.
_PASS = 50


class _Filters(Protocol):
    async def filter_authorized(
        self, ctx: TenantContext, action: str, targets: list[Target]
    ) -> Sequence[Target]: ...


class PendingMoves:
    """One module's pending moves: ``table`` holds the marker, ``prefix`` and ``kind`` name its
    targets, ``try_lock`` takes the move lock (its parameter is ``kind``) without waiting."""

    def __init__(
        self,
        engine: AsyncEngine,
        authorizer: _Filters,
        *,
        bound: bool,
        kind: str,
        prefix: str,
        table: str,
        action: str,
        try_lock: Any,
        send: Callable[[TenantContext, str, int], Awaitable[None]],
        record: Callable[[TenantContext, str, dict[str, Any]], Awaitable[None]],
    ) -> None:
        self._engine = engine
        self._authorizer = authorizer
        #: False in a process with no M11: it can send nothing, so it looks for nothing.
        self._bound = bound
        self._kind = kind
        self._prefix = prefix
        self._action = action
        self._try_lock = try_lock
        self._send = send
        self._record = record
        self._owed = text(
            f"SELECT id FROM {table} WHERE state = 'published' "
            "AND trigger_move_pending_since < clock_timestamp() - make_interval(secs => :age) "
            "ORDER BY trigger_move_pending_since LIMIT :n"
        )
        self._one = text(
            "SELECT current_version, trigger_move_pending_since AS since "
            f"FROM {table} WHERE id = :id AND state = 'published' "
            "AND trigger_move_pending_since IS NOT NULL"
        )
        self._clear = text(
            f"UPDATE {table} SET trigger_move_pending_since = NULL "
            "WHERE id = :id AND state = 'published' AND current_version = :v "
            "AND trigger_move_pending_since IS NOT NULL"
        )
        self._looked: dict[str, float] = {}
        self._running: set[asyncio.Task[None]] = set()

    async def settle(self, conn: AsyncConnection, target_id: str, version: int) -> None:
        """M11 has answered for ``version``: nothing more is owed, unless another version went
        live meanwhile, whose own marker stays. In the transaction holding the move lock."""
        await conn.execute(self._clear, {"id": to_uuid(target_id, self._prefix), "v": version})

    async def repair(self, ctx: TenantContext) -> int:
        """Send every move left behind in ``ctx``'s tenant whose target ``ctx`` may publish;
        returns how many M11 answered for. Raises nothing for one M11 refused or did not answer:
        its marker stays for the next pass."""
        if not self._bound or ctx.credential not in _KINDS:
            return 0
        async with scoped_transaction(self._engine, ctx) as conn:
            ids: Sequence[uuid.UUID] = (
                (await conn.execute(self._owed, {"age": _LEFT_BEHIND_S, "n": _PASS}))
                .scalars()
                .all()
            )
        if not ids:
            return 0
        targets = [
            Target(ref=TargetRef(kind=self._kind, id=from_uuid(i, self._prefix))) for i in ids
        ]
        done = 0
        for target in await self._authorizer.filter_authorized(ctx, self._action, targets):
            try:
                done += await self._repair_one(ctx, target.ref.id)
            except ApiError as exc:
                logger.warning("a %s's pending trigger move was refused: %s", self._kind, exc.code)
                if exc.status >= 500:
                    break  # M11, or what it asks, is away: the others would wait on it too
        return done

    async def _repair_one(self, ctx: TenantContext, target_id: str) -> int:
        refused: str | None = None
        async with scoped_transaction(self._engine, ctx) as conn:
            if not (await conn.execute(self._try_lock, {self._kind: target_id})).scalar_one():
                return 0
            row = (
                await conn.execute(self._one, {"id": to_uuid(target_id, self._prefix)})
            ).one_or_none()
            if row is None:
                return 0
            version = int(row.current_version)
            try:
                await self._send(ctx, target_id, version)
            except ApiError as exc:
                if exc.code not in REFUSED_FOR_GOOD:
                    raise
                refused = exc.code
            await self.settle(conn, target_id, version)
        entry = {"version": version, "pending_since": row.since.isoformat()}
        if refused is None:
            logger.info("a %s's pending trigger move was sent again", self._kind)
        else:
            logger.error("M11 refused a %s's pending trigger move: %s", self._kind, refused)
            entry["refused"] = refused
        await self._record(ctx, target_id, entry)
        return 1

    def soon(self, ctx: TenantContext) -> None:
        """Start a ``repair`` beside the request being answered, at most one look per tenant every
        ``_LOOK_EVERY_S``. Never raises and never waits."""
        if not self._bound or ctx.credential not in _KINDS:
            return
        now = time.monotonic()
        if now - self._looked.get(ctx.tenant_id, -_LOOK_EVERY_S) < _LOOK_EVERY_S:
            return
        self._looked = {t: at for t, at in self._looked.items() if now - at < _LOOK_EVERY_S}
        self._looked[ctx.tenant_id] = now
        task = asyncio.create_task(self._quietly(ctx))
        self._running.add(task)
        task.add_done_callback(self._running.discard)

    async def _quietly(self, ctx: TenantContext) -> None:
        try:
            await self.repair(ctx)
        except Exception as exc:  # noqa: BLE001 -- the marker stays; only the type is logged
            logger.error("pending trigger moves were not sent: %s", type(exc).__name__)

    async def aclose(self) -> None:
        """Stop what ``soon`` started, before the engine it uses is disposed."""
        running = list(self._running)
        for task in running:
            task.cancel()
        await asyncio.gather(*running, return_exceptions=True)
