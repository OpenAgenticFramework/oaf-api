# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``PostgresLockStore``: the kernel's ``LockStore`` over ``m08_workflows.edit_locks``, as M6's
(P3S-9).

The lock *rule* is the kernel's (``oaf_kernel.editlock``): pure decisions over a loaded
``LockState``, then a conditional store. This module is only the store, and its one obligation is
that ``store_if`` is a real compare-and-set: it writes when the stored ``version`` is still the one
the decision was made against, and otherwise raises ``LockConflict`` and changes nothing.

* ``expected_version=None`` ("only if no lock is stored") is an ``INSERT … ON CONFLICT DO
  NOTHING``: of two concurrent inserts the primary key lets one through and the other inserts no
  row, which is the conflict.
* Otherwise an ``UPDATE … WHERE version = :expected``: Postgres re-checks the predicate against the
  row a concurrent writer committed, so the loser updates no row.

Each call runs in its own ``scoped_transaction`` (the kernel suite's requirement: concurrent calls
must really overlap), under the caller's own credential, so the tenant wall decides which workflow a
key can name. A key is a ``wf_`` id.

**A lock row is never deleted once written.** Releasing a lock (``release_lock_if``) keeps the row,
sets ``released_at`` and still bumps ``version``. Deleting it would restart the next acquire at
version 1, so a writer holding a ``version = 1`` it read before the release would see its stale
compare-and-set succeed against a lock somebody else now holds (ABA). The kernel sees a released
row as a lock that ran out long ago, at its own version, so the next acquire is an ``UPDATE`` over
that version like any other; the public ``Lock`` (``held_lock``) shows no lock.
"""

import uuid
from datetime import UTC, datetime

from oaf_kernel.context import TenantContext
from oaf_kernel.db import scoped_transaction
from oaf_kernel.editlock import LockConflict, LockState
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import to_uuid
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

__all__ = [
    "PostgresLockStore",
    "held_lock",
    "insert_free_lock",
    "load_lock",
    "read_lock",
    "release_lock_if",
    "store_lock_if",
]

SCHEMA = "m08_workflows"

#: The ``renewed_at`` the kernel is shown for a released lock: far enough back that the lease has
#: run out by any service clock, so a renewal racing the release (another replica, its clock a
#: little behind) is ``NotHeld`` and cannot bring the lock back.
RELEASED_RENEWED_AT = datetime(2000, 1, 1, tzinfo=UTC)


def _workflow(key: str) -> uuid.UUID:
    try:
        return to_uuid(key, "wf")
    except ApiError:
        raise ApiError("workflow.not_found", status=404) from None


async def read_lock(
    conn: AsyncConnection, workflow_row: uuid.UUID, *, for_update: bool
) -> tuple[LockState, bool] | None:
    """The stored lock as the kernel decides over it (``load_lock``'s view) and whether it was
    released, or ``None`` when the workflow has no lock row; ``for_update`` holds the row."""
    found = (
        await conn.execute(
            text(
                f"SELECT holder_user_id, acquired_at, last_renewed_at, version, released_at "
                f"FROM {SCHEMA}.edit_locks WHERE workflow_id = :a"
                + (" FOR UPDATE" if for_update else "")
            ),
            {"a": workflow_row},
        )
    ).first()
    if found is None:
        return None
    released = found.released_at is not None
    state = LockState(
        holder_user_id=found.holder_user_id,
        acquired_at=found.acquired_at,
        renewed_at=RELEASED_RENEWED_AT if released else found.last_renewed_at,
        version=int(found.version),
    )
    return state, released


async def load_lock(
    conn: AsyncConnection, workflow_row: uuid.UUID, *, for_update: bool = False
) -> LockState | None:
    """The stored lock of one workflow as the kernel decides over it, inside ``conn``'s transaction:
    a released lock is one whose lease ran out long ago, at its own version. ``for_update`` takes
    the row lock that a takeover's, an acquire's and a renewal's ``UPDATE`` also take, so a write
    that checks the lock under it cannot be overtaken before it commits."""
    found = await read_lock(conn, workflow_row, for_update=for_update)
    return None if found is None else found[0]


async def held_lock(conn: AsyncConnection, workflow_row: uuid.UUID) -> LockState | None:
    """The stored lock as callers are shown it: ``None`` when there is none or it was released."""
    found = await read_lock(conn, workflow_row, for_update=False)
    return None if found is None or found[1] else found[0]


async def release_lock_if(
    conn: AsyncConnection, workflow_row: uuid.UUID, expected_version: int | None, at: datetime
) -> bool:
    """Mark the lock released, keeping the row and bumping its version (never a delete: see the
    module docstring). Only at ``expected_version`` when one is given. Whether a row was written."""
    written = await conn.execute(
        text(
            f"UPDATE {SCHEMA}.edit_locks SET released_at = COALESCE(released_at, :at), "
            "version = version + 1 WHERE workflow_id = :a"
            + ("" if expected_version is None else " AND version = :expected")
        ),
        {"a": workflow_row, "at": at, "expected": expected_version},
    )
    return bool(written.rowcount == 1)


async def insert_free_lock(
    conn: AsyncConnection, tenant: uuid.UUID, workflow_row: uuid.UUID, holder: str
) -> None:
    """A released lock row at version 1 for a workflow that has none, inside ``conn``'s
    transaction; nothing when a row exists (``ON CONFLICT DO NOTHING``, which waits for a
    concurrent uncommitted insert of the same key). It reads as free to the kernel, so the decision
    that follows is made over a row this transaction holds, by a clock read after any such wait.
    ``holder`` only fills the column; a released row has none (M6's, oaf-api#479)."""
    await conn.execute(
        text(
            f"INSERT INTO {SCHEMA}.edit_locks (tenant_id, workflow_id, holder_user_id, "
            "acquired_at, last_renewed_at, version, released_at) "
            "VALUES (:t, :w, :holder, :at, :at, 1, :at) "
            "ON CONFLICT (tenant_id, workflow_id) DO NOTHING"
        ),
        {"t": tenant, "w": workflow_row, "holder": holder, "at": RELEASED_RENEWED_AT},
    )


async def store_lock_if(
    conn: AsyncConnection,
    tenant: uuid.UUID,
    workflow_row: uuid.UUID,
    expected_version: int | None,
    state: LockState,
) -> None:
    """Compare-and-set inside ``conn``'s transaction; ``LockConflict`` when the version moved."""
    values = {
        "t": tenant,
        "a": workflow_row,
        "holder": state.holder_user_id,
        "acquired": state.acquired_at,
        "renewed": state.renewed_at,
        "version": state.version,
        "expected": expected_version,
    }
    if expected_version is None:
        written = await conn.execute(
            text(
                f"INSERT INTO {SCHEMA}.edit_locks (tenant_id, workflow_id, holder_user_id, "
                "acquired_at, last_renewed_at, version) "
                "VALUES (:t, :a, :holder, :acquired, :renewed, :version) "
                "ON CONFLICT (tenant_id, workflow_id) DO NOTHING"
            ),
            values,
        )
    else:
        written = await conn.execute(
            text(
                f"UPDATE {SCHEMA}.edit_locks SET holder_user_id = :holder, "
                "acquired_at = :acquired, last_renewed_at = :renewed, version = :version, "
                "released_at = NULL WHERE workflow_id = :a AND version = :expected"
            ),
            values,
        )
    if written.rowcount != 1:
        raise LockConflict(str(workflow_row))


class PostgresLockStore:
    """One tenant's workflow edit locks: the ``LockStore`` the kernel's ``acquire``, ``renew`` and
    ``take_over`` run against, bound to the caller's credential."""

    def __init__(self, engine: AsyncEngine, ctx: TenantContext) -> None:
        self._engine = engine
        self._ctx = ctx

    async def load(self, key: str) -> LockState | None:
        async with scoped_transaction(self._engine, self._ctx) as conn:
            return await load_lock(conn, _workflow(key))

    async def store_if(self, key: str, expected_version: int | None, state: LockState) -> None:
        async with scoped_transaction(self._engine, self._ctx) as conn:
            await store_lock_if(
                conn, to_uuid(self._ctx.tenant_id, "ten"), _workflow(key), expected_version, state
            )
