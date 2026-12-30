# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Robots that do not repeat in a workspace: the one place an agent's seed is chosen.

Every write of ``avatar_seed`` goes through ``pick_seed`` inside the writer's own transaction:
``createAgent`` (with or without a proposed seed, so starters, imports, workflow templates and the
assistant too, since they all create through it), ``copyAgent`` (never the original's seed) and
``updateAgentDraft`` when it carries ``avatar_seed``. Each also writes ``robot_key``. The seed is
metadata, not draft content: a write that changes only it moves no ``draft_revision``
(``service._robot_only``), and ``getAgent``'s ETag carries it (``routes.py``).

**Serialised per workspace.** ``pick_seed`` takes ``_LOCK_ROBOT``, a transaction advisory lock on
the tenant, before it reads the keys in use, and the writer inserts or updates under it; two
creations in one workspace never read the same free robot. Taken before any agent row lock by
every path that takes it, so it adds no lock-order cycle. ``oaf-agent-robots`` serialises against
all of them through the table lock its ``ALTER TABLE`` takes (``robot_backfill``).

**The unique index is the backstop** (``agents_robot_key_unique``, ``0026``), and no write here
needs a retry for it: every key is written under the lock, after a read (a new statement under
read committed, so it sees whatever the last holder committed) that counts every live row, and no
path brings a deleted row back to life. A violation would be a write that skipped the lock, a bug
to surface, not to retry.

**Only live agents count**: a deleted agent (``state = 'deleted'``, the row kept) frees its robot.

**A null** ``robot_key`` **is outside the index and still guarded here**: a row made before seeds
were stored (until ``oaf-agent-robots --fill-keys``, or ``--apply`` where it shares its robot, has
written it) counts with the key of its seed, computed here, so its robot is never chosen again.
"""

from typing import Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

from oaf_api.m06_agents.robot_key import MAX_TRIES, ROBOT_KEYS, choose_seed, differs, new_seed
from oaf_api.m06_agents.robot_key import robot_key as seed_key

__all__ = ["hold_robots", "pick_seed", "suggest_seeds", "used_keys"]

SCHEMA = "m06_agents"

#: The workspace's robot lock: held from the read of the keys in use to the commit of the write.
_LOCK_ROBOT = text(
    "SELECT pg_advisory_xact_lock(hashtextextended('oaf.agent_robot:' || CAST(:tenant AS text), 0))"
)

_USED = text(
    f"SELECT id, avatar_seed, robot_key FROM {SCHEMA}.agents "
    "WHERE tenant_id = :tenant AND state <> 'deleted'"
)


async def hold_robots(conn: AsyncConnection, tenant: Any) -> None:
    """Take the workspace's robot lock for the rest of the transaction (``_LOCK_ROBOT``)."""
    await conn.execute(_LOCK_ROBOT, {"tenant": str(tenant)})


async def used_keys(conn: AsyncConnection, tenant: Any, *, exclude: Any = None) -> set[int]:
    """The robot keys of the tenant's live agents, but ``exclude``'s (the agent being changed)."""
    rows = (await conn.execute(_USED, {"tenant": tenant})).all()
    return {_key(row) for row in rows if exclude is None or row.id != exclude}


def _key(row: Any) -> int:
    return int(row.robot_key) if row.robot_key is not None else seed_key(row.avatar_seed)


async def pick_seed(
    conn: AsyncConnection, tenant: Any, proposed: str | None, *, exclude: Any = None
) -> tuple[str, int | None]:
    """Under the workspace's robot lock, the seed to write and its ``robot_key``: ``proposed``
    when its robot is free, else a free one (``choose_seed``; ``None`` as the key only in a full
    workspace). The lock is held to the caller's commit, so the caller writes both in this same
    transaction."""
    await hold_robots(conn, tenant)
    return choose_seed(proposed, await used_keys(conn, tenant, exclude=exclude))


async def suggest_seeds(
    conn: AsyncConnection, tenant: Any, count: int, differ_from: str | None
) -> list[str]:
    """Up to ``count`` seeds whose robots are free in the workspace now and differ from each
    other, each with another hue and another head than ``differ_from``'s robot when it is given.
    Nothing is reserved: a create or a write that stores one picks again if it was taken since.
    Fewer than ``count`` only in a nearly full workspace."""
    taken = await used_keys(conn, tenant)
    found: list[str] = []
    if len(taken) >= ROBOT_KEYS:
        return found
    for _ in range(MAX_TRIES):
        if len(found) == count:
            break
        seed = new_seed()
        key = seed_key(seed)
        if key in taken or (differ_from is not None and not differs(seed, differ_from)):
            continue
        taken.add(key)
        found.append(seed)
    return found
