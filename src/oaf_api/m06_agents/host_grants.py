# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""An agent's host grants, in SQL (OpenAgenticFramework#55; ``m06_agents.host_grants``).

Helpers over a connection the caller already opened with ``scoped_transaction``: no
authorization here, which is ``PostgresAgents``' (``gate``), and the wall decides the tenant.
A grant is one row per (agent, host), never rewritten: added once, removed once.
"""

import uuid
from collections.abc import Sequence

from oaf_kernel.context import Actor
from oaf_kernel.contracts.m06_agents import HostGrant
from oaf_kernel.ids import from_uuid
from sqlalchemy import text
from sqlalchemy.engine import Row
from sqlalchemy.ext.asyncio import AsyncConnection

__all__ = [
    "MAX_LISTED_HOSTS",
    "delete_grant",
    "grant_hosts",
    "insert_grant",
    "listed_hosts",
    "select_grants",
]

#: The broker's cap on ``free`` routes per run (M10 amendment of 2026-12-19, point 4): a box whose
#: spec names more is refused at start, so the listed hosts M9 reads never exceed it.
MAX_LISTED_HOSTS = 64

_COLUMNS = "agent_id, host, granted_by, granted_at, from_run_id"


def _grant(row: Row[tuple[uuid.UUID, str, str, object, str]]) -> HostGrant:
    return HostGrant(
        agent_id=from_uuid(row.agent_id, "agt"),
        host=row.host,
        granted_by=Actor(kind="user", id=row.granted_by),
        granted_at=row.granted_at,
        from_run_id=row.from_run_id,
    )


async def select_grants(conn: AsyncConnection, agent: uuid.UUID) -> list[HostGrant]:
    """The agent's grants, oldest first (then by host, for two in one instant)."""
    rows = await conn.execute(
        text(
            f"SELECT {_COLUMNS} FROM m06_agents.host_grants WHERE agent_id = :a "
            "ORDER BY granted_at, host"
        ),
        {"a": agent},
    )
    return [_grant(row) for row in rows]


async def insert_grant(
    conn: AsyncConnection,
    tenant: uuid.UUID,
    agent: uuid.UUID,
    host: str,
    granted_by: str,
    from_run_id: str,
) -> tuple[HostGrant, bool]:
    """Store the grant, or find the one already there for (agent, host); ``True`` when this call
    created it. A concurrent insert of the same pair waits on the first and then reads it, so two
    answers at once store one grant and both get it."""
    created = (
        await conn.execute(
            text(
                "INSERT INTO m06_agents.host_grants "
                "(tenant_id, agent_id, host, granted_by, from_run_id) "
                "VALUES (:t, :a, :h, :by, :run) "
                f"ON CONFLICT (tenant_id, agent_id, host) DO NOTHING RETURNING {_COLUMNS}"
            ),
            {"t": tenant, "a": agent, "h": host, "by": granted_by, "run": from_run_id},
        )
    ).first()
    if created is not None:
        return _grant(created), True
    stored = (
        await conn.execute(
            text(
                f"SELECT {_COLUMNS} FROM m06_agents.host_grants "
                "WHERE tenant_id = :t AND agent_id = :a AND host = :h"
            ),
            {"t": tenant, "a": agent, "h": host},
        )
    ).one()
    return _grant(stored), False


async def delete_grant(conn: AsyncConnection, agent: uuid.UUID, host: str) -> bool:
    """Remove the agent's grant for ``host``; whether there was one."""
    deleted = await conn.execute(
        text("DELETE FROM m06_agents.host_grants WHERE agent_id = :a AND host = :h"),
        {"a": agent, "h": host},
    )
    return bool(deleted.rowcount)


async def grant_hosts(conn: AsyncConnection, agent: uuid.UUID) -> tuple[str, ...]:
    """The agent's granted hosts alone, in ``select_grants``' order."""
    return tuple(grant.host for grant in await select_grants(conn, agent))


def listed_hosts(allowed: Sequence[str], granted: Sequence[str]) -> tuple[str, ...]:
    """The hosts a run may reach: ``allowed`` in its own order, then each granted host not
    already listed, cut at ``MAX_LISTED_HOSTS`` so a box start never fails on its route count.
    The frozen hosts come first, so a cut drops grants and never what was published."""
    hosts: list[str] = []
    for host in (*allowed, *granted):
        if host not in hosts:
            hosts.append(host)
    return tuple(hosts[:MAX_LISTED_HOSTS])
