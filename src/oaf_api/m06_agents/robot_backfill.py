# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``oaf-agent-robots``: count, and on request resolve, the agents of a workspace that draw the
same robot (``robots.py``).

Revision ``0025_agent_robot_seed`` gave every existing agent its id as its seed, so no robot
changed, and left ``robot_key`` null. Two agents made before it may draw the same robot. This
command finds them:

* **By default (and with ``--dry-run``) it writes nothing.** Per workspace it counts the live
  agents, the groups of live agents that share a robot and the agents that would get a new one:
  in each group every agent but the oldest (``created_at``, then ``id``; ids are random). It
  prints workspace ids and counts only, never a name or anything a person wrote.
* **``--apply``** fills ``robot_key`` on every row that has none and gives each of those newer
  agents a free robot; the oldest of each group keeps its own. Run it only after the dry run's
  counts were seen and agreed, once per installation. A full workspace keeps the robot it has,
  with ``robot_key`` null, as the API does.

**The newer duplicates move first, then the missing keys are filled.** The unique index of
``0026_agent_robot_key_unique`` is checked row by row, so no key may be written while another
live row still holds it. With that index in place a shared robot can only come from a row with no
key (one inserted outside the service), and this command still resolves it.

**The change is logged, not audited.** The audit log takes a tenant entry under a credential of
that tenant, and this command runs as the migrate login with none, so each change is printed (the
workspace, the agent, the seed before and after) for the operator to keep. The draft revision and
``updated_at`` do not move: the robot is not draft content, and a person editing the draft at the
time keeps an ``If-Match`` that still holds. A screen shows the new robot on its next read.

**The whole run is one transaction under a table lock.** ``agents`` forces the tenant wall on its
owner too, so the wall is lifted for the run and forced again before the commit, with
``row_security = off`` so a wall left up is an error rather than zero rows (as
``frozen_backfill.py`` does). That ``ALTER TABLE`` locks the table until the commit, so no create,
copy or robot change of the API runs between this command's read and its writes. The dry run
takes the same lock for the moment its read lasts, then rolls back.
"""

import argparse
import asyncio
import logging
import sys
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any, TextIO

from oaf_kernel.db import maintenance_transaction
from oaf_kernel.ids import from_uuid, to_uuid
from pydantic import SecretStr
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from oaf_api.m06_agents.robot_key import choose_seed, robot_key

__all__ = ["Change", "TenantCount", "main", "report", "resolve_robots"]

SCHEMA = "m06_agents"
#: The migrate login, the only one this command runs as (the one ``migrate-api`` uses).
MIGRATE_ROLE = "oaf_owner"

_ROWS = text(
    "SELECT id, tenant_id, avatar_seed, robot_key, state <> 'deleted' AS live "
    f"FROM {SCHEMA}.agents ORDER BY tenant_id, created_at, id"
)
_FILL_KEY = text(f"UPDATE {SCHEMA}.agents SET robot_key = :k WHERE id = :id AND robot_key IS NULL")
_NEW_ROBOT = text(
    f"UPDATE {SCHEMA}.agents SET avatar_seed = :s, robot_key = :k "
    "WHERE id = :id AND avatar_seed = :was"
)


@dataclass(frozen=True)
class Change:
    """One newer duplicate's new robot. ``after_key`` is ``None`` in a full workspace, where the
    seed is kept."""

    agent_id: str
    before: str
    after: str
    after_key: int | None


@dataclass
class TenantCount:
    """One workspace's counts, and the changes ``--apply`` makes (or would make)."""

    tenant_id: str
    live: int = 0
    groups: int = 0
    changes: list[Change] = field(default_factory=list)


class _DryRun(Exception):
    """Raised inside the transaction to roll it back: the dry run writes nothing."""


def _key(row: Any) -> int:
    return int(row.robot_key) if row.robot_key is not None else robot_key(row.avatar_seed)


def _plan(rows: Sequence[Any]) -> tuple[list[TenantCount], list[tuple[Any, int]]]:
    """The counts and changes per workspace, and the ``robot_key`` every other row without one
    gets (a changed row's key is written with its change). ``rows`` are oldest first within each
    workspace (``_ROWS``)."""
    changed: set[Any] = set()
    by_tenant: dict[Any, list[Any]] = {}
    for row in rows:
        by_tenant.setdefault(row.tenant_id, []).append(row)
    counts: list[TenantCount] = []
    for tenant, tenant_rows in by_tenant.items():
        live = [r for r in tenant_rows if r.live]
        count = TenantCount(tenant_id=from_uuid(tenant, "ten"), live=len(live))
        seen: dict[int, int] = {}
        newer: list[Any] = []
        for row in live:
            key = _key(row)
            seen[key] = seen.get(key, 0) + 1
            if seen[key] > 1:
                newer.append(row)
        count.groups = sum(1 for n in seen.values() if n > 1)
        used = set(seen)
        for row in newer:
            seed, new_key = choose_seed(None, used)
            if new_key is None:
                seed = row.avatar_seed  # a full workspace keeps the robot it has
            else:
                used.add(new_key)
            changed.add(row.id)
            count.changes.append(Change(from_uuid(row.id, "agt"), row.avatar_seed, seed, new_key))
        counts.append(count)
    fills = [
        (row.id, robot_key(row.avatar_seed))
        for row in rows
        if row.robot_key is None and row.id not in changed
    ]
    return counts, fills


async def _resolve(conn: AsyncConnection, apply: bool) -> list[TenantCount]:
    table = f"{SCHEMA}.agents"
    await conn.execute(text(f"ALTER TABLE {table} NO FORCE ROW LEVEL SECURITY"))
    await conn.execute(text("SET LOCAL row_security = off"))
    counts, fills = _plan((await conn.execute(_ROWS)).all())
    if apply:
        for count in counts:
            for change in count.changes:
                done = await conn.execute(
                    _NEW_ROBOT,
                    {
                        "s": change.after,
                        "k": change.after_key,
                        "id": to_uuid(change.agent_id, "agt"),
                        "was": change.before,
                    },
                )
                if done.rowcount != 1:
                    raise RuntimeError(f"agent robots: {done.rowcount} rows updated, expected 1")
        for row_id, key in fills:
            await conn.execute(_FILL_KEY, {"k": key, "id": row_id})
    await conn.execute(text("SET LOCAL row_security = on"))
    await conn.execute(text(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY"))
    return counts


async def resolve_robots(engine: AsyncEngine, *, apply: bool = False) -> list[TenantCount]:
    """Every workspace's counts; with ``apply``, the changes made, in the same transaction.
    Without it the transaction is rolled back: nothing is written."""
    found: list[TenantCount] = []
    try:
        async with maintenance_transaction(engine) as conn:
            found = await _resolve(conn, apply)
            if not apply:
                raise _DryRun
    except _DryRun:
        pass
    return found


def report(counts: Sequence[TenantCount], *, applied: bool, out: TextIO) -> None:
    """Counts per workspace and the totals; with ``applied``, each change made."""
    verb = "given" if applied else "would get"
    for count in counts:
        print(
            f"workspace {count.tenant_id}: {count.live} live agents, {count.groups} shared "
            f"robots, {len(count.changes)} agents {verb} a new one",
            file=out,
        )
        if applied:
            for change in count.changes:
                kept = " (workspace full: kept)" if change.after_key is None else ""
                print(
                    f"  agent {change.agent_id}: seed {change.before} -> {change.after}{kept}",
                    file=out,
                )
    live = sum(c.live for c in counts)
    groups = sum(c.groups for c in counts)
    changed = sum(len(c.changes) for c in counts)
    mode = "applied" if applied else "dry run, nothing written"
    print(
        f"total: {len(counts)} workspaces, {live} live agents, {groups} shared robots, "
        f"{changed} agents {verb} a new robot ({mode})",
        file=out,
    )


async def _run(settings: Any, apply: bool) -> list[TenantCount]:
    from oaf_api.app import check_database_login
    from oaf_api.db.login import login_engine

    if settings.database_role() != MIGRATE_ROLE:
        raise SystemExit(
            f"oaf-agent-robots must log in as {MIGRATE_ROLE!r}, not {settings.database_role()!r}"
        )
    conninfo = SecretStr(settings.database_conninfo())
    await asyncio.to_thread(check_database_login, conninfo, MIGRATE_ROLE)
    engine = login_engine(conninfo.get_secret_value(), pool_pre_ping=True)
    try:
        return await resolve_robots(engine, apply=apply)
    finally:
        await engine.dispose()


def main(argv: Sequence[str] | None = None) -> int:
    from oaf_api.settings import Settings

    parser = argparse.ArgumentParser(
        prog="oaf-agent-robots",
        description=(
            "Count the agents of each workspace that draw the same robot (the default; writes "
            "nothing). With --apply, give each newer one a free robot."
        ),
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true", help="count only (the default)")
    mode.add_argument(
        "--apply",
        action="store_true",
        help="fill robot_key and give every newer duplicate a free robot; the oldest keeps its own",
    )
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO)
    counts = asyncio.run(_run(Settings(), args.apply))
    report(counts, applied=args.apply, out=sys.stdout)
    return 0
