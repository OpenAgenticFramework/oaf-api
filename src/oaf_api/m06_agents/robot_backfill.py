# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``oaf-agent-robots``: count the agents of a workspace that draw the same robot, fill the robot
keys, and on request give the duplicates a new one (``robots.py``).

Revision ``0025_agent_robot_seed`` gave every existing agent its id as its seed, so no robot
changed, and left ``robot_key`` null. Two agents made before it may draw the same robot. This
command finds them, in one of three modes:

* **By default (and with ``--dry-run``) it writes nothing.** Per workspace it counts the live
  agents, the groups of live agents that share a robot and the agents that would get a new one:
  in each group every agent but the oldest (``created_at``, then ``id``; ids are random). It
  prints workspace ids and counts only, never a name or anything a person wrote.
* **``--fill-keys``** writes ``robot_key`` on each row without one whose robot no other live agent
  of the workspace draws, and on deleted rows. It changes no seed and no robot, can be run again,
  and needs nobody's agreement; agents that share a robot are left as they are, key null.
* **``--apply``** gives each of those newer agents a free robot and fills every missing key; the
  oldest of each group keeps its own robot. Run it only after the dry run's counts were seen and
  agreed by the installation owner. A full workspace keeps the robot it has, with ``robot_key``
  null, as the API does.

**The newer duplicates move first, then the missing keys are filled.** The unique index of
``0026_agent_robot_key_unique`` is checked row by row, so no key is written while another live
row still holds it. ``--fill-keys`` never writes a shared key, so neither mode can violate it.

**Each change of robot is audited** in its workspace's log, in the same transaction as the change:
one ``agents.robot.reassigned`` entry per agent given a new robot, actor ``system`` /
``oaf-agent-robots``, source ``system``, ``before`` and ``after`` the seed
(``record_maintenance_tenant_entries``; one request id for the whole run). It is its own action and
not ``agents.agent.updated``, which is a person's draft edit (M15 reads those). A full workspace's
kept seed changes nothing and writes no entry, and neither does ``--fill-keys``. Each change is
also printed. The draft revision and ``updated_at`` do not move: the robot is not draft content,
and a person editing the draft at the time keeps an ``If-Match`` that still holds. A screen shows
the new robot on its next full read (one answered ``304`` by ``If-None-Match`` keeps the old robot
until the draft changes or the page reloads; the command runs at a release, when pages reload
anyway).

**The whole run is one transaction under a table lock.** ``agents`` forces the tenant wall on its
owner too, so the wall is lifted for the run and forced again before the commit, with
``row_security = off`` so a wall left up is an error rather than zero rows (as
``frozen_backfill.py`` does). That ``ALTER TABLE`` locks the table until the commit, so no create,
copy or robot change of the API runs between this command's read and its writes. The dry run
takes the same lock for the moment its read lasts, then rolls back.

**It never waits long for that lock.** ``lock_timeout`` is ``LOCK_TIMEOUT`` for the run: behind a
long transaction the ``ALTER TABLE`` gives up instead of queueing every agent read and write of the
API behind it, and the command exits with a message to run it again later; nothing is written. Once
taken, the lock lasts as long as one read of every agent row (and, in the writing modes, the writes
and, with ``--apply``, the audit entries). Without ``ALTER TABLE`` the migrate login, which is not
``BYPASSRLS`` and has no credential, would read no row at all through the forced wall, so the dry
run takes the lock too; run it in a quiet moment, such as the release itself.
"""

import argparse
import asyncio
import logging
import sys
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, TextIO

from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import Actor
from oaf_kernel.db import maintenance_transaction
from oaf_kernel.ids import from_uuid, new_id, to_uuid
from pydantic import SecretStr
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from oaf_api.m06_agents.robot_key import choose_seed, robot_key
from oaf_api.m13_observability.audit import record_maintenance_tenant_entries

__all__ = ["ACTION", "LOCK_TIMEOUT", "Change", "TenantCount", "main", "report", "resolve_robots"]

SCHEMA = "m06_agents"
#: The migrate login, the only one this command runs as (the one ``migrate-api`` uses).
MIGRATE_ROLE = "oaf_owner"
#: The audit action of one agent given a new robot by this command.
ACTION = "agents.robot.reassigned"
ACTOR = Actor(kind="system", id="oaf-agent-robots")
#: How long the run waits for a lock before it gives up (``SET LOCAL lock_timeout``).
LOCK_TIMEOUT = "3s"
#: Postgres' ``lock_not_available``: the lock was not had within ``LOCK_TIMEOUT``.
_LOCK_NOT_AVAILABLE = "55P03"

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
    """One workspace's counts, the number of rows ``--fill-keys`` writes a key to (or would) and
    the changes ``--apply`` makes (or would make)."""

    tenant_id: str
    live: int = 0
    groups: int = 0
    fills: int = 0
    changes: list[Change] = field(default_factory=list)


class _DryRun(Exception):
    """Raised inside the transaction to roll it back: the dry run writes nothing."""


class Busy(Exception):
    """The table lock was not had within ``LOCK_TIMEOUT``: nothing was read or written."""


def _key(row: Any) -> int:
    return int(row.robot_key) if row.robot_key is not None else robot_key(row.avatar_seed)


#: A row without a key, and the key of its seed.
Fill = tuple[Any, int]


def _plan(rows: Sequence[Any]) -> tuple[list[TenantCount], list[Fill], list[Fill]]:
    """The counts and changes per workspace, and the rows without a key that get one. ``rows`` are
    oldest first within each workspace (``_ROWS``).

    The first list is what ``--fill-keys`` writes: deleted rows, and live rows whose robot no
    other live agent of the workspace draws. The second is the oldest of each shared robot, which
    only ``--apply`` writes, after moving the newer ones (their new keys come with their seeds)."""
    by_tenant: dict[Any, list[Any]] = {}
    for row in rows:
        by_tenant.setdefault(row.tenant_id, []).append(row)
    counts: list[TenantCount] = []
    unshared: list[Fill] = []
    oldest_shared: list[Fill] = []
    for tenant, tenant_rows in by_tenant.items():
        live = [r for r in tenant_rows if r.live]
        count = TenantCount(tenant_id=from_uuid(tenant, "ten"), live=len(live))
        sharing = Counter(_key(row) for row in live)
        count.groups = sum(1 for n in sharing.values() if n > 1)
        used = set(sharing)
        fills = [
            (r.id, robot_key(r.avatar_seed))
            for r in tenant_rows
            if not r.live and r.robot_key is None
        ]
        seen: set[int] = set()
        newer: list[Any] = []
        for row in live:
            key = _key(row)
            if key in seen:
                newer.append(row)
                continue
            seen.add(key)
            if row.robot_key is None:
                (fills if sharing[key] == 1 else oldest_shared).append((row.id, key))
        count.fills = len(fills)
        unshared += fills
        for row in newer:
            seed, new_key = choose_seed(None, used)
            if new_key is None:
                seed = row.avatar_seed  # a full workspace keeps the robot it has
            else:
                used.add(new_key)
            count.changes.append(Change(from_uuid(row.id, "agt"), row.avatar_seed, seed, new_key))
        counts.append(count)
    return counts, unshared, oldest_shared


def _entries(counts: Sequence[TenantCount], at: datetime) -> list[AuditEntry]:
    """One audit entry per agent given a new robot, in its own workspace's log."""
    request_id = new_id("req")
    return [
        AuditEntry(
            tenant_id=count.tenant_id,
            actor=ACTOR,
            source="system",
            action=ACTION,
            target_kind="agent",
            target_id=change.agent_id,
            before={"avatar_seed": change.before},
            after={"avatar_seed": change.after},
            at=at,
            request_id=request_id,
        )
        for count in counts
        for change in count.changes
        if change.after != change.before
    ]


async def _resolve(conn: AsyncConnection, apply: bool, fill_keys: bool) -> list[TenantCount]:
    table = f"{SCHEMA}.agents"
    await conn.execute(text(f"SET LOCAL lock_timeout = '{LOCK_TIMEOUT}'"))
    await conn.execute(text(f"ALTER TABLE {table} NO FORCE ROW LEVEL SECURITY"))
    await conn.execute(text("SET LOCAL row_security = off"))
    counts, unshared, oldest_shared = _plan((await conn.execute(_ROWS)).all())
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
    if apply or fill_keys:
        for row_id, key in unshared + (oldest_shared if apply else []):
            await conn.execute(_FILL_KEY, {"k": key, "id": row_id})
    if apply:
        await record_maintenance_tenant_entries(conn, _entries(counts, datetime.now(UTC)))
    await conn.execute(text("SET LOCAL row_security = on"))
    await conn.execute(text(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY"))
    return counts


async def resolve_robots(
    engine: AsyncEngine, *, apply: bool = False, fill_keys: bool = False
) -> list[TenantCount]:
    """Every workspace's counts; with ``fill_keys``, the unshared keys written, and with
    ``apply``, the duplicates changed and every key written, in the same transaction. With
    neither the transaction is rolled back: nothing is written."""
    found: list[TenantCount] = []
    try:
        async with maintenance_transaction(engine) as conn:
            found = await _resolve(conn, apply, fill_keys)
            if not (apply or fill_keys):
                raise _DryRun
    except _DryRun:
        pass
    except DBAPIError as exc:
        if getattr(exc.orig, "sqlstate", None) == _LOCK_NOT_AVAILABLE:
            raise Busy from None
        raise
    return found


def report(
    counts: Sequence[TenantCount], *, applied: bool, filled: bool = False, out: TextIO
) -> None:
    """Counts per workspace and the totals, worded for the mode run (``applied``, ``filled`` or,
    with neither, the dry run, which says what each would do); with ``applied``, each change."""

    def line(shared: int, fills: int, changed: int) -> str:
        if applied:
            return f"{shared} shared robots, {changed} agents given a new robot"
        if filled:
            return (
                f"{shared} shared robots, {fills} keys written, {changed} agents left sharing "
                "a robot with an older one"
            )
        return (
            f"{shared} shared robots; --fill-keys would write {fills} keys; with --apply, "
            f"{changed} agents would get a new robot"
        )

    for count in counts:
        totals = line(count.groups, count.fills, len(count.changes))
        print(f"workspace {count.tenant_id}: {count.live} live agents, {totals}", file=out)
        if applied:
            for change in count.changes:
                kept = " (workspace full: kept)" if change.after_key is None else ""
                print(
                    f"  agent {change.agent_id}: seed {change.before} -> {change.after}{kept}",
                    file=out,
                )
    totals = line(
        sum(c.groups for c in counts),
        sum(c.fills for c in counts),
        sum(len(c.changes) for c in counts),
    )
    live = sum(c.live for c in counts)
    if applied:
        mode = "applied"
    elif filled:
        mode = "keys filled, no robot changed"
    else:
        mode = "dry run, nothing written"
    print(f"total: {len(counts)} workspaces, {live} live agents, {totals} ({mode})", file=out)


async def _run(settings: Any, apply: bool, fill_keys: bool) -> list[TenantCount]:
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
        return await resolve_robots(engine, apply=apply, fill_keys=fill_keys)
    finally:
        await engine.dispose()


def main(argv: Sequence[str] | None = None) -> int:
    from oaf_api.settings import Settings

    parser = argparse.ArgumentParser(
        prog="oaf-agent-robots",
        description=(
            "Count the agents of each workspace that draw the same robot (the default; writes "
            "nothing). With --fill-keys, write the robot keys no two agents share; with --apply, "
            "give each newer duplicate a free robot."
        ),
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true", help="count only (the default)")
    mode.add_argument(
        "--fill-keys",
        action="store_true",
        help="write the robot key of every agent that shares its robot with none; changes no robot",
    )
    mode.add_argument(
        "--apply",
        action="store_true",
        help="give every newer duplicate a free robot and fill every key; the oldest keeps its own",
    )
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO)
    try:
        counts = asyncio.run(_run(Settings(), args.apply, args.fill_keys))
    except Busy:
        print(
            f"oaf-agent-robots: the agents table stayed locked for {LOCK_TIMEOUT}; nothing was "
            "read or written. Run it again in a quieter moment.",
            file=sys.stderr,
        )
        return 1
    report(counts, applied=args.apply, filled=args.fill_keys, out=sys.stdout)
    return 0
