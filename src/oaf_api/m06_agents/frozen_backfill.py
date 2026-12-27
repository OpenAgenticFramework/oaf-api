# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M6's part of ``oaf-frozen-generation-backfill`` (contract M06 *Amendments (2026-12-09,
OpenAgenticFramework#34)* point 2): the current generation on every frozen row of this module's
that has none. M05's command calls it in its own transaction, under the exclusive release lock,
as the migrate login, and passes the generation it read there.
"""

import logging

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

from oaf_api.m06_agents.service import _AGENT_COLUMNS, SCHEMA, published_content_hash

logger = logging.getLogger(__name__)

#: This module's tables holding a frozen object's generation.
TABLES = ("m06_agents.agent_versions", "m06_agents.agent_test_snapshots")


async def backfill_generation(conn: AsyncConnection, generation: str) -> int:
    """Rows updated. Every tenant's rows: the tables force the tenant wall on their owner too, and
    the migrate login has no credential, so the wall is lifted for this one update and forced again
    in the caller's transaction; a failure anywhere rolls both back, and ``migrate-api`` runs while
    no service does. The guard checks the wall is forced after every pass. The immutability
    trigger admits this update alone (null to a value, nothing else changed)."""
    rows = 0
    for table in TABLES:
        await conn.execute(text(f"ALTER TABLE {table} NO FORCE ROW LEVEL SECURITY"))
        done = await conn.execute(
            text(f"UPDATE {table} SET release_generation = :g WHERE release_generation IS NULL"),
            {"g": generation},
        )
        await conn.execute(text(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY"))
        rows += done.rowcount or 0
    return rows


async def backfill_content_hash(conn: AsyncConnection) -> int:
    """``content_hash`` on every live version that has none and whose draft content can be
    determined (oaf-api#132), so an agent nobody edited does not read as changed. Rows updated.

    The wall is lifted and forced again as above. ``row_security = off`` for as long: had a wall
    been left up, the read is an error, not zero rows that look like nothing to do. A draft is
    untouched since publish when both rows carry the publishing transaction's own time."""
    tables = (f"{SCHEMA}.agents", f"{SCHEMA}.agent_versions")
    for table in tables:
        await conn.execute(text(f"ALTER TABLE {table} NO FORCE ROW LEVEL SECURITY"))
    await conn.execute(text("SET LOCAL row_security = off"))
    live = (
        await conn.execute(
            text(
                f"SELECT {_AGENT_COLUMNS}, tenant_id, live_definition, "
                "updated_at = live_created_at AS untouched "
                f"FROM {SCHEMA}.agents JOIN (SELECT tenant_id AS live_tenant, "
                "agent_id AS live_agent, version AS live_version, definition AS live_definition, "
                f"created_at AS live_created_at FROM {SCHEMA}.agent_versions "
                "WHERE content_hash IS NULL) live "
                "ON live_tenant = tenant_id AND live_agent = id AND live_version = current_version "
                "WHERE state = 'published'"
            )
        )
    ).all()
    rows = 0
    for row in live:
        found = published_content_hash(row, row.live_definition, untouched=row.untouched)
        if found is None:
            continue
        done = await conn.execute(
            text(
                f"UPDATE {SCHEMA}.agent_versions SET content_hash = :h WHERE tenant_id = :t "
                "AND agent_id = :a AND version = :v AND content_hash IS NULL"
            ),
            {"h": found, "t": row.tenant_id, "a": row.id, "v": row.current_version},
        )
        if done.rowcount != 1:
            raise RuntimeError(f"content hash backfill: {done.rowcount} rows updated, expected 1")
        rows += 1
    await conn.execute(text("SET LOCAL row_security = on"))
    for table in tables:
        await conn.execute(text(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY"))
    logger.info(
        "content hash backfill: %d live versions had none, %d recorded, %d not determined",
        len(live),
        rows,
        len(live) - rows,
    )
    return rows
