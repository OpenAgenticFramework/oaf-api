# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M8's part of ``oaf-frozen-generation-backfill`` (contract M06 *Amendments (2026-12-09,
OpenAgenticFramework#34)* point 2): the current generation on every frozen row of this module's
that has none. M05's command calls it in its own transaction, under the exclusive release lock,
as the migrate login, and passes the generation it read there.
"""

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

#: This module's tables holding a frozen object's generation.
TABLES = ("m08_workflows.workflow_versions", "m08_workflows.workflow_test_snapshots")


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
