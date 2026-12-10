# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Which release generations M06 still uses (contract M06 *Amendments (2026-12-10,
OpenAgenticFramework#35)* point 3), for M05's collection.

Installation-wide and answering only generation digests, never tenant data. A version row that
exists can start, so every row counts, a deleted agent's included; so does every test snapshot.
"""

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

__all__ = ["agent_generations_in_use", "generations_in_use"]

SCHEMA = "m06_agents"


async def agent_generations_in_use(conn: AsyncConnection) -> tuple[set[str], set[str]]:
    """The generations named by ``agent_versions`` rows, and those named by
    ``agent_test_snapshots`` rows, read in ``conn``'s transaction (a login that sees every
    tenant's rows: M17's maintenance login)."""
    versions = (
        await conn.execute(
            text(
                f"SELECT DISTINCT release_generation FROM {SCHEMA}.agent_versions "
                "WHERE release_generation IS NOT NULL"
            )
        )
    ).scalars()
    snapshots = (
        await conn.execute(
            text(
                f"SELECT DISTINCT release_generation FROM {SCHEMA}.agent_test_snapshots "
                "WHERE release_generation IS NOT NULL"
            )
        )
    ).scalars()
    return set(versions), set(snapshots)


async def generations_in_use(conn: AsyncConnection) -> set[str]:
    """Every release_generation named by an agent_versions or agent_test_snapshots row."""
    versions, snapshots = await agent_generations_in_use(conn)
    return versions | snapshots
