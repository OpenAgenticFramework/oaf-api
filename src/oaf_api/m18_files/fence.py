# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The one fence between a write's completion and a sweep's delete (review round 1 on oaf-api#398).

A sweep decides from rows that an object or a key is unreferenced and then deletes it; a writer
puts its bytes (and its key) first and commits the row that references them last. Without a fence
a completion can commit its row between the sweep's decision and its delete, leaving a live row
pointing at deleted bytes or a deleted key.

Both sides take the same transaction-scoped advisory lock, keyed on the object's own id -- the file
id for a tenant file (its key and every write of it), the row id for an installation object:

* **the sweep** takes it, checks the rows again, and deletes **while still holding it**;
* **the completion** takes it before it writes the row, and then checks that what the row is about
  to reference still exists (the object, and for a file its key). If the sweep got there first, the
  completion is refused and no row points at anything missing; if the completion got there first,
  the sweep's check sees the row and keeps both.

A lock key collision between two ids only makes them wait for each other.
"""

import uuid

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

__all__ = ["FILE", "INSTALLATION", "hold"]

# The two namespaces of the two-integer advisory lock: M18's module number, then one more.
FILE = 18
INSTALLATION = 1018

_LOCK = text("SELECT pg_advisory_xact_lock(:n, :k)")


async def hold(conn: AsyncConnection, namespace: int, object_id: uuid.UUID) -> None:
    """Wait for, then hold until this transaction ends, the fence on one object id."""
    key = int.from_bytes(object_id.bytes[:4], "big", signed=True)
    await conn.execute(_LOCK, {"n": namespace, "k": key})
