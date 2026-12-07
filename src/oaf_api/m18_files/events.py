# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M18's outbox reader (A76) for the module event worker (oaf-api#37).

Here and not in the worker for rule 1: only this module's code names this module's schema. M18's
A77 (``enqueue_event_job``) is not written yet, so this source queues no job: the worker reads it
for ``file.tenant_purge.stalled``, an installation-stream event with no tenant to queue a job in,
which M13 handles on the poll's own connection. ``read_outbox`` returns ids and types of whole
finished transactions, never a payload (``0003_files``).
"""

import uuid

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

_READ_EVENTS = text(
    "SELECT xact, event_id, event_type FROM m18_files.read_outbox(:after, :n) ORDER BY xact, seq"
)


class FilesEventSource:
    """M18's reader on the worker's connection."""

    #: The name the worker files this emitter's cursor under.
    name = "m18_files"

    async def read(
        self, conn: AsyncConnection, after: int, limit: int
    ) -> list[tuple[int, uuid.UUID, str]]:
        rows = (await conn.execute(_READ_EVENTS, {"after": after, "n": limit})).all()
        return [(int(r.xact), r.event_id, str(r.event_type)) for r in rows]

    async def enqueue(self, conn: AsyncConnection, event_id: uuid.UUID, consumer: str) -> uuid.UUID:
        """M18's A77 is not written yet; no subscription queues a job from this emitter."""
        raise RuntimeError("m18_files has no enqueue_event_job yet")
