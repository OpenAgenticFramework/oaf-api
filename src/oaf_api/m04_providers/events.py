# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M4's outbox reader (A76) and event-job definer (A77) on the event worker's connection
(oaf-api#472).

Here and not in the worker for rule 1: only this module's code names this module's schema. Both
definers are this module's (``0001_providers``, the reader as ``0008_outbox_subject_ids`` left it);
this file only calls them. ``read_outbox`` returns whole finished transactions; ``subject_id`` is
the provider's ``prv_`` id for ``provider.spend_limit.passed`` and NULL otherwise. Never a payload.
Both are the event worker's alone (oaf-api#460).
"""

import uuid

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

_READ_EVENTS = text(
    "SELECT xact, event_id, event_type, subject_id "
    "FROM m04_providers.read_outbox(:after, :n) ORDER BY xact, seq"
)
# A77: one job for this consumer and event; the tenant comes from this module's own event row,
# never from here.
_ENQUEUE_EVENT_JOB = text("SELECT m04_providers.enqueue_event_job(:event, :consumer)")


class ProvidersEventSource:
    """M4's two event-worker definers on a connection the worker already holds."""

    #: The name the worker files this emitter's cursor under.
    name = "m04_providers"

    async def read(
        self, conn: AsyncConnection, after: int, limit: int
    ) -> list[tuple[int, uuid.UUID, str, str | None]]:
        rows = (await conn.execute(_READ_EVENTS, {"after": after, "n": limit})).all()
        return [
            (
                int(r.xact),
                r.event_id,
                str(r.event_type),
                None if r.subject_id is None else str(r.subject_id),
            )
            for r in rows
        ]

    async def enqueue(self, conn: AsyncConnection, event_id: uuid.UUID, consumer: str) -> uuid.UUID:
        job = (
            await conn.execute(_ENQUEUE_EVENT_JOB, {"event": event_id, "consumer": consumer})
        ).scalar_one()
        return uuid.UUID(str(job))
