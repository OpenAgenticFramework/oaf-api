# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M11's outbox reader (A76) and event-job definer (A77) on the worker's connection
(oaf-triggers#16).

Both definers are oaf-triggers' (``0004_watcher_alert_reader``); this file only calls them, and
lives in a directory named for M11 for rule 1: only this module's code names this module's schema.
``read_outbox`` returns whole finished transactions; ``subject_id`` is the stopped watcher's
``trg_`` id for ``trigger.watcher.stopped`` (oaf-api#423 ruling 1) and NULL otherwise. Never a
payload. Both refuse every login but ``oaf_worker``.
"""

import uuid

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

_READ_EVENTS = text(
    "SELECT xact, event_id, event_type, subject_id "
    "FROM m11_triggers.read_outbox(:after, :n) ORDER BY xact, seq"
)
# A77: one job for this consumer and event; the tenant comes from M11's event row, never from here.
_ENQUEUE_EVENT_JOB = text("SELECT m11_triggers.enqueue_event_job(:event, :consumer)")


class TriggersEventSource:
    """M11's two event-worker definers on a connection the worker already holds."""

    #: The name the worker files this emitter's cursor under.
    name = "m11_triggers"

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
