# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``OutboxReader``: an emitter's events after the stored cursor, queued as event jobs.

Rulings R33 and R38: the worker reaches an outbox **only** through the emitting module's reader
definer and queues work only through that module's ``enqueue_event_job``, which takes the job's
tenant from its own event row. ``oaf_worker`` holds no ``SELECT`` on any outbox.

One transaction per poll: the cursor is locked, the events are read, one job is queued per matching
event with its type recorded, and the cursor advances to the last transaction read. A crash before
the commit leaves the cursor where it was and queues nothing; the next poll reads the same events
again. The reader returns **whole finished transactions** (oaf-api#185), so an event committed
after a later-numbered one is deferred to a later poll, never passed.

**A subject id beside the type** (oaf-api#37). A reader may return a fourth column, the id of
the thing its event is about (M9: the failed run's workflow; M11: the stopped watcher), and the
worker records it with the job. It is an id and never a payload.

**A subscription added to a running installation** (oaf-api#472: M3's, M4's and M5's alert
sources) starts its cursor at the emitter's head the first time it is polled, so events written
before the worker subscribed raise nothing.

**Which column is the subject, and events with none** (oaf-api#51). A subscription may say how
to take the subject from a row (M6's run-end consumer takes M9's run id, oaf-orchestrator#88, and
only for an agent's run) and that an event with no subject queues no job at all, because its job
would have nothing to do.

**Installation-stream events** have no tenant to queue a job in, so a subscription names an
inline handler for them, run here on the poll's connection: what it writes commits with the
cursor that passes the event, so a crash re-reads and re-writes nothing twice.
"""

import uuid
from collections.abc import Awaitable, Callable, Mapping, Sequence
from typing import Any, Protocol

from oaf_kernel.db import no_tenant_transaction
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from oaf_api.m13_observability.consumers import EventCursors


class EventSource(Protocol):
    """An emitting module's reader and enqueue definers, on the worker's connection."""

    name: str

    async def read(
        self, conn: AsyncConnection, after: int, limit: int
    ) -> Sequence[tuple[Any, ...]]:
        """``(xact, event_id, event_type)`` or ``(xact, event_id, event_type, subject_id)``."""
        ...

    async def enqueue(
        self, conn: AsyncConnection, event_id: uuid.UUID, consumer: str
    ) -> uuid.UUID: ...


#: An installation-stream event's handler: the poll's connection and the event id.
InlineHandler = Callable[[AsyncConnection, uuid.UUID], Awaitable[object]]
#: A reader's row to the subject id recorded with its job (by default its fourth column).
SubjectOf = Callable[[Sequence[Any]], str | None]


def default_subject(row: Sequence[Any]) -> str | None:
    return row[3] if len(row) > 3 else None


class OutboxReader:
    def __init__(
        self,
        engine: AsyncEngine,
        sources: Mapping[str, EventSource],
        cursors: EventCursors,
        *,
        limit: int = 500,
    ) -> None:
        self._engine = engine
        self._sources = dict(sources)
        self._cursors = cursors
        self._limit = limit

    async def poll(
        self,
        emitter: str,
        consumer: str,
        types: frozenset[str],
        inline: Mapping[str, InlineHandler] | None = None,
        *,
        from_head: bool = False,
        subject_of: SubjectOf = default_subject,
        needs_subject: bool = False,
    ) -> int:
        """Read after the stored cursor and queue a job per event of ``types``; the rows read.

        The count is of rows read, not jobs queued, so a caller looping until it is ``0`` has
        drained the emitter and not merely the matching part of one batch. ``from_head`` starts a
        cursor that does not exist yet at the head rather than at ``0`` (``EventCursors.lock``).
        ``subject_of`` takes the subject from a row; with ``needs_subject`` an event it gives none
        for queues no job.
        """
        source = self._sources[emitter]
        async with no_tenant_transaction(self._engine) as conn:
            cursor = await self._cursors.lock(conn, consumer, emitter, from_head=from_head)
            rows = await source.read(conn, cursor, self._limit)
            for row in rows:
                event_id, event_type = row[1], row[2]
                subject = subject_of(row)
                if inline and event_type in inline:
                    await inline[event_type](conn, event_id)
                elif event_type in types and (subject is not None or not needs_subject):
                    job = await source.enqueue(conn, event_id, consumer)
                    await self._cursors.record_job(conn, job, emitter, event_type, subject)
            if rows:
                await self._cursors.advance(conn, consumer, emitter, int(rows[-1][0]))
        return len(rows)
