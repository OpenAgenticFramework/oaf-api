# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M2's outbox reader (A76), for a consumer that invalidates on a tenant lifecycle event.

**It lives here rather than in the consumer because of rule 1: a module's SQL names only its own
schema and allowlisted ``oaf`` definers.** M1's admission cache is what a `tenancy.tenant.*` event
has to reach (oaf-api#145), and that module may not name this one's schema -- in SQL, or by
importing this file. So the consumer holds the cache and declares the shape it
needs -- its own ``TenancyEvents`` protocol -- this holds the read, and the process wires the two
together. The same seam as ``TenancyReads``, for events rather than reads.

``read_outbox`` returns no tenant on purpose -- "No payload leaves here" -- and A78, which maps an
event to its tenant, is granted to ``oaf_maint`` alone. So a consumer of this cannot be told *which*
tenant changed, and the invalidation it drives is a whole-cache one. That is the intended design
(oaf-api#20): these events are rare, and a per-tenant answer would cost a read across tenants.
"""

import uuid
from collections.abc import Callable

from oaf_kernel.context import TenantContext
from oaf_kernel.db import no_tenant_transaction, scoped_transaction
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

# A76: this module's events after a transaction cursor, whole finished transactions only. Only the
# type and the cursor; no payload.
_READ_OUTBOX = text("SELECT xact, event_type FROM m02_tenancy.read_outbox(:after, :n)")

#: Types that change whether a credential may be admitted at all.
TENANT_LIFECYCLE_PREFIX = "tenancy.tenant."


class TenancyOutbox:
    """One cursor over M2's outbox, per process.

    The cursor is per instance and ``read_outbox`` is ``STABLE``, so several processes reading do
    not consume each other's events.

    **An event committed out of order is not skipped (oaf-api#185).** ``seq`` is allocation
    order, not commit order, so this cursor used to pass a row committed after a later-numbered
    one. ``read_outbox`` now returns only rows whose transaction has finished, ordered by that
    transaction, and the cursor is the last row's ``xact``: a row whose transaction might still
    commit is deferred to a later poll, and a rolled-back one never exists, so nothing stalls.
    **Known limit:** a long-open writing transaction anywhere in the cluster delays delivery until
    it ends; nothing alarms on it, and the admission expiry bounds what it costs.
    """

    def __init__(self, engine: AsyncEngine) -> None:
        self._engine = engine
        self._cursor = 0

    async def poll(self, on_tenant_event: Callable[[], None], limit: int = 500) -> int:
        """Read forward from this instance's cursor; returns the rows read, not the rows acted on.

        ``on_tenant_event`` is called at most once per batch, **before** the cursor advances: if it
        raised after the cursor had moved, the batch would be skipped for the life of the process
        rather than retried on the next poll.
        """
        async with no_tenant_transaction(self._engine) as conn:
            rows = (await conn.execute(_READ_OUTBOX, {"after": self._cursor, "n": limit})).all()
        if rows:
            if any(r.event_type.startswith(TENANT_LIFECYCLE_PREFIX) for r in rows):
                on_tenant_event()
            self._cursor = rows[-1].xact
        return len(rows)


# A76 again, for the module event worker: the event id beside the type, so it can queue a job for
# one event. Still no payload.
_READ_EVENTS = text(
    "SELECT xact, event_id, event_type FROM m02_tenancy.read_outbox(:after, :n) ORDER BY xact, seq"
)
# A77: one job for this consumer and event; the tenant comes from the event row here, never from
# the caller.
_ENQUEUE_EVENT_JOB = text("SELECT m02_tenancy.enqueue_event_job(:event, :consumer)")


class TenancyEventSource:
    """This module's two event-worker definers on a connection the worker already holds.

    The module event worker (oaf-api#14) reads each emitter forward from a stored cursor and queues
    one job per matching event, in **one** transaction with the cursor's advance. So, unlike
    ``TenancyOutbox``, this opens no transaction: it takes the worker's connection. It is here and
    not in the worker for the reason ``TenancyOutbox`` is (rule 1): only this module's code names
    this module's schema.
    """

    #: The name the worker files this emitter's cursor under.
    name = "m02_tenancy"

    async def read(
        self, conn: AsyncConnection, after: int, limit: int
    ) -> list[tuple[int, uuid.UUID, str]]:
        """``(xact, event_id, event_type)`` of whole finished transactions after ``after``."""
        rows = (await conn.execute(_READ_EVENTS, {"after": after, "n": limit})).all()
        return [(int(r.xact), r.event_id, str(r.event_type)) for r in rows]

    async def enqueue(self, conn: AsyncConnection, event_id: uuid.UUID, consumer: str) -> uuid.UUID:
        """The job for ``consumer`` and this event: queued now, or the one already queued."""
        job = await conn.execute(_ENQUEUE_EVENT_JOB, {"event": event_id, "consumer": consumer})
        return uuid.UUID(str(job.scalar_one()))


# The buyer one tenancy.buyer.restored event in the caller's own outbox names, if it is still the
# caller's child (m02_tenancy/0021_restored_buyer). Job credentials only.
_RESTORED_BUYER = text("SELECT buyer_id, buyer_name FROM m02_tenancy.restored_buyer(:event)")


class RestoredBuyers:
    """The buyer a ``tenancy.buyer.restored`` event is about, for the publisher's event job.

    The worker reads no payload (R33, R38), so the consumer that mails the publisher cannot say
    which buyer came back. This asks M2's own definer under the job's credential, in a transaction
    scoped to it: the definer answers only for an event in that credential's tenant, and only while
    the buyer is still that tenant's child. Here and not in the consumer for rule 1.
    """

    def __init__(self, engine: AsyncEngine) -> None:
        self._engine = engine

    async def restored_buyer(
        self, ctx: TenantContext, event_id: uuid.UUID
    ) -> tuple[uuid.UUID, str] | None:
        """``(buyer id, buyer name)``, or ``None`` when the event names no buyer of the caller."""
        async with scoped_transaction(self._engine, ctx) as conn:
            row = (await conn.execute(_RESTORED_BUYER, {"event": event_id})).one_or_none()
        return None if row is None else (row.buyer_id, str(row.buyer_name))
