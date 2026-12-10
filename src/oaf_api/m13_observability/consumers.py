# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M13's event consumers and the event worker's state (oaf-api#14, phase 1 Task 19b).

**The consumer.** ``tenancy.buyer.restored`` (contract M13 section 4, ruling R39): a buyer's owner
undid the publisher's deletion, so M13 emails the **publisher's** owners and admins the
``buyer_restored`` template, each in the member's own language. The event is written in the
publisher's tenant, so the event job -- and the ``job`` credential the worker runs it under -- is
the publisher's, and ``list_members_with_role`` under it answers the publisher's members and no
one else's. Both calls are ``job_ok`` and are internal calls from ``oaf-worker`` (contracts README,
M13's row).

**What the mail says.** The template speaks to the publisher and names the buyer: its display name
and its id, read for the job's own event through M2's ``restored_buyer`` (an M2 definer reached
through M2's code, rule 1). It carries no link: the console has no page for one buyer yet. The
consumer passes exactly the template's placeholders, ``buyer_name`` and ``buyer_id``, and nothing
else. A name is the buyer's own free text, so line breaks and other control characters in it are
flattened to spaces before it goes into a plain-text body, and it is never put in the subject.

**Phase 2's consumers** (oaf-api#37, contract M13 section 4). ``run.run.failed`` from M9 raises
``workflow_failed`` on the workflow, and only for a run of a workflow; ``trigger.watcher.stopped``
from M11 raises ``watcher_stopped`` on the watcher. Each is an event job in the emitter's tenant,
so ``raise_alert`` runs under that tenant's ``job`` credential. The subject id is the one fact the
handler needs from its event and the worker reads no payload (R33, R38), so the emitter's reader
returns it beside the type (as M3's ``read_outbox`` returns ``secret_id``) and the worker records
it on the job (``event_jobs.subject_id``) in the transaction that queues it. A run that was not a
workflow's carries no subject and raises nothing. ``file.tenant_purge.stalled`` from M18 is on the
installation stream, where there is no tenant to queue a job in: it is handled where it is read,
in the poll's own transaction, by one installation audit entry (``record_installation_audit(None,
...)``, source ``system``), and no alert -- platform health reads the stalled count live from M18.
Every consumer is idempotent: a retried job counts its event once and resends nothing, and the
installation entry commits with the cursor that passes its event.

**Phase 3's consumers** (oaf-api#54, contract M13 section 4). M5's
``tools.connection.needs_attention`` and M3's ``vault.secret.mint_failed`` both raise
``connection_needs_attention`` on the connection; one failure can write both, and both name the
same ``conn_`` subject, so ``raise_alert``'s per-subject window sends one alert. M4's
``provider.spend_limit.passed`` raises ``soft_spend_limit_passed`` on the provider whose recorded
call took the total past the limit. Each subject comes the way phase 2's do: from the emitter's
reader, beside the type, recorded on the job -- never from a payload. M2's
``tenancy.tenant.created`` gives the new workspace its default rules
(``alerts.DefaultAlertRules``), under the new tenant's ``job`` credential.

**The state.** ``EventCursors`` is the worker's cursor per (consumer, emitter) and the event type of
each job it queued, in this module's two installation tables (``0002_event_cursors``). It takes
the caller's connection: the cursor advance, the jobs it queues and their types are one
transaction, which is the whole of what makes a crash between them harmless.
"""

import hashlib
import logging
import uuid
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Literal, Protocol

from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import Actor, TenantContext
from oaf_kernel.contracts.m01_identity import MemberContact
from oaf_kernel.contracts.m13_observability import AlertCondition, SendResult, TenantedEmailTemplate
from oaf_kernel.db import scoped_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid, to_uuid
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from oaf_api.m13_observability.alerts import DefaultAlertRules, PostgresAlerts
from oaf_api.m13_observability.audit import record_maintenance_entry

__all__ = [
    "BUYER_RESTORED",
    "CONNECTION_NEEDS_ATTENTION",
    "MINT_FAILED",
    "SPEND_LIMIT_PASSED",
    "TENANT_CREATED",
    "DefaultRulesConsumer",
    "BUYER_RESTORED_PARAMS",
    "PURGE_STALLED",
    "RUN_FAILED",
    "WATCHER_STOPPED",
    "AlertConsumer",
    "BuyerRestoredMail",
    "EventCursors",
    "PurgeStalledRecorder",
    "email_idempotency_key",
]

logger = logging.getLogger(__name__)

#: The one event M13 consumes in phase 1 (architecture section 1: phase 1 subscribes to M2 only).
BUYER_RESTORED = "tenancy.buyer.restored"
#: M2's support request, mailed to the buyer's owners and admins (contract M02 section 4).
SUPPORT_GRANT_REQUESTED = "tenancy.support_grant.requested"
#: Phase 2's three (contract M13 section 4).
RUN_FAILED = "run.run.failed"
WATCHER_STOPPED = "trigger.watcher.stopped"
PURGE_STALLED = "file.tenant_purge.stalled"
#: Phase 3's four (contract M13 section 4; the phase 3 plan, Task 10).
CONNECTION_NEEDS_ATTENTION = "tools.connection.needs_attention"
MINT_FAILED = "vault.secret.mint_failed"
SPEND_LIMIT_PASSED = "provider.spend_limit.passed"
TENANT_CREATED = "tenancy.tenant.created"
#: The placeholders of the ``buyer_restored`` template, in every language, and the only parameters
#: the consumer passes.
BUYER_RESTORED_PARAMS = frozenset({"buyer_name", "buyer_id"})

# Created on first use, then locked: two workers polling one emitter take turns rather than both
# reading from the same cursor and queueing the same events twice (harmless, A92 deduplicates, but
# wasted) or racing the advance.
_ENSURE_CURSOR = text(
    "INSERT INTO m13_observability.event_cursors (consumer, emitter) VALUES (:consumer, :emitter) "
    "ON CONFLICT DO NOTHING"
)
# A subscription added to a running installation starts at the head instead (oaf-api#472): one
# below the oldest transaction still in progress. Every event committed before this statement is
# behind it, so none of the emitter's history raises an alert; every event of a transaction still
# open, or not begun, is ahead of it, and a commit-safe reader returns it once it has finished. It
# reads no outbox: the snapshot alone says where the head is.
_ENSURE_CURSOR_AT_HEAD = text(
    "INSERT INTO m13_observability.event_cursors (consumer, emitter, cursor) "
    "VALUES (:consumer, :emitter, "
    "GREATEST(pg_snapshot_xmin(pg_current_snapshot())::text::bigint - 1, 0)) "
    "ON CONFLICT DO NOTHING"
)
_LOCK_CURSOR = text(
    "SELECT cursor FROM m13_observability.event_cursors "
    "WHERE consumer = :consumer AND emitter = :emitter FOR UPDATE"
)
_ADVANCE_CURSOR = text(
    "UPDATE m13_observability.event_cursors SET cursor = :cursor "
    "WHERE consumer = :consumer AND emitter = :emitter AND cursor < :cursor"
)
_RECORD_JOB = text(
    "INSERT INTO m13_observability.event_jobs (job_id, emitter, event_type, subject_id) "
    "VALUES (:job, :emitter, :type, :subject) ON CONFLICT DO NOTHING"
)
_JOB_TYPE = text("SELECT emitter, event_type FROM m13_observability.event_jobs WHERE job_id = :job")
_JOB_SUBJECT = text("SELECT subject_id FROM m13_observability.event_jobs WHERE job_id = :job")


class EventCursors:
    """The worker's cursors and job types, on the caller's connection."""

    async def lock(
        self, conn: AsyncConnection, consumer: str, emitter: str, *, from_head: bool = False
    ) -> int:
        """The stored cursor, locked for this transaction. The first time it is ``0``, or with
        ``from_head`` the head of the emitter's transactions, so its past events are never read.
        A cursor that exists is never moved by either."""
        await conn.execute(
            _ENSURE_CURSOR_AT_HEAD if from_head else _ENSURE_CURSOR,
            {"consumer": consumer, "emitter": emitter},
        )
        cursor = (
            await conn.execute(_LOCK_CURSOR, {"consumer": consumer, "emitter": emitter})
        ).scalar_one()
        return int(cursor)

    async def advance(
        self, conn: AsyncConnection, consumer: str, emitter: str, cursor: int
    ) -> None:
        """Move the cursor forward to ``cursor``; never back."""
        await conn.execute(
            _ADVANCE_CURSOR, {"consumer": consumer, "emitter": emitter, "cursor": cursor}
        )

    async def record_job(
        self,
        conn: AsyncConnection,
        job: uuid.UUID,
        emitter: str,
        event_type: str,
        subject_id: str | None = None,
    ) -> None:
        await conn.execute(
            _RECORD_JOB,
            {"job": job, "emitter": emitter, "type": event_type, "subject": subject_id},
        )

    async def job_subject(self, conn: AsyncConnection, job: uuid.UUID) -> str | None:
        """The subject id the emitter's reader gave for this job's event, or ``None``."""
        row = (await conn.execute(_JOB_SUBJECT, {"job": job})).one_or_none()
        return None if row is None or row.subject_id is None else str(row.subject_id)

    async def job_type(self, conn: AsyncConnection, job: uuid.UUID) -> tuple[str, str] | None:
        """``(emitter, event type)`` of a job this worker queued, or ``None``."""
        row = (await conn.execute(_JOB_TYPE, {"job": job})).one_or_none()
        return None if row is None else (str(row.emitter), str(row.event_type))


class Members(Protocol):
    """M1's ``list_members_with_role``, as the worker reaches it (an internal call)."""

    async def list_members_with_role(
        self, ctx: TenantContext, roles: list[Literal["owner", "admin"]]
    ) -> Sequence[MemberContact]: ...


class SendsEmail(Protocol):
    """M13's ``send_email``, as the worker reaches it (an internal call)."""

    async def send_email(
        self,
        ctx: TenantContext,
        template: TenantedEmailTemplate,
        to: str,
        language: Literal["en", "es"],
        params: dict[str, str],
    ) -> SendResult: ...


class RestoredBuyers(Protocol):
    """M2's read of the buyer one ``tenancy.buyer.restored`` event names, under the job
    credential. M2's own code holds the query; the worker wires it in (rule 1)."""

    async def restored_buyer(
        self, ctx: TenantContext, event_id: uuid.UUID
    ) -> tuple[uuid.UUID, str] | None: ...


def _plain(name: str) -> str:
    """The name on one line: every control character a space, runs of whitespace one space."""
    spaced = "".join(" " if ch.isspace() or not ch.isprintable() else ch for ch in name)
    return " ".join(spaced.split())


class BuyerRestoredMail:
    """The consumer of ``tenancy.buyer.restored``: one ``buyer_restored`` email to each of the
    publisher's owners and admins, in the member's language, naming the buyer.

    ``send_email`` answering ``not_configured`` is not a failure: there is no delivery to retry
    into, and the restore stands either way. Any other error propagates, so the job is retried.

    An event that names no buyer of the publisher's -- the buyer purged or moved since -- sends
    nothing and is not retried: the answer is the definer's, read under a live credential, and a
    retry would read the same. A failure to read raises, and is retried like any other.
    """

    def __init__(self, members: Members, email: SendsEmail, buyers: RestoredBuyers) -> None:
        self._members = members
        self._email = email
        self._buyers = buyers

    async def deliver(self, ctx: TenantContext, event_id: uuid.UUID) -> list[SendResult]:
        if ctx.credential != "job":
            raise ApiError("auth.credential_kind_not_accepted", status=403)
        buyer = await self._buyers.restored_buyer(ctx, event_id)
        if buyer is None:
            logger.warning("event job %s: the restored event names no buyer", ctx.actor.id)
            return []
        buyer_id, name = buyer
        params = {"buyer_name": _plain(name), "buyer_id": from_uuid(buyer_id, "ten")}
        contacts = await self._members.list_members_with_role(ctx, ["owner", "admin"])
        results = []
        # One message per address: a member listed twice still gets one email.
        for address in sorted({c.email for c in contacts}):
            contact = next(c for c in contacts if c.email == address)
            language: Literal["en", "es"] = "es" if contact.language == "es" else "en"
            results.append(
                await self._email.send_email(ctx, "buyer_restored", address, language, params)
            )
        return results


def email_idempotency_key(ctx: TenantContext, template: str, to: str) -> str:
    """The key of one message of one job: the same on every attempt of that job.

    The job credential's actor is the job (its subject, ``oaf/0020``), so a retry after a partial
    send replays the messages already queued instead of queueing them twice. The address is hashed:
    a key is visible ASCII, and it is stored by the listener.
    """
    digest = hashlib.sha256(f"{template}\0{to}".encode()).hexdigest()[:32]
    return f"{ctx.actor.id}:{template}:{digest}"


class AlertConsumer:
    """The consumers that raise an alert: one handler per (condition, subject kind).

    ``engine`` is the worker's own login, used here for nothing but this module's ``event_jobs`` row
    of the job being run; the alert itself is raised under the job's credential.
    """

    def __init__(self, engine: AsyncEngine, cursors: EventCursors, alerts: PostgresAlerts) -> None:
        self._engine = engine
        self._cursors = cursors
        self._alerts = alerts

    def handler(self, condition: AlertCondition, subject_kind: str) -> "_AlertHandler":
        return _AlertHandler(self, condition, subject_kind)

    async def raise_for(
        self,
        ctx: TenantContext,
        event_id: uuid.UUID,
        condition: AlertCondition,
        subject_kind: str,
    ) -> bool:
        """Raise ``condition`` on the job's subject; ``False`` when the event names none (a run
        that was not a workflow's), which is done, not failed."""
        if ctx.credential != "job":
            raise ApiError("auth.credential_kind_not_accepted", status=403)
        # Under the job's own scope: the handler runs with its credential bound, and
        # ``event_jobs`` is an installation table the worker's login reads whatever the scope.
        async with scoped_transaction(self._engine, ctx) as conn:
            subject = await self._cursors.job_subject(conn, to_uuid(ctx.actor.id, "job"))
        if subject is None:
            return False
        await self._alerts.raise_alert(ctx, condition, subject_kind, subject, {}, event_id=event_id)
        return True


class _AlertHandler:
    def __init__(self, consumer: AlertConsumer, condition: AlertCondition, kind: str) -> None:
        self._consumer = consumer
        self._condition: AlertCondition = condition
        self._kind = kind

    async def __call__(self, ctx: TenantContext, event_id: uuid.UUID) -> bool:
        return await self._consumer.raise_for(ctx, event_id, self._condition, self._kind)


class DefaultRulesConsumer:
    """``tenancy.tenant.created``: the new workspace's default alert rules, under its own ``job``
    credential. Idempotent: a retried job creates nothing it created before."""

    def __init__(self, rules: DefaultAlertRules) -> None:
        self._rules = rules

    async def __call__(self, ctx: TenantContext, event_id: uuid.UUID) -> None:
        del event_id  # the tenant is the credential's; the event says nothing else needed here
        await self._rules.ensure(ctx)


class PurgeStalledRecorder:
    """``file.tenant_purge.stalled``: one installation audit entry per event, on the poll's own
    connection, so the entry commits with the cursor that passes the event and never twice.

    The entry carries the event's id and nothing else from it: no tenant (the event has none), no
    count and no failure text (the worker reads no payload). The operator's warning is platform
    health's, read live from M18's stalled count.
    """

    async def __call__(self, conn: AsyncConnection, event_id: uuid.UUID) -> None:
        event = from_uuid(event_id, "evt")
        await record_maintenance_entry(
            conn,
            AuditEntry(
                scope="installation",
                tenant_id=None,
                actor=Actor(kind="system", id="oaf-worker"),
                source="system",
                action=PURGE_STALLED,
                target_kind="file_event",
                target_id=event,
                before=None,
                after=None,
                at=datetime.now(UTC),
                request_id=event,
            ),
        )
