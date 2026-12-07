# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The OAuth refresh worker (contract M05 section 2, ``refresh_access_token``; ruling R6;
oaf-api#43).

Every 60 seconds, in the API process -- beside M3, whose master key the refresh needs to read a
token set and write the next one:

1. ``oaf.enqueue_due_oauth_refreshes()`` (A82), with **no credential**: one job per OAuth
   connection whose access token expires within 10 minutes and that is not waiting for a person.
2. Until none is due, ``oaf.dequeue_oauth_refresh_job()`` takes one job and mints its credential:
   a ``job`` bound to that job row, which M1 admits for that one connection and its two secrets.
   ``refresh_access_token`` runs under it, then ``oaf.finish_oauth_refresh_job`` marks it done, or
   returns it with a back-off when the provider could not be reached (``cancelled`` after the
   tenth attempt, and that last attempt marks the connection ``needs_attention``,
   ``refresh_failed``, so a provider that stays down still reaches a person).

**On use** (amended 2026-11-20, oaf-runner#5): ``refresh_now`` is what M05's
``request_token_refresh`` drives after it has recorded the asking run on the row. It queues the
connection's job with ``oaf.enqueue_oauth_refresh`` (A19; one live job per connection, so a due
scan beside it queues nothing more) and runs due jobs exactly as a pass does -- each under its own
bound credential -- until that connection's job has run or none is due, at most
``ON_USE_MAX_JOBS`` jobs and ``ON_USE_DEADLINE_SECONDS``. The internal listener runs it: it has the
API login the dequeue requires and the vault the refresh reads through.

**No bearer value leaves this file.** The dequeue returns the job credential's value; it is hashed
at once, the hash goes into the context, and the value is dropped. A failed refresh is logged by
its exception's type alone.
"""

import asyncio
import hashlib
import logging
from collections.abc import Callable, Coroutine
from typing import Any

from oaf_kernel.context import Actor, TenantContext
from oaf_kernel.db import no_tenant_transaction, scoped_transaction
from oaf_kernel.db.scope import current_tenant_context
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid, new_id, to_uuid
from pydantic import SecretStr
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncEngine

from oaf_api.m05_tools.service import PostgresConnections

__all__ = ["INTERVAL_SECONDS", "OAuthRefreshWorker", "scheduled_oauth_refresh"]

logger = logging.getLogger(__name__)

#: The refresh loop's period (M05 *Depends on*: "every 60 s").
INTERVAL_SECONDS = 60.0
#: The job's tenth attempt is its last (``oaf.finish_oauth_refresh_job``).
LAST_ATTEMPT = 10
#: Under the credential's 10 minutes, so the finish still runs under a live credential.
DEADLINE_SECONDS = 9 * 60
#: Codes a later attempt may not meet again: the provider or the platform briefly away.
_TRANSIENT = frozenset({"platform.unavailable", "egress.unreachable", "vault.unavailable"})
# One pass stops after this many jobs even if more keep arriving, so it is bounded.
_MAX_JOBS = 1000
#: An on-use refresh runs at most this many jobs (its own among them) and for at most this long:
#: the broker holds the request that met the 401 while it waits.
ON_USE_MAX_JOBS = 8
ON_USE_DEADLINE_SECONDS = 30.0

_DUE = text("SELECT oaf.enqueue_due_oauth_refreshes()")
_DEQUEUE = text(
    "SELECT job_id, job_tenant_id, connection_id, attempts, credential "
    "FROM oaf.dequeue_oauth_refresh_job()"
)
_FINISH = text("SELECT oaf.finish_oauth_refresh_job(:job, :ok)")
_ENQUEUE = text("SELECT oaf.enqueue_oauth_refresh(:connection)")


class OAuthRefreshWorker:
    """One pass: enqueue what is due, then refresh until no job is left."""

    def __init__(self, engine: AsyncEngine, connections: PostgresConnections) -> None:
        self._engine = engine
        self._connections = connections

    async def enqueue_due(self) -> int:
        async with no_tenant_transaction(self._engine) as conn:
            return int((await conn.execute(_DUE)).scalar_one())

    async def run_once(self) -> bool:
        """Take one due refresh job and run it: ``True``, or ``False`` when none is due."""
        return await self._take_one() is not None

    async def refresh_now(self, connection_id: str) -> None:
        """Queue ``connection_id``'s refresh (A19) and run due jobs until its job has run or none
        is due (module docstring). A connection A19 refuses (not OAuth, no app, tenant not active)
        queues nothing and nothing runs.

        The caller's credential (the broker's run, bound for the listener call) is set aside for
        the duration: A19 and the dequeue carry no credential, and each job runs under its own."""
        unbound = current_tenant_context.set(None)
        try:
            await self._refresh_now(connection_id)
        finally:
            current_tenant_context.reset(unbound)

    async def _refresh_now(self, connection_id: str) -> None:
        try:
            async with no_tenant_transaction(self._engine) as conn:
                await conn.execute(_ENQUEUE, {"connection": to_uuid(connection_id, "conn")})
        except DBAPIError as exc:
            logger.warning("oauth refresh of %s not queued (%s)", connection_id, type(exc).__name__)
            return
        async with asyncio.timeout(ON_USE_DEADLINE_SECONDS):
            for _ in range(ON_USE_MAX_JOBS):
                ran = await self._take_one()
                if ran is None or ran == connection_id:
                    return

    async def _take_one(self) -> str | None:
        """Take one due refresh job and run it: its connection id, or ``None`` when none is due."""
        async with no_tenant_transaction(self._engine) as conn:
            row = (await conn.execute(_DEQUEUE)).one_or_none()
        if row is None:
            return None
        ctx = TenantContext(
            tenant_id=from_uuid(row.job_tenant_id, "ten"),
            # The credential's subject is the job.
            actor=Actor(kind="job", id=from_uuid(row.job_id, "job")),
            credential="job",
            credential_hash=SecretStr(hashlib.sha256(row.credential.encode()).hexdigest()),
            source="system",
            request_id=new_id("req"),
        )
        job, attempts = row.job_id, row.attempts
        connection_id = from_uuid(row.connection_id, "conn")
        del row  # the bearer value: nothing below needs it
        ok = False
        try:
            async with asyncio.timeout(DEADLINE_SECONDS):
                await self._connections.refresh_access_token(ctx, connection_id)
            ok = True
        except Exception as exc:  # noqa: BLE001 -- any failure is a retry, named by type
            logger.warning("oauth refresh job %s failed (%s)", ctx.actor.id, type(exc).__name__)
            # A refusal of the platform's own (a connection no longer OAuth, a scope that names no
            # secret) is final; anything else is retried until its last attempt.
            final = isinstance(exc, ApiError) and exc.code not in _TRANSIENT
            if final or attempts >= LAST_ATTEMPT:
                await self._give_up(ctx, connection_id)
                ok = final  # a final refusal is reported once and not taken again
        try:
            async with scoped_transaction(self._engine, ctx) as conn:
                outcome = (await conn.execute(_FINISH, {"job": job, "ok": ok})).scalar_one()
        except Exception as exc:  # noqa: BLE001 -- the lease runs out and the job is taken again
            logger.warning(
                "oauth refresh job %s could not be finished (%s)", ctx.actor.id, type(exc).__name__
            )
            return connection_id
        if outcome == "cancelled":
            logger.error("oauth refresh job %s cancelled after its last attempt", ctx.actor.id)
        return connection_id

    async def _give_up(self, ctx: TenantContext, connection_id: str) -> None:
        try:
            await self._connections.report_needs_attention(ctx, connection_id, "refresh_failed")
        except Exception as exc:  # noqa: BLE001 -- the job's own outcome is still recorded
            logger.warning("oauth refresh: needs-attention not recorded (%s)", type(exc).__name__)

    async def drain(self) -> int:
        """One pass of the loop: the number of jobs run."""
        try:
            await self.enqueue_due()
        except Exception as exc:  # noqa: BLE001 -- the jobs already queued still run
            logger.warning("oauth refresh: the due scan failed (%s)", type(exc).__name__)
        ran = 0
        while ran < _MAX_JOBS and await self.run_once():
            ran += 1
        return ran


def scheduled_oauth_refresh(
    worker: OAuthRefreshWorker, interval_s: float = INTERVAL_SECONDS
) -> Callable[[asyncio.Event], Coroutine[Any, Any, None]]:
    """The loop, for the API process's lifespan: a pass now, then one every ``interval_s``."""

    async def run(stop: asyncio.Event) -> None:
        while not stop.is_set():
            try:
                await worker.drain()
            except Exception as exc:  # noqa: BLE001 -- the database is away; the next pass retries
                logger.warning("oauth refresh pass failed (%s)", type(exc).__name__)
            try:
                await asyncio.wait_for(stop.wait(), timeout=interval_s)
            except TimeoutError:
                pass

    return run
