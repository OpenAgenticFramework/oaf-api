# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M3's sign-up key worker (contract M03 *Sign-up's key*; rulings R23, T11-T17).

``oaf-auth`` commits a sign-up — the tenant, its owner membership, its ``create`` lifecycle row by
``signup`` in key state ``pending_key`` — and in the same transaction enqueues a
``create_tenant_key`` job through ``oaf.enqueue_signup_key_job``. It holds no master key and no
database grant on any M3 function, so the key itself is created here, in ``oaf-api``, afterwards.

Both paths to the key run under M3's own service login ``oaf_vault_service`` (T15), whose only
privileges are ``EXECUTE`` on the two definers below: it holds no grant on any table, so neither the
lifecycle row nor the active master key id can reach it except as a definer's answer.

* **Durably**, through :class:`KeyWorker`: ``dequeue_tenant_key_job`` leases one job and answers the
  lifecycle row with the tenant **it read from that row**, then ``create_tenant_key_for_signup``
  stores the key. The worker retries with back-off until the key exists. A crash here, or of
  ``oaf-auth`` after its commit, delays the key; it never loses it.
* **As a fast path**, by :meth:`SignupKeys.create_tenant_key_for_signup` alone, called by
  ``oaf-auth`` over the internal listener right after the sign-up commits.

The two race freely. A107 locks the lifecycle row ``FOR UPDATE`` before anything else, so the loser
re-reads the row the winner has just marked ``key_created`` and is answered ``already_created`` —
never an error and never a raw unique-key violation (T16).

**The first workspace takes the same path** (oaf-api#242, coordinator ruling on oaf-api#277).
``createFirstAdmin`` makes the master key and the first installation key under the setup link
**before** it writes the admin (ruling of 2026-11-05 on oaf-api#242), but it does not key the first
workspace in the admin's transaction: M2 writes that workspace's ``create`` row by ``setup`` in
state ``pending_key`` and enqueues the same job, and the route runs one key-worker pass right after
the admin commits (``app.run_key_jobs``). Step 3 then answers the key that already exists. A107
answers which of the two the row is (``created_by``), and the entry is filed where contract M03
section 2 (*Where another tenant's key change is audited*, oaf-api#212) puts a first admin's key:
the **installation** stream, target the new tenant, exactly as
``PostgresVault.create_tenant_key_for`` filed it when the key was made in-transaction. A sign-up
key's entry keeps the shape it had.

``vault.tenant_deleted`` is terminal (T17): the worker stops retrying that job and leaves it, and a
dequeue marks it ``cancelled``. A job already queued is cancelled by the very next dequeue; one this
worker had already leased when the tenant was deleted keeps its lease, so it is cancelled by the
first dequeue after that lease lapses — a delay, never a retry and never a lost job.

Not here: the schedule that calls :meth:`KeyWorker.run_once` (oaf-api#24, audit A8) and the internal
listener route ``oaf-auth`` calls.
"""

import asyncio
import logging
import uuid
from collections.abc import Awaitable, Callable
from datetime import datetime
from typing import Literal

from oaf_kernel.audit import AuditEntry
from oaf_kernel.db.scope import maintenance_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid
from oaf_kernel.time import utcnow
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from oaf_api.m03_vault import crypto
from oaf_api.m03_vault.errors import key_file_detail, raised_code, vault_error
from oaf_api.m03_vault.master import MasterKeyStore
from oaf_api.m03_vault.vault import AuditSink, who_acts

logger = logging.getLogger(__name__)

Outcome = Literal["created", "already_created"]

# A107, called twice in one transaction: with a NULL key it validates the row, holds its FOR UPDATE
# lock and answers the tenant and the active master key id; with the key it stores it.
_CREATE_SQL = text(
    "SELECT outcome, target_tenant, active_master_key, created_by "
    "FROM m03_vault.create_signup_tenant_key(:row, :wrapped, :master_key)"
)
_DEQUEUE_SQL = text("SELECT lifecycle_id, tenant_id FROM m03_vault.dequeue_tenant_key_job()")

# The key a signed-up tenant gets is version 1, by construction: A107 refuses a tenant that already
# has any key version.
FIRST_VERSION = 1
# Back-off between attempts of one run (seconds). A job that outlasts these is left for the next
# run; its lease lapses and it is retaken (T13: a delay, never a loss).
BACKOFF_S: tuple[float, ...] = (0.5, 2.0, 5.0)
# vault.tenant_deleted is terminal (T17); the rest are worth another attempt. vault.unavailable is a
# missing master key and vault.rotation_in_progress an activation between the probe and the store.
TERMINAL = frozenset({"vault.tenant_deleted", "vault.lifecycle_row_invalid"})


class SignupKeys:
    """``create_tenant_key_for_signup`` under ``oaf_vault_service`` (A107)."""

    def __init__(
        self,
        *,
        service: AsyncEngine,
        master: MasterKeyStore,
        audit: AuditSink,
        clock: Callable[[], datetime] = utcnow,
    ) -> None:
        self._service = service
        self._master = master
        self._audit = audit
        self._clock = clock

    async def create_tenant_key_for_signup(self, lifecycle_id: str) -> Outcome:
        """Rulings R23, T11, T12, T13: the signed-up tenant's first key, keyed on its ``create``
        lifecycle row by ``signup`` and never on a tenant id.

        One transaction, so the row lock A107 takes on the first call and the ``vault_state`` ``FOR
        SHARE`` lock it takes with it are both still held when the key is stored: a concurrent
        caller is ordered behind this one, and an activation cannot slip between the key id this
        wrapped under and the id it is stored with.
        """
        row = _lifecycle_uuid(lifecycle_id)
        async with maintenance_transaction(self._service) as conn:
            outcome, target, active, creator = await self._call(conn, row, None, None)
            if outcome == "already_created":
                return "already_created"
            # The row names the tenant; the key is wrapped for it and for nothing else, so a key
            # built from any other tenant id would be stored here and never open (T17).
            wrapped = self._wrap_new(target, active)
            outcome, _, _, _ = await self._call(conn, row, wrapped, active)
        if outcome == "created":
            await self._record(target, creator)
            return "created"
        return "already_created"

    async def _call(
        self, conn: AsyncConnection, row: uuid.UUID, wrapped: bytes | None, master_key: str | None
    ) -> tuple[str | None, uuid.UUID, str, str]:
        try:
            answer = (
                await conn.execute(
                    _CREATE_SQL, {"row": row, "wrapped": wrapped, "master_key": master_key}
                )
            ).one()
        except DBAPIError as exc:
            code = raised_code(exc)
            if code is None:
                raise
            raise vault_error(code) from None
        return answer.outcome, answer.target_tenant, answer.active_master_key, answer.created_by

    def _wrap_new(self, tenant: uuid.UUID, master_key_id: str) -> bytes:
        try:
            return self._master.wrap(
                master_key_id,
                crypto.new_data_key(),
                crypto.tenant_key_aad(str(tenant), FIRST_VERSION),
            )
        except crypto.Unopenable as exc:
            # ``from None`` stays: a vault internal is not a caller's business. The key file is,
            # when an unreadable or absent key file is why the wrap failed (oaf-api#237).
            raise vault_error("vault.unavailable", **key_file_detail(exc)) from None

    async def _record(self, tenant: uuid.UUID, creator: str) -> None:
        """No credential is in scope here, only the service login, so the actor is this system.

        **The stream follows the row's creator, as A107 answered it.** A first workspace's key
        (``setup``) goes to the installation stream, ``target_kind = 'tenant'`` and ``target_id``
        the new tenant -- contract M03 section 2 (oaf-api#212), and the shape
        ``PostgresVault.create_tenant_key_for`` gave it when the key was made in-transaction.
        Which stream a **sign-up** key's entry belongs in is not ruled yet (the same section), so
        that one keeps the shape it had.
        """
        actor, source, request_id = who_acts(None)
        if creator == "setup":
            entry = AuditEntry(
                scope="installation",
                tenant_id=None,
                actor=actor,
                source=source,
                action="vault.tenant_key.created",
                target_kind="tenant",
                target_id=from_uuid(tenant, "ten"),
                before=None,
                after={"key_version": FIRST_VERSION},
                at=self._clock(),
                request_id=request_id,
            )
        else:
            entry = AuditEntry(
                scope="tenant",
                tenant_id=from_uuid(tenant, "ten"),
                actor=actor,
                source=source,
                action="vault.tenant_key.created",
                target_kind="tenant_key",
                target_id=str(FIRST_VERSION),
                before=None,
                after=None,
                at=self._clock(),
                request_id=request_id,
            )
        await self._audit(entry)


class KeyWorker:
    """The durable path: ``create_tenant_key`` jobs, through A108 and nothing else.

    It never calls ``oaf.dequeue_job()``, which ``oaf_vault_service`` is not granted, and it mints
    no credential: the tenant arrives as a definer's answer, read from the lifecycle row.
    """

    def __init__(
        self,
        *,
        keys: SignupKeys,
        service: AsyncEngine,
        backoff_s: tuple[float, ...] = BACKOFF_S,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        self._keys = keys
        self._service = service
        self._backoff = backoff_s
        self._sleep = sleep

    async def run_once(self) -> int:
        """Dequeue and finish jobs until none is left; the number of keys created.

        A job whose work is already done is not counted: the dequeue itself deletes it, so the
        count is keys this call created, which is what the schedule logs and the health check reads.
        """
        created = 0
        while True:
            job = await self.dequeue()
            if job is None:
                return created
            lifecycle_id, _ = job
            if await self._finish(lifecycle_id):
                created += 1

    async def dequeue(self) -> tuple[str, str] | None:
        """A108: one leased job as ``(lifecycle id, tenant id read from its row)``, or ``None``."""
        async with maintenance_transaction(self._service) as conn:
            row = (await conn.execute(_DEQUEUE_SQL)).first()
        if row is None:
            return None
        return str(row.lifecycle_id), from_uuid(row.tenant_id, "ten")

    async def _finish(self, lifecycle_id: str) -> bool:
        """One job, with back-off. ``True`` when this call created the key."""
        for attempt, pause in enumerate((*self._backoff, None)):
            try:
                return await self._keys.create_tenant_key_for_signup(lifecycle_id) == "created"
            except ApiError as exc:
                if exc.code in TERMINAL:
                    # The tenant is gone, or the row is not one this job may key. Leave the
                    # job: a dequeue cancels it (deleted) or deletes it (nothing left to do). If
                    # this call holds its lease, that is the first dequeue after the lease lapses.
                    logger.info(
                        "sign-up key job ends on %s", exc.code, extra={"attempt": attempt + 1}
                    )
                    return False
                if pause is None:
                    # Out of attempts for this run. The lease lapses and the job is retaken.
                    logger.warning(
                        "sign-up key job left for a later run after %s",
                        exc.code,
                        extra={"attempt": attempt + 1},
                    )
                    return False
                await self._sleep(pause)
        return False


def _lifecycle_uuid(lifecycle_id: str) -> uuid.UUID:
    try:
        return uuid.UUID(lifecycle_id)
    except (ValueError, TypeError, AttributeError):
        raise vault_error("vault.lifecycle_row_invalid") from None
