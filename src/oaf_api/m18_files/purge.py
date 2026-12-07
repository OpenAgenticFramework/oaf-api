# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M18's installation-scoped maintenance (contract M18 section 2 ``FilesMaintenance``; ADR 0006
rules 4, 9 and 10, A3). Runs on the maintenance login and holds no tenant credential.

**The tenant purge is a step M2's grace-end purge drives** (review round 1 on oaf-api#398).
``run_grace_end_purge`` calls ``m18_files.purge_tenant_rows`` among the module purges (oaf-api#29)
and then ``purge_tenant_step`` for the same claimed tenant: the objects under its prefix go, the
prefix is checked empty, and ``oaf.complete_tenant_purge`` removes every M18 row of the tenant and
marks the tombstone purged. Any failure stops that tenant before M2's A26, so it stays claimed and
is completed by a later run -- never with an M18 row or an object left. ``purge_deleted_tenants``
is the same purge for a tombstone whose tenant M2 has already completed without this step (a run
that was not given it): ``oaf.claim_tenant_purge()`` offers one
tombstone at a time whose grace has passed, whose ``oaf.tenant_links`` row is gone and whose M2
purge is not mid-claim; ``purge_prefix`` deletes ``tenants/<that id>/`` -- the adapter refuses any
argument that is not exactly a tenant id, so it can never reach ``installation/``; and
``oaf.complete_tenant_purge(uuid)`` re-checks the claim in its own transaction and marks the
tombstone purged with ``file.tenant.purged``. The tenant id comes from the claim and nowhere else.
Every file key of the tenant went with M2's deletion transaction (ADR 0016 point 5), so nothing
here calls M3.

**A failure is recorded by the claim, not by the worker.** The claim counts the attempt and sets a
fixed failure text that only completion clears, so a purge that dies anywhere after its claim is a
recorded failure, and no storage error -- which may name a path -- is written anywhere. The run
logs the failure with no detail and moves on; the tombstone is offered again fifteen minutes later.
Each run takes each tenant at most once and stops after ``limit``.

**Health** (``purge_health``): ``m18_files.purge_health()`` counts the stalled tombstones (both
``deleted_at`` and the first claim more than the grace plus a day behind) and the ones whose last
attempt failed, and writes ``file.tenant_purge.stalled`` on the installation stream once for each
newly stalled one (M13 raises the platform-health alert from it). Counts only, never a tenant id.
Every purge run ends by reading it, so the event follows the maintenance cadence.

**The installation sweep** (``sweep_installation``): objects under ``installation/`` older than the
grace that no ``installation_objects`` row names (by the row id in the key) are deleted. It lists
the installation scope only and never sees a tenant prefix.
"""

import logging
import uuid
from datetime import timedelta
from pathlib import Path
from typing import Any, Protocol

from oaf_kernel.contracts.m18_files import (
    PURGE_GRACE,
    BackupTarget,
    ObjectBackupReport,
    ObjectRestoreReport,
    PurgeHealth,
    SweepReport,
)
from oaf_kernel.db import maintenance_transaction, no_tenant_transaction
from oaf_kernel.ids import from_uuid
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from oaf_api.m18_files import backup, fence
from oaf_api.m18_files.installation import InstallationStore
from oaf_api.m18_files.paths import TENANT_ID, parse_installation_path
from oaf_api.m18_files.store_local import LocalDiskStore

__all__ = [
    "DEFAULT_LIMIT",
    "FilesMaintenance",
    "PurgeHealthReader",
    "PurgeIncomplete",
    "PurgeStores",
]

logger = logging.getLogger(__name__)

# A run's upper bound, whatever the claim answers.
DEFAULT_LIMIT = 1000

_CLAIM = text("SELECT oaf.claim_tenant_purge()")
_COMPLETE = text("SELECT oaf.complete_tenant_purge(:t)")
_HEALTH = text("SELECT stalled, failed_attempts FROM m18_files.purge_health()")
_INSTALLED = text("SELECT 1 FROM m18_files.installation_objects WHERE id = :i AND kind = :k")


class PurgeIncomplete(RuntimeError):
    """The tenant's purge left something behind; it is not reported complete."""


class PurgeStores(Protocol):
    """The object store; its unbound view serves ``purge_prefix`` and nothing tenant-scoped."""

    def bound(self, database_tenant: str | None) -> Any: ...


class FilesMaintenance:
    def __init__(
        self,
        engine: AsyncEngine,
        *,
        store: PurgeStores,
        installation: InstallationStore,
    ) -> None:
        self._engine = engine
        self._store = store
        self._installation = installation

    async def purge_grace(self) -> timedelta:
        """The grace before tombstoned bytes and keys go; M17's backup window must stay under it."""
        return PURGE_GRACE

    async def backup_objects(
        self, destination: BackupTarget, *, snapshot: str | None = None
    ) -> ObjectBackupReport:
        """Every object the rows reference -- in ``snapshot``, ``pg_dump``'s own, when given --
        copied still sealed into the directory ``destination.uri`` names (``backup.py``)."""
        stores: Any = _Both(self._store, self._installation)
        return await backup.backup_objects(
            self._engine, stores, Path(destination.uri), snapshot=snapshot
        )

    async def restore_objects(
        self, source: BackupTarget, *, restored: backup.RestoredObjects | None = None
    ) -> ObjectRestoreReport:
        """The objects of the set at ``source.uri`` that the restored rows reference, each at
        the key its row builds; ``missing`` counts the rows whose object did not come back whole.
        ``restored`` collects what was written, so a restore that fails later can undo it."""
        root = Path(source.uri)
        reader = LocalDiskStore(root)
        stores: Any = _Both(self._store, self._installation)
        return await backup.restore_objects(
            self._engine,
            stores,
            reader,
            root,
            restored if restored is not None else backup.RestoredObjects(),
        )

    async def store_object_count(self) -> int:
        """How many objects the local store holds under ``tenants/`` and ``installation/``: a
        restore goes into an empty one. A store with no local root cannot say, and refuses."""
        root = getattr(self._store, "root", None)
        if not isinstance(root, Path):
            raise TypeError("the object store has no local root to inspect")
        return backup.store_holds_objects(root)

    async def undo_restored(self, restored: backup.RestoredObjects) -> int:
        """Take back out what ``restore_objects`` wrote; how many objects are still there."""
        return await restored.undo(_Both(self._store, self._installation))

    async def verify_objects(self, open_key: backup.OpenFileKey) -> backup.VerifyReport:
        """Every referenced object read back and checked against its row; files decrypted."""
        return await backup.verify_objects(
            self._engine, _Both(self._store, self._installation), open_key
        )

    async def purge_deleted_tenants(self, *, limit: int = DEFAULT_LIMIT) -> int:
        """Purge the bytes of every deleted tenant that is due, each at most once; how many."""
        seen: set[str] = set()
        purged = 0
        while len(seen) < limit:
            async with maintenance_transaction(self._engine) as conn:
                claimed = (await conn.execute(_CLAIM)).scalar_one_or_none()
            if claimed is None:
                break
            tenant = from_uuid(claimed, "ten")
            if tenant in seen:
                break
            seen.add(tenant)
            try:
                await self._purge_one(claimed, tenant)
            except Exception:  # noqa: BLE001 -- one tenant's failure must not stop the others
                # Nothing from the error is logged: a storage error may name a path. The claim
                # has already recorded the attempt and the failure.
                logger.warning("tenant byte purge did not complete for one tenant")
                continue
            purged += 1
        await self.purge_health()
        return purged

    async def _purge_one(self, claimed: Any, tenant: str) -> None:
        """Bytes first, then -- only once none is left -- every M18 row and the tombstone, in
        ``oaf.complete_tenant_purge``'s one transaction. A purge that leaves an object behind
        raises before the rows go, so it is never reported complete. The completion is refused
        until the deletion is older than an upload link's longest life plus a margin, so the
        emptiness check that precedes a completion comes after the last write a link redeemed
        before the deletion could make; a step refused that way purges and checks again on the
        next run (review round 2)."""
        if not TENANT_ID.fullmatch(tenant):
            raise ValueError("the claim answered something that is not a tenant id")
        unbound = self._store.bound(None)
        await unbound.purge_prefix(tenant)
        if await unbound.count_prefix(tenant):
            raise PurgeIncomplete("objects remain under the tenant's prefix after its purge")
        async with maintenance_transaction(self._engine) as conn:
            await conn.execute(_COMPLETE, {"t": claimed})

    async def purge_tenant_step(self, tenant: uuid.UUID) -> None:
        """M18's step of M2's grace-end purge (``run_grace_end_purge(module_steps=...)``), run
        right after ``m18_files.purge_tenant_rows`` for the tenant M2 has claimed: its objects,
        then its rows and tombstone. It raises when anything is left, so M2 stops that tenant
        before its A26 and keeps it claimed for the next run -- the tenant's purge completes only
        with no M18 row and no object of it left. ``oaf.complete_tenant_purge`` admits this call
        only while M2's claim on the tenant holds (A27)."""
        await self._purge_one(tenant, from_uuid(tenant, "ten"))

    async def purge_health(self) -> PurgeHealth:
        async with maintenance_transaction(self._engine) as conn:
            row = (await conn.execute(_HEALTH)).one()
        return PurgeHealth(stalled=int(row.stalled), failed_attempts=int(row.failed_attempts))

    async def sweep_installation(self) -> SweepReport:
        removed = 0
        listed = [key async for key in self._installation.list()]
        for key in listed:
            parsed = parse_installation_path(key)
            if parsed is None:
                continue
            kind, object_id = parsed
            if await self._installation.age(key) <= PURGE_GRACE:
                continue
            # The fence (``fence.py``): checked and deleted under the object's lock, which the
            # writer takes before it inserts the row naming this object.
            async with maintenance_transaction(self._engine) as conn:
                await fence.hold(conn, fence.INSTALLATION, object_id)
                named = (await conn.execute(_INSTALLED, {"i": object_id, "k": kind})).first()
                if named is not None:
                    continue
                await self._installation.delete(key)
            removed += 1
        return SweepReport(orphans_removed=removed)


class PurgeHealthReader:
    """``purge_health`` for its one other caller, M13's platform health in ``oaf-api`` (contract
    M18 section 2: kinds none, callers oaf-api (M13)), under the API's login with no credential.

    The same definer the maintenance run ends with, so the page and the run agree on what is
    stalled, and a read here also emits ``file.tenant_purge.stalled`` for a tombstone that has
    newly stalled -- once, whichever reads first. Counts only: no tenant id leaves it."""

    def __init__(self, engine: AsyncEngine) -> None:
        self._engine = engine

    async def purge_health(self) -> PurgeHealth:
        async with no_tenant_transaction(self._engine) as conn:
            row = (await conn.execute(_HEALTH)).one()
        return PurgeHealth(stalled=int(row.stalled), failed_attempts=int(row.failed_attempts))


class _Both:
    """The tenant view and the installation view of one store, as ``backup.py`` reads them."""

    def __init__(self, store: PurgeStores, installation: InstallationStore) -> None:
        self._store = store
        self._installation = installation

    def bound(self, database_tenant: str | None) -> Any:
        return self._store.bound(database_tenant)

    def installation(self) -> InstallationStore:
        return self._installation
