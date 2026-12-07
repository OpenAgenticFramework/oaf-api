# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""One tenant's sweep (contract M18 section 2 ``sweep_tenant``; ADR 0006 rules 4, 5 and 9).

**Under the job credential only.** ``oaf.enqueue_sweep_jobs()`` queues one ``file_sweep`` job per
active tenant and ``oaf.dequeue_job()`` mints a ``job`` credential in that tenant (A2). Every
database statement here runs in a ``scoped_transaction`` under it, so the files wall shows this
tenant's rows and nothing else; every M3 call is made with it, so ``file_keys``' wall does the
same; and every storage call passes the adapter's wall with the database-derived tenant bound and
the credential's tenant as the resolved one (rule 4). No step takes a tenant, a key or a path
from anywhere but those two sources and the rows.

**The four steps, in order:**

1. **Retention.** Every file whose ``expires_at`` has passed, that is not pinned and not already a
   tombstone, becomes one, with ``file.file.deleted`` (reason ``retention``) in the same
   transaction.
2. **Past the grace.** Every tombstone older than the grace (24 h, P2-G27) whose bytes are still
   there: its object (at the path its own row names) is deleted, then its key, then the row is
   marked ``purged_at`` with ``file.file.purged``. The row stays as the tombstone it is.
3. **Orphan keys.** Among the keys M3 holds that are older than the grace (``list_file_keys``), a
   key is deleted only if **no row** has its file id; a key whose row is a purged tombstone is
   deleted too (its bytes are gone, so the key opens nothing). Every other key is kept.
4. **Orphan objects.** Among the objects under ``tenants/<tenant>/`` older than the grace, an object
   is deleted only if **no row points at that exact path**: same file id **and** the same write
   salt, on a row that is not a purged tombstone (oaf-api#388's follow-up). So the current object
   of a live file -- whatever its state -- is never deleted, while a superseded or crashed write of
   the same file, at its own salt, is. Each candidate is checked again against the database in its
   own transaction just before it goes. A key whose shape is not a write's is left alone.

Steps 3 and 4 decide and delete under the file's fence (``fence.py``), the lock a write's
completion takes before it commits the row, so no row is ever left pointing at bytes or a key
this sweep deleted (review round 1 on oaf-api#398).

**Why age as well as rows.** The write order is key, bytes, row (rule 3): for a moment a fresh
write has a key and an object and no row yet. Nothing younger than the grace is reconciled, and no
write runs for 24 hours.

Every step is idempotent, and a failure part-way leaves what the next sweep finishes.
"""

import logging
import uuid
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Any, Protocol, cast

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m18_files import PURGE_GRACE, ObjectStore, OwnerRef, SweepReport
from oaf_kernel.db import scoped_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid, to_uuid
from oaf_kernel.pagination import PageParams
from sqlalchemy import text

from oaf_api.m18_files import fence
from oaf_api.m18_files.paths import object_path, parse_object_path

if TYPE_CHECKING:
    from oaf_api.m18_files.service import PostgresFiles

__all__ = ["AgedObjectStore", "TenantSweep"]

logger = logging.getLogger(__name__)

_FILE_PREFIX = "fil"
# Rows taken per pass of step 2; the next sweep takes the rest.
_BATCH = 500
_KEY_PAGE = 200


class AgedObjectStore(ObjectStore, Protocol):
    """An adapter that can also say how old an object is, behind the same wall."""

    async def age(self, resolved_tenant: str, key: str) -> timedelta: ...


class TenantSweep:
    def __init__(self, files: "PostgresFiles", ctx: TenantContext) -> None:
        self._files = files
        self._ctx = ctx
        self._engine = files._engine
        self._keys = files._keys

    async def run(self) -> SweepReport:
        tombstoned = await self._expire()
        async with scoped_transaction(self._engine, self._ctx) as conn:
            database_tenant = await self._files._database_tenant(conn)
            cutoff: datetime = (
                await conn.execute(text("SELECT now() - :g"), {"g": PURGE_GRACE})
            ).scalar_one()
        if database_tenant is None or database_tenant != self._ctx.tenant_id:
            # The two tenant sources disagree before anything was deleted (rule 4).
            raise ApiError("file.storage_refused", status=500)
        store = cast(AgedObjectStore, self._files._store.bound(database_tenant))
        objects, keys = await self._past_grace(store, database_tenant)
        orphan_keys, purged_keys = await self._orphan_keys(cutoff)
        orphan_objects = await self._orphan_objects(store, database_tenant)
        return SweepReport(
            tombstoned=tombstoned,
            objects_deleted=objects,
            keys_deleted=keys + purged_keys,
            orphans_removed=orphan_keys + orphan_objects,
        )

    # --- 1. retention ------------------------------------------------------------------------

    async def _expire(self) -> int:
        async with scoped_transaction(self._engine, self._ctx) as conn:
            rows = (
                await conn.execute(
                    text(
                        "UPDATE m18_files.files SET state = 'tombstoned', deleted_at = now() "
                        "WHERE state <> 'tombstoned' AND NOT pinned "
                        "AND expires_at IS NOT NULL AND expires_at <= now() "
                        "RETURNING id, owner_kind, owner_id, content_type"
                    )
                )
            ).all()
            for row in rows:
                owner = OwnerRef.model_construct(kind=row.owner_kind, id=row.owner_id)
                await self._files._event(
                    conn, self._ctx, row.id, "file.file.deleted", owner, row, reason="retention"
                )
        return len(rows)

    # --- 2. tombstones past the grace ----------------------------------------------------------

    async def _past_grace(self, store: AgedObjectStore, database_tenant: str) -> tuple[int, int]:
        async with scoped_transaction(self._engine, self._ctx) as conn:
            due = (
                await conn.execute(
                    text(
                        "SELECT id, object_salt FROM m18_files.files "
                        "WHERE state = 'tombstoned' AND purged_at IS NULL "
                        "AND deleted_at < now() - :g ORDER BY deleted_at, id LIMIT :n"
                    ),
                    {"g": PURGE_GRACE, "n": _BATCH},
                )
            ).all()
        objects = keys = 0
        for row in due:
            file_id = from_uuid(row.id, _FILE_PREFIX)
            if row.object_salt is not None:
                path = object_path(database_tenant, file_id, bytes(row.object_salt))
                await store.delete(self._ctx.tenant_id, path)
                objects += 1
            if await self._delete_key(file_id):
                keys += 1
            async with scoped_transaction(self._engine, self._ctx) as conn:
                marked = (
                    await conn.execute(
                        text(
                            "UPDATE m18_files.files SET purged_at = now() "
                            "WHERE id = :f AND state = 'tombstoned' AND purged_at IS NULL "
                            "RETURNING id"
                        ),
                        {"f": row.id},
                    )
                ).first()
                if marked is not None:
                    await self._purged_event(conn, row.id)
        return objects, keys

    async def _purged_event(self, conn: Any, file: uuid.UUID) -> None:
        # Section 4: ``file.file.purged`` carries the file id alone.
        await self._files._event(conn, self._ctx, file, "file.file.purged", None, None)

    async def _delete_key(self, file_id: str) -> bool:
        """``M03.delete_file_key``; a key already gone is not an error (a repeated sweep)."""
        try:
            await self._keys.delete_file_key(self._ctx, file_id)
        except ApiError as exc:
            if exc.code == "vault.file_key_not_found":
                return False
            raise
        return True

    # --- 3. orphan keys ----------------------------------------------------------------------

    async def _orphan_keys(self, cutoff: datetime) -> tuple[int, int]:
        orphans = purged = 0
        candidates: list[str] = []
        cursor: str | None = None
        while True:
            page = await self._keys.list_file_keys(
                self._ctx, cutoff, PageParams(limit=_KEY_PAGE, cursor=cursor)
            )
            candidates.extend(handle.file_id for handle in page.items)
            cursor = page.next_cursor
            if cursor is None:
                break
        for file_id in candidates:
            file = to_uuid(file_id, _FILE_PREFIX)
            # The fence (``fence.py``): decided and deleted under the file's lock, which a
            # completion takes before it writes the row that would reference this key.
            async with scoped_transaction(self._engine, self._ctx) as conn:
                await fence.hold(conn, fence.FILE, file)
                row = (
                    await conn.execute(
                        text("SELECT purged_at FROM m18_files.files WHERE id = :f"), {"f": file}
                    )
                ).first()
                if row is not None and row.purged_at is None:
                    continue  # a row that still holds bytes: the key is live
                if await self._delete_key(file_id):
                    if row is None:
                        orphans += 1
                    else:
                        purged += 1
        return orphans, purged

    # --- 4. orphan objects -------------------------------------------------------------------

    async def _orphan_objects(self, store: AgedObjectStore, database_tenant: str) -> int:
        prefix = f"tenants/{database_tenant}/"
        listed = [key async for key in store.list(self._ctx.tenant_id, prefix)]
        removed = 0
        for key in listed:
            ref = parse_object_path(key)
            if ref is None or ref.tenant_id != database_tenant:
                continue  # not a write's shape: no row can reference it, and it is not guessed at
            if await store.age(self._ctx.tenant_id, key) <= PURGE_GRACE:
                continue
            file = to_uuid(ref.file_id, _FILE_PREFIX)
            # The fence (``fence.py``): the reference is checked and the object deleted under
            # the file's lock, so a completion either committed its row first (and the check
            # sees it) or waits and then finds its object gone and is refused.
            async with scoped_transaction(self._engine, self._ctx) as conn:
                await fence.hold(conn, fence.FILE, file)
                if await self._referenced(conn, file, ref.salt):
                    continue
                await store.delete(self._ctx.tenant_id, key)
            removed += 1
        return removed

    @staticmethod
    async def _referenced(conn: Any, file: uuid.UUID, salt: bytes) -> bool:
        """Whether a row points at this exact write: the same file id **and** the same salt, on
        a row whose bytes have not been purged."""
        row = (
            await conn.execute(
                text(
                    "SELECT 1 FROM m18_files.files "
                    "WHERE id = :f AND object_salt = :s AND purged_at IS NULL"
                ),
                {"f": file, "s": salt},
            )
        ).first()
        return row is not None
