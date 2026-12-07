# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M1's half of retiring an installation-key version (contract M03 OQ 7; oaf-api#360).

A TOTP seed is sealed under the installation key, and M3 destroys a retired version only once
**both** owners of sealed values (``m01`` for these seeds, ``m13`` for queued links) have reported
holding none on it. This module is M1's two parts of that, run in ``oaf-auth``:

* **The barrier at the write.** A seed sealed just before a rotation commits must not be stored
  after the rotation, M1's zero report and the destroy, or it would sit on a version that no longer
  exists and never open again. M13 closes the same race by holding ``vault_state`` ``FOR SHARE``
  on its own transaction (``PostgresVault.hold_installation_version``); ``oaf-auth`` cannot, since
  it holds no M3 grant (T11). So every write of ``two_factor.sealed_seed`` runs
  :func:`persist_seed` on its transaction: M1's own advisory lock, **shared**, then the active
  version read through the internal call (``installation_scan_version``), and the seed sealed again
  while the blob names any other version. Only then is the row written and the transaction
  committed, which releases the lock.
* **The report** (:class:`SeedReport`). It first re-seals every seed still on an older version, so
  a user who never signs in does not hold a retired version forever, and then takes the same lock
  **exclusive** while it reads the scan version and counts, releases it, and reports.

Why that is enough, given that M3 counts a report only for versions **below** its scan version.
Versions only go up. A write that held the shared lock and committed before the count took the
exclusive one is counted. A write that takes the shared lock after the count released it reads an
active version at or above the scan version, and stores only a blob naming exactly that version,
which the report does not cover. A report delivered late covers nothing it did not see.

The lock is ``pg_advisory_xact_lock(9, 0)``: class 9 is M1's sealed-seed barrier and nothing else
(classes 1, 2, 3, 4 and 7 are taken; the scheduler's two-key class is ``0x6F616673``). A
transaction-level lock, so a crash or a rollback releases it.

Nothing here holds a key or a cipher: seals and opens are M3's, through ``totp.SeedStore``. The
seed is opened only to seal it again, held as ``SecretBytes``, and never logged; a log line names
counts and error codes only.
"""

import logging
import uuid
from dataclasses import dataclass

from oaf_kernel.db.scope import no_tenant_transaction
from oaf_kernel.errors import ApiError
from pydantic import SecretBytes
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from oaf_api.m01_identity import totp

logger = logging.getLogger(__name__)

__all__ = [
    "BARRIER_LOCK_CLASS",
    "RESEAL_BATCH",
    "SEAL_ATTEMPTS",
    "SeedReport",
    "SeedReportOutcome",
    "persist_seed",
]

BARRIER_LOCK_CLASS = 9
_HOLD_SHARED = text(f"SELECT pg_advisory_xact_lock_shared({BARRIER_LOCK_CLASS}, 0)")
_HOLD_EXCLUSIVE = text(f"SELECT pg_advisory_xact_lock({BARRIER_LOCK_CLASS}, 0)")
# A seed sealed again when a rotation lands between its seal and its write. A third rotation inside
# that window is not a race this retries through: it answers ``vault.rotation_in_progress``, as
# M13's queue does.
SEAL_ATTEMPTS = 3
# How many seeds one run re-seals, and the page it reads them in. Each re-seal costs two M3 calls;
# a run that stops short reports what is left, which keeps the retired version, and the next run
# carries on. The pages walk past seeds that do not open (one call each), so damaged rows early in
# the order never starve a valid seed behind them.
RESEAL_BATCH = 500

# The blob's own header is what the seed is sealed under, so it is what is counted and compared,
# not the ``installation_key_version`` column written beside it (``totp.key_version`` reads the
# same four bytes in Python).
_HEAD = "substring(sealed_seed FROM 1 FOR 4)"
_COUNT = text(f"SELECT {_HEAD} AS head, count(*) AS held FROM m01_identity.two_factor GROUP BY 1")
_STALE = text(
    f"SELECT user_id, sealed_seed FROM m01_identity.two_factor WHERE {_HEAD} <> :head "
    "AND (CAST(:after AS uuid) IS NULL OR user_id > CAST(:after AS uuid)) "
    "ORDER BY user_id LIMIT :n"
)
# Compare-and-set on the blob: a seed replaced (a new enrolment start) or removed since it was read
# is left alone rather than overwritten with the old seed sealed again.
_RESEAL = text(
    "UPDATE m01_identity.two_factor SET sealed_seed = :new, installation_key_version = :version "
    "WHERE user_id = :user AND sealed_seed = :old"
)


def _head_version(head: bytes) -> int:
    return int.from_bytes(head, "big")


async def persist_seed(
    conn: AsyncConnection,
    seeds: totp.SeedStore,
    user: uuid.UUID,
    seed: SecretBytes,
    sealed: bytes,
) -> bytes:
    """Hold M1's barrier on ``conn`` and answer a blob safe to write on it before it commits.

    ``sealed`` is ``seed`` as sealed for ``user`` earlier. While its version is not the active
    one, ``seed`` is sealed again under the active version. It is sealed from the seed the caller
    still holds, never by opening ``sealed``: the version that blob names may already have been
    destroyed, if both owners reported and the destroy ran between the seal and this write. The
    shared lock stays held until ``conn``'s transaction ends, so the report job cannot count
    between this check and the write.

    The active version comes from M3 over the internal listener. A failure there propagates and the
    caller's transaction rolls back, so nothing is stored on a version this did not confirm.
    """
    await conn.execute(_HOLD_SHARED)
    for _attempt in range(SEAL_ATTEMPTS):
        if totp.key_version(sealed) == await seeds.active_version():
            return sealed
        sealed = await seeds.seal(user, seed)
    raise ApiError("vault.rotation_in_progress", status=409)


@dataclass(frozen=True)
class SeedReportOutcome:
    """One run: seeds re-sealed, seeds that could not be, and the counts reported."""

    resealed: int
    unopenable: int
    scanned_version: int
    counts: dict[int, int]


class SeedReport:
    """M1's scheduled job: re-seal seeds on older versions, then report (M03 OQ 7, owner ``m01``).

    Runs in ``oaf-auth`` as ``oaf_auth``, the only login holding ``two_factor``; M3 is reached only
    through ``seeds`` (the internal listener in a deployment).
    """

    def __init__(self, engine: AsyncEngine, seeds: totp.SeedStore) -> None:
        self._engine = engine
        self._seeds = seeds

    async def run(self) -> int:
        """The scheduled entry point: the number of seeds still sealed on a retired version."""
        outcome = await self.once()
        return sum(
            count for version, count in outcome.counts.items() if version < outcome.scanned_version
        )

    async def once(self) -> SeedReportOutcome:
        resealed, unopenable = await self._reseal_stale()
        scanned, counts = await self._count()
        # Outside the lock: a write that starts now stores only the active version or later, which
        # this report does not cover (module docstring).
        await self._seeds.report(counts, scanned_version=scanned)
        if resealed or unopenable:
            logger.info(
                "two-factor seeds re-sealed: %d; could not be opened: %d", resealed, unopenable
            )
        return SeedReportOutcome(resealed, unopenable, scanned, counts)

    async def _reseal_stale(self) -> tuple[int, int]:
        active = await self._seeds.active_version()
        head = active.to_bytes(totp.KEY_VERSION_BYTES, "big")
        resealed = unopenable = 0
        after: uuid.UUID | None = None
        # A keyset walk by user id: every page starts past the last row seen, re-sealed or not.
        while resealed < RESEAL_BATCH:
            async with no_tenant_transaction(self._engine) as conn:
                rows = (
                    await conn.execute(_STALE, {"head": head, "after": after, "n": RESEAL_BATCH})
                ).all()
            if not rows:
                break
            for user, old_blob in rows:
                after = user
                if resealed >= RESEAL_BATCH:
                    break
                done = await self._reseal_one(user, bytes(old_blob))
                if done is None:
                    unopenable += 1
                else:
                    resealed += done
        return resealed, unopenable

    async def _reseal_one(self, user: uuid.UUID, old: bytes) -> int | None:
        """``user``'s seed sealed again under the active version: 1 if written, 0 if the row
        changed meanwhile, ``None`` if the blob does not open for that user."""
        try:
            seed = await self._seeds.open(user, old)
        except ApiError as exc:
            if exc.code != "vault.sealed_value_invalid":
                raise
            # A blob that does not open for its user (moved from another row, or damaged) stays
            # where it is and stays counted, so its version is kept: failing closed.
            return None
        sealed = await self._seeds.seal(user, seed)
        async with no_tenant_transaction(self._engine) as conn:
            sealed = await persist_seed(conn, self._seeds, user, seed, sealed)
            written = await conn.execute(
                _RESEAL,
                {"user": user, "old": old, "new": sealed, "version": totp.key_version(sealed)},
            )
        return int(written.rowcount)

    async def _count(self) -> tuple[int, dict[int, int]]:
        """The scan version and the seeds held per version, read under the exclusive lock."""
        async with no_tenant_transaction(self._engine) as conn:
            await conn.execute(_HOLD_EXCLUSIVE)
            scanned = await self._seeds.active_version()
            rows = (await conn.execute(_COUNT)).all()
        counts: dict[int, int] = {}
        for head, held in rows:
            version = _head_version(bytes(head))
            counts[version] = counts.get(version, 0) + int(held)
        return scanned, counts
