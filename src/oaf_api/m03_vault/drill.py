# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""File data keys opened on a restore drill's own copy (M17 ``restore-drill``; oaf-api#34).

The drill proves that every file in a backup set **decrypts** (6.15, *restores are tested*). That
takes each file's data key, and the only code that may open one is M3's -- so this is M3's, and
M17 is handed bytes for a ``(tenant, file)`` and nothing it could read keys with itself.

**Where it runs, and why that reaches no further than the drill already does.** The drill restores
the set into a throwaway database (``oaf_drill_<timestamp>_<hex>``) and the set's sealed master keys
into a throwaway directory, both its own and both removed when it ends. This reads ``file_keys`` and
``tenant_keys`` **on that copy** with the drill's login, ``oaf_maint`` -- which holds ``BYPASSRLS``
and already dumps every one of those rows (ADR 0010 point 7a) -- and unwraps with the master keys
the drill restored from the operator's passphrase. Whoever can run it already holds the dump, the
sealed keys and the passphrase, so nothing becomes reachable that was not.

**It refuses any database that is not a drill copy** (``DRILL_DATABASE_PREFIX``), checked on the
connection itself before the first row is read. The live install's file keys are opened only by
``PostgresVault.unwrap_file_key``, under the tenant's own credential and behind its wall; this path
exists for a copy that is about to be dropped, and the check keeps it there.

Nothing here logs, caches or returns anything but the one key asked for.
"""

from oaf_kernel.db import maintenance_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import to_uuid
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from oaf_api.m03_vault import crypto
from oaf_api.m03_vault.master import MasterKeyStore

__all__ = ["DRILL_DATABASE_PREFIX", "DrillFileKeys", "DrillKeyUnavailable", "NotADrillCopy"]

#: The drill's copies, and nothing else (M17's ``DRILL_PREFIX`` is this value, asserted there).
DRILL_DATABASE_PREFIX = "oaf_drill_"

_KEY = text(
    "SELECT f.key_version, f.nonce, f.wrapped_key, k.master_key_id, k.wrapped_dek "
    "FROM m03_vault.file_keys f JOIN m03_vault.tenant_keys k "
    "ON k.tenant_id = f.tenant_id AND k.key_version = f.key_version "
    "WHERE f.tenant_id = :t AND f.file_id = :f"
)


class NotADrillCopy(Exception):
    """The connection is not on a drill's copy: nothing is read."""


class DrillKeyUnavailable(Exception):
    """The copy holds no key for the file, or it did not open. Carries no detail by design."""


class DrillFileKeys:
    """``open(tenant, file)`` -> the file's data key, on a drill copy, under restored keys."""

    def __init__(self, engine: AsyncEngine, master: MasterKeyStore) -> None:
        self._engine = engine
        self._master = master
        self._checked = False

    async def ensure_drill_copy(self) -> None:
        """Refuse unless the connection is on a drill copy; checked once per instance."""
        if self._checked:
            return
        async with maintenance_transaction(self._engine) as conn:
            name = (await conn.execute(text("SELECT current_database()"))).scalar_one()
        if not str(name).startswith(DRILL_DATABASE_PREFIX):
            raise NotADrillCopy("file keys are opened this way on a restore drill's copy only")
        self._checked = True

    async def open(self, tenant_id: str, file_id: str) -> bytes:
        await self.ensure_drill_copy()
        try:
            tenant, file = to_uuid(tenant_id, "ten"), to_uuid(file_id, "fil")
        except ApiError:
            raise DrillKeyUnavailable from None
        async with maintenance_transaction(self._engine) as conn:
            row = (await conn.execute(_KEY, {"t": tenant, "f": file})).first()
        if row is None:
            raise DrillKeyUnavailable
        try:
            dek = self._master.unwrap(
                row.master_key_id,
                bytes(row.wrapped_dek),
                crypto.tenant_key_aad(str(tenant), row.key_version),
            )
            return crypto.open_sealed(
                dek,
                bytes(row.nonce),
                bytes(row.wrapped_key),
                crypto.file_key_aad(str(tenant), str(file), row.key_version),
            )
        except Exception:  # noqa: BLE001 - a missing key file or a failed unwrap: the same answer
            raise DrillKeyUnavailable from None
