# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``oaf-files-maintenance``: one pass of M18's installation-scoped maintenance (oaf-api#30).

The tenant purge (M2's grace-end purge with M18's step, ``tenant_purge.run_tenant_purge``, then
M18's own claims), the installation sweep and the purge-health read, in that order, then exit;
the install schedules it. It logs in as its own login ``oaf_files_maintenance`` (oaf-api#402) --
which the guard lets execute exactly the grace-end purge's definers, ``oaf.claim_tenant_purge()``,
``oaf.complete_tenant_purge(uuid)`` and ``m18_files.purge_health()``, and read ``tenant_id`` of
the tables the purge's row check reads -- and refuses any other. Not ``oaf_maint``: that password
is the operator's, printed once and stored nowhere, so no service can be given it.
It holds no tenant credential and reads the object store's root from ``OAF_FILES_DIR``. Its
output is counts and nothing else: no tenant id, no key, no path, and never the connection string.
"""

import argparse
import asyncio
import logging
from collections.abc import Sequence

from pydantic import SecretStr
from sqlalchemy.ext.asyncio import AsyncEngine

from oaf_api.app import check_database_login
from oaf_api.db.guard.manifest import FILES_MAINTENANCE
from oaf_api.db.login import login_engine
from oaf_api.m18_files.purge import FilesMaintenance
from oaf_api.m18_files.store_local import LocalDiskStore
from oaf_api.settings import Settings
from oaf_api.tenant_purge import run_tenant_purge

__all__ = ["MAINT_ROLE", "main", "maintenance_pass", "run_once"]

logger = logging.getLogger(__name__)

MAINT_ROLE = FILES_MAINTENANCE


async def maintenance_pass(engine: AsyncEngine, store: LocalDiskStore) -> tuple[int, int, int, int]:
    """One pass on an engine already logged in as the maintenance login: the tenant purge (M2's
    grace-end purge with M18's step, then M18's own claims), the installation sweep, and the
    health read.
    Tenants completed, installation orphans removed, stalled tombstones, failed tombstones."""
    report = await run_tenant_purge(engine, store)
    maintenance = FilesMaintenance(engine, store=store, installation=store.installation())
    swept = await maintenance.sweep_installation()
    health = await maintenance.purge_health()
    return (
        report.completed + report.files_completed,
        swept.orphans_removed,
        health.stalled,
        health.failed_attempts,
    )


async def run_once(settings: Settings) -> tuple[int, int, int, int]:
    conninfo = SecretStr(settings.database_conninfo())  # holds the password
    if settings.database_role() != MAINT_ROLE:
        raise SystemExit(
            f"oaf-files-maintenance must log in as {MAINT_ROLE!r}, not "
            f"{settings.database_role()!r}: set OAF_DATABASE_USER={MAINT_ROLE} with that role's "
            "own password file"
        )
    await asyncio.to_thread(check_database_login, conninfo, MAINT_ROLE)
    engine = login_engine(conninfo.get_secret_value(), pool_pre_ping=True)
    try:
        return await maintenance_pass(engine, LocalDiskStore(settings.files_dir))
    finally:
        await engine.dispose()


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="oaf-files-maintenance",
        description="One pass of M18's maintenance: tenant byte purge, installation sweep, health.",
    )
    parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO)
    purged, removed, stalled, failed = asyncio.run(run_once(Settings()))
    logger.info(
        "files maintenance: %d tenant(s) purged, %d installation orphan(s) removed, "
        "%d stalled, %d failed",
        purged,
        removed,
        stalled,
        failed,
    )
    return 1 if stalled else 0
