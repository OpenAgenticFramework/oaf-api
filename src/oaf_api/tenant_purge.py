# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The production tenant purge: M2's grace-end purge with every registered module step, then
M18's own pass for tombstones that are still owed their bytes (oaf-api#30, review round 2 on
oaf-api#398).

This is installation maintenance, run by ``oaf-files-maintenance`` on the maintenance login. It is
the one place the modules' purges are put together, as ``app.py`` is the one place the API's
modules are: ``run_grace_end_purge`` refuses to start without a step for each module the guard's
``PURGE_STEPS`` names, and this function is what gives them.
"""

from dataclasses import dataclass
from typing import Any

from sqlalchemy.ext.asyncio import AsyncEngine

from oaf_api.m02_tenancy.purge import StepObserver, run_grace_end_purge
from oaf_api.m18_files.purge import FilesMaintenance

__all__ = ["TenantPurgeReport", "run_tenant_purge"]


@dataclass(frozen=True)
class TenantPurgeReport:
    """Counts only: tenants M2 completed, and tombstones M18's own pass completed."""

    completed: int
    files_completed: int


async def run_tenant_purge(
    engine: AsyncEngine, store: Any, *, on_step: StepObserver | None = None
) -> TenantPurgeReport:
    """``store`` is the object store (``LocalDiskStore``): its unbound view purges a prefix and its
    installation view serves the installation sweep."""
    files = FilesMaintenance(engine, store=store, installation=store.installation())
    completed = await run_grace_end_purge(
        engine, on_step=on_step, module_steps={"m18_files": files.purge_tenant_step}
    )
    files_completed = await files.purge_deleted_tenants()
    return TenantPurgeReport(completed=completed, files_completed=files_completed)
