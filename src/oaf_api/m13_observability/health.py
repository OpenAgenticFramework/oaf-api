# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Platform health (contract M13 section 2, ``PlatformHealth``): the operator's one page.

It reads each module for its own part and turns the parts into warnings. Two properties the suite
holds it to, and both are about what it must *not* contain:

**Operator only.** A tenant owner is refused with ``auth.operator_required``, not handed a smaller
report. The check is M1's, not a role comparison here.

**No tenant data, ever.** The report is ids, counts and timings. It is read by the installation
operator, who is not a member of the tenants it summarises, so a workspace name or a tenant id in
it would be a cross-tenant leak through the one page that is allowed to see the whole installation.
Every part is read as the owning module's count-only model -- M10's ``RunnerCapacity``, M9's
``QueueHealth``, M18's ``PurgeHealth`` -- and only named numbers are copied out of them, so nothing
a module might add to its answer later reaches the page by accident.

**Phase 2's parts** (oaf-api#36): runner capacity and failing boxes from ``M10.capacity``, queue
depth and oldest wait from ``M09.queue_health``, overdue purges from ``M18.purge_health``. A part
whose module could not be asked is ``None`` -- "nobody reported", which is not zero -- so an
unreachable runner never reads as an idle one.

**Two phase 2 warnings.** ``health.tenant_purge_stalled`` while M18 counts a stalled tombstone: the
state ``file.tenant_purge.stalled`` is emitted from, read live, so the warning clears when the
purge completes. ``health.egress_installation_wide`` while M10 counts an egress allowlist entry
for ``all`` tenants: ruling R30's standing note that those addresses are reachable from every
workspace. Recording the stalled-purge event on the installation stream is the event consumer's,
oaf-api#37.
"""

from typing import Any, Protocol

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m09_orchestrator import QueueHealth
from oaf_kernel.contracts.m10_runner import RunnerCapacity
from oaf_kernel.contracts.m13_observability import HealthReport
from oaf_kernel.contracts.m18_files import PurgeHealth

# Warning keys, translated by the caller from the kernel's messages (both languages present).
SIGNUP_KEY_PENDING = "health.signup_key_pending"
MASTER_KEY_BACKUP_UNCONFIRMED = "health.master_key_backup_unconfirmed"
TENANT_PURGE_STALLED = "health.tenant_purge_stalled"
EGRESS_INSTALLATION_WIDE = "health.egress_installation_wide"


class OperatorCheck(Protocol):
    """M1's operator check: raises ``auth.operator_required`` for a caller who is not the
    installation operator, and ``auth.step_up_required`` for one whose second factor is older than
    the installation's step-up window."""

    async def require_operator(
        self, ctx: TenantContext, *, recent_second_factor: bool = True
    ) -> None: ...


class HealthSources(Protocol):
    """What each module reports about itself. Every one of these is that module's own answer:
    M13 asks and summarises, and never reaches into another module's tables to do it."""

    async def vault_health(self) -> dict[str, Any]:
        """M3: backup warning, rotation state, retired keys."""
        ...

    async def auth_health(self) -> dict[str, Any]:
        """M1: sign-in and credential health."""
        ...

    async def provider_error_rates(self) -> dict[str, float]:
        """M4: error rate per provider kind over the last hour, counts only."""
        ...

    async def signup_keys_pending(self) -> int:
        """M3 (Task 13): sign-up keys pending over five minutes."""
        ...

    async def runner_capacity(self) -> RunnerCapacity | None:
        """M10: boxes running, capacity, failing boxes, installation-wide egress entries; ``None``
        when the runner could not be asked."""
        ...

    async def queue_health(self) -> QueueHealth | None:
        """M9: queue depth and oldest wait; ``None`` when the orchestrator could not be asked."""
        ...

    async def purge_health(self) -> PurgeHealth | None:
        """M18: stalled tombstones and failed attempts; ``None`` when it could not be read."""
        ...


def runners_part(capacity: RunnerCapacity | None) -> dict[str, Any]:
    """``HealthReport.runners``: capacity and busy boxes (M10), by name. Empty when M10 did not
    answer -- the same "nobody reported" the ``None`` counts say."""
    if capacity is None:
        return {}
    return {"capacity": capacity.capacity, "busy": capacity.boxes_running}


class ModuleHealth:
    """M13's ``PlatformHealth``. The warnings are derived here; the facts come from the modules."""

    def __init__(self, operator: OperatorCheck, sources: HealthSources) -> None:
        self._operator = operator
        self._sources = sources

    async def platform_health(self, ctx: TenantContext) -> HealthReport:
        await self._operator.require_operator(ctx)
        vault = await self._sources.vault_health()
        auth = await self._sources.auth_health()
        error_rates = await self._sources.provider_error_rates()
        pending = await self._sources.signup_keys_pending()
        capacity = await self._sources.runner_capacity()
        queue = await self._sources.queue_health()
        purges = await self._sources.purge_health()

        warnings: list[str] = []
        # Over five minutes pending is the warning the number exists for (Task 13).
        if pending > 0:
            warnings.append(SIGNUP_KEY_PENDING)
        # Absent is not confirmed: an installation that has never answered still warns.
        if not vault.get("backup_confirmed", False):
            warnings.append(MASTER_KEY_BACKUP_UNCONFIRMED)
        if purges is not None and purges.stalled > 0:
            warnings.append(TENANT_PURGE_STALLED)
        if capacity is not None and capacity.installation_wide_egress_entries > 0:
            warnings.append(EGRESS_INSTALLATION_WIDE)

        return HealthReport(
            runners=runners_part(capacity),
            queue_depth=None if queue is None else queue.depth,
            # M9's own "null when the queue is empty" is kept: an empty queue has no oldest wait.
            queue_oldest_wait_s=None if queue is None else queue.oldest_wait_s,
            failing_boxes=None if capacity is None else capacity.failing_boxes,
            provider_error_rates=dict(error_rates),
            vault=dict(vault),
            auth=dict(auth),
            purges_overdue=None if purges is None else purges.stalled,
            signup_keys_pending=pending,
            warnings=warnings,
        )
