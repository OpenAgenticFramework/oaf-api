# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M6's pre-upgrade compatibility check (contract M06 section 2, ``check_upgrade_compatibility``;
design 6.15; oaf-api#55).

M17's ``oaf-admin upgrade-check`` restores the install into a dry-run database, migrates it with
the new release, and asks each module whether its published definitions would still run on that
release. M6's answer: for every version in ``agent_versions`` whose agent is not deleted -- a
stopped agent's versions stay runnable where something pins them (a workflow, a parent agent), a
deleted one's never run again -- each of these is checked against the ``PlatformRelease``:

* the pinned engine, ``(engine_id, engine_version)``, is in ``target.engines``;
* every **built-in** tool pin (``package`` is ``None``) is in ``target.tools`` as
  ``(tool_id, schema_version)``. A packaged pin is the tenant's own package, which an upgrade does
  not ship or remove, so the release has nothing to say about it (M08's rule, the same).
  A pin the tenant imported itself, from an MCP server or an OpenAPI document, is the same: it is
  looked for among that tenant's own versions (M5's ``imported_versions``, oaf-api#193).

An agent pins no workflow node kind, so ``node_kind`` is never reported here: node kinds are M08's.

**R6.** No credential: the check runs as the maintenance role in the dry-run database, through the
kernel's ``maintenance_transaction``. ``oaf_maint`` is ``BYPASSRLS`` and a member of the migration
owner, so it reads every tenant's rows without a definer; nothing here writes.
"""

from collections.abc import Set
from typing import Literal

from oaf_kernel.contracts.m06_agents import CompatibilityProblem, FrozenAgent, PlatformRelease
from oaf_kernel.db.scope import maintenance_transaction
from oaf_kernel.ids import from_uuid
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from oaf_api.m05_tools.imported_versions import imported_versions

SCHEMA = "m06_agents"


def problems_of(
    agent_id: str,
    version: int,
    tenant_id: str,
    frozen: FrozenAgent,
    target: PlatformRelease,
    imported: Set[tuple[str, int]],
) -> list[CompatibilityProblem]:
    """What one published version pins that ``target`` does not provide, without duplicates, in
    the order found: the engine first, then the tools in pin order. ``imported`` is the tool
    versions this tenant imported itself."""
    found: list[CompatibilityProblem] = []
    seen: set[tuple[str, str]] = set()

    def add(kind: Literal["tool", "engine"], name: str) -> None:
        if (kind, name) in seen:
            return
        seen.add((kind, name))
        found.append(
            CompatibilityProblem(
                agent_id=agent_id, version=version, tenant_id=tenant_id, kind=kind, name=name
            )
        )

    if (frozen.engine_id, frozen.engine_version) not in target.engines:
        add("engine", f"{frozen.engine_id}@{frozen.engine_version}")
    for tool in frozen.tools:
        pin = tool.pin
        key = (pin.tool_id, pin.schema_version)
        if pin.package is None and key not in target.tools and key not in imported:
            add("tool", f"{pin.tool_id}@{pin.schema_version}")
    return found


_VERSIONS = text(
    f"SELECT v.tenant_id, v.agent_id, v.version, v.definition FROM {SCHEMA}.agent_versions v "
    f"JOIN {SCHEMA}.agents a ON a.tenant_id = v.tenant_id AND a.id = v.agent_id "
    "WHERE a.state <> 'deleted' "
    "ORDER BY v.tenant_id, v.agent_id, v.version"
)


class AgentUpgradeCheck:
    """``check_upgrade_compatibility`` over the dry-run database. ``engine`` logs in as the
    maintenance role (``oaf_maint``)."""

    def __init__(self, engine: AsyncEngine) -> None:
        self._engine = engine

    async def check_upgrade_compatibility(
        self, target: PlatformRelease
    ) -> list[CompatibilityProblem]:
        async with maintenance_transaction(self._engine) as conn:
            rows = list(await conn.execute(_VERSIONS))
            imported = await imported_versions(conn)
        problems: list[CompatibilityProblem] = []
        for row in rows:
            problems.extend(
                problems_of(
                    from_uuid(row.agent_id, "agt"),
                    int(row.version),
                    from_uuid(row.tenant_id, "ten"),
                    FrozenAgent.model_validate(row.definition),
                    target,
                    imported.get(row.tenant_id, frozenset()),
                )
            )
        return problems
