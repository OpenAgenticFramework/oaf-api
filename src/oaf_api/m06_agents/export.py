# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M6's half of the owner export (contract M06 section 2, ``export_for_tenant``; design 6.2;
oaf-api#55).

M2's tenant export asks every module for the workspace's data under the owner's own credential
and writes one archive line per document. M6's documents are ``AgentDefinitionDoc``: one per agent
that is not deleted, with its name, its live version (``None`` for a draft or a stopped agent) and
**every** published version as it was frozen, oldest first.

**Never a secret, by construction.** A frozen definition names connections by **id**
(``bound_connection_ids``) and models by provider id; M6 has no secret column (rules 6), so the
document is the stored definitions as they are. ``test_export_for_tenant_contains_no_secret``
plants a connection holding a secret and checks the archive carries its id and not its value.

**Only the caller's tenant.** Every read is behind the tenant wall in a ``scoped_transaction`` with
the owner's context; no query names a tenant. One short transaction lists the agents, then one per
agent reads it and its versions, so nothing is held open while the consumer writes a line.
"""

from collections.abc import AsyncIterator
from typing import Any

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m06_agents import AgentDefinitionDoc, AgentVersionDoc, FrozenAgent
from oaf_kernel.db import scoped_transaction
from oaf_kernel.ids import from_uuid
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from oaf_api.m05_tools.release_generations import recorded

SCHEMA = "m06_agents"

_IDS = text(f"SELECT id FROM {SCHEMA}.agents WHERE state <> 'deleted' ORDER BY created_at, id")
_ROW = text(
    f"SELECT id, name, state, current_version FROM {SCHEMA}.agents "
    "WHERE id = :id AND state <> 'deleted'"
)
_VERSIONS = text(
    f"SELECT version, definition, release_generation FROM {SCHEMA}.agent_versions "
    "WHERE agent_id = :id ORDER BY version"
)


def _doc(row: Any, versions: list[Any]) -> AgentDefinitionDoc:
    live = row.current_version if row.state == "published" else None
    return AgentDefinitionDoc(
        agent_id=from_uuid(row.id, "agt"),
        name=row.name,
        current_version=None if live is None else int(live),
        versions=tuple(
            AgentVersionDoc(
                version=int(v.version),
                definition=recorded(FrozenAgent.model_validate(v.definition), v.release_generation),
            )
            for v in versions
        ),
    )


async def export_agents(
    engine: AsyncEngine, ctx: TenantContext
) -> AsyncIterator[AgentDefinitionDoc]:
    """Every agent of ``ctx``'s tenant that is not deleted, as a definition document, in creation
    order. An agent deleted between the listing and its read is left out."""
    async with scoped_transaction(engine, ctx) as conn:
        ids = [r.id for r in await conn.execute(_IDS)]
    for row_id in ids:
        async with scoped_transaction(engine, ctx) as conn:
            row = (await conn.execute(_ROW, {"id": row_id})).first()
            if row is None:
                continue
            versions = list(await conn.execute(_VERSIONS, {"id": row_id}))
        yield _doc(row, versions)
