# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M8's half of the owner export (contract M08 section 2, ``export_for_tenant``; design 6.2;
oaf-api#61).

M2's tenant export asks every module for the workspace's data under the owner's own credential
and writes one archive line per document. M8's documents are ``WorkflowDefinitionDoc``: one per
workflow that is not deleted, with the draft (graph and settings) and **every** published version
as it was frozen, oldest first.

**Never a secret, by construction.** A workflow names connections by **id** (a node's
``connection_id``, a frozen version's ``bound_connections``) and never holds a credential: M8 has
no secret column (rules 6), so the document is the rows as they are.
``test_export_for_tenant_contains_no_secret`` plants a connection holding a secret and checks the
archive carries its id and not its value.

**Only the caller's tenant.** Every read is behind the tenant wall in a ``scoped_transaction`` with
the owner's context; no query names a tenant. One short transaction lists the workflows, then one
per workflow reads it and its versions, so nothing is held open while the consumer writes a line.
"""

from collections.abc import AsyncIterator
from typing import Any

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m08_workflows import (
    FrozenWorkflow,
    WorkflowDefinitionDoc,
    WorkflowGraph,
    WorkflowSettings,
)
from oaf_kernel.db import scoped_transaction
from oaf_kernel.ids import from_uuid
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from oaf_api.m05_tools.release_generations import recorded

SCHEMA = "m08_workflows"

_IDS = text(f"SELECT id FROM {SCHEMA}.workflows WHERE state <> 'deleted' ORDER BY created_at, id")
_ROW = text(
    f"SELECT id, name, description, graph, settings FROM {SCHEMA}.workflows "
    "WHERE id = :id AND state <> 'deleted'"
)
_VERSIONS = text(
    f"SELECT frozen, release_generation FROM {SCHEMA}.workflow_versions "
    "WHERE workflow_id = :id ORDER BY version"
)


def _doc(row: Any, versions: list[Any]) -> WorkflowDefinitionDoc:
    return WorkflowDefinitionDoc(
        workflow_id=from_uuid(row.id, "wf"),
        name=row.name,
        description=row.description,
        draft=WorkflowGraph.model_validate(row.graph),
        settings=WorkflowSettings.model_validate(row.settings),
        versions=[
            recorded(FrozenWorkflow.model_validate(v.frozen), v.release_generation)
            for v in versions
        ],
    )


async def export_workflows(
    engine: AsyncEngine, ctx: TenantContext
) -> AsyncIterator[WorkflowDefinitionDoc]:
    """Every workflow of ``ctx``'s tenant that is not deleted, as a definition document, in
    creation order. A workflow deleted between the listing and its read is left out."""
    async with scoped_transaction(engine, ctx) as conn:
        ids = [r.id for r in await conn.execute(_IDS)]
    for row_id in ids:
        async with scoped_transaction(engine, ctx) as conn:
            row = (await conn.execute(_ROW, {"id": row_id})).first()
            if row is None:
                continue
            versions = list(await conn.execute(_VERSIONS, {"id": row_id}))
        yield _doc(row, versions)
