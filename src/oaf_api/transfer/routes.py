# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The three definition-transfer routes (oaf-api#98).

None of them takes an id in its path: the export names its definitions in the body, and both
import routes carry the file. So there is no cross-tenant path id to walk here -- the ids the
export body names are read through M6 and M8, which answer another workspace's as missing.
"""

from typing import Annotated

from fastapi import APIRouter, Depends
from oaf_kernel.context import TenantContext, current_context

from oaf_api.m12_outside_doors.gateway import ApiGateway
from oaf_api.transfer.service import Transfers
from oaf_api.transfer.types import (
    DefinitionBundle,
    DefinitionImportPreview,
    ExportDefinitionsRequest,
    ImportDefinitionsRequest,
    ImportedDefinitions,
    PreviewDefinitionImportRequest,
)

__all__ = ["install_transfer", "transfer_router"]

Ctx = Annotated[TenantContext, Depends(current_context)]


def transfer_router(transfers: Transfers) -> APIRouter:
    router = APIRouter(tags=["definitions"])

    @router.post(
        "/definitions/export",
        operation_id="exportDefinitions",
        response_model=DefinitionBundle,
    )
    async def export_definitions(ctx: Ctx, body: ExportDefinitionsRequest) -> DefinitionBundle:
        """One JSON file holding the current draft of each agent and workflow named, and of what
        they depend on: the agents a workflow uses, child agents, sub-workflows and the error
        workflow.

        **The file holds no secret the platform keeps, and no id of a connection, a provider, a
        file, a person or a workspace.** A connection becomes a named blank with its kind, a model
        becomes its name and its provider's kind, and inside the file the definitions refer to
        each other by local name. What a **person typed** is a different matter and is copied as
        it is: see the paragraph below. Knowledge files, pictures, notes, conversation memory,
        run history, tests, pinned samples and published versions are left out, and each item
        lists what was.

        Each item also lists where it carries values a person typed free text into -- a workflow's
        variables, a step's tool settings -- **because those are copied exactly as they are and a
        password may be in one**, and the file is about to be shared. The list is where to look,
        not a guarantee about the rest: any text field can hold anything.
        """
        return await transfers.export_definitions(ctx, body.agent_ids, body.workflow_ids)

    @router.post(
        "/definitions/import/preview",
        operation_id="previewDefinitionImport",
        response_model=DefinitionImportPreview,
    )
    async def preview_definition_import(
        ctx: Ctx, body: PreviewDefinitionImportRequest
    ) -> DefinitionImportPreview:
        """Read a file, check it, and answer what the import would make, the blanks to fill, and
        any tool or step kind this install does not have. Nothing is written.

        ``missing`` is not empty means ``importDefinitions`` will refuse this file. A file whose
        ``format_version`` this release does not read, one whose JSON is over the size limit, one
        nested deeper than the limit, and one carrying an identifier of the install it came from
        are each refused here. **The size limit is on the file, measured as its canonical JSON,
        and is not a cap on the bytes a client may send**, which no route of this process has.
        """
        return await transfers.preview_import(ctx, body.bundle)

    @router.post(
        "/definitions/import",
        operation_id="importDefinitions",
        status_code=201,
        response_model=ImportedDefinitions,
    )
    async def import_definitions(ctx: Ctx, body: ImportDefinitionsRequest) -> ImportedDefinitions:
        """Create a draft for everything the file holds, or create nothing.

        It never publishes and never changes something that is already there. Every blank the file
        lists must be answered and nothing else may be. When any part fails, this call deletes
        what it created; a delete the platform itself refuses is logged, so the one case that
        leaves a draft behind is a database that has stopped answering mid-import.

        An agent type (`specialisation`) this install does not list is dropped rather than
        refused: it only seeds the prompt, the guidelines and the examples, which the file's own
        draft then replaces, so the label is all that is lost.
        """
        return await transfers.import_definitions(ctx, body.bundle, body.connections, body.models)

    return router


def install_transfer(gateway: ApiGateway, transfers: Transfers) -> None:
    gateway.mount("definitions", transfer_router(transfers))
