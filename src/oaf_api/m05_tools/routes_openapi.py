# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M5's OpenAPI import routes (contract M05 section 3 *OpenAPI imports*; oaf-api#66). The paths,
methods and operationIds are that table's; ``document_url`` and ``name`` are additive fields (the
rulings in oaf-api#66's pull request).

**No request names a tenant.** ``{openapi_import_id}`` names an import inside the caller's tenant,
which the tenant wall alone decides; another tenant's import is ``openapi_import.not_found``.

``createOpenApiImport`` answers 201 with the import as stored: the document is read and parsed
before the answer, so its first snapshot and tools exist when it returns. It and
``setOpenApiImportOperations`` require ``expected_digest``, the ``document_digest`` that
``previewOpenApiDocument`` answered (M05 B4, OpenAgenticFramework#598): an import is of exactly the
bytes a person previewed.
"""

from typing import Annotated

from fastapi import APIRouter, Depends, Response
from oaf_kernel.context import TenantContext, current_context
from oaf_kernel.pagination import PageParams, page_params
from pydantic import Field

from oaf_api.m05_tools.openapi_import import (
    CreateOpenApiImportRequest,
    OpenApiImport,
    OpenApiImportPage,
    OpenApiImports,
    OpenApiPreview,
    OpenApiSnapshot,
    PreviewOpenApiDocumentRequest,
    SetOpenApiImportOperationsRequest,
)
from oaf_api.m12_outside_doors.gateway import ApiGateway

__all__ = ["install_openapi_import_routes", "openapi_import_router"]

Ctx = Annotated[TenantContext, Depends(current_context)]
Params = Annotated[PageParams, Depends(page_params)]
ImportId = Annotated[str, Field(max_length=80)]


def openapi_import_router(imports: OpenApiImports) -> APIRouter:
    router = APIRouter(tags=["tools"])

    @router.post(
        "/openapi-imports",
        operation_id="createOpenApiImport",
        status_code=201,
        response_model=OpenApiImport,
    )
    async def create_openapi_import(ctx: Ctx, body: CreateOpenApiImportRequest) -> OpenApiImport:
        """Reads the document (an uploaded file, or a URL fetched through the egress proxy) and
        imports each chosen operation as a tool: ``read`` for GET and HEAD, ``write_act``
        otherwise."""
        return await imports.create(ctx, body)

    @router.post(
        "/openapi-imports/preview",
        operation_id="previewOpenApiDocument",
        response_model=OpenApiPreview,
    )
    async def preview_openapi_document(
        ctx: Ctx, body: PreviewOpenApiDocumentRequest
    ) -> OpenApiPreview:
        """Reads the document as an import would and lists its operations with the digest of the
        bytes read, which an import must send back as ``expected_digest``. Stores nothing."""
        return await imports.preview(ctx, body)

    @router.get(
        "/openapi-imports", operation_id="listOpenApiImports", response_model=OpenApiImportPage
    )
    async def list_openapi_imports(ctx: Ctx, params: Params) -> OpenApiImportPage:
        return await imports.list_imports(ctx, params)

    @router.get(
        "/openapi-imports/{openapi_import_id}",
        operation_id="getOpenApiImport",
        response_model=OpenApiImport,
    )
    async def get_openapi_import(ctx: Ctx, openapi_import_id: ImportId) -> OpenApiImport:
        return await imports.get_import(ctx, openapi_import_id)

    @router.put(
        "/openapi-imports/{openapi_import_id}/operations",
        operation_id="setOpenApiImportOperations",
        response_model=OpenApiSnapshot,
    )
    async def set_openapi_import_operations(
        ctx: Ctx, openapi_import_id: ImportId, body: SetOpenApiImportOperationsRequest
    ) -> OpenApiSnapshot:
        """A new snapshot of the chosen operations; pinned versions are unchanged."""
        return await imports.set_operations(ctx, openapi_import_id, body)

    @router.delete(
        "/openapi-imports/{openapi_import_id}",
        operation_id="deleteOpenApiImport",
        status_code=204,
        response_class=Response,
    )
    async def delete_openapi_import(ctx: Ctx, openapi_import_id: ImportId) -> Response:
        """Withdraws the import and its tools from the catalogue; pinned versions stay readable."""
        await imports.delete(ctx, openapi_import_id)
        return Response(status_code=204)

    return router


def install_openapi_import_routes(gateway: ApiGateway, imports: OpenApiImports) -> None:
    gateway.mount("m05_tools", openapi_import_router(imports))
