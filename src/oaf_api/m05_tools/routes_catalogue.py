# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M5's API catalogue routes (contract M05 section 3 *API catalogue*, OpenAgenticFramework#598
part B). The paths, methods and operationIds are that table's.

**No request names a tenant.** ``{slug}`` names an installation catalogue entry; every answer is
the caller's workspace's view of it (its setting and its imports), which the tenant wall decides.
"""

from typing import Annotated

from fastapi import APIRouter, Depends, Query
from oaf_kernel.context import TenantContext, current_context
from oaf_kernel.contracts.m05_tools import (
    SLUG_PATTERN,
    ApiCatalogueEntry,
    ApiCatalogueEntryDetail,
    ApiCatalogueSettingsIn,
    CatalogueImportIn,
)
from oaf_kernel.pagination import Page, PageParams, page_params
from pydantic import ConfigDict, Field

from oaf_api.m05_tools.api_catalogue import PostgresApiCatalogue
from oaf_api.m05_tools.openapi_import import OpenApiImport, OpenApiImports
from oaf_api.m12_outside_doors.gateway import ApiGateway

__all__ = ["api_catalogue_router", "install_api_catalogue_routes"]

Ctx = Annotated[TenantContext, Depends(current_context)]
Params = Annotated[PageParams, Depends(page_params)]
Slug = Annotated[str, Field(max_length=63, pattern=SLUG_PATTERN)]


class ApiCatalogueEntryPage(Page[ApiCatalogueEntry]):
    """``listApiCatalogue``' response."""

    model_config = ConfigDict(title="ApiCatalogueEntryPage")


def api_catalogue_router(catalogue: PostgresApiCatalogue, imports: OpenApiImports) -> APIRouter:
    router = APIRouter(tags=["tools"])

    @router.get(
        "/api-catalogue", operation_id="listApiCatalogue", response_model=ApiCatalogueEntryPage
    )
    async def list_api_catalogue(
        ctx: Ctx,
        params: Params,
        q: Annotated[str | None, Query(min_length=1, max_length=200)] = None,
    ) -> ApiCatalogueEntryPage:
        """The curated APIs the workspace can add as tools; ``q`` matches any of its words."""
        page = await catalogue.list_entries(ctx, q, params)
        return ApiCatalogueEntryPage(items=page.items, next_cursor=page.next_cursor)

    @router.get(
        "/api-catalogue/{slug}",
        operation_id="getApiCatalogueEntry",
        response_model=ApiCatalogueEntryDetail,
    )
    async def get_api_catalogue_entry(ctx: Ctx, slug: Slug) -> ApiCatalogueEntryDetail:
        return await catalogue.get_entry(ctx, slug)

    @router.post(
        "/api-catalogue/{slug}/import",
        operation_id="importApiFromCatalogue",
        response_model=OpenApiImport,
    )
    async def import_api_from_catalogue(
        ctx: Ctx, slug: Slug, body: CatalogueImportIn
    ) -> OpenApiImport:
        """The workspace's one import of this entry for this connection (or none), created or
        extended with the chosen operations. From the assistant's run it needs the person's
        approval of exactly this import (``approved_action_id``)."""
        import_id = await catalogue.import_entry(ctx, slug, body)
        return await imports.stored(ctx, import_id)

    @router.put(
        "/api-catalogue/{slug}/settings",
        operation_id="updateApiCatalogueEntrySettings",
        response_model=ApiCatalogueEntry,
    )
    async def update_api_catalogue_entry_settings(
        ctx: Ctx, slug: Slug, body: ApiCatalogueSettingsIn
    ) -> ApiCatalogueEntry:
        """A tenant admin turns the entry on or off for the workspace. Versions already
        published keep running as pinned: this is not a stop button."""
        return await catalogue.update_settings(ctx, slug, body)

    return router


def install_api_catalogue_routes(
    gateway: ApiGateway, catalogue: PostgresApiCatalogue, imports: OpenApiImports
) -> None:
    gateway.mount("m05_tools", api_catalogue_router(catalogue, imports))
