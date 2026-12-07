# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M5's MCP server routes (contract M05 section 3 *MCP servers*; oaf-api#44). The paths, methods
and operationIds are that table's; ``read_tools`` is the additive field of P3S-5 (C80).

**No request names a tenant.** ``{mcp_server_id}`` names a server inside the caller's tenant, which
the tenant wall alone decides; another tenant's server is ``mcp_server.not_found``.

``registerMcpServer`` answers 201 with the server as imported: the listing is fetched before the
answer (its two failures are this operation's own codes), so the status is ``ok``, not
``importing``.
"""

from typing import Annotated

from fastapi import APIRouter, Depends, Response
from oaf_kernel.context import TenantContext, current_context
from oaf_kernel.pagination import PageParams, page_params
from pydantic import Field

from oaf_api.m05_tools.mcp import (
    McpServer,
    McpServerDetail,
    McpServerPage,
    McpServers,
    McpSnapshot,
    RegisterMcpServerRequest,
)
from oaf_api.m12_outside_doors.gateway import ApiGateway

__all__ = ["install_mcp_routes", "mcp_router"]

Ctx = Annotated[TenantContext, Depends(current_context)]
Params = Annotated[PageParams, Depends(page_params)]
ServerId = Annotated[str, Field(max_length=80)]


def mcp_router(servers: McpServers) -> APIRouter:
    router = APIRouter(tags=["tools"])

    @router.post(
        "/mcp-servers",
        operation_id="registerMcpServer",
        status_code=201,
        response_model=McpServer,
    )
    async def register_mcp_server(ctx: Ctx, body: RegisterMcpServerRequest) -> McpServer:
        """Fetches ``tools/list`` through the egress proxy and imports each tool as an immutable
        schema version; ``write_act`` unless named in ``read_tools``."""
        return await servers.register(ctx, body)

    @router.get("/mcp-servers", operation_id="listMcpServers", response_model=McpServerPage)
    async def list_mcp_servers(ctx: Ctx, params: Params) -> McpServerPage:
        return await servers.list_servers(ctx, params)

    @router.get(
        "/mcp-servers/{mcp_server_id}",
        operation_id="getMcpServer",
        response_model=McpServerDetail,
    )
    async def get_mcp_server(ctx: Ctx, mcp_server_id: ServerId) -> McpServerDetail:
        return await servers.get_server(ctx, mcp_server_id)

    @router.post(
        "/mcp-servers/{mcp_server_id}/refresh",
        operation_id="refreshMcpServer",
        response_model=McpSnapshot,
    )
    async def refresh_mcp_server(ctx: Ctx, mcp_server_id: ServerId) -> McpSnapshot:
        """A new snapshot: changed tools get a new schema version; pinned versions are unchanged."""
        return await servers.refresh(ctx, mcp_server_id)

    @router.delete(
        "/mcp-servers/{mcp_server_id}",
        operation_id="deleteMcpServer",
        status_code=204,
        response_class=Response,
    )
    async def delete_mcp_server(ctx: Ctx, mcp_server_id: ServerId) -> Response:
        """Withdraws the server and its tools from the catalogue; pinned versions stay readable."""
        await servers.delete(ctx, mcp_server_id)
        return Response(status_code=204)

    return router


def install_mcp_routes(gateway: ApiGateway, servers: McpServers) -> None:
    gateway.mount("m05_tools", mcp_router(servers))
