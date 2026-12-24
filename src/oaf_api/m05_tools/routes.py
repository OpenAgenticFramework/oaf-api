# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M5's public routes for slice 2 (contract M05 section 3, *Tools* and *Connections*). The paths,
methods and operationIds are those tables'; nothing here invents one.

**No request names a tenant.** Every handler acts in the tenant the resolver derived from the
credential; ``{connection_id}`` names an object inside that tenant and ``{tool_id}`` a tool of the
installation's built-in catalogue, so M5 adds no entry to the contracts README's tenant-naming
allowlist and ``check_openapi`` holds without one.

**A token is write-only.** ``secret.token`` is a ``SecretStr``, so the generated document marks it
``writeOnly``, and no response model here carries a token or the vault handle of one (rules 6).

**Fifteen routes here, and the rest of section 3 elsewhere or later.** ``getToolVersion`` joined
slice 2's seven with the registry (oaf-api#41), whose extension package and trust policy routes
are ``routes_packages.py`` and ``routes_trust.py``; ``updateConnection``,
``replaceConnectionSecret`` and ``testConnection`` joined with the connections (oaf-api#42). The
OAuth routes and apps (oaf-api#43), MCP servers (oaf-api#44) and OpenAPI imports (phase 4) each
stay with their own task. ``listConnectionAssignments`` and ``listTargetConnections`` joined with
release 1 of secret assignments (OpenAgenticFramework#671), ``assignConnection`` and
``unassignConnection`` with release 2.
"""

from typing import Annotated, cast

from fastapi import APIRouter, Depends, Path, Query, Response
from oaf_kernel.context import TenantContext, current_context
from oaf_kernel.contracts.m05_tools import (
    AssignmentTarget,
    AssignmentTargetKind,
    ConnectionAssignment,
    ConnectionStatus,
    ToolDescriptor,
    ToolEffect,
    ToolQuery,
    ToolRef,
    ToolSource,
)
from oaf_kernel.pagination import PageParams, page_params
from pydantic import Field

from oaf_api.m05_tools.catalogue import PostgresToolCatalogue
from oaf_api.m05_tools.service import PostgresConnections
from oaf_api.m05_tools.types import (
    Connection,
    ConnectionAssignmentPage,
    ConnectionKindPage,
    ConnectionPage,
    ConnectionTest,
    CreateConnectionRequest,
    ReplaceConnectionSecretRequest,
    TargetConnectionPage,
    Tool,
    ToolSummary,
    ToolSummaryPage,
    UpdateConnectionRequest,
)
from oaf_api.m12_outside_doors.gateway import ApiGateway

__all__ = ["install_tools", "tools_router"]

Ctx = Annotated[TenantContext, Depends(current_context)]
Params = Annotated[PageParams, Depends(page_params)]
ConnectionId = Annotated[str, Field(max_length=80)]
ToolId = Annotated[str, Field(max_length=120)]
TargetId = Annotated[str, Path(min_length=1, max_length=80)]
_SLUG = "^[a-z][a-z0-9_]{0,59}$"


def tools_router(connections: PostgresConnections, catalogue: PostgresToolCatalogue) -> APIRouter:
    """The slice's tool and connection routes, mounted under ``/v1``."""
    router = APIRouter(tags=["tools"])

    @router.get("/tools", operation_id="listTools", response_model=ToolSummaryPage)
    async def list_tools(
        ctx: Ctx,
        params: Params,
        source: ToolSource | None = None,
        effect: ToolEffect | None = None,
        connection_kind: Annotated[str | None, Query(pattern=_SLUG)] = None,
        q: Annotated[str | None, Query(min_length=1, max_length=200)] = None,
        with_general: bool = False,
    ) -> ToolSummaryPage:
        """``q`` matches any of its words (M05 B7); ``with_general`` adds the general web tools
        that did not match, in ``general`` on the first page."""
        query = ToolQuery(
            source=source,
            effect=effect,
            connection_kind=connection_kind,
            q=q,
            with_general=with_general,
        )
        page = await catalogue.find_tools(ctx, query, params)
        # The catalogue builds each row as this document's ``ToolSummary``; the type of its
        # ``ToolList`` can only say the kernel's.
        return ToolSummaryPage(
            items=cast(list[ToolSummary], page.items),
            next_cursor=page.next_cursor,
            general=cast(list[ToolSummary], page.general),
        )

    @router.get("/tools/{tool_id}", operation_id="getTool", response_model=Tool)
    async def get_tool(ctx: Ctx, tool_id: ToolId) -> Tool:
        """The newest schema version's descriptor, and every schema version of the tool."""
        latest = await catalogue.latest_tool(ctx, tool_id)
        versions = await catalogue.tool_versions(ctx, tool_id)
        return Tool(**latest.model_dump(), schema_versions=list(versions))

    @router.get(
        "/tools/{tool_id}/versions/{schema_version}",
        operation_id="getToolVersion",
        response_model=ToolDescriptor,
    )
    async def get_tool_version(
        ctx: Ctx, tool_id: ToolId, schema_version: Annotated[int, Path(ge=1, le=1_000_000)]
    ) -> ToolDescriptor:
        """One schema version's full descriptor (oaf-api#41)."""
        ref = ToolRef(tool_id=tool_id, schema_version=schema_version)
        return await catalogue.describe_tool(ctx, ref)

    @router.get(
        "/connection-kinds", operation_id="listConnectionKinds", response_model=ConnectionKindPage
    )
    async def list_connection_kinds(ctx: Ctx, params: Params) -> ConnectionKindPage:
        page = await connections.list_connection_kinds(ctx, params)
        return ConnectionKindPage(items=page.items, next_cursor=page.next_cursor)

    @router.get("/connections", operation_id="listConnections", response_model=ConnectionPage)
    async def list_connections(
        ctx: Ctx,
        params: Params,
        kind: Annotated[str | None, Query(pattern=_SLUG)] = None,
        status: ConnectionStatus | None = None,
    ) -> ConnectionPage:
        page = await connections.list_connections(ctx, kind, status, params)
        return ConnectionPage(items=page.items, next_cursor=page.next_cursor)

    @router.post(
        "/connections",
        operation_id="createConnection",
        status_code=201,
        response_model=Connection,
    )
    async def create_connection(ctx: Ctx, body: CreateConnectionRequest) -> Connection:
        """201 with the new connection, status ``untested``. The token goes to the vault and is
        never answered back, here or anywhere else."""
        return await connections.create(ctx, body)

    @router.get(
        "/connections/{connection_id}", operation_id="getConnection", response_model=Connection
    )
    async def get_connection(ctx: Ctx, connection_id: ConnectionId) -> Connection:
        """The connection, and what uses it (``used_by``: oaf-ui#138)."""
        return await connections.get_with_usage(ctx, connection_id)

    @router.patch(
        "/connections/{connection_id}", operation_id="updateConnection", response_model=Connection
    )
    async def update_connection(
        ctx: Ctx, connection_id: ConnectionId, body: UpdateConnectionRequest
    ) -> Connection:
        """``enters_box`` is a tenant admin's; ``secret_hosts`` and ``limits`` the creator's or a
        tenant admin's (R29)."""
        return await connections.update(ctx, connection_id, body)

    @router.put(
        "/connections/{connection_id}/secret",
        operation_id="replaceConnectionSecret",
        response_model=Connection,
    )
    async def replace_connection_secret(
        ctx: Ctx, connection_id: ConnectionId, body: ReplaceConnectionSecretRequest
    ) -> Connection:
        """The new secret goes to the vault under the same handle and is never answered back."""
        return await connections.replace_secret(ctx, connection_id, body)

    @router.post(
        "/connections/{connection_id}/test",
        operation_id="testConnection",
        response_model=ConnectionTest,
    )
    async def test_connection(ctx: Ctx, connection_id: ConnectionId) -> ConnectionTest:
        """A pass answers 200; any failure ``connection.test_failed`` (R18)."""
        return await connections.test(ctx, connection_id)

    @router.delete(
        "/connections/{connection_id}",
        operation_id="deleteConnection",
        status_code=204,
        response_class=Response,
    )
    async def delete_connection(ctx: Ctx, connection_id: ConnectionId) -> Response:
        """The token is removed from the vault with it."""
        await connections.delete(ctx, connection_id)
        return Response(status_code=204)

    @router.get(
        "/connections/{connection_id}/assignments",
        operation_id="listConnectionAssignments",
        response_model=ConnectionAssignmentPage,
    )
    async def list_connection_assignments(
        ctx: Ctx, connection_id: ConnectionId, params: Params
    ) -> ConnectionAssignmentPage:
        """The agents and workflows that may use a restricted connection (OpenAgenticFramework#671
        item 8), for who may read the connection, less the targets they may not read. An
        unrestricted connection has none."""
        page = await connections.list_connection_assignments(ctx, connection_id, params)
        return ConnectionAssignmentPage(items=page.items, next_cursor=page.next_cursor)

    @router.put(
        "/connections/{connection_id}/assignments/{target_kind}/{target_id}",
        operation_id="assignConnection",
        response_model=ConnectionAssignment,
    )
    async def assign_connection(
        ctx: Ctx,
        connection_id: ConnectionId,
        target_kind: AssignmentTargetKind,
        target_id: TargetId,
    ) -> ConnectionAssignment:
        """Let one agent or workflow use a restricted connection (OpenAgenticFramework#671 item
        7, release 2): a signed-in person, the connection's creator or a workspace admin, who may
        edit the target. Idempotent: an assignment that exists is answered as it is."""
        target = AssignmentTarget(target_kind=target_kind, target_id=target_id)
        return await connections.assign_connection(ctx, connection_id, target)

    @router.delete(
        "/connections/{connection_id}/assignments/{target_kind}/{target_id}",
        operation_id="unassignConnection",
        status_code=204,
        response_class=Response,
    )
    async def unassign_connection(
        ctx: Ctx,
        connection_id: ConnectionId,
        target_kind: AssignmentTargetKind,
        target_id: TargetId,
    ) -> Response:
        """Stop one agent or workflow using a restricted connection, from its next call (item 5).
        As ``assignConnection``, and nothing on the target. Idempotent."""
        target = AssignmentTarget(target_kind=target_kind, target_id=target_id)
        await connections.unassign_connection(ctx, connection_id, target)
        return Response(status_code=204)

    @router.get(
        "/connection-assignments",
        operation_id="listTargetConnections",
        response_model=TargetConnectionPage,
    )
    async def list_target_connections(
        ctx: Ctx,
        params: Params,
        target_kind: AssignmentTargetKind,
        target_id: Annotated[str, Query(min_length=1, max_length=80)],
    ) -> TargetConnectionPage:
        """The connections an agent or workflow is assigned or names (OpenAgenticFramework#671
        item 8), each with whether it is assigned and whether it is restricted, less those the
        caller may not read."""
        target = AssignmentTarget(target_kind=target_kind, target_id=target_id)
        page = await connections.list_target_connections(ctx, target, params)
        return TargetConnectionPage(items=page.items, next_cursor=page.next_cursor)

    return router


def install_tools(
    gateway: ApiGateway, connections: PostgresConnections, catalogue: PostgresToolCatalogue
) -> None:
    """Serve M5's routes through ``gateway``, which supplies the version prefix and the gate.

    Mounted rather than included, so no route here is reachable without a credential and none can
    drift out of the rate limits by being added some other way.
    """
    gateway.mount("m05_tools", tools_router(connections, catalogue))
