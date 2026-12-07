# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M5's OAuth routes (contract M05 section 3, *Connections*; oaf-api#43): ``listOAuthApps``,
``createOAuthApp``, ``deleteOAuthApp``, ``startConnectionOAuth`` and ``completeConnectionOAuth``.

``completeConnectionOAuth`` takes **no credential** (R28): the browser returns from the provider
with only ``state`` and ``code`` (or ``error``), and the flow row the state names is the authority,
consumed once. It is mounted like every other route, so the gateway's per-address limit applies.
Its answer is a redirect to the ``redirect_after`` recorded at the start, which ``start`` checked
against the installation's UI origins; every refusal is the contract's error, never a redirect.
"""

from typing import Annotated

from fastapi import APIRouter, Depends, Query, Response
from fastapi.responses import RedirectResponse
from oaf_kernel.context import TenantContext, current_context
from oaf_kernel.pagination import PageParams, page_params
from pydantic import Field

from oaf_api.m05_tools.oauth import OAuthService
from oaf_api.m05_tools.types import (
    CreateOAuthAppRequest,
    OAuthApp,
    OAuthAppPage,
    StartConnectionOAuthRequest,
    StartConnectionOAuthResponse,
)
from oaf_api.m12_outside_doors.gateway import ApiGateway

__all__ = ["install_oauth_routes", "oauth_router"]

Ctx = Annotated[TenantContext, Depends(current_context)]
Params = Annotated[PageParams, Depends(page_params)]
ConnectionId = Annotated[str, Field(max_length=80)]
AppId = Annotated[str, Field(max_length=80)]


def oauth_router(oauth: OAuthService) -> APIRouter:
    router = APIRouter(tags=["tools"])

    @router.get("/oauth-apps", operation_id="listOAuthApps", response_model=OAuthAppPage)
    async def list_oauth_apps(ctx: Ctx, params: Params) -> OAuthAppPage:
        page = await oauth.list_apps(ctx, params)
        return OAuthAppPage(items=page.items, next_cursor=page.next_cursor)

    @router.post(
        "/oauth-apps", operation_id="createOAuthApp", status_code=201, response_model=OAuthApp
    )
    async def create_oauth_app(ctx: Ctx, body: CreateOAuthAppRequest) -> OAuthApp:
        """The client secret goes to the vault and is never answered back."""
        return await oauth.create_app(ctx, body)

    @router.delete(
        "/oauth-apps/{oauth_app_id}",
        operation_id="deleteOAuthApp",
        status_code=204,
        response_class=Response,
    )
    async def delete_oauth_app(ctx: Ctx, oauth_app_id: AppId) -> Response:
        await oauth.delete_app(ctx, oauth_app_id)
        return Response(status_code=204)

    @router.post(
        "/connections/{connection_id}/oauth/start",
        operation_id="startConnectionOAuth",
        response_model=StartConnectionOAuthResponse,
    )
    async def start_connection_oauth(
        ctx: Ctx, connection_id: ConnectionId, body: StartConnectionOAuthRequest
    ) -> StartConnectionOAuthResponse:
        """``oauth_app`` is ``tenant`` in phase 3 (P3S-2)."""
        url = await oauth.start(ctx, connection_id, body)
        return StartConnectionOAuthResponse(authorize_url=url)

    @router.get(
        "/connections/oauth/callback",
        operation_id="completeConnectionOAuth",
        status_code=302,
        response_class=RedirectResponse,
    )
    async def complete_connection_oauth(
        state: Annotated[str | None, Query(max_length=512)] = None,
        code: Annotated[str | None, Query(max_length=4096)] = None,
        error: Annotated[str | None, Query(max_length=200)] = None,
    ) -> RedirectResponse:
        """No credential: the flow the state names, consumed once (R28)."""
        done = await oauth.complete(state, code, error)
        return RedirectResponse(done.redirect_to, status_code=302)

    return router


def install_oauth_routes(gateway: ApiGateway, oauth: OAuthService) -> None:
    gateway.mount("m05_tools", oauth_router(oauth))
