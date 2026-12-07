# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M13's notification-channel and Mattermost-adapter routes (contract M13 section 3; oaf-api#63).

Thin handlers over ``Notifications``, which checks the credential kind and M1's permission itself.
Paths, operation ids and shapes are the contract's table and the UI's ``openapi/pending.json``.
The two Telegram operations arrive with the Telegram adapter.
"""

from typing import Annotated

from fastapi import APIRouter, Depends, FastAPI, Request, Response
from oaf_kernel.context import TenantContext, current_context
from oaf_kernel.contracts.m13_observability import (
    ChatChannelKind,
    MattermostAdapter,
    MattermostAdapterIn,
    NotificationChannel,
)
from oaf_kernel.pagination import Page, PageParams, page_params
from pydantic import BaseModel, ConfigDict, Field, SecretStr

from oaf_api.m12_outside_doors.gateway import ApiGateway
from oaf_api.m13_observability.notify import Notifications

router = APIRouter(tags=["observability"])

Ctx = Annotated[TenantContext, Depends(current_context)]
Params = Annotated[PageParams, Depends(page_params)]


def _notifications(request: Request) -> Notifications:
    service: Notifications = request.app.state.notifications
    return service


Service = Annotated[Notifications, Depends(_notifications)]


class NotificationChannelPage(Page[NotificationChannel]):
    """``listMyNotificationChannels``'s response (named for the reason ``AlertPage`` is)."""

    model_config = ConfigDict(title="NotificationChannelPage")


class NotificationChannelCreate(BaseModel):
    """A chat channel to add: a Mattermost username on the workspace's server. A one-time code is
    sent there; the channel receives nothing else until it is verified."""

    model_config = ConfigDict(extra="forbid")

    kind: ChatChannelKind
    address: str = Field(min_length=1, max_length=64)


class NotificationChannelVerify(BaseModel):
    model_config = ConfigDict(extra="forbid")

    code: str = Field(min_length=1, max_length=16)


class MattermostAdapterUpdate(BaseModel):
    """The workspace's Mattermost server and bot token. The token is write-only and may be left
    out only when the server address is unchanged."""

    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    server_url: str = Field(min_length=1, max_length=2048)
    bot_token: SecretStr | None = Field(default=None, max_length=512)


@router.get(
    "/me/notification-channels",
    operation_id="listMyNotificationChannels",
    response_model=NotificationChannelPage,
)
async def list_my_notification_channels(
    ctx: Ctx, params: Params, service: Service
) -> Page[NotificationChannel]:
    return await service.list_my_notification_channels(ctx, params)


@router.post("/me/notification-channels", operation_id="addMyNotificationChannel", status_code=201)
async def add_my_notification_channel(
    ctx: Ctx, body: NotificationChannelCreate, service: Service
) -> NotificationChannel:
    return await service.add_my_notification_channel(ctx, body.kind, body.address)


@router.delete(
    "/me/notification-channels/{channel_id}",
    operation_id="removeMyNotificationChannel",
    status_code=204,
)
async def remove_my_notification_channel(ctx: Ctx, channel_id: str, service: Service) -> Response:
    await service.remove_my_notification_channel(ctx, channel_id)
    return Response(status_code=204)


@router.post(
    "/me/notification-channels/{channel_id}/verify",
    operation_id="verifyMyNotificationChannel",
)
async def verify_my_notification_channel(
    ctx: Ctx, channel_id: str, body: NotificationChannelVerify, service: Service
) -> NotificationChannel:
    return await service.verify_my_notification_channel(ctx, channel_id, body.code)


@router.get("/settings/notifications/mattermost", operation_id="getMattermostAdapter")
async def get_mattermost_adapter(ctx: Ctx, service: Service) -> MattermostAdapter:
    return await service.get_mattermost_adapter(ctx)


@router.put("/settings/notifications/mattermost", operation_id="configureMattermostAdapter")
async def configure_mattermost_adapter(
    ctx: Ctx, body: MattermostAdapterUpdate, service: Service
) -> MattermostAdapter:
    return await service.configure_mattermost_adapter(
        ctx, MattermostAdapterIn(server_url=body.server_url, bot_token=body.bot_token)
    )


def install_notifications(app: FastAPI, gateway: ApiGateway, notifications: Notifications) -> None:
    """Serve the channel and adapter routes through ``gateway`` (its prefix and gate)."""
    app.state.notifications = notifications
    gateway.mount("m13_observability", router)
