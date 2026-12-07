# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The Mattermost adapter (contract M13 section 3 *Chat adapters and channel verification*,
P4S-31; oaf-api#63).

**Every request goes through ``M10.proxy_fetch``** (R18): M13 never opens a socket to the address a
tenant admin typed. The bot token travels only in ``injected_headers``, which the proxy drops on any
hop to another origin, and every request targets the ``server_url`` the caller hands in -- the one
saved in the same ``mattermost_settings`` row as the token's secret id, so a stored token is never
sent to a server it was not entered for.

**Route kinds.** The token check and a verification code ride ``key_test``, the kind the API
process owns for a ``session`` or ``api_key``: the check is exactly a key test, and a code is sent
under the member's own session. A pending action's delivery rides ``chat_delivery``
(oaf-kernel#231), the kind M10 admits from the API under the ``run`` that owns the action; M10
sends it as one POST with no redirect, so neither the token nor a message carrying an approval
link reaches a server the tenant did not save.

**A verification code is four calls.** Mattermost posts only to a channel id, so a message to a
username resolves the bot (``users/me``), the user (``users/username/<name>``), opens the direct
channel between them (``channels/direct``) and posts (``posts``). The user id the code went to is
returned, and M13 keeps it with the channel.

**A delivery is two POSTs** (``channels/direct`` with the bot's and the recipient's ids, then
``posts``): ``chat_delivery`` admits nothing but POST, so the bot's id is the one read when the
adapter was configured and the recipient's is the one the verified code went to -- never a username
resolved again, which could by then name somebody else. Any refusal or unreachable step is
:class:`ChatUnavailable`; the reason is never the service's text, which nobody here logs.
"""

import base64
import json
from typing import Any, Final
from urllib.parse import quote, urlsplit

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m10_runner import EgressFetch, OutboundRequest, OutboundResponse
from oaf_kernel.errors import ApiError
from pydantic import SecretStr, ValidationError

#: The route kind of the token check and of a verification code (see the module docstring).
ROUTE_KIND: Final = "key_test"
#: The route kind of a pending action's delivery, under the run that owns it (oaf-kernel#231).
DELIVERY_ROUTE_KIND: Final = "chat_delivery"
#: A Mattermost username: lower-case letters, digits and ``.``, ``-``, ``_`` (the service's rule).
USERNAME_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789.-_")
#: A Mattermost id: 26 lower-case letters and digits.
ID_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789")
USER_ID_LENGTH = 26


class ChatUnavailable(Exception):
    """The service refused or could not be reached. Carries no upstream text."""


def normalise_server_url(value: str) -> str | None:
    """``https://host[:port][/path]`` (https only) with no trailing slash, query, fragment or
    user part; ``None`` for anything else."""
    candidate = value.strip().rstrip("/")
    try:
        parts = urlsplit(candidate)
    except ValueError:
        return None
    if parts.scheme != "https" or not parts.hostname:
        return None
    if parts.query or parts.fragment or "@" in parts.netloc or candidate.endswith("#"):
        return None
    try:
        OutboundRequest(method="GET", url=candidate + "/api/v4/users/me", route_kind=ROUTE_KIND)
    except ValidationError:
        return None
    return candidate


def valid_username(address: str) -> bool:
    return 1 <= len(address) <= 64 and set(address) <= USERNAME_CHARS


def _user_id(value: Any) -> str:
    """A Mattermost user id (26 lower-case letters and digits) from an answer, or refused."""
    found = value.get("id") if isinstance(value, dict) else None
    if not isinstance(found, str) or len(found) != USER_ID_LENGTH or not set(found) <= ID_CHARS:
        raise ChatUnavailable()
    return found


class MattermostClient:
    """The four requests M13 makes, each through ``egress`` under the caller's own context."""

    def __init__(self, egress: EgressFetch) -> None:
        self._egress = egress

    async def _call(
        self,
        ctx: TenantContext,
        method: str,
        url: str,
        token: SecretStr,
        body: dict[str, Any] | list[Any] | None = None,
        route_kind: str = ROUTE_KIND,
    ) -> Any:
        headers = {"accept": "application/json"}
        if body is not None:
            headers["content-type"] = "application/json"
        try:
            request = OutboundRequest(
                method=method,  # type: ignore[arg-type]
                url=url,
                route_kind=route_kind,  # type: ignore[arg-type]
                headers=headers,
                injected_headers={"authorization": SecretStr(f"Bearer {token.get_secret_value()}")},
                # Base64 on the way in: the field decodes it (M10's wire form for a body).
                body=None if body is None else base64.b64encode(json.dumps(body).encode()),
            )
        except ValidationError:
            raise ChatUnavailable() from None
        try:
            response: OutboundResponse = await self._egress.proxy_fetch(ctx, request)
        except ApiError:
            raise ChatUnavailable() from None
        if not 200 <= response.status < 300:
            raise ChatUnavailable()
        try:
            return json.loads(response.body or b"null")
        except ValueError:
            raise ChatUnavailable() from None

    async def check_token(self, ctx: TenantContext, server_url: str, token: SecretStr) -> str:
        """``GET /api/v4/users/me`` once at ``server_url``: the token is a live bot's. Answers the
        bot's user id, which a delivery posts with."""
        return _user_id(await self._call(ctx, "GET", f"{server_url}/api/v4/users/me", token))

    async def send(
        self, ctx: TenantContext, server_url: str, token: SecretStr, username: str, message: str
    ) -> str:
        """A direct message from the bot to ``username`` on ``server_url``; answers the user id it
        went to."""
        if not valid_username(username):
            raise ChatUnavailable()
        bot_id = _user_id(await self._call(ctx, "GET", f"{server_url}/api/v4/users/me", token))
        user_id = _user_id(
            await self._call(
                ctx, "GET", f"{server_url}/api/v4/users/username/{quote(username, safe='')}", token
            )
        )
        await self._post(ctx, server_url, token, bot_id, user_id, message, ROUTE_KIND)
        return user_id

    async def deliver(
        self,
        ctx: TenantContext,
        server_url: str,
        token: SecretStr,
        bot_id: str,
        user_id: str,
        message: str,
    ) -> None:
        """A pending action's message, from the bot to the user id a verified code went to, under
        route kind ``chat_delivery``: two POSTs and nothing else."""
        await self._post(ctx, server_url, token, bot_id, user_id, message, DELIVERY_ROUTE_KIND)

    async def _post(
        self,
        ctx: TenantContext,
        server_url: str,
        token: SecretStr,
        bot_id: str,
        user_id: str,
        message: str,
        route_kind: str,
    ) -> None:
        channel = await self._call(
            ctx,
            "POST",
            f"{server_url}/api/v4/channels/direct",
            token,
            [bot_id, user_id],
            route_kind,
        )
        channel_id = channel.get("id") if isinstance(channel, dict) else None
        if not isinstance(channel_id, str):
            raise ChatUnavailable()
        await self._call(
            ctx,
            "POST",
            f"{server_url}/api/v4/posts",
            token,
            {"channel_id": channel_id, "message": message},
            route_kind,
        )
