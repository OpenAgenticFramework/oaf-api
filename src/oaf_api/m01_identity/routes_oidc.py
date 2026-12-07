# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``startRedirectLogin`` and ``handleProviderCallback`` (M01 section 3), served by ``oaf-auth``.

Neither is a † endpoint: neither reads nor sets the refresh cookie. The callback in particular
**sets no cookie**: it is a ``GET`` the provider sends the browser to, and ADR 0009 point 4 has the
cookie set only by a UI-issued ``POST``. It answers a 302 to the recorded UI origin with the
one-time handoff code in the fragment, which the UI redeems with ``completeLogin``.

The redirect carries ``Cache-Control: no-store`` and ``Referrer-Policy: no-referrer``: the
``Location`` holds the handoff code, and neither a cache nor the next page's ``Referer`` should
keep a copy of the response that carried it.

The public document's declarations of both are the gateway's (``forwarded_auth``); this process
serves no document of its own.
"""

from typing import Annotated, Literal

from fastapi import APIRouter, Depends, FastAPI, Request
from fastapi.responses import RedirectResponse
from oaf_kernel.errors import ApiError
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from oaf_api.m01_identity.oidc import Provider, RedirectLogins

router = APIRouter(prefix="/v1/auth", tags=["auth"])


class StartRedirectLoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    provider: Literal["google", "microsoft", "oidc"]
    verifier_hash: str = Field(max_length=64)


class StartRedirectLoginResponse(BaseModel):
    redirect_url: str


def _logins(request: Request) -> RedirectLogins:
    """The redirect-login service, or 503 in a process built without one (no route to M3)."""
    logins: RedirectLogins | None = getattr(request.app.state, "redirect_logins", None)
    if logins is None:
        raise ApiError("platform.unavailable", status=503)
    return logins


Logins = Annotated[RedirectLogins, Depends(_logins)]


@router.post("/login/start", operation_id="startRedirectLogin")
async def start_redirect_login(request: Request, logins: Logins) -> StartRedirectLoginResponse:
    try:
        body = StartRedirectLoginRequest.model_validate(await request.json())
    except (ValidationError, ValueError):
        raise ApiError("request.validation", status=400) from None
    redirect_url = await logins.start(body.provider, body.verifier_hash)
    return StartRedirectLoginResponse(redirect_url=redirect_url)


@router.get("/callback/{provider}", operation_id="handleProviderCallback")
async def handle_provider_callback(
    request: Request, provider: Provider, logins: Logins
) -> RedirectResponse:
    params = {key: request.query_params.getlist(key) for key in request.query_params.keys()}
    location = await logins.callback(provider, params)
    return RedirectResponse(
        location,
        status_code=302,
        headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"},
    )


def install_oidc_routes(app: FastAPI, *, redirect_logins: RedirectLogins | None) -> None:
    """Serve the two redirect-login routes on ``app``. Without ``redirect_logins`` both answer
    ``platform.unavailable``."""
    app.state.redirect_logins = redirect_logins
    app.include_router(router)
