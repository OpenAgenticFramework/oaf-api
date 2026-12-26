# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``oaf-auth`` trusts the origins M17 recorded, and its environment only before that (oaf-api#190).

The process is the one ``create_auth_app`` builds from ``Settings``, under the ``oaf_auth`` login,
so these tests also hold the grant it reads the record through. ``logout`` is the probe: past the
origin check it answers 204 to anybody, so its status is the check's answer.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from pathlib import Path

import httpx
import pytest
from fastapi import FastAPI
from pydantic import SecretStr

from oaf_api.auth_app import create_auth_app
from oaf_api.m01_identity.accounts import RESET_LINK
from oaf_api.m01_identity.sessions import SECURE_COOKIE, cookie_attributes
from oaf_api.settings import Settings
from tests.m17.harness import World

RECORDED_API, RECORDED_UI = "https://api.example.com", "https://ui.example.com"
# What an old or edited .env says. Plain http on a named host, so a cookie decided from it would
# not be Secure.
ENV_API, ENV_UI = "http://old.example.net:8000", "http://old.example.net:8080"


@pytest.fixture
async def auth(world: World, tmp_path: Path) -> AsyncIterator[FastAPI]:
    token = tmp_path / "service.token"
    token.write_text("a-service-token-nothing-here-presents")
    app = create_auth_app(
        Settings(
            env="dev",
            database_url=SecretStr(world.install.url("oaf_auth", world.database)),
            service_token_file=token,
            api_public_origin=ENV_API,
            allowed_origins=[ENV_UI],
        )
    )
    async with app.router.lifespan_context(app):
        yield app


async def _logout(app: FastAPI, origin: str) -> tuple[int, str | None]:
    """The status of a ``logout`` sent from ``origin``, and the error code when it has one."""
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://auth") as client:
        reply = await client.post("/v1/auth/logout", headers={"Origin": origin, "X-OAF-Auth": "1"})
    return reply.status_code, reply.json()["error"]["code"] if reply.content else None


async def test_before_anything_is_recorded_the_environment_answers(auth: FastAPI) -> None:
    assert await _logout(auth, ENV_UI) == (204, None)
    assert await _logout(auth, RECORDED_UI) == (403, "auth.origin_refused")


async def test_the_recorded_pair_decides_and_a_change_reaches_the_running_process(
    world: World, auth: FastAPI
) -> None:
    """The process started before the pair was recorded, and is not restarted."""
    assert await _logout(auth, ENV_UI) == (204, None)
    await world.setup.write_origins(RECORDED_API, [RECORDED_UI], ctx=world.operator())
    assert await _logout(auth, RECORDED_UI) == (204, None)
    assert await _logout(auth, ENV_UI) == (403, "auth.origin_refused")

    moved = "https://moved.example.com"
    await world.setup.write_origins(RECORDED_API, [moved], ctx=world.operator())
    assert await _logout(auth, moved) == (204, None)
    assert await _logout(auth, RECORDED_UI) == (403, "auth.origin_refused")


async def test_the_cookie_the_mailed_links_and_the_sign_in_callback_follow_the_recorded_pair(
    world: World, auth: FastAPI
) -> None:
    await world.setup.write_origins(RECORDED_API, [RECORDED_UI], ctx=world.operator())
    cookie = cookie_attributes(await auth.state.sessions.origins())
    assert (cookie.name, cookie.secure) == (SECURE_COOKIE, True)
    link = await auth.state.accounts._link(RESET_LINK, "t")
    assert link == RECORDED_UI + RESET_LINK.format(token="t")
    callback = await auth.state.redirect_logins._redirect_uri("google")
    assert callback == f"{RECORDED_API}/v1/auth/callback/google"


async def test_a_record_that_cannot_be_read_admits_nobody(world: World, auth: FastAPI) -> None:
    """Not read is not the same as nothing recorded: the environment must not answer for it."""
    await world.setup.write_origins(RECORDED_API, [RECORDED_UI], ctx=world.operator())
    world.su.execute("REVOKE EXECUTE ON FUNCTION oaf.read_public_origins() FROM oaf_auth")
    for origin in (ENV_UI, RECORDED_UI):
        assert await _logout(auth, origin) == (500, "platform.internal")
