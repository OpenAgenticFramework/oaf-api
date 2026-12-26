# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Setup step 2 on the three processes a deployment runs (oaf-api#281).

The first full end-to-end run could not get past two-factor enrolment on a deployed install: the
internal listener mounted no M3, and the API process's vault had no ``oaf_notify`` login, so
``oaf-auth``'s seal of the new seed had no route and, behind the route, no key. Every earlier test
of enrolment drove M1's ``TwoFactorService`` in process over a seal the test supplied.

Here nothing stands in for any of it. ``create_app``, ``create_auth_app`` and
``create_internal_app`` are built from ``Settings`` as compose configures them -- each its own
login, the master-key volume and M3's logins from their password files, ``oaf-auth``'s service
token from its file -- and run through their own lifespans. Only the network between them is
replaced by in-process transports: the gateway's forward to ``oaf-auth``, and ``oaf-auth``'s
internal client to the listener. Each hop runs its app in a **fresh** ``contextvars.Context``,
because separate processes share none: without that, the credential ``oaf-auth`` binds for an
internal call would still be bound inside the listener's handler, which no deployment can do. So a
request goes

    client -> API gateway (first-admin gate) -> oaf-auth -> internal listener -> M3's seal

and the first admin is made by the API's own ``createFirstAdmin`` on an install with **no master
key**, which makes the master key and the installation key enrolment seals with.

**Negative control:** the same run with M3's routes taken off the listener app the process built,
and enrolment does not start.

The first-admin gate on the forwarded routes (added scope on oaf-api#281, and the ruling on its
review) is asserted on the same processes, on both doors. A request carrying an unenrolled first
admin's **bearer** is refused ``auth.two_factor_enrolment_required`` by the gateway outside the
admitted operations, and never reaches ``oaf-auth``. A request carrying **only the refresh cookie**
resolves to no caller at the gateway, so ``oaf-auth`` asks the family: ``createRestoreSession``,
``switchTenant`` and ``stepUp`` are refused, while ``refreshSession`` and ``logoutEverywhere`` are
admitted and do what they do.
"""

import asyncio
import base64
import contextvars
import hashlib
from collections.abc import AsyncIterator
from contextlib import AsyncExitStack
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from fastapi import FastAPI
from oaf_kernel.ids import from_uuid
from oaf_kernel.testing.m17_setup import UI_ORIGIN
from pydantic import SecretBytes, SecretStr
from starlette.routing import BaseRoute

from oaf_api.app import create_app, create_internal_app
from oaf_api.auth_app import create_auth_app
from oaf_api.m01_identity import totp as totp_math
from oaf_api.settings import Settings
from tests.dbsupport import Install
from tests.m17.harness import RealM17Harness
from tests.m17.test_first_admin import _active_master_key, _body

AUTH_TOKEN = "e2e-auth-service-token-0123456789abcdef"
VERIFIER = "v-1"
# What the UI sends on M01's guarded operations (ADR 0009): the recorded origin and the header.
GUARDED = {"Origin": UI_ORIGIN, "X-OAF-Auth": "1"}


@pytest.fixture
async def first_boot(
    install: Install, fresh_db: str, tmp_path: Path
) -> AsyncIterator[RealM17Harness]:
    """An install with no user and **no master key**, the first-run link printed."""
    harness = RealM17Harness(install, fresh_db, tmp_path / "master-keys", master_key=False)
    await harness.start()
    try:
        yield harness
    finally:
        await harness.close()


class Deployment:
    """The three processes over one database, wired as compose wires them."""

    def __init__(
        self,
        h: RealM17Harness,
        tmp_path: Path,
        *,
        mount_m3: bool = True,
        api_public_origin: str | None = None,
    ) -> None:
        secrets = h.install.secrets_dir
        token_file = tmp_path / "auth-service.token"
        token_file.write_text(AUTH_TOKEN)
        h.su.execute(
            "INSERT INTO oaf.service_identities (service, token_hash) VALUES ('auth', %s)",
            (hashlib.sha256(AUTH_TOKEN.encode()).hexdigest(),),
        )
        h.su.commit()
        # Compose gives both processes the same address, and ``createFirstAdmin`` records the
        # API's: oaf-auth reads the plain-HTTP decision from that record (ADR 0009 point 11). The
        # default is the loopback one, which keeps the cookie ``Secure``.
        origin = {} if api_public_origin is None else {"api_public_origin": api_public_origin}
        api_settings = Settings(
            env="dev",
            database_url=SecretStr(h.install.url("oaf_app", h.database)),
            master_key_dir=h.m02.m03.key_dir,
            vault_service_password_file=secrets / "oaf_vault_service.password",
            notify_password_file=secrets / "oaf_notify.password",
            allowed_origins=[UI_ORIGIN],
            auth_url="http://auth.internal",
            **origin,
        )
        self.api = create_app(api_settings)
        self.internal = create_internal_app(api_settings)
        if not mount_m3:
            # The negative control: the listener the process built, minus M3's routes.
            kept: list[BaseRoute] = [
                r for r in self.internal.router.routes if "/internal/m03/" not in str(r)
            ]
            assert len(kept) < len(self.internal.router.routes), "M3 was not mounted to remove"
            self.internal.router.routes[:] = kept
        auth_settings = Settings(
            env="dev",
            database_url=SecretStr(h.install.url("oaf_auth", h.database)),
            service_token_file=token_file,
            api_internal_url="http://api-internal.internal:9000",
            allowed_origins=[UI_ORIGIN],
            **origin,
        )
        self.auth = create_auth_app(
            auth_settings, internal_transport=httpx.ASGITransport(app=_Process(self.internal))
        )
        self.reached_auth: list[str] = []
        recording = _Process(self.auth, self.reached_auth)
        # The gateway's forward client, over a transport to oaf-auth instead of the network.
        self.api.state.gateway._http = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=recording), follow_redirects=False
        )
        self._stack = AsyncExitStack()

    async def __aenter__(self) -> "Deployment":
        for app in (self.internal, self.auth, self.api):
            await self._stack.enter_async_context(app.router.lifespan_context(app))
        self.client = await self._stack.enter_async_context(
            httpx.AsyncClient(
                transport=httpx.ASGITransport(app=self.api), base_url="http://api.test"
            )
        )
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self._stack.aclose()


class _Process:
    """An app as another process: each request runs in an empty ``contextvars.Context``, and is
    noted in ``seen`` when one is given."""

    def __init__(self, app: FastAPI, seen: list[str] | None = None) -> None:
        self._app = app
        self._seen = seen

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] == "http" and self._seen is not None:
            self._seen.append(f"{scope['method']} {scope['path']}")
        await asyncio.create_task(self._app(scope, receive, send), context=contextvars.Context())


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


async def _first_admin_signed_in(h: RealM17Harness, d: Deployment) -> str:
    """``createFirstAdmin`` on the API with the setup link, then ``completeLogin`` through the
    gateway to ``oaf-auth``: the first admin's access token, issued without a second factor."""
    token, _cookie = await _first_admin_session(h, d)
    return token


def _refresh_cookie(reply: httpx.Response) -> str:
    """The refresh cookie a reply set, as the ``name=value`` a ``Cookie`` header carries."""
    for header in reply.headers.get_list("set-cookie"):
        pair = header.split(";", 1)[0].strip()
        if "oaf_refresh=" in pair:
            return pair
    raise AssertionError(f"no refresh cookie set: {reply.headers.get_list('set-cookie')}")


async def _first_admin_session(h: RealM17Harness, d: Deployment) -> tuple[str, str]:
    """As ``_first_admin_signed_in``, with the refresh cookie ``completeLogin`` set: the access
    token and the ``name=value`` of the cookie."""
    created = await d.client.post(
        "/v1/setup/admin",
        headers={"Authorization": f"Setup {h.first_run_token().get_secret_value()}", **GUARDED},
        json=_body(),
    )
    assert created.status_code == 201, created.text
    login = await d.client.post(
        "/v1/auth/login/complete",
        headers=GUARDED,
        json={"code": created.json()["handoff_code"], "verifier": VERIFIER},
    )
    assert login.status_code == 200, login.text
    return str(login.json()["access_token"]), _refresh_cookie(login)


async def _cookie_only(
    d: Deployment, path: str, cookie: str, body: dict[str, Any] | None = None
) -> httpx.Response:
    """A guarded ``POST`` that authenticates by the refresh cookie alone: no ``Authorization``
    header, and nothing from the client's own jar (the cookie is ``Secure`` for the recorded https
    origin, so it is sent by hand, once)."""
    d.client.cookies.clear()
    reply = await d.client.post(path, headers={**GUARDED, "Cookie": cookie}, json=body)
    d.client.cookies.clear()
    assert "authorization" not in reply.request.headers, "the request carried a bearer"
    assert reply.request.headers.get_list("cookie") == [cookie]
    return reply


def _membership_of_first_admin(h: RealM17Harness) -> str:
    """The first admin's one membership, as its boundary id."""
    rows = h.su.execute("SELECT id FROM oaf.memberships").fetchall()
    h.su.rollback()
    assert len(rows) == 1, rows
    return from_uuid(rows[0][0], "mbr")


def _code_now(h: RealM17Harness, otpauth_uri: str) -> str:
    """The code the authenticator shows now, by the database clock, from the URI's secret."""
    secret = parse_qs(urlsplit(otpauth_uri).query)["secret"][0]
    seed = base64.b32decode(secret + "=" * (-len(secret) % 8))
    row = h.su.execute("SELECT now()").fetchone()
    h.su.rollback()
    assert row is not None
    return totp_math.code_for_step(SecretBytes(seed), totp_math.step_at(row[0]))


def _enrolments(h: RealM17Harness) -> list[tuple[int, bool]]:
    rows = h.su.execute(
        "SELECT installation_key_version, enrolled_at IS NOT NULL FROM m01_identity.two_factor"
    ).fetchall()
    h.su.rollback()
    return [(int(v), bool(c)) for v, c in rows]


async def test_the_first_admin_enrols_through_oaf_auth_and_m3_on_the_internal_listener(
    first_boot: RealM17Harness, tmp_path: Path
) -> None:
    """Setup step 2 as a deployed install runs it, with M3's real seal behind the listener."""
    h = first_boot
    assert _active_master_key(h) is None
    async with Deployment(h, tmp_path) as d:
        token = await _first_admin_signed_in(h, d)
        assert _active_master_key(h) is not None, "createFirstAdmin made no master key"

        started = await d.client.post("/v1/me/two-factor", headers=_bearer(token))
        assert started.status_code == 200, started.text
        enrollment = started.json()
        # Sealed under installation key version 1, by M3 in the internal listener process.
        assert _enrolments(h) == [(1, False)]

        confirmed = await d.client.post(
            "/v1/me/two-factor/confirmation",
            headers=_bearer(token),
            json={
                "enrollment_id": enrollment["enrollment_id"],
                "code": _code_now(h, enrollment["otpauth_uri"]),
            },
        )
        assert confirmed.status_code == 204, confirmed.text
        assert _enrolments(h) == [(1, True)]

        # The first-admin gate has lifted: a route outside the enrolment list now answers.
        memberships = await d.client.get("/v1/me/memberships", headers=_bearer(token))
        assert memberships.status_code == 200, memberships.text
    assert "POST /v1/me/two-factor" in d.reached_auth
    assert "POST /v1/me/two-factor/confirmation" in d.reached_auth


async def test_without_m3_on_the_internal_listener_enrolment_does_not_start(
    first_boot: RealM17Harness, tmp_path: Path
) -> None:
    """The negative control: the same processes with M3's routes removed from the listener. The
    first admin is made and signs in as before; the seal has no route, and nothing is stored."""
    h = first_boot
    async with Deployment(h, tmp_path, mount_m3=False) as d:
        token = await _first_admin_signed_in(h, d)
        started = await d.client.post("/v1/me/two-factor", headers=_bearer(token))
        # The listener's own answer for a path nothing serves, relayed by oaf-auth's internal
        # client: the seal has no route, which is the failure oaf-api#281 was filed for.
        assert started.status_code == 404, started.text
        assert started.json()["error"]["code"] == "request.not_found"
        assert "POST /v1/me/two-factor" in d.reached_auth, "the refusal must come from the seal"
    assert _enrolments(h) == []


async def test_an_unenrolled_first_admin_bearer_is_refused_on_a_forwarded_route_outside_enrolment(
    first_boot: RealM17Harness, tmp_path: Path
) -> None:
    """The first-admin gate on the routes the gateway forwards to ``oaf-auth``, for a request that
    carries the session's bearer (M01 section 2).

    ``createRestoreSession``, ``removeTwoFactor``, ``getTwoFactorStatus`` and
    ``cancelTwoFactorEnrollment`` are forwarded and are outside the operations admitted before
    enrolment, so the gateway refuses each with ``auth.two_factor_enrolment_required`` and none
    reaches ``oaf-auth``. The same session then enrols, so it was not revoked along the way.
    """
    h = first_boot
    async with Deployment(h, tmp_path) as d:
        token = await _first_admin_signed_in(h, d)
        membership = _membership_of_first_admin(h)
        refused = "auth.two_factor_enrolment_required"
        for method, path, body in (
            ("POST", "/v1/auth/restore-session", {"membership_id": membership}),
            ("DELETE", "/v1/me/two-factor", {"code": "000000"}),
            # getTwoFactorStatus and cancelTwoFactorEnrollment are outside that list too: adding
            # them did not widen what a session held to enrolment may call.
            ("GET", "/v1/me/two-factor", None),
            ("DELETE", "/v1/me/two-factor/enrollment", None),
        ):
            reply = await d.client.request(
                method, path, headers={**_bearer(token), **GUARDED}, json=body
            )
            assert reply.status_code == 403, f"{method} {path}: {reply.text}"
            assert reply.json()["error"]["code"] == refused, f"{method} {path}"
            assert f"{method} {path}" not in d.reached_auth, f"{method} {path} reached oaf-auth"

        started = await d.client.post("/v1/me/two-factor", headers=_bearer(token))
        assert started.status_code == 200, started.text


async def test_an_unenrolled_first_admin_family_is_refused_cookie_operations_by_cookie_alone(
    first_boot: RealM17Harness, tmp_path: Path
) -> None:
    """The gate inside ``oaf-auth`` (ruling on oaf-api#281): a request with the refresh cookie and
    no bearer resolves to no caller at the gateway and is forwarded, so ``oaf-auth`` asks the
    family. ``createRestoreSession`` -- and ``switchTenant`` and ``stepUp``, the other
    cookie-authenticated operations -- answer ``auth.two_factor_enrolment_required``, from
    ``oaf-auth``.

    Without the gate ``createRestoreSession`` would answer its own refusal for a live workspace,
    ``tenant.invalid_state``; that is what it answers once the admin has enrolled, which is the
    half that shows the refusal came from enrolment and lifts with it.
    """
    h = first_boot
    async with Deployment(h, tmp_path) as d:
        token, cookie = await _first_admin_session(h, d)
        membership = _membership_of_first_admin(h)
        refused = "auth.two_factor_enrolment_required"
        for path, body in (
            ("/v1/auth/restore-session", {"membership_id": membership}),
            ("/v1/auth/switch", {"membership_id": membership}),
            ("/v1/auth/step-up", {"code": "000000"}),
        ):
            reply = await _cookie_only(d, path, cookie, body)
            assert reply.status_code == 403, f"{path}: {reply.text}"
            assert reply.json()["error"]["code"] == refused, path
            assert f"POST {path}" in d.reached_auth, f"{path}: the refusal must be oaf-auth's"

        started = await d.client.post("/v1/me/two-factor", headers=_bearer(token))
        assert started.status_code == 200, started.text
        enrollment = started.json()
        confirmed = await d.client.post(
            "/v1/me/two-factor/confirmation",
            headers=_bearer(token),
            json={
                "enrollment_id": enrollment["enrollment_id"],
                "code": _code_now(h, enrollment["otpauth_uri"]),
            },
        )
        assert confirmed.status_code == 204, confirmed.text

        restore = await _cookie_only(
            d, "/v1/auth/restore-session", cookie, {"membership_id": membership}
        )
        assert restore.status_code == 409, restore.text
        assert restore.json()["error"]["code"] == "tenant.invalid_state"


async def test_an_unenrolled_first_admin_family_may_refresh(
    first_boot: RealM17Harness, tmp_path: Path
) -> None:
    """``refreshSession`` is admitted for a family held to enrolment (ruling on oaf-api#281), by
    the cookie alone and with a bearer as well. The token it mints is gated as the first one was:
    it reads the current user and is refused a route outside enrolment."""
    h = first_boot
    async with Deployment(h, tmp_path) as d:
        _token, cookie = await _first_admin_session(h, d)

        refreshed = await _cookie_only(d, "/v1/auth/refresh", cookie)
        assert refreshed.status_code == 200, refreshed.text
        assert "POST /v1/auth/refresh" in d.reached_auth
        token = str(refreshed.json()["access_token"])
        cookie = _refresh_cookie(refreshed)

        me = await d.client.get("/v1/me", headers=_bearer(token))
        assert me.status_code == 200, me.text
        assert me.json()["two_factor_enrolled"] is False
        gated = await d.client.get("/v1/me/memberships", headers=_bearer(token))
        assert gated.status_code == 403, gated.text
        assert gated.json()["error"]["code"] == "auth.two_factor_enrolment_required"

        # With the bearer too: the gateway admits the operation for a session held to enrolment.
        d.client.cookies.clear()
        again = await d.client.post(
            "/v1/auth/refresh", headers={**GUARDED, **_bearer(token), "Cookie": cookie}
        )
        d.client.cookies.clear()
        assert again.status_code == 200, again.text
        assert again.json()["access_token"] != token


async def test_an_unenrolled_first_admin_family_may_log_out_everywhere(
    first_boot: RealM17Harness, tmp_path: Path
) -> None:
    """``logoutEverywhere`` is admitted for a family held to enrolment (ruling on oaf-api#281): by
    the cookie alone it revokes the session and the family, so the bearer stops resolving and the
    cookie stops refreshing."""
    h = first_boot
    async with Deployment(h, tmp_path) as d:
        token, cookie = await _first_admin_session(h, d)
        assert (await d.client.get("/v1/me", headers=_bearer(token))).status_code == 200

        out = await _cookie_only(d, "/v1/auth/logout-all", cookie)
        assert out.status_code == 204, out.text
        assert "POST /v1/auth/logout-all" in d.reached_auth

        after = await d.client.get("/v1/me", headers=_bearer(token))
        assert after.status_code == 401, after.text
        refresh = await _cookie_only(d, "/v1/auth/refresh", cookie)
        assert refresh.status_code == 401, refresh.text
        assert refresh.json()["error"]["code"] == "auth.refresh_invalid"


async def test_a_refresh_with_an_expired_bearer_and_its_cookie_reaches_oaf_auth(
    first_boot: RealM17Harness, tmp_path: Path
) -> None:
    """oaf-api#610 on the real processes: the refresh after an access token expires carries that
    expired token as its bearer, with the refresh cookie. The gateway forwards it to ``oaf-auth``,
    which authenticates it by the cookie and mints a new token; nothing answers 401 on the way."""
    h = first_boot
    async with Deployment(h, tmp_path) as d:
        token, cookie = await _first_admin_session(h, d)
        # The access token expires, as it does fifteen minutes after sign-in.
        h.su.execute(
            "UPDATE oaf.credentials SET expires_at = now() - interval '1 second' "
            "WHERE kind = 'session' AND hash = %s",
            (hashlib.sha256(token.encode()).hexdigest(),),
        )
        h.su.commit()
        stale = await d.client.get("/v1/me", headers=_bearer(token))
        assert stale.status_code == 401, stale.text

        d.reached_auth.clear()
        d.client.cookies.clear()
        refreshed = await d.client.post(
            "/v1/auth/refresh", headers={**GUARDED, **_bearer(token), "Cookie": cookie}
        )
        d.client.cookies.clear()
        assert "POST /v1/auth/refresh" in d.reached_auth, (refreshed.status_code, refreshed.text)
        assert refreshed.status_code == 200, refreshed.text
        assert refreshed.json()["access_token"] != token
