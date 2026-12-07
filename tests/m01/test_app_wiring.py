# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``create_app`` with M01's real resolver on a real database (oaf-api#12).

``create_app`` now builds M2 itself (oaf-api#123), so ``tenancy=`` is a seam for a test to replace
it and no longer the difference between admitted and refused. The gateway's one route that needs a
context today is the operator forward, whose operator check is M01's real one. It refuses any
caller that is not the installation operator, and any operator without a recent second factor,
before a runner is reached at all -- which is how this file tells the outcomes apart without one.

M1's member, invitation, role, team, sharing and auth-policy routes are served by ``create_app``
from oaf-api#181, and the second half of this file covers them through it: every one behind the
gateway's gate, and each keeping the credential-kind and role checks ``Identity`` makes.
"""

import asyncio
import time
from collections.abc import Mapping
from datetime import timedelta
from pathlib import Path
from typing import Any

import httpx2 as httpx
from fastapi.routing import APIRoute
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import new_id, to_uuid
from pydantic import SecretStr

from oaf_api.app import M01GatewayIdentity, build_gateway, create_app, create_internal_app
from oaf_api.m01_identity.authorize import TenancyReads
from oaf_api.m01_identity.routes_members import router as identity_router
from oaf_api.settings import Settings
from tests.m01.harness import RealM01Harness

PATH = "/v1/operator/egress-allowlist"


async def _get(
    harness: RealM01Harness, tenancy: TenancyReads | None, headers: Mapping[str, str]
) -> tuple[int, Any]:
    url = harness.install.url("oaf_app", harness.database)
    app = create_app(Settings(env="dev", database_url=SecretStr(url)), tenancy=tenancy)
    assert isinstance(app.state.gateway.identity, M01GatewayIdentity)
    transport = httpx.ASGITransport(app=app)
    try:
        async with httpx.AsyncClient(transport=transport, base_url="http://api.test") as client:
            reply = await client.get(PATH, headers=dict(headers))
    finally:
        await app.state.gateway.identity.resolver._engine.dispose()
    return reply.status_code, reply.json().get("error", {}).get("code")


async def test_create_app_resolves_bearers_with_m1s_resolver(harness: RealM01Harness) -> None:
    await harness.member("ana@example.com", "A", "builder")
    value = (await harness.login("ana@example.com", "A")).access_token.get_secret_value()
    bearer = {"Authorization": f"Bearer {value}"}
    # Admitted, then refused by the operator check: the context was resolved.
    assert await _get(harness, harness.tenancy, bearer) == (403, "auth.operator_required")
    # The same value with its tenant part edited, and no credential at all: 401.
    edited = value[:9] + ("0" if value[9] != "0" else "1") + value[10:]
    assert await _get(harness, harness.tenancy, {"Authorization": f"Bearer {edited}"}) == (
        401,
        "auth.unauthenticated",
    )
    assert await _get(harness, harness.tenancy, {}) == (401, "auth.unauthenticated")
    # With no tenancy passed in, create_app builds the real PostgresTenancy over its own engine
    # (oaf-api#123), so the same bearer is admitted and reaches the same operator check. This line
    # asserted 503 platform.unavailable while M2 was unwired; that state no longer exists, and the
    # assertion is replaced rather than deleted so the change of behaviour is recorded here.
    #
    # The real M2 reads the tenant's own m02_tenancy.tenants row, and this harness plants only the
    # oaf.tenant_links one -- which is all M1 needs and half of what a tenant is. In the product
    # the two are written by the same statement of create_personal_tenant and create_buyer_tenant,
    # so a tenant with an authority row and no workspace row exists only here. Planted rather than
    # tolerated in the service: a get_tenant_state that answered for a missing row would admit
    # exactly the credential whose workspace is gone.
    harness.su.execute(
        "INSERT INTO m02_tenancy.tenants (id, name, kind) VALUES (%s, 'A', 'standard')",
        (to_uuid(harness.tenant("A"), "ten"),),
    )
    assert await _get(harness, None, bearer) == (403, "auth.operator_required")


async def _refused_within(deadline_s: float, step: object) -> str | None:
    """Poll a refusal into existence, or give up and say nothing happened.

    The refresh ticks on a timer, so the observation is necessarily a wait. It is bounded by a
    deadline and it asserts the thing it is waiting for rather than the loop finishing, so a poll
    that never runs fails the test instead of hanging it.
    """
    deadline = time.monotonic() + deadline_s
    attempted = False
    while True:
        # Attempted before the deadline is consulted: a loop that checks first reports "nothing
        # happened" without ever asking, which is a pass for the wrong reason. And each attempt
        # carries the remaining budget, because the deadline between two awaits bounds the loop
        # and not the await -- one stalled call would otherwise hang the test it claims to bound.
        remaining = deadline - time.monotonic()
        if attempted and remaining <= 0:
            # Checked before the attempt, not after it: checking after grants one more call with a
            # fresh budget, so a poll that first succeeds past the deadline passes a test whose
            # name claims a bound. The first attempt always happens, so a zero budget still asks.
            return None
        attempted = True
        try:
            async with asyncio.timeout(max(remaining, 0.1)):
                await step()  # type: ignore[operator]
        except ApiError as exc:
            return exc.code
        except TimeoutError:
            return None
        await asyncio.sleep(min(0.1, max(deadline - time.monotonic(), 0.0)))


async def _drives_its_polls(harness: RealM01Harness, app: Any, resolver: Any) -> None:
    """One process, start to finish: cache an admission, suspend the tenant behind the cache, and
    let only this app's own lifespan close the gap."""
    resolver._ttl = 600.0  # only an event can drop it; a timer expiry would prove nothing
    await harness.member("ana@example.com", "A", "admin")
    token = (await harness.login("ana@example.com", "A")).access_token
    try:
        async with app.router.lifespan_context(app):
            await resolver.resolve_value(token)  # admitted, and now cached in THIS process
            harness.suspend_leaving_the_cache_stale("A")
            # The stale admission is still served: one real call, not a zero-length wait, which
            # would return "nothing happened" without ever asking.
            await resolver.resolve_value(token)
            code = await _refused_within(15.0, lambda: resolver.resolve_value(token))
            assert code == "tenant.suspended", f"the lifespan's poll never invalidated (got {code})"
    finally:
        await resolver._engine.dispose()


def _settings(harness: RealM01Harness, tmp_path: Path) -> Settings:
    """The API login, and the admission cache's own login from its password file (oaf-api#460):
    the cache's polls read M1's and M2's outbox, which the API login may not."""
    url = harness.install.url("oaf_app", harness.database)
    password_file = tmp_path / "oaf_admission.password"
    password_file.write_text(harness.install.passwords["oaf_admission"])
    password_file.chmod(0o400)
    return Settings(env="dev", database_url=SecretStr(url), admission_password_file=password_file)


async def test_create_app_drives_the_admission_cache_polls(
    harness: RealM01Harness, tmp_path: Path
) -> None:
    """oaf-api#145: the public gateway process invalidates its own cache, because the cache is
    per process and no worker or sweeper can reach this dict."""
    app = create_app(_settings(harness, tmp_path), tenancy=harness.tenancy)
    identity = app.state.gateway.identity
    assert isinstance(identity, M01GatewayIdentity)
    await _drives_its_polls(harness, app, identity.resolver)


async def test_create_internal_app_drives_the_admission_cache_polls(
    harness: RealM01Harness, tmp_path: Path
) -> None:
    """The second process over the same image holds a second cache, and has to poll for it too."""
    app = create_internal_app(_settings(harness, tmp_path), tenancy=harness.tenancy)
    resolver = app.state.admissions
    assert resolver is not None  # the factory must hand its own cache to the lifespan
    await _drives_its_polls(harness, app, resolver)


async def test_an_injected_gateway_that_owns_a_cache_is_polled_too(
    harness: RealM01Harness, tmp_path: Path
) -> None:
    """A caller-supplied gateway may still hold a real admission cache.

    Taking the caller's word for it would mean a process serving from an unpolled cache, which
    looks entirely healthy from outside. ``create_app`` derives the resolver from the gateway it
    was handed instead.
    """
    settings = _settings(harness, tmp_path)
    url = SecretStr(harness.install.url("oaf_app", harness.database))
    gateway, engine, resolver, _ = build_gateway(settings, url, tenancy=harness.tenancy)
    app = create_app(settings, gateway=gateway, forwards=False)
    assert app.state.gateway is gateway
    try:
        await _drives_its_polls(harness, app, resolver)
    finally:
        await engine.dispose()


# --- M1's member routes, reachable through create_app for the first time (oaf-api#181) ---------


def _identity_routes() -> list[tuple[str, str, str]]:
    """(method, path under /v1, operationId) for every route ``install_identity`` serves, read
    from its router rather than listed here, so a route added there is covered here."""
    out = []
    for route in identity_router.routes:
        assert isinstance(route, APIRoute)
        for method in sorted(route.methods or ()):
            out.append((method, f"/v1{route.path}", str(route.operation_id)))
    return out


class _Served:
    """``create_app`` over the harness's database, and a client to it."""

    def __init__(self, harness: RealM01Harness) -> None:
        url = harness.install.url("oaf_app", harness.database)
        self.app = create_app(
            Settings(env="dev", database_url=SecretStr(url)),
            tenancy=harness.tenancy,
            forwards=False,
        )

    async def __aenter__(self) -> "_Served":
        self._client = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=self.app), base_url="http://api.test"
        )
        return self

    async def __aexit__(self, *_: object) -> None:
        await self._client.aclose()
        await self.app.state.gateway.identity.resolver._engine.dispose()

    async def call(
        self,
        method: str,
        path: str,
        value: SecretStr | None = None,
        body: Mapping[str, Any] | None = None,
    ) -> tuple[int, Any]:
        headers = {} if value is None else {"Authorization": f"Bearer {value.get_secret_value()}"}
        reply = await self._client.request(method, path, headers=headers, json=body)
        data = reply.json() if reply.content else None
        return reply.status_code, data


def _code(data: Any) -> str | None:
    return data.get("error", {}).get("code") if isinstance(data, dict) else None


def test_create_app_documents_every_identity_route() -> None:
    """No database: the document is built from the app alone. Every route of the router is in the
    API process's document under its own operationId."""
    app = create_app(
        Settings(env="dev", database_url=SecretStr("postgresql://oaf_app@127.0.0.1:1/none"))
    )
    paths = app.openapi()["paths"]
    routes = _identity_routes()
    # Twenty today (createPasswordResetLink joined with oaf-api#232). Exact rather than a floor, so
    # a route added to the router is a visible change here as well as a new row of the loop below,
    # and an empty walk cannot pass.
    assert len(routes) == 20
    for method, path, operation_id in routes:
        assert paths.get(path, {}).get(method.lower(), {}).get("operationId") == operation_id, (
            f"{method} {path} is not served by create_app"
        )


async def test_every_identity_route_refuses_a_request_with_no_credential(
    harness: RealM01Harness,
) -> None:
    """The gate is in front of every one: mounted through the gateway, never beside it."""
    async with _Served(harness) as served:
        for method, path, _ in _identity_routes():
            concrete = path.replace("{", "x").replace("}", "")
            status, data = await served.call(method, concrete)
            assert (status, _code(data)) == (401, "auth.unauthenticated"), f"{method} {path}"


async def test_identity_routes_answer_a_member_in_their_own_tenant(
    harness: RealM01Harness,
) -> None:
    await harness.member("ana@example.com", "A", "admin")
    await harness.member("bea@example.com", "B", "admin")
    ana = (await harness.login("ana@example.com", "A")).access_token
    bea = (await harness.login("bea@example.com", "B")).access_token
    async with _Served(harness) as served:
        status, page = await served.call("GET", "/v1/members", ana)
        assert status == 200
        assert [m["email"] for m in page["items"]] == ["ana@example.com"]
        # B's admin sees B's members only: the tenant comes from the credential.
        status, page = await served.call("GET", "/v1/members", bea)
        assert status == 200
        assert [m["email"] for m in page["items"]] == ["bea@example.com"]

        status, team = await served.call("POST", "/v1/teams", ana, {"name": "core"})
        assert status == 201
        assert (await served.call("GET", f"/v1/teams/{team['team_id']}", ana))[0] == 200
        status, data = await served.call("GET", f"/v1/teams/{team['team_id']}", bea)
        assert (status, _code(data)) == (404, "auth.team_not_found")

        # The registry is the process's: listRoles reports the actions the modules declare.
        status, roles = await served.call("GET", "/v1/roles", ana)
        assert status == 200
        by_role = {r["role"]: r["actions"] for r in roles}
        assert "tenancy.manage" in by_role["admin"]
        assert "tenancy.manage" not in by_role["viewer"]


async def test_identity_routes_keep_their_role_checks(harness: RealM01Harness) -> None:
    await harness.member("vic@example.com", "A", "viewer")
    vic = (await harness.login("vic@example.com", "A")).access_token
    async with _Served(harness) as served:
        for method, path, body in (
            ("POST", "/v1/teams", {"name": "core"}),
            ("GET", "/v1/invitations", None),
            ("POST", "/v1/invitations", {"email": "new@example.com", "role": "viewer"}),
            ("GET", "/v1/tenant/auth-policy", None),
            ("PUT", "/v1/tenant/auth-policy", {"require_two_factor": True}),
        ):
            status, data = await served.call(method, path, vic, body)
            assert (status, _code(data)) == (403, "auth.forbidden"), f"{method} {path}"


async def test_identity_routes_keep_their_credential_kind_checks(harness: RealM01Harness) -> None:
    await harness.member("oli@example.com", "A", "owner")
    owner_ctx = await harness.member_context("oli@example.com", "A")
    _, admin_key = await harness.create_api_key(
        owner_ctx, "admin", harness.now() + timedelta(days=1)
    )
    run = await harness.bearer("run", "A", subject=new_id("run"))
    async with _Served(harness) as served:
        # A run credential is no member: refused before any transaction.
        status, data = await served.call("GET", "/v1/members", run)
        assert (status, _code(data)) == (403, "auth.credential_kind_not_accepted")
        # An admin API key may read the policy; only an owner's session may change it.
        assert (await served.call("GET", "/v1/tenant/auth-policy", admin_key))[0] == 200
        status, data = await served.call(
            "PUT", "/v1/tenant/auth-policy", admin_key, {"require_two_factor": True}
        )
        assert (status, _code(data)) == (403, "auth.credential_kind_not_accepted")
        # Accepting an invitation is a session's act, never a key's.
        status, data = await served.call(
            "POST", "/v1/invitations/acceptance", admin_key, {"token": "x" * 40}
        )
        assert (status, _code(data)) == (403, "auth.credential_kind_not_accepted")
        # So is handing out a reset link: an API key is a credential nobody has to be present for.
        await harness.member("bld@example.com", "A", "builder")
        target = harness.membership("bld@example.com", "A")
        status, data = await served.call(
            "POST", f"/v1/members/{target}/password-reset-link", admin_key
        )
        assert (status, _code(data)) == (403, "auth.credential_kind_not_accepted")


async def test_the_reset_link_route_answers_the_copyable_link(harness: RealM01Harness) -> None:
    """``createPasswordResetLink`` over HTTP, through the gateway's gate (oaf-api#232).

    Delivery is off, which is the install this operation exists for, so the answer carries the link
    the admin reads out. The service's own tests cover the decisions; what is measured here is that
    the route is reachable, answers 201 and serialises both fields.
    """
    await harness.set_email_configured(False)
    await harness.member("oli@example.com", "A", "owner")
    await harness.member("bld@example.com", "A", "builder")
    owner = (await harness.login("oli@example.com", "A")).access_token
    target = harness.membership("bld@example.com", "A")
    async with _Served(harness) as served:
        status, data = await served.call("POST", f"/v1/members/{target}/password-reset-link", owner)

        assert status == 201
        assert data["sent"] is False
        # The token is in the **fragment**, so no part of it can reach a server log or a referrer:
        # exactly one "#", the path before it, and 43 url-safe characters of token after it.
        before, sep, token = str(data["link"]).partition("#token=")
        assert sep == "#token=" and "#" not in before and "#" not in token
        assert before.endswith("/auth/reset-password") and len(token) >= 32

        # A viewer of the same tenant is refused: the role check is the service's, not the route's.
        await harness.member("vic2@example.com", "A", "viewer")
        viewer = (await harness.login("vic2@example.com", "A")).access_token
        status, data = await served.call(
            "POST", f"/v1/members/{target}/password-reset-link", viewer
        )
        assert (status, _code(data)) == (403, "auth.forbidden")
