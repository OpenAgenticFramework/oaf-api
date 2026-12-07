# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``create_app`` over the real ``PostgresTenancy`` (oaf-api#123, build item 4).

This is the done-when the issue states, and it is the one assertion the contract suite cannot make:
the suite drives the module in process, so it never asks whether the *app* M1 builds reads this M2
or the kernel's fake. The fake reports every tenant active, so each test here would pass over it --
which is why the suspension cases are written as a pair, refused and then admitted again, rather
than as a single refusal that a fake would also produce.
"""

import logging
from collections.abc import Mapping
from typing import Any, cast

import httpx2 as httpx
import pytest
from oaf_kernel.ids import to_uuid
from pydantic import SecretStr

from oaf_api.app import create_app
from oaf_api.settings import Settings
from tests.m02.harness import RealM02Harness
from tests.m02.test_buyer_key_route import absent

TENANT = "/v1/tenant"


async def _raw(
    harness: RealM02Harness, headers: Mapping[str, str], path: str = TENANT
) -> httpx.Response:
    """One request through a freshly built ``create_app``, response unreduced.

    ``_get`` below is the convenient form and throws most of the response away; a test asking
    whether a value appears *anywhere* in a reply needs the reply.
    """
    url = harness.install.url("oaf_app", harness.database)
    app = create_app(Settings(env="dev", database_url=SecretStr(url)))
    transport = httpx.ASGITransport(app=app)
    try:
        async with httpx.AsyncClient(transport=transport, base_url="http://api.test") as client:
            return await client.get(path, headers=dict(headers))
    finally:
        await app.state.gateway.identity.resolver._engine.dispose()  # noqa: SLF001


async def _get(
    harness: RealM02Harness, headers: Mapping[str, str], path: str = TENANT
) -> tuple[int, Any]:
    """One request through a freshly built ``create_app``.

    A new app per request on purpose: the resolver caches an admission, and a cached one would
    answer the second half of every pair here from before the state changed. A real process is
    told by the ``tenancy.tenant.*`` event; what this measures is the read, not the cache.
    """
    url = harness.install.url("oaf_app", harness.database)
    app = create_app(Settings(env="dev", database_url=SecretStr(url)))
    transport = httpx.ASGITransport(app=app)
    try:
        async with httpx.AsyncClient(transport=transport, base_url="http://api.test") as client:
            reply = await client.get(path, headers=dict(headers))
    finally:
        await app.state.gateway.identity.resolver._engine.dispose()  # noqa: SLF001
    body = reply.json()
    return reply.status_code, body.get("error", {}).get("code") or body


def _bearer(value: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {value}"}


async def test_the_app_reads_m2s_state_rather_than_the_kernel_fake(
    harness: RealM02Harness,
) -> None:
    """The issue's own done-when: the app uses the real ``get_tenant_state``.

    Both halves matter. A refusal alone would pass against anything that refuses; an admission
    alone would pass against the fake. Only the pair shows the app reading the state M2 changed.

    **The change is made through the service, not the route**, and the name says so: each request
    gets a fresh app, so this measures the read and nothing about the route or the cache. The test
    below drives the routes on one app, which is the arrangement where both of those are in the
    way. Named for what it does, because a test called "through the route" that never calls one
    would still pass with the route absent, mis-authorised or wired to the wrong service.
    """
    publisher = await harness.member(await harness.seed_tenant("Pub", is_publisher=True), "owner")
    created = await harness.tenancy.create_buyer_tenant(publisher, "Acme", "en")
    key = created.api_key.value.get_secret_value()

    # The buyer's own first key names the buyer, not the publisher that asked for it.
    status, body = await _get(harness, _bearer(key))
    assert status == 200, body
    assert (body["id"], body["kind"], body["has_parent"]) == (created.tenant.id, "buyer", True)
    assert body["id"] != publisher.tenant_id

    # Suspended through the service the routes call, the same live bearer is refused.
    await harness.tenancy.suspend_buyer(publisher, created.tenant.id, "unpaid")
    assert await _get(harness, _bearer(key)) == (403, "tenant.suspended")

    # Reactivated, and admitted again. This is the half the kernel fake would also pass, and the
    # half that makes the refusal above mean something.
    await harness.tenancy.reactivate_buyer(publisher, created.tenant.id)
    status, body = await _get(harness, _bearer(key))
    assert status == 200, body
    assert body["state"] == "active"


async def test_a_credential_whose_tenant_has_no_row_is_not_admitted(
    harness: RealM02Harness, caplog: pytest.LogCaptureFixture
) -> None:
    """A credential that outlived its workspace is refused, not admitted as active.

    The negative control for the test above: it shows the 200s there come from a row that exists
    rather than from an admission path that cannot see one. ``tenant.not_found`` and not a neutral
    "active" -- a default would admit exactly the credential nothing stands behind.
    """
    publisher = await harness.member(await harness.seed_tenant("Pub", is_publisher=True), "owner")
    created = await harness.tenancy.create_buyer_tenant(publisher, "Acme", "en")
    value = created.api_key.value.get_secret_value()
    # The buyer's first key is an admin-role key, so it carries a role the route can authorise. A
    # raw credential with no api_keys row behind it is refused for want of a role instead -- a
    # different fault with the same status, which would make the 404 below unreadable.
    assert (await _get(harness, _bearer(value)))[0] == 200
    harness.su.execute(
        "DELETE FROM m02_tenancy.tenants WHERE id = %s", (to_uuid(created.tenant.id, "ten"),)
    )
    refused = await _get(harness, _bearer(value))
    assert refused == (404, "tenant.not_found")

    # The refusal is also an error path that held a live credential, so it is where to check the
    # other half of ruling R16: a refusal must not echo what it was handed. Asserted here rather
    # than in tests/m02/test_buyer_key_route.py, whose app overrides the context dependency and so
    # never looks at the bearer at all -- an assertion there would have passed over nothing.
    #
    # Over the WHOLE response and the request's logs, not over what _get returns: that helper
    # reduces a body to (status, code), so a value echoed anywhere else in the JSON would have
    # survived an assertion against it.
    with caplog.at_level(logging.DEBUG):
        whole = await _raw(harness, _bearer(value))
    absent(value, whole.text, "the refusal's response body")
    absent(value, caplog.text, "the logs of the refused request")


async def test_the_document_the_app_serves_lists_m2s_operations(
    harness: RealM02Harness,
) -> None:
    """The routes are mounted on the app, not merely written.

    ``openapi/v1.json`` is checked for drift by its own script; this asserts the other direction --
    that the process actually serves them -- so a router that was defined and never mounted cannot
    pass by being in the checked-in document.
    """
    url = harness.install.url("oaf_app", harness.database)
    app = create_app(Settings(env="dev", database_url=SecretStr(url)))
    try:
        # Read from the app's own document rather than by walking app.routes: the gateway mounts
        # each module's router wrapped, so the routes are nested and a walk that missed them would
        # report an empty set -- which looks exactly like a module that was never mounted.
        document = app.openapi()
    finally:
        await app.state.gateway.identity.resolver._engine.dispose()  # noqa: SLF001
    served = {
        operation["operationId"]
        for path in document["paths"].values()
        for operation in path.values()
        if isinstance(operation, dict) and "operationId" in operation
    }
    assert {
        "getCurrentTenant",
        "createBuyerTenant",
        "listBuyerTenants",
        "getBuyerTenant",
        "suspendBuyerTenant",
        "reactivateBuyerTenant",
        "createTenantExport",
        "getTenantExport",
        "listWorkspacesForOperator",
        "suspendWorkspaceAsOperator",
        "reactivateWorkspaceAsOperator",
        "setWorkspacePublisherStatus",
    } <= served
    # updateCurrentTenant is deliberately not served: there is no operation, grant or definer
    # behind it (see install_tenancy). Asserted so that adding it silently fails here.
    assert "updateCurrentTenant" not in served


async def test_one_app_refuses_the_bearer_as_soon_as_the_route_suspends(
    harness: RealM02Harness,
) -> None:
    """The done-when, measured the way a process actually runs: one app, several requests.

    The test above builds a fresh app per request, so each one gets a cold resolver. That proves
    the *read* is wired and proves nothing about a live process -- M1 caches an admission for
    ``DEFAULT_TTL`` seconds, so a bearer admitted a moment before a suspension keeps being admitted
    until the entry ages out. This drives the suspension **through the route** on the same app that
    then re-reads, which is the only arrangement where the cache is in the way.
    """
    publisher = await harness.member(await harness.seed_tenant("Pub", is_publisher=True), "owner")
    created = await harness.tenancy.create_buyer_tenant(publisher, "Acme", "en")
    buyer_key = created.api_key.value.get_secret_value()
    publisher_key = (await harness.api_key_for(publisher, "admin")).get_secret_value()

    url = harness.install.url("oaf_app", harness.database)
    app = create_app(Settings(env="dev", database_url=SecretStr(url)))
    transport = httpx.ASGITransport(app=app)
    try:
        async with httpx.AsyncClient(transport=transport, base_url="http://api.test") as client:
            first = await client.get(TENANT, headers=_bearer(buyer_key))
            assert first.status_code == 200, first.json()

            suspend = await client.post(
                f"/v1/buyer-tenants/{created.tenant.id}/suspension",
                headers=_bearer(publisher_key),
                json={"reason": "unpaid"},
            )
            assert suspend.status_code == 200, suspend.json()
            assert suspend.json()["state"] == "suspended"

            refused = await client.get(TENANT, headers=_bearer(buyer_key))
            assert (refused.status_code, refused.json()["error"]["code"]) == (
                403,
                "tenant.suspended",
            )

            back = await client.post(
                f"/v1/buyer-tenants/{created.tenant.id}/reactivation",
                headers=_bearer(publisher_key),
            )
            assert back.status_code == 200, back.json()
            again = await client.get(TENANT, headers=_bearer(buyer_key))
            assert again.status_code == 200, again.json()
    finally:
        await app.state.gateway.identity.resolver._engine.dispose()  # noqa: SLF001


async def test_the_state_filter_pages_over_matching_rows_only(
    harness: RealM02Harness,
) -> None:
    """``?state=`` reaches the definer, so the limit applies to matching rows.

    The failing shape this is written against: with the filter applied to a page *after* it was
    read, ``limit=1`` fetches one row by id order, and if that row does not match the filter the
    answer is an empty ``items`` with a cursor -- which means "look further" and reads as "there
    are none". Two children are created and the **first by id** is left active, so an empty first
    page is exactly what the wrong implementation returns.
    """
    publisher = await harness.member(await harness.seed_tenant("Pub", is_publisher=True), "owner")
    first = await harness.tenancy.create_buyer_tenant(publisher, "One", "en")
    second = await harness.tenancy.create_buyer_tenant(publisher, "Two", "en")
    # Suspend whichever sorts later, so the earlier id is an active row the filter must skip.
    earlier, later = sorted([first.tenant.id, second.tenant.id])
    await harness.tenancy.suspend_buyer(publisher, later, None)
    key = (await harness.api_key_for(publisher, "admin")).get_secret_value()

    url = harness.install.url("oaf_app", harness.database)
    app = create_app(Settings(env="dev", database_url=SecretStr(url)))
    transport = httpx.ASGITransport(app=app)
    try:
        async with httpx.AsyncClient(transport=transport, base_url="http://api.test") as client:
            reply = await client.get(
                "/v1/buyer-tenants", params={"state": "suspended", "limit": 1}, headers=_bearer(key)
            )
            assert reply.status_code == 200, reply.json()
            page = reply.json()
            assert [item["id"] for item in page["items"]] == [later], page
            # The active child is skipped by the definer, not returned and then dropped.
            assert earlier not in [item["id"] for item in page["items"]]
            # And an unknown value is refused rather than quietly ignored.
            bad = await client.get(
                "/v1/buyer-tenants", params={"state": "elsewhere"}, headers=_bearer(key)
            )
            assert bad.status_code == 422, bad.json()
    finally:
        await app.state.gateway.identity.resolver._engine.dispose()  # noqa: SLF001


class _Unobserved:
    """M2 with no observer attached, for the control below.

    ``build_engine_and_resolver`` wires the cache observer when it is handed a ``PostgresTenancy``,
    so an injected real service would be observed like the one the process builds. This forwards
    every call to a real service while not *being* one, which is the only way to get the
    pre-fix behaviour out of the current code.
    """

    def __init__(self, inner: Any) -> None:
        self._inner = inner

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)


async def test_the_refusal_above_comes_from_eviction_and_not_from_never_caching(
    harness: RealM02Harness,
) -> None:
    """The control for ``test_one_app_refuses_the_bearer_as_soon_as_the_route_suspends``.

    That test asserts a suspended bearer is refused promptly. It would read the same way if M1
    never cached an ``api_key`` admission at all -- in which case the eviction it is named for
    would be doing nothing and the test would still be green. So: run the same sequence against an
    app whose M2 has no observer attached, and require the **stale** answer. If this ever starts
    refusing too, the other test has stopped measuring eviction and nobody would otherwise notice.
    """
    publisher = await harness.member(await harness.seed_tenant("Pub", is_publisher=True), "owner")
    created = await harness.tenancy.create_buyer_tenant(publisher, "Acme", "en")
    buyer_key = created.api_key.value.get_secret_value()

    url = harness.install.url("oaf_app", harness.database)
    app = create_app(
        Settings(env="dev", database_url=SecretStr(url)),
        tenancy=cast(Any, _Unobserved(harness.service)),
    )
    transport = httpx.ASGITransport(app=app)
    try:
        async with httpx.AsyncClient(transport=transport, base_url="http://api.test") as client:
            assert (await client.get(TENANT, headers=_bearer(buyer_key))).status_code == 200
            await harness.tenancy.suspend_buyer(publisher, created.tenant.id, None)
            stale = await client.get(TENANT, headers=_bearer(buyer_key))
    finally:
        await app.state.gateway.identity.resolver._engine.dispose()  # noqa: SLF001

    # Admitted on a cached entry, and then refused by the action check rather than by admission --
    # the exact pair of symptoms the fix was for. If this is ever 403 tenant.suspended, the cache
    # is no longer in the way and the test this controls has become tautological.
    assert stale.status_code == 403
    assert stale.json()["error"]["code"] == "auth.forbidden"
