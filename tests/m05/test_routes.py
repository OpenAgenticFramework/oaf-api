# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M5's connection routes through the real HTTP app (``create_app``), with its real vault.

The leak test the unit of the service cannot make: a token posted to ``POST /v1/connections``
must not come back from that route or from ``GET``/list, must not reach a log record of any
logger, and must not reach the tenant's audit stream -- M5's entries **or** the vault's own -- in
any form the broker could inject.
"""

import logging
from typing import Any

import httpx2 as httpx
import pytest

from oaf_api.app import create_app
from tests.m05.allowlist import leaked
from tests.m05.harness import RealConnectionsHarness

TOKEN = "ghp_plantedS12HttpToken0123456789abcdefXYZ"
REPOSITORY = "acme/website"


async def test_connection_secret_never_returned_or_logged_over_http(
    harness: RealConnectionsHarness, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)  # the root logger: every logger propagates to it
    bearer = await harness.session_bearer("t1", "builder")
    tenant_id = harness.m01.tenant("t1")
    app = create_app(harness.app_settings(), forwards=False)
    headers = {"Authorization": f"Bearer {bearer.get_secret_value()}"}
    texts: list[str] = []
    try:
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://api.test") as c:

                async def call(method: str, path: str, body: Any = None) -> httpx.Response:
                    reply = await c.request(method, path, headers=headers, json=body)
                    texts.append(reply.text)
                    texts.extend(f"{k}: {v}" for k, v in reply.headers.items())
                    return reply

                created = await call(
                    "POST",
                    "/v1/connections",
                    {
                        "name": "Website repo",
                        "kind": "github_token",
                        "secret": {"token": TOKEN},
                        "settings": {"repository": REPOSITORY},
                    },
                )
                assert created.status_code == 201, created.status_code
                connection = created.json()
                assert (connection["kind"], connection["settings"]["repository"]) == (
                    "github_token",
                    REPOSITORY,
                )
                assert "secret" not in connection and "secret_id" not in connection
                got = await call("GET", f"/v1/connections/{connection['id']}")
                listed = await call("GET", "/v1/connections")
                assert got.status_code == 200 and got.json()["id"] == connection["id"]
                assert [c["id"] for c in listed.json()["items"]] == [connection["id"]]
                # A refused create echoes nothing of what was posted either.
                refused = await call(
                    "POST",
                    "/v1/connections",
                    {
                        "name": "Bad",
                        "kind": "github_token",
                        "secret": {"token": TOKEN, "tokne": TOKEN},
                        "settings": {"repository": REPOSITORY},
                    },
                )
                assert refused.status_code in (400, 422), refused.status_code
    finally:
        await app.state.gateway.aclose()
        await app.state.gateway.identity.resolver._engine.dispose()

    audit = harness.all_audit_rows(tenant_id)
    actions = [a for a, _ in audit]
    assert "connection.create" in actions and "vault.secret.created" in actions, actions
    logs = [r.getMessage() for r in caplog.records] + [str(r.args) for r in caplog.records]
    for surface, found in (
        ("responses", texts),
        ("logs", logs),
        ("audit", [row for _, row in audit]),
        ("rows", [str(r) for r in harness.rows(tenant_id)]),
    ):
        if surface != "logs":  # nothing on this path has to log; the others are always there
            assert found, surface
        assert (surface, leaked(TOKEN, found)) == (surface, [])
    # The control: the vault holds the token under the connection's handle.
    ctx = await harness.context("t1", "session", "owner")
    info = await harness.connections.get_connection(ctx, connection["id"])
    assert await harness.vault_value(ctx, info) == TOKEN


KEY = "wk_plantedPhase3HttpKey0123456789abcdefUVW"
NEW_KEY = "wk_plantedPhase3NewHttpKey0123456789abcdQR"


async def test_no_connection_response_carries_the_planted_secret(
    harness: RealConnectionsHarness, caplog: pytest.LogCaptureFixture
) -> None:
    """oaf-api#42's done-when: every connection operation over the real app -- create, get,
    list, update, replace the secret, test, delete, and their refusals -- answers no form of the
    planted key, the replaced one included, and no log record holds one either."""
    caplog.set_level(logging.DEBUG)
    bearer = await harness.session_bearer("t1", "builder")
    app = create_app(harness.app_settings(), forwards=False)
    headers = {"Authorization": f"Bearer {bearer.get_secret_value()}"}
    texts: list[str] = []
    statuses: list[tuple[str, int]] = []
    try:
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://api.test") as c:

                async def call(label: str, method: str, path: str, body: Any = None) -> Any:
                    reply = await c.request(method, path, headers=headers, json=body)
                    texts.append(reply.text)
                    texts.extend(f"{k}: {v}" for k, v in reply.headers.items())
                    statuses.append((label, reply.status_code))
                    return reply

                new = {
                    "name": "Weather",
                    "kind": "http_api_key",
                    "secret": {"api_key": KEY},
                    "settings": {"base_url": "https://api.example.test"},
                }
                created = (await call("create", "POST", "/v1/connections", new)).json()
                cid = created["id"]
                path = f"/v1/connections/{cid}"
                await call(
                    "create, wrong field",
                    "POST",
                    "/v1/connections",
                    {**new, "secret": {"api_key": KEY, "token": KEY}},
                )
                await call(
                    "create, bad url",
                    "POST",
                    "/v1/connections",
                    {**new, "settings": {"base_url": f"https://{KEY}@api.example.test"}},
                )
                await call("get", "GET", path)
                await call("list", "GET", "/v1/connections")
                await call("kinds", "GET", "/v1/connection-kinds")
                limits = [{"method": "GET", "path": "/forecast", "query_keys": []}]
                await call("update", "PATCH", path, {"name": "Renamed", "limits": limits})
                await call("update, enters box", "PATCH", path, {"enters_box": True})
                await call("replace", "PUT", f"{path}/secret", {"secret": {"api_key": NEW_KEY}})
                await call("replace, blank", "PUT", f"{path}/secret", {"secret": {"api_key": " "}})
                await call("test", "POST", f"{path}/test")
                await call("delete", "DELETE", path)
                await call("get, gone", "GET", path)
    finally:
        await app.state.gateway.aclose()
        await app.state.gateway.identity.resolver._engine.dispose()

    assert statuses == [
        ("create", 201),
        ("create, wrong field", 400),
        ("create, bad url", 400),
        ("get", 200),
        ("list", 200),
        ("kinds", 200),
        ("update", 200),
        ("update, enters box", 403),
        ("replace", 200),
        ("replace, blank", 400),
        # No service token in this app, so no egress proxy: unavailable, not a pass or a fail.
        ("test", 503),
        ("delete", 204),
        ("get, gone", 404),
    ]
    logs = [r.getMessage() for r in caplog.records] + [str(r.args) for r in caplog.records]
    for secret in (KEY, NEW_KEY):
        assert leaked(secret, texts) == [] and leaked(secret, logs) == []
