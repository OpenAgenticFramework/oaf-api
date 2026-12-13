# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Every connection kind's secret fields are ones M3 stores (oaf-api#687).

``http_bearer`` named the field ``token`` with the M3 kind ``api_key``, whose one field is
``api_key``, so no connection of it could be created. The requests below are typed from the list
``GET /v1/connection-kinds`` answers, as a client's form is, over the real app and the real vault.
"""

from typing import Any

import httpx2 as httpx
import pytest
from oaf_kernel.contracts.m03_vault import SecretValue
from pydantic import SecretStr

from oaf_api.app import create_app
from oaf_api.m03_vault import crypto
from oaf_api.m05_tools.kinds import KINDS
from oaf_api.m05_tools.types import (
    ConnectionSecret,
    CreateConnectionRequest,
    NewConnectionLimit,
    NewConnectionSettings,
    ReplaceConnectionSecretRequest,
    UpdateConnectionRequest,
)
from tests.m05.harness import RealConnectionsHarness

BASE = "https://api.example.test/v2"
BEARER = "bt_plantedKindSecretBearer0123456789abcdefXY"
NEW = "bt_plantedKindSecretReplaced0123456789abcdYZ"
#: One valid value per setting a kind may take.
SETTINGS = {
    "repository": "acme/website",
    "base_url": BASE,
    "header_name": "X-Weather-Key",
    "imap_host": "imap.example.test",
    "smtp_host": "smtp.example.test",
    "sender": "news@example.test",
}
#: What each kind's secret is, literally; an OAuth kind's is stored by its consent.
EXPECTED = {
    "github_token": ("key_value", ["token"]),
    "http_api_key": ("api_key", ["api_key"]),
    "http_bearer": ("key_value", ["token"]),
    "http_basic": ("username_password", ["username", "password"]),
    "gmail": ("oauth_token_set", ["access_token", "refresh_token"]),
    "google_calendar": ("oauth_token_set", ["access_token", "refresh_token"]),
    "github_oauth": ("oauth_token_set", ["access_token", "refresh_token"]),
    "imap_smtp": ("username_password", ["username", "password"]),
    "serpapi": ("api_key", ["api_key"]),
    "yt2txt": ("api_key", ["api_key"]),
}


def test_every_kinds_fields_are_the_ones_the_vault_accepts_for_its_secret_kind() -> None:
    assert {
        name: (kind.secret_kind, list(kind.secret_fields)) for name, kind in KINDS.items()
    } == EXPECTED
    for name, kind in KINDS.items():
        fields = {f: SecretStr(f"planted-{f}") for f in kind.secret_fields}
        value = SecretValue.model_validate({"kind": kind.secret_kind, "fields": fields})
        stored = crypto.normalise(value)
        assert sorted(stored) == sorted(kind.secret_fields), name


async def test_every_kind_is_created_over_http_with_the_fields_the_kinds_list_names(
    harness: RealConnectionsHarness,
) -> None:
    bearer = await harness.session_bearer("t1", "builder")
    app = create_app(harness.app_settings(), forwards=False)
    headers = {"Authorization": f"Bearer {bearer.get_secret_value()}"}
    statuses: dict[str, int] = {}
    ids: dict[str, str] = {}
    try:
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(
                transport=transport, base_url="http://api.test", headers=headers
            ) as c:
                kinds = (await c.get("/v1/connection-kinds")).json()["items"]
                for kind in kinds:
                    body: dict[str, Any] = {
                        "name": kind["kind"],
                        "kind": kind["kind"],
                        "settings": {s: SETTINGS[s] for s in kind["settings"]},
                    }
                    if kind["auth_method"] != "oauth":
                        body["secret"] = {
                            f: f"{kind['kind']}-{f}-planted-687" for f in kind["secret_fields"]
                        }
                    reply = await c.post("/v1/connections", json=body)
                    statuses[kind["kind"]] = reply.status_code
                    ids[kind["kind"]] = reply.json().get("id", "")
    finally:
        await app.state.gateway.aclose()
        await app.state.gateway.identity.resolver._engine.dispose()
    # An OAuth kind is created with no secret: its tokens come from its consent.
    assert statuses == dict.fromkeys(EXPECTED, 201)
    # The vault holds exactly the named fields, each with what was sent for it.
    ctx = await harness.context("t1", "session", "owner")
    for name, (secret, fields) in EXPECTED.items():
        if secret == "oauth_token_set":
            continue
        info = await harness.connections.get_connection(ctx, ids[name])
        value = await harness.vault.for_module("M5").use_secret(
            ctx, str(info.secret_id), "connection_test"
        )
        assert value.kind == secret
        assert {f: v.get_secret_value() for f, v in value.fields.items()} == {
            f: f"{name}-{f}-planted-687" for f in fields
        }


def _request() -> CreateConnectionRequest:
    return CreateConnectionRequest(
        name="Ledger",
        kind="http_bearer",
        secret=ConnectionSecret(token=SecretStr(BEARER)),
        settings=NewConnectionSettings(base_url=BASE),
    )


async def test_an_http_bearers_route_and_test_send_the_bearer(
    harness: RealConnectionsHarness,
) -> None:
    """The route the broker gets names ``Authorization: Bearer`` and the ``token`` field of the
    handle that holds it; the connection test sends exactly that."""
    ctx = await harness.context("t1", "session", "builder")
    created = await harness.connections.create(ctx, _request())
    await harness.connections.update(
        ctx,
        created.id,
        UpdateConnectionRequest(
            limits=[NewConnectionLimit(method="GET", path="/entries", query_keys=[])]
        ),
    )
    run = await harness.run_context("t1", [created.id])
    harness.assign_for_run(run, created.id)  # created restricted (release 2)
    [route] = await harness.connections.route_specs(run, [created.id])
    assert (route.base_url, route.inject_header, route.inject_scheme, route.inject_encoding) == (
        BASE,
        "Authorization",
        "Bearer",
        "raw",
    )
    assert route.secret_field == "token"
    value = await harness.vault.for_module("M5").use_secret(ctx, route.secret_id, "connection_test")
    assert value.fields[route.secret_field].get_secret_value() == BEARER

    assert (await harness.connections.test(ctx, created.id)).ok is True
    sent = [r.injected_headers for r in harness.egress.requests if r.injected_headers]
    assert [{k: v.get_secret_value() for k, v in h.items()} for h in sent] == [
        {"Authorization": f"Bearer {BEARER}"}
    ]


@pytest.mark.parametrize(
    ("kind", "host", "test", "name", "encoding", "requests"),
    [
        ("serpapi", "serpapi.com", "/account.json", "api_key", "query", {"GET /search.json"}),
        (
            "yt2txt",
            "yt2txt.com",
            "/v1/account",
            "X-API-Key",
            "raw",
            {"GET /v1/jobs", "GET /v1/jobs/{id}", "POST /v1/transcribe"},
        ),
    ],
)
async def test_a_service_kind_needs_only_its_key_and_sends_it_where_the_service_reads_it(
    harness: RealConnectionsHarness,
    kind: str,
    host: str,
    test: str,
    name: str,
    encoding: str,
    requests: set[str],
) -> None:
    ctx = await harness.context("t1", "session", "builder")
    body = CreateConnectionRequest(
        name="Mine", kind=kind, secret=ConnectionSecret(api_key=SecretStr(NEW))
    )
    created = await harness.connections.create(ctx, body)
    assert created.secret_hosts == [host]
    run = await harness.run_context("t1", [created.id])
    [route] = await harness.connections.route_specs(run, [created.id])
    assert (route.route, route.base_url, route.inject_header, route.inject_encoding) == (
        f"{created.id}.{kind}",
        f"https://{host}",
        name,
        encoding,
    )
    assert {f"{a.method} {a.path}" for a in route.allowed or ()} == requests
    assert (await harness.connections.test(ctx, created.id)).ok is True
    vetted, sent = harness.egress.requests
    # The test's own address never names the key: it travels apart, in the one field it belongs to.
    assert vetted.url == sent.url == f"https://{host}{test}"
    assert not vetted.injected_headers and not vetted.injected_query
    placed, empty = sent.injected_headers, sent.injected_query
    if encoding == "query":
        placed, empty = empty, placed
    assert {k: v.get_secret_value() for k, v in placed.items()} == {name: NEW} and not empty


async def test_a_secret_stored_under_the_earlier_kind_still_works_and_is_replaced(
    harness: RealConnectionsHarness, monkeypatch: pytest.MonkeyPatch
) -> None:
    """None can exist through the API, but a stored one is read under the kind it was stored with:
    a ``token`` held as ``api_key`` still routes, tests and is replaced."""
    ctx = await harness.context("t1", "session", "builder")
    earlier = KINDS["http_bearer"].model_copy(update={"secret_kind": "api_key"})
    with monkeypatch.context() as patch:
        patch.setitem(crypto.KIND_FIELDS, "api_key", frozenset({"token"}))
        patch.setattr(harness.connections, "_kinds", {**KINDS, "http_bearer": earlier})
        created = await harness.connections.create(ctx, _request())

    async def held() -> tuple[str, dict[str, str]]:
        info = await harness.connections.get_connection(ctx, created.id)
        value = await harness.vault.for_module("M5").use_secret(
            ctx, str(info.secret_id), "connection_test"
        )
        return value.kind, {f: v.get_secret_value() for f, v in value.fields.items()}

    assert await held() == ("api_key", {"token": BEARER})
    assert (await harness.connections.test(ctx, created.id)).ok is True
    assert harness.egress.carried(BEARER) == [f"{BASE}/"]
    await harness.connections.replace_secret(
        ctx,
        created.id,
        ReplaceConnectionSecretRequest(secret=ConnectionSecret(token=SecretStr(NEW))),
    )
    assert await held() == ("key_value", {"token": NEW})
    assert (await harness.connections.test(ctx, created.id)).ok is True
    assert harness.egress.carried(NEW) == [f"{BASE}/"]
