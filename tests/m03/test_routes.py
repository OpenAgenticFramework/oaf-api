# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The six section 3 secret routes, driven over HTTP against the real vault (Task 17).

M1 is not built yet, so the permission check is M1's kernel fake, given the M03 contract's own
``ACTIONS``; every credential it issues is also written to ``oaf.credentials``, so the vault opens
its transactions under the same credential the route was called with.

The expected operation → action table below is copied from M03 section 3 ("Actions"), not read
from the routes module.
"""

import hashlib
import hmac
import logging
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

import httpx2 as httpx
import pytest
from fastapi import FastAPI, Request
from oaf_kernel.context import Actor, TenantContext, current_context
from oaf_kernel.contracts.m01_identity import Role
from oaf_kernel.contracts.m03_vault import ACTIONS
from oaf_kernel.errors import ApiError, install_error_handler
from oaf_kernel.fakes.m01_identity import FakeIdentity, hash_token
from oaf_kernel.ids import new_id, to_uuid
from oaf_kernel.testing.m03_vault import api_key
from pydantic import SecretStr
from sqlalchemy import text

from oaf_api.m01_identity.authorize import ActionRegistry, PostgresAuthorizer
from oaf_api.m03_vault.routes import secrets_router
from tests.m01.harness import RealM01Harness
from tests.m03.harness import RealVaultHarness

PLANT = "sk-PLANT-routes-7d41"
PLANT_2 = "sk-PLANT-routes-second-0b9e"

# M03 section 3, "Actions" (ruled 2026-11-01).
SECTION_3 = {
    "listSecrets": "secret.read",
    "getSecret": "secret.read",
    "createSecret": "secret.create",
    "updateSecret": "secret.update",
    "replaceSecretValue": "secret.update",
    "deleteSecret": "secret.delete",
}


@dataclass
class Api:
    harness: RealVaultHarness
    identity: FakeIdentity
    client: httpx.AsyncClient
    contexts: dict[str, TenantContext]
    resolve: Callable[[Request], Awaitable[TenantContext]]

    async def caller(self, tenant: str, role: Role, kind: str = "session") -> str:
        """A credential of ``kind`` for a member with ``role``: in M1's fake and in the database.
        Returns the bearer the test sends."""
        self.identity.set_tenant(tenant)
        user = self.identity.add_user(f"{new_id('usr')}@example.com", "planted")
        self.identity.add_member(user, tenant, role)
        _, ctx = self.identity.issue(kind, tenant, user, timedelta(minutes=15))  # type: ignore[arg-type]
        assert ctx is not None
        async with self.harness.rooted() as conn:
            await conn.execute(
                text(
                    "INSERT INTO oaf.credentials (hash, tenant_id, kind, subject_id, expires_at) "
                    "VALUES (:h, :t, :k, :s, now() + interval '1 hour')"
                ),
                {
                    "h": ctx.credential_hash.get_secret_value(),
                    "t": to_uuid(tenant, "ten"),
                    "k": kind,
                    "s": to_uuid(user, "usr"),
                },
            )
            await conn.execute(
                text("INSERT INTO oaf.memberships (user_id, tenant_id, role) VALUES (:u, :t, :r)"),
                {"u": to_uuid(user, "usr"), "t": to_uuid(tenant, "ten"), "r": role},
            )
        bearer = new_id("tok")
        self.contexts[bearer] = ctx
        return bearer

    async def api_key(self, creator: str, role: Role) -> str:
        """An API key with ``role``, created by the session ``creator`` (M1's fake decides on the
        key's own role), and its credential row in the database."""
        session = self.contexts[creator]
        expires = self.harness.now + timedelta(hours=1)
        view, value = await self.identity.create_api_key(session, f"key-{role}", role, expires)
        ctx = TenantContext(
            tenant_id=session.tenant_id,
            actor=Actor(kind="api_key", id=view.api_key_id),
            credential="api_key",
            credential_hash=SecretStr(hash_token(value.get_secret_value())),
            source="api_key",
            request_id=new_id("req"),
        )
        async with self.harness.rooted() as conn:
            await conn.execute(
                text(
                    "INSERT INTO oaf.credentials (hash, tenant_id, kind, expires_at) "
                    "VALUES (:h, :t, 'api_key', now() + interval '1 hour')"
                ),
                {
                    "h": ctx.credential_hash.get_secret_value(),
                    "t": to_uuid(session.tenant_id, "ten"),
                },
            )
        bearer = new_id("tok")
        self.contexts[bearer] = ctx
        return bearer

    def other_kind(self, tenant: str, kind: str) -> str:
        """A credential of a kind the secret routes do not admit (never reaches the database)."""
        _, ctx = self.identity.issue(
            kind, tenant, new_id({"delegation": "pub"}.get(kind, kind)), timedelta(minutes=15)
        )  # type: ignore[arg-type]
        assert ctx is not None
        bearer = new_id("tok")
        self.contexts[bearer] = ctx
        return bearer

    async def call(self, bearer: str, method: str, path: str, **kw: Any) -> httpx.Response:
        headers = {"Authorization": f"Bearer {bearer}"}
        return await self.client.request(method, f"/v1{path}", headers=headers, **kw)

    def actions_since(self, before: int) -> list[str]:
        return [d.action for d in self.identity.decisions[before:]]


@pytest.fixture
async def api(harness: RealVaultHarness) -> AsyncIterator[Api]:
    identity = FakeIdentity(lambda: harness.now)
    identity.declare_actions(ACTIONS)
    app = FastAPI()
    install_error_handler(app)
    app.include_router(secrets_router(harness.real, identity), prefix="/v1")
    contexts: dict[str, TenantContext] = {}

    async def context(request: Request) -> TenantContext:
        auth = request.headers.get("authorization", "")
        ctx = contexts.get(auth.removeprefix("Bearer "))
        if ctx is None:
            raise ApiError("auth.unauthenticated", status=401)
        return ctx

    app.dependency_overrides[current_context] = context
    transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="http://api.test") as client:
        yield Api(harness, identity, client, contexts, context)


def _body(value: str = PLANT, name: str = "planted") -> dict[str, Any]:
    return {"name": name, "kind": "api_key", "fields": {"api_key": value}}


async def _create(api: Api, bearer: str, **kw: Any) -> dict[str, Any]:
    r = await api.call(bearer, "POST", "/secrets", json=_body(**kw))
    assert r.status_code == 200, r.text
    return dict(r.json())


async def test_each_route_asks_m1_for_its_section_3_action(api: Api) -> None:
    tenant = await api.harness.tenant_with_key()
    admin = await api.caller(tenant, "admin")
    calls: dict[str, tuple[str, str, dict[str, Any]]] = {
        "createSecret": ("POST", "/secrets", {"json": _body()}),
        "listSecrets": ("GET", "/secrets", {}),
        "getSecret": ("GET", "/secrets/{id}", {}),
        "updateSecret": ("PATCH", "/secrets/{id}", {"json": {"description": "d"}}),
        "replaceSecretValue": (
            "PUT",
            "/secrets/{id}/value",
            {"json": {"fields": {"api_key": PLANT_2}}},
        ),
        "deleteSecret": ("DELETE", "/secrets/{id}", {}),
    }
    secret_id = ""
    asked: dict[str, list[str]] = {}
    for operation, (method, path, kw) in calls.items():
        before = len(api.identity.decisions)
        r = await api.call(admin, method, path.format(id=secret_id), **kw)
        assert r.status_code in (200, 204), (operation, r.text)
        secret_id = secret_id or r.json()["id"]
        asked[operation] = api.actions_since(before)
    assert asked == {op: [action] for op, action in SECTION_3.items()}
    assert all(d.allowed for d in api.identity.decisions)


async def test_below_admin_is_refused_before_any_row_is_touched(api: Api) -> None:
    tenant = await api.harness.tenant_with_key()
    admin = await api.caller(tenant, "admin")
    secret = await _create(api, admin)
    missing = "sec_" + uuid.uuid4().hex
    events, audit = len(api.harness.events()), len(api.harness.audit())
    for role in ("viewer", "operator", "builder"):
        caller = await api.caller(tenant, role)  # type: ignore[arg-type]
        for method, path, kw in (
            ("GET", "/secrets", {}),
            ("POST", "/secrets", {"json": _body(name=f"by-{role}")}),
            ("GET", f"/secrets/{secret['id']}", {}),
            ("GET", f"/secrets/{missing}", {}),  # 403, not 404: no existence oracle
            ("PATCH", f"/secrets/{secret['id']}", {"json": {"name": "renamed"}}),
            ("PUT", f"/secrets/{secret['id']}/value", {"json": {"fields": {"api_key": PLANT_2}}}),
            ("DELETE", f"/secrets/{secret['id']}", {}),
            ("DELETE", f"/secrets/{missing}", {}),
            ("PATCH", f"/secrets/{missing}", {"json": {"name": "renamed"}}),
            ("PUT", f"/secrets/{missing}/value", {"json": {"fields": {"api_key": PLANT_2}}}),
        ):
            r = await api.call(caller, method, path, **kw)
            assert (r.status_code, r.json()["error"]["code"]) == (403, "auth.forbidden"), (
                role,
                method,
                path,
            )
    # Nothing was written, emitted or audited, and the secret is as the admin left it.
    assert (len(api.harness.events()), len(api.harness.audit())) == (events, audit)
    r = await api.call(admin, "GET", f"/secrets/{secret['id']}")
    assert r.json() == secret
    used = await api.harness.for_module("M4").use_secret(
        api.contexts[admin], secret["id"], "key_test"
    )
    assert used.fields["api_key"].get_secret_value() == PLANT
    # Control: the admin does get the 404 the refused callers were not told.
    r = await api.call(admin, "GET", f"/secrets/{missing}")
    assert (r.status_code, r.json()["error"]["code"]) == (404, "vault.secret_not_found")


@pytest.mark.parametrize("kind", ["run", "job", "delegation"])
async def test_other_credential_kinds_are_refused_before_authorize(api: Api, kind: str) -> None:
    tenant = await api.harness.tenant_with_key()
    caller = api.other_kind(tenant, kind)
    before = len(api.identity.decisions)
    for method, path, kw in (
        ("GET", "/secrets", {}),
        ("POST", "/secrets", {"json": _body()}),
        ("GET", "/secrets/sec_" + uuid.uuid4().hex, {}),
        ("DELETE", "/secrets/sec_" + uuid.uuid4().hex, {}),
    ):
        r = await api.call(caller, method, path, **kw)
        assert (r.status_code, r.json()["error"]["code"]) == (
            403,
            "auth.credential_kind_not_accepted",
        )
    assert api.actions_since(before) == []


async def test_api_key_is_admitted_on_its_own_role(api: Api) -> None:
    tenant = await api.harness.tenant_with_key()
    admin = await api.caller(tenant, "admin")
    admin_key = await api.api_key(admin, "admin")
    builder_key = await api.api_key(admin, "builder")
    secret = await _create(api, admin_key)
    r = await api.call(admin_key, "GET", f"/secrets/{secret['id']}")
    assert r.status_code == 200 and r.json()["id"] == secret["id"]
    r = await api.call(builder_key, "GET", f"/secrets/{secret['id']}")
    assert (r.status_code, r.json()["error"]["code"]) == (403, "auth.forbidden")


async def test_no_response_or_log_line_carries_a_value(
    api: Api, masked_caplog: pytest.LogCaptureFixture
) -> None:
    caplog = masked_caplog
    tenant = await api.harness.tenant_with_key()
    admin = await api.caller(tenant, "admin")
    builder = await api.caller(tenant, "builder")
    responses: list[httpx.Response] = []

    async def call(bearer: str, method: str, path: str, **kw: Any) -> httpx.Response:
        r = await api.call(bearer, method, path, **kw)
        responses.append(r)
        return r

    with caplog.at_level(logging.DEBUG):
        created = (await call(admin, "POST", "/secrets", json=_body())).json()
        sid = created["id"]
        await call(admin, "GET", "/secrets")
        await call(admin, "GET", "/secrets", params={"kind": "api_key"})
        await call(admin, "GET", f"/secrets/{sid}")
        await call(admin, "PATCH", f"/secrets/{sid}", json={"description": "d"})
        await call(admin, "PUT", f"/secrets/{sid}/value", json={"fields": {"api_key": PLANT_2}})
        stored = await api.harness.for_module("M4").use_secret(api.contexts[admin], sid, "key_test")
        # Every refusal path, each carrying a value.
        failing = [
            (admin, "POST", "/secrets", {"json": _body()}),  # name taken
            (
                admin,
                "POST",
                "/secrets",
                {"json": {**_body(name="n2"), "kind": "username_password"}},
            ),
            (admin, "POST", "/secrets", {"json": {**_body(name="n3"), "tenant_id": PLANT}}),
            (admin, "POST", "/secrets", {"json": {**_body(name="n4"), "fields": PLANT}}),
            (admin, "POST", "/secrets", {"json": {**_body(name="n5"), "kind": PLANT}}),
            (admin, "POST", "/secrets", {"json": _body(name="x" * 300)}),
            (
                admin,
                "POST",
                "/secrets",
                {"content": b'{"name":"n6","fields":{"api_key":"' + PLANT.encode()},
            ),
            (admin, "PUT", f"/secrets/{sid}/value", {"json": {"fields": {"username": PLANT}}}),
            (
                admin,
                "PUT",
                f"/secrets/{sid}/value",
                {"json": {"fields": {"api_key": PLANT}, "kind": "x"}},
            ),
            (
                admin,
                "PUT",
                "/secrets/sec_" + uuid.uuid4().hex + "/value",
                {"json": {"fields": {"api_key": PLANT}}},
            ),
            (builder, "POST", "/secrets", {"json": _body(name="by-builder")}),
            (builder, "PUT", f"/secrets/{sid}/value", {"json": {"fields": {"api_key": PLANT}}}),
        ]
        for bearer, method, path, kw in failing:
            r = await call(bearer, method, path, **kw)
            assert r.status_code >= 400, (path, kw, r.text)
        await call(admin, "DELETE", f"/secrets/{sid}")
        # Control for the log scan: a line carrying both values is captured, masked.
        logging.getLogger("oaf.m03").warning("probe %s %s", PLANT, PLANT_2)
    assert len(responses) == 7 + len(failing)
    for r in responses:
        assert PLANT not in r.text and PLANT_2 not in r.text, r.text
        assert "fields" not in _keys(r.json() if r.content else None), r.text
    assert "probe" in caplog.text and "probe" in api.harness.logs.stream.getvalue()
    assert PLANT not in caplog.text and PLANT_2 not in caplog.text
    assert PLANT not in api.harness.logs.stream.getvalue()
    assert PLANT_2 not in api.harness.logs.stream.getvalue()
    # Controls: the values were really sent, and the replace really stored the second one.
    assert PLANT.encode() in responses[0].request.content
    assert stored.fields["api_key"].get_secret_value() == PLANT_2


def _keys(body: object) -> set[str]:
    """Every object key anywhere in a JSON body."""
    if isinstance(body, dict):
        return set(body) | {k for v in body.values() for k in _keys(v)}
    if isinstance(body, list):
        return {k for v in body for k in _keys(v)}
    return set()


async def test_replace_value_stores_the_new_value_under_the_secrets_own_kind(api: Api) -> None:
    tenant = await api.harness.tenant_with_key()
    admin = await api.caller(tenant, "admin")
    secret = await _create(api, admin)
    r = await api.call(
        admin, "PUT", f"/secrets/{secret['id']}/value", json={"fields": {"api_key": PLANT_2}}
    )
    assert r.status_code == 200 and r.json()["kind"] == "api_key"
    assert r.json()["last_rotated_at"] is not None
    used = await api.harness.for_module("M4").use_secret(
        api.contexts[admin], secret["id"], "key_test"
    )
    assert used.fields["api_key"].get_secret_value() == PLANT_2
    # A field the kind does not have is refused, and the stored value is unchanged.
    r = await api.call(
        admin, "PUT", f"/secrets/{secret['id']}/value", json={"fields": {"password": PLANT}}
    )
    assert (r.status_code, r.json()["error"]["code"]) == (400, "vault.invalid_secret_value")
    used = await api.harness.for_module("M4").use_secret(
        api.contexts[admin], secret["id"], "key_test"
    )
    assert used.fields["api_key"].get_secret_value() == PLANT_2
    # Another kind: the replacement keeps it, and takes that kind's fields.
    r = await api.call(
        admin,
        "POST",
        "/secrets",
        json={
            "name": "login",
            "kind": "username_password",
            "fields": {"username": "u", "password": PLANT},
        },
    )
    login = r.json()["id"]
    r = await api.call(
        admin,
        "PUT",
        f"/secrets/{login}/value",
        json={"fields": {"username": "u2", "password": PLANT_2}},
    )
    assert r.status_code == 200 and r.json()["kind"] == "username_password", r.text
    used = await api.harness.for_module("M4").use_secret(api.contexts[admin], login, "key_test")
    assert used.kind == "username_password"
    assert used.fields["password"].get_secret_value() == PLANT_2


async def test_tenant_is_the_credentials_never_the_requests(api: Api) -> None:
    tenant_a = await api.harness.tenant_with_key()
    tenant_b = await api.harness.tenant_with_key()
    admin_a = await api.caller(tenant_a, "admin")
    admin_b = await api.caller(tenant_b, "admin")
    secret = await _create(api, admin_a)
    # A tenant named in the body or the query is refused or ignored, never followed.
    r = await api.call(admin_b, "POST", "/secrets", json={**_body(name="x"), "tenant_id": tenant_a})
    assert (r.status_code, r.json()["error"]["code"]) == (422, "request.validation")
    r = await api.call(admin_b, "GET", "/secrets", params={"tenant_id": tenant_a})
    assert r.status_code == 200 and r.json()["items"] == []
    # Tenant A's secret, by id, from tenant B's admin: not found, and untouched.
    for method, path, kw in (
        ("GET", f"/secrets/{secret['id']}", {}),
        ("PATCH", f"/secrets/{secret['id']}", {"json": {"name": "taken-over"}}),
        ("PUT", f"/secrets/{secret['id']}/value", {"json": {"fields": {"api_key": PLANT_2}}}),
        ("DELETE", f"/secrets/{secret['id']}", {}),
    ):
        r = await api.call(admin_b, method, path, **kw)
        assert (r.status_code, r.json()["error"]["code"]) == (404, "vault.secret_not_found")
    # Control: tenant A still sees it, unchanged.
    r = await api.call(admin_a, "GET", "/secrets")
    assert [s["id"] for s in r.json()["items"]] == [secret["id"]]
    assert r.json()["items"][0] == secret


async def test_list_filters_by_kind_and_pages(api: Api) -> None:
    tenant = await api.harness.tenant_with_key()
    admin = await api.caller(tenant, "admin")
    keys = [(await _create(api, admin, name=f"key-{i}"))["id"] for i in range(3)]
    r = await api.call(
        admin,
        "POST",
        "/secrets",
        json={
            "name": "login",
            "kind": "username_password",
            "fields": {"username": "u", "password": PLANT},
        },
    )
    assert r.status_code == 200, r.text
    login = r.json()["id"]
    r = await api.call(admin, "GET", "/secrets", params={"kind": "username_password"})
    assert [s["id"] for s in r.json()["items"]] == [login]
    seen: list[str] = []
    cursor: str | None = None
    for _ in range(5):
        params: dict[str, Any] = {"kind": "api_key", "limit": 2}
        if cursor:
            params["cursor"] = cursor
        page = (await api.call(admin, "GET", "/secrets", params=params)).json()
        seen += [s["id"] for s in page["items"]]
        cursor = page["next_cursor"]
        if cursor is None:
            break
    assert seen == sorted(keys)
    r = await api.call(admin, "GET", "/secrets", params={"kind": "not_a_kind"})
    assert (r.status_code, r.json()["error"]["code"]) == (422, "request.validation")


async def test_update_renames_and_delete_answers_204(api: Api) -> None:
    tenant = await api.harness.tenant_with_key()
    admin = await api.caller(tenant, "admin")
    first = await _create(api, admin, name="first")
    second = await _create(api, admin, name="second")
    r = await api.call(admin, "PATCH", f"/secrets/{first['id']}", json={"name": "renamed"})
    assert r.status_code == 200 and r.json()["name"] == "renamed"
    r = await api.call(admin, "PATCH", f"/secrets/{second['id']}", json={"name": "renamed"})
    assert (r.status_code, r.json()["error"]["code"]) == (409, "vault.secret_name_taken")
    r = await api.call(admin, "DELETE", f"/secrets/{first['id']}")
    assert r.status_code == 204 and r.content == b""
    r = await api.call(admin, "GET", f"/secrets/{first['id']}")
    assert (r.status_code, r.json()["error"]["code"]) == (404, "vault.secret_not_found")
    r = await api.call(admin, "DELETE", f"/secrets/{first['id']}")
    assert (r.status_code, r.json()["error"]["code"]) == (404, "vault.secret_not_found")


async def test_routes_on_the_real_m1_check(api: Api) -> None:
    """The same routes on M1's real resolver and ``PostgresAuthorizer`` (oaf-api#110), with the
    M03 contract's ``ACTIONS`` registered: an admin session and an admin key pass, a builder is
    refused, and with nothing registered M1 refuses the admin too."""
    m1 = RealM01Harness(api.harness.install, api.harness.database)
    try:
        tenant = await api.harness.tenant_with_key()
        m1._tenants["A"] = tenant
        m1.su.execute(
            "INSERT INTO oaf.tenant_links (tenant_id, state) VALUES (%s, 'active') "
            "ON CONFLICT DO NOTHING",
            (to_uuid(tenant, "ten"),),
        )
        callers = {
            "admin": await m1.context("A", "session", "admin"),
            "admin_key": await m1.context("A", "api_key", "admin"),
            "builder": await m1.context("A", "session", "builder"),
            "builder_key": await m1.context("A", "api_key", "builder"),
        }
        api.contexts.update(callers)

        def client_for(registry: ActionRegistry) -> httpx.AsyncClient:
            authorizer = PostgresAuthorizer(m1.engine, registry, m1.tenancy)
            app = FastAPI()
            install_error_handler(app)
            app.include_router(secrets_router(api.harness.real, authorizer), prefix="/v1")
            app.dependency_overrides[current_context] = api.resolve
            transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
            return httpx.AsyncClient(transport=transport, base_url="http://api.test")

        async def call(
            client: httpx.AsyncClient, who: str, method: str, path: str, **kw: Any
        ) -> httpx.Response:
            headers = {"Authorization": f"Bearer {who}"}
            return await client.request(method, f"/v1{path}", headers=headers, **kw)

        m1.registry.declare(ACTIONS)
        async with client_for(m1.registry) as real:
            r = await call(real, "admin", "POST", "/secrets", json=_body())
            assert r.status_code == 200, r.text
            sid = r.json()["id"]
            r = await call(real, "admin_key", "GET", f"/secrets/{sid}")
            assert r.status_code == 200, r.text
            for who in ("builder", "builder_key"):
                for method, path, kw in (
                    ("GET", "/secrets", {}),
                    ("POST", "/secrets", {"json": _body(name="by-builder")}),
                    ("GET", f"/secrets/{sid}", {}),
                    ("PATCH", f"/secrets/{sid}", {"json": {"name": "renamed"}}),
                    ("PUT", f"/secrets/{sid}/value", {"json": {"fields": {"api_key": PLANT_2}}}),
                    ("DELETE", f"/secrets/{sid}", {}),
                ):
                    r = await call(real, who, method, path, **kw)
                    assert (r.status_code, r.json()["error"]["code"]) == (403, "auth.forbidden")
        # Control: with M03's actions not registered, M1 refuses even the admin.
        async with client_for(ActionRegistry()) as unregistered:
            r = await call(unregistered, "admin", "GET", f"/secrets/{sid}")
            assert (r.status_code, r.json()["error"]["code"]) == (403, "auth.forbidden")
    finally:
        await m1.close()


async def test_rotate_tenant_key_is_an_admin_session_and_asks_for_vault_rotate(api: Api) -> None:
    """``rotateTenantKey`` (oaf-api#119): ``vault.rotate`` through M1, admin and up, a session only
    -- the API key the secret routes admit is refused before M1 is asked -- and the answer is the
    tenant rotation's progress, with the secret still readable after it."""
    tenant = await api.harness.tenant_with_key()
    admin = await api.caller(tenant, "admin")
    secret = await _create(api, admin)
    admin_key = await api.api_key(admin, "admin")
    builder = await api.caller(tenant, "builder")

    before = len(api.identity.decisions)
    r = await api.call(admin_key, "POST", "/vault/key-rotations")
    assert (r.status_code, r.json()["error"]["code"]) == (403, "auth.credential_kind_not_accepted")
    assert api.actions_since(before) == []
    r = await api.call(builder, "POST", "/vault/key-rotations")
    assert (r.status_code, r.json()["error"]["code"]) == (403, "auth.forbidden")
    assert await api.harness.tenant_key_versions(tenant) == [1]

    before = len(api.identity.decisions)
    r = await api.call(admin, "POST", "/vault/key-rotations")
    assert r.status_code == 200, r.text
    assert api.actions_since(before) == ["vault.rotate"]
    assert {k: r.json()[k] for k in ("kind", "rows_left", "damaged_rows")} == {
        "kind": "tenant",
        "rows_left": 0,
        "damaged_rows": 0,
    }
    assert await api.harness.tenant_key_versions(tenant) == [2]
    used = await api.harness.for_module("M4").use_secret(
        api.contexts[admin], secret["id"], "key_test"
    )
    assert used.fields["api_key"].get_secret_value() == PLANT


async def test_a_webhook_signing_secret_is_never_seen_or_changed_through_the_public_routes(
    api: Api,
) -> None:
    """oaf-api#433: the six routes show ``general`` secrets only (contract M03 section 3). A
    signing secret M11 stored is absent from the list and answers ``vault.secret_not_found`` on
    read, rename, replace and delete, as an id never issued does, to an admin; afterwards it still
    verifies with its own value, so none of the refused calls touched it. The general secret beside
    it is listed and served as before."""
    tenant = await api.harness.tenant_with_key()
    admin = await api.caller(tenant, "admin")
    general = await _create(api, admin, name="plain")
    endpoint = str(uuid.uuid4())
    triggers = api.harness.as_service("oaf-triggers")
    hook = await triggers.create_webhook_secret(
        api.contexts[admin], endpoint, "webhook-signing", api_key("whsec-PLANT")
    )
    listed = await api.call(admin, "GET", "/secrets")
    assert [s["id"] for s in listed.json()["items"]] == [general["id"]]
    for method, path, kw in (
        ("GET", f"/secrets/{hook.id}", {}),
        ("PATCH", f"/secrets/{hook.id}", {"json": {"name": "renamed"}}),
        ("PUT", f"/secrets/{hook.id}/value", {"json": {"fields": {"api_key": "whsec-new"}}}),
        ("DELETE", f"/secrets/{hook.id}", {}),
    ):
        r = await api.call(admin, method, path, **kw)
        assert (r.status_code, r.json()["error"]["code"]) == (404, "vault.secret_not_found"), method
    mac = hmac.new(b"whsec-PLANT", b"m", hashlib.sha256).digest()
    assert await triggers.verify_webhook_signature(
        hook.id, endpoint, "hmac-sha256", b"m", mac, tenant_id=tenant
    )
    assert (await api.call(admin, "GET", f"/secrets/{general['id']}")).status_code == 200
