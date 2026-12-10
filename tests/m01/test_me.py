# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The signed-in user's routes (oaf-api#131): ``getCurrentUser``, ``updateCurrentUser`` and
``listMyMemberships``, and the definers under them, A139 ``oaf.my_profile()`` and A140
``oaf.update_my_profile``, on a real database.

The definer tests connect as ``oaf_app`` with a credential presented by hand, so the grants under
test are the real ones. The route tests go through ``create_app`` -- the gateway's gate, the real
M2 and M13's real audit log -- because "only the session's own record" and "the audit commits with
the update" are claims about that wiring, not about a hand-built app.
"""

import json
import uuid
from collections.abc import Iterator, Mapping
from datetime import timedelta
from typing import Any

import httpx2 as httpx
import psycopg
import pytest
from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m02_tenancy import TenantState
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import new_id, to_uuid
from psycopg import errors
from pydantic import SecretStr
from sqlalchemy.engine import make_url

from oaf_api.app import create_app
from oaf_api.m01_identity.routes_me import Me, ProfileChange
from oaf_api.m02_tenancy.service import MyWorkspace
from oaf_api.settings import Settings
from tests.conftest_seed import SeedCredential, bearer_hash
from tests.dbsupport import ADMIN_URL, Install, url_for
from tests.m01.harness import RealM01Harness

SCOPE = "SELECT set_config('app.credential_hash', %s, true), set_config('app.tenant_id', %s, true)"
PROFILE = "SELECT user_id, name, email, language, theme, two_factor_enrolled FROM oaf.my_profile()"
UPDATE = (
    "SELECT user_id, name, email, language, theme, two_factor_enrolled "
    "FROM oaf.update_my_profile(%s, %s, %s)"
)
T_A = uuid.UUID(int=0xA1)
U_ANA = uuid.UUID(int=0x21)
U_BEA = uuid.UUID(int=0x22)
NON_SESSION = ("api_key", "run", "job", "delegation", "approval_link", "file_link")


# ------------------------------------------------------------------------------- the definers


@pytest.fixture
def app_conn(install: Install, fresh_db: str) -> Iterator[psycopg.Connection]:
    conn = psycopg.connect(install.url("oaf_app", fresh_db))
    yield conn
    conn.close()


@pytest.fixture
def two_users(superuser: psycopg.Connection) -> psycopg.Connection:
    """Ana, enrolled in two-factor, and Bea, who is not; both members of tenant A."""
    superuser.execute(
        "INSERT INTO m01_identity.users (id, email, name, language, theme, password_hash) "
        "VALUES (%s, 'Ana.Mixed@Example.test', 'Ana', 'es', 'dark', 'planted-hash'), "
        "(%s, 'bea@example.test', 'Bea', 'en', 'system', NULL)",
        (U_ANA, U_BEA),
    )
    superuser.execute(
        "INSERT INTO m01_identity.two_factor (user_id, sealed_seed, installation_key_version, "
        "enrolled_at) VALUES (%s, '\\x00'::bytea, 1, now())",
        (U_ANA,),
    )
    for user in (U_ANA, U_BEA):
        superuser.execute(
            "INSERT INTO oaf.memberships (user_id, tenant_id, role) VALUES (%s, %s, 'viewer')",
            (user, T_A),
        )
    superuser.commit()
    return superuser


def _as(conn: psycopg.Connection, value: SecretStr) -> psycopg.Connection:
    conn.execute(SCOPE, (bearer_hash(value), str(T_A)))
    return conn


def test_my_profile_returns_one_row_for_session_and_none_for_other_kinds(
    two_users: psycopg.Connection, app_conn: psycopg.Connection, seed_credential: SeedCredential
) -> None:
    ana = seed_credential("session", T_A, U_ANA)
    rows = _as(app_conn, ana).execute(PROFILE).fetchall()
    app_conn.rollback()
    # The email as entered, and the two-factor state read from enrolled_at.
    assert rows == [(U_ANA, "Ana", "Ana.Mixed@Example.test", "es", "dark", True)]
    bea = seed_credential("session", T_A, U_BEA)
    assert _as(app_conn, bea).execute(PROFILE).fetchall() == [
        (U_BEA, "Bea", "bea@example.test", "en", "system", False)
    ]
    app_conn.rollback()
    for kind in NON_SESSION:
        cred = seed_credential(kind, T_A, U_ANA)
        assert _as(app_conn, cred).execute(PROFILE).fetchall() == [], kind
        app_conn.rollback()
    # No credential presented at all.
    assert app_conn.execute(PROFILE).fetchall() == []
    app_conn.rollback()


def test_update_my_profile_takes_user_from_subject_and_null_means_unchanged(
    two_users: psycopg.Connection, app_conn: psycopg.Connection, seed_credential: SeedCredential
) -> None:
    ana = seed_credential("session", T_A, U_ANA)
    row = _as(app_conn, ana).execute(UPDATE, ("  Ana María  ", None, None)).fetchone()
    app_conn.commit()
    assert row == (U_ANA, "Ana María", "Ana.Mixed@Example.test", "es", "dark", True)
    row = _as(app_conn, ana).execute(UPDATE, (None, "en", "light")).fetchone()
    app_conn.commit()
    assert row == (U_ANA, "Ana María", "Ana.Mixed@Example.test", "en", "light", True)
    # All NULL: nothing changes, and the row is still answered.
    row = _as(app_conn, ana).execute(UPDATE, (None, None, None)).fetchone()
    app_conn.commit()
    assert row == (U_ANA, "Ana María", "Ana.Mixed@Example.test", "en", "light", True)
    # Bea's row was never touched: there is no argument that could have named her.
    assert two_users.execute(
        "SELECT name, language, theme FROM m01_identity.users WHERE id = %s", (U_BEA,)
    ).fetchone() == ("Bea", "en", "system")
    # The definer refuses what the route refuses.
    for bad in (
        ("   ", None, None),
        ("x" * 201, None, None),
        (None, "fr", None),
        (None, None, "x"),
    ):
        with pytest.raises(errors.RaiseException) as refused:
            _as(app_conn, ana).execute(UPDATE, bad)
        app_conn.rollback()
        assert refused.value.diag.message_primary == "request.validation", bad


def test_profile_definers_touch_zero_rows_for_a_non_session_kind_or_a_null_subject(
    two_users: psycopg.Connection, app_conn: psycopg.Connection, seed_credential: SeedCredential
) -> None:
    before = two_users.execute(
        "SELECT id, name, language, theme FROM m01_identity.users ORDER BY id"
    ).fetchall()
    for kind in ("api_key", "run", "job"):
        cred = seed_credential(kind, T_A, U_ANA)
        assert _as(app_conn, cred).execute(PROFILE).fetchall() == [], kind
        with pytest.raises(errors.RaiseException) as refused:
            app_conn.execute(UPDATE, ("Changed", "en", "light"))
        app_conn.rollback()
        assert refused.value.diag.message_primary == "auth.credential_kind_not_accepted", kind
    # A session whose subject is NULL: A139 answers nothing and A140 updates nothing.
    orphan = seed_credential("session", T_A, None)
    assert _as(app_conn, orphan).execute(PROFILE).fetchall() == []
    assert app_conn.execute(UPDATE, ("Changed", "en", "light")).fetchall() == []
    app_conn.commit()
    after = two_users.execute(
        "SELECT id, name, language, theme FROM m01_identity.users ORDER BY id"
    ).fetchall()
    assert after == before


def _admin_url(fresh_db: str) -> str:
    """The cluster administrator, which then takes the profile owner's role with ``SET ROLE``."""
    url = make_url(ADMIN_URL)
    return url_for(url.username or "postgres", url.password or "", fresh_db)


def _refused(conn: psycopg.Connection, statement: str) -> bool:
    try:
        conn.execute(statement)
    except errors.InsufficientPrivilege:
        conn.rollback()
        conn.execute("SET ROLE oaf_profile_owner")
        return True
    conn.rollback()
    conn.execute("SET ROLE oaf_profile_owner")
    return False


def test_profile_owner_has_no_password_hash_or_seed_access(
    two_users: psycopg.Connection, fresh_db: str
) -> None:
    owner = psycopg.connect(_admin_url(fresh_db))
    try:
        owner.execute("SET ROLE oaf_profile_owner")
        for statement in (
            "SELECT password_hash FROM m01_identity.users",
            "SELECT sealed_seed FROM m01_identity.two_factor",
            "SELECT * FROM m01_identity.users",
            "SELECT * FROM m01_identity.two_factor",
            "UPDATE m01_identity.users SET password_hash = 'x'",
        ):
            assert _refused(owner, statement), statement
        # The control: what the definers need is granted.
        assert owner.execute(
            "SELECT id, name, email, language, theme FROM m01_identity.users WHERE id = %s",
            (U_ANA,),
        ).fetchone() == (U_ANA, "Ana", "Ana.Mixed@Example.test", "es", "dark")
        assert owner.execute(
            "SELECT enrolled_at IS NOT NULL FROM m01_identity.two_factor WHERE user_id = %s",
            (U_ANA,),
        ).fetchone() == (True,)
    finally:
        owner.close()


def test_update_my_profile_role_can_write_only_name_language_theme(
    two_users: psycopg.Connection, fresh_db: str
) -> None:
    owner = psycopg.connect(_admin_url(fresh_db))
    try:
        owner.execute("SET ROLE oaf_profile_owner")
        for statement in (
            "UPDATE m01_identity.users SET email = 'x@example.test'",
            "UPDATE m01_identity.users SET email_verified_at = now()",
            "UPDATE m01_identity.users SET disabled_at = now()",
            "UPDATE m01_identity.users SET password_hash = 'x'",
            "UPDATE m01_identity.two_factor SET enrolled_at = NULL",
            "DELETE FROM m01_identity.users",
            "INSERT INTO m01_identity.users (email, name) VALUES ('n@example.test', 'n')",
            "SELECT * FROM m01_identity.login_methods",
            "SELECT * FROM m01_identity.refresh_tokens",
            "SELECT * FROM m01_identity.operators",
            "SELECT * FROM oaf.credentials",
            "SELECT * FROM oaf.memberships",
        ):
            assert _refused(owner, statement), statement
        # The control: the three columns it may write.
        owner.execute(
            "UPDATE m01_identity.users SET name = 'n', language = 'en', theme = 'light' "
            "WHERE id = %s",
            (U_BEA,),
        )
        owner.rollback()
    finally:
        owner.close()


# ------------------------------------------------------------------------------- the routes


class _Served:
    """``create_app`` over the harness's database, with the real M2 and M13 it builds itself."""

    def __init__(self, harness: RealM01Harness) -> None:
        url = harness.install.url("oaf_app", harness.database)
        self.app = create_app(Settings(env="dev", database_url=SecretStr(url)), forwards=False)

    async def __aenter__(self) -> "_Served":
        self._client = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=self.app), base_url="http://api.test"
        )
        return self

    async def __aexit__(self, *_: object) -> None:
        await self._client.aclose()
        await self.app.state.gateway.aclose()
        await self.app.state.gateway.identity.resolver._engine.dispose()

    async def call(
        self,
        method: str,
        path: str,
        value: SecretStr | None = None,
        body: Any = None,
        params: Mapping[str, Any] | None = None,
    ) -> tuple[int, Any]:
        headers = {} if value is None else {"Authorization": f"Bearer {value.get_secret_value()}"}
        reply = await self._client.request(
            method, path, headers=headers, json=body, params=dict(params or {})
        )
        return reply.status_code, (reply.json() if reply.content else None)


def _code(data: Any) -> str | None:
    return data.get("error", {}).get("code") if isinstance(data, dict) else None


def _workspace(harness: RealM01Harness, label: str, name: str, **kw: Any) -> uuid.UUID:
    """The ``m02_tenancy.tenants`` row the real M2 admits a credential by, named ``name``."""
    tenant = to_uuid(harness.tenant(label), "ten")
    state = kw.get("state", "active")
    harness.su.execute(
        "INSERT INTO m02_tenancy.tenants (id, name, kind, state, deleted_at, purge_after) "
        "VALUES (%s, %s, 'standard', %s, CASE WHEN %s = 'deleted' THEN now() END, "
        "CASE WHEN %s = 'deleted' THEN now() + interval '29 days' END)",
        (tenant, name, state, state, state),
    )
    if state != "active":
        harness.su.execute(
            "UPDATE oaf.tenant_links SET state = %s WHERE tenant_id = %s", (state, tenant)
        )
    return tenant


async def _session(harness: RealM01Harness, email: str, label: str, role: Any) -> SecretStr:
    await harness.member(email, label, role)
    return (await harness.login(email, label)).access_token


async def test_get_current_user_answers_the_sessions_own_record_only(
    harness: RealM01Harness,
) -> None:
    _workspace(harness, "A", "Workspace A")
    ana = await _session(harness, "Ana.Mixed@Example.com", "A", "admin")
    bea = await _session(harness, "bea@example.com", "A", "viewer")
    async with _Served(harness) as served:
        status, me = await served.call("GET", "/v1/me", ana)
        assert status == 200
        assert me == {
            "user_id": me["user_id"],
            "name": "Ana.Mixed",
            "email": "Ana.Mixed@Example.com",  # as entered
            "language": "en",
            "theme": "system",
            "role": "admin",
            "membership_id": harness.membership("Ana.Mixed@Example.com", "A"),
            "is_operator": False,
            "two_factor_enrolled": False,
            "may_create_workspace": True,
        }
        status, other = await served.call("GET", "/v1/me", bea)
        assert status == 200
        assert (other["email"], other["role"]) == ("bea@example.com", "viewer")
        assert other["user_id"] != me["user_id"]
        # Nothing in the request selects the user: a query naming Bea changes nothing for Ana.
        status, again = await served.call(
            "GET", "/v1/me", ana, params={"user_id": other["user_id"]}
        )
        assert (status, again["user_id"]) == (200, me["user_id"])


async def test_non_session_credential_refused_on_profile_and_memberships(
    harness: RealM01Harness,
) -> None:
    _workspace(harness, "A", "Workspace A")
    await harness.member("oli@example.com", "A", "owner")
    owner_ctx = await harness.member_context("oli@example.com", "A")
    _, key = await harness.create_api_key(owner_ctx, "owner", harness.now() + timedelta(days=1))
    delegation = await harness.bearer("delegation", "A")
    run = await harness.bearer("run", "A", subject=new_id("run"))
    calls = (
        ("GET", "/v1/me", None),
        ("PATCH", "/v1/me", {"name": "Changed"}),
        ("GET", "/v1/me/memberships", None),
    )
    async with _Served(harness) as served:
        for value, kind in ((key, "api_key"), (delegation, "delegation"), (run, "run")):
            for method, path, body in calls:
                status, data = await served.call(method, path, value, body)
                if (status, _code(data)) == (401, "auth.unauthenticated") and kind != "api_key":
                    # The gateway refused to admit it at all, which refuses it just as surely.
                    continue
                assert (status, _code(data)) == (403, "auth.credential_kind_not_accepted"), (
                    kind,
                    method,
                    path,
                )
    assert harness.su.execute(
        "SELECT name FROM m01_identity.users WHERE email = 'oli@example.com'"
    ).fetchone() == ("oli",)


async def test_update_current_user_refuses_empty_body_null_and_unknown_member(
    harness: RealM01Harness,
) -> None:
    _workspace(harness, "A", "Workspace A")
    ana = await _session(harness, "ana@example.com", "A", "viewer")
    async with _Served(harness) as served:
        for body in (
            {},
            {"name": None},
            {"language": None},
            {"theme": None},
            {"email": "other@example.com"},
            {"name": "Ana", "role": "owner"},
            {"name": "   "},
            {"name": ""},
            {"name": "x" * 201},
            {"language": "fr"},
            {"theme": "blue"},
            [],
            None,
        ):
            status, data = await served.call("PATCH", "/v1/me", ana, body)
            assert (status, _code(data)) == (422, "request.validation"), body
        # 200 characters after trimming is within the limit.
        status, me = await served.call("PATCH", "/v1/me", ana, {"name": f"  {'x' * 200}  "})
        assert (status, me["name"]) == (200, "x" * 200)
    assert harness.su.execute(
        "SELECT name, language, theme, email FROM m01_identity.users WHERE email = %s",
        ("ana@example.com",),
    ).fetchone() == ("x" * 200, "en", "system", "ana@example.com")


def _audit_rows(harness: RealM01Harness, label: str) -> list[tuple[Any, ...]]:
    return [
        tuple(r)
        for r in harness.su.execute(
            "SELECT action, target_kind, target_id, before, after FROM "
            "m13_observability.audit_entries WHERE tenant_id = %s ORDER BY at, id",
            (to_uuid(harness.tenant(label), "ten"),),
        ).fetchall()
    ]


async def test_update_current_user_audit_lists_changed_fields_and_never_the_email(
    harness: RealM01Harness,
) -> None:
    _workspace(harness, "A", "Workspace A")
    ana = await _session(harness, "ana.secret@example.com", "A", "viewer")
    async with _Served(harness) as served:
        status, me = await served.call(
            "PATCH", "/v1/me", ana, {"theme": "dark", "name": "Planted Name", "language": "es"}
        )
        assert status == 200
        assert (me["name"], me["language"], me["theme"]) == ("Planted Name", "es", "dark")
        status, _ = await served.call("PATCH", "/v1/me", ana, {"language": "en"})
        assert status == 200
        status, read = await served.call("GET", "/v1/me", ana)
        assert (read["name"], read["language"], read["theme"]) == ("Planted Name", "en", "dark")
    rows = _audit_rows(harness, "A")
    assert rows == [
        (
            "identity.user.updated",
            "user",
            me["user_id"],
            None,
            {"fields": ["language", "name", "theme"]},
        ),
        ("identity.user.updated", "user", me["user_id"], None, {"fields": ["language"]}),
    ]
    written = json.dumps(rows)
    for value in ("ana.secret@example.com", "Planted Name", '"es"', '"dark"'):
        assert value not in written, value


class _FailingAudit:
    async def record_audit(self, ctx: TenantContext, entry: AuditEntry) -> None:
        raise ApiError("platform.unavailable", status=503)


class _NoWorkspaces:
    """M2's two reads ``Me`` makes, for a test about the profile write alone: no workspace list,
    and the session's own workspace active, so the deleted-workspace refusal is not what answers."""

    async def list_my_workspaces(
        self, ctx: TenantContext, after: uuid.UUID | None, limit: int
    ) -> list[MyWorkspace]:
        raise AssertionError("not reached")

    async def get_tenant_state(self, ctx: TenantContext) -> TenantState:
        return TenantState(
            id=ctx.tenant_id,
            name="planted",
            kind="standard",
            state="active",
            is_publisher=False,
            has_parent=False,
            purge_after=None,
        )


async def test_profile_audit_records_field_names_only_and_commits_with_update(
    harness: RealM01Harness,
) -> None:
    """``after`` holds names, never values (above, through the real audit log); and a failed audit
    leaves the profile unchanged, because the two share one transaction."""
    await harness.member("ana@example.com", "A", "viewer")
    ctx = await harness.member_context("ana@example.com", "A")
    failing = Me(harness.engine, _FailingAudit(), _NoWorkspaces())  # type: ignore[arg-type]
    with pytest.raises(ApiError) as refused:
        await failing.update_current_user(ctx, ProfileChange(name="Not Kept", theme="dark"))
    assert refused.value.code == "platform.unavailable"
    assert harness.su.execute(
        "SELECT name, theme FROM m01_identity.users WHERE email = 'ana@example.com'"
    ).fetchone() == ("ana", "system")
    # The control: the same change with an audit that records commits, and records names only.
    working = Me(harness.engine, harness.audit_log, _NoWorkspaces())
    view = await working.update_current_user(ctx, ProfileChange(name="Kept", theme="dark"))
    assert (view.name, view.theme) == ("Kept", "dark")
    entries = [
        e
        for e in harness.observability.entries(ctx.tenant_id)
        if e.action == "identity.user.updated"
    ]
    assert [(e.target_id, e.after) for e in entries] == [
        (view.user_id, {"fields": ["name", "theme"]})
    ]


async def test_list_my_memberships_pages_the_callers_own_memberships(
    harness: RealM01Harness,
) -> None:
    _workspace(harness, "A", "Home")
    _workspace(harness, "B", "Gone", state="deleted")
    _workspace(harness, "C", "Theirs")
    ana = await _session(harness, "ana@example.com", "A", "owner")
    await harness.member("ana@example.com", "B", "owner")
    await harness.member("bea@example.com", "C", "owner")
    await harness.member("bea@example.com", "A", "viewer")
    mine = sorted(
        [harness.membership("ana@example.com", "A"), harness.membership("ana@example.com", "B")],
        key=lambda m: to_uuid(m, "mbr"),
    )
    tenants = {harness.tenant(label) for label in ("A", "B", "C")}
    async with _Served(harness) as served:
        status, page = await served.call("GET", "/v1/me/memberships", ana)
        assert status == 200
        assert [i["membership_id"] for i in page["items"]] == mine
        assert {i["workspace_name"]: i["state"] for i in page["items"]} == {
            "Home": "active",
            "Gone": "deleted",
        }
        assert all(
            set(i) == {"membership_id", "workspace_name", "role", "state"} for i in page["items"]
        )
        text = json.dumps(page)
        assert not any(t in text or t.partition("_")[2] in text for t in tenants)
        # One at a time, following the cursor to the end.
        seen = []
        cursor = None
        for _ in range(4):
            params: dict[str, Any] = {"limit": 1}
            if cursor is not None:
                params["cursor"] = cursor
            status, page = await served.call("GET", "/v1/me/memberships", ana, params=params)
            assert status == 200
            seen += [i["membership_id"] for i in page["items"]]
            cursor = page["next_cursor"]
            if cursor is None:
                break
        assert seen == mine
        for limit in (0, 101):
            status, data = await served.call(
                "GET", "/v1/me/memberships", ana, params={"limit": limit}
            )
            assert (status, _code(data)) == (422, "request.validation"), limit
        assert (await served.call("GET", "/v1/me/memberships", ana, params={"limit": 100}))[
            0
        ] == 200


def test_the_routes_take_no_user_membership_or_tenant_from_the_request() -> None:
    """The document's three operations name no path parameter and no id in their query or body:
    "me" is the session, never an argument."""
    from oaf_api.m12_outside_doors.openapi_document import checked_in_text

    document = json.loads(checked_in_text("v1"))
    me = document["paths"]["/v1/me"]
    memberships = document["paths"]["/v1/me/memberships"]
    assert {o["operationId"] for o in (*me.values(), *memberships.values())} == {
        "getCurrentUser",
        "updateCurrentUser",
        "listMyMemberships",
    }
    assert "parameters" not in me["get"] and "parameters" not in me["patch"]
    assert [p["name"] for p in memberships["get"]["parameters"]] == ["limit", "cursor"]
    body = document["components"]["schemas"]["ProfileChange"]
    assert set(body["properties"]) == {"name", "language", "theme"}
    assert body["additionalProperties"] is False
