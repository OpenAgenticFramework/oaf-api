# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A signed-in person creates a workspace of their own (``createMyWorkspace``), and the operator's
workspace-creation setting that decides whether they may (``getWorkspaceCreation`` and
``updateWorkspaceCreation``), on a real database.

The route tests go through ``create_app``, as ``test_me`` does, so the gate, the real M2 and the
definers' grants are the ones under test. The definer tests connect as ``oaf_app`` with a
credential presented by hand.
"""

import uuid
from datetime import timedelta
from typing import Any

import psycopg
import pytest
from oaf_kernel.errors import ApiError
from psycopg import errors

from oaf_api.m01_identity.routes_operator import WorkspaceCreation
from tests.conftest_seed import SeedCredential, bearer_hash
from tests.dbsupport import Install
from tests.m01.harness import RealM01Harness
from tests.m01.test_me import _code, _Served, _session, _workspace
from tests.m01.test_sign_in_provider_routes import _operator_context

CREATE = (
    "SELECT tenant_id, lifecycle_id, membership_id FROM m02_tenancy.create_my_workspace(%s, %s)"
)
SCOPE = "SELECT set_config('app.credential_hash', %s, true), set_config('app.tenant_id', %s, true)"
T_A = uuid.UUID(int=0xA1)
U_ANA = uuid.UUID(int=0x21)


def _set_mode(harness: RealM01Harness, mode: str) -> None:
    harness.su.execute(
        "UPDATE m01_identity.installation_auth_settings SET workspace_creation = %s", (mode,)
    )


def _tenants_named(harness: RealM01Harness, name: str) -> list[Any]:
    return harness.su.execute(
        "SELECT id FROM m02_tenancy.tenants WHERE name = %s", (name,)
    ).fetchall()


# ------------------------------------------------------------------------------- the route


async def test_a_member_creates_a_workspace_they_own_and_it_is_keyed_by_the_job(
    harness: RealM01Harness,
) -> None:
    _workspace(harness, "A", "Home")
    ana = await _session(harness, "ana@example.com", "A", "viewer")
    async with _Served(harness) as served:
        status, me = await served.call("GET", "/v1/me", ana)
        assert (status, me["may_create_workspace"]) == (200, True)
        status, made = await served.call(
            "POST", "/v1/me/workspaces", ana, {"name": "  Side project  ", "language": "es"}
        )
        assert status == 201, made
        # No vault in this process, so the key waits for the worker: setting_up, as a sign-up's.
        assert made == {
            "membership_id": made["membership_id"],
            "workspace_name": "Side project",
            "role": "owner",
            "state": "setting_up",
        }
        status, page = await served.call("GET", "/v1/me/memberships", ana)
        assert status == 200
        assert {i["workspace_name"]: (i["role"], i["state"]) for i in page["items"]} == {
            "Home": ("viewer", "active"),
            "Side project": ("owner", "setting_up"),
        }
    (tenant,) = _tenants_named(harness, "Side project")
    user = harness.su.execute(
        "SELECT id FROM m01_identity.users WHERE email = 'ana@example.com'"
    ).fetchone()
    assert user is not None
    # The same rows a sign-up writes: a create row by signup naming Ana, pending its key, the
    # owner membership, one key job keyed on that row, and the created event by a session.
    row = harness.su.execute(
        'SELECT o.id, o."by", o.owner_user_id, o.key_state, l.state, t.default_language '
        "FROM oaf.lifecycle_ops o JOIN oaf.tenant_links l ON l.tenant_id = o.target_tenant_id "
        "JOIN m02_tenancy.tenants t ON t.id = o.target_tenant_id "
        "WHERE o.target_tenant_id = %s AND o.op = 'create'",
        (tenant[0],),
    ).fetchone()
    assert row is not None
    assert row[1:] == ("signup", user[0], "pending_key", "active", "es")
    assert harness.su.execute(
        "SELECT user_id, role FROM oaf.memberships WHERE tenant_id = %s", (tenant[0],)
    ).fetchall() == [(user[0], "owner")]
    assert harness.su.execute(
        "SELECT count(*) FROM oaf.jobs WHERE kind = 'create_tenant_key'"
    ).fetchone() == (1,)
    assert harness.su.execute(
        "SELECT actor_kind, actor_id FROM m02_tenancy.outbox "
        "WHERE tenant_id = %s AND type = 'tenancy.tenant.created'",
        (tenant[0],),
    ).fetchall() == [("session", str(user[0]))]


async def test_the_language_defaults_to_the_callers_own(harness: RealM01Harness) -> None:
    _workspace(harness, "A", "Home")
    ana = await _session(harness, "ana@example.com", "A", "builder")
    async with _Served(harness) as served:
        status, _ = await served.call("POST", "/v1/me/workspaces", ana, {"name": "Mine"})
        assert status == 201
    assert harness.su.execute(
        "SELECT default_language FROM m02_tenancy.tenants WHERE name = 'Mine'"
    ).fetchone() == ("en",)


async def test_operator_only_setting_refuses_a_member_and_admits_the_operator(
    harness: RealM01Harness,
) -> None:
    _workspace(harness, "A", "Home")
    ana = await _session(harness, "ana@example.com", "A", "owner")
    _set_mode(harness, "operator")
    async with _Served(harness) as served:
        status, me = await served.call("GET", "/v1/me", ana)
        assert (status, me["may_create_workspace"]) == (200, False)
        status, data = await served.call("POST", "/v1/me/workspaces", ana, {"name": "Nope"})
        assert (status, _code(data)) == (403, "tenant.creation_not_allowed")
    assert _tenants_named(harness, "Nope") == []
    # The operator still may: the setting keeps creation to them, it does not switch it off.
    await _operator_context(harness, "op@example.com")
    operator = (await harness.login("op@example.com")).access_token
    async with _Served(harness) as served:
        status, me = await served.call("GET", "/v1/me", operator)
        assert (status, me["may_create_workspace"]) == (200, True)
        status, made = await served.call(
            "POST", "/v1/me/workspaces", operator, {"name": "Operator's"}
        )
        assert (status, made["role"]) == (201, "owner")
    assert len(_tenants_named(harness, "Operator's")) == 1


async def test_a_non_session_credential_and_a_bad_body_are_refused(
    harness: RealM01Harness,
) -> None:
    _workspace(harness, "A", "Home")
    await harness.member("oli@example.com", "A", "owner")
    owner_ctx = await harness.member_context("oli@example.com", "A")
    _, key = await harness.create_api_key(owner_ctx, "owner", harness.now() + timedelta(days=1))
    ana = await _session(harness, "ana@example.com", "A", "owner")
    async with _Served(harness) as served:
        status, data = await served.call("POST", "/v1/me/workspaces", key, {"name": "Key's"})
        assert (status, _code(data)) == (403, "auth.credential_kind_not_accepted")
        for body in (
            {"name": "   "},
            {"name": "x" * 201},
            {"name": "Ok", "language": "fr"},
            {"name": "Ok", "tenant_id": "ten_x"},
            {},
        ):
            status, data = await served.call("POST", "/v1/me/workspaces", ana, body)
            assert (status, _code(data)) == (422, "request.validation"), body
    assert harness.su.execute(
        "SELECT count(*) FROM m02_tenancy.tenants WHERE name <> 'Home'"
    ).fetchone() == (0,)


# ------------------------------------------------------------------------------- the definer


@pytest.fixture
def app_conn(install: Install, fresh_db: str) -> Any:
    conn = psycopg.connect(install.url("oaf_app", fresh_db))
    yield conn
    conn.close()


@pytest.fixture
def ana_in_a(superuser: psycopg.Connection) -> psycopg.Connection:
    superuser.execute(
        "INSERT INTO m01_identity.users (id, email, name, language) "
        "VALUES (%s, 'ana@example.test', 'Ana', 'en')",
        (U_ANA,),
    )
    superuser.execute(
        "INSERT INTO oaf.memberships (user_id, tenant_id, role) VALUES (%s, %s, 'viewer')",
        (U_ANA, T_A),
    )
    superuser.commit()
    return superuser


def test_the_definer_admits_a_session_only_and_validates_its_arguments(
    ana_in_a: psycopg.Connection,
    app_conn: psycopg.Connection,
    seed_credential: SeedCredential,
) -> None:
    for kind in ("api_key", "run", "job", "delegation"):
        cred = seed_credential(kind, T_A, U_ANA)
        app_conn.execute(SCOPE, (bearer_hash(cred), str(T_A)))
        with pytest.raises(errors.InsufficientPrivilege):
            app_conn.execute(CREATE, ("W", "en"))
        app_conn.rollback()
    # No credential at all.
    with pytest.raises(errors.InsufficientPrivilege):
        app_conn.execute(CREATE, ("W", "en"))
    app_conn.rollback()
    session = seed_credential("session", T_A, U_ANA)
    for bad in (("  ", "en"), ("x" * 201, "en"), ("W", "fr"), (None, "en"), ("W", None)):
        app_conn.execute(SCOPE, (bearer_hash(session), str(T_A)))
        with pytest.raises(errors.InvalidParameterValue):
            app_conn.execute(CREATE, bad)
        app_conn.rollback()
    app_conn.execute(SCOPE, (bearer_hash(session), str(T_A)))
    made = app_conn.execute(CREATE, ("W", "en")).fetchone()
    assert made is not None
    tenant, _, membership = made
    app_conn.commit()
    # The owner is the session's subject: nothing in the call could have named anyone else.
    assert ana_in_a.execute(
        "SELECT user_id, tenant_id, role FROM oaf.memberships WHERE id = %s", (membership,)
    ).fetchone() == (U_ANA, tenant, "owner")


def test_the_definer_asks_the_setting_itself(
    ana_in_a: psycopg.Connection,
    app_conn: psycopg.Connection,
    seed_credential: SeedCredential,
) -> None:
    ana_in_a.execute(
        "UPDATE m01_identity.installation_auth_settings SET workspace_creation = 'operator'"
    )
    ana_in_a.commit()
    session = seed_credential("session", T_A, U_ANA)
    app_conn.execute(SCOPE, (bearer_hash(session), str(T_A)))
    with pytest.raises(errors.RaiseException) as refused:
        app_conn.execute(CREATE, ("W", "en"))
    app_conn.rollback()
    assert refused.value.diag.message_primary == "tenant.creation_not_allowed"
    app_conn.execute(SCOPE, (bearer_hash(session), str(T_A)))
    assert app_conn.execute("SELECT oaf.may_create_workspace()").fetchone() == (False,)
    app_conn.rollback()


def test_only_the_operator_writes_the_setting(
    ana_in_a: psycopg.Connection,
    app_conn: psycopg.Connection,
    seed_credential: SeedCredential,
) -> None:
    session = seed_credential("session", T_A, U_ANA)
    app_conn.execute(SCOPE, (bearer_hash(session), str(T_A)))
    with pytest.raises(errors.InsufficientPrivilege):
        app_conn.execute("SELECT oaf.write_workspace_creation('operator')")
    app_conn.rollback()
    # oaf_app reads the column but cannot write it directly.
    with pytest.raises(errors.InsufficientPrivilege):
        app_conn.execute(
            "UPDATE m01_identity.installation_auth_settings SET workspace_creation = 'operator'"
        )
    app_conn.rollback()
    assert ana_in_a.execute(
        "SELECT workspace_creation FROM m01_identity.installation_auth_settings"
    ).fetchone() == ("anyone",)


# ------------------------------------------------------------------------------- the operator


async def test_the_operator_reads_and_writes_the_setting_and_a_member_cannot(
    harness: RealM01Harness,
) -> None:
    ctx = await _operator_context(harness, "op@example.com")
    assert await harness.operator.get_workspace_creation(ctx) == WorkspaceCreation(mode="anyone")
    changed = await harness.operator.update_workspace_creation(
        ctx, WorkspaceCreation(mode="operator")
    )
    assert changed == WorkspaceCreation(mode="operator")
    assert await harness.operator.get_workspace_creation(ctx) == WorkspaceCreation(mode="operator")
    await harness.member("owner@example.com", "A", "owner")
    plain = await harness.member_context("owner@example.com", "A")
    for call in (
        harness.operator.get_workspace_creation(plain),
        harness.operator.update_workspace_creation(plain, WorkspaceCreation(mode="anyone")),
    ):
        with pytest.raises(ApiError) as refused:
            await call
        assert refused.value.code == "auth.operator_required"
    assert harness.su.execute(
        "SELECT workspace_creation FROM m01_identity.installation_auth_settings"
    ).fetchone() == ("operator",)


def test_the_route_and_the_definers_hold_one_list_of_modes() -> None:
    from importlib import import_module
    from typing import get_args

    from oaf_api.m01_identity.routes_operator import WorkspaceCreationMode

    migration = import_module("oaf_api.m01_identity.migrations.versions.0050_workspace_creation")
    assert set(get_args(WorkspaceCreationMode)) == {"anyone", "operator"}
    assert "NOT IN ('anyone', 'operator')" in migration.WRITE_DEFINER
    assert "IN ('anyone', 'operator')" in migration.TABLES[0]
