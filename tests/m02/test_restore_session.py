# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``createRestoreSession`` (oaf-api#210; M01 section 3, ruling R16), through oaf-auth's route.

A deleted workspace has no ``oaf.credentials`` row left -- the deletion removed them -- so its owner
comes back with the one thing deletion does not touch, the refresh cookie, and gets a session
admitted only to ``restoreCurrentTenant`` and reads. Everything here is real: the † guard, the
session service as ``oaf_auth``, ``oaf.mint_restore_session`` (A24), M1's admission over the real
M2, and M2's restore.

Each refusal below is paired, in the same test, with the call that succeeds -- or the refusal is
asserted to have minted nothing -- so a code is a refusal and not a route that never ran.
"""

import re
from typing import Any

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m03_vault import ACTIONS as VAULT_ACTIONS
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid, to_uuid
from oaf_kernel.testing.m02_tenancy import GRACE
from pydantic import SecretStr

from oaf_api.m01_identity.routes_me import Me, ProfileChange
from oaf_api.m01_identity.service import Identity
from tests.m02.harness import RealM02Harness

# M01 section 2 *Bearer value format*, written out rather than imported from the module under test.
SESSION_VALUE = re.compile(r"oafs_ten_([0-9a-f]{32})_[0-9a-f]{64}")


async def _owned(harness: RealM02Harness, name: str) -> tuple[str, str, TenantContext]:
    tenant = await harness.seed_tenant(name)
    user = await harness.user()
    return tenant, user, await harness.member(tenant, "owner", user=user)


def _membership(harness: RealM02Harness, user: str, tenant: str) -> str:
    row = harness.su.execute(
        "SELECT id FROM oaf.memberships WHERE user_id = %s AND tenant_id = %s",
        (to_uuid(user, "usr"), to_uuid(tenant, "ten")),
    ).fetchone()
    assert row is not None, (user, tenant)
    return from_uuid(row[0], "mbr")


def _restore_rows(harness: RealM02Harness, tenant: str) -> int:
    """Restore sessions of ``tenant``, counted as the cluster administrator (no wall)."""
    row = harness.su.execute(
        "SELECT count(*) FROM oaf.credentials WHERE tenant_id = %s AND auth_method = 'restore'",
        (to_uuid(tenant, "ten"),),
    ).fetchone()
    assert row is not None
    return int(row[0])


def _code(reply: Any) -> tuple[int, str | None]:
    body = reply.json()
    return reply.status_code, body.get("error", {}).get("code") if isinstance(body, dict) else None


async def _refused(call: Any) -> str:
    """The code a call was refused with, or ``"admitted"`` -- so a write that got through is named
    in the assertion's diff rather than stopping the loop at the first one."""
    try:
        await call
    except ApiError as refused:
        return refused.code
    return "admitted"


async def _deleted(harness: RealM02Harness, name: str = "Home") -> tuple[str, str]:
    # M3's actions, which ``secretsRouter`` asks ``authorize`` for: the harness declares M2's only,
    # and an undeclared action is refused for everyone -- which would pass these tests for the
    # wrong reason (the owner control below caught exactly that).
    await harness.declare_actions(
        [spec for spec in VAULT_ACTIONS if harness.m01.registry.get(spec.name) is None]
    )
    tenant, user, owner = await _owned(harness, name)
    await harness.tenancy.delete_current_tenant(owner, name)
    return tenant, user


# --- issued ------------------------------------------------------------------------------------


async def test_an_owner_of_a_deleted_workspace_gets_a_restore_session_and_no_cookie(
    harness: RealM02Harness,
) -> None:
    tenant, user = await _deleted(harness)
    reply = await harness.create_restore_session(
        harness.refresh_cookie(user, tenant), _membership(harness, user, tenant)
    )
    assert reply.status_code == 200, reply.text
    assert "set-cookie" not in reply.headers
    value = reply.json()["access_token"]
    found = SESSION_VALUE.fullmatch(value)
    assert found is not None and found.group(1) == to_uuid(tenant, "ten").hex
    row = harness.su.execute(
        "SELECT kind, subject_id, auth_method, expires_at - now() <= interval '15 minutes' "
        "FROM oaf.credentials WHERE tenant_id = %s AND auth_method = 'restore'",
        (to_uuid(tenant, "ten"),),
    ).fetchall()
    assert row == [("session", to_uuid(user, "usr"), "restore", True)]
    restore = await harness.resolve(SecretStr(value))
    assert (await harness.tenancy.get_tenant_state(restore)).state == "deleted"
    assert (await harness.tenancy.restore_current_tenant(restore)).state == "active"


# --- not issued ----------------------------------------------------------------------------------


async def test_a_non_owner_gets_none(harness: RealM02Harness) -> None:
    tenant, owner_user = await _deleted(harness)
    admin = await harness.user()
    harness.su.execute(
        "INSERT INTO oaf.memberships (user_id, tenant_id, role) VALUES (%s, %s, 'admin')",
        (to_uuid(admin, "usr"), to_uuid(tenant, "ten")),
    )
    reply = await harness.create_restore_session(
        harness.refresh_cookie(admin, tenant), _membership(harness, admin, tenant)
    )
    assert _code(reply) == (403, "auth.restore_not_allowed")
    # Another user's owner membership, presented with the admin's own cookie, names nothing.
    reply = await harness.create_restore_session(
        harness.refresh_cookie(admin, tenant), _membership(harness, owner_user, tenant)
    )
    assert _code(reply) == (404, "auth.membership_not_found")
    assert _restore_rows(harness, tenant) == 0
    # The control: the owner, same workspace, same moment.
    await harness.restore_session_value(owner_user, tenant)
    assert _restore_rows(harness, tenant) == 1


async def test_a_workspace_that_is_not_deleted_gets_none(harness: RealM02Harness) -> None:
    tenant, user, _ = await _owned(harness, "Live")
    reply = await harness.create_restore_session(
        harness.refresh_cookie(user, tenant), _membership(harness, user, tenant)
    )
    assert _code(reply) == (409, "tenant.invalid_state")
    assert _restore_rows(harness, tenant) == 0


async def test_none_is_issued_after_purge_after(harness: RealM02Harness) -> None:
    tenant, user = await _deleted(harness)
    cookie = harness.refresh_cookie(user, tenant)
    membership = _membership(harness, user, tenant)
    await harness.advance(GRACE)
    reply = await harness.create_restore_session(cookie, membership)
    assert _code(reply) == (410, "tenant.grace_expired")
    assert _restore_rows(harness, tenant) == 0


async def test_none_is_issued_after_a_successful_restore(harness: RealM02Harness) -> None:
    tenant, user = await _deleted(harness)
    restore = await harness.restore_session(user, tenant)
    assert (await harness.tenancy.restore_current_tenant(restore)).state == "active"
    reply = await harness.create_restore_session(
        harness.refresh_cookie(user, tenant), _membership(harness, user, tenant)
    )
    assert _code(reply) == (409, "tenant.invalid_state")
    assert _restore_rows(harness, tenant) == 1


async def test_the_cookie_must_be_a_live_current_one(harness: RealM02Harness) -> None:
    """The user is read from the refresh family; a dead, superseded or absent cookie is no user."""
    tenant, user = await _deleted(harness)
    membership = _membership(harness, user, tenant)
    revoked, superseded, live = (harness.refresh_cookie(user, tenant) for _ in range(3))
    harness.su.execute(
        "UPDATE m01_identity.refresh_tokens SET revoked = true WHERE hash = encode(sha256(%s), "
        "'hex')",
        (revoked.get_secret_value().encode(),),
    )
    harness.su.execute(
        "UPDATE m01_identity.refresh_tokens SET superseded_at = now() WHERE hash = "
        "encode(sha256(%s), 'hex')",
        (superseded.get_secret_value().encode(),),
    )
    for cookie in (revoked, superseded, SecretStr("0" * 64)):
        assert _code(await harness.create_restore_session(cookie, membership)) == (
            401,
            "auth.refresh_invalid",
        )
    assert _restore_rows(harness, tenant) == 0
    assert (await harness.create_restore_session(live, membership)).status_code == 200


async def test_a_malformed_membership_id_names_nothing(harness: RealM02Harness) -> None:
    tenant, user = await _deleted(harness)
    for membership in ("mbr_nothex", "ten_" + "0" * 32, from_uuid(to_uuid(tenant, "ten"), "mbr")):
        reply = await harness.create_restore_session(
            harness.refresh_cookie(user, tenant), membership
        )
        assert _code(reply) == (404, "auth.membership_not_found"), membership


async def test_the_cookie_guard_refuses_before_the_body_is_read(harness: RealM02Harness) -> None:
    tenant, user = await _deleted(harness)
    reply = await harness.create_restore_session(
        harness.refresh_cookie(user, tenant),
        _membership(harness, user, tenant),
        origin="https://evil.example",
    )
    assert _code(reply) == (403, "auth.origin_refused")
    assert _restore_rows(harness, tenant) == 0


# --- admitted to the restore and reads only ------------------------------------------------------


async def test_a_restore_session_writes_nothing_but_the_restore(harness: RealM02Harness) -> None:
    """Every write reachable with a session, under the restore session of a deleted workspace.

    M2's and M3's go through ``authorize`` at their routes, which admits only reads in a tenant that
    is not active (``createTenantExport`` is left out: it is not built and answers 503 to everyone);
    M1's member writes check the tenant is active; ``updateCurrentUser`` and ``acceptInvitation``
    declare no action, so they refuse a deleted workspace's session themselves. Then the reads and
    the restore, under the same session, to show the refusals are about the writes.
    """
    tenant, user = await _deleted(harness)
    restore = await harness.restore_session(user, tenant)
    m01 = harness.m01
    identity = Identity(
        harness.engine, harness.service, m01.registry, m01.audit_log, m01.email, m01.origins
    )
    me = Me(harness.engine, m01.audit_log, harness.service)
    writes = {
        "deleteCurrentTenant": harness.tenancy.delete_current_tenant(restore, "Home"),
        # The routes ask ``authorize`` for these before the service runs (secrets_router,
        # tenancy_router); asked here directly, because the service alone would answer about the
        # destroyed key rather than about the credential.
        "deleteCurrentTenant (route)": harness.authorize(restore, "tenancy.delete"),
        "createSecret": harness.authorize(restore, "secret.create"),
        "createInvitation": identity.create_invitation(restore, "new@example.test", "viewer"),
        "createTeam": identity.create_team(restore, "Team"),
        "updateTenantAuthPolicy": identity.update_auth_policy(restore, True),
        "createApiKey": identity.create_api_key(restore, "k", "viewer", harness.now() + GRACE),
        "acceptInvitation": identity.accept_invitation(restore, SecretStr("x" * 43)),
        "updateCurrentUser": me.update_current_user(restore, ProfileChange(name="Changed")),
    }
    refused = {name: await _refused(call) for name, call in writes.items()}
    assert refused == {
        "deleteCurrentTenant": "tenant.invalid_state",
        "deleteCurrentTenant (route)": "auth.forbidden",
        "createSecret": "auth.forbidden",
        "createInvitation": "auth.forbidden",
        "createTeam": "auth.forbidden",
        "updateTenantAuthPolicy": "auth.forbidden",
        "createApiKey": "auth.forbidden",
        "acceptInvitation": "tenant.deleted",
        "updateCurrentUser": "tenant.deleted",
    }
    assert harness.su.execute(
        "SELECT name FROM m01_identity.users WHERE id = %s", (to_uuid(user, "usr"),)
    ).fetchone() != ("Changed",)
    # Reads, then the restore, under the very same session.
    assert (await harness.tenancy.get_tenant_state(restore)).state == "deleted"
    assert (await me.get_current_user(restore)).role == "owner"
    assert (await harness.tenancy.restore_current_tenant(restore)).state == "active"


async def test_after_its_restore_the_restore_session_still_writes_nothing(
    harness: RealM02Harness,
) -> None:
    """The same bearer, once the restore has made the tenant active again (review round 1).

    Every write that ``authorize`` or M1's own ``_active`` decides keyed on the tenant's state, so
    with the tenant back to ``active`` the restore session passed as an owner's for the rest of its
    15 minutes. Each write is now refused because the credential is a restore session; an ordinary
    owner session of the same tenant, at the same moment, is the control.
    """
    tenant, user = await _deleted(harness)
    restore = await harness.restore_session(user, tenant)
    assert (await harness.tenancy.restore_current_tenant(restore)).state == "active"
    m01 = harness.m01
    identity = Identity(
        harness.engine, harness.service, m01.registry, m01.audit_log, m01.email, m01.origins
    )
    me = Me(harness.engine, m01.audit_log, harness.service)

    def writes(ctx: TenantContext) -> dict[str, Any]:
        return {
            "createApiKey": identity.create_api_key(ctx, "k", "viewer", harness.now() + GRACE),
            "createInvitation": identity.create_invitation(ctx, "new@example.test", "viewer"),
            "updateTenantAuthPolicy": identity.update_auth_policy(ctx, True),
            "createTeam": identity.create_team(ctx, "Team"),
            "acceptInvitation": identity.accept_invitation(ctx, SecretStr("x" * 43)),
            "updateCurrentUser": me.update_current_user(ctx, ProfileChange(name="Changed")),
            # Asked of ``authorize`` as their routes ask it (see the test above).
            "createSecret": harness.authorize(ctx, "secret.create"),
            "deleteCurrentTenant": harness.authorize(ctx, "tenancy.delete"),
        }

    refused = {name: await _refused(call) for name, call in writes(restore).items()}
    assert refused == {name: "auth.forbidden" for name in refused}, refused
    assert (await harness.tenancy.get_tenant_state(restore)).state == "active"  # reads still pass
    assert _restore_rows(harness, tenant) == 1

    # The control: an ordinary owner session of the same, now active, tenant gets past the check
    # that refused the restore session: three writes succeed outright and two actions authorize.
    owner = await harness.session(user, tenant)
    assert (await identity.update_auth_policy(owner, True)).require_two_factor is True
    assert (await identity.create_team(owner, "Team")).name == "Team"
    await identity.create_api_key(owner, "k", "viewer", harness.now() + GRACE)
    await harness.authorize(owner, "secret.create")
    await harness.authorize(owner, "tenancy.delete")
