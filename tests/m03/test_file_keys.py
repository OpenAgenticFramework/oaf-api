# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M3 phase 2 beyond the contract suite's names (oaf-api#28): A99 and A103 asked directly, the
``file_keys`` wall against the kinds the suite does not try, the two destructions with file keys in
the way, the injected way's flag, and ``revoke_minted_for_run``.

Every refusal is paired with the same call admitted, so a door that refused everybody could not
pass.
"""

import uuid

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m03_vault import SecretValue
from oaf_kernel.db.scope import scope_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import new_id, to_uuid
from oaf_kernel.testing.m03_vault import DbRefused
from psycopg import errors
from pydantic import SecretStr
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from oaf_api.m03_vault import crypto
from tests.dbsupport import admin
from tests.m03.harness import RealVaultHarness, _first

PLANT = "sk-PLANT-phase2-7c1e"


def api_key(value: str = PLANT) -> SecretValue:
    return SecretValue(kind="api_key", fields={"api_key": SecretStr(value)})


async def _code(step: object) -> str | None:
    try:
        await step  # type: ignore[misc]
    except ApiError as exc:
        return exc.code
    return None


async def _as_app(
    harness: RealVaultHarness, ctx: TenantContext, statement: str, params: dict[str, object]
) -> list[tuple[object, ...]]:
    """``statement`` as ``oaf_app`` under ``ctx``'s scope, its SQLSTATE raised as the psycopg
    error class so a test names the refusal it expects."""
    opened = _first(scope_transaction(harness.app, ctx.credential_hash, ctx.tenant_id))
    try:
        async with opened as conn:
            return [tuple(r) for r in await conn.execute(text(statement), params)]
    except DBAPIError as exc:
        raise exc.orig from None  # type: ignore[misc]


def _wrap(
    tenant: str, file_id: str, version: int, harness: RealVaultHarness
) -> tuple[bytes, bytes]:
    """A wrapped data key exactly as M3 makes one, under the tenant's own key version."""
    tenant_uuid = to_uuid(tenant, "ten")
    with admin(harness.database) as c:
        master, wrapped_dek = c.execute(
            "SELECT master_key_id, wrapped_dek FROM m03_vault.tenant_keys "
            "WHERE tenant_id = %s AND key_version = %s",
            (tenant_uuid, version),
        ).fetchone()  # type: ignore[misc]
    dek = harness.master.unwrap(
        master, bytes(wrapped_dek), crypto.tenant_key_aad(str(tenant_uuid), version)
    )
    return crypto.seal(
        dek,
        crypto.new_data_key(),
        crypto.file_key_aad(str(tenant_uuid), str(to_uuid(file_id, "fil")), version),
    )


# ---------------------------------------------------------------- A99 and A103 in the database


async def test_create_file_key_for_link_refuses_a_get_link_and_a_second_key(
    harness: RealVaultHarness,
) -> None:
    """A103 asked directly, past the service's own checks: a ``GET`` link's credential and a
    session are refused ``42501``, a ``PUT`` link stores its own file's key once, and the second
    call is ``vault.file_key_exists``. The file is never an argument, so the row it wrote is the
    credential's file and no other."""
    tenant = await harness.tenant_with_key()
    put, pending = await harness.file_link(tenant, "PUT")
    get, _stored = await harness.file_link(tenant, "GET")
    admin_ctx = await harness.context(tenant, "session", "admin")
    nonce, wrapped = _wrap(tenant, pending, 1, harness)
    call = "SELECT m03_vault.create_file_key_for_link(:v, :n, :w)"
    args: dict[str, object] = {"v": 1, "n": nonce, "w": wrapped}

    for refused in (get, admin_ctx):
        try:
            await _as_app(harness, refused, call, args)
        except errors.InsufficientPrivilege:
            pass
        else:
            raise AssertionError(f"A103 stored a key under a {refused.credential} credential")

    [(made,)] = await _as_app(harness, put, call, args)
    assert made == to_uuid(pending, "fil")
    try:
        await _as_app(harness, put, call, args)
    except errors.RaiseException as exc:
        assert exc.diag.message_primary == "vault.file_key_exists"
    else:
        raise AssertionError("A103 stored a second key for one file")


async def test_create_file_key_for_link_refuses_a_version_that_is_not_current(
    harness: RealVaultHarness,
) -> None:
    """A wrap under an old tenant-key version would be left behind by the rotation that retired
    it: A103 takes only the newest version, which is the current one."""
    tenant = await harness.tenant_with_key()
    admin_ctx = await harness.context(tenant, "session", "admin")
    # A live second version beside the first, as a rotation's version move leaves it.
    with admin(harness.database) as c:
        c.execute(
            "INSERT INTO m03_vault.tenant_keys "
            "(tenant_id, key_version, master_key_id, wrapped_dek) "
            "SELECT tenant_id, 2, master_key_id, wrapped_dek FROM m03_vault.tenant_keys "
            "WHERE tenant_id = %s AND key_version = 1",
            (to_uuid(tenant, "ten"),),
        )
    put, pending = await harness.file_link(tenant, "PUT")
    nonce, wrapped = _wrap(tenant, pending, 1, harness)
    try:
        await _as_app(
            harness,
            put,
            "SELECT m03_vault.create_file_key_for_link(:v, :n, :w)",
            {"v": 1, "n": nonce, "w": wrapped},
        )
    except errors.RaiseException as exc:
        assert exc.diag.message_primary == "vault.rotation_in_progress"
    else:
        raise AssertionError("A103 stored a key under a version that is not current")
    assert await _code(harness.vault.unwrap_file_key(admin_ctx, pending)) == (
        "vault.file_key_not_found"
    )


async def test_file_key_for_link_serves_only_a_file_link_and_only_its_file(
    harness: RealVaultHarness,
) -> None:
    tenant = await harness.tenant_with_key()
    link, mine = await harness.file_link(tenant, "GET")
    await harness.file_link(tenant, "GET")  # another file of the same tenant, with a key
    session = await harness.context(tenant, "session", "admin")
    rows = await _as_app(harness, link, "SELECT file_id FROM m03_vault.file_key_for_link()", {})
    assert rows == [(to_uuid(mine, "fil"),)]
    try:
        await _as_app(harness, session, "SELECT * FROM m03_vault.file_key_for_link()", {})
    except errors.InsufficientPrivilege:
        pass
    else:
        raise AssertionError("A99 answered a credential that is not a file link")


# ---------------------------------------------------------------- the wall and the kinds


async def test_file_keys_wall_shows_a_delegation_and_an_approval_link_nothing(
    harness: RealVaultHarness,
) -> None:
    """The positive list: a session sees the tenant's file key, and a ``delegation`` and an
    ``approval_link`` of the same tenant see no row, and the service refuses the delegation by
    kind before any statement."""
    tenant = await harness.tenant_with_key()
    session = await harness.context(tenant, "session", "admin")
    await harness.vault.create_file_key(session, new_id("fil"))
    assert await harness.rows_as(session, "SELECT file_id FROM m03_vault.file_keys") != []
    for kind in ("delegation", "approval_link"):
        other = await harness.context(tenant, kind)  # type: ignore[arg-type]
        assert await harness.rows_as(other, "SELECT file_id FROM m03_vault.file_keys") == [], kind
    delegation = await harness.context(tenant, "delegation")
    assert await _code(harness.vault.create_file_key(delegation, new_id("fil"))) == (
        "auth.credential_kind_not_accepted"
    )


async def test_file_link_cannot_read_installation_or_write_file_keys_directly(
    harness: RealVaultHarness,
) -> None:
    tenant = await harness.tenant_with_key()
    link, _ = await harness.file_link(tenant, "PUT")
    try:
        await harness.rows_as(
            link,
            "INSERT INTO m03_vault.file_keys (tenant_id, file_id, key_version, nonce, wrapped_key) "
            f"VALUES ('{to_uuid(tenant, 'ten')}', '{uuid.uuid4()}', 1, '\\x00', '\\x00') "
            "RETURNING file_id",
        )
    except (DbRefused, DBAPIError):
        pass
    else:
        raise AssertionError("a file link wrote a file key past A103")


# ---------------------------------------------------------------- the destructions


async def test_buyer_deletion_destroys_file_keys_with_the_key_versions(
    harness: RealVaultHarness,
) -> None:
    """A72 with file keys in the way: before 0017 replaced it, ``ON DELETE RESTRICT`` made a
    buyer's deletion fail for any buyer with a file. The publisher's own keys are untouched."""
    publisher, buyer = await harness.tenant_with_key(), await harness.tenant_with_key()
    pub = await harness.context(publisher, "session", "owner")
    buy = await harness.context(buyer, "session", "owner")
    theirs, mine = new_id("fil"), new_id("fil")
    await harness.vault.create_file_key(buy, theirs)
    kept = await harness.vault.create_file_key(pub, mine)
    row = await harness.lifecycle_row(op="delete", target=buyer, by="publisher")
    await harness.vault.destroy_tenant_keys_for(pub, row)
    assert await harness.tenant_key_versions(buyer) == []
    with admin(harness.database) as c:
        left = c.execute(
            "SELECT count(*) FROM m03_vault.file_keys WHERE tenant_id = %s",
            (to_uuid(buyer, "ten"),),
        ).fetchone()
    assert left == (0,)
    assert (await harness.vault.unwrap_file_key(pub, mine)).key == kept.key


# ---------------------------------------------------------------- the injected way and run end


async def test_injection_treats_anything_but_false_as_a_remote_runner(
    harness: RealVaultHarness,
) -> None:
    tenant = await harness.tenant_with_key()
    admin_ctx = await harness.context(tenant, "session", "admin")
    secret = await harness.vault.create_secret(admin_ctx, "k", api_key())
    run = await harness.context(tenant, "run")
    await harness.bind_to_run(run, "con_planted_in", secret.id, enters_box=True)
    for flag in (None, 1, "false"):
        refused = harness.vault.injection_for_run(run, "con_planted_in", on_remote_runner=flag)
        assert await _code(refused) == "vault.no_injection_on_remote_runner", flag
    assert harness.reads() == []
    value = await harness.vault.injection_for_run(run, "con_planted_in", on_remote_runner=False)
    assert value.fields["api_key"].get_secret_value() == PLANT
    assert [(r.service, r.run, r.reason) for r in harness.reads()] == [
        ("M10", run.actor.id, "injection")
    ]


async def test_injection_refuses_a_connection_outside_the_run_and_other_kinds(
    harness: RealVaultHarness,
) -> None:
    tenant = await harness.tenant_with_key()
    admin_ctx = await harness.context(tenant, "session", "admin")
    secret = await harness.vault.create_secret(admin_ctx, "k", api_key())
    run, other = await harness.context(tenant, "run"), await harness.context(tenant, "run")
    await harness.bind_to_run(run, "con_planted_in", secret.id, enters_box=True)
    refused = harness.vault.injection_for_run(other, "con_planted_in", on_remote_runner=False)
    assert await _code(refused) == "vault.not_bound_to_run"
    as_admin = harness.vault.injection_for_run(admin_ctx, "con_planted_in", on_remote_runner=False)
    assert await _code(as_admin) == "auth.credential_kind_not_accepted"
    assert harness.reads() == []


async def test_revoke_minted_for_run_records_its_own_run_only(harness: RealVaultHarness) -> None:
    tenant = await harness.tenant_with_key()
    run, other = await harness.context(tenant, "run"), await harness.context(tenant, "run")
    admin_ctx = await harness.context(tenant, "session", "admin")
    assert await _code(harness.vault.revoke_minted_for_run(run, other.actor.id)) == (
        "auth.forbidden"
    )
    assert await _code(harness.vault.revoke_minted_for_run(admin_ctx, run.actor.id)) == (
        "auth.credential_kind_not_accepted"
    )
    assert [e for e in harness.audit() if e.action == "vault.minted_tokens.revoked"] == []
    await harness.vault.revoke_minted_for_run(run, run.actor.id)
    [entry] = [e for e in harness.audit() if e.action == "vault.minted_tokens.revoked"]
    assert (entry.target_kind, entry.target_id, entry.tenant_id) == ("run", run.actor.id, tenant)
