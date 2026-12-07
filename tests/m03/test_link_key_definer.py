# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A168 ``m03_vault.current_key_for_link(integer)`` (oaf-api#405): an upload's key read and count
under a ``PUT`` link, so neither key table admits a link directly.

Each refusal is paired with the same call admitted, and the service's own upload through a real
``PUT`` link is the positive control: it still makes a key that opens, and counts it.
"""

import importlib

import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.db.scope import scope_transaction
from oaf_kernel.ids import to_uuid
from psycopg import errors
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from oaf_api.m03_vault.vault import ENCRYPTION_BLOCK
from tests.dbsupport import admin
from tests.m03.harness import RealVaultHarness, _first

CALL = "SELECT key_version, master_key_id, wrapped_dek, encryptions FROM "
CALL += "m03_vault.current_key_for_link(:n)"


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


def _key_rows(harness: RealVaultHarness, tenant: str) -> tuple[int, str, bytes, int]:
    """The tenant's current key row as the administrator reads it: version, master key id,
    wrapped data key and the encryption count."""
    with admin(harness.database) as c:
        row = c.execute(
            "SELECT k.key_version, k.master_key_id, k.wrapped_dek, k.encryptions "
            "FROM m03_vault.tenant_keys k JOIN m03_vault.tenant_key_state s "
            "ON s.tenant_id = k.tenant_id AND s.current_key_version = k.key_version "
            "WHERE k.tenant_id = %s",
            (to_uuid(tenant, "ten"),),
        ).fetchone()
    assert row is not None
    return row[0], row[1], bytes(row[2]), row[3]


# ---------------------------------------------------------------- what it answers, and to whom


async def test_a_put_link_reads_its_tenants_current_key_and_counts_nothing(
    harness: RealVaultHarness,
) -> None:
    """Count 0, the read: exactly the current version's row of the link's own tenant (another
    tenant's key is planted beside it), and the counter untouched."""
    tenant = await harness.tenant_with_key()
    other = await harness.tenant_with_key()
    put, _pending = await harness.file_link(tenant, "PUT")
    before = _key_rows(harness, tenant)
    others_before = _key_rows(harness, other)
    rows = await _as_app(harness, put, CALL, {"n": 0})
    assert [(r[0], r[1], bytes(r[2]), r[3]) for r in rows] == [before]  # type: ignore[arg-type]
    assert before[2] != others_before[2]
    assert _key_rows(harness, tenant) == before
    assert _key_rows(harness, other) == others_before


async def test_a_put_link_counts_on_its_current_version_and_nowhere_else(
    harness: RealVaultHarness,
) -> None:
    tenant = await harness.tenant_with_key()
    other = await harness.tenant_with_key()
    put, _pending = await harness.file_link(tenant, "PUT")
    version, _master, _wrapped, count = _key_rows(harness, tenant)
    others_before = _key_rows(harness, other)
    [row] = await _as_app(harness, put, CALL, {"n": ENCRYPTION_BLOCK})
    assert (row[0], row[3]) == (version, count + ENCRYPTION_BLOCK)
    [row] = await _as_app(harness, put, CALL, {"n": 1})
    assert row[3] == count + ENCRYPTION_BLOCK + 1
    assert _key_rows(harness, tenant)[3] == count + ENCRYPTION_BLOCK + 1
    assert _key_rows(harness, other) == others_before


async def test_every_credential_but_a_put_link_is_refused(harness: RealVaultHarness) -> None:
    """A ``GET`` link and the tenant's own session are ``42501``, and so is any login but
    ``oaf_app`` (the administrator, who bypasses ``EXECUTE``, under the PUT link's own scope);
    the PUT link itself is answered, in the tests above."""
    tenant = await harness.tenant_with_key()
    put, _pending = await harness.file_link(tenant, "PUT")
    get, _stored = await harness.file_link(tenant, "GET")
    session = await harness.context(tenant, "session", "admin")
    before = _key_rows(harness, tenant)
    for refused in (get, session):
        for count in (0, 1):
            with pytest.raises(errors.InsufficientPrivilege):
                await _as_app(harness, refused, CALL, {"n": count})
    with admin(harness.database) as c, pytest.raises(errors.InsufficientPrivilege):
        c.execute(
            "SELECT set_config('app.credential_hash', %s, false), "
            "set_config('app.tenant_id', %s, false)",
            (put.credential_hash.get_secret_value(), str(to_uuid(tenant, "ten"))),
        )
        c.execute("SELECT * FROM m03_vault.current_key_for_link(1)")
    assert _key_rows(harness, tenant) == before
    assert len(await _as_app(harness, put, CALL, {"n": 0})) == 1


@pytest.mark.parametrize("count", [-1, ENCRYPTION_BLOCK + 1, None])
async def test_a_count_outside_one_block_is_refused(
    harness: RealVaultHarness, count: int | None
) -> None:
    """A negative count would under-count, and a huge one is not what any write reserves."""
    tenant = await harness.tenant_with_key()
    put, _pending = await harness.file_link(tenant, "PUT")
    before = _key_rows(harness, tenant)
    with pytest.raises(errors.RaiseException) as raised:
        await _as_app(harness, put, CALL, {"n": count})
    assert raised.value.diag.message_primary == "request.validation"
    assert _key_rows(harness, tenant) == before


async def test_a_link_whose_file_has_its_key_reads_no_key(harness: RealVaultHarness) -> None:
    """The key is read for A103, which makes that file's key once; after it, the link gets no
    wrapped data key at all."""
    tenant = await harness.tenant_with_key()
    put, pending = await harness.file_link(tenant, "PUT")
    assert len(await _as_app(harness, put, CALL, {"n": 0})) == 1
    await harness.vault.create_file_key(put, pending)
    for count in (0, 1):
        with pytest.raises(errors.RaiseException) as raised:
            await _as_app(harness, put, CALL, {"n": count})
        assert raised.value.diag.message_primary == "vault.file_key_exists"


async def test_the_read_holds_the_key_state_and_the_count_does_not(
    harness: RealVaultHarness,
) -> None:
    """The read takes ``tenant_key_state`` ``FOR SHARE`` in the write's transaction, so a
    rotation's version move waits for it. The count, made in a transaction of its own while the
    write's still holds that lock, must not queue behind such a move."""
    tenant = await harness.tenant_with_key()
    put, _pending = await harness.file_link(tenant, "PUT")
    lock = "SELECT 1 FROM m03_vault.tenant_key_state WHERE tenant_id = %s FOR UPDATE NOWAIT"
    for count, held in ((0, True), (1, False)):
        opened = _first(scope_transaction(harness.app, put.credential_hash, put.tenant_id))
        async with opened as conn:
            await conn.execute(text(CALL), {"n": count})
            with admin(harness.database) as c:
                try:
                    c.execute(lock, (to_uuid(tenant, "ten"),))
                    c.rollback()
                except errors.LockNotAvailable:
                    locked = True
                else:
                    locked = False
        assert locked is held, count


# ---------------------------------------------------------------- the service, end to end


async def test_an_upload_through_a_put_link_makes_a_key_that_opens_and_counts_it(
    harness: RealVaultHarness,
) -> None:
    """The positive control: ``create_file_key`` under a real ``PUT`` link, which now reads and
    counts through A168 alone, returns a key the tenant's session opens, and reserves one block on
    the current version."""
    tenant = await harness.tenant_with_key()
    put, pending = await harness.file_link(tenant, "PUT")
    session = await harness.context(tenant, "session", "admin")
    harness.real._reserved.clear()
    before = _key_rows(harness, tenant)
    made = await harness.vault.create_file_key(put, pending)
    opened = await harness.vault.unwrap_file_key(session, pending)
    assert opened.key.get_secret_value() == made.key.get_secret_value()
    after = _key_rows(harness, tenant)
    assert after[:3] == before[:3]
    assert after[3] == before[3] + ENCRYPTION_BLOCK
    # The next upload of the same tenant spends the reservation and touches no row.
    put2, pending2 = await harness.file_link(tenant, "PUT")
    await harness.vault.create_file_key(put2, pending2)
    assert _key_rows(harness, tenant)[3] == after[3]


async def test_a_put_link_reads_neither_key_table_directly(harness: RealVaultHarness) -> None:
    """The residual oaf-api#404 left is gone: the tenant's session sees both tables' rows, and
    the PUT link of the same tenant sees none, locks none and counts on none."""
    tenant = await harness.tenant_with_key()
    put, _pending = await harness.file_link(tenant, "PUT")
    session = await harness.context(tenant, "session", "admin")
    for table in ("tenant_keys", "tenant_key_state"):
        statement = f"SELECT count(*) FROM m03_vault.{table}"  # noqa: S608
        assert await _as_app(harness, session, statement, {}) == [(1,)], table
        assert await _as_app(harness, put, statement, {}) == [(0,)], table
    assert (
        await _as_app(harness, put, "SELECT 1 FROM m03_vault.tenant_key_state FOR SHARE", {}) == []
    )
    before = _key_rows(harness, tenant)
    opened = _first(scope_transaction(harness.app, put.credential_hash, put.tenant_id))
    async with opened as conn:
        updated = await conn.execute(
            text("UPDATE m03_vault.tenant_keys SET encryptions = encryptions + 1")
        )
        assert updated.rowcount == 0
    assert _key_rows(harness, tenant) == before


def test_the_count_bound_is_m3s_reservation_block() -> None:
    """A168's upper bound is written as a literal in its migration; it is the block the service
    reserves, or every count the service makes would be refused."""
    migration = importlib.import_module(
        "oaf_api.m03_vault.migrations.versions.0021_link_key_definer"
    )
    assert f"p_count > {ENCRYPTION_BLOCK} THEN" in migration.DEFINER
