# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The coordinator's rulings on oaf-api#108 (2026-11-01), each held by a test."""

import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.db.scope import maintenance_transaction, scoped_transaction
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError, IntegrityError

from oaf_api.m03_vault import crypto
from oaf_api.m03_vault.errors import raised_code
from tests.m03.harness import RealVaultHarness


async def test_create_tenant_key_for_null_key_call_refuses_a_row_of_another_transaction(
    harness: RealVaultHarness,
) -> None:
    """Ruling 1: the verify-only call (NULL key) answers only for a row of this transaction."""
    earlier = await harness.lifecycle_row_committed_earlier(op="create", target="")
    async with maintenance_transaction(harness.app) as conn:
        with pytest.raises(DBAPIError, match="vault.lifecycle_row_invalid"):
            await conn.execute(
                text("SELECT m03_vault.create_tenant_key_for(:r, NULL, NULL)"), {"r": earlier}
            )
    # Control: a row written in the same transaction is answered with its tenant, and nothing
    # is stored by the verify-only call.
    current = await harness.lifecycle_row(op="create", target="", by="setup")
    target = await harness.lifecycle_target(current)
    async with harness.m2_transaction(None, "oaf_app", current) as conn:
        got = (
            await conn.execute(
                text("SELECT * FROM m03_vault.create_tenant_key_for(:r, NULL, NULL)"),
                {"r": current},
            )
        ).one()
    # The row's tenant and its creator, which the key's audit entry follows (oaf-api#212).
    assert (f"ten_{got.target_tenant.hex}", got.created_by) == (target, "setup")
    assert await harness.tenant_key_versions(target) == []


async def _a71_on(
    harness: RealVaultHarness, by: str, ctx: TenantContext | None
) -> tuple[str, str | None]:
    """A71's verify-only call on a planted ``create`` row by ``by``, in M2's transaction scoped to
    ``ctx``'s credential (none when ``None``). Returns the row's tenant and the refusal raised."""
    row = await harness.lifecycle_row(op="create", target="", by=by)
    target = await harness.lifecycle_target(row)
    try:
        async with harness.m2_transaction(ctx, "oaf_app", row) as conn:
            await conn.execute(
                text("SELECT * FROM m03_vault.create_tenant_key_for(:r, NULL, NULL)"), {"r": row}
            )
    except DBAPIError as exc:
        return target, raised_code(exc)
    return target, None


async def test_create_tenant_key_for_refuses_a_creator_with_no_ruled_stream(
    harness: RealVaultHarness,
) -> None:
    """oaf-api#212: A71 keys only the two creators whose key entry has a ruled stream. A ``create``
    row by ``signup`` (whose key is A107's), ``self`` or ``operator`` is refused at the wall."""
    publisher = await harness.tenant_with_key()
    pub = await harness.context(publisher, "session", "owner")
    for by in ("signup", "self", "operator"):
        for ctx in (None, pub):
            target, refused = await _a71_on(harness, by, ctx)
            assert refused == "vault.lifecycle_row_invalid", (by, ctx)
            assert await harness.tenant_key_versions(target) == []
    # The controls: each ruled creator, in the transaction it is ruled for, is answered.
    assert (await _a71_on(harness, "setup", None))[1] is None
    assert (await _a71_on(harness, "publisher", pub))[1] is None


async def test_create_tenant_key_for_refuses_a_publisher_row_with_no_credential_bound(
    harness: RealVaultHarness,
) -> None:
    """oaf-api#212: a buyer's key entry is written under the publisher's credential, so A71 refuses
    a ``by = 'publisher'`` row in a transaction that holds none, before any key is stored."""
    target, refused = await _a71_on(harness, "publisher", None)
    assert refused == "vault.lifecycle_row_invalid"
    assert await harness.tenant_key_versions(target) == []


async def test_installation_secret_nonce_is_used_once(harness: RealVaultHarness) -> None:
    """Ruling 2: the row id comes from the nonce, so a reused nonce is refused."""
    op = await harness.operator()
    nonce = crypto.new_nonce()
    call = text("SELECT oaf.write_installation_secret('n', 'email_delivery', 1, :n, :c)")
    async with scoped_transaction(harness.app, op) as conn:
        await conn.execute(call, {"n": nonce, "c": b"first"})
    with pytest.raises(IntegrityError):
        async with scoped_transaction(harness.app, op) as conn:
            await conn.execute(call, {"n": nonce, "c": b"second"})
    async with harness.rooted() as conn:
        count = (
            await conn.execute(
                text("SELECT count(*) FROM m03_vault.installation_secrets WHERE nonce = :n"),
                {"n": nonce},
            )
        ).scalar_one()
    assert count == 1


async def test_app_update_grant_cannot_move_the_vault_state_row(harness: RealVaultHarness) -> None:
    """Ruling 4: oaf_app's UPDATE (id), there for the FOR SHARE lock, cannot move the singleton."""
    async with maintenance_transaction(harness.app) as conn:
        assert (
            await conn.execute(text("SELECT id FROM m03_vault.vault_state WHERE id = 1 FOR SHARE"))
        ).scalar_one() == 1
    with pytest.raises(IntegrityError, match="vault_state_id_check"):
        async with maintenance_transaction(harness.app) as conn:
            await conn.execute(text("UPDATE m03_vault.vault_state SET id = 2"))
    with pytest.raises(DBAPIError, match="permission denied"):
        async with maintenance_transaction(harness.app) as conn:
            await conn.execute(text("UPDATE m03_vault.vault_state SET active_key_id = 'mk-x'"))
