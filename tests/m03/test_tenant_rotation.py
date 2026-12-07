# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``rotate_tenant_key`` against the real vault (oaf-api#348; definers A158-A160).

The control that matters, carried from oaf-api#119: **every test asserts the value survives, not
only that the version moved.** A pass that advances ``key_version`` without producing a ciphertext
that opens satisfies "nothing is off the current version" and has destroyed every secret. So each
test reads every value back through ``use_secret`` after the rotation, and the sealing-fault test
below plants exactly that pass and requires that nothing is stored by it.
"""

from typing import Any

import pytest
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import to_uuid
from oaf_kernel.testing.m03_vault import api_key, plain
from sqlalchemy import text

from oaf_api.m03_vault import crypto, vault
from tests.m03.harness import RealVaultHarness


async def _secrets(harness: RealVaultHarness, tenant: str) -> dict[str, tuple[int, bytes]]:
    """Every secret of the tenant: its key version and ciphertext, read as the administrator."""
    async with harness.rooted() as conn:
        rows = await conn.execute(
            text(
                "SELECT id::text, key_version, ciphertext FROM m03_vault.secrets "
                "WHERE tenant_id = :t"
            ),
            {"t": to_uuid(tenant, "ten")},
        )
        return {r[0]: (r[1], bytes(r[2])) for r in rows}


async def _values(harness: RealVaultHarness, ctx: Any, ids: list[str]) -> dict[str, str]:
    m4 = harness.for_module("M4")
    return {sid: plain(await m4.use_secret(ctx, sid, "key_test"))["api_key"] for sid in ids}


async def test_rotation_reencrypts_every_secret_and_deletes_the_old_version(
    harness: RealVaultHarness,
) -> None:
    tenant = await harness.tenant_with_key()
    other = await harness.tenant_with_key()
    ctx = await harness.context(tenant, "session", "admin")
    other_ctx = await harness.context(other, "session", "admin")
    ids = [(await harness.vault.create_secret(ctx, f"s{i}", api_key(f"v{i}"))).id for i in range(5)]
    theirs = (await harness.vault.create_secret(other_ctx, "t", api_key("theirs"))).id
    before = await _secrets(harness, tenant)
    other_before = await _secrets(harness, other)
    assert {v for v, _ in before.values()} == {1}

    progress = await harness.vault.rotate_tenant_key(ctx)

    assert (progress.kind, progress.rows_left, progress.damaged_rows) == ("tenant", 0, 0)
    assert await harness.tenant_key_versions(tenant) == [2]
    after = await _secrets(harness, tenant)
    assert {v for v, _ in after.values()} == {2}
    # Re-encrypted, not merely relabelled: every ciphertext changed.
    assert all(after[sid][1] != before[sid][1] for sid in before)
    # The value survives.
    assert await _values(harness, ctx, ids) == {sid: f"v{i}" for i, sid in enumerate(ids)}
    # Another tenant is untouched: its key, its row and its value.
    assert await harness.tenant_key_versions(other) == [1]
    assert await _secrets(harness, other) == other_before
    assert await _values(harness, other_ctx, [theirs]) == {theirs: "theirs"}
    rotated = [e for e in harness.events() if e.type == "vault.tenant_key.rotated"]
    assert [(e.tenant_id, e.payload) for e in rotated] == [(tenant, {"key_version": 2})]

    # A second rotation moves on to version 3 and keeps every value.
    progress = await harness.vault.rotate_tenant_key(ctx)
    assert (progress.rows_left, progress.damaged_rows) == (0, 0)
    assert await harness.tenant_key_versions(tenant) == [3]
    assert await _values(harness, ctx, ids) == {sid: f"v{i}" for i, sid in enumerate(ids)}


async def test_a_provider_key_is_reencrypted_too(harness: RealVaultHarness) -> None:
    """The public paths hide a provider key; the rotation must not, or its version is never
    deleted and the key is lost with the old version's master key."""
    tenant = await harness.tenant_with_key()
    ctx = await harness.context(tenant, "session", "admin")
    m4 = harness.for_module("M4")
    key = await m4.create_provider_key_secret(ctx, "prv_" + "a" * 26, api_key("provider"))
    progress = await harness.vault.rotate_tenant_key(ctx)
    assert (progress.rows_left, progress.damaged_rows) == (0, 0)
    assert await harness.tenant_key_versions(tenant) == [2]
    assert plain(await m4.use_secret(ctx, key.id, "key_test")) == {"api_key": "provider"}


async def test_a_row_that_does_not_open_is_skipped_counted_and_keeps_its_version(
    harness: RealVaultHarness,
) -> None:
    tenant = await harness.tenant_with_key()
    ctx = await harness.context(tenant, "session", "admin")
    ids = [(await harness.vault.create_secret(ctx, f"s{i}", api_key(f"v{i}"))).id for i in range(3)]
    async with harness.rooted() as conn:
        await conn.execute(
            text("UPDATE m03_vault.secrets SET ciphertext = 'damaged' WHERE id = :id"),
            {"id": to_uuid(ids[0], "sec")},
        )

    progress = await harness.vault.rotate_tenant_key(ctx)

    assert (progress.rows_left, progress.damaged_rows) == (1, 1)
    # The old version stays: a secret still references it.
    assert await harness.tenant_key_versions(tenant) == [1, 2]
    rows = await _secrets(harness, tenant)
    assert rows[str(to_uuid(ids[0], "sec"))] == (1, b"damaged")
    assert await _values(harness, ctx, ids[1:]) == {ids[1]: "v1", ids[2]: "v2"}

    # Called again, it resumes rather than minting a third version, and reports the same row.
    progress = await harness.vault.rotate_tenant_key(ctx)
    assert (progress.rows_left, progress.damaged_rows) == (1, 1)
    assert await harness.tenant_key_versions(tenant) == [1, 2]
    rotated = [e for e in harness.events() if e.type == "vault.tenant_key.rotated"]
    assert len(rotated) == 1


async def test_a_sealing_fault_is_never_stored_as_a_rotated_row(
    harness: RealVaultHarness, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The planted pass: a seal that produces a ciphertext the new key does not open.

    Without the check in ``_reseal`` this moves every row to version 2 with a ciphertext nothing
    can open, deletes version 1, reports ``rows_left == 0`` -- and every value is gone. With it,
    no row is stored, the old version is kept, and every value still reads.
    """
    tenant = await harness.tenant_with_key()
    ctx = await harness.context(tenant, "session", "admin")
    ids = [(await harness.vault.create_secret(ctx, f"s{i}", api_key(f"v{i}"))).id for i in range(3)]
    before = await _secrets(harness, tenant)
    real_seal = crypto.seal

    def wrong_key_seal(key: bytes, plaintext: bytes, aad: bytes) -> tuple[bytes, bytes]:
        return real_seal(crypto.new_data_key(), plaintext, aad)

    monkeypatch.setattr(vault.crypto, "seal", wrong_key_seal)
    progress = await harness.vault.rotate_tenant_key(ctx)
    monkeypatch.undo()

    assert (progress.rows_left, progress.damaged_rows) == (3, 3)
    assert await harness.tenant_key_versions(tenant) == [1, 2]
    assert await _secrets(harness, tenant) == before
    assert await _values(harness, ctx, ids) == {sid: f"v{i}" for i, sid in enumerate(ids)}


async def test_a_seal_of_altered_plaintext_is_never_stored(
    harness: RealVaultHarness, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The planted pass the open check alone cannot see: a valid ciphertext, under the right key
    and associated data, of different bytes. It opens cleanly, so only comparing it with the
    original plaintext keeps it out; nothing is stored and every value still reads."""
    tenant = await harness.tenant_with_key()
    ctx = await harness.context(tenant, "session", "admin")
    ids = [(await harness.vault.create_secret(ctx, f"s{i}", api_key(f"v{i}"))).id for i in range(3)]
    before = await _secrets(harness, tenant)
    real_seal = crypto.seal

    def altered_seal(key: bytes, plaintext: bytes, aad: bytes) -> tuple[bytes, bytes]:
        return real_seal(key, plaintext + b"x", aad)

    monkeypatch.setattr(vault.crypto, "seal", altered_seal)
    progress = await harness.vault.rotate_tenant_key(ctx)
    monkeypatch.undo()

    assert (progress.rows_left, progress.damaged_rows) == (3, 3)
    assert await harness.tenant_key_versions(tenant) == [1, 2]
    assert await _secrets(harness, tenant) == before
    assert await _values(harness, ctx, ids) == {sid: f"v{i}" for i, sid in enumerate(ids)}


async def test_rotation_refuses_a_credential_kind_it_does_not_admit(
    harness: RealVaultHarness,
) -> None:
    tenant = await harness.tenant_with_key()
    ctx = await harness.context(tenant, "run")
    with pytest.raises(ApiError) as caught:
        await harness.vault.rotate_tenant_key(ctx)
    assert caught.value.code == "auth.credential_kind_not_accepted"
    assert await harness.tenant_key_versions(tenant) == [1]


async def test_rotation_under_a_job_credential(harness: RealVaultHarness) -> None:
    """A scheduled rotation runs as a job (ruling R6)."""
    tenant = await harness.tenant_with_key()
    admin_ctx = await harness.context(tenant, "session", "admin")
    sid = (await harness.vault.create_secret(admin_ctx, "s", api_key("job"))).id
    progress = await harness.vault.rotate_tenant_key(await harness.context(tenant, "job"))
    assert (progress.rows_left, progress.damaged_rows) == (0, 0)
    assert await harness.tenant_key_versions(tenant) == [2]
    assert await _values(harness, admin_ctx, [sid]) == {sid: "job"}
