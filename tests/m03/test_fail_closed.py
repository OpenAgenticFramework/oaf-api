# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A missing active key file at boot: every vault call is ``vault.unavailable``, and no key is
ever generated (ADR 0016 point 10). An **unreadable** one refuses the same way and names the file
(oaf-api#237)."""

import os
import shutil

import pytest
from oaf_kernel.contracts.m03_vault import SecretValue
from oaf_kernel.errors import ApiError
from oaf_kernel.pagination import PageParams
from pydantic import SecretBytes, SecretStr

from tests.m03.harness import RealVaultHarness


def api_key(value: str = "sk-fail-closed") -> SecretValue:
    return SecretValue(kind="api_key", fields={"api_key": SecretStr(value)})


async def _refusal(call: object) -> ApiError:
    try:
        await call  # type: ignore[misc]
    except ApiError as exc:
        return exc
    raise AssertionError("expected a refusal")


async def _code(call: object) -> str:
    return (await _refusal(call)).code


async def test_missing_key_file_fails_every_call_closed_and_generates_nothing(
    harness: RealVaultHarness,
) -> None:
    op = await harness.operator()
    ctx = await harness.context(await harness.tenant_with_key(), "session", "admin")
    secret = await harness.vault.create_secret(ctx, "k", api_key())
    stored = await harness.vault.store_installation_secret(op, "smtp", "email_delivery", api_key())
    active = await harness.active_master_key()
    key_file = harness.key_dir / f"{active}.key"
    kept = harness.key_dir.parent / "kept.key"
    shutil.move(key_file, kept)
    files = await harness.key_volume_files()

    locked = await harness.boot()
    assert (locked.key_file_ok, locked.missing_key_id) == (False, active)
    m4 = locked.for_module("M4")
    calls = {
        "create": locked.create_secret(ctx, "k2", api_key()),
        "get": locked.get_secret_meta(ctx, secret.id),
        "list": locked.list_secrets(ctx, PageParams()),
        "update": locked.update_secret_meta(ctx, secret.id, name="k3"),
        "replace": locked.replace_secret_value(ctx, secret.id, api_key("x")),
        "delete": locked.delete_secret(ctx, secret.id),
        "use": m4.use_secret(ctx, secret.id, "key_test"),
        "create_tenant_key": locked.create_tenant_key(ctx),
        "destroy_tenant_keys": locked.destroy_tenant_keys(ctx),
        "store_installation": locked.store_installation_secret(
            op, "x", "email_delivery", api_key()
        ),
        "read_installation": locked.read_installation_secret(stored),
        "seal": locked.seal_installation_value("totp_seed", "usr_1", SecretBytes(b"seed")),
    }
    for name, call in calls.items():
        assert await _code(call) == "vault.unavailable", name
    assert await harness.key_volume_files() == files  # nothing was generated

    # Control: the key file restored, a reboot opens everything again.
    shutil.move(kept, key_file)
    reopened = await harness.boot()
    assert reopened.key_file_ok and reopened.missing_key_id is None
    got = await reopened.for_module("M4").use_secret(ctx, secret.id, "key_test")
    assert got.fields["api_key"].get_secret_value() == "sk-fail-closed"


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads a file whatever its mode bits say")
async def test_an_unreadable_key_file_is_named_in_every_refusal(
    harness: RealVaultHarness,
) -> None:
    """The state oaf-api#237 measured: an operator sets the key file to ``0000``. Before, every
    refusal was ``vault.unavailable`` with nothing in it, and the file that could not be read was
    named nowhere -- so the one thing the operator could have fixed was the one thing they were
    not told. The file name is a file name; no key byte is in the refusal."""
    op = await harness.operator()
    ctx = await harness.context(await harness.tenant_with_key(), "session", "admin")
    secret = await harness.vault.create_secret(ctx, "k", api_key())
    active = await harness.active_master_key()
    key_file = harness.key_dir / f"{active}.key"
    key_file.chmod(0)
    try:
        files = await harness.key_volume_files()
        locked = await harness.boot()
        assert (locked.key_file_ok, locked.missing_key_id) == (False, active)
        calls = {
            "list": locked.list_secrets(ctx, PageParams()),
            "use": locked.for_module("M4").use_secret(ctx, secret.id, "key_test"),
            "create_tenant_key": locked.create_tenant_key(ctx),
            "seal": locked.seal_installation_value("totp_seed", "usr_1", SecretBytes(b"seed")),
            "store_installation": locked.store_installation_secret(
                op, "x", "email_delivery", api_key()
            ),
        }
        for name, call in calls.items():
            refusal = await _refusal(call)
            assert refusal.code == "vault.unavailable", name
            assert refusal.details == {"key_file": f"{active}.key"}, name
        # The operator's own backup route, the other reader: the row says the key is there, so a
        # 404 that named nothing would read as "no such key" rather than "I cannot read its file".
        export = await _refusal(
            harness.vault.export_sealed_backup(op, active, SecretStr("passphrase"))
        )
        assert (export.code, export.details) == (
            "vault.key_not_found",
            {"key_file": f"{active}.key"},
        )
        assert await harness.key_volume_files() == files  # nothing was generated
    finally:
        key_file.chmod(0o600)

    # Control: readable again, a reboot opens everything, and no refusal names a file.
    reopened = await harness.boot()
    assert reopened.key_file_ok and reopened.missing_key_id is None
    got = await reopened.for_module("M4").use_secret(ctx, secret.id, "key_test")
    assert got.fields["api_key"].get_secret_value() == "sk-fail-closed"
    assert (await harness.key_volume_mode(f"{active}.key")) == 0o600


async def test_no_master_key_yet_is_unavailable_not_generated(harness: RealVaultHarness) -> None:
    async with harness.rooted() as conn:
        from sqlalchemy import text

        await conn.execute(text("DELETE FROM m03_vault.vault_state"))
    files = await harness.key_volume_files()
    vault = await harness.boot()
    assert (vault.key_file_ok, vault.missing_key_id) == (False, None)
    ctx = await harness.context("ten_" + "0" * 31 + "1", "session", "admin")
    assert await _code(vault.list_secrets(ctx, PageParams())) == "vault.unavailable"
    assert await harness.key_volume_files() == files
