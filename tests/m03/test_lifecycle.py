# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``MasterKeys``' first-run, backup, restore, destroy and health half against the real vault
(oaf-api#118).

The contract suite's names for these operations run in ``tests/contract``; four of them stay
deselected because they start a master rotation to reach a retired key, and
``start_master_rotation`` is oaf-api#119. This file asserts the halves of those names that do not
need a rotation -- the harness stands in for the rotation's activation and re-wrap halves where a
retired key is needed at all -- and what the issue's done-when adds: a crafted key id never reaches
a path, and the operator routes.
"""

import asyncio
import builtins
import io
import os
from collections.abc import AsyncIterator, Iterator
from datetime import timedelta
from pathlib import Path
from typing import Any

import httpx2 as httpx
import pytest
from fastapi import FastAPI, Request
from oaf_kernel.context import TenantContext, current_context
from oaf_kernel.errors import ApiError, install_error_handler
from oaf_kernel.testing.m03_vault import PLANT, api_key, plain
from pydantic import SecretStr
from sqlalchemy import text

from oaf_api.app import _complete_pending_destructions
from oaf_api.m03_vault import lifecycle
from oaf_api.m03_vault.master import KeyFileDamaged
from oaf_api.m03_vault.routes import operator_vault_router
from tests.m03.harness import RealVaultHarness

PASSPHRASE = SecretStr("correct horse battery staple")
CRAFTED = (
    "../../etc/passwd",
    "mk-../../x",
    "mk-../../etc",
    "mk-ABCDEF012345",
    "mk-0123456789ab/..",
    "mk-0123456789ab\n",
    "mk-01234\x0056789ab",
)


async def _code(call: Any) -> str:
    try:
        await call
    except ApiError as exc:
        return exc.code
    pytest.fail("expected a refusal")


@pytest.fixture
def opened() -> Iterator[list[str]]:
    """Every path ``os.open`` and ``open`` were asked for while the test ran."""
    seen: list[str] = []
    real_os_open, real_open, real_io_open = os.open, builtins.open, io.open

    def os_open(path: Any, *a: Any, **kw: Any) -> int:
        seen.append(os.fsdecode(path))
        return real_os_open(path, *a, **kw)

    def py_open(path: Any, *a: Any, **kw: Any) -> Any:
        if isinstance(path, str | bytes | os.PathLike):
            seen.append(os.fsdecode(path))
        return real_open(path, *a, **kw)

    def io_open(path: Any, *a: Any, **kw: Any) -> Any:
        if isinstance(path, str | bytes | os.PathLike):
            seen.append(os.fsdecode(path))
        return real_io_open(path, *a, **kw)

    os.open, builtins.open, io.open = os_open, py_open, io_open  # type: ignore[assignment]
    try:
        yield seen
    finally:
        os.open, builtins.open, io.open = real_os_open, real_open, real_io_open  # type: ignore[assignment]


def _tree(root: Path) -> set[str]:
    return {str(p.relative_to(root)) for p in root.rglob("*")}


async def test_crafted_backup_key_id_refused_at_confirm_and_restore_before_any_path_use(
    harness: RealVaultHarness, opened: list[str]
) -> None:
    op = await harness.operator()
    root = harness.key_dir.parent.parent  # two levels above the key volume, where ../.. lands
    before = _tree(root)
    opened.clear()
    for bad in CRAFTED:
        crafted = await harness.craft_sealed_backup(bad, PASSPHRASE)
        assert await _code(harness.vault.confirm_backup(op, crafted, PASSPHRASE)) == (
            "vault.backup_invalid"
        ), bad
        # Restore takes no credential at all, so it is the path a crafted file would be fed to.
        assert await _code(harness.vault.restore_from_backup(crafted, PASSPHRASE)) == (
            "vault.backup_invalid"
        ), bad
    assert _tree(root) == before
    key_dir = os.path.realpath(harness.key_dir)
    outside = [p for p in opened if not os.path.realpath(p).startswith(key_dir + os.sep)]
    assert outside == [], outside
    assert not any("etc" in p or ".." in p for p in opened), opened
    # Control: the genuine backup is what lands on the volume, and only it, and the instrument
    # sees the key-file read it makes, so an empty list above is not an empty instrument.
    key_id = await harness.active_master_key()
    files = await harness.key_volume_files()
    sealed = await harness.vault.export_sealed_backup(op, key_id, PASSPHRASE)
    opened.clear()
    await harness.vault.confirm_backup(op, sealed, PASSPHRASE)
    assert await harness.key_volume_files() == sorted([*files, f"{key_id}.sealed"])
    assert any(p.endswith(f"{key_id}.key") for p in opened), opened


async def test_health_warns_until_the_backup_is_confirmed_and_the_file_is_stored(
    harness: RealVaultHarness,
) -> None:
    """The first key's half of the suite's ``test_health_warns_until_backup_confirmed`` (whose
    second half rotates the key) and of ``test_sealed_backup_stored_at_confirmation_...``."""
    op = await harness.operator()
    health = await harness.vault.vault_health()
    assert (health.key_file_ok, health.missing_key_id, health.backup_confirmed) == (
        True,
        None,
        False,
    )
    assert health.deletion_bound_days == 365 + 35
    assert health.rotation is None and health.retired_backups_to_destroy == []
    key_id = await harness.active_master_key()
    sealed = await harness.vault.export_sealed_backup(op, key_id, PASSPHRASE)
    assert f"{key_id}.sealed" not in await harness.key_volume_files()  # export is not proof
    assert (await harness.vault.vault_health()).backup_confirmed is False
    info = await harness.vault.confirm_backup(op, sealed, PASSPHRASE)
    assert (info.key_id, info.state) == (key_id, "active")
    assert info.backup_confirmed_at is not None
    assert (await harness.vault.vault_health()).backup_confirmed is True
    assert await harness.key_volume_mode(f"{key_id}.sealed") == 0o600
    assert harness.key_dir.stat().st_mode & 0o777 == 0o700
    assert (harness.key_dir / f"{key_id}.sealed").read_bytes() == sealed
    # Confirming again changes nothing and writes no second event.
    again = await harness.vault.confirm_backup(op, sealed, PASSPHRASE)
    assert again.backup_confirmed_at == info.backup_confirmed_at
    confirmed = [e for e in harness.events() if e.type == "vault.master_key_backup.confirmed"]
    assert len(confirmed) == 1


async def test_backup_operations_refuse_anyone_but_the_operator(harness: RealVaultHarness) -> None:
    key_id = await harness.active_master_key()
    op = await harness.operator()
    sealed = await harness.vault.export_sealed_backup(op, key_id, PASSPHRASE)
    tenant = await harness.tenant_with_key()
    for kind, role in (("session", "owner"), ("api_key", None)):
        ctx = await harness.context(tenant, kind, role)  # type: ignore[arg-type]
        for call in (
            harness.vault.export_sealed_backup(ctx, key_id, PASSPHRASE),
            harness.vault.confirm_backup(ctx, sealed, PASSPHRASE),
        ):
            assert await _code(call) == "auth.operator_required", kind
    # Nothing was confirmed or stored by any of them.
    assert f"{key_id}.sealed" not in await harness.key_volume_files()
    assert (await harness.vault.vault_health()).backup_confirmed is False


async def test_initial_master_key_needs_exactly_one_caller_and_never_runs_twice(
    harness: RealVaultHarness,
) -> None:
    op = await harness.operator()
    files = await harness.key_volume_files()
    with pytest.raises(ApiError) as caught:
        await harness.lifecycle.create_initial_master_key()
    assert caught.value.code == "auth.operator_required"
    with pytest.raises(ApiError) as caught:
        await harness.lifecycle.create_initial_master_key(op, setup_token_hash=SecretStr("f" * 64))
    assert caught.value.code == "auth.operator_required"
    assert await _code(harness.lifecycle.create_initial_master_key(op)) == (
        "vault.master_key_exists"
    )
    assert await harness.key_volume_files() == files  # refused before the store was touched


async def test_a_refused_first_key_leaves_no_key_file(harness: RealVaultHarness) -> None:
    """The emptiness check inside A111 refuses (a tenant key exists with no master-key row): the
    key created for the attempt is removed, since it never became active."""
    await harness.tenant_with_key()
    async with harness.rooted() as conn:
        await conn.execute(text("DELETE FROM m03_vault.master_keys"))
    files = await harness.key_volume_files()
    assert await _code(harness.vault.create_initial_master_key()) == "vault.master_key_exists"
    assert await harness.key_volume_files() == files


def test_sealed_backup_round_trips_and_refuses_tampering() -> None:
    key = os.urandom(32)
    sealed = lifecycle.seal_backup("mk-0123456789ab", key, PASSPHRASE)
    assert lifecycle.unseal_backup(sealed, PASSPHRASE) == ("mk-0123456789ab", key)
    assert key not in sealed and key.hex().encode() not in sealed
    for bad in (
        sealed[:-1] + bytes([sealed[-1] ^ 1]),
        b"",
        b"OAFMK1\0" + b"x" * 40,
        sealed[: len(lifecycle.MAGIC) + 3]
        + bytes([sealed[len(lifecycle.MAGIC) + 3] ^ 1])
        + sealed[len(lifecycle.MAGIC) + 4 :],  # the salt, bound as associated data
        b"x" * (lifecycle.MAX_SEALED_BYTES + 1),
    ):
        with pytest.raises(lifecycle.BackupInvalid):
            lifecycle.unseal_backup(bad, PASSPHRASE)
    with pytest.raises(lifecycle.BackupInvalid):
        lifecycle.unseal_backup(sealed, SecretStr("wrong"))


# --- restore, the destroy gate and the backup command (oaf-api#118, second round) ----------------


async def _failing(harness: RealVaultHarness, ctx: TenantContext, key_id: str) -> list[str]:
    """The parts of ADR 0016 point 3a the destroy gate reports as failing, by name."""
    with pytest.raises(ApiError) as caught:
        await harness.vault.destroy_retired_master_key(ctx, key_id)
    assert caught.value.code == "vault.destroy_condition_not_met"
    parts: list[str] = caught.value.details["failing"]
    return parts


async def _retire_the_first_key(harness: RealVaultHarness) -> tuple[str, str]:
    """``(old, new)``: a rotation's **activation** half, which retires the old key with every row
    still wrapped under it. The re-wrap half is ``harness.rewrap_rows_onto_active()``, kept
    separate so a test can see the gate refuse on ``zero_rows`` first. Both stand in for
    ``start_master_rotation`` (oaf-api#119)."""
    old = await harness.active_master_key()
    new = await harness.activate_new_master_key()
    assert new != old
    return old, new


async def test_restore_brings_back_a_lost_key_file_and_the_vault_opens_again(
    harness: RealVaultHarness,
) -> None:
    op = await harness.operator()
    key_id = await harness.active_master_key()
    sealed = await harness.vault.export_sealed_backup(op, key_id, PASSPHRASE)
    ctx = await harness.context(await harness.tenant_with_key(), "session", "admin")
    secret = await harness.real.create_secret(ctx, "k", api_key())

    assert await harness.remove_key_file_and_reboot() == key_id
    assert await _code(harness.real.create_secret(ctx, "k2", api_key())) == "vault.unavailable"
    health = await harness.vault.vault_health()
    assert (health.key_file_ok, health.missing_key_id) == (False, key_id)

    info = await harness.vault.restore_from_backup(sealed, PASSPHRASE)
    assert (info.key_id, info.state) == (key_id, "active")
    assert f"{key_id}.key" in await harness.key_volume_files()
    assert await harness.key_volume_mode(f"{key_id}.key") == 0o600
    # The key file is the whole of it: no row changed, and the vault opened without a restart.
    assert (await harness.vault.vault_health()).key_file_ok is True
    assert plain(await harness.real.for_module("M4").use_secret(ctx, secret.id, "key_test")) == {
        "api_key": PLANT
    }
    assert [e.action for e in harness.audit()].count("vault.master_key.restored") == 1


async def test_restore_never_replaces_a_key_file_and_never_invents_a_key(
    harness: RealVaultHarness,
) -> None:
    op = await harness.operator()
    key_id = await harness.active_master_key()
    sealed = await harness.vault.export_sealed_backup(op, key_id, PASSPHRASE)
    key_file = harness.key_dir / f"{key_id}.key"
    material = key_file.read_bytes()

    # The genuine backup over the key that is already there: a no-op, not a rewrite.
    assert (await harness.vault.restore_from_backup(sealed, PASSPHRASE)).key_id == key_id
    assert key_file.read_bytes() == material
    # The right key id over other key bytes: refused, and the file on the volume is untouched.
    crafted = await harness.craft_sealed_backup(key_id, PASSPHRASE)
    assert await _code(harness.vault.restore_from_backup(crafted, PASSPHRASE)) == (
        "vault.backup_invalid"
    )
    assert key_file.read_bytes() == material
    # A well-formed backup for a key this install has no row for: nothing is created.
    files = await harness.key_volume_files()
    unknown = await harness.craft_sealed_backup("mk-000000000000", PASSPHRASE)
    assert await _code(harness.vault.restore_from_backup(unknown, PASSPHRASE)) == (
        "vault.key_not_found"
    )
    assert await harness.key_volume_files() == files
    # The wrong passphrase over a genuine backup.
    assert await _code(harness.vault.restore_from_backup(sealed, SecretStr("wrong"))) == (
        "vault.backup_invalid"
    )
    assert await harness.key_volume_files() == files


async def test_restore_into_a_gap_refuses_bytes_that_only_carry_the_right_key_id(
    harness: RealVaultHarness,
) -> None:
    """Round-1 finding 1: with the key file gone, a backup naming the right key id over other
    bytes is ``vault.backup_invalid`` -- the key check recorded at creation does not match -- and
    nothing is written, so the genuine backup still restores afterwards."""
    op = await harness.operator()
    key_id = await harness.active_master_key()
    sealed = await harness.vault.export_sealed_backup(op, key_id, PASSPHRASE)
    assert await harness.remove_key_file_and_reboot() == key_id
    crafted = await harness.craft_sealed_backup(key_id, PASSPHRASE)
    assert await _code(harness.vault.restore_from_backup(crafted, PASSPHRASE)) == (
        "vault.backup_invalid"
    )
    assert f"{key_id}.key" not in await harness.key_volume_files()
    assert (await harness.vault.vault_health()).key_file_ok is False  # still locked
    assert "vault.master_key.restored" not in [e.action for e in harness.audit()]
    info = await harness.vault.restore_from_backup(sealed, PASSPHRASE)
    assert (info.key_id, info.state) == (key_id, "active")
    assert (await harness.vault.vault_health()).key_file_ok is True


async def test_a_retired_keys_file_is_restored_only_from_its_own_backup(
    harness: RealVaultHarness,
) -> None:
    """The same for a key created by a rotation: its check came with it (A112), so a retired key's
    lost file is refused from foreign bytes and restored from its own backup."""
    op = await harness.operator()
    await harness.tenant_with_key()
    _, new = await _retire_the_first_key(harness)
    sealed = await harness.vault.export_sealed_backup(op, new, PASSPHRASE)
    await harness.activate_new_master_key()  # ``new`` is now retired
    assert await _key_state(harness, new) == "retired"
    (harness.key_dir / f"{new}.key").unlink()
    crafted = await harness.craft_sealed_backup(new, PASSPHRASE)
    assert await _code(harness.vault.restore_from_backup(crafted, PASSPHRASE)) == (
        "vault.backup_invalid"
    )
    assert f"{new}.key" not in await harness.key_volume_files()
    assert (await harness.vault.restore_from_backup(sealed, PASSPHRASE)).state == "retired"
    assert f"{new}.key" in await harness.key_volume_files()


async def test_a_key_with_no_recorded_check_is_restored_only_over_its_own_file(
    harness: RealVaultHarness,
) -> None:
    """A key created before key checks existed: nothing can prove a backup holds it, so it is
    accepted over an identical file already there and never written into a gap."""
    op = await harness.operator()
    key_id = await harness.active_master_key()
    sealed = await harness.vault.export_sealed_backup(op, key_id, PASSPHRASE)
    async with harness.rooted() as conn:
        await conn.execute(text("UPDATE m03_vault.master_keys SET key_check = NULL"))
    assert (await harness.vault.restore_from_backup(sealed, PASSPHRASE)).key_id == key_id
    await harness.remove_key_file_and_reboot()
    assert await _code(harness.vault.restore_from_backup(sealed, PASSPHRASE)) == (
        "vault.backup_invalid"
    )
    assert f"{key_id}.key" not in await harness.key_volume_files()


@pytest.mark.parametrize("damage", ["empty", "truncated", "another-key"])
async def test_restore_names_a_damaged_key_file_on_the_volume_not_the_backup(
    harness: RealVaultHarness, damage: str
) -> None:
    """Round-1 finding 4: the genuine backup over a key file that is not that key. The file is the
    fault and is named; it is left as it is, and nothing about the backup is blamed."""
    op = await harness.operator()
    key_id = await harness.active_master_key()
    sealed = await harness.vault.export_sealed_backup(op, key_id, PASSPHRASE)
    key_file = harness.key_dir / f"{key_id}.key"
    content = {"empty": b"", "truncated": b"abc", "another-key": os.urandom(32)}[damage]
    key_file.write_bytes(content)
    with pytest.raises(KeyFileDamaged) as caught:
        await harness.vault.restore_from_backup(sealed, PASSPHRASE)
    assert caught.value.file == f"{key_id}.key"
    assert key_file.read_bytes() == content
    assert "vault.master_key.restored" not in [e.action for e in harness.audit()]


async def test_a_destruction_that_lands_during_a_restore_wins(
    harness: RealVaultHarness, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Round-1 finding 6: restore reads the key as retired, a destroy commits before the restore
    looks again, and the restore removes the file it wrote and answers ``vault.key_not_found``
    rather than leave a destroyed key's file restored."""
    op = await harness.operator()
    old = await harness.active_master_key()
    sealed = await harness.vault.export_sealed_backup(op, old, PASSPHRASE)
    await _retire_the_first_key(harness)
    (harness.key_dir / f"{old}.key").unlink()
    real = harness.lifecycle._restore_reads
    calls = 0

    async def destroyed_in_between(key_id: str) -> Any:
        nonlocal calls
        calls += 1
        if calls == 2:  # after the file is written, before the restore looks again
            assert f"{old}.key" in await harness.key_volume_files()
            async with harness.rooted() as conn:
                await conn.execute(
                    text(
                        "UPDATE m03_vault.master_keys SET state = 'destroyed', "
                        "destroyed_at = now() WHERE key_id = :k"
                    ),
                    {"k": key_id},
                )
        return await real(key_id)

    monkeypatch.setattr(harness.lifecycle, "_restore_reads", destroyed_in_between)
    assert await _code(harness.vault.restore_from_backup(sealed, PASSPHRASE)) == (
        "vault.key_not_found"
    )
    assert calls == 2
    assert f"{old}.key" not in await harness.key_volume_files()
    assert "vault.master_key.restored" not in [e.action for e in harness.audit()]


async def test_destroy_refused_until_every_part_of_the_gate_holds(
    harness: RealVaultHarness,
) -> None:
    """The halves of the suite's ``test_destroy_refused_until_full_condition`` that do not need
    ``start_master_rotation``: each part of ADR 0016 point 3a, named, as it comes to hold."""
    op = await harness.operator()
    await harness.tenant_with_key()
    old, new = await _retire_the_first_key(harness)

    # Nothing holds: rows are still on the old key, neither G nor R has elapsed, and the new key's
    # backup is unconfirmed.
    assert await _failing(harness, op, old) == [
        "grace_elapsed",
        "new_backup_confirmed",
        "retention_elapsed",
        "zero_rows",
    ]
    await harness.advance(timedelta(hours=7))  # past G (6 hours), nowhere near R (35 days)
    assert await _failing(harness, op, old) == [
        "new_backup_confirmed",
        "retention_elapsed",
        "zero_rows",
    ]
    sealed = await harness.vault.export_sealed_backup(op, new, PASSPHRASE)
    await harness.vault.confirm_backup(op, sealed, PASSPHRASE)
    assert await _failing(harness, op, old) == ["retention_elapsed", "zero_rows"]
    await harness.advance(timedelta(days=36))
    assert await _failing(harness, op, old) == ["zero_rows"]

    assert await harness.rewrap_rows_onto_active() == 2  # the tenant's key and installation key v1
    info = await harness.vault.destroy_retired_master_key(op, old)
    assert (info.key_id, info.state) == (old, "destroyed")
    assert [e.action for e in harness.audit()].count("vault.master_key.destroyed") == 1
    assert [e.type for e in harness.events()].count("vault.master_key.destroyed") == 1
    # Destroyed once: the same key again is simply not a key any more.
    assert await _code(harness.vault.destroy_retired_master_key(op, old)) == "vault.key_not_found"


async def test_the_active_key_and_an_unknown_id_are_never_destroyable(
    harness: RealVaultHarness,
) -> None:
    op = await harness.operator()
    active = await harness.active_master_key()
    await harness.advance(timedelta(days=3650))  # whatever has elapsed
    # The active key exists, so what is true of it is that the gate does not hold -- not that it
    # cannot be found. ``zero_rows`` is not claimed: nothing here counted rows.
    assert await _failing(harness, op, active) == [
        "grace_elapsed",
        "new_backup_confirmed",
        "retention_elapsed",
    ]
    assert f"{active}.key" in await harness.key_volume_files()
    for bad in ("mk-000000000000", *CRAFTED):
        assert await _code(harness.vault.destroy_retired_master_key(op, bad)) == (
            "vault.key_not_found"
        ), bad


async def test_destroy_refuses_anyone_but_the_operator_and_touches_nothing(
    harness: RealVaultHarness,
) -> None:
    op = await harness.operator()
    await harness.tenant_with_key()
    old, new = await _retire_the_first_key(harness)
    sealed = await harness.vault.export_sealed_backup(op, new, PASSPHRASE)
    await harness.vault.confirm_backup(op, sealed, PASSPHRASE)
    await harness.advance(timedelta(days=36))
    await harness.rewrap_rows_onto_active()
    files = await harness.key_volume_files()
    tenant = await harness.tenant_with_key()
    for kind, role in (("session", "owner"), ("api_key", None)):
        ctx = await harness.context(tenant, kind, role)  # type: ignore[arg-type]
        assert await _code(harness.vault.destroy_retired_master_key(ctx, old)) == (
            "auth.operator_required"
        ), kind
    assert await harness.key_volume_files() == files
    # The operator, with the same gate, destroys it: the refusals above were about the caller.
    assert (await harness.vault.destroy_retired_master_key(op, old)).state == "destroyed"


async def test_destroy_removes_the_key_file_and_its_sealed_backup_and_a_refused_one_removes_nothing(
    harness: RealVaultHarness,
) -> None:
    """The second half of the suite's ``test_sealed_backup_stored_at_confirmation_...``: the
    sealed file is removed when the key is destroyed, and a refused destroy removes nothing. The
    order -- files only after the commit -- is ``test_the_files_go_only_after_the_destruction_
    commits``; this one passes with the unlinks in either place."""
    op = await harness.operator()
    await harness.tenant_with_key()
    old = await harness.active_master_key()
    old_sealed = await harness.vault.export_sealed_backup(op, old, PASSPHRASE)
    await harness.vault.confirm_backup(op, old_sealed, PASSPHRASE)
    assert f"{old}.sealed" in await harness.key_volume_files()
    _, new = await _retire_the_first_key(harness)
    new_sealed = await harness.vault.export_sealed_backup(op, new, PASSPHRASE)
    await harness.vault.confirm_backup(op, new_sealed, PASSPHRASE)

    # Refused while rows are still on it: both of the old key's files are still there.
    assert "zero_rows" in await _failing(harness, op, old)
    assert {f"{old}.key", f"{old}.sealed"} <= set(await harness.key_volume_files())
    await harness.advance(timedelta(days=36))
    await harness.rewrap_rows_onto_active()
    await harness.vault.destroy_retired_master_key(op, old)
    assert await harness.key_volume_files() == sorted([f"{new}.key", f"{new}.sealed"])


async def _ready_to_destroy(harness: RealVaultHarness) -> tuple[str, str]:
    """``(old, new)``: the old key retired with every part of point 3a holding, both keys' sealed
    backups confirmed and stored."""
    op = await harness.operator()
    old = await harness.active_master_key()
    sealed = await harness.vault.export_sealed_backup(op, old, PASSPHRASE)
    await harness.vault.confirm_backup(op, sealed, PASSPHRASE)
    _, new = await _retire_the_first_key(harness)
    sealed = await harness.vault.export_sealed_backup(op, new, PASSPHRASE)
    await harness.vault.confirm_backup(op, sealed, PASSPHRASE)
    await harness.advance(timedelta(days=36))
    await harness.rewrap_rows_onto_active()
    return old, new


async def _key_state(harness: RealVaultHarness, key_id: str) -> str:
    async with harness.rooted() as conn:
        return str(
            (
                await conn.execute(
                    text("SELECT state FROM m03_vault.master_keys WHERE key_id = :k"), {"k": key_id}
                )
            ).scalar_one()
        )


async def test_the_files_go_only_after_the_destruction_commits(
    harness: RealVaultHarness, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Round-1 finding 8: A121 succeeds and the transaction then fails before it commits. The row
    is still retired, so both files must still be there -- which they would not be if the unlinks
    ran before the transaction or inside it."""
    op = await harness.operator()
    old, _ = await _ready_to_destroy(harness)
    real = harness.lifecycle._statuses
    calls = 0

    async def fail_inside_the_transaction(conn: Any, setup_token_hash: Any) -> list[Any]:
        nonlocal calls
        calls += 1
        if calls == 2:  # the first is the operator read; the second runs after A121, pre-commit
            raise RuntimeError("the transaction fails after A121")
        return await real(conn, setup_token_hash)

    monkeypatch.setattr(harness.lifecycle, "_statuses", fail_inside_the_transaction)
    with pytest.raises(RuntimeError):
        await harness.vault.destroy_retired_master_key(op, old)
    monkeypatch.undo()
    assert calls == 2  # the failure was injected where it was meant to be, after A121 ran
    assert await _key_state(harness, old) == "retired"
    assert {f"{old}.key", f"{old}.sealed"} <= set(await harness.key_volume_files())
    # Control: with nothing injected, the same call destroys it and removes both.
    assert (await harness.vault.destroy_retired_master_key(op, old)).state == "destroyed"
    assert not {f"{old}.key", f"{old}.sealed"} & set(await harness.key_volume_files())


async def test_a_removal_that_fails_after_the_commit_is_audited_and_finished_by_the_next_pass(
    harness: RealVaultHarness, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Round-1 finding 2: the destruction has committed when the key file cannot be removed. It is
    audited as destroyed **and** as pending, the call answers the destroyed key, and the next
    health pass removes the files and audits the completion."""
    op = await harness.operator()
    old, new = await _ready_to_destroy(harness)
    real_destroy = harness.master.destroy

    def eio(key_id: str) -> None:
        raise OSError(5, "Input/output error")

    monkeypatch.setattr(harness.master, "destroy", eio)
    info = await harness.vault.destroy_retired_master_key(op, old)
    assert (info.key_id, info.state) == (old, "destroyed")
    actions = [(e.action, e.target_id) for e in harness.audit()]
    assert ("vault.master_key.destroyed", old) in actions
    assert ("vault.master_key.destroy_pending", old) in actions
    assert f"{old}.key" in await harness.key_volume_files()  # pending: still on the volume
    logs = await harness.captured_logs()
    assert f"master key {old} is destroyed in the database but its removal failed" in logs
    # A retry by the operator is not the repair (the row is destroyed); the next pass is.
    assert await _code(harness.vault.destroy_retired_master_key(op, old)) == "vault.key_not_found"
    # Still failing: the pass reports it as still pending and audits no completion.
    assert await harness.lifecycle.complete_pending_destructions() == [old]
    assert "vault.master_key.destroy_completed" not in [e.action for e in harness.audit()]
    monkeypatch.setattr(harness.master, "destroy", real_destroy)
    await harness.vault.vault_health()
    assert await harness.key_volume_files() == sorted([f"{new}.key", f"{new}.sealed"])
    completed = [
        e.target_id for e in harness.audit() if e.action == "vault.master_key.destroy_completed"
    ]
    assert completed == [old]
    # Finished once: the next pass has nothing to do and audits nothing more.
    assert await harness.lifecycle.complete_pending_destructions() == []
    assert [e.action for e in harness.audit()].count("vault.master_key.destroy_completed") == 1


async def test_a_pending_destruction_is_finished_when_the_process_starts(
    harness: RealVaultHarness,
) -> None:
    """The start half of finding 2: the lifespan's hook finishes what an earlier process left."""
    op = await harness.operator()
    old, new = await _ready_to_destroy(harness)
    await harness.vault.destroy_retired_master_key(op, old)
    (harness.key_dir / f"{old}.key").write_bytes(os.urandom(32))  # as a crash would leave it
    (harness.key_dir / f"{old}.sealed").write_bytes(b"stale")
    await _complete_pending_destructions(harness.lifecycle)
    assert await harness.key_volume_files() == sorted([f"{new}.key", f"{new}.sealed"])
    assert [e.action for e in harness.audit()].count("vault.master_key.destroy_completed") == 1
    await _complete_pending_destructions(object())  # anything but MasterKeys: nothing to do


async def test_a_pending_key_is_not_found_by_the_destroy_gate(harness: RealVaultHarness) -> None:
    """Round-1 finding 7: a pending key never becomes destroyable by waiting, so it is answered as
    A121 answers it, ``vault.key_not_found``, not as parts of the gate that have yet to elapse."""
    op = await harness.operator()
    pending = "mk-" + "7" * 12
    async with harness.rooted() as conn:
        await conn.execute(
            text("INSERT INTO m03_vault.master_keys (key_id, state) VALUES (:k, 'pending')"),
            {"k": pending},
        )
    await harness.advance(timedelta(days=3650))
    assert await _code(harness.vault.destroy_retired_master_key(op, pending)) == (
        "vault.key_not_found"
    )
    assert await _key_state(harness, pending) == "pending"


async def test_a_destroy_sweeps_the_files_an_interrupted_one_left_behind(
    harness: RealVaultHarness,
) -> None:
    """The files go after the commit, so a crash in between leaves them. The next destruction
    removes the files of every key the database already calls destroyed."""
    op = await harness.operator()

    async def destroy_the_retired_one() -> str:
        old = await harness.active_master_key()
        new = await harness.activate_new_master_key()
        sealed = await harness.vault.export_sealed_backup(op, new, PASSPHRASE)
        await harness.vault.confirm_backup(op, sealed, PASSPHRASE)
        await harness.advance(timedelta(days=36))
        await harness.rewrap_rows_onto_active()
        assert (await harness.vault.destroy_retired_master_key(op, old)).state == "destroyed"
        return old

    first = await destroy_the_retired_one()
    assert not (harness.key_dir / f"{first}.key").exists()
    # As an interrupted call would have left it: the row says destroyed, the files are there.
    (harness.key_dir / f"{first}.key").write_bytes(os.urandom(32))
    (harness.key_dir / f"{first}.sealed").write_bytes(b"stale")
    second = await destroy_the_retired_one()
    for key_id in (first, second):
        assert f"{key_id}.key" not in await harness.key_volume_files(), key_id
        assert f"{key_id}.sealed" not in await harness.key_volume_files(), key_id


async def test_backup_command_never_includes_a_key_past_retention(
    harness: RealVaultHarness,
) -> None:
    """The suite's ``test_backup_command_never_includes_retired_key_past_retention`` without the
    rotation: within R both sealed backups, past R only the active key's."""
    op = await harness.operator()
    assert await harness.vault.sealed_backups_for_backup_command() == []  # nothing confirmed yet
    old = await harness.active_master_key()
    old_sealed = await harness.vault.export_sealed_backup(op, old, PASSPHRASE)
    await harness.vault.confirm_backup(op, old_sealed, PASSPHRASE)
    assert await harness.vault.sealed_backups_for_backup_command() == [old_sealed]
    _, new = await _retire_the_first_key(harness)
    new_sealed = await harness.vault.export_sealed_backup(op, new, PASSPHRASE)
    await harness.vault.confirm_backup(op, new_sealed, PASSPHRASE)

    within = await harness.vault.sealed_backups_for_backup_command()
    assert sorted(within) == sorted([old_sealed, new_sealed])
    health = await harness.vault.vault_health()
    assert health.retired_backups_to_destroy == []
    assert health.deletion_bound_days == 365 + 35
    await harness.advance(timedelta(days=health.deletion_bound_days))  # P + R: past R
    assert await harness.vault.sealed_backups_for_backup_command() == [new_sealed]
    assert (await harness.vault.vault_health()).retired_backups_to_destroy == [old]
    # And a destroyed key's file, if one survived the delete, is left out too: the state decides,
    # not what happens to be on the volume.
    await harness.rewrap_rows_onto_active()
    await harness.vault.destroy_retired_master_key(op, old)
    (harness.key_dir / f"{old}.sealed").write_bytes(old_sealed)
    assert await harness.vault.sealed_backups_for_backup_command() == [new_sealed]


# Ahead: past R (35 days), so a retired key within R would read as past it.
AHEAD = timedelta(days=400)
# Behind: past the whole P + R bound twice over, so the process clock lands before the key was
# retired at all -- which is what makes a process-clock comparison answer "within R" for a row the
# database says is past it. A smaller step does not: after an ``advance`` of P + R the row's stamps
# have moved back by as much as the clock moved forward, so the comparison survives a skew of the
# same size and this half proves nothing. Measured, not reasoned -- at 400 days it passed with the
# process-clock comparison put back.
BEHIND = timedelta(days=1200)


async def test_whether_a_retired_key_is_past_retention_is_the_databases_answer(
    harness: RealVaultHarness,
) -> None:
    """R is measured against ``now()``, not against this process's clock (oaf-api#223).

    ``harness.advance`` moves the injected clock **and** backdates every stamp on the row, which is
    what time passing looks like from the rows. This test moves the injected clock on its own
    afterwards, so the rows say one thing and the process says another -- which is the state two
    API replicas with drifting clocks are in, and the state in which the old Python comparison
    answered differently on each of them.

    Both directions, each on the rows that make it bite:

    * with the rows **within** R and the clock far **ahead**, a retired key read as past R, so
      ``sealed_backups_for_backup_command`` left it out of the backup set and ``vault_health``
      asked the operator to destroy a key A121 would have refused to destroy;
    * with the rows **past** R and the clock far **behind**, a key past R read as within it and was
      carried into the backup set -- the means to open a database backup from the era point 6
      crypto-shreds.

    Each half is the other's control: the same two reads answer differently once the rows move, so
    neither is passing because nothing is ever past R.
    """
    op = await harness.operator()
    old = await harness.active_master_key()
    old_sealed = await harness.vault.export_sealed_backup(op, old, PASSPHRASE)
    await harness.vault.confirm_backup(op, old_sealed, PASSPHRASE)
    _, new = await _retire_the_first_key(harness)
    new_sealed = await harness.vault.export_sealed_backup(op, new, PASSPHRASE)
    await harness.vault.confirm_backup(op, new_sealed, PASSPHRASE)
    bound = (await harness.vault.vault_health()).deletion_bound_days

    harness.now += AHEAD  # the injected clock only: no row moves
    assert (await harness.vault.vault_health()).retired_backups_to_destroy == [], (
        "the rows are within R, whatever this process's clock says"
    )
    assert sorted(await harness.vault.sealed_backups_for_backup_command()) == sorted(
        [old_sealed, new_sealed]
    ), "so both keys are still carried"

    harness.now -= AHEAD
    await harness.advance(timedelta(days=bound))  # P + R: the rows are past R now
    harness.now -= BEHIND
    assert (await harness.vault.vault_health()).retired_backups_to_destroy == [old], (
        "and past R the row says so, whatever this process's clock says"
    )
    assert await harness.vault.sealed_backups_for_backup_command() == [new_sealed], (
        "so the key past R is not carried"
    )


async def _confirmed_backup(harness: RealVaultHarness) -> tuple[str, bytes, Path]:
    op = await harness.operator()
    key_id = await harness.active_master_key()
    sealed = await harness.vault.export_sealed_backup(op, key_id, PASSPHRASE)
    await harness.vault.confirm_backup(op, sealed, PASSPHRASE)
    return key_id, sealed, harness.key_dir / f"{key_id}.sealed"


@pytest.mark.parametrize("spoil", ["missing", "symlink", "directory", "not-sealed", "oversized"])
async def test_backup_command_fails_naming_a_sealed_file_it_cannot_carry(
    harness: RealVaultHarness, tmp_path: Path, spoil: str
) -> None:
    """Round-1 finding 3: a confirmed key's sealed backup that cannot be read fails the whole
    command, naming the file; a smaller set is never handed back as if it were whole."""
    key_id, sealed, path = await _confirmed_backup(harness)
    assert await harness.vault.sealed_backups_for_backup_command() == [sealed]  # control
    path.unlink()
    if spoil == "symlink":
        elsewhere = tmp_path / "elsewhere.sealed"
        elsewhere.write_bytes(sealed)
        path.symlink_to(elsewhere)
    elif spoil == "directory":
        path.mkdir()
    elif spoil == "not-sealed":
        path.write_bytes(b"x" * 64)
    elif spoil == "oversized":
        path.write_bytes(lifecycle.MAGIC + b"x" * lifecycle.MAX_SEALED_BYTES)
    with pytest.raises(lifecycle.SealedBackupUnreadable) as caught:
        await harness.vault.sealed_backups_for_backup_command()
    assert caught.value.file == f"{key_id}.sealed"
    assert f"{key_id}.sealed" in str(caught.value)


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads a file whatever its mode bits say")
async def test_backup_command_fails_naming_a_sealed_file_it_has_no_permission_to_read(
    harness: RealVaultHarness,
) -> None:
    key_id, _, path = await _confirmed_backup(harness)
    path.chmod(0)
    try:
        with pytest.raises(lifecycle.SealedBackupUnreadable) as caught:
            await harness.vault.sealed_backups_for_backup_command()
    finally:
        path.chmod(0o600)
    assert caught.value.file == f"{key_id}.sealed"


async def test_backup_command_carries_nothing_for_a_key_never_confirmed(
    harness: RealVaultHarness,
) -> None:
    """The one case where no file is not a failure: no backup was ever confirmed, so none was ever
    stored. A stray file there is still checked, not trusted."""
    key_id = await harness.active_master_key()
    assert await harness.vault.sealed_backups_for_backup_command() == []
    (harness.key_dir / f"{key_id}.sealed").write_bytes(b"not a sealed backup")
    with pytest.raises(lifecycle.SealedBackupUnreadable):
        await harness.vault.sealed_backups_for_backup_command()


# --- the operator routes -------------------------------------------------------------------------


class _Operators:
    """M01's ``require_operator`` stand-in: admits the contexts it was told are operators."""

    def __init__(self) -> None:
        self.allowed: set[str] = set()
        self.calls: list[bool] = []

    async def require_operator(
        self, ctx: TenantContext, *, recent_second_factor: bool = True
    ) -> None:
        self.calls.append(recent_second_factor)
        if ctx.request_id not in self.allowed:
            raise ApiError("auth.operator_required", status=403)


@pytest.fixture
async def routes(
    harness: RealVaultHarness,
) -> AsyncIterator[tuple[httpx.AsyncClient, dict[str, TenantContext], _Operators]]:
    operators = _Operators()
    app = FastAPI()
    install_error_handler(app)
    app.include_router(
        operator_vault_router(harness.lifecycle, operators, harness.rotations), prefix="/v1"
    )
    contexts: dict[str, TenantContext] = {}

    async def context(request: Request) -> TenantContext:
        ctx = contexts.get(request.headers.get("authorization", "").removeprefix("Bearer "))
        if ctx is None:
            raise ApiError("auth.unauthenticated", status=401)
        return ctx

    app.dependency_overrides[current_context] = context
    transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="http://api.test") as client:
        yield client, contexts, operators


async def test_operator_routes_status_download_and_confirm(
    harness: RealVaultHarness,
    routes: tuple[httpx.AsyncClient, dict[str, TenantContext], _Operators],
) -> None:
    client, contexts, operators = routes
    op = await harness.operator()
    contexts["op"] = op
    operators.allowed.add(op.request_id)
    contexts["member"] = await harness.context(await harness.tenant_with_key(), "session", "owner")
    key_id = await harness.active_master_key()
    auth = {"Authorization": "Bearer op"}

    # Anyone but the operator: 403 before the vault is asked anything.
    for path, kw in (
        ("/v1/operator/vault", {"method": "GET"}),
        (
            f"/v1/operator/vault/master-keys/{key_id}/sealed-backup",
            {"method": "POST", "json": {"passphrase": "p"}},
        ),
        (
            "/v1/operator/vault/backup-confirmation",
            {
                "method": "POST",
                "files": {"sealed": ("b", b"x", "application/octet-stream")},
                "data": {"passphrase": "p"},
            },
        ),
    ):
        r = await client.request(url=path, headers={"Authorization": "Bearer member"}, **kw)
        assert r.status_code == 403, path
    assert all(operators.calls)  # every check asked for a recent second factor

    status = (await client.get("/v1/operator/vault", headers=auth)).json()
    assert status["health"]["backup_confirmed"] is False
    assert [k["key_id"] for k in status["master_keys"]] == [key_id]
    assert not any(
        isinstance(v, str) and len(v) > 40 for k in status["master_keys"] for v in k.values()
    )

    r = await client.post(
        f"/v1/operator/vault/master-keys/{key_id}/sealed-backup",
        headers=auth,
        json={"passphrase": PASSPHRASE.get_secret_value()},
    )
    assert r.status_code == 200 and r.headers["content-type"] == "application/octet-stream"
    sealed = r.content
    assert PASSPHRASE.get_secret_value().encode() not in sealed
    bad = await client.post(
        "/v1/operator/vault/backup-confirmation",
        headers=auth,
        files={"sealed": ("b.sealed", sealed, "application/octet-stream")},
        data={"passphrase": "wrong passphrase"},
    )
    assert (bad.status_code, bad.json()["error"]["code"]) == (400, "vault.backup_invalid")
    good = await client.post(
        "/v1/operator/vault/backup-confirmation",
        headers=auth,
        files={"sealed": ("b.sealed", sealed, "application/octet-stream")},
        data={"passphrase": PASSPHRASE.get_secret_value()},
    )
    assert good.status_code == 200
    assert (good.json()["key_id"], good.json()["state"]) == (key_id, "active")
    assert (await client.get("/v1/operator/vault", headers=auth)).json()["health"][
        "backup_confirmed"
    ] is True
    missing = await client.post(
        "/v1/operator/vault/master-keys/mk-000000000000/sealed-backup",
        headers=auth,
        json={"passphrase": "p"},
    )
    assert (missing.status_code, missing.json()["error"]["code"]) == (404, "vault.key_not_found")


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads a file whatever its mode bits say")
async def test_the_operator_route_names_the_key_file_it_could_not_read(
    harness: RealVaultHarness,
    routes: tuple[httpx.AsyncClient, dict[str, TenantContext], _Operators],
) -> None:
    """oaf-api#237: the operator sets the key file to ``0000`` and asks for its sealed backup.

    The refusal stays 404 ``vault.key_not_found`` -- the code is the contract's, and the catch site
    still suppresses the store's exception with ``from None`` -- but the body they are shown now
    names the file, which is the only part of this an operator can fix. Asserted on the response,
    not on the exception raised inside the vault, because the exception had no reader at all.
    """
    client, contexts, operators = routes
    op = await harness.operator()
    contexts["op"] = op
    operators.allowed.add(op.request_id)
    key_id = await harness.active_master_key()
    path = harness.key_dir / f"{key_id}.key"
    auth = {"Authorization": "Bearer op"}
    path.chmod(0)
    try:
        r = await client.post(
            f"/v1/operator/vault/master-keys/{key_id}/sealed-backup",
            headers=auth,
            json={"passphrase": PASSPHRASE.get_secret_value()},
        )
    finally:
        path.chmod(0o600)
    assert r.status_code == 404
    body = r.json()["error"]
    assert body["code"] == "vault.key_not_found"
    assert body["details"] == {"key_file": f"{key_id}.key"}
    assert PASSPHRASE.get_secret_value() not in r.text

    # Control: a key id with no row names no file. Nothing was read, so there is nothing to name,
    # and the body is the one it has always been.
    missing = await client.post(
        "/v1/operator/vault/master-keys/mk-000000000000/sealed-backup",
        headers=auth,
        json={"passphrase": "p"},
    )
    assert missing.status_code == 404
    assert missing.json()["error"]["details"] == {}


async def test_the_destruction_route_refuses_a_non_operator_and_names_the_failing_parts(
    harness: RealVaultHarness,
    routes: tuple[httpx.AsyncClient, dict[str, TenantContext], _Operators],
) -> None:
    client, contexts, operators = routes
    op = await harness.operator()
    contexts["op"] = op
    operators.allowed.add(op.request_id)
    contexts["member"] = await harness.context(await harness.tenant_with_key(), "session", "owner")
    auth = {"Authorization": "Bearer op"}
    old, new = await _retire_the_first_key(harness)
    path = f"/v1/operator/vault/master-keys/{old}/destruction"

    r = await client.post(path, headers={"Authorization": "Bearer member"})
    assert r.status_code == 403 and all(operators.calls)
    refused = await client.post(path, headers=auth)
    assert (refused.status_code, refused.json()["error"]["code"]) == (
        409,
        "vault.destroy_condition_not_met",
    )
    assert refused.json()["error"]["details"]["failing"] == [
        "grace_elapsed",
        "new_backup_confirmed",
        "retention_elapsed",
        "zero_rows",
    ]
    sealed = await client.post(
        f"/v1/operator/vault/master-keys/{new}/sealed-backup",
        headers=auth,
        json={"passphrase": PASSPHRASE.get_secret_value()},
    )
    await client.post(
        "/v1/operator/vault/backup-confirmation",
        headers=auth,
        files={"sealed": ("b.sealed", sealed.content, "application/octet-stream")},
        data={"passphrase": PASSPHRASE.get_secret_value()},
    )
    await harness.advance(timedelta(days=36))
    await harness.rewrap_rows_onto_active()
    done = await client.post(path, headers=auth)
    assert done.status_code == 200
    assert (done.json()["key_id"], done.json()["state"]) == (old, "destroyed")
    gone = await client.post(path, headers=auth)
    assert (gone.status_code, gone.json()["error"]["code"]) == (404, "vault.key_not_found")


async def test_the_rotation_routes_are_operator_only_and_report_progress(
    harness: RealVaultHarness,
    routes: tuple[httpx.AsyncClient, dict[str, TenantContext], _Operators],
) -> None:
    """``startMasterKeyRotation``, ``getMasterKeyRotation`` and ``rotateInstallationKey``
    (oaf-api#119): 403 before the vault is asked, then a real rotation each. Progress is counts and
    a time, never a key id."""
    client, contexts, operators = routes
    op = await harness.operator()
    contexts["op"] = op
    operators.allowed.add(op.request_id)
    tenant = await harness.tenant_with_key()
    contexts["member"] = await harness.context(tenant, "session", "owner")
    auth = {"Authorization": "Bearer op"}
    first = await harness.active_master_key()
    start, current = (
        "/v1/operator/vault/master-key-rotations",
        ("/v1/operator/vault/master-key-rotations/current"),
    )
    install = "/v1/operator/vault/installation-key-rotations"

    for method, path in (("POST", start), ("GET", current), ("POST", install)):
        r = await client.request(method, path, headers={"Authorization": "Bearer member"})
        assert r.status_code == 403, path
    assert await harness.active_master_key() == first  # nothing was rotated by the refusals
    # Each route asked the gate itself. A route that skipped it would still answer 403 here --
    # the definers check the operator again -- so the status alone cannot show the gate is there.
    assert operators.calls == [True, True, True]

    assert (await client.get(current, headers=auth)).json() is None
    started = await client.post(start, headers=auth)
    assert started.status_code == 200, started.text
    body = started.json()
    assert set(body) == {"kind", "rows_left", "damaged_rows", "started_at"}
    assert body["kind"] == "master" and body["rows_left"] >= 1  # answered at activation
    assert await harness.active_master_key() != first
    # The pass runs on in the background; once it has finished there is nothing in progress.
    await asyncio.gather(*harness.rotations._background)
    assert (await client.get(current, headers=auth)).json() is None
    assert set((await harness.tenant_key_master_ids()).values()) == {
        await harness.active_master_key()
    }

    rotated = await client.post(install, headers=auth)
    assert rotated.status_code == 200, rotated.text
    assert {k: rotated.json()[k] for k in ("kind", "rows_left", "damaged_rows")} == {
        "kind": "installation",
        "rows_left": 0,
        "damaged_rows": 0,
    }
    assert set(await harness.installation_key_master_ids()) == {1, 2}
