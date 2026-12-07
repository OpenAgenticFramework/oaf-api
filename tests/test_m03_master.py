# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The master-key stores and the cipher helpers, without a database."""

import os
import stat
from pathlib import Path

import pytest
from oaf_kernel.contracts.m03_vault import SecretValue
from pydantic import SecretStr

from oaf_api.m03_vault import crypto
from oaf_api.m03_vault import master as master_module
from oaf_api.m03_vault.master import (
    KeyFileDamaged,
    KmsMasterKey,
    LocalFileMasterKey,
    entry_exists,
)
from oaf_api.m03_vault.vault import LOCK_ACTIVE_KEY_SQL


def test_key_file_and_directory_modes(tmp_path: Path) -> None:
    store = LocalFileMasterKey(tmp_path / "keys")
    key_id = store.create_key()
    assert stat.S_IMODE((tmp_path / "keys").stat().st_mode) == 0o700
    assert stat.S_IMODE((tmp_path / "keys" / f"{key_id}.key").stat().st_mode) == 0o600
    assert store.has_key(key_id)


def test_has_key_never_creates_a_key(tmp_path: Path) -> None:
    store = LocalFileMasterKey(tmp_path / "keys")
    assert not store.has_key("mk-0123456789ab")
    assert not (tmp_path / "keys").exists()


@pytest.mark.parametrize("bad", ["../../etc/passwd", "mk-../../x", "mk-ABCDEF012345", "mk-", "x"])
def test_key_id_checked_before_any_path_use(tmp_path: Path, bad: str) -> None:
    store = LocalFileMasterKey(tmp_path / "keys")
    with pytest.raises(crypto.Unopenable):
        store.unwrap(bad, b"\0" * 40, b"aad")
    assert not store.has_key(bad)
    store.destroy("mk-0123456789ab")  # absent: nothing happens
    with pytest.raises(crypto.Unopenable):
        store.destroy(bad)


def test_wrap_binds_associated_data_and_key(tmp_path: Path) -> None:
    store = LocalFileMasterKey(tmp_path / "keys")
    a, b = store.create_key(), store.create_key()
    dek = crypto.new_data_key()
    blob = store.wrap(a, dek, crypto.tenant_key_aad("t1", 1))
    assert store.unwrap(a, blob, crypto.tenant_key_aad("t1", 1)) == dek
    for key_id, aad in (
        (a, crypto.tenant_key_aad("t2", 1)),
        (a, crypto.tenant_key_aad("t1", 2)),
        (b, crypto.tenant_key_aad("t1", 1)),
    ):
        with pytest.raises(crypto.Unopenable):
            store.unwrap(key_id, blob, aad)
    os.unlink(tmp_path / "keys" / f"{a}.key")
    with pytest.raises(crypto.Unopenable):
        store.unwrap(a, blob, crypto.tenant_key_aad("t1", 1))


class _StandInKms:
    """A stand-in KMS: blob = key id + AES-GCM under a per-key secret held only here."""

    def __init__(self) -> None:
        self.keys: dict[str, bytes] = {}

    def create_key(self) -> str:
        key_id = f"mk-{os.urandom(6).hex()}"
        self.keys[key_id] = crypto.new_data_key()
        return key_id

    def key_usable(self, key_id: str) -> bool:
        return key_id in self.keys

    def encrypt(self, key_id: str, plaintext: bytes, context: bytes) -> bytes:
        nonce, ct = crypto.seal(self.keys[key_id], plaintext, context)
        return key_id.encode() + b"|" + nonce + ct

    def blob_key_id(self, blob: bytes) -> str | None:
        head, sep, _ = blob.partition(b"|")
        return head.decode() if sep else None

    def decrypt(self, blob: bytes, context: bytes) -> bytes:
        key_id, _, rest = blob.partition(b"|")
        return crypto.open_sealed(self.keys[key_id.decode()], rest[:12], rest[12:], context)

    def schedule_deletion(self, key_id: str) -> None:
        self.keys.pop(key_id, None)


def test_kms_blob_naming_another_key_is_damaged_and_never_unwrapped() -> None:
    kms = _StandInKms()
    store = KmsMasterKey(kms)
    a, b = store.create_key(), store.create_key()
    blob = store.wrap(b, crypto.new_data_key(), b"ctx")
    assert len(store.unwrap(b, blob, b"ctx")) == 32  # control
    calls: list[bytes] = []
    real = kms.decrypt
    kms.decrypt = lambda blob, context: calls.append(blob) or real(blob, context)  # type: ignore[method-assign]
    with pytest.raises(crypto.Unopenable):
        store.unwrap(a, blob, b"ctx")  # the row says a; the blob was made with b
    assert calls == []


def test_kms_store_holds_a_key_until_its_deletion_is_scheduled() -> None:
    """What a pending destruction asks of a KMS store (oaf-api#118 round 1): it still holds a key
    it has not scheduled for deletion, and no longer holds one it has."""
    store = KmsMasterKey(_StandInKms())
    key_id = store.create_key()
    assert store.holds(key_id)
    store.destroy(key_id)
    assert not store.holds(key_id)


def test_a_local_store_holds_whatever_is_left_under_a_key_id(tmp_path: Path) -> None:
    """What a pending destruction must still remove: a damaged file and a dangling symlink count;
    only no entry at all does not."""
    store = LocalFileMasterKey(tmp_path / "keys")
    key_id = store.create_key()
    path = tmp_path / "keys" / f"{key_id}.key"
    assert store.holds(key_id)
    path.write_bytes(b"")
    assert store.holds(key_id) and not store.has_key(key_id)
    path.unlink()
    assert not store.holds(key_id)
    path.symlink_to(tmp_path / "nowhere")
    assert store.holds(key_id)


@pytest.mark.skipif(os.geteuid() == 0, reason="root searches a directory whatever its mode says")
def test_an_entry_that_cannot_be_looked_at_is_not_reported_absent(tmp_path: Path) -> None:
    """``os.path.lexists`` answers ``False`` when the directory cannot be searched, which would let
    a pending destruction read as finished; ``entry_exists`` answers that it cannot rule it out."""
    directory = tmp_path / "keys"
    directory.mkdir()
    (directory / "mk-0123456789ab.key").write_bytes(b"k")
    directory.chmod(0)
    try:
        assert entry_exists(directory / "mk-0123456789ab.key")
        assert entry_exists(directory / "anything")
    finally:
        directory.chmod(0o700)
    assert not entry_exists(directory / "anything")  # control: searchable, and truly absent


def _restore_setup(tmp_path: Path) -> tuple[LocalFileMasterKey, str, bytes, Path]:
    store = LocalFileMasterKey(tmp_path / "keys")
    key_id = store.create_key()
    key = store.key_material(key_id)
    return store, key_id, key, tmp_path / "keys" / f"{key_id}.key"


@pytest.mark.parametrize(
    "damage",
    [b"", b"short", b"x" * 33],
    ids=["empty", "truncated", "too-long"],
)
def test_restore_over_a_damaged_key_file_names_that_file_and_leaves_it(
    tmp_path: Path, damage: bytes
) -> None:
    """Round-1 finding 4: a key file that is there and is not a key is the fault, not the genuine
    backup being restored over it. It is named as damaged, and it is not replaced."""
    store, key_id, key, path = _restore_setup(tmp_path)
    path.write_bytes(damage)
    with pytest.raises(KeyFileDamaged) as caught:
        store.restore_key(key_id, key)
    assert caught.value.file == f"{key_id}.key"
    assert f"{key_id}.key" in str(caught.value) and "damaged" in str(caught.value)
    assert key.hex() not in str(caught.value)
    assert path.read_bytes() == damage
    assert sorted(p.name for p in path.parent.iterdir()) == [f"{key_id}.key"]


def test_restore_over_a_whole_key_file_of_another_key_is_still_unopenable(tmp_path: Path) -> None:
    """The other half of finding 4's split: a readable key of the right length that is simply a
    different key is not *damaged* as far as the store can tell, and stays ``Unopenable``."""
    store, key_id, key, path = _restore_setup(tmp_path)
    other = os.urandom(32)
    with pytest.raises(crypto.Unopenable):
        store.restore_key(key_id, other)
    assert path.read_bytes() == key


@pytest.mark.parametrize("fail_at", ["write", "fsync"])
def test_restore_leaves_no_plaintext_temp_file_when_writing_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fail_at: str
) -> None:
    """Round-1 finding 5: the temporary file holds the key in the clear, so a failed write or
    fsync must not leave it on the volume."""
    store, key_id, key, path = _restore_setup(tmp_path)
    path.unlink()

    def fail(*_: object) -> int:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(master_module.os, fail_at, fail)
    with pytest.raises(OSError):
        store.restore_key(key_id, key)
    monkeypatch.undo()
    assert list(path.parent.iterdir()) == []


def test_restore_finishes_a_short_write_instead_of_linking_a_short_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``os.write`` may write fewer bytes than it was given; the restored file is still whole."""
    store, key_id, key, path = _restore_setup(tmp_path)
    path.unlink()
    real_write = os.write
    calls: list[int] = []

    def one_byte(fd: int, data: bytes | memoryview) -> int:
        calls.append(len(data))
        return real_write(fd, bytes(data[:1]))

    monkeypatch.setattr(master_module.os, "write", one_byte)
    store.restore_key(key_id, key)
    monkeypatch.undo()
    assert len(calls) == 32  # the instrument saw the short writes it caused
    assert path.read_bytes() == key
    assert sorted(p.name for p in path.parent.iterdir()) == [f"{key_id}.key"]


def test_restore_refuses_a_write_that_makes_no_progress(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store, key_id, key, path = _restore_setup(tmp_path)
    path.unlink()
    monkeypatch.setattr(master_module.os, "write", lambda fd, data: 0)
    with pytest.raises(OSError):
        store.restore_key(key_id, key)
    monkeypatch.undo()
    assert list(path.parent.iterdir()) == []


def test_a_key_whose_creation_fails_is_not_left_on_the_volume(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The same shape in ``create_key``: a key nobody was told about, possibly short."""
    store = LocalFileMasterKey(tmp_path / "keys")

    def fail(*_: object) -> int:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(master_module.os, "fsync", fail)
    with pytest.raises(OSError):
        store.create_key()
    monkeypatch.undo()
    assert list((tmp_path / "keys").iterdir()) == []


def test_values_trimmed_and_kinds_checked() -> None:
    value = SecretValue(kind="api_key", fields={"api_key": SecretStr("  sk-x\n\n")})
    assert crypto.normalise(value) == {"api_key": "sk-x"}
    for bad in (
        SecretValue(kind="api_key", fields={"token": SecretStr("x")}),
        SecretValue(kind="api_key", fields={"api_key": SecretStr(" \n")}),
        SecretValue(kind="username_password", fields={"username": SecretStr("a")}),
        SecretValue(kind="key_value", fields={}),
    ):
        with pytest.raises(crypto.InvalidValue):
            crypto.normalise(bad)


def test_measurement_uses_the_vaults_own_lock_statement() -> None:
    script = Path(__file__).parents[1] / "measurements" / "vault_locking.py"
    assert f'LOCK_ACTIVE_KEY_SQL = "{LOCK_ACTIVE_KEY_SQL}"' in script.read_text()
