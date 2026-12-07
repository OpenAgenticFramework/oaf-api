# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""An unusable master-key file is named in the refusal the caller is shown, without a database.

``Unopenable`` carries the file name, and every catch site suppresses its cause with
``raise ... from None`` -- deliberately, so a vault internal never reaches a caller. So the one
detail an operator can act on, *which file could not be used*, travels on the **emitted** error
instead. These tests assert it arrives in the response body, not only on the exception raised
inside the vault, and that a ciphertext that merely does not open still names no file.
"""

import os
import uuid
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi import FastAPI
from oaf_kernel.errors import ApiError, install_error_handler

from oaf_api.m03_vault import crypto
from oaf_api.m03_vault.errors import key_file_detail, vault_error
from oaf_api.m03_vault.key_worker import SignupKeys
from oaf_api.m03_vault.master import KmsMasterKey, LocalFileMasterKey
from oaf_api.m03_vault.vault import _where_the_key_should_be, locked_key_file_detail

KEY_ID = "mk-0123456789ab"


async def shown(error: ApiError) -> dict[str, Any]:
    """The ``error`` object the API actually sends, through the kernel's own handler: the message
    the operator reads, after redaction, and not the exception raised behind it."""
    app = FastAPI()
    install_error_handler(app)

    @app.get("/boom")
    async def boom() -> None:
        raise error

    transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="http://api.test") as client:
        reply = await client.get("/boom")
    body: dict[str, Any] = reply.json()["error"]
    return body


# --- the writer: the key store names the file ----------------------------------------------------


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads a file whatever its mode bits say")
def test_a_key_file_that_cannot_be_read_names_itself(tmp_path: Path) -> None:
    """The measured state: an operator sets the key file to ``0000`` (oaf-api#237)."""
    store = LocalFileMasterKey(tmp_path / "keys")
    key_id = store.create_key()
    path = tmp_path / "keys" / f"{key_id}.key"
    path.chmod(0)
    try:
        for call in (
            lambda: store.key_material(key_id),
            lambda: store.wrap(key_id, crypto.new_data_key(), b"aad"),
            lambda: store.unwrap(key_id, b"\0" * 40, b"aad"),
        ):
            with pytest.raises(crypto.Unopenable) as caught:
                call()
            assert caught.value.key_file == f"{key_id}.key"
            assert key_file_detail(caught.value) == {"key_file": f"{key_id}.key"}
    finally:
        path.chmod(0o600)
    assert store.has_key(key_id)  # control: readable again, and nothing else was wrong with it


def test_a_key_file_that_is_absent_or_not_a_key_names_itself(tmp_path: Path) -> None:
    store = LocalFileMasterKey(tmp_path / "keys")
    key_id = store.create_key()
    path = tmp_path / "keys" / f"{key_id}.key"
    for damage in (lambda: path.write_bytes(b"short"), path.unlink):
        damage()
        with pytest.raises(crypto.Unopenable) as caught:
            store.key_material(key_id)
        assert caught.value.key_file == f"{key_id}.key"
    path.mkdir()
    with pytest.raises(crypto.Unopenable) as caught:
        store.key_material(key_id)
    assert caught.value.key_file == f"{key_id}.key"


def test_a_ciphertext_that_does_not_open_names_no_file(tmp_path: Path) -> None:
    """The negative control, and the reason a path on the exception alone would not do: most of
    what raises ``Unopenable`` is a row that will not open, where there is no file to name."""
    store = LocalFileMasterKey(tmp_path / "keys")
    key_id = store.create_key()
    blob = store.wrap(key_id, crypto.new_data_key(), crypto.tenant_key_aad("t1", 1))
    for call in (
        lambda: store.unwrap(key_id, blob, crypto.tenant_key_aad("t2", 1)),
        lambda: crypto.open_sealed(crypto.new_data_key(), crypto.new_nonce(), blob, b"aad"),
        lambda: store.key_material("not-a-key-id"),
    ):
        with pytest.raises(crypto.Unopenable) as caught:
            call()
        assert caught.value.key_file is None
        assert key_file_detail(caught.value) == {}


def test_a_kms_key_is_not_a_file_and_names_none() -> None:
    store = KmsMasterKey(object())  # type: ignore[arg-type]  -- no client call is reached
    assert store.key_file(KEY_ID) is None
    with pytest.raises(crypto.Unopenable) as caught:
        store.key_material(KEY_ID)
    assert key_file_detail(caught.value) == {}


# --- the readers: the file reaches the message the caller is shown --------------------------------


async def test_the_locked_vaults_refusal_names_the_key_file(tmp_path: Path) -> None:
    """``vault.unavailable`` from the fail-closed boot check is what the operator in oaf-api#237
    was shown, with nothing in it. The boot check knows only that the key did not load, so the
    file it needed is named from the active key id."""
    store = LocalFileMasterKey(tmp_path / "keys")
    detail = locked_key_file_detail(store, KEY_ID)
    assert detail == {"key_file": f"{KEY_ID}.key"}
    body = await shown(vault_error("vault.unavailable", **detail))
    assert body["code"] == "vault.unavailable"
    assert body["details"] == {"key_file": f"{KEY_ID}.key"}  # survives redaction
    # Nothing to name: no active key at all, and a KMS key, which is not a file.
    assert locked_key_file_detail(store, None) == {}
    assert locked_key_file_detail(KmsMasterKey(object()), KEY_ID) == {}  # type: ignore[arg-type]


async def test_the_key_workers_refusal_names_the_key_file(tmp_path: Path) -> None:
    """The real catch site in ``key_worker``: its ``from None`` stays, and the file travels on the
    ``vault.unavailable`` it emits."""
    worker = SignupKeys(
        service=None,  # type: ignore[arg-type]  -- _wrap_new reaches only the key store
        master=LocalFileMasterKey(tmp_path / "keys"),
        audit=None,  # type: ignore[arg-type]
    )
    with pytest.raises(ApiError) as caught:
        worker._wrap_new(uuid.uuid4(), KEY_ID)
    assert caught.value.code == "vault.unavailable"
    body = await shown(caught.value)
    assert body["details"]["key_file"] == f"{KEY_ID}.key"
    assert caught.value.__cause__ is None  # the vault internal is still suppressed


def test_a_key_id_that_is_not_a_key_id_is_not_reported_as_a_kms(tmp_path: Path) -> None:
    """``key_file`` answers ``None`` for two unrelated reasons, and the locked-boot log must not
    read them as one. Reporting "the KMS" for a damaged key id sends an operator who runs the local
    backend to a service they do not use -- the misdirection oaf-api#237 exists to remove.
    """
    local = LocalFileMasterKey(tmp_path / "keys")
    # The real file, named: the ordinary case.
    assert _where_the_key_should_be(local, KEY_ID) == f"{KEY_ID}.key"
    # No file because the id is not a key id -- must NOT say the KMS.
    for damaged in ("not-a-key-id", "", "mk-../../etc/passwd"):
        where = _where_the_key_should_be(local, damaged)
        assert "KMS" not in where, f"{damaged!r} was reported as a KMS key"
        assert where == "nowhere: the stored active key id is not a key id"
    # No file because it really is a KMS key: the positive control, so the assertion above
    # discriminates rather than always passing.
    kms = KmsMasterKey(object())  # type: ignore[arg-type]  -- no client call is reached
    assert _where_the_key_should_be(kms, KEY_ID) == "the KMS"
