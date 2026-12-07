# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M18's segment format and the local-disk adapter's wall, without a database (oaf-api#29).

The suite proves both through the real module; these pin the edges it does not reach: the empty
file, a file ending exactly on a segment boundary, a flipped bit, the sealed size, and each of the
adapter's refusals next to the same call admitted.
"""

import os
from collections.abc import AsyncIterator
from pathlib import Path

import pytest
from oaf_kernel.contracts.m18_files import SEGMENT_BYTES
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import new_id

from oaf_api.m18_files import crypto
from oaf_api.m18_files.store_local import LocalDiskStore

KEY = bytes(range(32))
TENANT = new_id("ten")
OTHER = new_id("ten")
FILE = new_id("fil")


async def _one(data: bytes) -> AsyncIterator[bytes]:
    yield data


async def _seal(data: bytes, tenant: str = TENANT, file: str = FILE) -> bytes:
    return b"".join([c async for c in crypto.seal_stream(KEY, tenant, file, _one(data))])


async def _open(sealed: bytes, tenant: str = TENANT, file: str = FILE) -> bytes:
    return b"".join([c async for c in crypto.open_stream(KEY, tenant, file, _one(sealed))])


@pytest.mark.parametrize("size", [0, 1, SEGMENT_BYTES - 1, SEGMENT_BYTES, 2 * SEGMENT_BYTES + 5])
async def test_round_trip_and_sealed_size(size: int) -> None:
    data = os.urandom(size)
    sealed = await _seal(data)
    assert len(sealed) == crypto.sealed_size(size)
    assert await _open(sealed) == data


async def test_boundary_file_ends_on_a_full_final_segment() -> None:
    sealed = await _seal(b"x" * (2 * SEGMENT_BYTES))
    assert len(sealed) == 2 * (SEGMENT_BYTES + crypto.TAG_BYTES)  # no empty third segment
    with pytest.raises(crypto.IntegrityFailed):
        await _open(sealed[: SEGMENT_BYTES + crypto.TAG_BYTES])  # truncated to the first


async def test_flipped_bit_other_file_and_other_tenant_fail() -> None:
    sealed = bytearray(await _seal(b"planted bytes"))
    assert await _open(bytes(sealed)) == b"planted bytes"
    with pytest.raises(crypto.IntegrityFailed):
        await _open(bytes(sealed), file=new_id("fil"))
    with pytest.raises(crypto.IntegrityFailed):
        await _open(bytes(sealed), tenant=OTHER)
    sealed[3] ^= 1
    with pytest.raises(crypto.IntegrityFailed):
        await _open(bytes(sealed))
    with pytest.raises(crypto.IntegrityFailed):
        await _open(b"")


async def _code(step: object) -> str | None:
    try:
        await step  # type: ignore[misc]
    except ApiError as exc:
        return exc.code
    return None


async def test_local_disk_wall(tmp_path: Path) -> None:
    root = tmp_path / "objects"
    root.mkdir()
    store = LocalDiskStore(root)
    key = f"tenants/{TENANT}/{FILE}"
    # Admitted: both sources agree and the key is the tenant's own.
    await store.bound(TENANT).put(TENANT, key, _one(b"sealed"))
    assert b"".join([c async for c in store.bound(TENANT).get(TENANT, key, None)]) == b"sealed"
    assert (await store.bound(TENANT).head(TENANT, key)).size == 6
    refused = {
        "unbound": store.bound(None).put(TENANT, key, _one(b"x")),
        "disagree": store.bound(OTHER).put(TENANT, key, _one(b"x")),
        "other prefix": store.bound(TENANT).put(TENANT, f"tenants/{OTHER}/{FILE}", _one(b"x")),
        "dotdot": store.bound(TENANT).put(TENANT, f"tenants/{TENANT}/../{OTHER}/f", _one(b"x")),
        "encoded": store.bound(TENANT).put(TENANT, f"tenants/{TENANT}/%2e%2e/f", _one(b"x")),
        "installation": store.bound(TENANT).put(TENANT, "installation/x/y", _one(b"x")),
    }
    for name, step in refused.items():
        assert await _code(step) == "file.storage_refused", name
    # A symbolic link anywhere on the path, to a directory or a file, is refused.
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (root / "tenants" / TENANT / "linked").symlink_to(elsewhere)
    assert (
        await _code(store.bound(TENANT).put(TENANT, f"tenants/{TENANT}/linked/f", _one(b"x")))
        == "file.storage_refused"
    )
    assert not list(elsewhere.iterdir())
    # A missing root is storage that is not there, never a refusal of the caller.
    gone = LocalDiskStore(tmp_path / "missing")
    assert await _code(gone.bound(TENANT).put(TENANT, key, _one(b"x"))) == (
        "file.storage_unavailable"
    )
