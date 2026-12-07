# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Segment encryption for stored objects (ADR 0006 rule 2; contract M18 section 2, rule 2).

A file is sealed under its own data key from ``M03.create_file_key`` in ``SEGMENT_BYTES`` segments
of AES-256-GCM. The nonce is the segment number (``segment_nonce``) and the associated data binds
tenant, file, segment number and whether the segment ends the stream (``segment_aad``). Both come
from the kernel, so this module, the fake and every adapter agree on the format byte for byte.

What that buys, and what each test plants against it:

* a segment **moved** to another offset is opened under another nonce and fails;
* segments **reordered** fail the same way;
* a stream **truncated** at a segment boundary ends on a segment sealed as "more", which opened as
  "final" fails -- without the flag the shorter file would decrypt;
* **another tenant's or another file's** object fails, because both ids are in the associated data.

**One object key per write.** The data key from M3 is per file, and the nonce is the segment
number, so two writes of one file under that key would reuse every nonce -- AES-GCM's one fatal
misuse. Each write therefore draws a random 128-bit salt, recorded on the file's row, and seals
under ``object_key(data_key, salt, tenant, file)`` (HKDF-SHA256). A retried upload, or any second
write of a file, is under a different key even though the file and its data key are the same.

The sealed object is the concatenation of the sealed segments and nothing else: no header, no
length prefix. Every sealed segment is ``SEGMENT_BYTES + TAG_BYTES`` long except the last, which is
shorter or equal. A plaintext whose length is a multiple of the segment size ends on a full
segment marked final (the stream looks one chunk ahead), so three segments of data seal to three
equal pieces. An empty file is one final segment holding nothing.

Nothing here logs, and no key leaves the call that was handed it.
"""

import os
from collections.abc import AsyncIterator

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from oaf_kernel.contracts.m18_files import SEGMENT_BYTES, segment_aad, segment_nonce

__all__ = [
    "SALT_BYTES",
    "TAG_BYTES",
    "IntegrityFailed",
    "new_salt",
    "object_key",
    "open_stream",
    "seal_stream",
    "sealed_size",
]

TAG_BYTES = 16
SALT_BYTES = 16
_INFO = b"oaf/m18/object/v1"
SEALED_SEGMENT = SEGMENT_BYTES + TAG_BYTES


class IntegrityFailed(Exception):
    """A segment did not open: moved, reordered, truncated, altered or another file's."""


def new_salt() -> bytes:
    """A fresh salt for one write of one object."""
    return os.urandom(SALT_BYTES)


def object_key(data_key: bytes, salt: bytes, tenant_id: str, file_id: str) -> bytes:
    """The AES-256 key one write is sealed under: the file's data key, this write's salt, and the
    object's own tenant and file, so no two writes share a key and nonce sequence."""
    if len(salt) != SALT_BYTES:
        raise IntegrityFailed
    info = b"\x1f".join((_INFO, tenant_id.encode(), file_id.encode()))
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(data_key)


def sealed_size(size: int) -> int:
    """The stored size of a plaintext of ``size`` bytes."""
    segments = max(1, -(-size // SEGMENT_BYTES))
    return size + segments * TAG_BYTES


async def _rechunk(data: AsyncIterator[bytes], size: int) -> AsyncIterator[bytes]:
    """``data`` re-cut into pieces of exactly ``size`` bytes, the last one shorter or empty."""
    buf = bytearray()
    async for piece in data:
        buf += piece
        while len(buf) >= size:
            yield bytes(buf[:size])
            del buf[:size]
    yield bytes(buf)


async def seal_stream(
    key: bytes, tenant_id: str, file_id: str, data: AsyncIterator[bytes]
) -> AsyncIterator[bytes]:
    """Seal ``data`` segment by segment. ``tenant_id`` and ``file_id`` are the row's own ids."""
    aead = AESGCM(key)
    index = 0
    pending: bytes | None = None
    async for chunk in _rechunk(data, SEGMENT_BYTES):
        if pending is not None:
            if not chunk:
                break  # the stream ended exactly on a boundary: ``pending`` is the final segment
            yield aead.encrypt(
                segment_nonce(index), pending, segment_aad(tenant_id, file_id, index, final=False)
            )
            index += 1
        pending = chunk
    assert pending is not None  # _rechunk always yields at least once
    yield aead.encrypt(
        segment_nonce(index), pending, segment_aad(tenant_id, file_id, index, final=True)
    )


async def open_stream(
    key: bytes, tenant_id: str, file_id: str, sealed: AsyncIterator[bytes]
) -> AsyncIterator[bytes]:
    """Open a sealed object, segment by segment; ``IntegrityFailed`` at the first that fails.

    A segment is opened as final only when nothing follows it, which is what makes truncation
    fail: the stream is read one sealed segment ahead.
    """
    aead = AESGCM(key)
    index = 0
    pending: bytes | None = None
    async for chunk in _rechunk(sealed, SEALED_SEGMENT):
        if pending is not None:
            if not chunk:
                break
            yield _open(aead, tenant_id, file_id, index, pending, final=False)
            index += 1
        pending = chunk
    if not pending:
        raise IntegrityFailed  # nothing stored at all: not even the final segment's tag
    yield _open(aead, tenant_id, file_id, index, pending, final=True)


def _open(
    aead: AESGCM, tenant_id: str, file_id: str, index: int, sealed: bytes, *, final: bool
) -> bytes:
    try:
        return aead.decrypt(
            segment_nonce(index), sealed, segment_aad(tenant_id, file_id, index, final=final)
        )
    except InvalidTag:
        raise IntegrityFailed from None
