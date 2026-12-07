# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A ranged read costs the range, not the object (oaf-api#682).

``PostgresFiles._plain`` cut the bytes down to the range correctly and never stopped: once the
range was satisfied it went on pulling and decrypting segments, yielding nothing from each, to
the end of the object. So a one-byte read of a 1 GiB file opened all 16,384 of its segments.

These tests **count** rather than time. A wall-clock assertion would be a statement about one
machine, and the fleet already has a rule about that. Two counters are kept, because they answer
different questions:

* ``segments`` -- how many sealed segments were opened and authenticated, which is the decryption
  work;
* ``fetched`` -- how many chunks were pulled out of the object store, which is the only thing that
  shows the read actually **stopped** rather than merely stopped yielding.

The object is deliberately several segments long, so "the range" and "the object" are different
numbers and an assertion can tell them apart.
"""

from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any, cast

import pytest
from oaf_kernel.context import Actor, TenantContext
from oaf_kernel.contracts.m18_files import SEGMENT_BYTES
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import new_id
from pydantic import SecretStr

from oaf_api.m18_files import crypto
from oaf_api.m18_files.paths import object_path
from oaf_api.m18_files.service import PostgresFiles
from oaf_api.m18_files.store_local import LocalDiskStore

#: Five segments, so a range inside the first is 1 of 5 and the difference is visible.
SEGMENTS = 5
SIZE = SEGMENTS * SEGMENT_BYTES
TENANT = "ten_" + "a" * 32


def _plaintext(size: int) -> bytes:
    """Bytes whose value depends on their offset, so a slice at the wrong offset is detectable.

    A constant fill would let an off-by-one in the slice arithmetic pass.
    """
    return bytes((i * 7 + i // 251) % 251 for i in range(size))


class _Counting:
    """A store factory that counts the chunks its reads actually pull."""

    def __init__(self, root: Path) -> None:
        root.mkdir(parents=True, exist_ok=True)
        self._inner = LocalDiskStore(root)
        self.fetched = 0

    def bound(self, database_tenant: str | None) -> Any:
        inner = self._inner.bound(database_tenant)
        counter = self

        class _Bound:
            def __getattr__(self, name: str) -> Any:
                return getattr(inner, name)

            def get(
                self, resolved_tenant: str, key: str, byte_range: tuple[int, int] | None
            ) -> AsyncIterator[bytes]:
                async def counted() -> AsyncIterator[bytes]:
                    async for chunk in inner.get(resolved_tenant, key, byte_range):
                        counter.fetched += 1
                        yield chunk

                return counted()

        return _Bound()


def _ctx() -> TenantContext:
    return TenantContext(
        tenant_id=TENANT,
        actor=Actor(kind="system", id=new_id("cred")),
        credential="file_link",
        credential_hash=SecretStr("0" * 64),
        source="file_link",
        request_id=new_id("req"),
    )


class _Reader:
    """A ``PostgresFiles`` wired with a store and nothing else.

    ``_plain`` reads only ``self._store``. Every other collaborator is ``None``, so if it ever
    reaches for one this test fails loudly with ``AttributeError`` rather than quietly passing
    against a stub -- which is the direction a test should fail in.
    """

    def __init__(self, root: Path) -> None:
        self.store = _Counting(root)
        self.segments = 0
        self.files = PostgresFiles(
            cast(Any, None),
            store=cast(Any, self.store),
            keys=cast(Any, None),
            authorizer=cast(Any, None),
            runs=cast(Any, None),
            signing=cast(Any, None),
            links=cast(Any, None),
            audit=cast(Any, None),
            api_origin=lambda: "https://example.invalid",
        )
        self.file_id = new_id("fil")
        self.salt = crypto.new_salt()
        self.data_key = bytes(range(32))
        self.key = crypto.object_key(self.data_key, self.salt, TENANT, self.file_id)

    async def seal(self, plain: bytes) -> None:
        async def chunks() -> AsyncIterator[bytes]:
            yield plain

        sealed = crypto.seal_stream(self.key, TENANT, self.file_id, chunks())
        path = object_path(TENANT, self.file_id, self.salt)
        await self.store.bound(TENANT).put(TENANT, path, sealed)

    async def read(
        self, byte_range: tuple[int, int] | None, monkeypatch: pytest.MonkeyPatch
    ) -> bytes:
        """The bytes ``_plain`` yields, with both counters reset for this read alone."""
        self.segments = 0
        self.store.fetched = 0
        real = crypto.open_stream

        def counting(
            key: bytes, tenant_id: str, file_id: str, sealed: AsyncIterator[bytes]
        ) -> AsyncIterator[bytes]:
            async def wrapped() -> AsyncIterator[bytes]:
                async for segment in real(key, tenant_id, file_id, sealed):
                    self.segments += 1
                    yield segment

            return wrapped()

        # `service` imports the crypto MODULE, not the function, so patching the module's
        # attribute reaches the call site. Patched here rather than as `service.crypto` so the
        # target is the module this test imported, which mypy can see.
        monkeypatch.setattr(crypto, "open_stream", counting)
        out = bytearray()
        async for piece in self.files._plain(
            _ctx(), TENANT, self.file_id, self.key, self.salt, byte_range
        ):
            out += piece
        monkeypatch.undo()
        return bytes(out)


@pytest.fixture
async def reader(tmp_path: Path) -> _Reader:
    r = _Reader(tmp_path / "objects")
    await r.seal(_plaintext(SIZE))
    return r


async def test_the_instrument_can_see_the_whole_object(
    reader: _Reader, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Positive control. If a full read did not open 5 segments the counters measure nothing,
    and every count below would be meaningless rather than wrong."""
    assert await reader.read(None, monkeypatch) == _plaintext(SIZE)
    assert reader.segments == SEGMENTS
    assert reader.store.fetched > 0


async def test_a_range_in_the_first_segment_opens_one_segment(
    reader: _Reader, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The finding. Before the fix this opened all 5; the object's size decided the cost."""
    got = await reader.read((10, 20), monkeypatch)
    assert got == _plaintext(SIZE)[10:21]
    assert reader.segments == 1


async def test_a_range_spanning_a_boundary_opens_exactly_two_segments(
    reader: _Reader, monkeypatch: pytest.MonkeyPatch
) -> None:
    start, end = SEGMENT_BYTES - 4, SEGMENT_BYTES + 3
    got = await reader.read((start, end), monkeypatch)
    assert got == _plaintext(SIZE)[start : end + 1]
    assert reader.segments == 2


async def test_a_range_reaching_the_last_byte_still_opens_every_segment(
    reader: _Reader, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The case that stops the fix being satisfied by stopping too early. A guard that only ever
    reduced the count would pass every test above and lose the tail of every file."""
    got = await reader.read((0, SIZE - 1), monkeypatch)
    assert got == _plaintext(SIZE)
    assert reader.segments == SEGMENTS


async def test_a_range_inside_the_last_segment_still_walks_to_it(
    reader: _Reader, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Records what this fix does NOT do, so the remaining cost is written down rather than
    assumed away: the sealed stream is read from the beginning, so a range near the end still
    opens everything before it. Fixing that needs ``open_stream`` to accept a starting segment
    index, since it authenticates each segment under its own index. The store already takes a
    ``byte_range``."""
    start = SIZE - 8
    got = await reader.read((start, SIZE - 1), monkeypatch)
    assert got == _plaintext(SIZE)[start:]
    assert reader.segments == SEGMENTS


async def test_a_satisfied_range_stops_pulling_from_the_store(
    reader: _Reader, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The claim the segment count cannot make. Opening fewer segments would still be consistent
    with the store having been drained; this is what shows the read stopped."""
    await reader.read(None, monkeypatch)
    whole = reader.store.fetched
    await reader.read((10, 20), monkeypatch)
    assert reader.store.fetched < whole


async def test_a_zero_length_window_at_the_start_returns_one_byte(
    reader: _Reader, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A range is inclusive at both ends, so the smallest one is a single byte. Pinned because
    the exit condition is ``position > end`` and an off-by-one here would drop it."""
    assert await reader.read((0, 0), monkeypatch) == _plaintext(SIZE)[0:1]
    assert reader.segments == 1


def _tamper(root: Path, segment: int) -> None:
    """Flip one byte in the middle of sealed segment ``segment`` of the one stored object."""
    [stored] = [p for p in root.rglob("*") if p.is_file()]
    raw = bytearray(stored.read_bytes())
    sealed = len(raw) // SEGMENTS  # every segment is sealed to the same size, near enough
    raw[segment * sealed + sealed // 2] ^= 1
    stored.write_bytes(bytes(raw))


async def test_a_tampered_segment_the_range_needs_is_refused(
    reader: _Reader, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Every segment a ranged read returns bytes from is authenticated, the first and a later one,
    and so is one it only walks over."""
    _tamper(tmp_path / "objects", 2)
    inside = 2 * SEGMENT_BYTES + 10
    for byte_range in ((inside, inside + 5), (SIZE - 8, SIZE - 1), None):
        with pytest.raises(ApiError) as refused:
            await reader.read(byte_range, monkeypatch)
        assert refused.value.code == "file.integrity_failed", byte_range


async def test_a_tampered_segment_past_the_range_is_not_read(
    reader: _Reader, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The cost of stopping early, written down: bytes are right up to the range's end, and the
    damage after it is found by the read that reaches it."""
    _tamper(tmp_path / "objects", SEGMENTS - 1)
    assert await reader.read((10, 20), monkeypatch) == _plaintext(SIZE)[10:21]
    with pytest.raises(ApiError) as refused:
        await reader.read(None, monkeypatch)
    assert refused.value.code == "file.integrity_failed"
