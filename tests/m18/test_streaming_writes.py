# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M18's writes stream (oaf-api#683): ``store_file`` and a ``PUT`` link's ``upload``.

* **Bounded window.** A write holds about one segment of plaintext and one sealed segment, never
  the file. Asserted by measurement (``tracemalloc`` around the call), with a file many times the
  window: the peak of a large write is the peak of a small one, not a multiple of the file size.
  The body is produced piece by piece from one reused buffer, so the producer holds nothing either.
* **Concurrency bound.** Past ``MAX_CONCURRENT_WRITES`` writes in flight, the next one waits for a
  slot **before it reads a byte** of its body; both write paths share the bound. One tenant holds
  at most ``MAX_TENANT_WRITES`` of the slots, so it cannot starve another tenant's writes; a write
  that finds no slot within ``WRITE_SLOT_WAIT_SECONDS`` is refused, and a body that sends nothing
  for ``BODY_IDLE_SECONDS`` is abandoned and gives its slot back.
* **Refusal.** ``file.too_large`` is raised at the piece that crosses the cap, the body is not read
  any further, and the refused write leaves no object (not even a temporary one) and no key.
* **Round trip.** Files of several segments -- ending inside a segment and exactly on a boundary --
  read back byte for byte, and the recorded digest is the sha256 of what was sent.
"""

import asyncio
import hashlib
import threading
import tracemalloc
from collections.abc import AsyncIterator, Awaitable
from pathlib import Path
from typing import Any

import pytest
from oaf_kernel.contracts.m18_files import SEGMENT_BYTES, OwnerRef
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import to_uuid
from oaf_kernel.testing.m18_files import TENANT_A, TENANT_B

from oaf_api.m18_files import crypto, service
from oaf_api.m18_files.store_local import LocalDiskStore
from tests.dbsupport import Install, admin
from tests.m18.harness import RealFilesHarness

MIB = 1024 * 1024
#: What a client sends per piece; deliberately not a divisor of ``SEGMENT_BYTES``.
PIECE = 48 * 1024


@pytest.fixture
async def harness(
    install: Install, fresh_db: str, tmp_path: Path
) -> AsyncIterator[RealFilesHarness]:
    h = RealFilesHarness(install, fresh_db, tmp_path, "local")
    await h.start()
    try:
        yield h
    finally:
        await h.close()


class Body:
    """``size`` bytes in ``piece``-sized pieces, made on the fly from one reused buffer, hashed as
    they go. Records how many pieces were pulled and whether the producer reached its end."""

    def __init__(self, size: int, piece: int = PIECE) -> None:
        self.size = size
        self.piece = piece
        self.pulled = 0
        self.finished = False
        self.sha = hashlib.sha256()
        self._block = bytes(range(256)) * (piece // 256 + 1)

    async def __call__(self) -> AsyncIterator[bytes]:
        sent = 0
        while sent < self.size:
            n = min(self.piece, self.size - sent)
            # A fresh slice of one fixed buffer per piece, dropped once handed on: nothing
            # accumulates in the producer.
            chunk = self._block[: self.piece] if n == self.piece else self._block[:n]
            self.pulled += 1
            sent += n
            self.sha.update(chunk)
            yield chunk
        self.finished = True


async def _owner(harness: RealFilesHarness) -> OwnerRef:
    return OwnerRef(kind="run", id=await harness.run(TENANT_A))


async def _peak(call: Awaitable[Any]) -> tuple[Any, int]:
    """``call``'s result and the most memory it held above what was held before it (bytes)."""
    tracemalloc.start()
    try:
        before, _ = tracemalloc.get_traced_memory()
        tracemalloc.reset_peak()
        result = await call
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    return result, peak - before


def _row(harness: RealFilesHarness, file_id: str) -> tuple[int, str]:
    with admin(harness.database) as c:
        row = c.execute(
            "SELECT size, digest FROM m18_files.files WHERE id = %s", (to_uuid(file_id, "fil"),)
        ).fetchone()
    assert row is not None
    return int(row[0]), str(row[1])


def _key_rows(harness: RealFilesHarness) -> int:
    with admin(harness.database) as c:
        row = c.execute("SELECT count(*) FROM m03_vault.file_keys").fetchone()
    assert row is not None
    return int(row[0])


def _disk_files(harness: RealFilesHarness) -> list[Path]:
    """Every file under the store's root, temporary names included."""
    return sorted(p for p in harness.disk_root.rglob("*") if p.is_file())


async def _store(harness: RealFilesHarness, owner: OwnerRef, body: Body) -> Any:
    ctx = await harness._acting(TENANT_A, "session", None)
    return await harness.files.store_file(ctx, owner, "big.bin", "application/x-test", body())


# --- the window -------------------------------------------------------------------------------


async def test_store_file_holds_a_bounded_window_whatever_the_file_size(
    harness: RealFilesHarness,
) -> None:
    owner = await _owner(harness)
    await _store(harness, owner, Body(MIB))  # warm: first-use imports and caches are not the write
    small, large = Body(2 * MIB), Body(64 * MIB)
    small_meta, small_peak = await _peak(_store(harness, owner, small))
    large_meta, large_peak = await _peak(_store(harness, owner, large))
    print(f"store_file peak: 2 MiB file {small_peak} B, 64 MiB file {large_peak} B")
    assert (small_meta.size, large_meta.size) == (small.size, large.size)
    # 32 times the bytes, the same window: within 1 MiB of the small write's peak, and the whole
    # peak far below even one sixteenth of the large file.
    assert large_peak < small_peak + MIB, (small_peak, large_peak)
    assert large_peak < 4 * MIB, large_peak
    assert _row(harness, large_meta.id) == (large.size, large.sha.hexdigest())


async def test_a_link_upload_holds_a_bounded_window_whatever_the_file_size(
    harness: RealFilesHarness,
) -> None:
    owner = await _owner(harness)

    async def upload(body: Body) -> Any:
        pending, link = await harness.create(TENANT_A, owner, max_size=body.size)
        redeemed = await harness.redeem(link)
        return await harness.files.upload(redeemed.credential, pending.id, body())

    await upload(Body(MIB))
    small, large = Body(2 * MIB), Body(64 * MIB)
    _, small_peak = await _peak(upload(small))
    large_meta, large_peak = await _peak(upload(large))
    print(f"upload peak: 2 MiB file {small_peak} B, 64 MiB file {large_peak} B")
    assert large_peak < small_peak + MIB, (small_peak, large_peak)
    assert large_peak < 4 * MIB, large_peak
    assert _row(harness, large_meta.id) == (large.size, large.sha.hexdigest())


# --- the concurrency bound --------------------------------------------------------------------


class Gated(Body):
    """A body that hands over its first piece, then waits for ``release`` before the rest."""

    def __init__(self, size: int, release: asyncio.Event) -> None:
        super().__init__(size)
        self.release = release

    async def __call__(self) -> AsyncIterator[bytes]:
        first = True
        async for chunk in super().__call__():
            yield chunk
            if first:
                first = False
                await self.release.wait()


def _limits(slots: int, share: int) -> None:
    """This test's process-wide write limits, in place of the constants' (a fresh loop each)."""
    service._LIMITS[asyncio.get_running_loop()] = service._WriteLimits(slots, share)


async def _until(condition: Any, what: str) -> None:
    for _ in range(300):  # 30 s
        if condition():
            return
        await asyncio.sleep(0.1)
    raise AssertionError(f"timed out waiting for {what}")


async def test_writes_past_the_bound_wait_without_reading_a_byte(
    harness: RealFilesHarness,
) -> None:
    """``MAX_CONCURRENT_WRITES`` writes take the slots and stall mid-body; a further
    ``store_file`` and two link uploads then wait, having pulled nothing; released, all finish.
    The suite's tenants are two, so the tenant share is lifted to the whole bound here: this test
    is about the process's bound, the next ones about the share."""
    bound = service.MAX_CONCURRENT_WRITES
    _limits(bound, bound)
    owner = await _owner(harness)
    release = asyncio.Event()
    size = 3 * SEGMENT_BYTES
    holders = [Gated(size, release) for _ in range(bound)]
    tasks = [asyncio.create_task(_store(harness, owner, b)) for b in holders]
    await _until(lambda: all(b.pulled for b in holders), "every slot to be taken")

    extra_store = Gated(size, release)
    waiting_uploads: list[Gated] = []
    tasks.append(asyncio.create_task(_store(harness, owner, extra_store)))
    for _ in range(2):
        pending, link = await harness.create(TENANT_A, owner, max_size=size)
        redeemed = await harness.redeem(link)
        body = Gated(size, release)
        waiting_uploads.append(body)
        tasks.append(
            asyncio.create_task(harness.files.upload(redeemed.credential, pending.id, body()))
        )
    await asyncio.sleep(1.0)
    extras = [extra_store, *waiting_uploads]
    # The bound holds: the extra writes have not read one byte -- so they hold none -- while
    # every holder has read exactly its first piece and no more.
    assert [b.pulled for b in extras] == [0, 0, 0]
    assert [b.pulled for b in holders] == [1] * bound
    assert not any(t.done() for t in tasks)

    release.set()
    done = await asyncio.wait_for(asyncio.gather(*tasks), 120)
    assert [m.size for m in done] == [size] * (bound + 3)
    assert all(b.finished for b in [*holders, *extras])


async def test_a_bound_of_two_admits_two_and_then_the_next_as_one_finishes(
    harness: RealFilesHarness,
) -> None:
    """The control for the test above, at a bound small enough to watch a slot pass on."""
    _limits(2, 2)
    owner = await _owner(harness)
    first_release, rest_release = asyncio.Event(), asyncio.Event()
    a, b = Gated(SEGMENT_BYTES * 2, first_release), Gated(SEGMENT_BYTES * 2, rest_release)
    c = Gated(SEGMENT_BYTES * 2, rest_release)
    ta = asyncio.create_task(_store(harness, owner, a))
    tb = asyncio.create_task(_store(harness, owner, b))
    await _until(lambda: a.pulled and b.pulled, "two writes to start")
    tc = asyncio.create_task(_store(harness, owner, c))
    await asyncio.sleep(0.5)
    assert c.pulled == 0
    first_release.set()
    await asyncio.wait_for(ta, 60)
    await _until(lambda: c.pulled, "the third write to take the freed slot")
    rest_release.set()
    await asyncio.wait_for(asyncio.gather(tb, tc), 60)


async def test_the_bound_is_the_processs_not_one_service_instances(
    harness: RealFilesHarness,
) -> None:
    """Two ``PostgresFiles`` in one process (``replica``: its own authorizer, signing reader and
    cache) draw on one set of slots: with both of a bound of two held through the first
    instance, a write through the second waits having read nothing, and goes once one frees."""
    _limits(2, 2)
    other = harness.replica()
    owner = await _owner(harness)
    first, rest = asyncio.Event(), asyncio.Event()
    a, b = Gated(SEGMENT_BYTES * 2, first), Gated(SEGMENT_BYTES * 2, rest)
    ta = asyncio.create_task(_store(harness, owner, a))
    tb = asyncio.create_task(_store(harness, owner, b))
    await _until(lambda: a.pulled and b.pulled, "both slots to be taken")
    ctx = await harness._acting(TENANT_A, "session", None)
    c = Gated(SEGMENT_BYTES * 2, rest)
    tc = asyncio.create_task(other.store_file(ctx, owner, "c.bin", "application/x-test", c()))
    await asyncio.sleep(0.5)
    assert c.pulled == 0, "the second instance had slots of its own"
    first.set()
    await asyncio.wait_for(ta, 60)
    await _until(lambda: c.pulled, "the second instance's write to take the freed slot")
    rest.set()
    stored = await asyncio.wait_for(asyncio.gather(tb, tc), 60)
    assert [m.size for m in stored] == [SEGMENT_BYTES * 2] * 2


async def test_one_tenant_takes_no_more_than_its_share_and_another_tenant_still_writes(
    harness: RealFilesHarness,
) -> None:
    """Tenant A fills its share with stalled writes; A's next write waits having read nothing,
    while tenant B's write goes straight through."""
    share = service.MAX_TENANT_WRITES
    assert share < service.MAX_CONCURRENT_WRITES
    owner_a = await _owner(harness)
    owner_b = OwnerRef(kind="run", id=await harness.run(TENANT_B))
    release = asyncio.Event()
    holders = [Gated(SEGMENT_BYTES * 2, release) for _ in range(share)]
    tasks = [asyncio.create_task(_store(harness, owner_a, b)) for b in holders]
    await _until(lambda: all(b.pulled for b in holders), "tenant A to fill its share")
    extra_a = Gated(SEGMENT_BYTES * 2, release)
    tasks.append(asyncio.create_task(_store(harness, owner_a, extra_a)))
    ctx_b = await harness._acting(TENANT_B, "session", None)
    other = Body(SEGMENT_BYTES * 2)
    stored_b = await asyncio.wait_for(
        harness.files.store_file(ctx_b, owner_b, "b.bin", "application/x-test", other()), 60
    )
    assert stored_b.size == other.size
    assert extra_a.pulled == 0
    release.set()
    await asyncio.wait_for(asyncio.gather(*tasks), 60)
    assert extra_a.finished
    assert service._write_limits().tenants == {}  # nothing kept once no write holds a share


async def test_a_write_that_finds_no_slot_in_time_is_refused_without_reading(
    harness: RealFilesHarness, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(service, "WRITE_SLOT_WAIT_SECONDS", 0.5)
    owner = await _owner(harness)
    release = asyncio.Event()
    holders = [Gated(SEGMENT_BYTES, release) for _ in range(service.MAX_TENANT_WRITES)]
    tasks = [asyncio.create_task(_store(harness, owner, b)) for b in holders]
    await _until(lambda: all(b.pulled for b in holders), "the share to be taken")
    late = Body(SEGMENT_BYTES)
    with pytest.raises(ApiError) as refused:
        await _store(harness, owner, late)
    assert (refused.value.code, refused.value.status) == ("platform.unavailable", 503)
    assert late.pulled == 0
    release.set()
    await asyncio.wait_for(asyncio.gather(*tasks), 60)
    # The control: with the slots free again the same write is taken.
    assert (await _store(harness, owner, Body(SEGMENT_BYTES))).size == SEGMENT_BYTES


async def test_a_body_that_stalls_is_abandoned_and_gives_its_slot_back(
    harness: RealFilesHarness, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(service, "BODY_IDLE_SECONDS", 0.5)
    owner = await _owner(harness)
    _limits(1, 1)
    on_disk, keys = _disk_files(harness), _key_rows(harness)
    never = asyncio.Event()  # never set: the client stops sending after its first piece
    stalled = Gated(SEGMENT_BYTES * 2, never)
    with pytest.raises(ApiError) as refused:
        await asyncio.wait_for(_store(harness, owner, stalled), 30)
    assert (refused.value.code, refused.value.status) == ("platform.unavailable", 503)
    assert stalled.pulled == 1
    assert _disk_files(harness) == on_disk
    assert _key_rows(harness) == keys
    # The one slot is free again: the next write goes through at once.
    stored = await asyncio.wait_for(_store(harness, owner, Body(SEGMENT_BYTES)), 30)
    assert stored.size == SEGMENT_BYTES


# --- refusal ----------------------------------------------------------------------------------


async def test_too_large_stops_reading_at_the_cap_and_leaves_nothing(
    harness: RealFilesHarness, monkeypatch: pytest.MonkeyPatch
) -> None:
    cap = 3 * SEGMENT_BYTES + 10
    monkeypatch.setattr(service, "MAX_FILE_BYTES", cap)
    owner = await _owner(harness)
    await _store(harness, owner, Body(10))  # the tenant's directories exist; one object
    on_disk, keys = _disk_files(harness), _key_rows(harness)
    deleted = len(harness.keys.deleted)
    body = Body(100 * PIECE)
    with pytest.raises(ApiError) as refused:
        await _store(harness, owner, body)
    assert refused.value.code == "file.too_large"
    # The piece that crossed the cap was the last one read; the producer never ran on.
    assert body.pulled == cap // PIECE + 1
    assert not body.finished
    # No object, no temporary file, no key: the refused write's key was deleted.
    assert _disk_files(harness) == on_disk
    assert _key_rows(harness) == keys
    assert len(harness.keys.deleted) == deleted + 1
    # The pairing: exactly the cap is stored.
    exact = Body(cap)
    assert (await _store(harness, owner, exact)).size == cap
    assert exact.finished


async def test_a_link_upload_past_its_size_stops_reading_and_gives_the_claim_back(
    harness: RealFilesHarness,
) -> None:
    owner = await _owner(harness)
    size = 3 * SEGMENT_BYTES + 10
    pending, link = await harness.create(TENANT_A, owner, max_size=size)
    on_disk = _disk_files(harness)
    body = Body(100 * PIECE)
    redeemed = await harness.redeem(link)
    with pytest.raises(ApiError) as refused:
        await harness.files.upload(redeemed.credential, pending.id, body())
    assert refused.value.code == "file.too_large"
    assert body.pulled == size // PIECE + 1 and not body.finished
    assert _disk_files(harness) == on_disk
    # Short of its size, the last segment is never sealed and nothing is left either.
    short = Body(size - 1)
    with pytest.raises(ApiError) as refused:
        await harness.files.upload(redeemed.credential, pending.id, short())
    assert refused.value.code == "file.size_mismatch"
    assert _disk_files(harness) == on_disk
    # The claim went back each time: the same link uploads the right size at once.
    right = Body(size)
    stored = await harness.files.upload(redeemed.credential, pending.id, right())
    assert _row(harness, stored.id) == (size, right.sha.hexdigest())


# --- round trip -------------------------------------------------------------------------------


@pytest.mark.parametrize("size", [3 * SEGMENT_BYTES, 3 * SEGMENT_BYTES + 12345])
async def test_a_streamed_store_reads_back_and_its_digest_matches(
    harness: RealFilesHarness, size: int
) -> None:
    owner = await _owner(harness)
    body = Body(size, piece=10_000)
    meta = await _store(harness, owner, body)
    sent = b"".join([c async for c in Body(size, piece=10_000)()])
    assert await harness.read(meta.id, tenant=TENANT_A) == sent
    assert _row(harness, meta.id) == (size, hashlib.sha256(sent).hexdigest())
    (stored,) = [p for p in _disk_files(harness) if p.name.endswith(meta.id)]
    assert stored.stat().st_size == crypto.sealed_size(size)


@pytest.mark.parametrize("size", [3 * SEGMENT_BYTES, 3 * SEGMENT_BYTES + 12345])
async def test_a_streamed_link_upload_over_http_reads_back_and_its_digest_matches(
    harness: RealFilesHarness, size: int
) -> None:
    owner = await _owner(harness)
    pending, link = await harness.create(TENANT_A, owner, max_size=size)
    sent = b"".join([c async for c in Body(size, piece=10_000)()])
    meta = await harness.upload(link, sent)
    assert meta.size == size
    assert await harness.read(pending.id, tenant=TENANT_A) == sent
    assert _row(harness, pending.id) == (size, hashlib.sha256(sent).hexdigest())


# --- cancellation -----------------------------------------------------------------------------


class _Blocking:
    """The temporary file's handle, whose ``write`` -- run in a thread -- stops at ``gate`` once.

    Whatever the real handle raises (a write to a file closed under it, say) is recorded, so a
    test can assert that the thread itself never failed."""

    def __init__(self, real: Any) -> None:
        self._real = real
        self.entered = threading.Event()
        self.gate = threading.Event()
        self.errors: list[BaseException] = []

    def write(self, chunk: bytes) -> int:
        if not self.entered.is_set():
            self.entered.set()
            self.gate.wait(30)
        try:
            return int(self._real.write(chunk))
        except BaseException as exc:
            self.errors.append(exc)
            raise

    def __getattr__(self, name: str) -> Any:
        return getattr(self._real, name)

    def __enter__(self) -> "_Blocking":
        return self

    def __exit__(self, *exc: object) -> None:
        self._real.close()


async def _sealed_pieces(n: int) -> AsyncIterator[bytes]:
    for _ in range(n):
        yield b"s" * SEGMENT_BYTES


async def test_a_write_cancelled_mid_write_waits_for_the_thread_then_leaves_nothing(
    tmp_path: Path,
) -> None:
    store = LocalDiskStore(tmp_path)
    handles: list[_Blocking] = []
    real_open = store._open_temp

    def open_temp(path: Path) -> tuple[Path, Any]:
        temp, out = real_open(path)
        handles.append(_Blocking(out))
        return temp, handles[-1]

    store._open_temp = open_temp  # type: ignore[method-assign]
    path = tmp_path / "obj"
    writing = asyncio.create_task(store._write(path, _sealed_pieces(4)))
    await _until(lambda: handles and handles[0].entered.is_set(), "the write to enter its thread")
    (temp,) = [p for p in tmp_path.iterdir() if p.name.endswith(".tmp")]
    writing.cancel()
    await asyncio.sleep(0.3)
    # The cleanup waits for the thread: nothing is closed or removed under it.
    assert not writing.done()
    assert temp.exists()
    handles[0].gate.set()
    with pytest.raises(asyncio.CancelledError):
        await writing
    assert handles[0].errors == []
    assert list(tmp_path.iterdir()) == []  # no object, no temporary file


async def test_a_write_cancelled_mid_commit_never_overlaps_the_abandon(tmp_path: Path) -> None:
    """Cancelled while the commit's thread runs: the abandon waits for it, so the object is whole
    at its key and no temporary file is left -- never a removed temporary under a rename."""
    store = LocalDiskStore(tmp_path)
    entered, gate, errors = threading.Event(), threading.Event(), []
    real_commit = store._commit

    def commit(temp: Path, out: Any, path: Path) -> None:
        entered.set()
        gate.wait(30)
        try:
            real_commit(temp, out, path)
        except BaseException as exc:
            errors.append(exc)
            raise

    store._commit = commit
    path = tmp_path / "obj"
    writing = asyncio.create_task(store._write(path, _sealed_pieces(3)))
    await _until(entered.is_set, "the commit to enter its thread")
    writing.cancel()
    await asyncio.sleep(0.3)
    assert not writing.done()
    gate.set()
    with pytest.raises(asyncio.CancelledError):
        await writing
    assert errors == []
    assert [p.name for p in tmp_path.iterdir()] == ["obj"]
    assert path.read_bytes() == b"s" * (3 * SEGMENT_BYTES)


async def test_a_store_file_cancelled_mid_commit_leaves_no_object_and_no_key(
    harness: RealFilesHarness,
) -> None:
    """The service's half: the cancellation reaches ``store_file``, which removes the object the
    completed commit left and the write's key, as for any write that did not finish."""
    owner = await _owner(harness)
    await _store(harness, owner, Body(10))
    on_disk, keys = _disk_files(harness), _key_rows(harness)
    entered, gate = threading.Event(), threading.Event()
    real_commit = harness.disk._commit

    def commit(temp: Path, out: Any, path: Path) -> None:
        entered.set()
        gate.wait(30)
        real_commit(temp, out, path)

    harness.disk._commit = commit
    writing = asyncio.create_task(_store(harness, owner, Body(3 * SEGMENT_BYTES)))
    await _until(entered.is_set, "the commit to enter its thread")
    writing.cancel()
    await asyncio.sleep(0.3)
    gate.set()
    with pytest.raises(asyncio.CancelledError):
        await writing
    assert _disk_files(harness) == on_disk
    assert _key_rows(harness) == keys
    assert service._write_limits().tenants == {}  # the slot came back
