# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""One key, one file (contract M18 *Amendments (2026-11-28, OpenAgenticFramework#655)*).

A workflow box reserves its output file under its ledger key. A box that stopped during the upload
left a pending file, claimed or not; the repeat must store that one file and no other.
"""

import asyncio
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest
from oaf_kernel.contracts.m18_files import FileMeta, Link, OwnerRef
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import to_uuid
from oaf_kernel.testing.m18_files import TENANT_A

from tests.dbsupport import Install, admin
from tests.m18.harness import RealFilesHarness

KEY = "a" * 64
DATA = b"first upload!!"
NAME = "digest.json"
TYPE = "application/json"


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


async def _run(h: RealFilesHarness) -> OwnerRef:
    return OwnerRef(kind="run", id=await h.run(TENANT_A))


async def _reserve(
    h: RealFilesHarness, owner: OwnerRef, key: str | None = KEY, **other: Any
) -> tuple[FileMeta, Link]:
    """A box's ``createFile``: a fresh run credential each time, as a new claim has."""
    ctx = await h._run_context(TENANT_A, owner.id)
    asked = {"name": NAME, "content_type": TYPE, "max_size": len(DATA), **other}
    return await h.files.create_file(ctx, owner, write_key=key, **asked)


async def _upload(h: RealFilesHarness, link: Link, file_id: str) -> FileMeta:
    return await h.complete_upload(await h.redeem(link), file_id, DATA)


async def _refusal(step: Any) -> ApiError:
    with pytest.raises(ApiError) as refused:
        await step
    return refused.value


def _rows(h: RealFilesHarness, owner: OwnerRef) -> list[tuple[Any, ...]]:
    with admin(h.database) as c:
        return c.execute(
            "SELECT id, state, name, content_type, max_size FROM m18_files.files "
            "WHERE owner_id = %s ORDER BY created_at",
            (owner.id,),
        ).fetchall()


async def test_a_write_key_reserves_the_same_file_again(harness: RealFilesHarness) -> None:
    owner = await _run(harness)
    first, _ = await _reserve(harness, owner)
    again, link = await _reserve(harness, owner)
    assert again.id == first.id and again.state == "pending"
    stored = await _upload(harness, link, again.id)
    assert stored.state == "stored" and stored.id == first.id
    assert await harness.read(first.id, tenant=TENANT_A) == DATA
    assert len(_rows(harness, owner)) == 1
    # The control: without a key every reserve is its own file.
    one, _ = await _reserve(harness, owner, None)
    two, _ = await _reserve(harness, owner, None)
    assert len({first.id, one.id, two.id}) == len(_rows(harness, owner)) == 3


async def test_concurrent_first_reserves_make_one_file(harness: RealFilesHarness) -> None:
    owner = await _run(harness)
    made = await asyncio.gather(*(_reserve(harness, owner) for _ in range(4)))
    assert len({meta.id for meta, _ in made}) == 1
    assert len(_rows(harness, owner)) == 1


async def test_a_repeated_reserve_supersedes_an_unused_link(harness: RealFilesHarness) -> None:
    owner = await _run(harness)
    pending, old = await _reserve(harness, owner)
    _, new = await _reserve(harness, owner)
    assert (await _refusal(_upload(harness, old, pending.id))).code == "file.already_uploaded"
    assert _rows(harness, owner)[0][1] == "pending"
    assert (await _upload(harness, new, pending.id)).state == "stored"


async def test_a_repeated_reserve_supersedes_an_upload_under_way(
    harness: RealFilesHarness, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The first box's bytes are written but not completed when the second reserves: the first
    cannot complete, the second stores, and the file reads back whole."""
    owner = await _run(harness)
    pending, old = await _reserve(harness, owner)
    real = harness.files._complete
    reached, go_on = asyncio.Event(), asyncio.Event()

    async def held(redeemed: Any, file: Any, *rest: Any) -> None:
        if not reached.is_set():
            reached.set()
            await go_on.wait()
        await real(redeemed, file, *rest)

    monkeypatch.setattr(harness.files, "_complete", held)
    first = asyncio.create_task(_upload(harness, old, pending.id))
    await asyncio.wait_for(reached.wait(), 30)
    again, new = await _reserve(harness, owner)
    assert again.id == pending.id
    go_on.set()
    assert (await _refusal(first)).code == "file.link_invalid"
    assert _rows(harness, owner)[0][1] == "pending"
    assert (await _upload(harness, new, pending.id)).state == "stored"
    assert await harness.read(pending.id, tenant=TENANT_A) == DATA


async def test_a_superseded_link_stays_so_after_the_newest_upload_fails(
    harness: RealFilesHarness, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The newest upload claims, fails and releases its claim: the earlier link still stores
    nothing, and the key can be reserved again."""
    owner = await _run(harness)
    pending, old = await _reserve(harness, owner)
    _, new = await _reserve(harness, owner)

    async def broken(*_: Any) -> None:
        raise ApiError("file.storage_unavailable", status=503)

    with monkeypatch.context() as patched:
        patched.setattr(harness.files, "_put", broken)
        refused = await _refusal(_upload(harness, new, pending.id))
    assert refused.code == "file.storage_unavailable"
    assert (await _refusal(_upload(harness, old, pending.id))).code == "file.already_uploaded"
    assert _rows(harness, owner)[0][1] == "pending"
    again, last = await _reserve(harness, owner)
    assert again.id == pending.id
    assert (await _upload(harness, last, pending.id)).state == "stored"


async def test_a_repeat_after_a_claim_nobody_released_stores(harness: RealFilesHarness) -> None:
    """The API stopped between an upload's claim and its completion: the claim outlives it."""
    owner = await _run(harness)
    pending, old = await _reserve(harness, owner)
    held = (await harness.redeem(old)).credential
    await harness.files._claim(held.ctx, to_uuid(pending.id, "fil"))
    _, new = await _reserve(harness, owner)
    assert (await _upload(harness, new, pending.id)).state == "stored"


async def test_a_stored_write_key_is_already_uploaded_with_its_file_id(
    harness: RealFilesHarness,
) -> None:
    owner = await _run(harness)
    pending, link = await _reserve(harness, owner)
    await _upload(harness, link, pending.id)
    refused = await _refusal(_reserve(harness, owner))
    assert (refused.code, refused.status) == ("file.already_uploaded", 409)
    assert refused.details == {"file_id": pending.id}
    assert len(_rows(harness, owner)) == 1


@pytest.mark.parametrize("stored", [False, True])
@pytest.mark.parametrize(
    "other", [{"name": "other.json"}, {"content_type": "text/plain"}, {"max_size": 1}]
)
async def test_a_write_key_with_another_name_type_or_size_is_refused(
    harness: RealFilesHarness, other: dict[str, Any], stored: bool
) -> None:
    owner = await _run(harness)
    pending, link = await _reserve(harness, owner)
    if stored:
        await _upload(harness, link, pending.id)
    before = _rows(harness, owner)
    refused = await _refusal(_reserve(harness, owner, **other))
    assert (refused.code, refused.details) == ("request.validation", {"field": "write_key"})
    assert _rows(harness, owner) == before
    if not stored:  # and the earlier link is not spent by the refusal
        assert (await _upload(harness, link, pending.id)).state == "stored"


async def test_a_write_key_is_its_owners_and_free_after_a_delete(
    harness: RealFilesHarness,
) -> None:
    owner, other = await _run(harness), await _run(harness)
    first, link = await _reserve(harness, owner)
    theirs, _ = await _reserve(harness, other)
    assert theirs.id != first.id
    await _upload(harness, link, first.id)
    await harness.delete(first.id, tenant=TENANT_A)
    again, _ = await _reserve(harness, owner)
    assert again.id not in (first.id, theirs.id) and again.state == "pending"


async def test_a_write_key_is_for_a_run_credential_only(harness: RealFilesHarness) -> None:
    owner = await _run(harness)
    session = await harness._issuer(TENANT_A)
    asked = (owner, NAME, TYPE, len(DATA))
    refused = await _refusal(harness.files.create_file(session, *asked, write_key=KEY))
    assert (refused.code, refused.details) == ("request.validation", {"field": "write_key"})
    assert _rows(harness, owner) == []
    run = await harness._run_context(TENANT_A, owner.id)
    for bad in ("", "k" * 201, "a\x00b"):
        refused = await _refusal(harness.files.create_file(run, *asked, write_key=bad))
        assert refused.code == "request.validation"
    # The controls: the same session without a key, and the longest key under the run.
    assert (await harness.files.create_file(session, *asked))[0].state == "pending"
    assert (await harness.files.create_file(run, *asked, write_key="k" * 200))[0].id


async def test_the_route_carries_the_key(harness: RealFilesHarness) -> None:
    """``createFile``'s body field reaches the reserve: refused for a session, by that field."""
    from fastapi import FastAPI
    from httpx import ASGITransport, AsyncClient
    from oaf_kernel.context import current_context
    from oaf_kernel.errors import install_error_handler

    from oaf_api.m18_files.routes import files_router

    owner = await _run(harness)
    app = FastAPI()
    install_error_handler(app)
    app.include_router(files_router(harness.files), prefix="/v1")
    ctx = await harness._run_context(TENANT_A, owner.id)
    app.dependency_overrides[current_context] = lambda: ctx
    body = {
        "owner": {"kind": "run", "id": owner.id},
        "name": NAME,
        "content_type": TYPE,
        "size": len(DATA),
        "write_key": KEY,
    }
    async with AsyncClient(transport=ASGITransport(app=app), base_url="https://x.test") as http:
        first = await http.post("/v1/files", json=body)
        again = await http.post("/v1/files", json=body)
        nul = await http.post("/v1/files", json={**body, "write_key": "a\x00b"})
    assert (nul.status_code, nul.json()["error"]["code"]) == (400, "request.validation")
    assert first.status_code == again.status_code == 201, again.text
    assert first.json()["file"]["id"] == again.json()["file"]["id"]
