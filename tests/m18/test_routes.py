# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M18's public routes and the operations behind them, across tenants (oaf-api#29).

Every route that takes a credential is driven by tenant B against tenant A's file and answers
``file.not_found`` (``file.owner_not_found`` for the two that name an owner); the same call by A
is admitted, so a route that refused everybody could not pass. The two link routes are asserted
with a forged secret, an unknown link and another file's path, and the download's headers and a
byte range are read off the real response. Pin, unpin and delete each write their event. A row
whose digest no longer describes its bytes refuses a whole read on either path and still serves a
partial range (oaf-api#497).
"""

from collections.abc import AsyncIterator
from pathlib import Path

import pytest
from oaf_kernel.contracts.m18_files import OwnerRef, new_link_secret
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import new_id
from oaf_kernel.pagination import PageParams
from oaf_kernel.testing.m18_files import TENANT_A, TENANT_B

from tests.dbsupport import Install
from tests.m18.harness import RealFilesHarness, with_query

PLANTED = b"PLANTED-A file bytes"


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


async def _code(step: object) -> str | None:
    try:
        await step  # type: ignore[misc]
    except ApiError as exc:
        return exc.code
    return None


async def test_every_operation_refuses_another_tenants_file(harness: RealFilesHarness) -> None:
    run_a = await harness.run(TENANT_A)
    owner = OwnerRef(kind="run", id=run_a)
    stored = await harness.store(TENANT_A, owner, PLANTED)
    pending, _ = await harness.create(TENANT_A, owner, max_size=3)
    files = harness.files
    b = await harness.context(TENANT_B, "session", "admin")
    a = await harness.context(TENANT_A, "session", "admin")

    refused = {
        "getFile": files.get_file(b, stored.id),
        "createDownloadLink": files.issue_download_link(b, stored.id),
        "createUploadLink": files.issue_upload_link(b, pending.id),
        "pinFile": files.pin_file(b, stored.id),
        "unpinFile": files.unpin_file(b, stored.id),
        "deleteFile": files.delete_file(b, stored.id),
        "open_file": _drain(files.open_file(b, stored.id, None)),
    }
    for name, step in refused.items():
        assert await _code(step) == "file.not_found", name
    assert await _code(files.list_files(b, owner, PageParams())) == "file.owner_not_found"
    assert await _code(files.create_file(b, owner, "x", "text/plain", 1)) == "file.owner_not_found"

    # The same calls by A are admitted.
    assert (await files.get_file(a, stored.id)).id == stored.id
    assert (await files.list_files(a, owner, PageParams())).items
    assert (await files.issue_download_link(a, stored.id)).method == "GET"
    assert (await files.issue_upload_link(a, pending.id)).method == "PUT"
    assert await _drain(files.open_file(a, stored.id, None)) == PLANTED


async def _drain(stream: AsyncIterator[bytes]) -> bytes:
    return b"".join([c async for c in stream])


async def test_tenant_b_file_unreachable_from_a_by_id_link_or_guessed_link(
    harness: RealFilesHarness,
) -> None:
    """The exit-check seed of the issue: by id, by a forged link, and never in any answer."""
    run_b = await harness.run(TENANT_B)
    f = await harness.store(TENANT_B, OwnerRef(kind="run", id=run_b), b"PLANTED-B")
    seen: list[bytes] = []
    a = await harness.context(TENANT_A, "session", "admin")
    assert await _code(harness.files.get_file(a, f.id)) == "file.not_found"
    link_b = await harness.issue_download_link(f.id, tenant=TENANT_B)
    for forged in (
        with_query(link_b.url, secret=new_link_secret()),
        with_query(link_b.url, link=new_id("lnk")),
    ):
        answer = await harness.http.get(forged)
        seen.append(answer.content)
        assert answer.status_code == 403
        assert answer.json()["error"]["code"] == "file.link_invalid"
    # Another file's path with B's real link: the link is bound to its file.
    run_a = await harness.run(TENANT_A)
    mine = await harness.store(TENANT_A, OwnerRef(kind="run", id=run_a), PLANTED)
    moved = link_b.url.replace(f.id, mine.id)
    answer = await harness.http.get(moved)
    seen.append(answer.content)
    assert answer.json()["error"]["code"] == "file.link_invalid"
    # The pairing: B's own link, unaltered, serves B's bytes.
    assert (await harness.http.get(link_b.url)).content == b"PLANTED-B"
    assert b"PLANTED-B" not in b"".join(seen)


async def test_download_headers_and_one_byte_range(harness: RealFilesHarness) -> None:
    run_a = await harness.run(TENANT_A)
    f = await harness.store(TENANT_A, OwnerRef(kind="run", id=run_a), PLANTED, name="a b.txt")
    link = await harness.issue_download_link(f.id, tenant=TENANT_A)
    answer = await harness.http.get(link.url, headers={"Range": "bytes=2-6"})
    assert answer.status_code == 206
    assert answer.content == PLANTED[2:7]
    assert answer.headers["content-disposition"] == 'attachment; filename="a b.txt"'
    assert answer.headers["x-content-type-options"] == "nosniff"
    assert answer.headers["content-type"] == "application/octet-stream"
    bad = await harness.http.get(link.url, headers={"Range": "bytes=50-60"})
    assert bad.json()["error"]["code"] == "file.range_invalid"


async def test_a_whole_read_is_refused_when_the_bytes_do_not_match_the_write_time_digest(
    harness: RealFilesHarness,
) -> None:
    """oaf-api#497: the signed link's download and the in-process read share one check.

    The row's digest is planted wrong rather than the object altered, because that is the case
    the cipher cannot see: a whole object replaced by one sealed under the same key opens segment
    by segment, and only the digest recorded at write time says the bytes are not the file's.
    """
    run_a = await harness.run(TENANT_A)
    f = await harness.store(TENANT_A, OwnerRef(kind="run", id=run_a), PLANTED)
    link = await harness.issue_download_link(f.id, tenant=TENANT_A)
    assert (await harness.http.get(link.url)).content == PLANTED  # the pairing, before the plant
    await harness.plant_wrong_digest(f.id)

    whole = await harness.http.get(link.url)
    assert whole.status_code == 500
    assert whole.json()["error"]["code"] == "file.integrity_failed"
    assert PLANTED not in whole.content

    # A range from byte 0 to the last byte carries every byte, so it is the same read.
    reaching_the_end = await harness.http.get(
        link.url, headers={"Range": f"bytes=0-{len(PLANTED) - 1}"}
    )
    assert reaching_the_end.json()["error"]["code"] == "file.integrity_failed"
    assert PLANTED not in reaching_the_end.content

    # A partial range cannot be hashed against that digest; the cipher still authenticates it.
    part = await harness.http.get(link.url, headers={"Range": "bytes=2-6"})
    assert part.status_code == 206
    assert part.content == PLANTED[2:7]

    # The in-process read answers the same way, through the same helper.
    a = await harness.context(TENANT_A, "session", "admin")
    assert await _code(_drain(harness.files.open_file(a, f.id, None))) == "file.integrity_failed"
    assert await _drain(harness.files.open_file(a, f.id, (2, 6))) == PLANTED[2:7]


async def test_pin_unpin_delete_change_the_row_and_write_their_events(
    harness: RealFilesHarness,
) -> None:
    run_a = await harness.run(TENANT_A)
    f = await harness.store(TENANT_A, OwnerRef(kind="run", id=run_a), PLANTED)
    assert (await harness.pin(f.id, tenant=TENANT_A)).pinned is True
    assert (await harness.unpin(f.id, tenant=TENANT_A)).pinned is False
    await harness.delete(f.id, tenant=TENANT_A)
    assert (await harness.get(f.id, tenant=TENANT_A)).state == "tombstoned"
    assert await _code(harness.issue_download_link(f.id, tenant=TENANT_A)) == "file.not_found"
    types = [e.type for e in await harness.events() if e.payload["file_id"] == f.id]
    assert types == [
        "file.file.stored",
        "file.file.pinned",
        "file.file.unpinned",
        "file.file.deleted",
    ]
    deleted = [e for e in await harness.events() if e.type == "file.file.deleted"]
    assert deleted[0].payload["reason"] == "requested"
    for event in await harness.events():
        assert "key" not in event.payload and "url" not in event.payload


async def test_viewer_reads_but_cannot_write_pin_or_delete(harness: RealFilesHarness) -> None:
    run_a = await harness.run(TENANT_A)
    owner = OwnerRef(kind="run", id=run_a)
    f = await harness.store(TENANT_A, owner, PLANTED)
    viewer = await harness.context(TENANT_A, "session", "viewer")
    files = harness.files
    assert (await files.get_file(viewer, f.id)).id == f.id
    assert (await files.issue_download_link(viewer, f.id)).method == "GET"
    assert await _code(files.create_file(viewer, owner, "x", "text/plain", 1)) == "auth.forbidden"
    assert await _code(files.pin_file(viewer, f.id)) == "auth.forbidden"
    assert await _code(files.delete_file(viewer, f.id)) == "auth.forbidden"


async def test_link_secret_never_stored_and_link_points_at_the_api(
    harness: RealFilesHarness,
) -> None:
    run_a = await harness.run(TENANT_A)
    f = await harness.store(TENANT_A, OwnerRef(kind="run", id=run_a), PLANTED)
    link = await harness.issue_download_link(f.id, tenant=TENANT_A)
    secret = harness.link_secret(link)
    from tests.dbsupport import admin

    with admin(harness.database) as c:
        dumped = c.execute("SELECT row_to_json(l)::text FROM m18_files.file_links l").fetchall()
    assert dumped and all(secret not in row[0] for row in dumped)
    assert link.url.startswith("https://api.example.test/v1/files/")
