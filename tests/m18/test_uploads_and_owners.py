# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Review round 1 on oaf-api#388: one live upload per file, owners checked by their own module's
read action, a malformed redemption that spends nothing, one link-signing key for every replica,
and the 206's ``Content-Range``. Each refusal is paired with the same call admitted."""

import asyncio
import hashlib
from collections.abc import AsyncIterator
from pathlib import Path

import pytest
from oaf_kernel.contracts.m18_files import OwnerRef
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import to_uuid
from oaf_kernel.pagination import PageParams
from oaf_kernel.testing.m18_files import TENANT_A

from oaf_api.m18_files import service
from oaf_api.m18_files.service import ACTIONS
from tests.dbsupport import Install, admin
from tests.m18.harness import RealFilesHarness, query_of

ONE = b"first upload!!"
TWO = b"second upload!"  # the same length: both are the declared size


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


async def _owner(harness: RealFilesHarness) -> OwnerRef:
    return OwnerRef(kind="run", id=await harness.run(TENANT_A))


async def test_two_upload_links_of_one_file_one_upload_wins(harness: RealFilesHarness) -> None:
    owner = await _owner(harness)
    pending, first = await harness.create(TENANT_A, owner, max_size=len(ONE))
    second = await harness.issue_upload_link(pending.id, tenant=TENANT_A)
    a, b = await harness.redeem(first), await harness.redeem(second)
    assert a.error_code is None and b.error_code is None
    results = await asyncio.gather(
        harness.complete_upload(a, pending.id, ONE),
        harness.complete_upload(b, pending.id, TWO),
        return_exceptions=True,
    )
    won = [r for r in results if not isinstance(r, BaseException)]
    lost = [r for r in results if isinstance(r, ApiError)]
    assert len(won) == 1 and [e.code for e in lost] == ["file.already_uploaded"], results
    stored = await harness.read(pending.id, tenant=TENANT_A)
    assert stored in (ONE, TWO)
    with admin(harness.database) as c:
        row = c.execute(
            "SELECT digest FROM m18_files.files WHERE id = %s", (pending.id.removeprefix("fil_"),)
        ).fetchone()
    assert row is not None and row[0] == hashlib.sha256(stored).hexdigest()


async def test_a_claimed_upload_refuses_another_link_until_the_claim_expires(
    harness: RealFilesHarness,
) -> None:
    owner = await _owner(harness)
    pending, first = await harness.create(TENANT_A, owner, max_size=len(ONE))
    a = await harness.redeem(first)
    # The first link claims and stops before completing: its upload is in flight.
    await harness.files._claim(a.credential.ctx, to_uuid(pending.id, "fil"))
    second = await harness.issue_upload_link(pending.id, tenant=TENANT_A)
    b = await harness.redeem(second)
    assert await _code(harness.complete_upload(b, pending.id, TWO)) == "file.already_uploaded"
    # Once the claiming link has expired, a fresh link may take the file.
    with admin(harness.database) as c:
        c.execute(
            "UPDATE m18_files.file_links SET expires_at = created_at WHERE id = %s",
            (a.credential.link_id,),
        )
    third = await harness.issue_upload_link(pending.id, tenant=TENANT_A)
    c3 = await harness.redeem(third)
    stored = await harness.complete_upload(c3, pending.id, TWO)
    assert stored.state == "stored"
    assert await harness.read(pending.id, tenant=TENANT_A) == TWO


async def test_each_write_has_its_own_salt(harness: RealFilesHarness) -> None:
    """Two files, and a retried claim under one link: never the same salt, so never the same
    object key and nonce sequence."""
    owner = await _owner(harness)
    one = await harness.store(TENANT_A, owner, ONE)
    two = await harness.store(TENANT_A, owner, ONE)
    pending, link = await harness.create(TENANT_A, owner, max_size=len(ONE))
    redeemed = (await harness.redeem(link)).credential
    first = await harness.files._claim(redeemed.ctx, to_uuid(pending.id, "fil"))
    again = await harness.files._claim(redeemed.ctx, to_uuid(pending.id, "fil"))
    with admin(harness.database) as c:
        salts = [
            bytes(r[0])
            for r in c.execute(
                "SELECT object_salt FROM m18_files.files WHERE object_salt IS NOT NULL"
            ).fetchall()
        ]
    assert first != again and len(set(salts)) == len(salts) == 3
    assert one.id != two.id


async def test_owner_is_checked_with_its_own_modules_read_action(
    harness: RealFilesHarness,
) -> None:
    agent = OwnerRef(kind="agent", id="agt_" + "a" * 32)
    stored = await harness.store(TENANT_A, agent, ONE)  # an admin's session: agent.read admits it
    viewer = await harness.context(TENANT_A, "session", "viewer")
    files = harness.files
    assert await _code(files.list_files(viewer, agent, PageParams())) == "file.owner_not_found"
    assert await _code(files.get_file(viewer, stored.id)) == "file.not_found"
    assert await _code(files.issue_download_link(viewer, stored.id)) == "file.not_found"
    # The pairing: the same viewer reads a file of an owner its role can read.
    trigger = OwnerRef(kind="trigger", id="trg_" + "b" * 32)
    other = await harness.store(TENANT_A, trigger, ONE)
    assert (await files.get_file(viewer, other.id)).id == other.id
    # And an owner whose module this process has not declared is refused, never role-checked.
    bare = harness.replica(registry=ACTIONS)
    admin_ctx = await harness.context(TENANT_A, "session", "admin")
    assert await _code(bare.get_file(admin_ctx, other.id)) == "file.not_found"
    assert (await harness.files.get_file(admin_ctx, other.id)).id == other.id


async def test_a_malformed_redemption_spends_no_upload_link(harness: RealFilesHarness) -> None:
    owner = await _owner(harness)
    pending, link = await harness.create(TENANT_A, owner, max_size=len(ONE))
    query = query_of(link.url)
    flipped = ("0" if query["sig"][0] != "0" else "1") + query["sig"][1:]
    file_id = pending.id
    refused = [
        harness.files.redeem(query["link"], query["secret"], flipped, file_id, "PUT"),
        harness.files.redeem(query["link"], query["secret"], query["sig"], file_id, "GET"),
        harness.files.redeem(
            query["link"], query["secret"], query["sig"], "fil_" + "0" * 32, "PUT"
        ),
    ]
    for step in refused:
        assert await _code(step) == "file.link_invalid"
    # The link is still single use, and still unused.
    assert (await harness.redeem(link)).error_code is None
    assert (await harness.redeem(link)).error_code == "file.link_invalid"


async def test_two_replicas_accept_each_others_links(harness: RealFilesHarness) -> None:
    owner = await _owner(harness)
    stored = await harness.store(TENANT_A, owner, ONE)
    other = harness.replica()
    link = await harness.issue_download_link(stored.id, tenant=TENANT_A)
    query = query_of(link.url)
    redeemed = await other.redeem(query["link"], query["secret"], query["sig"], stored.id, "GET")
    _meta, stream = await other.serve(redeemed, stored.id)
    assert b"".join([c async for c in stream]) == ONE
    # The key is the installation's: one sealed row, opened by M3, never held in clear.
    with admin(harness.database) as c:
        rows = c.execute("SELECT sealed FROM m18_files.link_signing_key").fetchall()
    assert len(rows) == 1 and harness.signing_key._key not in bytes(rows[0][0])


async def test_a_range_response_names_its_range(harness: RealFilesHarness) -> None:
    owner = await _owner(harness)
    stored = await harness.store(TENANT_A, owner, ONE)
    link = await harness.issue_download_link(stored.id, tenant=TENANT_A)
    answer = await harness.http.get(link.url, headers={"Range": "bytes=2-100"})
    assert answer.status_code == 206
    assert answer.headers["content-range"] == f"bytes 2-{len(ONE) - 1}/{len(ONE)}"
    assert answer.content == ONE[2:]


async def test_a_late_write_after_its_claim_was_superseded_is_referenced_by_nothing(
    harness: RealFilesHarness,
) -> None:
    """Upload A claims and stalls; its link expires; B's link takes the file, writes and
    completes; then A finishes writing and tries to complete. A's bytes land at A's own path,
    which no row references, A's completion is refused, and the file still decrypts to B's."""
    owner = await _owner(harness)
    pending, first = await harness.create(TENANT_A, owner, max_size=len(ONE))
    a = (await harness.redeem(first)).credential
    file = to_uuid(pending.id, "fil")
    salt_a = await harness.files._claim(a.ctx, file)
    key_a = await harness.vault.real.create_file_key(a.ctx, pending.id)
    # A's link lapses (and the credential it minted with it); B takes the file.
    with admin(harness.database) as c:
        c.execute(
            "UPDATE m18_files.file_links SET expires_at = created_at WHERE id = %s", (a.link_id,)
        )
    second = await harness.issue_upload_link(pending.id, tenant=TENANT_A)
    b = await harness.redeem(second)
    assert (await harness.complete_upload(b, pending.id, TWO)).state == "stored"
    # A was still writing: its bytes go to its own path, and its completion is refused.
    tenant = a.ctx.tenant_id
    await harness.files._put(
        a.ctx, tenant, pending.id, key_a.key.get_secret_value(), salt_a, _one(ONE)
    )
    written = service._Metered(_one(ONE), None)
    async for _ in written.stream():
        pass
    assert await _code(harness.files._complete(a, file, salt_a, written, tenant)) == (
        "file.link_invalid"
    )
    assert await harness.read(pending.id, tenant=TENANT_A) == TWO
    keys = [k for k in await harness.object_keys() if k.endswith(pending.id)]
    assert len(keys) == 2 and any(salt_a.hex() in k for k in keys)


async def test_a_failed_upload_gives_its_claim_back(harness: RealFilesHarness) -> None:
    """A failure after the claim -- here the object store -- releases it at once: a new link
    uploads straight away, without waiting for the failed link to expire."""
    owner = await _owner(harness)
    pending, first = await harness.create(TENANT_A, owner, max_size=len(ONE))
    a = await harness.redeem(first)
    real = harness.files._put

    async def broken(*_args: object, **_kwargs: object) -> None:
        raise ApiError("file.storage_unavailable", status=503)

    harness.files._put = broken  # type: ignore[method-assign]
    try:
        assert await _code(harness.complete_upload(a, pending.id, ONE)) == (
            "file.storage_unavailable"
        )
    finally:
        harness.files._put = real  # type: ignore[method-assign]
    with admin(harness.database) as c:
        row = c.execute(
            "SELECT upload_link_id, object_salt FROM m18_files.files WHERE id = %s",
            (to_uuid(pending.id, "fil"),),
        ).fetchone()
    assert row == (None, None)
    second = await harness.issue_upload_link(pending.id, tenant=TENANT_A)
    b = await harness.redeem(second)
    assert (await harness.complete_upload(b, pending.id, TWO)).state == "stored"
    assert await harness.read(pending.id, tenant=TENANT_A) == TWO


async def _one(data: bytes) -> AsyncIterator[bytes]:
    yield data
