# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M18's walls and definers beyond the suite's names (oaf-api#29), each refusal paired with the
same statement admitted, so a wall that refused everybody could not pass.

* a ``PUT`` link's credential updates its own pending file's row and no other, and inserts outbox
  rows about its own file and no other (contract M18 section 1; the suite's
  ``test_file_link_admitted_only_for_its_file_row_and_its_outbox_rows`` asks the same on a stored
  file, which section 3 does not issue an upload link for);
* a ``GET`` link's credential reads its file's row and updates nothing;
* ``oaf.complete_link_upload`` refuses a session, refuses another link's id, and completes only
  its own link's pending file;
* the link row's issuer and secret hash are never readable by the API, and its expiry is never
  later than fifteen minutes after issue, whatever is written.
"""

from collections.abc import AsyncIterator
from pathlib import Path

import pytest
from oaf_kernel.contracts.m18_files import OwnerRef
from oaf_kernel.testing.m01_identity import DbRefused
from oaf_kernel.testing.m18_files import TENANT_A

from tests.dbsupport import Install, admin
from tests.m18.harness import RealFilesHarness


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


async def _owner(harness: RealFilesHarness) -> OwnerRef:
    return OwnerRef(kind="run", id=await harness.run(TENANT_A))


async def test_put_link_updates_its_own_pending_row_and_no_other(harness: RealFilesHarness) -> None:
    owner = await _owner(harness)
    mine, link = await harness.create(TENANT_A, owner, max_size=4)
    other, _ = await harness.create(TENANT_A, owner, max_size=4)
    redeemed = (await harness.redeem(link)).credential
    rename = "UPDATE m18_files.files SET name = 'planted' WHERE id = :id"
    assert await harness.as_credential(redeemed, rename, {"id": other.id}) == 0
    assert await harness.as_credential(redeemed, rename, {"id": mine.id}) == 1
    seen = await harness.as_credential(redeemed, "SELECT id FROM m18_files.files", None)
    assert seen == [mine.id]


async def test_put_link_writes_outbox_rows_about_its_own_file_only(
    harness: RealFilesHarness,
) -> None:
    owner = await _owner(harness)
    mine, link = await harness.create(TENANT_A, owner, max_size=4)
    other, _ = await harness.create(TENANT_A, owner, max_size=4)
    redeemed = (await harness.redeem(link)).credential
    insert = (
        "INSERT INTO m18_files.outbox (tenant_id, file_id, type, payload) "
        "VALUES (oaf.current_tenant(), :id, 'file.file.stored', '{}'::jsonb)"
    )
    with pytest.raises(DbRefused):
        await harness.as_credential(redeemed, insert, {"id": other.id})
    assert await harness.as_credential(redeemed, insert, {"id": mine.id}) == 1


async def test_get_link_reads_its_row_and_updates_nothing(harness: RealFilesHarness) -> None:
    owner = await _owner(harness)
    stored = await harness.store(TENANT_A, owner, b"planted")
    redeemed = (
        await harness.redeem(await harness.issue_download_link(stored.id, tenant=TENANT_A))
    ).credential
    seen = await harness.as_credential(redeemed, "SELECT id FROM m18_files.files", None)
    assert seen == [stored.id]
    rename = "UPDATE m18_files.files SET name = 'planted' WHERE id = :id"
    assert await harness.as_credential(redeemed, rename, {"id": stored.id}) == 0
    # And a session of the same tenant, for the pairing: the wall admits it.
    session = await harness.context(TENANT_A, "session", "admin")
    assert await harness._as(harness.engine, session, rename, {"id": stored.id}) == 1


async def test_complete_link_upload_refuses_a_session_and_another_links_id(
    harness: RealFilesHarness,
) -> None:
    owner = await _owner(harness)
    _, link = await harness.create(TENANT_A, owner, max_size=4)
    _, other_link = await harness.create(TENANT_A, owner, max_size=4)
    redeemed = (await harness.redeem(link)).credential
    complete = "SELECT oaf.complete_link_upload(:l, 4, :d)"
    digest = "0" * 64
    session = await harness.context(TENANT_A, "session", "admin")
    other_id = harness.link_id(other_link)
    own_id = harness.link_id(link)
    from oaf_kernel.ids import to_uuid

    with pytest.raises(DbRefused, match="file.link_invalid"):
        await harness._as(
            harness.engine, session, complete, {"l": to_uuid(own_id, "lnk"), "d": digest}
        )
    with pytest.raises(DbRefused, match="file.link_invalid"):
        await harness.as_credential(
            redeemed, complete, {"l": to_uuid(other_id, "lnk"), "d": digest}
        )
    # Its own link, before it has claimed the upload: there is no write of its to complete.
    with pytest.raises(DbRefused, match="file.link_invalid"):
        await harness.as_credential(redeemed, complete, {"l": to_uuid(own_id, "lnk"), "d": digest})
    # The pairing: claimed, its own link completes, and only once.
    pending_id = harness._parts(link)[0]
    await harness.files._claim(redeemed.ctx, to_uuid(pending_id, "fil"))
    await harness.as_credential(redeemed, complete, {"l": to_uuid(own_id, "lnk"), "d": digest})
    with pytest.raises(DbRefused, match="file.already_uploaded"):
        await harness.as_credential(redeemed, complete, {"l": to_uuid(own_id, "lnk"), "d": digest})


async def test_link_rows_hide_issuer_and_secret_hash_and_cap_expiry(
    harness: RealFilesHarness,
) -> None:
    owner = await _owner(harness)
    stored = await harness.store(TENANT_A, owner, b"planted")
    await harness.issue_download_link(stored.id, tenant=TENANT_A)
    session = await harness.context(TENANT_A, "session", "admin")
    for column in ("issuing_credential_id", "secret_hash"):
        with pytest.raises(DbRefused) as refused:
            await harness._as(
                harness.engine, session, f"SELECT {column} FROM m18_files.file_links", None
            )
        assert refused.value.privilege
    assert await harness._as(harness.engine, session, "SELECT id FROM m18_files.file_links", None)
    with admin(harness.database) as c, pytest.raises(Exception, match="check constraint"):
        c.execute("UPDATE m18_files.file_links SET expires_at = created_at + interval '16 minutes'")


async def test_a_job_reads_files_and_nothing_else_here(harness: RealFilesHarness) -> None:
    """README C5 for this module, as the worker reaches it: a job reads ``files`` (its tenant's
    rows), and ``file_links``, the outbox and the tombstones are refused by privilege. The worker
    reads no outbox table at all; events leave only through A76."""
    owner = await _owner(harness)
    stored = await harness.store(TENANT_A, owner, b"planted")
    assert await harness.db("job", "SELECT id FROM m18_files.files", None) == [stored.id]
    for table in ("file_links", "outbox", "tenant_tombstones"):
        with pytest.raises(DbRefused) as refused:
            await harness.db("job", f"SELECT count(*) FROM m18_files.{table}", None)
        assert refused.value.privilege, table
