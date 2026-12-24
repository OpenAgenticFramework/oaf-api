# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A run reads the files of a child run it awaited (OpenAgenticFramework#37).

A workflow's agent node starts an awaited child run per item, and the child's answer or artifact is
a file of the child. A box step after the node reads it with the workflow run's own credential, so
M18 lets a run read, and only read, the files of a run whose parent it is and which it awaited (M9
answers that, under the caller's credential). Every refusal is paired with the admitted call.
"""

from collections.abc import AsyncIterator
from pathlib import Path

import pytest
from oaf_kernel.contracts.m18_files import GetFile, IssueDownloadLink, OwnerRef
from oaf_kernel.db import bind_credential
from oaf_kernel.errors import ApiError
from oaf_kernel.pagination import PageParams
from oaf_kernel.testing.m18_files import TENANT_A, TENANT_B

from tests.dbsupport import Install
from tests.m18.internal_harness import RealFilesInternalHarness

ANSWER = b"an answer too long for an event payload " * 2000


@pytest.fixture
async def harness(
    install: Install, fresh_db: str, tmp_path: Path
) -> AsyncIterator[RealFilesInternalHarness]:
    h = RealFilesInternalHarness(install, fresh_db, tmp_path, "local")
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


async def _child_file(harness: RealFilesInternalHarness, tenant: str, child: str) -> str:
    owner = OwnerRef(kind="run", id=child)
    stored = await harness.store(tenant, owner, ANSWER, kind="run", run_id=child)
    return stored.id


async def test_a_run_reads_the_files_of_its_awaited_child(
    harness: RealFilesInternalHarness,
) -> None:
    files = harness.files
    parent = await harness.run(TENANT_A)
    child = await harness.run(TENANT_A, parent=parent)
    answer = await _child_file(harness, TENANT_A, child)
    ctx = await harness._run_context(TENANT_A, parent)

    assert (await files.get_file(ctx, answer)).owner == OwnerRef(kind="run", id=child)
    link = await files.issue_download_link(ctx, answer)
    assert (await harness.http.get(link.url)).content == ANSWER
    assert b"".join([c async for c in files.open_file(ctx, answer, None)]) == ANSWER
    listed = await files.list_files(ctx, OwnerRef(kind="run", id=child), PageParams())
    assert [f.id for f in listed.items] == [answer]


async def test_a_run_hands_its_awaited_childs_file_to_another_child(
    harness: RealFilesInternalHarness,
) -> None:
    """oaf-orchestrator#40: one agent step's file goes on to the next. A child the run did not wait
    for is not its to hand on."""
    files = harness.files
    parent = await harness.run(TENANT_A)
    first = await harness.run(TENANT_A, parent=parent)
    second = await harness.run(TENANT_A, parent=parent)
    answer = await _child_file(harness, TENANT_A, first)
    detached = await _child_file(
        harness, TENANT_A, await harness.run(TENANT_A, parent=parent, awaited=False)
    )
    ctx = await harness._run_context(TENANT_A, parent)
    second_ctx = await harness._run_context(TENANT_A, second)
    assert await _code(files.get_file(second_ctx, answer)) == "file.not_found"
    assert await _code(files.grant_run_files(ctx, second, (detached,))) == "file.not_found"
    await files.grant_run_files(ctx, second, (answer,))
    assert (await files.get_file(second_ctx, answer)).id == answer
    assert await _code(files.get_file(second_ctx, detached)) == "file.not_found"


async def test_a_run_reads_no_other_runs_files(harness: RealFilesInternalHarness) -> None:
    files = harness.files
    parent = await harness.run(TENANT_A)
    child = await harness.run(TENANT_A, parent=parent)
    ctx = await harness._run_context(TENANT_A, parent)
    # The control: its own awaited child's file is read.
    assert (await files.get_file(ctx, await _child_file(harness, TENANT_A, child))).size

    # A sibling: another run's awaited child, in the same tenant.
    other = await harness.run(TENANT_A)
    sibling = await _child_file(harness, TENANT_A, await harness.run(TENANT_A, parent=other))
    # A child it started and did not wait for.
    detached = await _child_file(
        harness, TENANT_A, await harness.run(TENANT_A, parent=parent, awaited=False)
    )
    # A grandchild: its child's awaited child.
    grandchild = await _child_file(harness, TENANT_A, await harness.run(TENANT_A, parent=child))
    # Another run of the tenant, with no parent at all.
    unrelated = await _child_file(harness, TENANT_A, other)
    for file_id in (sibling, detached, grandchild, unrelated):
        assert await _code(files.get_file(ctx, file_id)) == "file.not_found"
        assert await _code(files.issue_download_link(ctx, file_id)) == "file.not_found"
    for owner in (other,):
        listing = files.list_files(ctx, OwnerRef(kind="run", id=owner), PageParams())
        assert await _code(listing) == "file.owner_not_found"

    # Upward: the child reads none of its parent's files.
    own = await _child_file(harness, TENANT_A, parent)
    child_ctx = await harness._run_context(TENANT_A, child)
    assert await _code(files.get_file(child_ctx, own)) == "file.not_found"


async def test_a_child_file_stays_behind_the_tenant_wall(
    harness: RealFilesInternalHarness,
) -> None:
    parent = await harness.run(TENANT_A)
    answer = await _child_file(harness, TENANT_A, await harness.run(TENANT_A, parent=parent))
    crossing = await harness._run_context(TENANT_B, await harness.run(TENANT_B))
    assert await _code(harness.files.get_file(crossing, answer)) == "file.not_found"
    # The control: the parent in its own tenant reads it.
    ctx = await harness._run_context(TENANT_A, parent)
    assert (await harness.files.get_file(ctx, answer)).id == answer


async def test_reading_a_child_file_is_all_a_parent_may_do_with_it(
    harness: RealFilesInternalHarness,
) -> None:
    files = harness.files
    parent = await harness.run(TENANT_A)
    child = await harness.run(TENANT_A, parent=parent)
    answer = await _child_file(harness, TENANT_A, child)
    ctx = await harness._run_context(TENANT_A, parent)
    assert (await files.get_file(ctx, answer)).id == answer

    owner = OwnerRef(kind="run", id=child)
    pending, _ = await harness.create(TENANT_A, owner, max_size=4)
    assert await _code(files.issue_upload_link(ctx, pending.id)) == "file.not_found"
    assert await _code(files.delete_file(ctx, answer)) == "file.not_found"
    created = files.create_file(ctx, owner, "x.txt", "text/plain", 4)
    assert await _code(created) == "file.owner_not_found"
    assert await _code(files.set_owner_expiry(ctx, owner, None)) == "file.owner_not_found"
    assert (await harness.get(answer, tenant=TENANT_A)).state == "stored"


async def test_the_internal_listener_stays_on_the_callers_own_run(
    harness: RealFilesInternalHarness,
) -> None:
    """``FilesInternalV1`` is narrowed to the caller's own run whatever the in-process rule
    admits: the parent reads its child's file through the API, never through the listener."""
    parent = await harness.run(TENANT_A)
    answer = await _child_file(harness, TENANT_A, await harness.run(TENANT_A, parent=parent))
    ctx = await harness.run_context(TENANT_A, parent)
    assert (await harness.files.get_file(ctx, answer)).id == answer
    api = harness.internal()
    with bind_credential(ctx):
        assert await _code(api.get_file(GetFile(file_id=answer))) == "file.not_found"
        link = api.issue_download_link(IssueDownloadLink(file_id=answer))
        assert await _code(link) == "file.not_found"
