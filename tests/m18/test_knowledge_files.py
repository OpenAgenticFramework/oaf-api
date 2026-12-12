# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A run downloads a knowledge file its run does not own only when M6 says it is building the set
that file is in (oaf-api#107). What M6 answers is ``tests/m06/test_knowledge.py``'s subject."""

from collections.abc import AsyncIterator
from pathlib import Path

import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m18_files import OwnerRef
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import new_id
from oaf_kernel.testing.m18_files import TENANT_A, TENANT_B

from tests.dbsupport import Install
from tests.m18.harness import RealFilesHarness

DATA = b"a returns policy"


class Building:
    """M6's answer: the one run that is building a set with the one file in it."""

    def __init__(self, run_id: str, file_id: str) -> None:
        self.pair = (run_id, file_id)

    async def ingestion_reads(self, ctx: TenantContext, run_id: str, file_id: str) -> bool:
        return (run_id, file_id) == self.pair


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


async def test_the_ingestion_run_downloads_its_source_and_no_other_run_does(
    harness: RealFilesHarness,
) -> None:
    files = harness.files
    agent = OwnerRef(kind="agent", id=new_id("agt"))
    source = await harness.store(TENANT_A, agent, DATA)
    sibling = await harness.store(TENANT_A, agent, DATA)
    ingestion = await harness._run_context(TENANT_A, await harness.run(TENANT_A))
    ordinary = await harness._run_context(TENANT_A, await harness.run(TENANT_A))
    # Nothing bound: the refusal every run got before.
    assert await _code(files.issue_download_link(ingestion, source.id)) == "file.not_found"

    files.use_knowledge(Building(ingestion.actor.id, source.id))
    link = await files.issue_download_link(ingestion, source.id)
    assert (await harness.http.get(link.url)).content == DATA
    assert await _code(files.issue_download_link(ingestion, sibling.id)) == "file.not_found"
    assert await _code(files.issue_download_link(ordinary, source.id)) == "file.not_found"
    assert await _code(files.issue_download_link(ingestion, "not-a-file")) == "file.not_found"
    # Downloading is all it may do with a file it does not own.
    assert await _code(files.get_file(ingestion, source.id)) == "file.not_found"
    assert await _code(files.issue_upload_link(ingestion, source.id)) == "file.not_found"

    # The same run id under another tenant's credential does not cross the tenant wall, even
    # with M6 answering yes.
    crossing = await harness._run_context(TENANT_B, await harness.run(TENANT_B))
    files.use_knowledge(Building(crossing.actor.id, source.id))
    assert await _code(files.issue_download_link(crossing, source.id)) == "file.not_found"
