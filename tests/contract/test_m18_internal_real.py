# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``M18FilesInternalSuite`` against the real M18 over the real internal listener (oaf-kernel#181).

``tests/m18/internal_harness.py`` calls ``FilesInternalV1`` as service ``runner`` under a real
``run`` credential, through ``build_internal_app`` with M18 mounted by the production ``mount``, and
redeems the links on the real content routes. It runs once, on the local-disk adapter: the
operations store no bytes themselves, and the store is exercised by ``M18FilesSuite`` on both.

``BUILT`` is every name of the suite at kernel 9d9fc79, so a name a later kernel adds is deselected
by ``tests/contract/conftest.py`` until a ticket turns it on, never run unbuilt and never skipped.
"""

from collections.abc import AsyncIterator
from pathlib import Path

import pytest
from oaf_kernel.testing.m18_files import M18FilesInternalSuite

from tests.dbsupport import Install
from tests.m18.internal_harness import RealFilesInternalHarness

BUILT = frozenset(
    {
        "test_runner_stores_and_reads_back_a_file_of_its_own_run",
        "test_runner_file_of_another_tenant_is_not_found",
        "test_runner_file_of_another_run_is_not_found",
        "test_runner_file_owner_comes_from_the_credential",
        "test_runner_file_expires_with_its_run",
        "test_runner_links_die_with_the_run_credential",
        "test_runner_upload_takes_exactly_the_declared_size",
        "test_runner_upload_link_is_redeemed_once",
        "test_runner_files_admit_only_a_run_credential",
        # oaf-box#16: a person's start hands the files of a run's input to that run.
        "test_a_person_hands_a_file_of_the_run_input_to_that_run",
        "test_a_grant_of_a_file_the_person_cannot_read_grants_nothing",
        # oaf-orchestrator#40: and a parent run hands a child only what it may read itself.
        "test_a_run_hands_on_only_a_file_it_may_read",
    }
)


class TestM18FilesInternal(M18FilesInternalSuite):
    @pytest.fixture
    async def harness(
        self, install: Install, fresh_db: str, tmp_path: Path
    ) -> AsyncIterator[RealFilesInternalHarness]:
        h = RealFilesInternalHarness(install, fresh_db, tmp_path, "local")
        await h.start()
        try:
            yield h
        finally:
            await h.close()
