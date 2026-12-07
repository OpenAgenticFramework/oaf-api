# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``M05ApiCatalogueSuite`` against the real API catalogue (OpenAgenticFramework#598, part B),
over ``tests/m05/catalogue_harness.py``.

**``BUILT``** names the suite tests this repository runs; the others are deselected by name
(``tests/contract/conftest.py``), never skipped or weakened:

* The shipped GitHub entry and its negative control are ``DEFERRED`` in the kernel; they run here
  as ``tests/m05/test_api_catalogue_shipped.py``.
"""

from collections.abc import AsyncIterator
from pathlib import Path

import pytest
from oaf_kernel.testing.m05_tools import M05ApiCatalogueSuite

from tests.dbsupport import Install
from tests.m05.catalogue_harness import RealCatalogueHarness

BUILT = frozenset(
    {
        # The tool ids are the kernel's imported_tool_id spelling (oaf-kernel#295), which is
        # this repository's mcp_tool_id.
        "test_catalogue_import_is_one_import_per_entry_and_connection_and_extends_its_operations",
        "test_catalogue_import_of_a_public_operation_needs_no_connection",
        "test_catalogue_import_of_a_private_operation_without_a_connection_is_connection_required",
        "test_catalogue_import_extension_after_a_digest_change_is_refused_unless_it_names_every_held_operation",
        "test_imported_tool_descriptor_carries_its_http_call_and_document_digest",
        "test_find_tools_reads_keywords_and_a_plural_matches_its_singular",
        "test_catalogue_entry_disabled_by_an_admin_is_hidden_and_refuses_import",
        "test_catalogue_settings_refused_for_a_builder_an_api_key_and_a_run",
        "test_catalogue_import_from_an_assistant_run_needs_its_approved_action_once",
        "test_catalogue_import_retry_after_consume_finishes_without_a_second_approval",
        "test_catalogue_import_refused_consume_imports_nothing",
        "test_catalogue_import_already_used_action_of_another_request_imports_nothing",
        "test_catalogue_import_retry_after_the_entry_changed_revision_or_digest_imports_nothing",
        # The claim row locked FOR UPDATE and rechecked: two concurrent calls, one import.
        "test_catalogue_import_two_concurrent_calls_with_one_action_import_once",
        "test_approval_view_first_build_eligible_only_for_an_enabled_connection_free_read_only_import",
        "test_find_tools_matches_any_word_and_ranks_by_words_matched",
        "test_find_tools_with_general_lists_the_web_tools_on_the_first_page_after_a_full_page_of_matches",
    }
)


class TestM05ApiCatalogueReal(M05ApiCatalogueSuite):
    @pytest.fixture
    async def harness(
        self, install: Install, fresh_db: str, tmp_path: Path
    ) -> AsyncIterator[RealCatalogueHarness]:
        h = RealCatalogueHarness(install, fresh_db, tmp_path / "master-keys")
        await h.start()
        try:
            yield h
        finally:
            await h.close()
