# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``M18FilesSuite`` against the real M18 (``tests/m18/harness.py``): oaf-api#29, part one, and
oaf-api#30 (retention, sweeps, the tenant byte purge, installation objects).

The suite runs once per object store this part ships: the kernel's ``FakeObjectStore`` (which
enforces the adapter wall exactly as the contract states it) and the local-disk adapter. The
S3-compatible adapter is remaining on the issue, and so is its third run.

``BUILT`` lists what these parts build -- storage, segment encryption, links (mint, redeem,
download, upload, completion), owners, retention, the sweep, the tenant byte purge and its health,
installation objects, and the database-level names about them. Every other name is deselected by
``tests/contract/conftest.py``, never skipped. Not built, and why:

* backup and restore (``backup_objects``, ``restore_objects``, the restore drill): remaining on
  oaf-api#29 with M17's backup command;
* a run credential reaches its own run's files only; the owners its version pins name are not
  read yet (``M09.get_run_pins``), so nothing beyond its own run is reachable under one;
* ``test_file_link_admitted_only_for_its_file_row_and_its_outbox_rows`` issues an upload link
  for a file already stored, which section 3 refuses (``file.already_uploaded``); the same walls
  are asserted on a pending file in ``tests/m18/test_link_walls.py``;
* ``test_job_credential_admitted_only_on_listed_tables`` selects from the outbox under a job,
  and no login reads an outbox table but its reader definer (R38, ``tests/events``); the job's
  read of ``files`` and its refusal on ``file_links`` and the tombstones are in
  ``tests/m18/test_link_walls.py``;
* ``test_put_file_link_writes_only_its_file_row_and_its_outbox_rows_and_no_audit_directly`` does
  the same, and names
  ``m13_observability.audit``, which no migration creates, so it is refused whatever the walls
  say; the pull request records what the real table admits.
"""

from collections.abc import AsyncIterator
from pathlib import Path

import pytest
from oaf_kernel.testing.m18_files import M18FilesSuite

from tests.dbsupport import Install
from tests.m18.harness import RealFilesHarness

BUILT = frozenset(
    {
        # the metadata row is the gate (ADR 0006 rule 1)
        "test_link_for_another_tenants_file_refused",
        "test_wrong_file_id_not_found_before_storage_call",
        "test_no_operation_takes_object_key_from_caller",
        # encryption (rule 2)
        "test_object_encrypted_with_per_file_key",
        "test_segment_moved_reordered_or_truncated_fails_to_decrypt",
        "test_other_tenants_ciphertext_does_not_decrypt",
        # links (rule 6; R27; T9)
        "test_link_expires_at_its_time",
        "test_link_lifetime_capped_at_15_minutes",
        "test_link_bound_to_file_method_and_tenant",
        "test_link_id_is_random_uuid",
        "test_link_redemption_needs_the_link_secret_inside_the_definer",
        "test_link_redemption_grants_one_file_and_method_and_returns_no_tenant",
        "test_link_dies_when_issuing_credential_is_revoked",
        "test_issuing_credential_id_comes_from_the_credential_in_scope",
        "test_download_is_attachment_with_nosniff",
        "test_no_presigned_bucket_url_is_ever_issued",
        "test_upload_link_enforces_max_size",
        "test_upload_of_wrong_size_refused_with_size_mismatch",
        "test_upload_link_stores_file_emits_stored_event_and_audits",
        "test_put_link_redeemed_once",
        "test_complete_link_upload_accepts_only_the_links_own_credential_across_transactions",
        # owners and permissions
        "test_run_credential_files_only_for_own_run",
        "test_run_file_visible_only_to_who_may_see_the_run",
        "test_owner_kinds_for_templates_exports_and_packages_are_accepted",
        "test_unknown_owner_kind_refused_with_owner_kind_invalid",
        # the adapter's wall (rule 4)
        "test_adapter_refuses_when_tenants_disagree",
        "test_adapter_refuses_key_outside_tenant_prefix",
        "test_local_disk_refuses_dotdot_and_symlinks",
        # the database-level names
        "test_job_credential_refused_by_tables_that_do_not_admit_it",
        "test_redeem_definer_has_no_grant_outside_m18_files",
        "test_link_lookup_role_has_select_on_file_links_only",
        "test_file_link_credential_refused_by_rls_on_every_other_table_and_row",
        # oaf-api#30: delete, retention and the sweep (rules 3, 4, 5, 9)
        "test_delete_tombstones_and_bytes_survive_grace",
        "test_sweep_deletes_bytes_and_key_after_grace",
        "test_sweep_keeps_key_or_object_with_row_or_tombstone",
        "test_sweep_removes_orphan_key_and_object",
        "test_retention_deletes_unpinned_files_with_run",
        "test_pinned_file_survives_retention",
        "test_sweep_runs_under_job_credential_only",
        # oaf-api#30: the tenant byte purge (rule 10) and its health
        "test_tenant_purge_only_after_grace_and_without_tenant_row",
        "test_tenant_purge_never_touches_installation_prefix",
        "test_failed_purge_records_error_and_alerts_after_grace_plus_one_day",
        "test_stalled_purge_emits_installation_event",
        "test_purge_health_has_no_tenant_data",
        "test_tombstoned_tenant_id_refused_at_creation",
        # oaf-api#30: installation scope (rule 8)
        "test_installation_object_served_only_to_pinning_run",
        "test_tenant_credential_cannot_write_installation_scope",
    }
)


class TestM18FilesFakeStore(M18FilesSuite):
    @pytest.fixture
    async def harness(
        self, install: Install, fresh_db: str, tmp_path: Path
    ) -> AsyncIterator[RealFilesHarness]:
        h = RealFilesHarness(install, fresh_db, tmp_path, "fake")
        await h.start()
        try:
            yield h
        finally:
            await h.close()


class TestM18FilesLocalDisk(M18FilesSuite):
    @pytest.fixture
    async def harness(
        self, install: Install, fresh_db: str, tmp_path: Path
    ) -> AsyncIterator[RealFilesHarness]:
        h = RealFilesHarness(install, fresh_db, tmp_path, "local")
        await h.start()
        try:
            yield h
        finally:
            await h.close()
