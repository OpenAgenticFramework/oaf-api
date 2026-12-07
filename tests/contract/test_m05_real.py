# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``M05ToolsSuite`` against the real M5 subset (``tests/m05/harness.py``), slice 2's S12.

Every slice 2 name of the suite runs and none is skipped. The catalogue is the shipped static one,
the connections are ``PostgresConnections`` over ``m05_tools`` with the real vault, M1's real
``authorize`` and real run scopes.

Since oaf-api#41 the catalogue is ``PostgresToolCatalogue`` and the harness adds the real trust
policy over M3's installation root and the real extension install (``RealToolsHarness``).

**``BUILT``** (oaf-api#39). oaf-kernel#167 (phase 3 Task 0b) wrote every other section 7 name into
the suite and took them out of the kernel's ``DEFERRED``, so they would run here against a service
that does not have them yet. They are deselected by name until the task that builds each turns it
on (the registry, trust and install oaf-api#41, connections oaf-api#42, OAuth oaf-api#43, MCP
oaf-api#44): never skipped, never weakened. The schema's own half of
``test_job_credential_admitted_only_on_listed_tables`` runs at the database in
``tests/db/test_m05_schema.py``; the suite's reads each table as the API login under a job.
"""

from collections.abc import AsyncIterator
from pathlib import Path

import pytest
from oaf_kernel.testing.m05_tools import M05ToolsSuite

from tests.dbsupport import Install
from tests.m05.harness import RealToolsHarness

# The names the real module has built; every other name of the suite is deselected
# (``tests/contract/conftest.py``). Slice 2's six, then oaf-api#41's: the registry's pins and
# offers, the install, the trust policy, and the approval rule (the kernel's own function, read
# over this catalogue's descriptors); then oaf-api#42's connection names; then oaf-api#44's MCP
# names; then oaf-api#43's OAuth names, the token requests through ``RunnerTokenEndpoint`` over
# the kernel's in-memory ``oaf-runner`` (oaf-kernel#186, #188), and since oaf-kernel#188
# ``test_oauth_callback_credential_reaches_only_its_flows_secrets``, which probes the credential
# after A39 and before the store (``oauth_consume``). Two names are still held back, each owned
# elsewhere:
#
# * ``test_assistant_run_credential_lists_tools_and_connections_only_within_allowed_operations``:
#   the meta assistant's on-behalf-of run on the catalogue and connection reads (R12, R20), which
#   waits on the M15 lane (oaf-api#52); this harness has no ``assistant_context`` yet.
# * ``test_job_credential_admitted_only_on_listed_tables``: it reads ``m05_tools.outbox`` as an
#   application login under a job, and no application login reads an outbox (R38;
#   ``tests/db/test_m05_schema.py`` pins that the API login only inserts there), the same
#   contradiction M13's suite has (oaf-kernel#154). The wall's half is the schema test of the same
#   name, through a reader holding every grant, so the wall alone decides.
BUILT = frozenset(
    {
        "test_check_usable_refuses_without_use_permission",
        "test_connection_never_returns_secret_value",
        "test_describe_tool_returns_all_manifest_fields",
        "test_pin_tools_refuses_unknown_version",
        "test_route_specs_carry_handles_not_values",
        "test_tool_and_connection_errors_have_en_and_es",
        # oaf-api#41: catalogue and pins.
        "test_pin_tools_is_stable_after_newer_version_registered",
        "test_newer_versions_offers_without_changing_pin",
        # oaf-api#41: install (ADR 0002 rule 4).
        "test_install_refuses_bad_signature",
        "test_install_refuses_tampered_payload",
        "test_install_refuses_symlink_hardlink_device_and_dotdot_entries",
        "test_install_refuses_same_version_different_digest",
        "test_install_refuses_untrusted_publisher",
        "test_install_refuses_a_tool_that_shadows_a_builtin",
        "test_install_refuses_a_tool_owned_by_another_publisher",
        "test_install_runs_no_package_code",
        # oaf-api#41: the approval rule over the catalogue's descriptors.
        "test_approval_required_by_default_for_write_act",
        "test_approval_off_is_overridden_after_untrusted_input",
        "test_safe_after_untrusted_keeps_approval_off",
        "test_read_tool_never_requires_approval",
        # oaf-api#41: the trust policy (R15, R5).
        "test_trust_policy_defaults_to_own_root_and_platform_publisher",
        "test_trust_changes_need_operator_and_are_audited_in_installation_stream",
        "test_revocation_list_is_root_signed_and_refuses_revoked_key",
        # oaf-api#42: connections.
        "test_connection_create_stores_secret_through_vault",
        "test_see_settings_without_use_permission_is_refused_at_publish",
        # ``test_enters_box_needs_tenant_admin`` and
        # ``test_check_bindable_refuses_enters_box_on_remote_runner`` are held back since
        # OpenAgenticFramework#668: both mark a connection of a kind that can enter the box, and
        # no shipped kind can any more (``imap_smtp`` is brokered over the mail routes). They
        # still run against the kernel's fake. The real module's answers for the one kind that
        # could are ``test_imap_smtp_cannot_enter_the_box_and_is_bindable_on_a_remote_runner``
        # and ``test_enters_box_is_a_tenant_admins_both_ways`` (``tests/m05``). M05 amendment of
        # 2026-12-02 (OpenAgenticFramework#722) point 4.
        "test_report_needs_attention_emits_event",
        "test_builder_with_only_use_cannot_add_secret_host",
        "test_get_connection_accepts_watcher_job_credential",
        # oaf-api#44: MCP servers, the catalogue's two names that import one, and the audit name
        # that registers one.
        "test_find_tools_lists_builtin_and_tenant_tools",
        "test_find_tools_never_shows_another_tenants_imports",
        "test_mcp_refresh_creates_new_versions_and_keeps_old",
        "test_mcp_registration_refuses_private_loopback_link_local_metadata_and_internal_addresses",
        "test_mcp_refused_and_unreachable_answer_the_same_error",
        "test_mcp_registration_refuses_connection_secret_for_host_outside_secret_hosts",
        "test_every_change_is_audited",
        # oaf-api#43: OAuth (R28, R6).
        "test_oauth_callback_refuses_unknown_or_expired_state",
        "test_oauth_callback_state_is_single_use",
        "test_oauth_callback_credential_reaches_only_its_flows_secrets",
        "test_oauth_callback_credential_revoked_after_token_store",
        "test_oauth_code_exchange_goes_through_proxy_in_oauth_exchange_mode_without_tenant_credential",
        "test_oauth_refresh_runs_as_job_credential",
        "test_due_oauth_refreshes_enqueue_one_job_per_expiring_connection",
        "test_platform_side_fetches_go_only_through_proxy_fetch",
        # oaf-api#554 (M05 amendment of 2026-11-20, oaf-runner#5): ``RouteSpec.auth``.
        "test_route_specs_name_auth_oauth_or_api_key_for_every_route",
        "test_route_spec_without_auth_does_not_validate",
    }
)


class TestM05ToolsReal(M05ToolsSuite):
    @pytest.fixture
    async def harness(
        self, install: Install, fresh_db: str, tmp_path: Path
    ) -> AsyncIterator[RealToolsHarness]:
        h = RealToolsHarness(install, fresh_db, tmp_path / "master-keys", tmp_path / "files")
        await h.start()
        try:
            yield h
        finally:
            await h.close()
