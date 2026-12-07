# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``M17SetupSuite`` against the real M17 (``tests/m17/harness.py``), oaf-api#18 and #242.

``BUILT`` lists the suite tests this release can run; ``tests/contract/conftest.py`` deselects
every other name **by name** and reports it as deselected. Nothing here is skipped: a skip appears
in the summary as a passing run, and a pull request that merged with a contract suite quietly not
running would be indistinguishable from one where it passed.

**Three names became eleven when A131 and A132 landed** (oaf-api#242). Everything the first-run
pair gates is on: the setup link's one use, its 24 hours, the ``setup-link`` command replacing it,
the purposes, the ``ui_origin`` recorded under the link, the first admin becoming the operator and
the owner of their first workspace, the refusal once any user exists, and the handoff code that is
not a cookie. The harness that drives them assembles M1, M2 and M3 the way the process does, so
the workspace and its owner membership are real, and ``setup-link`` is the real ``oaf-admin``
command run under ``oaf_maint`` (the harness docstring lists what still stands in). The first
workspace's tenant key is deferred to M3's key worker (coordinator ruling on oaf-api#277), which
``tests/m17/test_first_admin.py`` drives end to end on an install with no master key.

**What is still deselected is deselected for one reason: a harness step this change does not
build.** Each is listed below with the step it needs. None of them is blocked on another
repository and none is blocked on a module this release lacks -- two-factor enrolment landed with
oaf-api#265 and the operator check with oaf-api#16, and both are used by names that run here now.
"""

from collections.abc import AsyncIterator
from pathlib import Path

import pytest
from oaf_kernel.openapi_rules import is_tenant_name
from oaf_kernel.testing.m17_setup import OPERATIONS, M17SetupSuite

from tests.dbsupport import Install
from tests.m17.harness import RealM17Harness

BUILT = frozenset(
    {
        # REAL_ONLY: the wall oaf-api#18 was about. No fake can show it.
        "test_installation_tables_read_only_through_definers",
        # The operations this module serves and their inputs, read from the document it serves:
        # none of them names a tenant. A local name, because the suite's own asks for the kernel's
        # operation set exactly, which lacks ``getLastUpgradeCheck`` (see below).
        "test_served_operations_take_no_tenant_id",
        # Section 5's sixteen codes in en and es, from the kernel's catalogues.
        "test_every_error_code_has_en_and_es",
        # --- the setup link, now that something consumes it (A131, A132) ---
        "test_setup_link_works_once",
        "test_setup_link_expires_after_24_hours",
        "test_setup_link_command_prints_new_link_and_revokes_old",
        # --- the first admin ---
        "test_first_admin_ui_origin_written_under_setup_token",
        "test_first_admin_needs_no_email_verification",
        "test_first_admin_becomes_operator_and_owner_of_first_tenant",
        "test_first_admin_refused_once_any_user_exists",
        # REAL_ONLY: the fake has no HTTP layer, so it cannot show a cookie it did not set.
        "test_first_admin_login_ends_through_handoff_code_not_a_cookie_from_setup",
        # --- step 6, the runner check (oaf-api#33) ---
        # Driven through the router with the operator's session -- steps 2 to 5 over HTTP, then
        # ``runRunnerCheck`` -- against M10's declared answer (``RunnerHealthDouble``).
        "test_runner_check_reports_exact_missing_piece",
        "test_runner_check_names_every_piece_it_found",
    }
)

# --- deselected, with the harness step each one needs -----------------------------------------
#
# Every name below is driven through a step ``RealM17Harness`` raises ``NotImplementedError`` for,
# so a name turned on without its step fails saying what is missing rather than passing against a
# stand-in. The steps are M3's master key, M4's providers, the step and finish routes, the
# operator settings routes, the maintenance records and M12's CORS check -- the operator half of
# this module, which oaf-api#242 does not touch. What those routes do **is** asserted, against the
# database's own operator row, in tests/m17/test_routes.py and tests/db/test_m17_definers.py; what
# is missing is the suite's own driver for them.
#
#   test_finish_invalidates_setup_token, test_steps_complete_in_order,
#   test_two_factor_required_before_master_key_step,
#   test_master_key_and_first_installation_key_created_together,
#   test_master_key_step_done_only_after_backup_confirmed_by_upload,
#   test_provider_step_done_only_after_live_test_ok,
#   test_sign_in_step_is_skippable_and_others_are_not,
#   test_setup_status_reveals_no_tenant_or_user_data
#     -- ``complete_step``, ``finish``, ``create_master_key``, ``confirm_master_key_backup``,
#     ``installation_keys`` and ``create_provider``. The step order, what may be skipped, the
#     master-key step waiting for the confirmed backup, the provider step waiting for a passing
#     test and the status revealing nothing are in tests/m17/test_routes.py over the database's own
#     operator row, and the order and skippability again in tests/db/test_m17_definers.py.
#
#   test_recover_operator_access_resets_password_and_forces_two_factor_reenrolment,
#   test_recovery_token_cannot_create_first_admin_and_first_run_token_cannot_recover
#     -- both reach ``recover`` only after ``finish``, which needs the step and master-key steps
#     above. The recovery itself -- the new password, every session and family revoked, the
#     enrolment removed, the link spent once (on a wrong address too), and each purpose refusing
#     the other -- is driven in both directions against A132 and A135 in
#     tests/db/test_m17_first_admin.py, and through the router, with the recovered session held to
#     enrolment by the real resolver, in tests/m17/test_first_admin.py.
#
#   test_ui_origin_recorded_and_used_for_cors, test_cross_site_or_plain_http_layout_warns
#     -- ``cors_allows`` and ``operator_origins``. The CORS half is asserted in
#     tests/test_cors.py over the origins this module serves, and the four layouts in
#     tests/m17/test_routes.py.
#
#   test_operator_settings_refused_to_tenant_admin,
#   test_maintenance_records_listed_only_for_operator
#     -- ``tenant_admin``, ``set_origins``, ``list_maintenance`` and ``get_maintenance``. The
#     refusals for a signed-in non-operator and the records read are in tests/m17/test_routes.py;
#     the definers' own refusals in tests/db/test_m17_definers.py.
#
#   test_no_operation_takes_tenant_id -- **not a harness step: the kernel's operation set.** The
#     name asserts the served set equals the suite's ``OPERATIONS`` exactly, and that set (glue
#     contract M17 section 3 as written) has no ``getLastUpgradeCheck``, which this module serves
#     since oaf-api#35 (phase 2 plan Task 9d, decision D2). Every operation it does serve, phase 2's
#     ``runRunnerCheck`` included, is held to the same no-tenant rule by
#     ``test_served_operations_take_no_tenant_id`` below. It runs here unchanged once the contract
#     and the kernel's set name ``getLastUpgradeCheck``.
#
# The harness now drives the step, master-key, provider and finish routes (oaf-api#33 built them
# for step 6), so the names above that wait only on those steps can be turned on by the ticket
# that settles the rest: ``test_steps_complete_in_order`` finishes after step 5, which this
# release refuses until the runner check has passed -- the kernel's own follow-up from
# oaf-kernel#146 moves step 6 into its fake's finish rule and that name with it.


class TestM17SetupReal(M17SetupSuite):
    @pytest.fixture
    async def harness(
        self, install: Install, fresh_db: str, tmp_path: Path
    ) -> AsyncIterator[RealM17Harness]:
        h = RealM17Harness(install, fresh_db, tmp_path / "master-keys")
        await h.start()
        try:
            yield h
        finally:
            await h.close()

    async def test_served_operations_take_no_tenant_id(self, harness: RealM17Harness) -> None:
        """``test_no_operation_takes_tenant_id`` plus the one operation the kernel's set lacks:
        the same two assertions, over every operation served.

        ``getLastUpgradeCheck`` is decision D2's (answered A on 2026-11-04, oaf-api#35) and is not
        in the kernel's ``OPERATIONS`` yet, so it is added here by name. ``runRunnerCheck`` is in
        that set, and served since oaf-api#33.
        """
        operations = harness.operations()
        assert set(operations) == OPERATIONS | {"getLastUpgradeCheck"}
        for operation, names in operations.items():
            assert names is not None
            for name in names:
                assert (operation, name, is_tenant_name(name)) == (operation, name, False)
