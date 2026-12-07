# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``M01IdentitySuite`` against the real M1 (``tests/m01/harness.py``).

``BUILT`` lists the suite tests the real module passes so far; ``tests/contract/conftest.py``
deselects the rest by name. Each later task adds its own names.

Task 21 (oaf-api#12), section *Roles, teams, permission checks*, and the issue's names from
*Credentials for runs and internal calls*. ``test_source_set_for_every_credential_kind`` runs since
every ``oaf.mint_delegation*`` records the publisher's subject (oaf-api#12 G2).
``test_disallowed_credential_kind_refused_before_any_data_query`` drives ``createApiKey``, whose
route arrived with Task 22 (oaf-api#16) and is in ``BUILT`` below.
"""

from collections.abc import AsyncIterator

import pytest
from oaf_kernel.testing.m01_identity import M01IdentitySuite

from tests.dbsupport import Install
from tests.m01.harness import RealM01Harness

BUILT = frozenset(
    {
        # Roles, teams, permission checks
        "test_role_action_table",
        "test_admin_sees_everything_in_tenant",
        "test_shareable_target_kept_to_creator_by_default",
        "test_team_share_grants_listed_actions_only",
        "test_builder_can_use_connection_without_seeing_settings",
        "test_run_visible_to_parent_viewers_starter_and_admins",
        "test_child_run_visible_through_parent",
        "test_role_cannot_be_granted_above_own",
        "test_last_owner_cannot_be_removed_or_demoted",
        "test_suspended_tenant_allows_owner_reads_only",
        # Credentials for runs and internal calls
        "test_job_credential_admitted_only_for_job_ok_actions",
        "test_directory_reads_admitted_for_job_credential",
        "test_delegation_limited_to_its_actions",
        "test_forwarded_pair_never_logged_or_kept_after_call",
        "test_is_credential_live_false_after_revocation_and_expiry",
        "test_source_set_for_every_credential_kind",
        # Sign-up, verification, password login and reset (oaf-api#128). The login step itself now
        # goes through oaf-auth.
        "test_sign_up_invite_only_by_default_on_self_hosted",
        "test_open_sign_up_limited_to_email_domains",
        "test_sign_up_creates_personal_tenant_unless_invited",
        "test_password_login_needs_verified_email",
        "test_invitation_refused_at_seven_days_plus_one_second",
        "test_password_reset_request_reveals_no_account",
        "test_password_reset_revokes_sessions",
        "test_failed_login_counted_and_written_to_installation_stream_only",
        "test_handoff_code_refused_on_reuse_after_60s_without_and_with_wrong_verifier",
        "test_concurrent_logins_in_different_tenants_never_cross",
        "test_email_verification_reports_setting_up_until_key_exists",
        # The admin-triggered reset link (oaf-api#232), on
        # m01_identity.issue_member_reset_token: oaf_app can neither write the token nor read any
        # of the three rows the refusal turns on, so the whole decision is that definer's.
        "test_invitation_and_reset_return_link_when_email_not_configured",
        "test_reset_link_refused_for_member_of_another_tenant",
        "test_reset_link_refused_for_operator_or_two_factor_user",
        "test_reset_link_requires_strictly_lower_role",
        # Refresh families (oaf-api#158): a reuse, a second grace hit and a logout each revoke the
        # family's refresh tokens and every access token it issued. The harness's switch is the
        # real SessionService.switch (oaf-api#262), minting into the cookie's family.
        "test_refresh_rotates_and_reuse_outside_grace_revokes_family",
        "test_refresh_reuse_also_revokes_access_tokens_the_family_issued",
        "test_second_grace_hit_revokes_family",
        "test_logout_revokes_its_refresh_family_and_access_token",
        # Delegations revoked through M01 revoke_delegations, and the first-install delegation
        # (oaf-api#138, which builds the M2 service over them).
        "test_delegations_revoked_at_once_by_installation_and_by_grant",
        "test_install_delegation_only_for_own_child_and_only_its_new_installation",
        # API keys and the operator (oaf-api#16). The section's other names wait on work this
        # ticket does not own, and each is named with what it waits for rather than left to be
        # re-derived:
        #
        # * of the four that drive TOTP, test_operator_endpoints_need_recent_second_factor runs
        #   since oaf-api#228 (below). The other three --
        #   test_enrolment_confirmation_counts_as_recent_second_factor,
        #   test_first_admin_session_admitted_only_to_enrolment_until_enrolled and
        #   test_operator_reset_requires_two_factor_reenrolment -- start from harness.first_admin,
        #   which needs A131 and A132 (next point).
        # * the first-admin and operator-reset pair need A131 and A132, which check and consume
        #   setup tokens through A135 and A32. Neither function exists anywhere in this
        #   repository; oaf-api#18 creates A32-A35 and now owns A131/A132 with them.
        # * the three buyer-key names need harness.mint_buyer_key, which still raises
        #   NotImplementedError ("Task 19 drives the buyer key inside create_buyer_tenant").
        #   A94's rotation is instead asserted at the definer level in tests/db, where a
        #   self_rotating key can be planted directly -- including the cross-tenant refusal and
        #   the mutation that proves the wall is what refuses it.
        # * test_buyer_key_expiry_never_more_than_one_year_first_or_rotated additionally needs the
        #   buyer first-key *setting* written, whose only operation is the trimmed
        #   updateAuthSettings: A133's grants cover three columns and not that one. The key-level
        #   ceiling is enforced and tested; the setting-level refusal is a different code path.
        "test_lowered_api_key_role_applies_at_once",
        "test_api_key_value_never_returned_after_creation",
        "test_run_delegation_and_job_credentials_cannot_mint_keys",
        "test_expired_api_key_refused",
        "test_api_key_can_revoke_and_list_but_not_create_keys",
        "test_disallowed_credential_kind_refused_before_any_data_query",
        "test_ordinary_api_key_cannot_rotate_itself",
        "test_operator_forbidden_in_tenant_without_membership",
        # Two-factor routes: enrolment, the login challenge and step-up (oaf-api#228). Each drives
        # the real TwoFactorService or completeSecondFactor as oaf_auth. The switch test drives the
        # real SessionService.switch, whose two-factor half reads oaf.tenant_two_factor_policy.
        "test_totp_code_for_used_step_refused",
        "test_totp_seed_sealed_and_bound_to_its_user",
        "test_switch_into_two_factor_tenant_requires_step_up",
        "test_step_up_valid_code_succeeds_wrong_code_refused",
        "test_two_factor_required_for_operator_and_publisher_owners",
        "test_remove_two_factor_refused_for_operator",
        # Unlocked by the same work: step-up refuses an access token and a cookie of different
        # families, and the operator gate passes after a real stepUp and not before.
        "test_session_and_cookie_from_different_families",
        "test_operator_endpoints_need_recent_second_factor",
        # Run credentials and broker tokens (oaf-api#290, slice S2). The one suite name that had a
        # body then; kernel 93077ee gave the rest bodies, and oaf-api#26 runs them (below).
        "test_broker_token_refused_by_platform_api",
        # Phase 2 Task 0 (oaf-api#26): the run credential lives one claim (A13 with the lease's
        # expiry, revoking the previous claim's credential and broker tokens;
        # oaf.renew_run_credential following the lease), authorize step 1 for a run, the run scope
        # read and the broker token's whole lifecycle. ``claim_run`` and ``renew_run_lease`` reach
        # M1 the way M9's A12 and A74 do (``tests/m01/harness.py``).
        "test_run_token_allows_only_bound_connections_pinned_children_and_own_run",
        "test_revoked_run_credential_fails",
        "test_broker_token_unusable_until_bound",
        "test_broker_token_refused_from_other_source",
        "test_broker_token_dies_at_run_end",
        "test_broker_token_issued_only_for_own_run",
        "test_broker_token_refused_for_suspended_or_deleted_tenant",
        "test_broker_grant_carries_run_credential_hash",
        "test_run_scope_returns_own_run_only",
        "test_run_scope_records_bound_providers",
        # A triggered start under a webhook firing's bound job (oaf-api#420, oaf-kernel#156).
        "test_record_run_scope_admits_a_webhook_firings_job_only",
        "test_run_credential_minted_with_lease_expiry_and_renewed_with_lease",
        "test_new_claim_revokes_previous_claims_run_credential_and_broker_tokens",
        # switchTenant (oaf-api#262): the real switch, so the suite's own switch tests run.
        "test_switched_session_old_token_valid_only_for_old_tenant",
        "test_logout_everywhere_revokes_every_session_and_family",
        # The guard pins M11's and M18's module-owned ``oaf`` definers by signature (oaf-api#25):
        # an overload is a definer nobody pinned, and a rewritten body is refused by the landing
        # rule until its module lands and by its body pin after. ``guard_failures_after`` returns
        # only the findings the change added, so a database already failing cannot satisfy it.
        "test_guard_pins_module_owned_oaf_definers_by_signature",
        # file_link and bound job credentials (oaf-api#27): A93, A95, A98's oaf.current_file_link(),
        # A105 and authorize's step 1 for both kinds. M5's OAuth flows and M11's firings are
        # stand-ins planted by the harness (``STANDIN_SOURCES`` in ``tests/m01/harness.py``): the
        # least of each that A95 reads, in the binding definers' pinned shape and owners.
        "test_bound_job_credential_reaches_only_its_scope",
        "test_bound_job_credential_single_use_and_expires_within_10_minutes",
        "test_mint_bound_job_accepts_reopened_uncommitted_firing_only",
        "test_mint_bound_job_executable_only_by_its_two_owner_roles",
        "test_mint_bound_job_refuses_source_row_not_of_this_transaction",
        "test_current_file_link_returns_link_file_and_method",
        "test_file_link_credential_reaches_one_file_and_method_only",
        "test_file_link_mint_refuses_issuer_of_another_tenant",
        "test_file_link_row_records_issuer_actor_from_m1_row_and_is_kept_until_link_expiry",
        # Refused today at M18's schema, which oaf_app does not enter; once oaf-api#29 creates
        # m18_files.file_links the same test reads the column grants.
        "test_issuing_credential_id_cannot_be_written_by_application",
        "test_mint_file_link_credential_refuses_second_credential_for_put_link",
        "test_mint_file_link_credential_returns_its_credential_id",
        "test_redeem_file_link_refused_when_issuing_credential_dead",
        "test_revoke_firing_credentials_executable_only_by_firing_outcome_owner",
        "test_revoke_firing_credentials_revokes_every_credential_of_the_firing",
        "test_revoke_firing_credentials_waits_for_a_start_holding_the_row_for_share",
        # Phase 3 Task 3b (oaf-api#46, kernel 0f oaf-kernel#168): the assistant's run confined to
        # its allowed operations -- matched on the served operationId -- with its user's role as
        # the ceiling, AND-ed with its run scope; an agent run's own thread and knowledge; and the
        # in-process undo context. ``can(..., operation=)`` serves the operationId as M12 would.
        "test_assistant_run_limited_to_allowed_operations_with_user_ceiling",
        "test_run_token_reaches_own_thread_and_agent_knowledge_only",
        "test_undo_context_allows_only_its_one_operation_and_target",
        # oaf-api#53 (kernel oaf-kernel#172): the undo context bound to the reversing call's body
        # digest and ``If-Match``, as M15's undo binds it.
        "test_undo_context_admits_only_its_exact_reversing_body_and_revision",
        "test_undo_context_bound_without_a_revision_admits_only_no_if_match",
        # Phase 4 Task 5c (oaf-api#62, kernel 51fe36d oaf-kernel#199): approval links, minted only
        # through M13's in-process handle, answering one pending action once as its recipient,
        # the recipient's role re-read at answer time and the expiry capped at the lifetime.
        "test_approval_link_answers_only_its_pending_action_for_its_recipient_once",
        "test_approval_link_refused_when_recipient_lost_permission",
        "test_approval_link_expiry_capped_at_lifetime",
        # The assistant run's named secondary reads (oaf-api#525, kernel 11f3cc5 oaf-kernel#227):
        # each operation's ``OPERATION_READS``, decided for the on-behalf-of user without the
        # action's run scope, and only on the targets the owning module bound for the request
        # (``serving_bound_targets``); ``catalogue`` only on a check with no target.
        "test_assistant_run_admitted_to_the_secondary_reads_its_operation_names",
        "test_assistant_run_refused_a_read_its_operation_does_not_name",
        "test_secondary_read_refused_when_the_on_behalf_of_user_may_not_see_the_target",
        "test_secondary_read_admitted_only_while_its_operation_is_served",
        "test_secondary_read_on_another_target_is_refused",
        "test_create_pending_action_admits_reads_only_for_an_assistant_change_on_its_confirmed_target",  # noqa: E501
        "test_assistant_get_workflow_admitted_only_on_a_workflow_the_run_created_or_was_asked_to_edit",  # noqa: E501
        "test_assistant_list_node_kinds_admitted_on_the_catalogue_only",
        "test_plain_run_gets_no_secondary_read",
    }
)


class TestM01IdentityReal(M01IdentitySuite):
    @pytest.fixture
    async def harness(self, install: Install, fresh_db: str) -> AsyncIterator[RealM01Harness]:
        # Email delivery on, as the kernel fake starts: the suite reads tokens from the mail.
        h = RealM01Harness(install, fresh_db, email_configured=True)
        try:
            yield h
        finally:
            await h.close()
