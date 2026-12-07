# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``M02TenancySuite`` against the real M2 (``tests/m02/harness.py``).

``BUILT`` lists the suite tests the real module passes so far; ``tests/contract/conftest.py``
deselects the rest by name and reports them as deselected. Nothing here is skipped.

This is oaf-api#123 as the coordinator narrowed it on 2026-11-02: ``PostgresTenancy``, the tenant
and buyer routes, the operator routes, and the ``create_app`` wiring. **The buyer routes are in
this slice** -- an earlier draft of this note said they were out, which stopped being true when the
routes landed, and a reader deciding what is shipped from what this suite exercises would have been
misled in the dangerous direction. What is true is narrower: this suite drives
``M02Harness.tenancy``, the module in process, so every name below calls the service directly and
none of them goes through a route. The routes are exercised by ``tests/m02/test_app_wiring.py`` and
``tests/m02/test_buyer_key_route.py``.

**Six names this issue's own done-when listed are deselected, ruled 2026-11-02.** Build item 1
excludes ``delete_current_tenant`` and never names ``PublisherAccess`` or ``SupportGrants``, and
four of the listed names reach those surfaces -- so the done-when asked for tests the build scope
had already ruled out. Build scope won, and each of the four is now in the done-when of the issue
that owns the surface it needs, so none of them is deselected into nobody's hands. Two more were
added to ``BUILT`` here when this spec was first written and reach the same surfaces; they go back
the same way, named below. The owners are the **service** issues rather than the definer ones:
these are contract tests that drive the module in process, so the definers existing is not enough
to turn one on.

Every name of the suite that is not in ``BUILT`` is listed under the set with the issue that turns
it on, rather than left to the absence of a name: "not in BUILT" is also what a name looks like
when somebody forgot it.
"""

import json
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from fastapi import FastAPI
from oaf_kernel.context import Actor, TenantContext
from oaf_kernel.contracts.m09_orchestrator import DefinitionRef, Run, RunExportRecord
from oaf_kernel.db import scoped_transaction
from oaf_kernel.errors import install_error_handler
from oaf_kernel.ids import from_uuid, new_id, to_uuid
from oaf_kernel.testing.m02_tenancy import M02TenancySuite, error_code
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from oaf_api.m01_identity.resolver import PostgresContextResolver
from oaf_api.m02_tenancy.export import ExportSources
from oaf_api.m18_files.routes import files_router
from tests.dbsupport import Install
from tests.m02.harness import FILES_ORIGIN, RealM02Harness

BUILT = frozenset(
    {
        # --- creating a tenant, and a buyer under its publisher ---
        "test_create_buyer_sits_under_its_publisher",
        "test_buyer_cannot_create_children",
        "test_create_buyer_takes_no_tenant_from_input",
        "test_create_buyer_refused_unless_operator_made_caller_a_publisher",
        "test_create_buyer_creates_the_buyers_key_not_the_publishers",
        "test_publisher_cannot_mint_buyer_key_after_creation",
        "test_sign_up_tenant_created_with_owner_and_key_without_credential",
        # --- reading the caller's own tenant ---
        "test_tenant_sees_only_its_own_row",
        # --- suspension and reactivation ---
        "test_reactivation_by_operator_or_publisher_only",
        "test_publisher_cannot_reactivate_operator_suspension",
        "test_operator_suspension_audited_in_installation_stream",
        # --- the operator's workspace view ---
        "test_operator_list_shows_no_tenant_data",
        "test_operator_endpoints_refuse_non_operator",
        "test_publisher_status_set_by_operator_only",
        # --- REAL_ONLY: the definers oaf-api#122 shipped, now driven through the service ---
        "test_create_owner_membership_takes_tenant_and_user_from_lifecycle_row",
        "test_lifecycle_row_from_another_transaction_refused",
        # --- oaf-api#125: the deletion transaction, restore and the grace-end purge run ---
        "test_deletion_destroys_tenant_key_at_once",
        "test_deletion_removes_queued_jobs_and_credentials",
        "test_deletion_writes_tombstone",
        "test_deletion_is_atomic",
        "test_delete_buyer_destroys_buyer_keys_not_publishers",
        "test_publisher_cannot_destroy_own_keys_through_buyer_operation",
        "test_restore_within_grace",
        "test_restored_tenant_can_store_new_secrets",
        "test_restore_after_grace_refused",
        "test_buyer_owner_restores_publisher_deletion_and_publisher_is_notified",
        "test_grace_end_emits_purged",
        "test_grace_end_purge_runs_every_module_purge_then_deletes_tenant_row",
        "test_grace_end_purge_removes_oaf_authority_rows",
        # inherited from oaf-api#123, which deselected it pointing here
        "test_events_emitted_in_same_transaction",
        # --- oaf-api#210: createRestoreSession, the oaf-auth route the restore names go through ---
        "test_restore_login_within_grace_admits_restore_and_reads_only",
        # --- oaf-api#138: PublisherAccess and SupportGrants, over A67-A70 and #138's reads ---
        "test_publisher_without_grant_is_refused_and_audited",
        "test_installation_access_covers_that_installation_only",
        "test_installation_access_never_reaches_secrets",
        "test_support_grant_needs_buyer_admin_approval",
        "test_support_grant_expires_at_its_time",
        "test_support_grant_revocation_is_immediate",
        "test_publisher_cannot_approve_its_own_grant",
        "test_delegation_token_bound_to_one_buyer",
        "test_delegation_token_actions_are_enforced",
        "test_delegation_token_shown_once",
        "test_delegation_expiry_capped_at_grant_expiry",
        "test_end_installation_access_revokes_outstanding_delegations_at_once",
        "test_install_delegation_reaches_only_its_new_installation",
        # inherited from oaf-api#123, which deselected it pointing here
        "test_suspended_tenant_refuses_changes",
        # added to oaf-api#138 when this spec was written: it needs a delegation to present
        "test_tenancy_definers_refuse_delegation_run_and_job_at_the_database",
        # --- oaf-api#252: A78 answers the four lifecycle types by short name, refuses the rest ---
        "test_tenant_lifecycle_event_returns_tenant_and_type_only",
        # --- oaf-api#257: contract section 3, one identity-refusal code per operation ---
        # One name per ``IDENTITY_REFUSALS`` row the harness can drive. Each sweeps its operation
        # over an id that names nothing, an id that is not an id, an object of another workspace,
        # and -- where the contract refuses it -- the caller's own, and demands one (code, status)
        # for all of them.
        "test_identity_refusal_suspend_buyer",
        "test_identity_refusal_reactivate_buyer",
        "test_identity_refusal_delete_buyer_tenant",
        "test_identity_refusal_issue_install_delegation",
        "test_identity_refusal_request",
        "test_identity_refusal_decide",
        "test_identity_refusal_revoke",
        "test_identity_refusal_end_installation_access",
        # --- oaf-api#263: the ninth, once oaf-kernel ca15a79 stopped seeding a self-installation
        "test_identity_refusal_issue_delegation_token",
        # --- oaf-api#31: the owner's export, built. The two suite names that start one, and this
        # file's own tests of what the archive holds (``TestTenantExportReal`` below).
        "test_identity_refusal_get_export",
        "test_suspension_stops_every_token_kind",
        "test_export_includes_run_history_and_is_stored_as_a_file",
        "test_summary_only_run_exported_without_data",
        "test_export_holds_no_other_workspaces_runs_members_or_settings",
        "test_second_export_refused_while_one_is_in_progress",
        "test_export_link_redeems_through_the_real_m1_resolver",
        "test_export_over_the_size_cap_fails_with_file_too_large",
        "test_old_export_with_a_fresh_heartbeat_is_not_swept",
        "test_finish_after_a_sweep_leaves_no_stored_file",
        "test_sweep_while_paging_stops_the_build_before_it_stores",
    }
)

# --- deselected, with the issue that turns each one on ----------------------------------------
#
# oaf-api#125 built the deletion transaction, restore and the grace-end purge run, and turned on
# every name above under its heading. Three of the names it was handed stay off, each with its
# reason measured and its owner named; none is skipped.
#
#   test_deletion_audit_entry_committed_with_deletion -- oaf-kernel#70. It asserts
#     ``out.purge_after == harness.now() + GRACE``: an exact equality between the value A62
#     stamped from the database's ``now()`` inside the call and a clock read in Python after it
#     returned. Measured: 8.8 ms apart, the elapsed time between the two reads. That is the clock
#     defect oaf-kernel#68 found in ``test_create_buyer_returns_its_api_key_once`` and moved to
#     oaf-kernel#70; this is a third line of the same shape, and goes to the same issue. Its other
#     assertions -- the audit entry committed with the deletion, the event with ``by: owner`` --
#     are asserted in tests/m02/test_deletion.py, together with the order of the steps, which
#     differs from ``DELETION_STEPS`` in one place this suite would also catch: A62 calls
#     ``oaf.enqueue_tenant_purge()`` itself (its one grantee is A62's owner), so the tombstone is
#     written before the audit entry and the key destruction, not after them. Both still precede
#     the credential revocation, which is what the contract's ordering exists for. Raised on the
#     PR as a contract question.
#
#   test_create_tenant_refuses_tombstoned_id -- no seam. It plants the next tenant id, which A56
#     draws from the built-in ``gen_random_uuid()``; replacing that function in a test database
#     does not reach the call (measured: the function manager resolves a built-in by OID before
#     the catalogue). Its two halves this repository can drive are in tests/m02/test_purge.py: the
#     tombstone outlives the grace-end purge, and ``oaf.tenant_id_tombstoned`` answers true for the
#     purged id, which is the check A56 makes before it inserts. Turning the name itself on needs a
#     seam in A56 -- a contract question, raised on the PR.
#
#   test_module_purge_definer_refuses_unclaimed_tenant -- calls ``purge_tenant_rows`` in all
#     fourteen module schemas of ``MODULE_PURGE_SCHEMAS``, and ten of them do not exist in this
#     release. The four that do (M1, M3, M12, M13) and ``oaf.purge_tenant_authority_rows`` are
#     asserted to refuse an unclaimed tenant by their own tests (tests/db/test_m01_definers.py,
#     tests/db/test_m02_definers.py and each module's purge test); each later module brings its
#     own, per the issue (oaf-api#17 for M4).
#
# oaf-api#138 built PublisherAccess and SupportGrants and turned on every name above under its
# heading. Two of the names it was handed stay off, each with its reason and its owner (a
# third, A78's, was turned on by oaf-api#252):
#
#   test_installation_access_ends_at_uninstall -- phase 5: A29 / M14 uninstall (coordinator ruling
#     S2 on oaf-api#138, 2026-11-04). In phase 1 no definer removes an installation, so a new
#     delegation for it is not refused after ``end_installation_access``. Its other half -- every
#     outstanding delegation stops at once -- is this suite's
#     ``test_end_installation_access_revokes_outstanding_delegations_at_once``, built above, and
#     tests/m02/test_support_grants.py.
#
# ``test_suspension_stops_every_token_kind`` was the third, deselected until exports existed; it
# is on since oaf-api#31 built them.
#
# oaf-kernel#68: two suite defects, ruled 2026-11-02. Both were run, both fail, and in each case a
# correct implementation cannot pass -- which is the test that separates a defective assertion from
# a suite that is merely ahead of the code. Deselected here naming that issue; the fixes are written
# out on it, and neither is worked around in this repository.
#
#   test_create_buyer_returns_its_api_key_once
#     asserts ``out.api_key.expires_at == harness.now() + BUYER_FIRST_KEY_LIFETIME``, an exact
#     equality between two clocks. The expiry is computed by M1's definer as SQL
#     ``least(now() + lifetime, now() + interval '1 year')``, so it is the database's transaction
#     time; ``harness.now()`` is read in Python afterwards. Measured: the two differ by the elapsed
#     time between them (7ms in one run), and a control read of both clocks back to back showed no
#     systematic offset -- the same wall clock, 3ms apart. Nothing an implementation can do makes
#     these equal while the database computes the expiry. oaf-kernel#68 fixes it with a straddle --
#     a reading of the clock either side of the call, asserting the expiry falls between them --
#     rather than a tolerance, which would be a constant nobody can justify later and would hide
#     the skew somebody eventually needs to see. The same shape is at suite line 569, which
#     oaf-api#138 reaches; line 768 is **not** it, though it looks like it: its ``==`` compares two
#     stored values and its ``<`` tolerates elapsed time in the safe direction, because elapsed
#     time only makes ``now()`` larger.
#
#   test_operator_cannot_read_workspace_data_through_lifecycle_definers
#     asserts that an operator's credential reads zero rows of every M2 tenant table. An operator
#     is a person signed in to a workspace, and M1 admits a session only after
#     ``get_tenant_state`` answers for its tenant -- which needs an ``m02_tenancy.tenants`` row.
#     So the operator has one, and a scoped read sees exactly that one: its own. Measured 1, not 0.
#     Zero is reachable only by an operator with no workspace, which the real resolver cannot
#     admit. The assertion wants "no rows of a workspace other than the caller's", or the operator
#     needs an admission path that does not go through a workspace row. oaf-kernel#68 also gives it
#     a negative control, because an isolation test that only ever sees one row cannot be told from
#     one that cannot see at all.
#
# oaf-api#257 turned on eight of the suite's ten identity-refusal names and asked the question that
# kept the ninth off; oaf-api#263 turned the ninth on. **The decision went the way #257 argued, and
# it went in the suite, not here.** ``issue_delegation_token``'s ``installation_id`` case 4 is an
# installation whose buyer is the caller itself, and that row cannot be written:
# ``oaf.installations`` carries ``CHECK (tenant_id <> publisher_tenant_id)`` (oaf/0001), and
# ``m02_tenancy.delegations`` and ``m02_tenancy.support_grants`` carry the same check
# (m02_tenancy/0001), so publisher-is-its-own-buyer is unrepresentable in three tables, not an
# oversight in one. oaf-kernel#114 (``ca15a79``) dropped that case from the suite and recorded it
# beside ``IDENTITY_REFUSALS_NOT_SWEPT``, next to the ``support_grant_id`` case 4 that was already
# there. So the suite now drives cases 1 to 3 on both id arguments, which is what this repository
# can represent, and **no schema check was relaxed to get there** -- relaxing one would have
# weakened the product to measure a guard
# (``delegation_buyer``'s own ``AND i.tenant_id <> caller``, which stays and is the same rule a
# second time). The case that cannot occur is still measured as unrepresentable, in
# tests/m02/test_support_grants.py's
# ``test_an_installation_that_is_not_the_callers_is_no_access_and_its_own_cannot_exist``, which
# asserts the check refuses the seed; that is the only place the invariant is read, so it stays.
#
# The tenth, ``test_identity_refusal_get_export``, starts an export to build its case-3 object and
# stayed off until oaf-api#31 built exports; it is on now.
#
# oaf-api#16, the key's own rotation route:
#   test_buyer_key_rotates_itself_and_rotation_is_audited_in_buyers_log
#
# oaf-api#15, the sign-up key's internal call:
#   test_sign_up_key_wrapped_by_m3_internal_call_and_stored_in_signup_transaction
#
# Phase 2 (the kernel marks these DEFERRED, so the suite does not run them at all):
#   test_lifecycle_event_reaches_consumer_through_m2_reader,
#   test_restore_reenables_no_triggers_or_deliveries


class TestM02TenancyReal(M02TenancySuite):
    @pytest.fixture
    async def harness(
        self, install: Install, fresh_db: str, tmp_path: Path
    ) -> AsyncIterator[RealM02Harness]:
        h = RealM02Harness(install, fresh_db, tmp_path / "master-keys")
        await h.start()
        try:
            yield h
        finally:
            await h.close()


# --- oaf-api#31: the owner's export with run history ----------------------------------------------

_DEFINITION = DefinitionRef(kind="agent", id="agt_0190f5a0000070008000000000000001", version=1)


def _run(run_id: str, *, summary_only: bool, data: dict[str, Any] | None) -> Run:
    """A run as M9's view carries it. ``data`` goes into both input and output as given -- for a
    summary-only run that is what a faulty far side would send, which M2 must still drop."""
    now = datetime.now(UTC)
    return Run(
        id=run_id,
        kind="agent",
        definition=_DEFINITION,
        status="succeeded",
        status_reason=None,
        failed_step=None,
        limit_hit=None,
        parent_run_id=None,
        root_run_id=run_id,
        awaited=False,
        trigger=None,
        started_by=Actor(kind="user", id=new_id("usr")),
        test=False,
        summary_only=summary_only,
        long_lived=False,
        untrusted_input_seen=False,
        input=data,
        output=data,
        data_kept=not summary_only,
        started_at=now,
        ended_at=now,
    )


async def _download(harness: RealM02Harness, url: str) -> str:
    """The archive through its M18 download link, as a browser would fetch it: no bearer."""
    app = FastAPI()
    install_error_handler(app)
    app.include_router(files_router(harness.files), prefix="/v1")
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url=FILES_ORIGIN) as client:
        answer = await client.get(url)
    assert answer.status_code == 200, answer.status_code
    assert answer.headers["content-disposition"].startswith("attachment")
    return answer.text


async def _finished(harness: RealM02Harness, owner: TenantContext) -> tuple[str, list[Any]]:
    started = await harness.tenancy.start_export(owner)
    assert (started.state, started.download_url) == ("queued", None)
    await harness.service.drain_exports()
    done = await harness.tenancy.get_export(owner, started.id)
    assert (done.id, done.state, done.error_key) == (started.id, "done", None)
    assert done.download_url is not None
    text_ = await _download(harness, done.download_url)
    return text_, [json.loads(line) for line in text_.splitlines()]


def _sweep(harness: RealM02Harness, tenant: str) -> None:
    """What ``start_export``'s abandon sweep does to a running export, done mid-build."""
    harness.su.execute(
        "UPDATE m02_tenancy.exports SET state = 'failed', finished_at = now(), "
        "error = 'platform.unavailable' WHERE tenant_id = %s AND state = 'running'",
        (to_uuid(tenant, "ten"),),
    )


class _SweptWhileStoring:
    """M18 as the export sees it, with the sweep landing while the file is being written."""

    def __init__(self, harness: RealM02Harness, tenant: str) -> None:
        self._harness, self._tenant, self._files = harness, tenant, harness.files

    async def store_file(self, ctx: TenantContext, *args: Any) -> Any:
        _sweep(self._harness, self._tenant)
        return await self._files.store_file(ctx, *args)

    async def issue_download_link(self, ctx: TenantContext, file_id: str) -> Any:
        return await self._files.issue_download_link(ctx, file_id)

    async def delete_file(self, ctx: TenantContext, file_id: str) -> None:
        await self._files.delete_file(ctx, file_id)


class _SweptWhilePaging:
    """M9's export, with the sweep landing after the first run is read."""

    def __init__(self, harness: RealM02Harness, tenant: str) -> None:
        self._harness, self._tenant = harness, tenant

    async def export_runs_for_tenant(self, ctx: TenantContext) -> AsyncIterator[RunExportRecord]:
        async for record in self._harness.export_runs.export_runs_for_tenant(ctx):
            yield record
            _sweep(self._harness, self._tenant)


class TestTenantExportReal:
    """Contract M02 ``TenantExports`` with run history (oaf-api#31, Phase 2 Task 1d)."""

    @pytest.fixture
    async def harness(
        self, install: Install, fresh_db: str, tmp_path: Path
    ) -> AsyncIterator[RealM02Harness]:
        h = RealM02Harness(install, fresh_db, tmp_path / "master-keys")
        await h.start()
        try:
            yield h
        finally:
            await h.close()

    async def _two_workspaces(
        self, harness: RealM02Harness
    ) -> tuple[str, TenantContext, str, TenantContext]:
        """Two workspaces, each with an owner and runs; the other's carry a marker of their own."""
        mine = await harness.seed_tenant("Mine-WORKSPACE")
        theirs = await harness.seed_tenant("Theirs-WORKSPACE-MARK")
        owner = await harness.member(mine, "owner")
        rival = await harness.member(theirs, "owner")
        harness.export_runs.add(mine, _run("run_mine_kept", summary_only=False, data={"n": "KEPT"}))
        harness.export_runs.add(
            mine, _run("run_mine_summary", summary_only=True, data={"n": "SUMMARY-ONLY-DATA"})
        )
        harness.export_runs.add(
            theirs, _run("run_theirs", summary_only=False, data={"n": "THEIR-RUN-DATA"})
        )
        return mine, owner, theirs, rival

    async def test_export_includes_run_history_and_is_stored_as_a_file(
        self, harness: RealM02Harness
    ) -> None:
        mine, owner, _, _ = await self._two_workspaces(harness)
        _, lines = await _finished(harness, owner)
        types = [line["type"] for line in lines]
        assert types[0] == "export" and types[1] == "settings"
        assert lines[1]["id"] == mine and lines[1]["name"] == "Mine-WORKSPACE"
        assert owner.actor.id in {line["user_id"] for line in lines if line["type"] == "member"}
        runs = {line["run"]["id"]: line["run"] for line in lines if line["type"] == "run"}
        assert set(runs) == {"run_mine_kept", "run_mine_summary"}
        assert runs["run_mine_kept"]["status"] == "succeeded"
        # Stored through M18 as a file of the caller's workspace, owned by this export.
        export_id = lines[0]["id"]
        row = harness.su.execute(
            "SELECT f.tenant_id, f.owner_kind, f.owner_id, f.state, f.content_type "
            "FROM m02_tenancy.exports e JOIN m18_files.files f ON f.id = "
            "CAST(replace(e.file_id, 'fil_', '') AS uuid) WHERE e.id = %s",
            (to_uuid(export_id, "exp"),),
        ).fetchone()
        assert row is not None
        assert (from_uuid(row[0], "ten"), row[1], row[2], row[3], row[4]) == (
            mine,
            "tenant_export",
            export_id,
            "stored",
            "application/x-ndjson",
        )

    async def test_summary_only_run_exported_without_data(self, harness: RealM02Harness) -> None:
        _, owner, _, _ = await self._two_workspaces(harness)
        text_, lines = await _finished(harness, owner)
        runs = {line["run"]["id"]: line["run"] for line in lines if line["type"] == "run"}
        summary = runs["run_mine_summary"]
        assert (summary["status"], summary["summary_only"]) == ("succeeded", True)
        assert (summary["input"], summary["output"], summary["data_kept"]) == (None, None, False)
        assert "SUMMARY-ONLY-DATA" not in text_
        # The control: a run that keeps its data exports it, so the drop above is the rule for
        # summary-only runs and not an archive that drops every run's data.
        assert runs["run_mine_kept"]["input"] == {"n": "KEPT"}

    async def test_export_holds_no_other_workspaces_runs_members_or_settings(
        self, harness: RealM02Harness
    ) -> None:
        mine, owner, theirs, rival = await self._two_workspaces(harness)
        text_, lines = await _finished(harness, owner)
        for leaked in (
            "run_theirs",
            "THEIR-RUN-DATA",
            "Theirs-WORKSPACE-MARK",
            theirs,
            rival.actor.id,
        ):
            assert leaked not in text_, leaked
        # M9 was asked under the owner's own credential, for the owner's own workspace only.
        assert harness.export_runs.asked == [mine]
        # No secret value: not the owner's credential hash, nor the other owner's.
        for ctx in (owner, rival):
            assert ctx.credential_hash.get_secret_value() not in text_
        # And the other workspace's export is not the caller's to read.
        their_export = await harness.tenancy.start_export(rival)
        await harness.service.drain_exports()
        assert await error_code(harness.tenancy.get_export(owner, their_export.id)) == (
            "tenant.export_not_found"
        )
        assert len([line for line in lines if line["type"] == "settings"]) == 1

    async def test_second_export_refused_while_one_is_in_progress(
        self, harness: RealM02Harness
    ) -> None:
        mine, owner, theirs, rival = await self._two_workspaces(harness)
        harness.su.execute(
            "INSERT INTO m02_tenancy.exports (tenant_id, id, requested_by, state) "
            "VALUES (%s, gen_random_uuid(), 'usr_x', 'running')",
            (to_uuid(mine, "ten"),),
        )
        assert await error_code(harness.tenancy.start_export(owner)) == "tenant.export_in_progress"
        # Another workspace's export in progress does not hold this one back.
        assert (await harness.tenancy.start_export(rival)).state == "queued"
        await harness.service.drain_exports()
        # One left running by a process that stopped is failed after the abandon window, and the
        # next export starts.
        harness.su.execute(
            "UPDATE m02_tenancy.exports SET created_at = now() - interval '2 hours', "
            "heartbeat_at = now() - interval '2 hours' "
            "WHERE tenant_id = %s AND state = 'running'",
            (to_uuid(mine, "ten"),),
        )
        assert (await harness.tenancy.start_export(owner)).state == "queued"
        await harness.service.drain_exports()
        states = harness.su.execute(
            "SELECT state, error FROM m02_tenancy.exports WHERE tenant_id = %s ORDER BY created_at",
            (to_uuid(mine, "ten"),),
        ).fetchall()
        assert [tuple(r) for r in states] == [("failed", "platform.unavailable"), ("done", None)]

    async def test_export_link_redeems_through_the_real_m1_resolver(
        self, harness: RealM02Harness
    ) -> None:
        """The download an owner is handed works in a process wired as production is: M18's
        ``links`` is M1's ``PostgresContextResolver`` over the real M2 (oaf-api#415). The redeemed
        ``file_link`` still reads no ``tenants`` row (0024), and the state definer that admits it
        refuses every other kind."""
        assert isinstance(harness.files._links, PostgresContextResolver)  # noqa: SLF001
        _, owner, _, _ = await self._two_workspaces(harness)
        started = await harness.tenancy.start_export(owner)
        await harness.service.drain_exports()
        done = await harness.tenancy.get_export(owner, started.id)
        assert done.download_url is not None
        query = parse_qs(urlsplit(done.download_url).query)
        file_id = urlsplit(done.download_url).path.split("/")[3]
        redeemed = await harness.files.redeem(
            query["link"][0], query["secret"][0], query["sig"][0], file_id, "GET"
        )
        assert (redeemed.ctx.credential, redeemed.ctx.tenant_id) == ("file_link", owner.tenant_id)
        async with scoped_transaction(harness.engine, redeemed.ctx) as conn:
            rows = (await conn.execute(text("SELECT count(*) FROM m02_tenancy.tenants"))).scalar()
            state = (await conn.execute(text("SELECT oaf.link_tenant_state()"))).scalar()
        assert (rows, state) == (0, "active")
        with pytest.raises(DBAPIError) as refused:
            async with scoped_transaction(harness.engine, owner) as conn:
                await conn.execute(text("SELECT oaf.link_tenant_state()"))
        assert getattr(refused.value.orig, "sqlstate", None) == "42501"
        # And the bytes come back through that path, as the owner's browser fetches them.
        assert "run_mine_kept" in await _download(harness, done.download_url)

    async def test_export_over_the_size_cap_fails_with_file_too_large(
        self, harness: RealM02Harness
    ) -> None:
        """A history past the cap fails the export clearly instead of exhausting memory."""
        _, owner, _, _ = await self._two_workspaces(harness)
        harness.service.use_exports(
            ExportSources(
                runs=harness.export_runs, files=harness.files, directory=harness.m01.directory
            ),
            max_bytes=600,
        )
        started = await harness.tenancy.start_export(owner)
        await harness.service.drain_exports()
        failed = await harness.tenancy.get_export(owner, started.id)
        assert (failed.state, failed.error_key, failed.download_url) == (
            "failed",
            "file.too_large",
            None,
        )
        assert harness.su.execute("SELECT count(*) FROM m18_files.files").fetchone() == (0,)

    async def test_old_export_with_a_fresh_heartbeat_is_not_swept(
        self, harness: RealM02Harness
    ) -> None:
        """A build created long ago that is still beating is alive: the sweep reads the
        heartbeat, not the creation time, and the next export waits for it."""
        mine, owner, _, _ = await self._two_workspaces(harness)
        harness.su.execute(
            "INSERT INTO m02_tenancy.exports (tenant_id, id, requested_by, state, created_at, "
            "heartbeat_at) VALUES (%s, gen_random_uuid(), 'usr_x', 'running', "
            "now() - interval '5 hours', now())",
            (to_uuid(mine, "ten"),),
        )
        assert await error_code(harness.tenancy.start_export(owner)) == "tenant.export_in_progress"
        states = harness.su.execute(
            "SELECT state FROM m02_tenancy.exports WHERE tenant_id = %s", (to_uuid(mine, "ten"),)
        ).fetchall()
        assert [r[0] for r in states] == ["running"]

    async def test_finish_after_a_sweep_leaves_no_stored_file(
        self, harness: RealM02Harness
    ) -> None:
        """Swept while its file was being written: the export stays failed and the file it had
        just stored is tombstoned, so no stored file is left that no export names."""
        mine, owner, _, _ = await self._two_workspaces(harness)
        harness.service.use_exports(
            ExportSources(
                runs=harness.export_runs,
                files=_SweptWhileStoring(harness, mine),
                directory=harness.m01.directory,
            )
        )
        started = await harness.tenancy.start_export(owner)
        await harness.service.drain_exports()
        export = await harness.tenancy.get_export(owner, started.id)
        assert (export.state, export.error_key, export.download_url) == (
            "failed",
            "platform.unavailable",
            None,
        )
        files = harness.su.execute(
            "SELECT state FROM m18_files.files WHERE tenant_id = %s AND owner_id = %s",
            (to_uuid(mine, "ten"), started.id),
        ).fetchall()
        assert [r[0] for r in files] == ["tombstoned"]

    async def test_sweep_while_paging_stops_the_build_before_it_stores(
        self, harness: RealM02Harness
    ) -> None:
        """Swept while paging M9: the heartbeat before the store finds the row no longer
        running, and nothing is stored at all."""
        mine, owner, _, _ = await self._two_workspaces(harness)
        harness.service.use_exports(
            ExportSources(
                runs=_SweptWhilePaging(harness, mine),
                files=harness.files,
                directory=harness.m01.directory,
            )
        )
        started = await harness.tenancy.start_export(owner)
        await harness.service.drain_exports()
        assert (await harness.tenancy.get_export(owner, started.id)).state == "failed"
        assert harness.su.execute("SELECT count(*) FROM m18_files.files").fetchone() == (0,)
