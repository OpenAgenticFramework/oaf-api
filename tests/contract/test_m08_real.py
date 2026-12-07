# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``M08WorkflowsSuite`` against the real M8 (oaf-api#57, the draft side; oaf-api#58, publish
and stop).

**``BUILT``** lists the suite names these tasks build; ``tests/contract/conftest.py`` deselects
every other name by name, and the only skips are the kernel's own ``needs_library`` ones, which run
the day the kernel pin carries ``oaf_kernel.expressions`` (oaf-kernel#196). Pinned samples and
expression preview and check are oaf-api#59's, tests and test runs oaf-api#60's, and a sample made
into a test in one call (``test_sample_to_test_in_one_call``) oaf-api#520's; the names left are the
three that wait for oaf-kernel#200. Export and the upgrade check are oaf-api#61's.

The harness is ``tests/m08/harness.py``'s ``RealWorkflowsHarness`` (real M8, M1 and M13 on a
migrated database) with the suite's steps over the service. Users are labels mapped to real M1
users, the same one every time; the assistant is a real run credential on behalf of its user.
"""

import asyncio
from collections.abc import AsyncIterator, Awaitable, Callable, Iterable, Mapping, Sequence
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any

import httpx2 as httpx
import pytest
from fastapi import FastAPI
from oaf_kernel.context import TenantContext, current_context
from oaf_kernel.contracts.m01_identity import CURRENT_OPERATION
from oaf_kernel.contracts.m07_engines import EngineDescriptor, get_engine
from oaf_kernel.contracts.m08_workflows import (
    PlatformRelease,
    Problem,
    WorkflowGraph,
    WorkflowSettings,
    WorkflowVersionRef,
)
from oaf_kernel.contracts.m09_orchestrator import ConfirmedCall, DefinitionRef
from oaf_kernel.contracts.m11_triggers import TriggerTarget
from oaf_kernel.errors import ApiError, install_error_handler
from oaf_kernel.pagination import PageParams
from oaf_kernel.testformat import TestCase
from oaf_kernel.testing.harness import Role
from oaf_kernel.testing.m08_workflows import M08WorkflowsSuite, Outcome, WorkflowState, graph

from oaf_api.m02_tenancy.export import ExportSources, build_archive
from oaf_api.m08_workflows.routes import expressions_router, workflows_router
from oaf_api.m08_workflows.service import default_library
from oaf_api.m08_workflows.types import (
    StartWorkflowTestRunRequest,
    WorkflowDraftChange,
    WorkflowTestCreate,
)
from oaf_api.m08_workflows.upgrade import WorkflowUpgradeCheck
from oaf_api.m12_outside_doors.gateway import _render_rate_limited
from oaf_api.m12_outside_doors.rate_limit import RateLimitedError
from tests.dbsupport import Install
from tests.m06.harness import MINIMAL, STUB_MODEL, STUB_PROVIDER
from tests.m08.harness import RealWorkflowsHarness, plant_test_run

BUILT = frozenset(
    {
        # OpenAgenticFramework#628: output shapes, the check against a sample, the publish
        # gate on the latest completed test, one workflow per workflow build.
        "test_node_kind_declares_the_rss_watcher_output_shape",
        # OpenAgenticFramework#743: the recipe catalogue.
        "test_list_recipes_answers_the_kernel_search",
        "test_list_recipes_refuses_an_empty_query_or_a_limit_out_of_range",
        "test_draft_problem_for_a_field_the_declared_upstream_shape_lacks_lists_available_fields",
        "test_check_expression_against_supplied_sample_items_reads_no_tenant_row",
        "test_check_expression_against_a_draft_node_uses_its_scope_shape",
        "test_publish_refused_when_the_latest_test_run_failed",
        "test_publish_refused_with_no_passing_test_of_the_current_digest",
        "test_publish_after_a_passing_test_of_the_same_digest_is_not_refused",
        "test_cancelled_test_runs_do_not_count_as_the_latest",
        "test_publish_override_by_a_person_is_audited_and_recorded_on_the_version",
        "test_publish_override_from_a_run_is_refused",
        "test_publish_rechecks_the_gate_under_the_draft_row_lock",
        "test_a_test_of_the_same_digest_finishing_during_publish_waits_for_its_commit",
        "test_a_running_test_is_not_the_latest_completed_test",
        "test_second_create_in_a_workflow_build_is_refused_and_helper_agents_are_not",
        "test_second_create_in_a_workflow_build_is_build_target_exists_naming_the_first",
        "test_create_after_the_first_was_deleted_is_admitted",
        # A trigger firing's job reads only its trigger's pinned version (oaf-kernel#218,
        # oaf-api#513).
        "test_firing_job_reads_only_its_triggers_pinned_version",
        # The edit lock and draft saves.
        "test_edit_needs_lock_and_matching_revision",
        "test_draft_save_with_graph_problem_is_kept_with_warnings",
        "test_assistant_and_its_user_are_one_lock_holder",
        "test_conditional_get_returns_304_when_unchanged",
        # Graph rules on a draft save.
        "test_graph_refuses_approval_deadline_outcome_approve",
        "test_catalogue_has_every_6_8_node_kind",
        # The database and the catalogue texts.
        "test_job_credential_admitted_only_on_listed_tables",
        "test_workflow_errors_have_en_and_es",
        # The library's own names, against the library this service parses with.
        "test_expression_golden_set_passes",
        "test_missing_field_is_error_not_null",
        "test_expression_bounds_are_node_errors",
        "test_text_holes_render_every_json_type",
        "test_mixed_int_double_arithmetic",
        # Publish and stop (oaf-api#58).
        "test_publish_creates_new_immutable_version",
        # OpenAgenticFramework#597 (the read-only name was withdrawn).
        "test_draft_write_while_published_leaves_the_live_version_serving",
        "test_publish_while_published_makes_the_next_version_and_moves_triggers",
        "test_rollback_makes_an_earlier_version_live",
        "test_rollback_refused_on_a_stopped_workflow_or_a_missing_version",
        "test_overlapping_publishes_end_with_triggers_on_the_newest_version",
        "test_first_published_at_survives_stop",
        "test_stop_turns_off_triggers_and_keeps_versions",
        "test_copy_leaves_original_untouched",
        "test_publish_pins_agents_subworkflows_error_workflow_tools_and_node_kinds",
        "test_publish_records_expression_language_version",
        "test_publish_refuses_duplicate_respond_node_on_same_path",
        "test_respond_nodes_on_exclusive_branches_allowed",
        "test_respond_node_reachable_from_another_refused",
        "test_graph_refuses_cycle_outside_loop_body",
        "test_publish_refuses_approval_deadline_outcome_approve",
        "test_publish_refuses_expression_that_no_longer_checks",
        "test_publish_refused_when_publisher_cannot_use_connection",
        "test_publish_refused_for_enters_box_connection_on_runner_labels",
        # A connection is checked at the test freeze as at publish, and fits its node's tool
        # (OpenAgenticFramework#671, oaf-api#659 and #675).
        "test_a_test_run_needs_connection_use_as_publish_does",
        "test_publish_and_test_run_refuse_a_connection_that_does_not_fit_the_nodes_tool",
        "test_failed_publish_writes_nothing",
        "test_delete_refused_while_referenced",
        "test_newer_agent_version_is_offered_not_applied",
        "test_published_workflow_stays_on_old_node_kind_version_after_catalogue_gains_v2",
        "test_publish_and_stop_toggle_triggers_through_m11",
        "test_trigger_nodes_keep_node_ids_across_republish",
        "test_publish_refuses_private_or_internal_allowed_host",
        "test_assistant_run_credential_admitted_only_for_allowed_operations",
        "test_publish_refused_when_draft_changed_after_approval",
        "test_every_change_is_audited",
        # The owner export and the upgrade check (oaf-api#61). The tests the check runs are
        # planted rows until oaf-api#60 serves the test routes.
        "test_export_for_tenant_contains_no_secret",
        "test_upgrade_check_reports_missing_node_kind_or_tool",
        "test_upgrade_check_runs_every_workflows_tests_and_lists_failures",
        # Tests, test snapshots and test runs (oaf-api#60).
        "test_publish_blocked_by_failing_test",
        "test_publish_override_is_audited",
        "test_assistant_publish_retry_after_refused_check_uses_same_approval",
        "test_assistant_publish_without_approved_action_is_refused",
        "test_test_run_resumes_on_its_snapshot_after_draft_changes",
        "test_test_result_written_by_event_job_only",
        "test_assertion_on_named_node_output",
        "test_quick_agent_run_names_workflow_version_and_node",
        # Pinned samples and expression preview and check (oaf-api#59). The run reads are M9's
        # stand-in (``StubRunData``) and a large sample's file M18's (``StubFiles``).
        "test_pinned_sample_from_summary_only_run_is_refused",
        "test_large_sample_stored_as_file",
        "test_preview_takes_reference_not_data",
        "test_preview_refuses_run_caller_cannot_see",
        "test_preview_uses_same_library_and_bounds_as_m09",
        "test_preview_rate_limited_per_user",
        "test_preview_result_capped",
        "test_check_reports_field_missing_against_sample_shape",
        # A pinned sample made into a workflow test in one call (oaf-api#520).
        "test_sample_to_test_in_one_call",
        # Each quick agent's minimal-engine version pinned at the freeze, reused by a publish of
        # the tested revision, and the quick-agent run reading its own parent version and nothing
        # else (P4S-39, oaf-api#564).
        "test_quick_agent_run_reads_its_own_version_and_pinned_engine",
        "test_quick_agent_run_refused_other_versions",
        "test_publish_reuses_the_tested_quick_agent_engine",
    }
)

# The operationId each step serves, so M1 can confine the assistant's run (CURRENT_OPERATION is
# what M12's gateway sets in a real request).
_OPERATION = {
    "create": "createWorkflow",
    "edit": "updateWorkflowDraft",
    "lock": "acquireWorkflowLock",
    "draft": "getWorkflow",
    "publish": "publishWorkflow",
    "stop": "stopWorkflow",
    "rollback": "rollbackWorkflow",
    "copy": "copyWorkflow",
    "delete": "deleteWorkflow",
    "newer": "getWorkflowNewerVersions",
    "approval": "publishWorkflow",
    "add_test": "createWorkflowTest",
    "run_tests": "runWorkflowTests",
    "start_test_run": "startWorkflowTestRun",
    "test_results": "listWorkflowTestResults",
    "pin": "pinSampleData",
    "sample_to_test": "createWorkflowTestFromSample",
}


class _NoRuns:
    async def export_runs_for_tenant(self, ctx: TenantContext) -> AsyncIterator[Any]:
        return
        yield


class _NoMembers:
    async def list_members_with_role(self, ctx: TenantContext, roles: Any) -> list[Any]:
        return []


class _BuildModes:
    """M15 as M8 asks it in the suite: no run set (as with no M15 bound) and ``build_mode`` from
    the modes ``as_assistant(build_mode=...)`` gave each run (OpenAgenticFramework#628)."""

    def __init__(self, real: RealWorkflowsHarness, modes: dict[str, str]) -> None:
        self._real = real
        self._modes = modes

    async def run_workflows(self, ctx: TenantContext) -> frozenset[str]:
        del ctx
        return frozenset()

    async def build_mode(self, ctx: TenantContext) -> str | None:
        if ctx.credential != "run":
            return None
        run_id = (await self._real.m01.authorizer.thread_principal(ctx)).run_id
        return None if run_id is None else self._modes.get(run_id)


class SuiteHarness:
    """``M08Harness``'s steps over ``RealWorkflowsHarness``, acting as one labelled user, or as the
    assistant on behalf of one."""

    kind = "in_process"
    tenant = "t1"
    item_reference_threshold_bytes = 10 * 1024 * 1024
    planted_secret = "planted-secret-not-used-by-the-draft-side"

    def __init__(
        self,
        real: RealWorkflowsHarness,
        user: str = "usr_default",
        role: Role = "builder",
        *,
        assistant: bool = False,
        allowed: frozenset[str] | None = None,
        build_mode: str | None = None,
    ) -> None:
        self.real = real
        self.user = user
        self.role = role
        self.assistant = assistant
        self.allowed = allowed
        self.build_mode = build_mode
        self.workflows = real.service
        # M15's ``build_mode`` for the runs this harness makes (OpenAgenticFramework#628): the
        # assistant's run set stays empty, as with no M15 bound.
        modes: dict[str, str] = real.__dict__.setdefault("_build_modes", {})
        if getattr(self.workflows, "_run_workflows", None) is None:
            self.workflows.use_run_workflows(_BuildModes(real, modes))

    # --- acting ---------------------------------------------------------------------------

    def as_user(self, user: str, role: Role = "builder") -> "SuiteHarness":
        return SuiteHarness(self.real, user, role)

    def as_assistant(
        self,
        user: str,
        allowed_operations: Iterable[str] | None = None,
        *,
        build_mode: str | None = None,
    ) -> "SuiteHarness":
        allowed = None if allowed_operations is None else frozenset(allowed_operations)
        return SuiteHarness(self.real, user, assistant=True, allowed=allowed, build_mode=build_mode)

    async def _person(self) -> TenantContext:
        users: dict[str, TenantContext] = self.real.__dict__.setdefault("_users", {})
        if self.user not in users:
            users[self.user] = await self.real.context(self.tenant, "session", self.role)
        return users[self.user]

    async def caller(self) -> TenantContext:
        person = await self._person()
        if not self.assistant:
            return person
        runs: dict[tuple[str, Any], TenantContext] = self.real.__dict__.setdefault("_runs", {})
        key = (self.user, self.allowed, self.build_mode)
        if key not in runs:
            runs[key] = await self.real.assistant(person, self.tenant, self.allowed)
            if self.build_mode is not None:
                run_id = (await self.real.m01.authorizer.thread_principal(runs[key])).run_id
                assert run_id is not None
                self.real.__dict__["_build_modes"][run_id] = self.build_mode
        return runs[key]

    async def context(self, tenant: str, kind: Any, role: Role | None = None) -> TenantContext:
        return await self.real.context(tenant, kind, role)

    async def firing_job_context(self, pins: TriggerTarget | None) -> TenantContext:
        """A webhook firing's bound ``job`` of this tenant, its new trigger pinning ``pins`` in
        M11's stand-in row; ``None`` is a plain job bound to no firing (oaf-kernel#218)."""
        pin = None if pins is None else (pins.kind, pins.id, pins.version)
        return await self.real.m01.pinned_firing_job(self.tenant, pin)

    async def advance(self, delta: Any) -> None:
        await self.real.advance(delta)

    async def _outcome(self, step: str, awaitable: Any) -> Outcome:
        token = CURRENT_OPERATION.set(_OPERATION[step])
        try:
            value = await awaitable
        except ApiError as exc:
            return Outcome(error_code=exc.code, details=dict(exc.details or {}))
        finally:
            CURRENT_OPERATION.reset(token)
        return Outcome(
            workflow_id=getattr(value, "id", None),
            problems=list(getattr(value, "problems", ()) or ()),
            value=value,
        )

    # --- steps ----------------------------------------------------------------------------

    async def create(
        self, g: WorkflowGraph, *, name: str = "wf", settings: WorkflowSettings | None = None
    ) -> Outcome:
        ctx = await self.caller()
        return await self._outcome(
            "create", self.workflows.create_workflow(ctx, name, graph=g, settings=settings)
        )

    async def revision(self, wf: str) -> int:
        return self.real.revision(wf)

    async def edit(
        self,
        wf: str,
        *,
        g: WorkflowGraph | None = None,
        settings: WorkflowSettings | None = None,
        name: str | None = None,
        if_match: int | None = None,
    ) -> Outcome:
        fields: dict[str, Any] = {}
        if g is not None:
            fields["graph"] = g
        if settings is not None:
            fields["settings"] = settings
        if name is not None:
            fields["name"] = name
        revision = await self.revision(wf) if if_match is None else if_match
        ctx = await self.caller()
        return await self._outcome(
            "edit",
            self.workflows.update_workflow_draft(ctx, wf, revision, WorkflowDraftChange(**fields)),
        )

    async def lock(self, wf: str) -> Outcome:
        return await self._outcome("lock", self.workflows.acquire_lock(await self.caller(), wf))

    async def share(self, wf: str, user: str) -> None:
        self.real.share(await self._person(), wf, await self.as_user(user)._person())

    async def draft(self, wf: str) -> WorkflowGraph:
        token = CURRENT_OPERATION.set("getWorkflow")
        try:
            return (await self.workflows.get_workflow(await self.caller(), wf)).graph
        finally:
            CURRENT_OPERATION.reset(token)

    # --- the world the workflows refer to (oaf-api#58) ----------------------------------------

    async def published_agent(self) -> str:
        return await self.real.published_agent(await self._person())

    async def publish_agent_version(self, agent_id: str) -> int:
        return await self.real.publish_agent_version(await self._person(), agent_id)

    async def default_model(self) -> dict[str, str]:
        return {"provider_id": STUB_PROVIDER, "model_name": STUB_MODEL}

    async def add_minimal_engine(self, version: str, supported_settings: Iterable[str]) -> None:
        """The release ships ``minimal`` at ``version`` from now on (P4S-39), supporting exactly
        ``supported_settings`` and the protocols ``MINIMAL`` supports -- so the default model's
        provider is still speakable and only the settings differ between versions."""
        self.real.engines.add(
            MINIMAL.model_copy(
                update={"version": version, "supported_settings": frozenset(supported_settings)}
            )
        )

    async def minimal_engine(self, version: str) -> EngineDescriptor:
        return get_engine(self.real.engines.descriptors(), "minimal", version)

    async def quick_agent_run(self, ref: DefinitionRef) -> TenantContext:
        """A quick-agent child run's own credential (P4S-39): the scope M9 records for one is its
        **parent** workflow version (or that run's test snapshot) and no child refs."""
        named = ref.test_snapshot_id if ref.test_snapshot_id is not None else ref.version
        return await self.real.version_run_context(self.tenant, ref.id, str(named))

    async def add_tool(
        self, tool_id: str, schema_version: int, *, connection_kind: str | None = None
    ) -> None:
        self.real.tools.add(tool_id, schema_version, connection_kind=connection_kind)

    async def add_connection(
        self,
        *,
        created_by: str | None = None,
        enters_box: bool = False,
        kind: str = "http_bearer",
    ) -> str:
        person = await (self if created_by is None else self.as_user(created_by))._person()
        return self.real.connections.add(person.actor.id, enters_box=enters_box, kind=kind)

    async def add_node_kind_version(self, slug: str, version: int) -> None:
        catalogue = self.workflows._catalogue
        kind = catalogue.newest(slug)
        assert kind is not None, slug
        self.workflows._catalogue = catalogue.with_kinds(
            [kind.model_copy(update={"version": version})]
        )

    # --- publish and stop (oaf-api#58) ----------------------------------------------------------

    async def publish(
        self,
        wf: str,
        *,
        override_reason: str | None = None,
        approved_action_id: str | None = None,
        tested: bool = True,
    ) -> Outcome:
        ctx = await self.caller()
        await self._run_scripted_tests(wf)
        if tested:
            await self.plant_test_run(wf)
        # The suite says when a test is planted; the harness's own planting is off.
        self.workflows.plant_before_publish = False
        try:
            out = await self._outcome(
                "publish",
                self.workflows.publish_workflow(
                    ctx,
                    wf,
                    self.real.revision(wf),
                    override_reason=override_reason,
                    approved_action_id=approved_action_id,
                ),
            )
        finally:
            self.workflows.plant_before_publish = True
        if out.error_code is not None:
            return out
        return Outcome(
            workflow_id=wf,
            version=WorkflowVersionRef(workflow_id=wf, version=out.value.version),
            value=out.value,
        )

    async def stop(self, wf: str, *, cancel_running: bool = False) -> Outcome:
        ctx = await self.caller()
        return await self._outcome(
            "stop", self.workflows.stop_workflow(ctx, wf, cancel_running=cancel_running)
        )

    async def copy(self, wf: str) -> Outcome:
        return await self._outcome(
            "copy", self.workflows.copy_workflow(await self.caller(), wf, None)
        )

    async def delete(self, wf: str) -> Outcome:
        return await self._outcome(
            "delete", self.workflows.delete_workflow(await self.caller(), wf)
        )

    async def versions(self, wf: str) -> list[int]:
        return self.real.versions(wf)

    async def newer_versions(self, wf: str) -> Mapping[str, Sequence[Any]]:
        token = CURRENT_OPERATION.set("getWorkflowNewerVersions")
        try:
            offers = await self.workflows.newer_versions_of(await self.caller(), wf)
        finally:
            CURRENT_OPERATION.reset(token)
        return {
            "agents": offers.agents,
            "workflows": offers.workflows,
            "tools": offers.tools,
            "node_kinds": offers.node_kinds,
        }

    async def approve_change(self, wf: str, operation_id: str) -> str:
        """As the acting assistant: the approval view M9 records at ``createPendingAction``, then
        a person's approval (the stand-in M9 holds both)."""
        run = await self.caller()
        revision = self.real.revision(wf)
        # Read as the run's user: the view of one revision is the same whoever asks, and M1 does
        # not yet admit the assistant's run to ``workflow.read`` (its run scope is
        # ``pinned_child``; a follow-up in the pull request).
        view = await self.workflows.approval_view(await self._person(), wf, revision)
        call = ConfirmedCall(
            operation_id=operation_id, target_kind="workflow", target_id=wf, revision=revision
        )
        return self.real.orchestrator.approve(run, call, view.content_hash)

    async def approval_used(self, action_id: str) -> bool:
        return bool(self.real.orchestrator.actions[action_id]["used"])

    async def trigger_moves(self, wf: str) -> list[tuple[int, bool]]:
        """Every M11 call for ``wf`` as ``(version, enabled)`` (OpenAgenticFramework#597)."""
        return [(v, enabled) for target, v, enabled in self.real.triggers.toggles if target == wf]

    def delay_next_trigger_move(self) -> asyncio.Event:
        released = asyncio.Event()
        service = self.real.service

        async def hold() -> None:
            service._before_follow = None  # one move only
            await released.wait()

        service._before_follow = hold
        return released

    async def rollback(self, wf: str, version: int) -> Outcome:
        return await self._outcome(
            "rollback", self.workflows.rollback_workflow(await self.caller(), wf, version)
        )

    async def workflow_state(self, wf: str) -> WorkflowState:
        token = CURRENT_OPERATION.set("getWorkflow")
        try:
            found = await self.workflows.get_workflow(await self._person(), wf)
        finally:
            CURRENT_OPERATION.reset(token)
        return WorkflowState(
            current_version=found.published_version,
            first_published_at=found.first_published_at,
            unpublished_changes=found.unpublished_changes,
            last_test=found.last_test,
        )

    async def trigger_toggles(self, wf: str) -> list[bool]:
        return [enabled for target, _, enabled in self.real.triggers.toggles if target == wf]

    async def audit(self, wf: str) -> list[tuple[str, str]]:
        return self.real.audit_actions(wf)

    async def events(self, wf: str) -> list[tuple[str, dict[str, Any]]]:
        return self.real.events(wf)

    async def audited_actions(self, wf: str) -> set[str]:
        return {action for action, _ in self.real.audit_actions(wf)}

    async def library(self) -> Any:
        """The kernel library this process ships (``default_library``): the one preview and the
        orchestrator evaluate with. Draft saves do not parse with it yet (see ``app.py``)."""
        return default_library()

    # --- samples and preview (oaf-api#59) -------------------------------------------------------

    async def finished_run(
        self,
        wf: str,
        *,
        summary_only: bool,
        node_items: Mapping[str, list[dict[str, Any]]] | None = None,
        input: Mapping[str, Any] | None = None,
    ) -> str:
        """A finished run of ``wf`` in M9's stand-in, started by the acting person."""
        return self.real.run_data.plant(
            await self._person(), wf, node_items=node_items, summary_only=summary_only, input=input
        )

    async def other_tenant_run(self) -> str:
        other = await self.real.context("t2", "session", "builder")
        g = graph(["trigger.webhook:hook", "data.code:keep"], [("hook", "keep")])
        wf = (await self.workflows.create_workflow(other, "theirs", graph=g)).id
        return self.real.run_data.plant(other, wf, node_items={"keep": [{"a": 1}]})

    async def pin_sample(self, wf: str, run_id: str, node_id: str) -> Outcome:
        ctx = await self.caller()
        return await self._outcome("pin", self.real.samples.pin_sample(ctx, wf, run_id, node_id))

    async def sample_to_test(self, wf: str, sample_id: str) -> Outcome:
        """``createWorkflowTestFromSample`` as the acting person (who holds the lock); ``value``
        has the test's ``case`` and ``node_id``."""
        out = await self._outcome(
            "sample_to_test",
            self.real.tests.create_test_from_sample(await self.caller(), wf, sample_id),
        )
        if out.error_code is not None:
            return out
        test = out.value
        return Outcome(
            value=SimpleNamespace(
                id=test.id,
                node_id=test.node_id,
                case=TestCase(input=test.input, assertions=list(test.assertions)),
            )
        )

    async def _post(self, path: str, body: Mapping[str, Any]) -> tuple[int, Any]:
        """One expression route over HTTP: the body is validated as a client's would be."""
        ctx = await self.caller()
        app = FastAPI()
        install_error_handler(app)
        app.add_exception_handler(RateLimitedError, _render_rate_limited)
        app.include_router(expressions_router(self.real.previews), prefix="/v1")
        app.dependency_overrides[current_context] = lambda: ctx
        await self.real.window.hold()
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://api.test") as http:
            r = await http.post(path, json=dict(body))
        return r.status_code, r.json()

    async def preview(self, body: Mapping[str, Any]) -> Outcome:
        status, answer = await self._post("/v1/expressions/preview", body)
        if status >= 400:
            error = answer["error"]
            return Outcome(error_code=error["code"], details=dict(error.get("details") or {}))
        return Outcome(value=answer)

    async def check(self, body: Mapping[str, Any]) -> Outcome:
        status, answer = await self._post("/v1/expressions/check", body)
        if status >= 400:
            error = answer["error"]
            return Outcome(error_code=error["code"], details=dict(error.get("details") or {}))
        problems = [Problem.model_validate(p) for p in answer["problems"]]
        return Outcome(value={"problems": problems, "type": answer["type"]})

    # --- tests and test runs (oaf-api#60) -----------------------------------------------------

    async def add_test(
        self,
        wf: str,
        case: TestCase,
        *,
        node_id: str | None = None,
        output: Mapping[str, Any] | None = None,
        node_items: Mapping[str, list[dict[str, Any]]] | None = None,
    ) -> str:
        """``createWorkflowTest`` as the acting person (who holds the lock), and what the workflow
        produces for its input: the output, or the named node's items. The upgrade check's dry
        run and ``_run_scripted_tests`` both read that script."""
        produced: dict[str, Any] = dict(output or {})
        if node_id is not None:
            produced = {"items": list((node_items or {}).get(node_id, []))}
        token = CURRENT_OPERATION.set("createWorkflowTest")
        try:
            test = await self.real.tests.create_test(
                await self._person(),
                wf,
                WorkflowTestCreate(
                    name="case", input=case.input, node_id=node_id, assertions=case.assertions
                ),
            )
        finally:
            CURRENT_OPERATION.reset(token)
        self.real.test_runs.script(wf, case, node_id, produced)
        return test.id

    async def _run_scripted_tests(self, wf: str) -> None:
        """Before a publish: the person runs the workflow's tests (``runWorkflowTests``) and each
        run ends with what the script says the workflow produces, recorded by the event job. A
        test is a real run through M9, so a publish reads the outcomes recorded at its revision
        (the pull request's ruling); this is the editor's "run tests, then publish"."""
        rows = self.real.su.execute(
            "SELECT count(*) FROM m08_workflows.workflow_tests WHERE workflow_id = %s",
            (self.real.row_id(wf),),
        ).fetchone()
        if rows is None or not rows[0]:
            return
        person = await self._person()
        token = CURRENT_OPERATION.set("runWorkflowTests")
        try:
            started = await self.real.tests.run_tests(person, wf)
        except ApiError:
            return
        finally:
            CURRENT_OPERATION.reset(token)
        for run_id in started.run_ids:
            found = self.real.su.execute(
                "SELECT test_case, node_id FROM m08_workflows.workflow_test_results "
                "WHERE run_id = %s",
                (run_id,),
            ).fetchone()
            assert found is not None
            case, node_id = TestCase.model_validate(found[0]), found[1]
            produced = self.real.test_runs.outputs.get(
                self.real.test_runs._key(wf, case, node_id), {}
            )
            if node_id is None:
                await self.real.end_test_run(self.tenant, run_id, output=produced)
            else:
                await self.real.end_test_run(
                    self.tenant, run_id, output={}, node_items={node_id: produced["items"]}
                )

    async def start_test_run(
        self, wf: str, input: dict[str, Any], *, approved_action_id: str | None = None
    ) -> Outcome:
        out = await self._outcome(
            "start_test_run",
            self.real.tests.start_test_run(
                await self.caller(),
                wf,
                StartWorkflowTestRunRequest(input=input, approved_action_id=approved_action_id),
            ),
        )
        if out.error_code is not None:
            return out
        return Outcome(value=(out.value.run_id, out.value.test_snapshot_id))

    async def run_tests(self, wf: str) -> Outcome:
        out = await self._outcome("run_tests", self.real.tests.run_tests(await self.caller(), wf))
        if out.error_code is not None:
            return out
        return Outcome(value=(out.value.test_snapshot_id, list(out.value.run_ids)))

    async def finish_test_run(
        self,
        run_id: str,
        *,
        output: Mapping[str, Any] | None = None,
        node_items: Mapping[str, list[dict[str, Any]]] | None = None,
        writer: str = "job",
        event: str = "run.run.succeeded",
    ) -> Outcome:
        """M9 ends the run; the event job records it under a credential of kind ``writer``."""
        try:
            await self.real.end_test_run(
                self.tenant,
                run_id,
                status=event.removeprefix("run.run."),
                output=dict(output or {}),
                node_items={k: list(v) for k, v in (node_items or {}).items()},
                writer=writer,
            )
        except ApiError as exc:
            return Outcome(error_code=exc.code, details=dict(exc.details or {}))
        written: dict[str, str] = self.real.__dict__.setdefault("_written_by", {})
        written[run_id] = writer
        return Outcome()

    async def plant_test_run(self, wf: str, *, passed: bool = True, no_output: bool = False) -> str:
        return plant_test_run(self.real.su, wf, passed=passed, no_output=no_output)

    async def node_kind(self, slug: str, version: int = 1) -> Mapping[str, Any]:
        token = CURRENT_OPERATION.set("listNodeKinds")
        try:
            page = await self.workflows.list_node_kinds(
                await self._person(), None, PageParams(limit=200)
            )
        finally:
            CURRENT_OPERATION.reset(token)
        kind = next(k for k in page.items if (k.slug, k.version) == (slug, version))
        dumped: Mapping[str, Any] = kind.model_dump(mode="json")
        return dumped

    async def recipes(self, q: str, limit: int | None = None) -> Outcome:
        token = CURRENT_OPERATION.set("listRecipes")
        try:
            found = await self.workflows.list_recipes(
                await self._person(), q, *([] if limit is None else [limit])
            )
        except ApiError as exc:
            return Outcome(error_code=exc.code, details=exc.details or {})
        finally:
            CURRENT_OPERATION.reset(token)
        return Outcome(value=found.model_dump(mode="json"))

    async def version_override_reason(self, wf: str, version: int) -> str | None:
        row = self.real.su.execute(
            "SELECT override_reason FROM m08_workflows.workflow_versions "
            "WHERE workflow_id = %s AND version = %s",
            (self.real.row_id(wf), version),
        ).fetchone()
        assert row is not None
        reason: str | None = row[0]
        return reason

    async def publish_interleaved(
        self, wf: str, action: Callable[[], Awaitable[Any]], *, at: str
    ) -> Outcome:
        """``before_lock``: ``action`` runs, and commits, as step 11's transaction opens (the
        lifecycle lock is its first statement), so step 11's re-check reads it. ``under_lock``:
        it starts right after step 11 read the test rows ``FOR SHARE``, on its own connection,
        and is awaited after the publish returns -- so a finish it makes waits for the commit."""
        from oaf_api.m08_workflows import service as module

        pending: list[asyncio.Task[Any]] = []
        original_hold = module.hold_lifecycle
        original_latest = module.latest_completed_test

        async def hold(conn: Any, workflow_id: str) -> None:
            if at == "before_lock" and not pending:
                pending.append(asyncio.ensure_future(asyncio.sleep(0)))
                await action()
            await original_hold(conn, workflow_id)

        async def latest(conn: Any, row_id: Any, digest: str, *, for_share: bool = False) -> Any:
            found = await original_latest(conn, row_id, digest, for_share=for_share)
            if at == "under_lock" and for_share and not pending:
                pending.append(asyncio.ensure_future(action()))
                await asyncio.sleep(0.2)  # the action is now waiting on the rows held
                assert not pending[0].done(), "the finish did not wait for the publish"
            return found

        module.hold_lifecycle = hold  # type: ignore[assignment]
        module.latest_completed_test = latest  # type: ignore[assignment]
        try:
            out = await self.publish(wf, tested=False)
        finally:
            module.hold_lifecycle = original_hold  # type: ignore[assignment]
            module.latest_completed_test = original_latest  # type: ignore[assignment]
        for task in pending:
            await task
        return out

    async def test_results(self, wf: str) -> list[Any]:
        """``listWorkflowTestResults``, oldest first (the suite reads them in the order they were
        recorded), each with the credential kind of the job that recorded it."""
        token = CURRENT_OPERATION.set("listWorkflowTestResults")
        try:
            page = await self.real.tests.list_results(
                await self._person(), wf, None, PageParams(limit=100)
            )
        finally:
            CURRENT_OPERATION.reset(token)
        written: dict[str, str] = self.real.__dict__.get("_written_by", {})
        return [
            SimpleNamespace(**r.model_dump(), written_by=written.get(r.run_id))
            for r in reversed(page.items)
        ]

    async def test_run_definition(self, run_id: str) -> Any:
        """The test run claimed again: its snapshot read as M9 reads it, under the run's own
        credential, whose recorded scope names that snapshot."""
        definition = self.real.m9.runs[run_id].definition
        assert definition.test_snapshot_id is not None
        run = await self.real.test_run_context(
            self.tenant, definition.id, definition.test_snapshot_id
        )
        return await self.workflows.get_test_snapshot(run, definition.test_snapshot_id)

    async def rescript_test(self, wf: str, test_id: str, output: Mapping[str, Any]) -> None:
        workflow_id, case, node_id = self.real.planted_test(test_id)
        assert workflow_id == wf
        self.real.test_runs.script(wf, case, node_id, dict(output))

    async def upgrade_check(self, release: PlatformRelease) -> Outcome:
        check = self.real.upgrade_check()
        self.real.__dict__["_last_check"] = check
        try:
            problems = await check.check_upgrade_compatibility(release)
        except ApiError as exc:
            return Outcome(error_code=exc.code, details=dict(exc.details or {}))
        return Outcome(value=problems)

    async def upgrade_test_failures(self, wf: str) -> list[str]:
        check: WorkflowUpgradeCheck = self.real.__dict__["_last_check"]
        return check.failing_tests(wf)

    # --- REAL_ONLY ----------------------------------------------------------------------------

    async def export_text(self) -> str:
        """The archive M2 writes for the tenant's owner, with M8 as its workflow source; no run
        and no member lines, which are M9's and M1's."""
        owner = await self.as_user("usr_owner", "owner")._person()
        archive = await build_archive(
            owner,
            ExportSources(
                runs=_NoRuns(),
                # build_archive stores nothing: no file store.
                files=None,  # type: ignore[arg-type]
                directory=_NoMembers(),
                workflows=self.workflows,
            ),
            export_id="tex_suite",
            made_at=datetime.now(UTC),
            settings={},
        )
        return archive.decode()

    async def get_with_etag(self, wf: str, etag: str | None) -> tuple[int, str]:
        """``getWorkflow`` over HTTP, through the real route and its ETag handling."""
        ctx = await self.caller()
        app = FastAPI()
        install_error_handler(app)
        app.include_router(workflows_router(self.workflows), prefix="/v1")
        app.dependency_overrides[current_context] = lambda: ctx
        headers = {} if etag is None else {"If-None-Match": etag}
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://api.test") as http:
            r = await http.get(f"/v1/workflows/{wf}", headers=headers)
        return r.status_code, r.headers.get("etag", "")

    async def tables_job_credential_may_write(self) -> set[str]:
        """The M8 tables whose wall -- the one policy that decides writes -- admits the ``job``
        credential, read from the database's own policies: a ``FOR ALL`` policy refusing the job
        names it in an ``IS DISTINCT FROM`` clause, in both ``USING`` and ``WITH CHECK``."""
        rows = self.real.su.execute(
            "SELECT tablename, qual, with_check FROM pg_policies "
            "WHERE schemaname = 'm08_workflows' AND cmd = 'ALL'"
        ).fetchall()
        refusal = "IS DISTINCT FROM 'job'::text"
        return {r[0] for r in rows if refusal not in r[1] or refusal not in (r[2] or "")}


@pytest.fixture
async def real(install: Install, fresh_db: str) -> AsyncIterator[RealWorkflowsHarness]:
    h = RealWorkflowsHarness(install, fresh_db)
    await h.start()
    try:
        yield h
    finally:
        await h.close()


class TestM08WorkflowsReal(M08WorkflowsSuite):
    @pytest.fixture
    async def harness(self, real: RealWorkflowsHarness) -> SuiteHarness:
        return SuiteHarness(real)
