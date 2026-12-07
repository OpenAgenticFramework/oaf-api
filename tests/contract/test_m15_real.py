# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``M15AssistantSuite`` against the real M15 (oaf-api#52, phase 3 Task 8).

**``BUILT``** lists the suite names this slice turns on: status and the model check,
conversations and their modes, message sequence numbers, turns round-tripped with tool calls, the
onboarding wizard's limit, skip and per-user profile, and the error catalogue.
``tests/contract/conftest.py`` deselects every other name by name, and nothing is skipped. The
names still off, and what each waits for, are in ``WAITING`` below (and the pull request body).

The harness is ``tests/m15/harness.py``'s ``RealAssistantHarness`` (real M15, M6, M8, M1 and M13
on a migrated database; M4 and M9 stubbed, for the reasons that file gives).

**Phase 4 (oaf-api#67)** turns on the run's operation list: the tool-to-operation map and the
list equal to the tools' operations. The harness's M9 records the list M15's definition hands it
(``allowed_operations``), so what these measure is M15's half; M9 recording it is
oaf-orchestrator#6's. **oaf-api#525** turns on publish and test runs through a pending action,
now that M1 admits the run the reads its operations name (oaf-kernel#227). **oaf-api#533** turns
on building (this adapter records the run's ``createWorkflow`` change through the real
``record_change``, as the box does) and the expression check (OpenAgenticFramework#370).

**Undo (oaf-api#53)** turns on the change record and undo names: the run's forward calls are its
own M6 and M8 calls (``RealAssistantHarness.forward_call``), the record comes from the real M13
read, and undo runs under M1's real undo context. The names whose forward call is a publish, a
test run or a pending action ran once the box's request tools existed (oaf-box#6): the harness's
agent request tools ask M9's stand-in, a person approves, and M6 uses the approved action up.
"""

from collections.abc import Mapping
from typing import Any, Literal

import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m01_identity import TargetRef, serving_operation
from oaf_kernel.contracts.m04_providers import ModelRef
from oaf_kernel.contracts.m15_assistant import ChangeIn
from oaf_kernel.ids import to_uuid
from oaf_kernel.testing.harness import Role
from oaf_kernel.testing.m15_assistant import M15AssistantSuite, Outcome, Reversal, ToolOutcome

from tests.dbsupport import Install
from tests.m15.harness import RealAssistantHarness

SUITE_BUILT = frozenset(
    {
        "test_status_needs_provider_without_provider",
        "test_status_refuses_model_without_tool_calling",
        "test_conversation_refused_unless_ready",
        "test_workflow_modes_unavailable_before_phase_4",
        "test_messages_get_increasing_sequence_numbers",
        "test_turns_round_trip_tool_calls",
        "test_onboarding_refuses_sixth_question",
        "test_onboarding_skip_is_recorded",
        "test_profile_belongs_to_the_user",
        # OpenAgenticFramework#569: the onboarding suggestion kept with the profile.
        "test_onboarding_suggestion_is_kept_with_the_profile",
        "test_onboarding_skip_clears_the_suggestion",
        "test_assistant_errors_have_en_and_es",
        # Phase 4's workflow modes (oaf-api#67): the run's operation list is the tool list's,
        # M8's operations included, for every mode.
        "test_allowed_operations_equal_the_tool_list",
        "test_workflow_tools_map_to_allowed_operations",
        # oaf-api#53: the run's forward calls through M6 and M8 (its draft writes and locks
        # admitted), each entry recording the run that wrote it (M13 ``run_id``), the change
        # record from the real audit read, and undo under M1's bound undo context.
        "test_run_credential_reaches_only_its_own_conversation",
        "test_change_is_recorded_with_reversing_call_derived_from_audit",
        "test_record_change_carries_no_box_supplied_reverse",
        "test_record_change_refuses_request_not_made_by_this_run",
        "test_undo_only_by_the_conversations_user",
        "test_undo_makes_reverse_under_on_behalf_of_scope_narrowed_to_one_call",
        "test_undo_of_create_refused_once_target_has_a_published_version",
        "test_undo_refused_when_target_changed_since",
        "test_undo_twice_is_refused",
        "test_undo_refuses_a_revision_the_box_claims_after_a_persons_edit",
        "test_undo_refused_when_the_user_lost_the_role_since",
        "test_undo_restores_the_audited_before_values",
        "test_assistant_and_its_user_share_the_lock_and_race_on_revision",
        "test_assistant_changes_are_audited_with_source_assistant",
        "test_undo_of_assistant_created_workflow_refused_once_published",
        # oaf-api#525: M1 admits the run the reads its operations name (oaf-kernel#227), each
        # bound to the targets the owning module resolves; here the approval view the harness's
        # M9 reads for a publish or a test run through M8's listener handler, sending the
        # operation and the confirmed target (oaf-kernel#228, oaf-api#533).
        "test_workflow_publish_goes_through_pending_action",
        "test_workflow_test_run_goes_through_pending_action",
        # oaf-box#6 (the box's agent request tools): ``agents.request_publish`` and
        # ``agents.request_test_run`` through a pending action, the confirmed call M6 takes only
        # with an approved action it uses up (``agent.confirmation_required`` otherwise), the run
        # refused an answer to its own action, and the changes no undo reverses.
        "test_undo_refuses_reverse_outside_reversible_table",
        "test_undo_cannot_answer_a_pending_action",
        "test_undo_never_publishes_connects_or_deletes_outside_its_own_creates",
        "test_publish_without_approved_action_is_refused_by_m06",
        "test_publish_goes_through_pending_action",
        "test_test_run_goes_through_pending_action",
        "test_assistant_cannot_approve_its_own_pending_action",
        # oaf-api#533: the suite's run records its ``createWorkflow`` change through the real
        # ``record_change`` (``SuiteHarness.tool``), so each turn's re-read is bound to it; and the
        # expression tools' reads are named (OpenAgenticFramework#370), bound to the same set.
        "test_builds_workflow_through_public_api",
        "test_checks_expressions_through_preview_endpoint",
        # oaf-orchestrator#6 item 2 (glue#377): the definition M9 reads at a claim, for the run's
        # own credential only, with the model the run started on.
        "test_assistant_definition_admitted_for_its_own_run",
        "test_assistant_definition_refuses_another_run",
        "test_assistant_definition_refuses_a_non_assistant_run",
        # oaf-api#556: the run's tools pinned to the stored ``oaf/assistant`` copy, installed by
        # the migrate step's real install on the migrate login, fixed for the run.
        "test_assistant_definition_pins_the_stored_assistant_package",
        "test_assistant_definition_pins_are_fixed_for_the_run",
        "test_assistant_definition_without_a_stored_assistant_package_is_unavailable",
        # OpenAgenticFramework#572: the workspace's act-without-asking setting, its admin-session
        # change, its audit, its lapse with the changer's role and the conversation's targets.
        "test_act_without_asking_is_off_by_default",
        "test_act_without_asking_only_an_admin_session_can_change_it",
        "test_act_without_asking_is_not_an_assistant_operation",
        "test_act_without_asking_change_is_audited",
        "test_assistant_definition_reads_act_without_asking_at_every_call",
        "test_act_without_asking_lapses_when_the_enabling_admin_loses_the_role",
        "test_act_without_asking_off_after_a_lapse_stays_off",
        "test_act_without_asking_targets_are_the_conversations_own",
        # It switches itself off after 24 hours (amended 2026-12-02, OpenAgenticFramework#572).
        "test_act_without_asking_ends_24_hours_after_it_was_turned_on",
        "test_act_without_asking_end_is_audited_once",
        "test_act_without_asking_on_again_while_on_does_not_extend_it",
        "test_act_without_asking_turned_on_after_its_end_starts_a_new_24_hours",
        # OpenAgenticFramework#591: a first build's waiver and the per-build switch, against M6's
        # real versions for "never published".
        "test_build_waiver_only_in_a_build_conversation",
        "test_build_waiver_unpublished_is_the_conversations_own_never_published_creates",
        "test_build_waiver_lapses_when_the_user_loses_builder",
        "test_build_switch_only_the_conversations_user_in_a_build_mode",
        "test_build_switch_is_not_an_assistant_operation",
        "test_build_switch_change_is_audited",
        "test_build_switch_is_read_at_every_call",
        # Changing without asking (OpenAgenticFramework#634).
        "test_change_switch_carries_a_change_waiver_for_the_conversations_own_target",
        "test_change_switch_only_for_a_user_who_may_publish_the_target",
        "test_change_waiver_lapses_with_the_role_or_the_publish_permission",
        "test_change_switch_change_is_audited",
        "test_change_switch_is_off_in_a_new_change_conversation",
        # oaf-kernel#292's follow-up and OpenAgenticFramework#597: a change conversation on a
        # target in any state, and the undo of a create once it has ever been published.
        "test_build_waiver_keeps_a_deleted_target_in_created_and_never_unpublished",
        "test_change_conversation_opens_on_a_target_in_any_state",
        "test_undo_of_create_refused_once_ever_published",
        # OpenAgenticFramework#628: the build mode M8 asks before a create.
        "test_build_mode_names_only_the_run_in_scope",
    }
)
#: The names ``conftest.py`` keeps: the suite's built ones and this file's own check.
BUILT = SUITE_BUILT | {"test_every_phase_3_name_is_built_or_waiting_on_a_named_ticket"}

#: Every other name of the suite, and what it waits for. The copy check edits an agent field
#: (``settings``) M6's draft does not have, so it waits on the kernel's suite naming a field M6
#: has; the same property is held for the fields it does have by ``tests/m15/test_undo.py``.
#: The web API names (OpenAgenticFramework#598, part B) wait on this harness's four web API steps
#: (``ship_api_entry``, ``import_api_by_person``, ``api_connection``, ``pending_action``) over the
#: real M05 catalogue and the M9 stand-in's answer at creation.
_WEB_API_WAIT = "OpenAgenticFramework#598 (the harness's web API steps)"

WAITING: dict[str, str] = {
    "test_a_returned_change_is_a_copy_of_the_stored_one": "oaf-kernel (M06 has no settings field)",
    "test_tools_find_returns_catalogue_entries_and_general_tools_with_its_matches": _WEB_API_WAIT,
    "test_request_add_creates_one_assistant_change_with_the_import_diff": _WEB_API_WAIT,
    "test_request_add_confirmed_imports_once_and_a_second_use_is_refused": _WEB_API_WAIT,
    "test_request_add_asks_for_no_connection_when_no_chosen_operation_needs_one": _WEB_API_WAIT,
    "test_request_add_is_answered_by_act_without_asking": _WEB_API_WAIT,
    "test_request_add_public_read_only_import_for_an_unpublished_target_is_answered_by_the_first_build_waiver": _WEB_API_WAIT,  # noqa: E501
    "test_request_add_with_a_connection_or_for_a_published_target_keeps_its_card": _WEB_API_WAIT,
    "test_tools_find_offers_the_remaining_operations_of_a_partly_imported_entry": _WEB_API_WAIT,
    "test_assistant_never_calls_create_openapi_import": _WEB_API_WAIT,
}


class SuiteHarness:
    """``M15Harness``'s steps over ``RealAssistantHarness`` that this slice's names use."""

    kind = "in_process"
    tenant = "t1"

    def __init__(self, real: RealAssistantHarness) -> None:
        self.real = real
        self.assistant = real.assistant

    async def context(self, tenant: str, kind: Any, role: Role | None = None) -> TenantContext:
        return await self.real.context(tenant, kind, role)

    async def advance(self, delta: Any) -> None:
        await self.real.advance(delta)

    async def session(
        self, user: str, role: Role = "builder", *, tenant: str | None = None
    ) -> TenantContext:
        return await self.real.person(user, tenant or self.tenant, role)

    async def plant_status(
        self, state: Literal["needs_provider", "model_cannot_use_tools", "ready"]
    ) -> None:
        self.real.providers.state = state

    async def run_context(self, conversation_id: str) -> TenantContext:
        return await self.real.run_context_of(conversation_id)

    async def end_run(self, conversation_id: str) -> None:
        await self.real.end_run(conversation_id)

    async def make_agent(self, user: str) -> str:
        ctx = await self.session(user)
        return (await self.real.service.create_agent(ctx, "Made by hand", None)).id

    async def events(self) -> list[tuple[str, dict[str, Any]]]:
        return self.real.events()

    # --- phase 4 ----------------------------------------------------------------------------

    async def enable_workflows(self) -> None:
        await self.real.enable_workflows()
        self.assistant = self.real.assistant

    async def tool(self, conversation_id: str, tool: str, **args: Any) -> ToolOutcome:
        """The run's tool call, and, for a workflow it creates, the change recorded as the box
        records it: ``recordAssistantChange`` under the run's own credential, through the real
        ``record_change``, which finds the run's audit entry of the call by its request id
        (oaf-api#53). That record is what binds the workflow to ``run_workflows``, so every later
        ``getWorkflow`` and expression read of it is admitted, and no other workflow is."""
        done = await self.real.tool(conversation_id, tool, **args)
        if tool == "workflows.create" and done.error_code is None:
            made, request = self.real.requests[-1]
            assert made == tool
            run = await self.real.run_context_of(conversation_id)
            await self.real.assistant.record_change(
                run,
                conversation_id,
                ChangeIn(
                    request_id=request,
                    operation_id="createWorkflow",
                    target_kind="workflow",
                    target_id=str(done.value["id"]),
                    revision_after=int(done.value["revision"]),
                ),
            )
        return done

    async def workflow_run(
        self, workflow_id: str, node_id: str, items: list[dict[str, Any]]
    ) -> str:
        return await self.real.workflow_run(workflow_id, node_id, items)

    async def approve(self, user: str, pending_action_id: str) -> ToolOutcome:
        return await self.real.approve(user, pending_action_id, self.tenant)

    async def read_workflow(self, user: str, workflow_id: str) -> dict[str, Any]:
        return await self.real.read_workflow(user, workflow_id, self.tenant)

    async def recorded_allowed_operations(self, conversation_id: str) -> frozenset[str]:
        return await self.real.recorded_allowed_operations(conversation_id)

    # --- the definition M9 reads at a claim (glue#377) --------------------------------------

    async def change_default_model(self) -> ModelRef:
        return await self.real.change_default_model()

    async def non_assistant_run(self) -> TenantContext:
        return await self.real.non_assistant_run(self.tenant)

    async def install_assistant_package(self, version: str) -> str:
        return await self.real.install_assistant_package(version)

    # --- REAL_ONLY (oaf-box#6) ----------------------------------------------------------------

    async def approve_as_run(self, conversation_id: str, pending_action_id: str) -> Outcome:
        return await self.real.approve_as_run(conversation_id, pending_action_id)

    async def pending_action_state(self, pending_action_id: str) -> str:
        return await self.real.pending_action_state(pending_action_id)

    async def publish_as_run(
        self, conversation_id: str, agent: str, *, approved_action_id: str | None = None
    ) -> Outcome:
        return await self.real.publish_as_run(
            conversation_id, agent, approved_action_id=approved_action_id
        )

    # --- undo (oaf-api#53) ------------------------------------------------------------------

    async def forward_call(
        self,
        conversation_id: str,
        operation_id: str,
        *,
        target_id: str | None = None,
        fields: Mapping[str, Any] | None = None,
    ) -> ChangeIn:
        return await self.real.forward_call(
            conversation_id, operation_id, target_id=target_id, fields=dict(fields or {})
        )

    async def person_call(
        self,
        user: str,
        operation_id: str,
        *,
        target_id: str,
        fields: Mapping[str, Any] | None = None,
    ) -> ChangeIn:
        assert operation_id == "updateAgentDraft", operation_id
        return await self.real.person_call(user, target_id, dict(fields or {}), self.tenant)

    async def edit_by_person(self, user: str, agent: str, **fields: Any) -> None:
        await self.real.person_call(user, agent, fields, self.tenant)

    async def publish_by_person(self, user: str, target: str) -> None:
        await self.real.publish_by_person(user, target, self.tenant)

    async def plant_workflow_test_run(self, wf: str, *, passed: bool = True) -> None:
        await self.real.plant_workflow_test_run(wf, passed=passed)

    async def stop_by_person(self, user: str, agent: str) -> None:
        """``user`` stops ``agent``'s live version (OpenAgenticFramework#597)."""
        ctx = await self.real.person(user, self.tenant)
        with serving_operation("stopAgent"):
            await self.real.service.stop_agent(ctx, agent)

    async def revision(self, target: str) -> int | None:
        if target.startswith("wf_"):
            revision, state = self.real.workflow_state(target)
            return None if state == "deleted" else revision
        return self.real.agent_revision(target)

    async def reversals(self) -> list[Reversal]:
        return list(self.real.targets.reversals)

    async def set_role(self, user: str, role: Role) -> None:
        await self.real.set_role(user, role, self.tenant)

    async def edit_as_user(self, user: str, agent: str, *, if_match: int, **fields: Any) -> Outcome:
        return await self.real.edit_agent(
            await self.session(user), agent, if_match=if_match, fields=fields
        )

    async def edit_as_assistant(
        self, conversation_id: str, agent: str, *, if_match: int, **fields: Any
    ) -> Outcome:
        run = await self.real.run_context_of(conversation_id)
        return await self.real.edit_agent(run, agent, if_match=if_match, fields=fields)

    async def audit(self, target: str) -> list[tuple[str, str]]:
        return self.real.audit_of(target)

    async def settings_audit(self) -> list[tuple[Any, Any, str, str]]:
        """``assistant.settings.updated`` entries of this tenant (OpenAgenticFramework#572)."""
        tenant = (await self.session("usr_ana")).tenant_id
        rows = self.real.su.execute(
            "SELECT before, after, actor_id, source FROM m13_observability.audit_entries "
            "WHERE action = 'assistant.settings.updated' AND target_id = %s ORDER BY seq",
            (tenant,),
        ).fetchall()
        return [(r[0], r[1], r[2], r[3]) for r in rows]

    async def settings_history(self) -> list[tuple[str, Any, Any]]:
        """``assistant.settings.updated`` and ``assistant.settings.lapsed`` entries of this tenant,
        in the order recorded (amended 2026-12-02, OpenAgenticFramework#572)."""
        tenant = (await self.session("usr_ana")).tenant_id
        rows = self.real.su.execute(
            "SELECT action, before, after FROM m13_observability.audit_entries "
            "WHERE action IN ('assistant.settings.updated', 'assistant.settings.lapsed') "
            "AND target_id = %s ORDER BY seq",
            (tenant,),
        ).fetchall()
        return [(r[0], r[1], r[2]) for r in rows]

    async def conversation_settings_audit(self) -> list[tuple[str, Any, Any, str, str]]:
        """``assistant.conversation.settings_updated`` entries of this tenant
        (OpenAgenticFramework#591)."""
        tenant = (await self.session("usr_ana")).tenant_id
        rows = self.real.su.execute(
            "SELECT target_id, before, after, actor_id, source "
            "FROM m13_observability.audit_entries "
            "WHERE action = 'assistant.conversation.settings_updated' AND tenant_id = %s "
            "ORDER BY seq",
            (to_uuid(tenant, "ten"),),
        ).fetchall()
        return [(r[0], r[1], r[2], r[3], r[4]) for r in rows]

    async def share(self, agent: str, user: str) -> None:
        grantee = (await self.session(user)).actor.id
        await self.real.m01.share(
            TargetRef(kind="agent", id=agent), grantee, ["agent.read", "agent.edit"]
        )

    async def share_publish(self, agent: str, user: str, allowed: bool) -> None:
        """A share for reading, editing and publishing, or none (OpenAgenticFramework#634)."""
        grantee = (await self.session(user)).actor.id
        ref = TargetRef(kind="agent", id=agent)
        await self.real.m01.unshare(ref, grantee)
        if allowed:
            await self.real.m01.share(ref, grantee, ["agent.read", "agent.edit", "agent.publish"])

    async def read_fields(self, agent: str) -> dict[str, Any]:
        ana = await self.session("usr_ana")
        return (await self.real.service.get_agent(ana, agent)).model_dump(mode="json")


@pytest.fixture
async def real(install: Install, fresh_db: str) -> Any:
    h = RealAssistantHarness(install, fresh_db)
    await h.start()
    try:
        yield h
    finally:
        await h.close()


class TestM15AssistantReal(M15AssistantSuite):
    @pytest.fixture
    async def harness(self, real: RealAssistantHarness) -> SuiteHarness:
        return SuiteHarness(real)


def test_every_phase_3_name_is_built_or_waiting_on_a_named_ticket() -> None:
    """No name of the suite is off by accident: each is either turned on here or waits on the
    ticket named for it, and none is both."""
    names = {n for n in dir(M15AssistantSuite) if n.startswith("test_")}
    assert SUITE_BUILT | set(WAITING) == names, sorted(names - SUITE_BUILT - set(WAITING))
    assert not SUITE_BUILT & set(WAITING)
