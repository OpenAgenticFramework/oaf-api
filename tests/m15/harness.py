# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``RealAssistantHarness``: the real M15 on a real database (oaf-api#52).

What is real: **M15** (``PostgresAssistant`` over ``m15_assistant``, its migration and its walls),
**M1** (credentials, the resolver that makes an assistant run's credential act for its user with
source ``assistant``, and the real ``authorize`` over M15's declared actions and operation table),
**M13** (the real audit log) and **M6** (the agents a targeted mode names, created and read through
the real service). These come from ``RealAgentsHarness``.

What stands in, and why:

* **M4** is ``StubProviders``: M15 asks it three questions (is there a provider, what is the
  assistant default, what does the catalogue say of that model) and each is M4's own contract
  operation, measured in ``tests/m04``. What matters here is what M15 does with each answer, which
  the stub makes drivable: no provider, a default without tool calling, a capable default.
* **M9** is ``StubRuns``: M9 is oaf-orchestrator's. It does here what M9's ``start_run`` does for
  ``kind="assistant"`` that M15 can observe -- a run id, a ``run`` credential for that run, and the
  run scope M9 records through ``M01.record_run_scope`` (the on-behalf-of user and the operation
  list, R12) -- and ``send_input`` answers increasing sequence numbers per run. The list it
  records is the one M15's definition hands it (``allowed_operations()``): against this stub the
  suite names on the list measure M15's half, and M9 recording exactly that list is M9's to prove
  (oaf-orchestrator#6).

``Served`` binds ``CURRENT_OPERATION`` around each call, as M12's gateway does for the route, so
M1 confines the assistant's run to its operation list exactly as it does behind the gateway.

**Phase 4 (oaf-api#67).** ``enable_workflows`` rebuilds M15 with the workflow modes on and a
workflow target read through the real **M8** (``PostgresWorkflows`` on the same database, M1, M13
and M6, over ``tests/m08/harness.py``'s stand-ins for M5 and M11). ``tool`` is the box's workflow
tool: one public M8 call under the conversation run's own credential, with ``CURRENT_OPERATION``
bound to the operation the tool wraps (``WORKFLOW_TOOLS``), so M1 and M8 decide it as they do
behind the gateway. **M9's pending actions** are ``StubPendingActions``: ``createPendingAction``
asks M8's ``approval_view`` under the run's credential, as M9 does, bound to the one target the
``assistant_change`` confirms (``confirmed_target``, oaf-api#525), a person approves, and
``consume_approved_action`` admits the approved action once, to the run that asked, for the call
and the content hash it was approved for. M8's **test runs** go to ``tests/m08/harness.py``'s
``StubTestRuns`` and its **expression check** is the real ``ExpressionPreviews``. The stand-in
calls ``approval_view`` in process, so it can bind the target as M9 declares it; over the internal
listener the read stays refused until the request carries the operation and the target
(oaf-kernel#228, ``tests/m08/test_internal.py``).

**The agent request tools (oaf-box#6).** ``agents.request_publish`` and
``agents.request_test_run`` go through the same ``StubPendingActions``: ``createPendingAction``
reads M6's ``approval_view`` under the run's credential, bound to the confirmed agent, and the
``.confirmed`` step is the real ``publishAgent`` or ``startAgentTestRun`` with
``approved_action_id``, which M6 uses up through ``consume_approved_action`` (M6 is bound to the
stand-in with ``use_approvals``, as ``app.py`` binds it to oaf-orchestrator's client). M9's own
audit entry of a ``createPendingAction`` (``pending_actions.created``, naming the action) is
written to the real M13 log by the stand-in, as M9 writes it through M13. ``approve_as_run`` is
M9's ``approvePendingAction`` as far as it reaches M1: M9 asks this process's ``authorize`` for
``pending_action.answer`` serving ``approvePendingAction``, and the run's operation list does not
hold it.

**Undo (oaf-api#53).** M15 is built with the real M1 credentials as its undo contexts, wrapped by
``RecordingUndo``, and the real ``AssistantTargets`` wrapped by ``RecordingTargets``: each
reversing call that M6 or M8 accepted is recorded with the context it ran under (``reversals``).
The forward calls (``forward_call``) are the run's own public M6 and M8 calls under its
credential, each its own request, serving its operation, so M13 records the run that wrote each
entry and M15 finds it with the real ``query_audit``.
"""

import asyncio
import contextvars
import json
import shutil
import tempfile
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m01_identity import (
    UNBOUND,
    Target,
    TargetRef,
    Unbound,
    serving_bound_targets,
    serving_operation,
)
from oaf_kernel.contracts.m04_providers import ModelDefaults, ModelRef
from oaf_kernel.contracts.m08_workflows import ACTIONS as M08_ACTIONS
from oaf_kernel.contracts.m08_workflows import (
    ApprovalView,
    ApprovalViewRequest,
    WorkflowGraph,
    triggers_request_digest,
)
from oaf_kernel.contracts.m09_orchestrator import (
    ANSWER_ACTION,
    ANSWER_OPERATIONS,
    ConfirmedCall,
)
from oaf_kernel.contracts.m09_orchestrator import PendingAction as M9PendingAction
from oaf_kernel.contracts.m15_assistant import ACTIONS as M15_ACTIONS
from oaf_kernel.contracts.m15_assistant import (
    ASSISTANT_TOOLS,
    WORKFLOW_TOOLS,
    ChangeIn,
    ReversingCall,
)
from oaf_kernel.db.scope import current_tenant_context
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid, new_id, to_uuid
from oaf_kernel.pagination import PageParams
from oaf_kernel.providers.types import ModelCapabilities, ModelInfo
from oaf_kernel.testing.harness import Role
from oaf_kernel.testing.m08_workflows import graph
from oaf_kernel.testing.m15_assistant import ApiCall, Outcome, Reversal, ToolOutcome
from pydantic import SecretStr

from oaf_api.app import AssistantTargets, served_operation_reads
from oaf_api.m01_identity.directory import PostgresDirectory
from oaf_api.m01_identity.orchestrator_actions import ORCHESTRATOR_ACTIONS
from oaf_api.m06_agents.service import OPERATION_ACTIONS as M06_OPERATIONS
from oaf_api.m06_agents.types import AgentDraftChange, StartAgentTestRunRequest
from oaf_api.m08_workflows.internal import WorkflowsInternal
from oaf_api.m08_workflows.preview import (
    CheckExpressionRequest,
    ExpressionPreviews,
    PreviewExpressionRequest,
)
from oaf_api.m08_workflows.samples import BoundStepItems, WorkflowSamples
from oaf_api.m08_workflows.service import OPERATION_ACTIONS as M08_OPERATIONS
from oaf_api.m08_workflows.service import PostgresWorkflows, default_library
from oaf_api.m08_workflows.tests_runner import PostgresWorkflowTests
from oaf_api.m08_workflows.types import StartWorkflowTestRunRequest, WorkflowDraftChange
from oaf_api.m12_outside_doors.rate_limit import PreviewRateLimiter
from oaf_api.m15_assistant.definition import DEFINITION_VERSION, allowed_operations
from oaf_api.m15_assistant.service import OPERATIONS, AssistantAudit, PostgresAssistant
from tests.dbsupport import Install
from tests.m05.platform_packages import PlatformInstaller, assistant_manifest, signed_mount
from tests.m06.harness import (
    MINIMAL,
    STUB_MODEL,
    STUB_PROVIDER,
    STUB_TOOLS_MODEL,
    RealAgentsHarness,
)
from tests.m08.harness import (
    StubFiles,
    StubRunData,
    StubTestRuns,
    StubTools,
    StubTriggers,
    StubWorkflowConnections,
    TestedWorkflows,
    plant_test_run,
)

#: The tenant's second provider and its capable model, for ``change_default_model``.
OTHER_PROVIDER = "prv_" + "2" * 32
OTHER_TOOLS_MODEL = "other-tools"
#: The agent an agent run of ``non_assistant_run`` runs.
AGENT_OF_RUN = "agt_" + "3" * 32

#: Each ``Assistant`` method and the operationId its route serves.
OPERATION_OF = {
    "status": "getAssistantStatus",
    "start_conversation": "createAssistantConversation",
    "get_conversation": "getAssistantConversation",
    "list_conversations": "listAssistantConversations",
    "send_message": "sendAssistantMessage",
    "list_turns": "listAssistantTurns",
    "append_turns": "appendAssistantTurns",
    "record_change": "recordAssistantChange",
    "list_changes": "listAssistantChanges",
    "get_profile": "getOnboardingProfile",
    "save_profile": "saveOnboardingProfile",
    "undo": "undoAssistantChange",
}

Status = Literal["needs_provider", "model_cannot_use_tools", "ready"]

#: The agent request tools (oaf-box#6) and their ``.confirmed`` steps.
_AGENT_REQUESTS = ("agents.request_publish", "agents.request_test_run")

#: A draft publish accepts: a prompt, a model and an engine.
_PUBLISHABLE: dict[str, Any] = {
    "prompt": "Answer briefly.",
    "model": {"provider_id": STUB_PROVIDER, "model_name": STUB_MODEL},
    "engine": {"engine_id": MINIMAL.engine_id, "version": MINIMAL.version},
}


class StubProviders:
    """M15's ``ProviderReads``: the tenant's providers, its assistant default and the catalogue,
    as M4 would answer them, over ``RealAgentsHarness``'s ``StubModels``."""

    def __init__(self, models: Any) -> None:
        self._models = models
        self.state: Status = "ready"
        #: The capable default ``ready`` names; ``change_default_model`` moves it.
        self.ready_model = ModelRef(provider_id=STUB_PROVIDER, model_name=STUB_TOOLS_MODEL)

    async def has_provider(self, ctx: TenantContext) -> bool:
        return self.state != "needs_provider"

    async def get_defaults(self, ctx: TenantContext) -> ModelDefaults:
        if self.state == "needs_provider":
            return ModelDefaults()
        if self.state == "ready":
            return ModelDefaults(assistant_model=self.ready_model)
        return ModelDefaults(
            assistant_model=ModelRef(provider_id=STUB_PROVIDER, model_name=STUB_MODEL)
        )

    async def get_model(self, ctx: TenantContext, provider_id: str, model_name: str) -> ModelInfo:
        info: ModelInfo = await self._models.get_model(ctx, provider_id, model_name)
        return info


class StubRuns:
    """M9's ``start_run`` and ``sendRunInput`` as M15 sees them (module docstring)."""

    def __init__(self, real: "RealAssistantHarness") -> None:
        self._real = real
        self.runs: dict[str, tuple[str, uuid.UUID, SecretStr]] = {}  # conversation -> run
        self._seq: dict[str, int] = {}
        self.inputs: list[tuple[str, dict[str, Any]]] = []
        #: What each start found of its conversation's row: ``(state, run_id)`` or ``None``.
        self.row_at_start: list[tuple[str, str | None] | None] = []
        #: The next start raises this, as M9 refusing or failing would.
        self.fail_next: ApiError | None = None
        #: The model each start was handed, by conversation.
        self.models: dict[str, ModelRef] = {}
        #: The next input raises this, as M9 refusing or failing would.
        self.fail_next_input: ApiError | None = None
        #: What each input found of the conversation holding its run id: its state, or ``None``.
        self.row_at_input: list[str | None] = []
        #: The runs with an open pending action, and how often M9 was asked for them.
        self.waiting: set[str] = set()
        self.waiting_reads = 0
        #: The next read of them raises this, as an M9 that cannot be reached would.
        self.fail_next_waiting: ApiError | None = None
        #: The runs M9 was asked to cancel, with the state of their conversation at that moment.
        self.cancelled: list[tuple[str, str | None]] = []
        #: The next cancel raises this, as M9 refusing or failing would.
        self.fail_next_cancel: ApiError | None = None

    async def start(
        self,
        ctx: TenantContext,
        conversation_id: str,
        mode: str,
        target_id: str | None,
        model: ModelRef,
    ) -> str:
        found = self._real.su.execute(
            "SELECT state, run_id FROM m15_assistant.conversations WHERE id = %s",
            (to_uuid(conversation_id, "asc"),),
        ).fetchone()
        self.row_at_start.append(None if found is None else (found[0], found[1]))
        if self.fail_next is not None:
            failure, self.fail_next = self.fail_next, None
            raise failure
        if conversation_id in self.runs:  # keyed by the conversation: a retry is the same run
            return from_uuid(self.runs[conversation_id][1], "run")
        run = uuid.uuid4()
        self.models[conversation_id] = model
        # As M9 records it: the definition's pin, and the start's model's provider (R22).
        self._real.su.execute(
            "INSERT INTO m01_identity.run_scopes (tenant_id, run_id, version_ref, started_by, "
            "on_behalf_of_user_id, allowed_operations, providers) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s)",
            (
                to_uuid(ctx.tenant_id, "ten"),
                run,
                f"assistant:assistant:{DEFINITION_VERSION}",
                ctx.actor.id,
                ctx.actor.id,
                sorted(allowed_operations()),
                [model.provider_id],
            ),
        )
        value = self._real.m01._seed("run", ctx.tenant_id, run)
        self.runs[conversation_id] = (ctx.tenant_id, run, value)
        return from_uuid(run, "run")

    async def cancel(self, ctx: TenantContext, run_id: str) -> None:
        assert ctx.credential == "session"
        found = self._real.su.execute(
            "SELECT state FROM m15_assistant.conversations WHERE run_id = %s", (run_id,)
        ).fetchone()
        self.cancelled.append((run_id, None if found is None else found[0]))
        if self.fail_next_cancel is not None:
            failure, self.fail_next_cancel = self.fail_next_cancel, None
            raise failure

    async def waiting_on_a_person(self, ctx: TenantContext) -> frozenset[str]:
        assert ctx.credential == "session"  # M9 admits a person's own credential alone
        self.waiting_reads += 1
        if self.fail_next_waiting is not None:
            failure, self.fail_next_waiting = self.fail_next_waiting, None
            raise failure
        return frozenset(self.waiting)

    async def send_input(self, ctx: TenantContext, run_id: str, payload: dict[str, Any]) -> int:
        found = self._real.su.execute(
            "SELECT state FROM m15_assistant.conversations WHERE run_id = %s",
            (run_id,),
        ).fetchone()
        self.row_at_input.append(None if found is None else found[0])
        if self.fail_next_input is not None:
            failure, self.fail_next_input = self.fail_next_input, None
            raise failure
        self._seq[run_id] = self._seq.get(run_id, 0) + 1
        self.inputs.append((run_id, payload))
        return self._seq[run_id]


class RunCannotReadApprovalView(Exception):
    """M8's ``approval_view`` refused the assistant's run. M1 admits it as the read M9's
    ``createPendingAction`` names, bound to the confirmed target (oaf-api#525); raised rather than
    answered as a tool error, so a refusal there fails a test for exactly this reason."""


@dataclass
class PendingAction:
    conversation_id: str
    run: str  # the asking run's credential, by its hash
    tool: str
    call: ConfirmedCall
    content_hash: str
    approved_by: str | None = None
    #: Who answered it, once ``approved_by`` is set: ``setting`` for the workspace's *act without
    #: asking* (OpenAgenticFramework#572), ``deadline`` for its deadline.
    answered_by_kind: str = "session"
    used: bool = False


#: Who may have answered an ``assistant_change`` for M9 to let it be used: oaf-orchestrator's
#: ``pending.assistant_change.CONSUMABLE_BY``, ``setting`` included since
#: OpenAgenticFramework#572. Never its deadline.
_M9_CONSUMABLE_BY: frozenset[str] = frozenset({"session", "api_key", "approval_link", "setting"})


def _confirms(approved: ConfirmedCall, call: ConfirmedCall) -> bool:
    """M9's comparison (oaf-orchestrator#108, oaf-kernel#204): the request digest only when the
    approval carries one, the rest of the call always."""
    if approved.request_digest is not None and call.request_digest != approved.request_digest:
        return False
    unbound = {"request_digest": None}
    return approved.model_copy(update=unbound) == call.model_copy(update=unbound)


class StubPendingActions:
    """M9's ``createPendingAction`` (an ``assistant_change``), a person's approval, and
    ``consume_approved_action`` and ``cancel_runs_of`` as M8 calls them (module docstring).

    ``view_as_user``: read the approval view as the run's user instead of the run, as M8's own
    tests do; the view of one revision is the same whoever reads it."""

    def __init__(self) -> None:
        self.actions: dict[str, PendingAction] = {}
        self.consumed: list[str] = []
        self.view_as_user = False

    async def consume_approved_action(
        self, ctx: TenantContext, action_id: str, call: ConfirmedCall, content_hash: str
    ) -> None:
        action = self.actions.get(action_id)
        if action is None:
            raise ApiError("pending_action.not_found", status=404)
        if (
            action.approved_by is None
            or action.answered_by_kind not in _M9_CONSUMABLE_BY
            or action.run != ctx.credential_hash.get_secret_value()
            or not _confirms(action.call, call)
        ):
            raise ApiError("pending_action.not_approved", status=409)
        if action.used:
            raise ApiError("pending_action.already_used", status=409)
        if action.content_hash != content_hash:
            raise ApiError("pending_action.changed_since_approval", status=409)
        action.used = True
        self.consumed.append(action_id)

    async def cancel_runs_of(self, ctx: TenantContext, kind: str, id: str) -> int:
        return 0

    async def get_pending_action(self, ctx: TenantContext, action_id: str) -> M9PendingAction:
        """M9's ``get_pending_action`` as a run sees it: only its own run's actions, as M9 stores
        them (an approved ``assistant_change``, answered by a session, used or not)."""
        action = self.actions.get(action_id)
        if action is None or action.run != ctx.credential_hash.get_secret_value():
            raise ApiError("pending_action.not_found", status=404)
        approved = action.approved_by is not None
        return M9PendingAction(
            id=action_id,
            kind="assistant_change",
            run_id=None,
            step_id=None,
            created_by_kind="run",
            created_by_subject=None,
            created_by_run=None,
            ledger_key=None,
            confirms=action.call,
            content_hash=action.content_hash,
            used_at=datetime.now(UTC) if action.used else None,
            change_diff=None,
            subject=action.tool,
            description="",
            form_schema=None,
            deadline=None,
            deadline_outcome=None,
            status="approved" if approved else "open",
            answered_by=None,
            answered_by_kind=action.answered_by_kind if approved else None,
            comment=None,
            form_values=None,
            answered_at=None,
        )

    def state(self, action_id: str) -> str:
        """M9's state of the action: ``open`` until a person answers it."""
        action = self.actions[action_id]
        if action.used:
            return "used"
        return "open" if action.approved_by is None else "approved"


@dataclass
class Minted:
    """One undo context M1 handed M15: what it was asked to admit."""

    context: TenantContext
    run_id: str
    operation_id: str
    target: TargetRef


class RecordingUndo:
    """M1's real ``on_behalf_of_undo_context``, remembering each context it minted."""

    def __init__(self, credentials: Any) -> None:
        self._credentials = credentials
        self.minted: dict[str, Minted] = {}

    async def on_behalf_of_undo_context(
        self,
        ctx: TenantContext,
        run_id: str,
        operation_id: str,
        target: TargetRef,
        *,
        body_digest: str | None = None,
        if_match: int | None | Unbound = UNBOUND,
    ) -> TenantContext:
        undo: TenantContext = await self._credentials.on_behalf_of_undo_context(
            ctx, run_id, operation_id, target, body_digest=body_digest, if_match=if_match
        )
        self.minted[undo.request_id] = Minted(undo, run_id, operation_id, target)
        return undo


class RecordingTargets(AssistantTargets):
    """``app.py``'s ``AssistantTargets``, recording every reversing call the module accepted."""

    def __init__(self, undo: RecordingUndo, *args: Any) -> None:
        super().__init__(*args)
        self._undo = undo
        self.reversals: list[Reversal] = []
        #: The body each accepted reversing call sent, beside ``reversals``.
        self.bodies: list[dict[str, Any]] = []

    async def reverse(self, ctx: TenantContext, call: ReversingCall, body: dict[str, Any]) -> None:
        await super().reverse(ctx, call, body)
        minted = self._undo.minted[ctx.request_id]
        self.reversals.append(
            Reversal(
                call=call,
                source=ctx.source,
                on_behalf_of_user_id=ctx.actor.id,
                run_id=minted.run_id,
                admitted=frozenset({(minted.operation_id, minted.target.id)}),
            )
        )
        self.bodies.append(dict(body))


class Served:
    """``Assistant`` with ``CURRENT_OPERATION`` bound around each call, as the gateway binds it."""

    def __init__(self, inner: PostgresAssistant) -> None:
        self._inner = inner

    def __getattr__(self, name: str) -> Any:
        method = getattr(self._inner, name)
        operation = OPERATION_OF.get(name)
        if operation is None:
            return method

        async def call(*args: Any, **kwargs: Any) -> Any:
            with serving_operation(operation):
                return await method(*args, **kwargs)

        return call


class RealAssistantHarness(RealAgentsHarness):
    def __init__(self, install: Install, database: str) -> None:
        super().__init__(install, database)
        self.providers = StubProviders(self.models)
        self.runs = StubRuns(self)
        self.real_assistant: PostgresAssistant
        self.audit_reads: AssistantAudit | None = None
        self._users: dict[tuple[str, str], str] = {}
        self.workflows: PostgresWorkflows
        self.pending = StubPendingActions()
        #: Every workflow tool call's ``(tool, request id)``, in order.
        self.requests: list[tuple[str, str]] = []
        self.workflow_triggers = StubTriggers()
        self.undo_contexts: RecordingUndo
        self.targets: RecordingTargets
        #: Each agent request's pending action and the request id of its ``createPendingAction``.
        self.pending_requests: dict[str, str] = {}
        #: The migrate step's platform install, made at the first ``install_assistant_package``.
        self._platform: PlatformInstaller | None = None
        self._platform_dir = Path()

    async def start(self) -> None:
        await super().start()
        self.m01.registry.declare(M15_ACTIONS)
        self.m01.registry.declare_operations(OPERATIONS)
        self.m01.registry.declare(M08_ACTIONS)
        self.m01.registry.declare_operations(M08_OPERATIONS)
        self.m01.registry.declare_operations(M06_OPERATIONS)
        # M9's actions, which M9 asks this process's ``authorize`` to decide (``app.py``).
        self.m01.registry.declare(ORCHESTRATOR_ACTIONS)
        # M6's publish and test run use the assistant's approved action up through M9, as
        # ``app.py`` binds oaf-orchestrator's client.
        self.service.use_approvals(self.pending)
        # Each module's secondary reads for an on-behalf-of run, as ``app.py`` declares them.
        self.m01.registry.declare_operation_reads(served_operation_reads())
        # As ``app.py`` builds M8, over the real M6 and M8's own harness stand-ins for M5 and M11.
        self.workflows = TestedWorkflows(
            self.engine,
            self.audit,
            self.m01.authorizer,
            clock=self.now,
            library=default_library(),
            agents=self.service,
            tools=StubTools(),
            connections=StubWorkflowConnections(),
            models=self.models,
            engines=self.engines,
            approvals=self.pending,
            runs=self.pending,
            triggers=self.workflow_triggers,
        )
        self.workflows.su = self.su
        # M8's samples, expression check and test runs, as ``app.py`` builds them, over
        # ``tests/m08/harness.py``'s stand-ins for M9 and M18.
        # M9's step items as ``app.py`` wraps them: an on-behalf-of run reads a run's items only
        # while serving ``previewExpression``, for a run of a bound workflow (glue#370).
        self.run_data = StubRunData()
        self.samples = WorkflowSamples(
            self.engine,
            self.audit,
            self.m01.authorizer,
            runs=BoundStepItems(self.run_data, self.m01.authorizer),
            files=StubFiles(),
            clock=self.now,
        )
        self.previews = ExpressionPreviews(
            self.samples,
            library=self.workflows.library,
            limiter=PreviewRateLimiter(self.engine),
            run_workflows=self.workflows.workflows_of_run,
        )
        self.test_runs = StubTestRuns()
        self.workflow_tests = PostgresWorkflowTests(
            self.engine, self.workflows, runs=self.test_runs, samples=self.samples, clock=self.now
        )
        self.undo_contexts = RecordingUndo(self.m01.credentials)
        self.real_assistant = self._build_assistant(workflow_modes=False)

    def _build_assistant(self, *, workflow_modes: bool) -> PostgresAssistant:
        assistant = self._new_assistant(workflow_modes=workflow_modes)
        # As ``app.py`` binds it: the workflows M8's ``getWorkflow`` reaches for the run.
        self.workflows.use_run_workflows(assistant)
        return assistant

    def _new_assistant(self, *, workflow_modes: bool) -> PostgresAssistant:
        reversals = [] if not hasattr(self, "targets") else self.targets.reversals
        bodies = [] if not hasattr(self, "targets") else self.targets.bodies
        self.targets = RecordingTargets(
            self.undo_contexts,
            self.service,
            None,
            self.workflows if workflow_modes else None,
        )
        self.targets.reversals, self.targets.bodies = reversals, bodies
        return PostgresAssistant(
            self.engine,
            self.audit if self.audit_reads is None else self.audit_reads,
            self.m01.authorizer,
            self.providers,
            self.runs,
            self.targets,
            clock=self.now,
            workflow_modes=workflow_modes,
            undo_contexts=self.undo_contexts,
            roles=PostgresDirectory(self.engine),
        )

    async def enable_workflows(self) -> None:
        """Phase 4 is on: M15 as ``app.py`` builds it where M8 is served."""
        self.real_assistant = self._build_assistant(workflow_modes=True)

    @property
    def assistant(self) -> Any:
        return Served(self.real_assistant)

    # --- people ------------------------------------------------------------------------------

    async def person(self, label: str, tenant: str, role: Role = "builder") -> TenantContext:
        """A session of the user labelled ``label`` in ``tenant``: the same real user every
        time, made a member of ``tenant`` with ``role`` the first time it is asked for there."""
        email = f"{label}@example.com"
        if (label, tenant) not in self._users:
            self._users[(label, tenant)] = await self.m01.member(email, tenant, role)
        return await self.m01.member_context(email, tenant)

    async def run_context_of(self, conversation_id: str) -> TenantContext:
        _, _, value = self.runs.runs[conversation_id]
        return await self.m01.resolve_bearer(value)

    # --- the definition M9 reads at a claim (glue#377) --------------------------------------

    async def install_assistant_package(self, version: str) -> str:
        """The release's install step (``oaf-platform-install``, oaf-api#556) storing a copy of
        ``oaf/assistant`` at ``version`` signed by the platform root, on the migrate login; the
        stored copy's identity digest."""
        if self._platform is None:
            self._platform_dir = Path(tempfile.mkdtemp(prefix="oaf-m15-platform-"))
            self._platform = PlatformInstaller(
                self.install.url("oaf_owner", self.database), self._platform_dir
            )
        digest = signed_mount(self._platform.mounts, assistant_manifest(version))
        done = await self._platform.run()
        assert any(d.identity_digest == digest and d.created for d in done), done
        return digest

    async def close(self) -> None:
        if self._platform is not None:
            await self._platform.close()
            shutil.rmtree(self._platform_dir, ignore_errors=True)
        await super().close()

    async def change_default_model(self) -> ModelRef:
        """An admin moves the tenant's assistant default to a capable model of another provider
        (M4's ``set_defaults``): ``ready`` names it from now on."""
        moved = ModelRef(provider_id=OTHER_PROVIDER, model_name=OTHER_TOOLS_MODEL)
        self.models.models[(moved.provider_id, moved.model_name)] = ModelInfo(
            provider_id=moved.provider_id,
            model_name=moved.model_name,
            capabilities=ModelCapabilities(tools=True),
            context_window=8192,
        )
        self.providers.ready_model = moved
        return moved

    async def non_assistant_run(self, tenant: str = "t1") -> TenantContext:
        """The ``run`` credential of a live agent run of ``tenant``: M9 records its scope with an
        agent version's pin, as ``start_run`` does for an agent."""
        starter = await self.person("usr_agent_starter", tenant)
        run = uuid.uuid4()
        self.su.execute(
            "INSERT INTO m01_identity.run_scopes (tenant_id, run_id, version_ref, started_by, "
            "agent_id) VALUES (%s, %s, %s, %s, %s)",
            (
                to_uuid(starter.tenant_id, "ten"),
                run,
                f"agent:{AGENT_OF_RUN}:1",
                starter.actor.id,
                AGENT_OF_RUN,
            ),
        )
        value = self.m01._seed("run", starter.tenant_id, run)
        return await self.m01.resolve_bearer(value)

    def tenant_label(self, tenant_id: str) -> str:
        for label, known in self.m01._tenants.items():
            if known == tenant_id:
                return label
        raise AssertionError(f"not a tenant of this harness: {tenant_id}")

    async def end_run(self, conversation_id: str) -> None:
        """The conversation's run ends and the ``run.run.*`` job closes it, under a ``job``
        credential of the conversation's tenant."""
        tenant, run, _ = self.runs.runs[conversation_id]
        job = await self.m01.context(self.tenant_label(tenant), "job")
        assert await self.real_assistant.close_for_run(job, from_uuid(run, "run"))

    # --- phase 4: the workflow tools ---------------------------------------------------------

    def audit_of(self, target_id: str) -> list[tuple[str, str]]:
        """Every audit entry about ``target_id``: ``(action, source)``, in order."""
        rows = self.su.execute(
            "SELECT action, source FROM m13_observability.audit_entries "
            "WHERE target_id = %s ORDER BY seq",
            (target_id,),
        ).fetchall()
        return [(r[0], r[1]) for r in rows]

    async def recorded_allowed_operations(self, conversation_id: str) -> frozenset[str]:
        """The ``allowed_operations`` recorded in the conversation run's scope (R12)."""
        _, run, _ = self.runs.runs[conversation_id]
        row = self.su.execute(
            "SELECT allowed_operations FROM m01_identity.run_scopes WHERE run_id = %s", (run,)
        ).fetchone()
        assert row is not None
        return frozenset(row[0])

    async def read_workflow(
        self, user: str, workflow_id: str, tenant: str = "t1"
    ) -> dict[str, Any]:
        """``getWorkflow`` by ``user`` by hand, as its JSON body, with ``lock_holder``."""
        ctx = await self.person(user, tenant)
        with serving_operation("getWorkflow"):
            workflow = await self.workflows.get_workflow(ctx, workflow_id)
        body = workflow.model_dump(mode="json")
        body["lock_holder"] = None if workflow.lock is None else workflow.lock.holder
        return body

    def draft_revision(self, workflow_id: str) -> int:
        row = self.su.execute(
            "SELECT draft_revision FROM m08_workflows.workflows WHERE id = %s",
            (to_uuid(workflow_id, "wf"),),
        ).fetchone()
        assert row is not None
        return int(row[0])

    async def tool(self, conversation_id: str, tool: str, **args: Any) -> ToolOutcome:
        """The conversation's run calls one of its workflow tools: the one public M8 call the
        tool wraps, under the run's credential, serving that operation. The call's body is what
        the tool sent; a refusal is answered as the call's error code."""
        operation = ASSISTANT_TOOLS[tool]
        agent_request = tool.startswith(_AGENT_REQUESTS)
        if tool not in WORKFLOW_TOOLS and not agent_request:
            raise AssertionError(f"not a workflow tool or an agent request tool: {tool}")
        # Each tool call is its own request, as each is its own HTTP call through the gateway: the
        # audit entry it leaves is found by this id (``self.requests``).
        run = (await self.run_context_of(conversation_id)).model_copy(
            update={"request_id": new_id("req")}
        )
        self.requests.append((tool, run.request_id))
        sent = dict(args)
        call = ApiCall(operation_id=operation, body=sent)
        pending: str | None = None
        try:
            with serving_operation(operation):
                if operation == "createPendingAction":
                    request = self._request_agent if agent_request else self._request
                    pending, body = await request(conversation_id, run, tool, args)
                    call = ApiCall(operation_id=operation, body=body)
                    value: Any = {"id": pending, "state": "pending"}
                elif agent_request:
                    value = await self._agent_call(run, operation, args)
                else:
                    value = await self._workflow_call(run, operation, args)
        except ApiError as exc:
            return ToolOutcome(calls=(call,), error_code=exc.code)
        return ToolOutcome(calls=(call,), pending_action_id=pending, value=value)

    async def _workflow_call(self, run: TenantContext, operation: str, args: dict[str, Any]) -> Any:
        wf = self.workflows
        match operation:
            case "createWorkflow":
                graph = WorkflowGraph.model_validate(args.get("graph") or {})
                made = await wf.create_workflow(run, str(args["name"]), graph=graph)
                return made.model_dump(mode="json")
            case "getWorkflow":
                return (await wf.get_workflow(run, args["workflow_id"])).model_dump(mode="json")
            case "updateWorkflowDraft":
                change = WorkflowDraftChange.model_validate({"graph": args["graph"]})
                done = await wf.update_workflow_draft(
                    run, args["workflow_id"], args.get("if_match"), change
                )
                return done.model_dump(mode="json")
            case "listNodeKinds":
                page = await wf.list_node_kinds(run, None, PageParams(limit=100))
                return [k.model_dump(mode="json") for k in page.items]
            case "listRecipes":
                found = await wf.list_recipes(run, str(args["q"]), int(args.get("limit", 3)))
                return found.model_dump(mode="json")
            case "acquireWorkflowLock":
                return (await wf.acquire_lock(run, args["workflow_id"])).model_dump(mode="json")
            case "renewWorkflowLock":
                return (await wf.renew_lock(run, args["workflow_id"])).model_dump(mode="json")
            case "releaseWorkflowLock":
                await wf.release_lock(run, args["workflow_id"])
                return None
            case "publishWorkflow":
                published = await wf.publish_workflow(
                    run,
                    args["workflow_id"],
                    args.get("if_match"),
                    approved_action_id=args.get("approved_action_id"),
                )
                return published.model_dump(mode="json")
            case "startWorkflowTriggers" | "stopWorkflowTriggers":
                state = await wf.set_workflow_triggers(
                    run,
                    args["workflow_id"],
                    enabled=operation == "startWorkflowTriggers",
                    version=args["version"],
                    approved_action_id=args.get("approved_action_id"),
                )
                return state.model_dump(mode="json")
            case "startWorkflowTestRun":
                body = StartWorkflowTestRunRequest(
                    input=args.get("input") or {},
                    approved_action_id=args.get("approved_action_id"),
                )
                started = await self.workflow_tests.start_test_run(run, args["workflow_id"], body)
                return started.model_dump(mode="json")
            case "previewExpression":
                preview = PreviewExpressionRequest.model_validate(args["body"])
                return (await self.previews.preview(run, preview)).model_dump(mode="json")
            case "checkExpression":
                check = CheckExpressionRequest.model_validate(args["body"])
                return (await self.previews.check(run, check)).model_dump(mode="json")
        raise AssertionError(f"no workflow tool reaches {operation}")

    async def _agent_call(self, run: TenantContext, operation: str, args: dict[str, Any]) -> Any:
        """An agent request tool's ``.confirmed`` step: the real M6 call with
        ``approved_action_id``."""
        agent = str(args["agent_id"])
        match operation:
            case "publishAgent":
                published = await self.service.publish_agent(
                    run,
                    agent,
                    args.get("if_match"),
                    approved_action_id=args.get("approved_action_id"),
                )
                return published.model_dump(mode="json")
            case "startAgentTestRun":
                body = StartAgentTestRunRequest(
                    input=args.get("input") or {},
                    approved_action_id=args.get("approved_action_id"),
                )
                return {"run_id": await self.tests.start_test_run(run, agent, body)}
        raise AssertionError(f"no agent request tool reaches {operation}")

    async def _request_agent(
        self, conversation_id: str, run: TenantContext, tool: str, args: dict[str, Any]
    ) -> tuple[str, dict[str, Any]]:
        """``createPendingAction`` for an agent request tool: an ``assistant_change`` confirming
        the tool's ``.confirmed`` operation on the agent at its current draft revision, the
        approval view read from M6 under the run's credential (R26), and M9's audit entry."""
        agent = str(args["agent_id"])
        revision = self.agent_revision(agent)
        assert revision is not None
        call = ConfirmedCall(
            operation_id=ASSISTANT_TOOLS[f"{tool}.confirmed"],
            target_kind="agent",
            target_id=agent,
            revision=revision,
        )
        try:
            with serving_bound_targets("confirmed_target", (agent,)):
                view = await self.service.approval_view(run, agent, revision)
        except ApiError as exc:
            if exc.code == "agent.not_found":
                raise RunCannotReadApprovalView(agent) from exc
            raise
        action = new_id("pa")
        self.pending.actions[action] = PendingAction(
            conversation_id=conversation_id,
            run=run.credential_hash.get_secret_value(),
            tool=tool,
            call=call,
            content_hash=view.content_hash,
        )
        self.pending_requests[action] = run.request_id
        await self.audit.record_audit(
            run,
            AuditEntry(
                tenant_id=run.tenant_id,
                actor=run.actor,
                source=run.source,
                action="pending_actions.created",
                target_kind="pending_action",
                target_id=action,
                before=None,
                after={"kind": "assistant_change", "confirms": call.model_dump(mode="json")},
                at=self.now(),
                request_id=run.request_id,
            ),
        )
        body = {"kind": "assistant_change", "confirms": call.model_dump(mode="json")}
        return action, body

    async def _request(
        self, conversation_id: str, run: TenantContext, tool: str, args: dict[str, Any]
    ) -> tuple[str, dict[str, Any]]:
        """``createPendingAction`` for a workflow request tool: an ``assistant_change`` confirming
        the tool's ``.confirmed`` operation on the workflow at the revision the tool last saw
        (its own state: the box keeps the revision it read or wrote). M9 takes the approval view
        from M8 under the run's credential (R26)."""
        workflow_id = str(args["workflow_id"])
        revision = self.draft_revision(workflow_id)
        digest: str | None = None
        if tool == "workflows.request_triggers":
            # The operation is the direction's, and the card is bound to the published version
            # (OpenAgenticFramework#657).
            confirmed = WORKFLOW_TOOLS[f"{tool}.{'start' if args['enabled'] else 'stop'}"]
            digest = args.get("request_digest") or triggers_request_digest(int(args["version"]))
        else:
            confirmed = WORKFLOW_TOOLS[f"{tool}.confirmed"]
        call = ConfirmedCall(
            operation_id=confirmed,
            target_kind="workflow",
            target_id=workflow_id,
            revision=revision,
            request_digest=digest,
        )
        reader = run
        if self.pending.view_as_user:
            reader = await self._session_of(run)
        try:
            # As M9 reads it (oaf-kernel#228): through M8's listener handler, sending the
            # operation it serves and the one target the ``assistant_change`` confirms, which the
            # handler sets for M1 around the read. Called in a fresh context, as another process
            # would be, so nothing this harness bound reaches the handler.
            request = ApprovalViewRequest(
                workflow_id=workflow_id,
                revision=revision,
                operation_id="createPendingAction",
                confirmed_target=TargetRef(kind="workflow", id=workflow_id),
                confirmed_operation_id=None if digest is None else confirmed,
                request_digest=digest,
            )
            view = await asyncio.create_task(
                self._approval_view_over_listener(reader, request), context=contextvars.Context()
            )
        except ApiError as exc:
            if reader is run and exc.code == "workflow.not_found":
                raise RunCannotReadApprovalView(workflow_id) from exc
            raise
        action = new_id("pa")
        self.pending.actions[action] = PendingAction(
            conversation_id=conversation_id,
            run=run.credential_hash.get_secret_value(),
            tool=tool,
            call=call,
            content_hash=view.content_hash,
        )
        body = {
            "kind": "assistant_change",
            "confirms": call.model_dump(mode="json", exclude_none=True),
        }
        return action, body

    async def workflow_run(
        self, workflow_id: str, node_id: str, items: list[dict[str, Any]]
    ) -> str:
        """A finished run of ``workflow_id`` by its creator that kept ``items`` as ``node_id``'s
        output, in M9's stand-in (what ``previewExpression`` reads by reference)."""
        row = self.su.execute(
            "SELECT created_by FROM m01_identity.resources WHERE kind = 'workflow' AND id = %s",
            (workflow_id,),
        ).fetchone()
        assert row is not None, workflow_id
        creator = await self._person_by_id(str(row[0]))
        return self.run_data.plant(creator, workflow_id, node_items={node_id: items})

    async def _person_by_id(self, actor_id: str) -> TenantContext:
        for label, at in self._users:
            if self.m01._user_uuid(f"{label}@example.com") == to_uuid(actor_id, "usr"):
                return await self.person(label, at)
        raise AssertionError(f"not a person of this harness: {actor_id}")

    async def _approval_view_over_listener(
        self, ctx: TenantContext, request: ApprovalViewRequest
    ) -> ApprovalView:
        token = current_tenant_context.set(ctx)
        try:
            return (await WorkflowsInternal(self.workflows).approval_view(request)).view
        finally:
            current_tenant_context.reset(token)

    async def _session_of(self, run: TenantContext) -> TenantContext:
        """A session of the person the run acts for."""
        tenant = self.tenant_label(run.tenant_id)
        for label, at in self._users:
            if at == tenant and self.m01._user_uuid(f"{label}@example.com") == to_uuid(
                run.actor.id, "usr"
            ):
                return await self.person(label, tenant)
        raise AssertionError(f"not a person of this harness: {run.actor.id}")

    async def approve(self, user: str, pending_action_id: str, tenant: str = "t1") -> ToolOutcome:
        """``user`` approves; the waiting request tool makes its confirmed call with
        ``approved_action_id``."""
        ctx = await self.person(user, tenant)
        action = self.pending.actions[pending_action_id]
        action.approved_by = ctx.actor.id
        if action.tool == "workflows.request_triggers":
            # Call 2 names the version live now (the box reads it again).
            live = (await self.read_workflow(user, action.call.target_id, tenant))[
                "published_version"
            ]
            start = action.call.operation_id == "startWorkflowTriggers"
            return await self.tool(
                action.conversation_id,
                f"{action.tool}.{'start' if start else 'stop'}",
                workflow_id=action.call.target_id,
                version=live,
                approved_action_id=pending_action_id,
            )
        if action.call.target_kind == "agent":
            return await self._confirmed_agent_call(pending_action_id)
        # A publish names the revision it was approved at; a test run sends its input instead.
        sent: dict[str, Any] = (
            {"input": {}}
            if action.call.operation_id == "startWorkflowTestRun"
            else {"if_match": action.call.revision}
        )
        return await self.tool(
            action.conversation_id,
            f"{action.tool}.confirmed",
            workflow_id=action.call.target_id,
            approved_action_id=pending_action_id,
            **sent,
        )

    async def _confirmed_agent_call(self, pending_action_id: str) -> ToolOutcome:
        """The waiting agent request tool's confirmed call, once its action is approved: a
        publish names the revision it was approved at, a test run sends its input."""
        action = self.pending.actions[pending_action_id]
        sent: dict[str, Any] = (
            {"input": {}}
            if action.call.operation_id == "startAgentTestRun"
            else {"if_match": action.call.revision}
        )
        return await self.tool(
            action.conversation_id,
            f"{action.tool}.confirmed",
            agent_id=action.call.target_id,
            approved_action_id=pending_action_id,
            **sent,
        )

    # --- REAL_ONLY: what other modules do with the run's credential --------------------------

    async def approve_as_run(self, conversation_id: str, pending_action_id: str) -> Outcome:
        """``approvePendingAction`` with the run's own credential, as far as M9 takes it: M9 asks
        M1's ``authorize`` for ``pending_action.answer`` serving that operation before it reads
        the action, and answers M1's refusal. Approving is never in the run's list (R12)."""
        run = await self._fresh_run(conversation_id)
        try:
            with serving_operation(ANSWER_OPERATIONS["approve"]):
                await self.m01.authorizer.authorize(
                    run,
                    ANSWER_ACTION.name,
                    Target(ref=TargetRef(kind="pending_action", id=pending_action_id)),
                )
        except ApiError as exc:
            return Outcome(error_code=exc.code)
        approved = self.pending.actions[pending_action_id]
        approved.approved_by = run.actor.id
        return Outcome(value=pending_action_id)

    async def pending_action_state(self, pending_action_id: str) -> str:
        return self.pending.state(pending_action_id)

    async def publish_as_run(
        self, conversation_id: str, agent: str, *, approved_action_id: str | None = None
    ) -> Outcome:
        """``publishAgent`` by the run with its own credential, on a draft made publishable by the
        run first (its lock and an edit naming a model and an engine), so the only thing missing
        is the confirmation."""
        run = await self._fresh_run(conversation_id)
        await self._make_publishable(run, agent)
        call = await self._fresh_run(conversation_id)
        try:
            with serving_operation("publishAgent"):
                await self.service.publish_agent(
                    call,
                    agent,
                    self.agent_revision(agent),
                    approved_action_id=approved_action_id,
                )
        except ApiError as exc:
            return Outcome(error_code=exc.code)
        return Outcome(value=agent)

    async def _make_publishable(self, run: TenantContext, agent: str) -> None:
        """A draft the run has not published yet gets a prompt, a model and an engine (its own
        lock and edit); a published agent is left as it is."""
        row = self.su.execute(
            "SELECT state FROM m06_agents.agents WHERE id = %s", (to_uuid(agent, "agt"),)
        ).fetchone()
        assert row is not None
        if row[0] == "published":
            return
        await self._agent_edit(run, agent, _PUBLISHABLE)

    async def _approved_agent_call(
        self, conversation_id: str, tool: str, agent: str
    ) -> tuple[str, ToolOutcome]:
        """The run asks (``tool``), the run's user approves, and the confirmed call is made: the
        pending action and what the confirmed call answered."""
        run = await self._fresh_run(conversation_id)
        await self._make_publishable(run, agent)
        asked = await self.tool(conversation_id, tool, agent_id=agent)
        assert asked.error_code is None and asked.pending_action_id is not None, asked
        self.pending.actions[asked.pending_action_id].approved_by = run.actor.id
        done = await self._confirmed_agent_call(asked.pending_action_id)
        assert done.error_code is None, done
        return asked.pending_action_id, done

    # --- undo (oaf-api#53): forward calls by the run, calls by hand ---------------------------

    async def _fresh_run(self, conversation_id: str) -> TenantContext:
        """The conversation run's credential for one new request (its own request id)."""
        run = await self.run_context_of(conversation_id)
        return run.model_copy(update={"request_id": new_id("req")})

    async def _agent_edit(self, ctx: TenantContext, agent: str, fields: dict[str, Any]) -> int:
        """The lock (its own request), then ``updateAgentDraft`` at the current revision; the
        revision after. ``ctx`` is used for the edit's request id."""
        lock = ctx.model_copy(update={"request_id": new_id("req")})
        with serving_operation("acquireAgentLock"):
            await self.service.acquire_lock(lock, agent)
        # The revision the caller last read: from the row, since the assistant's run is refused
        # ``getAgent`` (``agent.read`` is ``pinned_child``; oaf-kernel#210's gap, for agents).
        revision = self.agent_revision(agent)
        assert revision is not None
        with serving_operation("updateAgentDraft"):
            done = await self.service.update_agent_draft(
                ctx, agent, revision, AgentDraftChange.model_validate(fields)
            )
        return int(done.revision)

    async def forward_call(
        self,
        conversation_id: str,
        operation_id: str,
        *,
        target_id: str | None = None,
        fields: dict[str, Any] | None = None,
    ) -> ChangeIn:
        """The conversation's run makes ``operation_id`` through M6's or M8's public operation,
        as its own request; the reference its record tool sends."""
        run = await self._fresh_run(conversation_id)
        match operation_id:
            case "createAgent":
                with serving_operation(operation_id):
                    made = await self.service.create_agent(run, "Made by the assistant", None)
                return ChangeIn(
                    request_id=run.request_id,
                    operation_id=operation_id,
                    target_kind="agent",
                    target_id=made.id,
                    revision_after=made.revision,
                )
            case "updateAgentDraft":
                assert target_id is not None
                revision = await self._agent_edit(run, target_id, dict(fields or {}))
                return ChangeIn(
                    request_id=run.request_id,
                    operation_id=operation_id,
                    target_kind="agent",
                    target_id=target_id,
                    revision_after=revision,
                )
            case "acquireAgentLock":
                assert target_id is not None
                with serving_operation(operation_id):
                    await self.service.acquire_lock(run, target_id)
                now = self.agent_revision(target_id)
                assert now is not None
                return ChangeIn(
                    request_id=run.request_id,
                    operation_id=operation_id,
                    target_kind="agent",
                    target_id=target_id,
                    revision_after=now,
                )
            case "createWorkflow":
                with serving_operation(operation_id):
                    wf = await self.workflows.create_workflow(run, "Made by the assistant")
                return ChangeIn(
                    request_id=run.request_id,
                    operation_id=operation_id,
                    target_kind="workflow",
                    target_id=wf.id,
                    revision_after=wf.revision,
                )
            case "updateWorkflowDraft":
                assert target_id is not None
                revision = self.draft_revision(target_id)
                with serving_operation(operation_id):
                    done = await self.workflows.update_workflow_draft(
                        run, target_id, revision, WorkflowDraftChange.model_validate(fields or {})
                    )
                return ChangeIn(
                    request_id=run.request_id,
                    operation_id=operation_id,
                    target_kind="workflow",
                    target_id=target_id,
                    revision_after=done.revision,
                )
            case "publishAgent" | "startAgentTestRun":
                assert target_id is not None
                tool = (
                    "agents.request_publish"
                    if operation_id == "publishAgent"
                    else "agents.request_test_run"
                )
                await self._approved_agent_call(conversation_id, tool, target_id)
                # The confirmed call's own request: the last tool call made.
                _, request_id = self.requests[-1]
                now = self.agent_revision(target_id)
                assert now is not None
                return ChangeIn(
                    request_id=request_id,
                    operation_id=operation_id,
                    target_kind="agent",
                    target_id=target_id,
                    revision_after=now,
                )
            case "createPendingAction":
                # A pending action already asked for (``target_id`` is its id), or a new publish
                # request for the agent ``target_id`` names. Either way the reference is M9's
                # audit entry of that ``createPendingAction``, which names the action.
                assert target_id is not None
                if target_id in self.pending.actions:
                    action = target_id
                else:
                    asked = await self.tool(
                        conversation_id, "agents.request_publish", agent_id=target_id
                    )
                    assert asked.pending_action_id is not None, asked
                    action = asked.pending_action_id
                now = self.agent_revision(self.pending.actions[action].call.target_id)
                assert now is not None
                return ChangeIn(
                    request_id=self.pending_requests[action],
                    operation_id=operation_id,
                    target_kind="pending_action",
                    target_id=action,
                    revision_after=now,
                )
        raise AssertionError(f"no forward call for {operation_id} in this harness")

    async def person_call(
        self, user: str, agent: str, fields: dict[str, Any], tenant: str = "t1"
    ) -> ChangeIn:
        """``user``'s own ``updateAgentDraft`` by hand (source ``ui``), referenced like a forward
        call."""
        ctx = (await self.person(user, tenant)).model_copy(update={"request_id": new_id("req")})
        revision = await self._agent_edit(ctx, agent, fields)
        return ChangeIn(
            request_id=ctx.request_id,
            operation_id="updateAgentDraft",
            target_kind="agent",
            target_id=agent,
            revision_after=revision,
        )

    async def publish_by_person(self, user: str, target: str, tenant: str = "t1") -> None:
        """``user`` publishes ``target`` by hand: an agent made publishable first (a model and an
        engine, an edit of its own), a workflow as it is."""
        ctx = await self.person(user, tenant)
        if target.startswith("wf_"):
            with serving_operation("acquireWorkflowLock"):
                await self.workflows.acquire_lock(ctx, target)
            # A graph publish accepts: one webhook trigger.
            with serving_operation("updateWorkflowDraft"):
                await self.workflows.update_workflow_draft(
                    ctx,
                    target,
                    self.draft_revision(target),
                    WorkflowDraftChange(graph=graph(["trigger.webhook:hook"], [])),
                )
            plant_test_run(self.su, target)
            with serving_operation("publishWorkflow"):
                await self.workflows.publish_workflow(ctx, target, self.draft_revision(target))
            return
        await self._agent_edit(
            ctx,
            target,
            {
                "prompt": "Answer briefly.",
                "model": {"provider_id": STUB_PROVIDER, "model_name": STUB_MODEL},
                "engine": {"engine_id": MINIMAL.engine_id, "version": MINIMAL.version},
            },
        )
        revision = (await self.service.get_agent(ctx, target)).revision
        with serving_operation("publishAgent"):
            await self.service.publish_agent(ctx, target, revision)

    async def plant_workflow_test_run(self, wf: str, *, passed: bool = True) -> None:
        """A finished test run of ``wf``'s draft, so its publish passes step 10b (#628)."""
        plant_test_run(self.su, wf, passed=passed)

    async def set_role(self, user: str, role: Role, tenant: str = "t1") -> None:
        """``user``'s role in ``tenant`` changes now, by a tenant admin."""
        admin = await self.person("usr_role_admin", tenant, "admin")
        await self.person(user, tenant)
        membership = self.m01.membership(f"{user}@example.com", tenant)
        await self.m01.update_role(admin, membership, role)

    async def edit_agent(
        self, ctx: TenantContext, agent: str, *, if_match: int, fields: dict[str, Any]
    ) -> Outcome:
        """``updateAgentDraft`` with ``If-Match: if_match`` under ``ctx``, its own request."""
        ctx = ctx.model_copy(update={"request_id": new_id("req")})
        try:
            with serving_operation("updateAgentDraft"):
                done = await self.service.update_agent_draft(
                    ctx, agent, if_match, AgentDraftChange.model_validate(fields)
                )
        except ApiError as exc:
            return Outcome(error_code=exc.code)
        return Outcome(value=done.revision)

    def agent_revision(self, agent: str) -> int | None:
        """The agent's draft revision; ``None`` once deleted (the row stays, ``deleted``)."""
        row = self.su.execute(
            "SELECT draft_revision, state FROM m06_agents.agents WHERE id = %s",
            (to_uuid(agent, "agt"),),
        ).fetchone()
        return None if row is None or row[1] == "deleted" else int(row[0])

    def workflow_state(self, workflow_id: str) -> tuple[int, str]:
        row = self.su.execute(
            "SELECT draft_revision, state FROM m08_workflows.workflows WHERE id = %s",
            (to_uuid(workflow_id, "wf"),),
        ).fetchone()
        assert row is not None
        return int(row[0]), str(row[1])

    def events(self) -> list[tuple[str, dict[str, Any]]]:
        rows = self.su.execute(
            "SELECT type, payload FROM m15_assistant.outbox ORDER BY seq"
        ).fetchall()
        return [(r[0], r[1] if isinstance(r[1], dict) else json.loads(r[1])) for r in rows]


async def code_of(awaitable: Awaitable[Any] | Callable[[], Awaitable[Any]]) -> str | None:
    """The error code an awaitable raises, or ``None``."""
    try:
        await (awaitable() if callable(awaitable) else awaitable)
    except ApiError as exc:
        return exc.code
    return None
