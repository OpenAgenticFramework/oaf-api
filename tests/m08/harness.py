# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``RealWorkflowsHarness``: the real M8 on a real database (oaf-api#57).

What is real: **M8** (``PostgresWorkflows`` over ``m08_workflows``, its migration, its walls, as
``oaf_app`` through ``scoped_transaction``), **M1** (``RealM01Harness``: credentials, admission,
the real ``authorize`` over M08's declared actions and operation table, the assistant's run scope)
and **M13** (the real ``PostgresAuditLog``, so "audited" is read back out of the table). The graph
rules and the catalogue are the kernel's, unmodified. Nothing stands in: the draft side of M8
calls no other module.

Planted, and why: a **published version** (``plant_published``), written as the cluster
administrator, because publish is oaf-api#58's. It is the one shape the draft side reads (a row
in ``workflow_versions`` and the workflow's ``state``/``current_version``), so read-only, copy
and the delete refusal can be measured now against the rows publish will write.

**Publish** (oaf-api#58) adds the modules it asks. Real: **M6** (``PostgresAgents`` on the same
database, M1 and audit log, over M6's own harness stubs for M4 and M7), so agent pins and
references are M6's rows. Standing in, each answering exactly the codes its contract lists:
**M5** (``StubTools``, ``StubWorkflowConnections``: the pins and the two connection checks;
``tests/m05`` measures the real ones), **M4** (M6's ``StubModels``), **M9** (``StubOrchestrator``:
approved actions bound to the run, the call and the content hash, used once; and
``cancel_runs_of``) and **M11** (``StubTriggers``: every ``set_triggers_enabled_for`` recorded).
M9 and M11 are other services; their own suites run in their repositories.

**Tests** (oaf-api#60) are real (``PostgresWorkflowTests``). M9's ``start_run``, ``get_run`` and
``get_step_items`` stand in (``StubTestRuns``: a started run is queued until ``end`` says how it
ended, with its output and its nodes' items), and the ``run.run.*`` job runs as the event worker's
real login (``oaf_worker``) under a real ``job`` credential (``end_test_run``).
**Samples and preview** (oaf-api#59) add the real ``WorkflowSamples`` and ``ExpressionPreviews``
over the same database, with the kernel library and M12's real ``PreviewRateLimiter`` on the
application login. Standing in: **M9**'s run reads (``StubRunData``: ``get_run``,
``get_step_items``, ``get_run_settings``, with M9's codes) and **M18**'s file calls
(``StubFiles``: store, open, delete, per tenant). ``PreviewWindow`` keeps the limiter's counters in
one database minute for a test and moves them back on ``advance``, since the window is the
database clock's and cannot be set.
"""

import asyncio
import json
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from oaf_kernel.context import Actor, CredentialKind, TenantContext
from oaf_kernel.contracts.m01_identity import RunScope
from oaf_kernel.contracts.m02_tenancy import ACTIONS as M02_ACTIONS
from oaf_kernel.contracts.m05_tools import (
    AssignmentTarget,
    ConnectionAssignment,
    NewerTool,
    PinnedTool,
    ToolDescriptor,
    ToolRef,
)
from oaf_kernel.contracts.m06_agents import ACTIONS as M06_ACTIONS
from oaf_kernel.contracts.m08_workflows import ACTIONS as M08_ACTIONS
from oaf_kernel.contracts.m08_workflows import FrozenWorkflow, WorkflowGraph, WorkflowSettings
from oaf_kernel.contracts.m09_orchestrator import (
    AnsweredByKind,
    ConfirmedCall,
    DefinitionKind,
    DefinitionRef,
    Item,
    PendingAction,
    Run,
    RunSettings,
    StartRunRequest,
)
from oaf_kernel.contracts.m11_triggers import TriggerTarget
from oaf_kernel.contracts.m18_files import FileMeta, OwnerRef
from oaf_kernel.db import create_engine
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid, new_id, to_uuid
from oaf_kernel.testformat import RunOutput, TestCase
from oaf_kernel.testing.harness import Role
from oaf_kernel.workflows.shapes import tested_digest

from oaf_api.db.guard.manifest import MAINT
from oaf_api.m05_tools.catalogue import FIND_KINDS, PIN_KINDS, StaticToolCatalogue
from oaf_api.m05_tools.service import KINDS_BY_OPERATION
from oaf_api.m06_agents.service import PostgresAgents
from oaf_api.m06_agents.types import AgentDraftChange, AgentModelChoice, EngineChoice
from oaf_api.m08_workflows.consumer import record_workflow_test_run
from oaf_api.m08_workflows.preview import ExpressionPreviews
from oaf_api.m08_workflows.samples import WorkflowSamples
from oaf_api.m08_workflows.service import OPERATION_ACTIONS, PostgresWorkflows, default_library
from oaf_api.m08_workflows.tests_runner import PostgresWorkflowTests
from oaf_api.m08_workflows.upgrade import WorkflowUpgradeCheck
from oaf_api.m12_outside_doors.rate_limit import PreviewRateLimiter
from oaf_api.m13_observability.audit import PostgresAuditLog
from tests.dbsupport import Install, url_for
from tests.m01.harness import RealM01Harness
from tests.m06.harness import (
    MINIMAL,
    STUB_MODEL,
    STUB_PROVIDER,
    StubConnections,
    StubEngines,
    StubModels,
    StubPins,
)


def _admit(ctx: TenantContext, kinds: frozenset[CredentialKind]) -> None:
    """M5's own admission (``m05_tools.catalogue._admit``): the kinds table is the contract's
    column, and a kind outside it is ``auth.credential_kind_not_accepted``. The stubs make that
    refusal because ``run`` is outside both tables M8 asks here, so a caller that forwards the
    assistant's run rather than its user is refused by M5 and not quietly served."""
    if ctx.credential not in kinds:
        raise ApiError("auth.credential_kind_not_accepted", status=403)


class StubTools:
    """M5's ``pin_tools`` and ``newer_versions`` over the tools ``add`` made, every tenant."""

    def __init__(self) -> None:
        self.known: set[tuple[str, int]] = set()
        #: Every ``pin_tools`` call's credential kind: what M8 sent M5.
        self.pinned_as: list[CredentialKind] = []
        #: The connection kind each tool declares it needs, as ``M05.ToolDescriptor.
        #: connection_kind`` does: ``None`` for a tool that declares none.
        self.kinds: dict[tuple[str, int], str | None] = {}
        #: A package tool's pin names its package, version and identity (S10-2).
        self.packages: dict[str, str] = {}
        #: The tools an import registered (``add(imported=True)``), not the platform.
        self.imported: set[tuple[str, int]] = set()
        #: Every ``describe_tool`` call: the credential kind M8 sent M5, and the tool.
        self.described: list[tuple[CredentialKind, str]] = []
        #: Every ``describe_tools_or_current`` call: the credential kind M8 sent M5, and the tools
        #: asked, in order.
        self.described_many: list[tuple[CredentialKind, list[tuple[str, int | None]]]] = []
        #: A tool's declared effect, by ``(tool id, schema version)`` first, then by tool id;
        #: ``write_act`` for a tool named in neither.
        self.effects: dict[str | tuple[str, int], str] = {}

    def add(
        self,
        tool_id: str,
        schema_version: int,
        *,
        connection_kind: str | None = None,
        imported: bool = False,
    ) -> None:
        self.known.add((tool_id, schema_version))
        self.kinds[(tool_id, schema_version)] = connection_kind
        if imported:
            self.imported.add((tool_id, schema_version))

    async def describe_tool(self, ctx: TenantContext, ref: ToolRef) -> ToolDescriptor:
        self.described.append((ctx.credential, ref.tool_id))
        _admit(ctx, FIND_KINDS)
        return self._descriptor(ref)

    def _descriptor(self, ref: ToolRef) -> ToolDescriptor:
        key = (ref.tool_id, ref.schema_version)
        if key not in self.known:
            raise ApiError("tool.version_not_found", status=404)
        shipped = key not in self.imported
        return ToolDescriptor(
            tool_id=ref.tool_id,
            name=ref.tool_id,
            schema_version=ref.schema_version,
            input_schema={"type": "object"},
            output_schema={"type": "object"},
            effect=self.effects.get(  # type: ignore[arg-type]
                (ref.tool_id, ref.schema_version), self.effects.get(ref.tool_id, "write_act")
            ),
            connection_kind=self.kinds[key],
            # The platform's own package, where ``http.get`` and ``http.request`` live.
            source="extension" if shipped else "openapi",
            package="oaf/builtin" if shipped else None,
            package_version="1.0.0" if shipped else None,
            identity_digest="sha256:" + "a" * 64 if shipped else None,
        )

    async def describe_tools_or_current(
        self, ctx: TenantContext, wanted: Sequence[tuple[str, int | None]]
    ) -> list[ToolDescriptor | ApiError]:
        """M5's batched ``describe_tool``, a ``None`` version being the tool's newest: each
        entry's descriptor or its refusal, never raising."""
        self.described_many.append((ctx.credential, list(wanted)))
        answers: list[ToolDescriptor | ApiError] = []
        for tool_id, version in wanted:
            try:
                _admit(ctx, FIND_KINDS)
                if version is None:
                    known = [v for t, v in self.known if t == tool_id]
                    if not known:
                        raise ApiError("tool.not_found", status=404)
                    version = max(known)
                answers.append(self._descriptor(ToolRef(tool_id=tool_id, schema_version=version)))
            except ApiError as refused:
                answers.append(refused)
        return answers

    def _pin(self, tool_id: str, schema_version: int) -> PinnedTool:
        package = self.packages.get(tool_id)
        return PinnedTool(
            package=package,
            package_version=None if package is None else "1.0.0",
            tool_id=tool_id,
            schema_version=schema_version,
            identity_digest=None if package is None else "sha256:" + "a" * 64,
        )

    async def pin_tools(self, ctx: TenantContext, refs: list[ToolRef]) -> list[PinnedTool]:
        self.pinned_as.append(ctx.credential)
        _admit(ctx, PIN_KINDS)
        for ref in refs:
            if (ref.tool_id, ref.schema_version) not in self.known:
                raise ApiError("tool.version_not_found", status=404)
        return [self._pin(r.tool_id, r.schema_version) for r in refs]

    async def newer_versions(self, ctx: TenantContext, pins: list[PinnedTool]) -> list[NewerTool]:
        offers: list[NewerTool] = []
        for pin in pins:
            newest = max(v for t, v in self.known if t == pin.tool_id)
            if newest > pin.schema_version:
                offers.append(NewerTool(current=pin, newer=self._pin(pin.tool_id, newest)))
        return offers


class StubWorkflowConnections:
    """M5's ``check_usable`` (only the connection's creator may use it, ``connection.use``) and
    ``check_bindable_on_runner`` (ADR 0017 point 12), with M5's own codes.

    Both admit M5's kinds (``KINDS_BY_OPERATION``), which do not include ``run``: the real ones
    refuse the assistant's run credential, so a test here measures M8 asking **for its user**
    rather than only that it asked."""

    def __init__(self) -> None:
        self.rows: dict[str, tuple[str, bool]] = {}
        self.checked: list[list[str]] = []
        self.targets: list[AssignmentTarget | None] = []
        #: Every ``check_usable`` call's credential kind: what M8 sent M5.
        self.checked_as: list[CredentialKind] = []
        self.bindable_checked: list[tuple[list[str], bool]] = []
        #: Each connection's kind. Its own map rather than a third element of ``rows``, which
        #: ``check_usable`` and ``check_bindable_on_runner`` read by position.
        self.kinds: dict[str, str] = {}
        #: Every ``usable_kinds`` call: the credential kind M8 sent M5, and the connections.
        self.read: list[tuple[CredentialKind, list[str]]] = []
        #: What ``assign_connection`` was asked and allowed, and whether it allows.
        self.assigned: list[tuple[str, AssignmentTarget]] = []
        self.may_assign = True
        self.assign_breaks = False

    async def assign_connection(
        self, ctx: TenantContext, connection_id: str, target: AssignmentTarget
    ) -> ConnectionAssignment:
        if self.assign_breaks:
            raise RuntimeError("the database went away")
        if not self.may_assign:
            raise ApiError("connection.assign_forbidden", status=403)
        self.assigned.append((connection_id, target))
        return ConnectionAssignment(
            target_kind=target.target_kind,
            target_id=target.target_id,
            assigned_by=ctx.actor.id,
            assigned_at=datetime.now(UTC),
        )

    async def usable_kinds(self, ctx: TenantContext, connection_ids: list[str]) -> dict[str, str]:
        self.read.append((ctx.credential, list(connection_ids)))
        _admit(ctx, KINDS_BY_OPERATION["usable_kinds"])
        for connection_id in connection_ids:
            found = self.rows.get(connection_id)
            if found is None:
                raise ApiError("connection.not_found", status=404)
            if found[0] != ctx.actor.id:
                raise ApiError("connection.use_forbidden", status=403)
        return {c: self.kinds[c] for c in connection_ids}

    def add(self, created_by: str, *, enters_box: bool = False, kind: str = "http_bearer") -> str:
        connection_id = new_id("conn")
        self.rows[connection_id] = (created_by, enters_box)
        self.kinds[connection_id] = kind
        return connection_id

    async def check_usable(
        self, ctx: TenantContext, connection_ids: list[str], target: AssignmentTarget | None
    ) -> None:
        # OpenAgenticFramework#671: the agent or workflow M5 is asked about, recorded.
        self.targets.append(target)
        self.checked.append(list(connection_ids))
        self.checked_as.append(ctx.credential)
        _admit(ctx, KINDS_BY_OPERATION["check_usable"])
        for connection_id in connection_ids:
            found = self.rows.get(connection_id)
            if found is None:
                raise ApiError("connection.not_found", status=404)
            if found[0] != ctx.actor.id:
                raise ApiError("connection.use_forbidden", status=403)

    async def check_bindable_on_runner(
        self, ctx: TenantContext, connection_ids: list[str], remote: bool
    ) -> None:
        self.bindable_checked.append((list(connection_ids), remote))
        _admit(ctx, KINDS_BY_OPERATION["check_bindable_on_runner"])
        for connection_id in connection_ids:
            found = self.rows.get(connection_id)
            if found is None:
                raise ApiError("connection.not_found", status=404)
            if remote and found[1]:
                raise ApiError("connection.enters_box_on_remote_runner", status=409)


#: Who may have answered an ``assistant_change`` for M9 to let it be used: oaf-orchestrator's
#: ``pending.assistant_change.CONSUMABLE_BY``, ``setting`` included since
#: OpenAgenticFramework#572. Never its deadline.
_M9_CONSUMABLE_BY: frozenset[str] = frozenset({"session", "api_key", "approval_link", "setting"})


def _confirms(approved: ConfirmedCall, call: ConfirmedCall) -> bool:
    """Whether an approved ``assistant_change`` confirms ``call``, as the kernel's M9 fake decides
    it (``oaf_kernel.fakes.m09_orchestrator._confirms``, oaf-kernel#204).

    The operation, the target and the revision must be the approved ones. The request digest is
    compared **only when the approval carries one**: then ``call`` must name the same body, and a
    call that names none is not it either. An approval with no digest is not bound to a body, so
    whatever ``call`` recomputed for it is not compared -- the field is additive (ADR 0021 point
    8), and a producer written before it names no body at all. Comparing the whole model instead
    would refuse every run of an unbound approval the moment this module started sending a digest.
    """
    if approved.request_digest is not None and call.request_digest != approved.request_digest:
        return False
    unbound = {"request_digest": None}
    return approved.model_copy(update=unbound) == call.model_copy(update=unbound)


class StubOrchestrator:
    """The run an action belongs to is its credential: the assistant's run acts as its user, so
    two runs for one user share ``actor.id``.

    M9's ``consume_approved_action`` and ``cancel_runs_of``, as the kernel's fake decides the
    first: an approved ``assistant_change`` is used once, only by the run that created it, only
    for the call it confirms at that revision and the body it bound (``_confirms``), and only
    while the content hash matches."""

    def __init__(self) -> None:
        self.actions: dict[str, dict[str, Any]] = {}
        self.cancelled: list[tuple[str, str]] = []
        self.consumed: list[str] = []
        #: Every call consumption was asked for, refused ones included: what the module sent.
        self.consumed_calls: list[ConfirmedCall] = []
        #: Every action ``get_pending_action`` was asked for.
        self.read_actions: list[str] = []
        self._fail: dict[str, str] = {}

    def fail_next(self, operation: str, code: str) -> None:
        self._fail[operation] = code

    def _told(self, operation: str) -> None:
        code = self._fail.pop(operation, None)
        if code is not None:
            raise ApiError(code, status=409 if code.startswith("pending_action.") else 503)

    def approve(
        self,
        run: TenantContext,
        call: ConfirmedCall,
        content_hash: str,
        *,
        answered: bool = True,
        created_by_kind: Literal["run", "session"] = "run",
        answered_by_kind: AnsweredByKind = "session",
    ) -> str:
        """An ``assistant_change`` the run created; ``answered=False`` leaves it unanswered.
        ``answered_by_kind`` is who answered it: ``setting`` for the workspace's *act without
        asking* (OpenAgenticFramework#572), ``deadline`` for its deadline."""
        action_id = new_id("pa")
        self.actions[action_id] = {
            "run": run.credential_hash.get_secret_value(),
            "call": call,
            "hash": content_hash,
            "used": False,
            "answered": answered,
            "created_by_kind": created_by_kind,
            "answered_by_kind": answered_by_kind,
        }
        return action_id

    async def consume_approved_action(
        self, ctx: TenantContext, action_id: str, call: ConfirmedCall, content_hash: str
    ) -> None:
        self.consumed_calls.append(call)
        self._told("consume_approved_action")
        action = self.actions.get(action_id)
        if action is None:
            raise ApiError("pending_action.not_found", status=404)
        if (
            action["run"] != ctx.credential_hash.get_secret_value()
            or not action["answered"]
            or action["answered_by_kind"] not in _M9_CONSUMABLE_BY
            or action["created_by_kind"] != "run"
            or not _confirms(action["call"], call)
        ):
            raise ApiError("pending_action.not_approved", status=409)
        if action["used"]:
            raise ApiError("pending_action.already_used", status=409)
        if action["hash"] != content_hash:
            raise ApiError("pending_action.changed_since_approval", status=409)
        action["used"] = True
        self.consumed.append(action_id)

    async def get_pending_action(self, ctx: TenantContext, action_id: str) -> PendingAction:
        """M9's ``get_pending_action`` as a run sees it: only its own run's actions, an approved
        ``assistant_change`` answered by a session, used or not."""
        self.read_actions.append(action_id)
        self._told("get_pending_action")
        if not action_id.startswith("pa_"):
            raise ApiError("request.bad_id", status=400)
        action = self.actions.get(action_id)
        if action is None:
            raise ApiError("pending_action.not_found", status=404)
        if action["run"] != ctx.credential_hash.get_secret_value():
            # M9 answers another run's action so (``get_pending_action``).
            raise ApiError("auth.forbidden", status=403)
        answered = action["answered"]
        return PendingAction(
            id=action_id,
            kind="assistant_change",
            run_id=None,
            step_id=None,
            created_by_kind=action["created_by_kind"],
            created_by_subject=None,
            created_by_run=None,
            ledger_key=None,
            confirms=action["call"],
            content_hash=action["hash"],
            used_at=datetime.now(UTC) if action["used"] else None,
            change_diff=None,
            subject="startWorkflowTestRun",
            description="",
            form_schema=None,
            deadline=None,
            deadline_outcome=None,
            status="approved" if answered else "open",
            answered_by=None,
            answered_by_kind=action["answered_by_kind"] if answered else None,
            comment=None,
            form_values=None,
            answered_at=None,
        )

    async def cancel_runs_of(
        self, ctx: TenantContext, kind: Literal["agent", "workflow"], id: str
    ) -> int:
        self._told("cancel_runs_of")
        self.cancelled.append((kind, id))
        return 2


class StubTriggers:
    """M11's ``set_triggers_enabled_for``: every call recorded, in order."""

    def __init__(self) -> None:
        self.toggles: list[tuple[str, int, bool]] = []
        #: The operation each call named (OpenAgenticFramework#657), in the same order.
        self.operations: list[str | None] = []
        #: Run inside the next call, before it answers: what lands between M8's checks and M11.
        self.meanwhile: Callable[[], Awaitable[Any]] | None = None
        self._fail: str | None = None

    def fail_next(self, code: str) -> None:
        self._fail = code

    async def set_triggers_enabled_for(
        self,
        ctx: TenantContext,
        target: TriggerTarget,
        enabled: bool,
        *,
        operation_id: str | None = None,
    ) -> int:
        self.toggles.append((target.id, target.version, enabled))
        self.operations.append(operation_id)
        meanwhile, self.meanwhile = self.meanwhile, None
        if meanwhile is not None:
            await meanwhile()
        if self._fail is not None:
            code, self._fail = self._fail, None
            raise ApiError(code, status=409)
        return 1 if enabled else 0


class ScriptedTestRuns:
    """The dry run's ``UpgradeTestRun``: what each workflow produces for a test's input, as the
    test planted it (``script``). A test nobody scripted produces nothing (``{}``); ``fail`` makes
    a workflow's runs raise, as a dry run that could not start the run would."""

    def __init__(self) -> None:
        self.outputs: dict[tuple[str, str, str | None], dict[str, Any]] = {}
        self.failing: set[str] = set()
        self.ran: list[tuple[str, int | None]] = []

    @staticmethod
    def _key(workflow_id: str, case: TestCase, node_id: str | None) -> tuple[str, str, str | None]:
        return workflow_id, json.dumps(case.model_dump(mode="json"), sort_keys=True), node_id

    def script(
        self, workflow_id: str, case: TestCase, node_id: str | None, output: dict[str, Any]
    ) -> None:
        self.outputs[self._key(workflow_id, case, node_id)] = output

    async def run(self, frozen: FrozenWorkflow, case: TestCase, node_id: str | None) -> RunOutput:
        self.ran.append((frozen.workflow_id, frozen.version))
        if frozen.workflow_id in self.failing:
            raise RuntimeError("the dry run could not start the run")
        return RunOutput(data=self.outputs.get(self._key(frozen.workflow_id, case, node_id), {}))


class StubTestRuns:
    """M9's ``start_run``, ``get_run`` and ``get_step_items`` as M8's tests call them, in memory.
    ``started`` is every ``StartRunRequest`` with the credential kind that sent it; ``fail_next``
    makes the next start raise, as an orchestrator that is away would."""

    def __init__(self) -> None:
        self.runs: dict[str, Run] = {}
        self.items: dict[str, dict[str, list[dict[str, Any]]]] = {}
        self.started: list[tuple[str, StartRunRequest]] = []
        self.fail_after: int | None = None
        #: The code the next start is refused with, as M9 refuses one (``run.child_not_pinned``).
        self.refuse_next: str | None = None
        #: Every idempotency key a start was asked with, refused ones included.
        self.keys: list[str] = []

    async def start_run(self, ctx: TenantContext, request: StartRunRequest) -> Run:
        self.keys.append(request.idempotency_key)
        if self.refuse_next is not None:
            code, self.refuse_next = self.refuse_next, None
            raise ApiError(code, status=403)
        if self.fail_after is not None:
            if self.fail_after == 0:
                self.fail_after = None
                raise ApiError("platform.unavailable", status=503)
            self.fail_after -= 1
        self.started.append((ctx.credential, request))
        run_id = new_id("run")
        run = Run(
            id=run_id,
            kind="workflow",
            definition=request.definition,
            status="queued",
            status_reason=None,
            failed_step=None,
            limit_hit=None,
            parent_run_id=None,
            root_run_id=run_id,
            awaited=False,
            trigger=None,
            started_by=ctx.actor,
            test=request.test,
            summary_only=False,
            long_lived=False,
            untrusted_input_seen=False,
            input=request.input,
            output=None,
            data_kept=True,
            started_at=None,
            ended_at=None,
        )
        self.runs[run_id] = run
        return run

    async def get_run(self, ctx: TenantContext, run_id: str) -> Run:
        found = self.runs.get(run_id)
        if found is None:
            raise ApiError("run.not_found", status=404)
        return found

    async def get_step_items(
        self, ctx: TenantContext, run_id: str, node_id: str, item_index: int | None
    ) -> list[Any]:
        if run_id not in self.items or node_id not in self.items[run_id]:
            raise ApiError("run.step_not_found", status=404)
        return list(self.items[run_id][node_id])

    def end(
        self,
        run_id: str,
        *,
        status: str = "succeeded",
        output: dict[str, Any] | None = None,
        node_items: dict[str, list[dict[str, Any]]] | None = None,
    ) -> Run:
        run = self.runs[run_id].model_copy(
            update={"status": status, "output": output, "ended_at": datetime.now(UTC)}
        )
        self.runs[run_id] = run
        self.items[run_id] = dict(node_items or {})
        return run


class StubRunData:
    """M9's ``get_run``, ``get_step_items`` and ``get_run_settings`` for the runs ``plant`` made,
    answering as M9's contract does: an unknown run and another tenant's are ``run.not_found``, a
    run of this tenant the caller may not see (``hide``) is ``auth.forbidden``, a summary-only run's
    items are ``run.data_not_kept`` and a node with no items, or an index past them, is
    ``run.step_not_found``. ``calls`` records every call, in order."""

    def __init__(self) -> None:
        self.runs: dict[str, tuple[str, Run, dict[str, list[Item]]]] = {}
        self.hidden: set[str] = set()
        self.threshold_mb = 10
        self.calls: list[tuple[str, str]] = []

    def plant(
        self,
        ctx: TenantContext,
        definition_id: str,
        *,
        node_items: Mapping[str, list[Item]] | None = None,
        summary_only: bool = False,
        input: Mapping[str, Any] | None = None,
        kind: DefinitionKind = "workflow",
        started_at: datetime | None = None,
        version: int = 1,
    ) -> str:
        run_id = new_id("run")
        at = started_at or datetime(2026, 11, 19, 12, 0, tzinfo=UTC)
        run = Run(
            id=run_id,
            kind="agent" if kind == "agent" else "workflow",
            definition=DefinitionRef(kind=kind, id=definition_id, version=version),
            status="succeeded",
            status_reason=None,
            failed_step=None,
            limit_hit=None,
            parent_run_id=None,
            root_run_id=run_id,
            awaited=False,
            trigger={"kind": "webhook", "id": "trg_" + "1" * 32, "firing_key": "k1"},
            started_by=Actor(kind="user", id=ctx.actor.id),
            test=False,
            summary_only=summary_only,
            long_lived=False,
            untrusted_input_seen=False,
            input=None if summary_only else dict(input or {}),
            output=None,
            data_kept=not summary_only,
            started_at=at,
            ended_at=at + timedelta(seconds=5),
        )
        items = {k: json.loads(json.dumps(v)) for k, v in (node_items or {}).items()}
        self.runs[run_id] = (ctx.tenant_id, run, items)
        return run_id

    def hide(self, run_id: str) -> None:
        self.hidden.add(run_id)

    def forget(self, run_id: str) -> None:
        """The run is gone (its retention ended)."""
        del self.runs[run_id]

    def _visible(self, ctx: TenantContext, run_id: str) -> tuple[Run, dict[str, list[Item]]]:
        found = self.runs.get(run_id)
        if found is None or found[0] != ctx.tenant_id:
            raise ApiError("run.not_found", status=404, details={"run_id": run_id})
        if run_id in self.hidden:
            raise ApiError("auth.forbidden", status=403)
        return found[1], found[2]

    async def get_run(self, ctx: TenantContext, run_id: str) -> Run:
        self.calls.append(("get_run", run_id))
        return self._visible(ctx, run_id)[0]

    async def get_step_items(
        self, ctx: TenantContext, run_id: str, node_id: str, item_index: int | None
    ) -> list[Item]:
        self.calls.append(("get_step_items", run_id))
        run, items = self._visible(ctx, run_id)
        if run.summary_only:
            raise ApiError("run.data_not_kept", status=409)
        if node_id not in items:
            raise ApiError("run.step_not_found", status=404, details={"node_id": node_id})
        found = items[node_id]
        if item_index is None:
            return json.loads(json.dumps(found))
        if item_index >= len(found):
            raise ApiError("run.step_not_found", status=404, details={"node_id": node_id})
        return [json.loads(json.dumps(found[item_index]))]

    async def get_run_settings(self, ctx: TenantContext) -> RunSettings:
        self.calls.append(("get_run_settings", ctx.tenant_id))
        return RunSettings(retention_days=30, item_reference_threshold_mb=self.threshold_mb)


class StubFiles:
    """M18's ``store_file``, ``open_file`` and ``delete_file``, per tenant: a file of another
    tenant, or a deleted one, is ``file.not_found``. ``fail_store`` makes the next store raise."""

    def __init__(self) -> None:
        self.files: dict[str, tuple[str, OwnerRef, str, str, bytes]] = {}
        self.deleted: list[str] = []
        self.fail_store: str | None = None

    async def store_file(
        self,
        ctx: TenantContext,
        owner: OwnerRef,
        name: str,
        content_type: str,
        data: AsyncIterator[bytes],
    ) -> FileMeta:
        body = b"".join([chunk async for chunk in data])
        if self.fail_store is not None:
            code, self.fail_store = self.fail_store, None
            raise ApiError(code, status=503)
        file_id = new_id("fil")
        self.files[file_id] = (ctx.tenant_id, owner, name, content_type, body)
        return FileMeta(
            id=file_id,
            owner=owner,
            name=name,
            content_type=content_type,
            size=len(body),
            state="stored",
            pinned=False,
            expires_at=None,
            created_at=datetime.now(UTC),
        )

    def _of(self, ctx: TenantContext, file_id: str) -> bytes:
        found = self.files.get(file_id)
        if found is None or found[0] != ctx.tenant_id:
            raise ApiError("file.not_found", status=404)
        return found[4]

    async def _stream(self, ctx: TenantContext, file_id: str) -> AsyncIterator[bytes]:
        body = self._of(ctx, file_id)
        for at in range(0, len(body), 65536):
            yield body[at : at + 65536]

    def open_file(
        self, ctx: TenantContext, file_id: str, byte_range: tuple[int, int] | None
    ) -> AsyncIterator[bytes]:
        return self._stream(ctx, file_id)

    async def delete_file(self, ctx: TenantContext, file_id: str) -> None:
        self._of(ctx, file_id)
        del self.files[file_id]
        self.deleted.append(file_id)


# The database's own minute and what is left of it: the preview limiter's window.
DB_WINDOW = (
    "SELECT to_timestamp(floor(extract(epoch FROM now()) / 60) * 60), "
    "to_timestamp(floor(extract(epoch FROM now()) / 60) * 60) + interval '60 seconds' - now()"
)
WINDOW_MARGIN = timedelta(seconds=5)


class PreviewWindow:
    """Keeps the preview limiter's counters in the minute a test started in (M12's harness's
    ``hold_window``, for the preview's two scopes): before each preview, wait out the last
    ``WINDOW_MARGIN`` of a database minute, and carry the counters of the minute held into a new
    one. ``advance`` moves them back, which is what the database clock moving forward looks like
    from the rows."""

    def __init__(self, su: Any) -> None:
        self._su = su
        self._window: datetime | None = None

    def _now(self) -> tuple[datetime, timedelta]:
        row = self._su.execute(DB_WINDOW).fetchone()
        assert row is not None
        return row[0], row[1]

    async def hold(self) -> None:
        opened, left = self._now()
        while left < WINDOW_MARGIN:
            await asyncio.sleep(left.total_seconds() + 0.05)
            opened, left = self._now()
        if self._window is not None and opened != self._window:
            self._su.execute(
                "UPDATE m12_outside_doors.rate_limit_counters SET window_start = %(new)s "
                "WHERE window_start = %(old)s AND scope LIKE 'expression_preview_%%'",
                {"new": opened, "old": self._window},
            )
        self._window = opened

    def advance(self, delta: timedelta) -> None:
        self._su.execute(
            "UPDATE m12_outside_doors.rate_limit_counters "
            "SET window_start = window_start - %(d)s WHERE scope LIKE 'expression_preview_%%'",
            {"d": delta},
        )


def maint_password(install: Install) -> str:
    """``oaf_maint``'s password: printed once by bootstrap, never on the secrets volume."""
    install.ensure()
    return [line for line in install.operator_output.splitlines() if line.strip()][-1].strip()


class RealWorkflowsHarness:
    kind: Literal["in_process"] = "in_process"

    def __init__(
        self, install: Install, database: str, *, m01: RealM01Harness | None = None
    ) -> None:
        """``m01``: another harness's M1 on the same database, which that harness closes."""
        self.install = install
        self.database = database
        self._shares_m01 = m01 is not None
        self.m01 = m01 or RealM01Harness(install, database)
        self.su = self.m01.su
        self.engine = self.m01.engine
        self._offset = timedelta()
        self.service: PostgresWorkflows
        self.models = StubModels()
        self.engines = StubEngines((MINIMAL,))
        self.tools = StubTools()
        self.connections = StubWorkflowConnections()
        self.orchestrator = StubOrchestrator()
        self.triggers = StubTriggers()
        self.agents: PostgresAgents
        self.test_runs = ScriptedTestRuns()
        self.m9 = StubTestRuns()
        self.tests: PostgresWorkflowTests
        self.run_data = StubRunData()
        self.files = StubFiles()
        self.samples: WorkflowSamples
        self.previews: ExpressionPreviews
        self.window: PreviewWindow
        self._maint: Any = None

    def now(self) -> datetime:
        return datetime.now(UTC) + self._offset

    async def start(self) -> None:
        self.audit = PostgresAuditLog(self.engine, self.m01.authorizer)
        # M2's ``tenancy.export`` (owner): the action the owner export is checked with.
        self.m01.registry.declare(M02_ACTIONS)
        self.m01.registry.declare(M06_ACTIONS)
        self.m01.registry.declare(M08_ACTIONS)
        self.m01.registry.declare_operations(OPERATION_ACTIONS)
        self.agents = PostgresAgents(
            self.engine,
            self.audit,
            self.m01.authorizer,
            self.models,
            self.engines,
            tools=StaticToolCatalogue(),
            connections=StubConnections(),
            pins=StubPins(self.models),
            clock=self.now,
        )
        self.service = self.build()
        # The ``run.run.*`` event job's login: the event worker's.
        self.worker = create_engine(self.install.url("oaf_worker", self.database))
        self.samples = WorkflowSamples(
            self.engine,
            self.audit,
            self.m01.authorizer,
            runs=self.run_data,
            files=self.files,
            clock=self.now,
        )
        self.tests = PostgresWorkflowTests(
            self.engine, self.service, runs=self.m9, samples=self.samples, clock=self.now
        )
        self.previews = ExpressionPreviews(
            self.samples,
            library=self.service.library,
            limiter=PreviewRateLimiter(self.engine),
        )
        self.window = PreviewWindow(self.su)

    def build(self, **overrides: Any) -> PostgresWorkflows:
        """M8 over this harness's modules; ``overrides`` replace any one (``None`` unbinds it)."""
        deps: dict[str, Any] = {
            # As ``app.py`` builds it: draft saves and publish parse with the kernel library.
            "library": default_library(),
            "agents": self.agents,
            "tools": self.tools,
            "connections": self.connections,
            "models": self.models,
            "engines": self.engines,
            "approvals": self.orchestrator,
            "runs": self.orchestrator,
            "triggers": self.triggers,
            "scopes": self.m01.credentials,
            **overrides,
        }
        built = TestedWorkflows(
            self.engine, self.audit, self.m01.authorizer, clock=self.now, **deps
        )
        built.su = self.su
        return built

    async def published_agent(self, ctx: TenantContext) -> str:
        """A new agent of ``ctx``'s, published at version 1 through the real M6."""
        agent = await self.agents.create_agent(ctx, "Helper", None)
        agent = await self.agents.update_agent_draft(
            ctx,
            agent.id,
            agent.revision,
            AgentDraftChange(
                prompt="Answer briefly.",
                model=AgentModelChoice(provider_id=STUB_PROVIDER, model_name=STUB_MODEL),
                engine=EngineChoice(engine_id=MINIMAL.engine_id, version=MINIMAL.version),
            ),
        )
        await self.agents.publish_agent(ctx, agent.id, agent.revision)
        return agent.id

    async def publish_agent_version(self, ctx: TenantContext, agent_id: str) -> int:
        """A newer published version of ``agent_id``: stop, lock, edit, publish."""
        await self.agents.stop_agent(ctx, agent_id)
        await self.agents.acquire_lock(ctx, agent_id)
        agent = await self.agents.get_agent(ctx, agent_id)
        agent = await self.agents.update_agent_draft(
            ctx, agent_id, agent.revision, AgentDraftChange(prompt="Answer in one line.")
        )
        return (await self.agents.publish_agent(ctx, agent_id, agent.revision)).version

    def upgrade_check(self, **kw: Any) -> WorkflowUpgradeCheck:
        """M8's upgrade check as M17's command runs it: as ``oaf_maint``, with no credential, on
        this database (standing in for the dry-run copy), with the scripted test runs."""
        if self._maint is None:
            url = url_for(MAINT, maint_password(self.install), self.database)
            self._maint = create_engine(url)
        return WorkflowUpgradeCheck(self._maint, kw.pop("tests", self.test_runs), **kw)

    async def end_test_run(
        self,
        tenant: str,
        run_id: str,
        *,
        status: str = "succeeded",
        output: dict[str, Any] | None = None,
        node_items: dict[str, list[dict[str, Any]]] | None = None,
        writer: CredentialKind = "job",
    ) -> int:
        """M9 ends the run, and the M8 event job records it: ``record_workflow_test_run`` as the
        event worker's login under a credential of kind ``writer`` of the run's tenant."""
        run = self.m9.end(run_id, status=status, output=output, node_items=node_items)
        ctx = await self.context(tenant, writer)
        return await record_workflow_test_run(self.worker, ctx, run, self.m9)

    async def version_run_context(self, tenant: str, workflow_id: str, ref: str) -> TenantContext:
        """A ``run`` credential whose recorded scope runs exactly ``workflow:<wf_…>:<ref>`` and
        pins no child.

        That is the scope M9 records for a run of one workflow version or test snapshot, and
        (P4S-39) for a **quick-agent child** of such a run, whose ``version_ref`` is its parent's
        version and whose ``child_refs`` are empty -- it does not inherit the parent's, so the
        sub-workflow and error-workflow versions the parent pins are not readable under it.
        """
        run = await self.context(tenant, "run")
        self.su.execute(
            "INSERT INTO m01_identity.run_scopes (tenant_id, run_id, version_ref, started_by, "
            "child_refs) VALUES (%s, %s, %s, 'usr_planted', %s)",
            (
                to_uuid(run.tenant_id, "ten"),
                to_uuid(run.actor.id, "run"),
                f"workflow:{workflow_id}:{ref}",
                [],
            ),
        )
        return run

    async def test_run_context(
        self, tenant: str, workflow_id: str, snapshot_id: str
    ) -> TenantContext:
        """A ``run`` credential of a test run of ``snapshot_id``
        (``version_ref = workflow:<wf_…>:<wfs_…>``)."""
        return await self.version_run_context(tenant, workflow_id, snapshot_id)

    async def close(self) -> None:
        await self.worker.dispose()
        if self._maint is not None:
            await self._maint.dispose()
        if not self._shares_m01:
            await self.m01.close()

    async def context(
        self, tenant: str, kind: CredentialKind, role: Role | None = None
    ) -> TenantContext:
        return await self.m01.context(tenant, kind, role)

    async def advance(self, delta: timedelta) -> None:
        """Move the service clock; credentials move with it (M6's harness gives the reason), and so
        do the preview limiter's windows."""
        self._offset += delta
        self.window.advance(delta)
        self.su.execute(
            "UPDATE oaf.credentials SET expires_at = expires_at + %s WHERE expires_at IS NOT NULL",
            (delta,),
        )

    async def assistant(
        self,
        user: TenantContext,
        tenant: str = "t1",
        allowed: frozenset[str] | None = None,
    ) -> TenantContext:
        """The meta assistant's run credential on behalf of ``user`` (R12, R20), as M15 starts it:
        a run scope naming the user and the operations the run may serve, then the claim."""
        run_id = new_id("run")
        scope = RunScope(
            version_ref="asv_planted",
            started_by=user.actor.id,
            bound_connection_ids=frozenset(),
            providers=frozenset(),
            child_refs=frozenset(),
            on_behalf_of_user_id=user.actor.id,
            allowed_operations=frozenset(OPERATION_ACTIONS) if allowed is None else allowed,
        )
        await self.m01.record_run_scope(user, run_id, scope)
        return (await self.m01.claim_run(tenant, run_id)).ctx

    # --- reading and planting behind the wall -------------------------------------------------

    def row_id(self, workflow_id: str) -> uuid.UUID:
        return to_uuid(workflow_id, "wf")

    def revision(self, workflow_id: str) -> int:
        row = self.su.execute(
            "SELECT draft_revision FROM m08_workflows.workflows WHERE id = %s",
            (self.row_id(workflow_id),),
        ).fetchone()
        assert row is not None
        return int(row[0])

    def share(self, owner: TenantContext, workflow_id: str, user: TenantContext) -> None:
        """A share of ``workflow_id`` with ``user`` for read, edit and publish (M1's ``shares``),
        planted: no sharing route is part of this task."""
        self.su.execute(
            "INSERT INTO m01_identity.shares (tenant_id, target_kind, target_id, user_id, actions) "
            "VALUES (%s, 'workflow', %s, %s, "
            "ARRAY['workflow.read', 'workflow.edit', 'workflow.publish'])",
            (to_uuid(owner.tenant_id, "ten"), workflow_id, to_uuid(user.actor.id, "usr")),
        )

    def plant_test_snapshot(self, workflow_id: str, engines: Mapping[str, str]) -> str:
        """A test snapshot row of the workflow's **current** draft revision whose stored JSON
        carries ``engines`` as its ``quick_agent_engines``, and a ``wfs_`` id, so it is the latest.

        Only that one key: P4S-39's pin read takes it out of the stored JSON and validates nothing
        else, and this exists to land a snapshot *while a publish is in flight*, which no public
        call can be made to do on cue. The real freeze path, pins and all, is the kernel suite's
        ``test_publish_reuses_the_tested_quick_agent_engine``.
        """
        snapshot_id = new_id("wfs")
        self.su.execute(
            "INSERT INTO m08_workflows.workflow_test_snapshots (id, tenant_id, workflow_id, "
            "draft_revision, frozen, created_by) SELECT %s, tenant_id, id, draft_revision, %s, "
            "'usr_planted' FROM m08_workflows.workflows WHERE id = %s",
            (
                to_uuid(snapshot_id, "wfs"),
                json.dumps({"quick_agent_engines": dict(engines)}),
                self.row_id(workflow_id),
            ),
        )
        return snapshot_id

    def plant_published(self, ctx: TenantContext, workflow_id: str, version: int = 1) -> None:
        """A published version of the current draft, as publish (oaf-api#58) will write it."""
        row = self.su.execute(
            "SELECT name, graph, settings FROM m08_workflows.workflows WHERE id = %s",
            (self.row_id(workflow_id),),
        ).fetchone()
        assert row is not None
        frozen = FrozenWorkflow(
            workflow_id=workflow_id,
            version=version,
            test_snapshot_id=None,
            name=row[0],
            nodes=row[1]["nodes"],
            edges=row[1]["edges"],
            settings=row[2],
            agent_pins={},
            workflow_pins={},
            error_workflow=None,
            tool_pins={},
            bound_connections=[],
            expression_language_version="planted",
            workflow_image_version="planted",
            content_hash="0" * 64,
        )
        self.su.execute(
            "INSERT INTO m08_workflows.workflow_versions (tenant_id, workflow_id, version, frozen, "
            "published_by) VALUES (%s, %s, %s, %s, %s)",
            (
                to_uuid(ctx.tenant_id, "ten"),
                self.row_id(workflow_id),
                version,
                frozen.model_dump_json(),
                ctx.actor.id,
            ),
        )
        self.su.execute(
            "UPDATE m08_workflows.workflows SET state = 'published', current_version = %s "
            "WHERE id = %s",
            (version, self.row_id(workflow_id)),
        )

    def plant_reference(
        self, ctx: TenantContext, referrer_id: str, workflow_id: str, version: int = 1
    ) -> None:
        """``referrer_id``'s version 1 pins ``workflow_id`` at ``version`` (a sub-workflow node),
        as publish's ``add_references`` will record it."""
        self.su.execute(
            "INSERT INTO m08_workflows.version_references (tenant_id, referrer_kind, referrer_id, "
            "referrer_version, workflow_id, version) VALUES (%s, 'workflow', %s, 1, %s, %s)",
            (to_uuid(ctx.tenant_id, "ten"), referrer_id, self.row_id(workflow_id), version),
        )

    def agents_row(self, agent_id: str) -> uuid.UUID:
        return to_uuid(agent_id, "agt")

    def versions(self, workflow_id: str) -> list[int]:
        rows = self.su.execute(
            "SELECT version FROM m08_workflows.workflow_versions WHERE workflow_id = %s "
            "ORDER BY version",
            (self.row_id(workflow_id),),
        ).fetchall()
        return [int(r[0]) for r in rows]

    def plant_test(
        self,
        ctx: TenantContext,
        workflow_id: str,
        case: TestCase,
        *,
        node_id: str | None = None,
        output: dict[str, Any] | None = None,
    ) -> str:
        """A workflow test, written as the cluster administrator (the test routes are phase 4
        Task 7b, oaf-api#60), and what the workflow produces for it in the dry run."""
        found = self.su.execute(
            "INSERT INTO m08_workflows.workflow_tests (tenant_id, workflow_id, name, node_id, "
            "test_case, created_by) VALUES (%s, %s, 'case', %s, %s, %s) RETURNING id",
            (
                to_uuid(ctx.tenant_id, "ten"),
                self.row_id(workflow_id),
                node_id,
                case.model_dump_json(),
                ctx.actor.id,
            ),
        ).fetchone()
        assert found is not None
        self.test_runs.script(workflow_id, case, node_id, output or {})
        return from_uuid(found[0], "wtst")

    def planted_test(self, test_id: str) -> tuple[str, TestCase, str | None]:
        row = self.su.execute(
            "SELECT workflow_id, test_case, node_id FROM m08_workflows.workflow_tests "
            "WHERE id = %s",
            (to_uuid(test_id, "wtst"),),
        ).fetchone()
        assert row is not None
        return from_uuid(row[0], "wf"), TestCase.model_validate(row[1]), row[2]

    def references(self, referrer_id: str) -> list[tuple[str, int]]:
        """What ``referrer_id``'s versions pin in M8 (``version_references``) and in M6."""
        m08 = self.su.execute(
            "SELECT workflow_id::text, version FROM m08_workflows.version_references "
            "WHERE referrer_id = %s ORDER BY 1, 2",
            (referrer_id,),
        ).fetchall()
        m06 = self.su.execute(
            "SELECT agent_id::text, version FROM m06_agents.version_references "
            "WHERE referrer_id = %s ORDER BY 1, 2",
            (referrer_id,),
        ).fetchall()
        return [(str(r[0]), int(r[1])) for r in [*m08, *m06]]

    def audit_actions(self, workflow_id: str) -> list[tuple[str, str]]:
        rows = self.su.execute(
            "SELECT action, source FROM m13_observability.audit_entries "
            "WHERE target_id = %s ORDER BY at, action",
            (workflow_id,),
        ).fetchall()
        return [(r[0], r[1]) for r in rows]

    def events(self, workflow_id: str) -> list[tuple[str, dict[str, Any]]]:
        rows = self.su.execute(
            "SELECT type, payload FROM m08_workflows.outbox "
            "WHERE payload ->> 'workflow_id' = %s ORDER BY seq",
            (workflow_id,),
        ).fetchall()
        return [(r[0], dict(r[1])) for r in rows]


class TestedWorkflows(PostgresWorkflows):
    """M8 as the tests build it: a publish first plants a passing test of the draft as it is
    (``plant_test_run``), so the many tests that are not about publish step 10b
    (OpenAgenticFramework#628) keep checking what they check. The gate's own tests turn it off
    with ``plant_before_publish = False``."""

    su: Any = None
    plant_before_publish = True

    async def publish_workflow(  # type: ignore[override]
        self, ctx: TenantContext, workflow_id: str, if_match: int | None, **kwargs: Any
    ) -> Any:
        if self.plant_before_publish and self.su is not None:
            plant_test_run(self.su, workflow_id, missing_ok=True)
        return await super().publish_workflow(ctx, workflow_id, if_match, **kwargs)


def plant_test_run(
    su: Any,
    workflow_id: str,
    *,
    passed: bool = True,
    missing_ok: bool = False,
    no_output: bool = False,
) -> str:
    """A finished ``workflow_test_runs`` row of the workflow's draft as it is now
    (OpenAgenticFramework#628), planted behind the wall as the ``run.run.*`` job leaves one, so a
    publish that is not about step 10b passes it. The run id."""
    row = (
        su.execute(
            "SELECT tenant_id, graph, settings FROM m08_workflows.workflows WHERE id = %s",
            (to_uuid(workflow_id, "wf"),),
        ).fetchone()
        if _is_workflow_id(workflow_id)
        else None
    )
    if row is None and missing_ok:
        return ""
    assert row is not None
    digest = tested_digest(
        WorkflowGraph.model_validate(row[1]), WorkflowSettings.model_validate(row[2])
    )
    run_id = new_id("run")
    su.execute(
        "INSERT INTO m08_workflows.workflow_test_runs (tenant_id, workflow_id, test_snapshot_id, "
        "run_id, tested_digest, started_by_operation, outcome, finished_at) VALUES (%s, %s, "
        "gen_random_uuid(), %s, %s, 'startWorkflowTestRun', %s, clock_timestamp())",
        (
            row[0],
            to_uuid(workflow_id, "wf"),
            run_id,
            digest,
            "no_output" if no_output else "passed" if passed else "failed",
        ),
    )
    return run_id


def _is_workflow_id(workflow_id: str) -> bool:
    try:
        to_uuid(workflow_id, "wf")
    except ApiError:
        return False
    return True
