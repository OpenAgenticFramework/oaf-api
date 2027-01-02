# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``PostgresWorkflows``: M8's draft side over its own schema (contract M08 sections 2 and 3).

Every transaction opens through the kernel's ``scoped_transaction(engine, ctx)``, so the tenant
wall is the database's and not a filter in a handler. The patterns are M6's (oaf-api#470): the
same two checks, the same lock store and re-check, the same ``If-Match`` rule.

**What is served** (oaf-api#57, the draft side): ``listNodeKinds``, ``listWorkflows``,
``createWorkflow``, ``getWorkflow``, ``updateWorkflowDraft``, ``deleteWorkflow``, ``copyWorkflow``,
``listWorkflowVersions``, ``getWorkflowVersion`` and the four lock operations. oaf-api#58 adds
``publishWorkflow``, ``stopWorkflow`` and ``getWorkflowNewerVersions``, and section 2's
``get_frozen``, ``current_published``, ``add_references``, ``release_references``,
``newer_versions``, ``trigger_nodes`` and ``approval_view``. oaf-api#60 adds the test snapshots
(``freeze_draft_for_test``, ``get_test_snapshot``) and publish's test check (step 10); the test
routes themselves are ``tests_runner.py``'s. Pinned samples and expression preview and check are
oaf-api#59's (``samples.py``, ``preview.py``). oaf-api#61 adds ``export_for_tenant``
(``export.py``); the upgrade check runs in M17's command against the dry-run database and lives in
``upgrade.py``.

**Two checks, and they are not the same check.** The credential *kind* an operation admits is the
contract's own column (``KINDS``), refused with ``auth.credential_kind_not_accepted``; the
caller's *role* and standing on this workflow are M1's, checked with ``authorize`` on the action
section 3 marks the operation with (``ACTIONS``, the kernel's declaration). A workflow the caller
may not even read is ``workflow.not_found``: a refusal must not tell a stranger it exists.

**Draft saves never refuse a graph problem** (P4S-22). ``graph.validate`` runs on every save and
its problems come back in ``problems``; the save is kept. Each expression is parsed by the kernel
library (phase 4 Task 2, ``oaf_kernel.expressions``), so a broken one is an ``expression_invalid``
warning. A save refuses only what fails
its field rules: the body's schema (``request.validation``) and the allowed-host first filter
(``workflow.allowed_host_invalid``).

**The edit lock** (P3S-9, as M6's): ``oaf_kernel.editlock`` decides (120 s lease, renewed every
30 s, expired locks free to anyone, admin takeover) and ``locks.PostgresLockStore``
compare-and-sets on ``edit_locks.version``. ``createWorkflow``'s and ``copyWorkflow``'s caller
start holding it. Every draft write re-checks a **live** lock with the service clock, inside its
own transaction, after the workflow row lock and with the lock row held ``FOR UPDATE`` to the
commit. The holder is ``ctx.actor.id``: for the meta assistant's ``run (on-behalf-of)`` that is
its user (M1's resolver), so the assistant and its user are one lock holder. The assistant's run
**takes** that lock on each draft write and on its confirmed publish rather than requiring a live
lease, which nothing renews while a person approves (oaf-api#602, ``_take_for_assistant``).

**Events in the transaction of the change** (R10): ``workflows.workflow.created``,
``.deleted`` and ``.stopped`` in ``m08_workflows.outbox``. ``workflows.version.published`` is
written after M11 has turned the version's triggers on (section 3 step 12): a publish M11 refused
has no published event. No event for a draft save (ADR 0008).

**Publish** (section 3, P4S-27) reads and checks the draft, resolves every pin holding no
connection of M8's (M6, M5, M4 and M7 are asked in steps 5 to 9), then writes in **one
transaction**: the lifecycle lock (``publish.LOCK_LIFECYCLE``), the workflow's row ``FOR UPDATE``
and its sub-workflows' and error workflow's ``FOR SHARE`` in id order, the edit-lock row last;
the immutable version, this module's ``version_references`` and M6's agent references in that
same transaction; and, from the assistant's ``run (on-behalf-of)`` only, M9's
``consume_approved_action`` as the **last** call before the commit. A refusal anywhere before the
commit writes nothing and leaves the approval unused. M11 is called after the commit.

**References.** A published version pins its agents (M6's references), sub-workflows and error
workflow (``version_references``), tools (``PinnedTool`` in the frozen graph) and node kinds
(each node's kind version). Stop keeps every pin: a version stays runnable where something pins
it. Delete releases them, in M8 and in M6: a deleted workflow's versions can never be started.
"""

import asyncio
import json
import logging
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal, Protocol

from oaf_kernel.agent_input import agent_input_errors, apply_input_defaults
from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import CredentialKind, TenantContext
from oaf_kernel.contracts.m01_identity import (
    RunScope,
    Target,
    TargetRef,
    serving_bound_targets,
    serving_operation,
)
from oaf_kernel.contracts.m05_tools import (
    AssignmentTarget,
    NewerTool,
    PinnedTool,
    ToolDescriptor,
    ToolRef,
    connection_fits,
)
from oaf_kernel.contracts.m06_agents import (
    AgentVersionRef,
    ChangeClass,
    NewerAgent,
    check_allowed_host,
)
from oaf_kernel.contracts.m06_agents import Referrer as AgentReferrer
from oaf_kernel.contracts.m08_workflows import (
    ERROR_CODES,
    FOLLOW_OPERATIONS,
    OVERRIDE_REASON_MAX,
    START_TRIGGERS_OPERATION,
    STOP_TRIGGERS_OPERATION,
    TRIGGERS_OPERATIONS,
    ApprovalView,
    ExpressionLibrary,
    FrozenWorkflow,
    GraphProblem,
    LastTest,
    NewerNodeKind,
    NewerWorkflow,
    Node,
    Referrer,
    TriggerNodeSpec,
    WorkflowDefinitionDoc,
    WorkflowGraph,
    WorkflowSettings,
    WorkflowTriggersState,
    WorkflowVersionRef,
    triggers_card_diff,
    triggers_request_digest,
)
from oaf_kernel.contracts.m09_orchestrator import ConfirmedCall, classify_call
from oaf_kernel.contracts.m11_triggers import TriggerTarget
from oaf_kernel.db import scoped_transaction
from oaf_kernel.editlock import (
    LOCK_LEASE,
    MAX_ATTEMPTS,
    Acquire,
    LockConflict,
    LockState,
    NotHeld,
    Refuse,
    Renew,
    decide_acquire,
    decide_renew,
    decide_takeover,
    is_expired,
)
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid, new_id, to_uuid
from oaf_kernel.internal import current_connection
from oaf_kernel.pagination import MAX_LIMIT, PageParams, decode_cursor, encode_cursor
from oaf_kernel.workflows.graph import publish_refusal, validate
from oaf_kernel.workflows.node_kinds import CATALOGUE_V1, NodeKindCatalogue, expression_settings
from oaf_kernel.workflows.recipes import DEFAULT_LIMIT as DEFAULT_RECIPE_LIMIT
from oaf_kernel.workflows.recipes import MAX_LIMIT as MAX_RECIPE_LIMIT
from oaf_kernel.workflows.recipes import MAX_QUERY_LENGTH as MAX_RECIPE_QUERY
from oaf_kernel.workflows.recipes import RecipeSearch, search_recipes
from oaf_kernel.workflows.shapes import draft_scope_shapes, tested_digest
from pydantic import ValidationError
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from oaf_api.change_risk import approval_covers
from oaf_api.m05_tools.release_generations import (
    CurrentGeneration,
    current_generation_or_none,
    hold_generation,
    recorded,
)
from oaf_api.m06_agents.engines import FileEngines
from oaf_api.m06_agents.types import WorkflowMemory
from oaf_api.m08_workflows.export import export_workflows
from oaf_api.m08_workflows.locks import (
    held_lock,
    insert_free_lock,
    load_lock,
    read_lock,
    release_lock_if,
    store_lock_if,
)
from oaf_api.m08_workflows.publish import (
    DEFAULT_WORKFLOW_IMAGE_VERSION,
    AgentPins,
    ApprovedActions,
    ConnectionChecks,
    EffectRefs,
    Engines,
    ModelLookup,
    Resolved,
    RunCancellation,
    ToolPins,
    TriggerSwitch,
    check_quick_agent,
    connection_ids,
    content_hash,
    diff,
    draft_effect_refs,
    effects_of,
    engine_not_found,
    hold_lifecycle,
    other_package,
    pinned_effect_refs,
    quick_engine,
    quick_engine_at,
    tool_refs,
    trigger_specs,
    unavailable,
)
from oaf_api.m08_workflows.trio import Trio, parse_stored, trio_of, trio_of_document
from oaf_api.m08_workflows.types import (
    Lock,
    NodeKind,
    NodeKindPage,
    Workflow,
    WorkflowDraftChange,
    WorkflowNewerVersions,
    WorkflowPage,
    WorkflowSummary,
    WorkflowVersion,
    WorkflowVersionPage,
    WorkflowVersionSummary,
)
from oaf_api.trigger_pin import bound_trigger_pin, pins
from oaf_api.trigger_repair import MARK_PENDING, REFUSED_FOR_GOOD, PendingMoves

__all__ = [
    "DRAFT_EDITS_KEPT",
    "KINDS",
    "DraftEdit",
    "OPERATION_ACTIONS",
    "PLATFORM_NAMES",
    "Authorizes",
    "PostgresWorkflows",
    "WorkflowAudit",
    "default_library",
]

logger = logging.getLogger(__name__)

SCHEMA = "m08_workflows"
RESOURCE_KIND = "workflow"

#: How many of a workflow's latest draft edits ``draft_edits`` keeps (oaf-api#53). The assistant's
#: undo needs only the edit that left the draft's current revision, so a handful is plenty; the
#: rest are pruned in the transaction of each write.
DRAFT_EDITS_KEPT = 20


@dataclass(frozen=True)
class DraftEdit:
    """One ``updateWorkflowDraft`` as ``draft_edits`` keeps it: the fields it changed and their
    values at ``revision_before`` (oaf-api#53). In process only, for M15's undo."""

    revision_before: int
    revision_after: int
    changed: tuple[str, ...]
    before: dict[str, Any]


# The actions of M08 section 3, as the kernel declares them (``ACTIONS``).
READ = "workflow.read"
EDIT = "workflow.edit"
PUBLISH = "workflow.publish"
DELETE = "workflow.delete"
TAKEOVER = "workflow.lock_takeover"

# Section 3's operationIds this module serves, and the action each checks: the route table M1's
# ``authorize`` reads to confine the assistant's run to its ``allowed_operations``.
OPERATION_ACTIONS: dict[str, str] = {
    "listNodeKinds": READ,
    "listWorkflows": READ,
    "getWorkflow": READ,
    "listWorkflowVersions": READ,
    "getWorkflowVersion": READ,
    "createWorkflow": EDIT,
    "updateWorkflowDraft": EDIT,
    "copyWorkflow": EDIT,
    "acquireWorkflowLock": EDIT,
    "renewWorkflowLock": EDIT,
    "releaseWorkflowLock": EDIT,
    "takeOverWorkflowLock": TAKEOVER,
    "deleteWorkflow": DELETE,
    "publishWorkflow": PUBLISH,
    "stopWorkflow": PUBLISH,
    # OpenAgenticFramework#657: the live version's triggers on or off.
    START_TRIGGERS_OPERATION: PUBLISH,
    STOP_TRIGGERS_OPERATION: PUBLISH,
    "getWorkflowNewerVersions": READ,
    # OpenAgenticFramework#652: the run page draws a test run from the snapshot it executed.
    "getWorkflowTestSnapshot": READ,
    # oaf-api#60: the tests and their runs.
    "listWorkflowTests": READ,
    "listWorkflowTestResults": READ,
    "createWorkflowTest": EDIT,
    "updateWorkflowTest": EDIT,
    "deleteWorkflowTest": EDIT,
    "runWorkflowTests": EDIT,
    "startWorkflowTestRun": EDIT,
    # oaf-api#520: a pinned sample made a test.
    "createWorkflowTestFromSample": EDIT,
    # Pinned samples and expressions (oaf-api#59, ``samples.py`` and ``preview.py``).
    "listSampleData": READ,
    "pinSampleData": EDIT,
    "unpinSampleData": EDIT,
    "previewExpression": READ,
    "checkExpression": READ,
}

#: What M05 may ask M1 about the assistant's **user** while its run serves these (oaf-api#686,
#: ``ActionRegistry.declare_user_checks``): ``_as_person``'s connection checks, which are the
#: person's (M08 OpenAgenticFramework#672 item 1).
USER_CHECKS: dict[str, frozenset[str]] = {
    "publishWorkflow": frozenset({"connection.use", "connection.read"}),
    "startWorkflowTestRun": frozenset({"connection.use", "connection.read"}),
}

# Credential kinds each operation admits: section 3's Kinds column, one table rather than a check
# per method, because the narrow ones are narrow on purpose. ``run`` is the meta assistant's
# ``run (on-behalf-of)``: M1's ``authorize`` admits a run only on behalf of a user and only for an
# operation in its list, so a plain run credential is refused there.
_PUBLIC: frozenset[CredentialKind] = frozenset({"session", "api_key"})
_ASSISTED: frozenset[CredentialKind] = frozenset({"session", "api_key", "run"})
_READS: frozenset[CredentialKind] = frozenset({"session", "api_key", "delegation", "run"})
KINDS: dict[str, frozenset[CredentialKind]] = {
    "list_node_kinds": _ASSISTED,
    "list_recipes": _ASSISTED,
    "list_workflows": _READS,
    "get_workflow": _READS,
    "create_workflow": _ASSISTED,
    "update_workflow_draft": _ASSISTED,
    "delete_workflow": _PUBLIC,
    "list_workflow_memory": _PUBLIC,
    "clear_workflow_memory": _PUBLIC,
    "copy_workflow": _PUBLIC,
    "list_versions": frozenset({"session", "api_key", "delegation"}),
    "get_version": frozenset({"session", "api_key", "delegation"}),
    "acquire_lock": frozenset({"session", "run"}),
    "renew_lock": frozenset({"session", "run"}),
    "release_lock": frozenset({"session", "run"}),
    "take_over_lock": frozenset({"session"}),
    "publish_workflow": _ASSISTED,
    # ``migrateWorkflowGeneration`` (OpenAgenticFramework#35): a person's act; no assistant tool
    # wraps it, so a run is not admitted.
    "migrate_workflow_generation": _PUBLIC,
    # M5's ``getConnection`` asks it under the caller's own credential (oaf-ui#138).
    "workflows_naming_connection": frozenset({"session", "api_key", "delegation"}),
    "stop_workflow": _PUBLIC,
    # The assistant's only on its card (OpenAgenticFramework#657).
    "set_workflow_triggers": _ASSISTED,
    # A person's (OpenAgenticFramework#597): the assistant never makes another version live.
    "rollback_workflow": _PUBLIC,
    # M9's gate, under the assistant's own run (OpenAgenticFramework#597): a read.
    "classify_change": frozenset({"run"}),
    "newer_versions_of": _PUBLIC,
    # Section 2: callers in process and, through M8's internal listener, oaf-orchestrator and
    # oaf-triggers. A run reaches only the versions its own version pins (``pinned_child``, M1).
    # A trigger firing is a job: on ``get_frozen`` and ``current_published`` its own trigger's pin
    # admits it (``trigger_pin``, oaf-kernel#218); a plain job reaches ``current_published`` and
    # ``trigger_nodes`` through ``job_ok``.
    "get_frozen": frozenset({"run", "job", "session", "api_key", "delegation"}),
    "current_published": frozenset({"run", "job", "session", "api_key", "delegation"}),
    "trigger_nodes": frozenset({"run", "job", "session", "api_key", "delegation"}),
    "approval_view": _ASSISTED,
    # oaf-api#60: a test snapshot is frozen by this module before ``M09.start_run`` (the
    # assistant's ``startWorkflowTestRun`` included), and read by oaf-orchestrator under the test
    # run's own credential, or a person's.
    "freeze_draft_for_test": _ASSISTED,
    "get_test_snapshot": frozenset({"run", "session", "api_key"}),
    # ``getWorkflowTestSnapshot`` (OpenAgenticFramework#652): a person's read, as ``get_version``.
    "read_test_snapshot": _PUBLIC,
    "add_references": _ASSISTED,
    "release_references": _ASSISTED,
    "newer_versions": _PUBLIC,
    # Section 2: M2's owner export, in process; the role is M2's ``tenancy.export`` (owner).
    "export_for_tenant": frozenset({"session"}),
}

#: M01's binding of the ``job`` in scope when it is an alert rule's, live: the workflow its rule
#: targets, as uuid text (glue#372, P4S-40).
_ALERT_BINDING = text(
    "SELECT b.scope ->> 'workflow_id' FROM oaf.current_job_binding() b "
    "WHERE b.source_kind = 'alert_rule' AND b.live"
)

#: The action the owner export is checked with: M2's, whose ``min_role`` is ``owner`` (section 2:
#: ``session (owner)``). M8 declares no owner action of its own.
EXPORT_ACTION = "tenancy.export"

#: Section 4's event types this task writes.
EVENT_CREATED = "workflows.workflow.created"
EVENT_DELETED = "workflows.workflow.deleted"
EVENT_PUBLISHED = "workflows.version.published"
EVENT_STOPPED = "workflows.workflow.stopped"
EVENT_ROLLED_BACK = "workflows.version.rolled_back"

#: The workflow's trigger-move lock (OpenAgenticFramework#597, ``_switch_live``), as M6's: held
#: from the re-read of the live version until M11 answers, taken by nothing else and in a
#: transaction holding no other lock, so it waits in no cycle with the lifecycle lock M11 takes.
_TRY_TRIGGER_MOVE = text(
    "SELECT pg_try_advisory_xact_lock(hashtextextended('oaf.workflow_trigger_move:' || "
    "current_setting('app.tenant_id') || ':' || :workflow, 0))"
)
#: How long a start or stop of triggers waits for the move lock, and how often it looks. It looks
#: again with **no connection held**: a call any builder can repeat must not queue inside Postgres
#: with a pooled connection each while one of them waits on a slow M11 (OpenAgenticFramework#657).
TRIGGER_MOVE_WAIT_S = 10.0
TRIGGER_MOVE_POLL_S = 0.2

_LOCK_TRIGGER_MOVE = text(
    "SELECT pg_advisory_xact_lock(hashtextextended('oaf.workflow_trigger_move:' || "
    "current_setting('app.tenant_id') || ':' || :workflow, 0))"
)

#: What a ``Workflow`` carries that is not draft content (OpenAgenticFramework#597).
_NOT_DRAFT = frozenset(
    {
        "id",
        "state",
        "published_version",
        "first_published_at",
        "last_live_version",
        "unpublished_changes",
        "revision",
        "lock",
        "problems",
        "created_by",
        "team_id",
        "created_at",
        "updated_at",
    }
)

#: A test snapshot's id at the boundary: ``wfs_`` (the kernel fake's), beside M6's ``snap_``.
SNAPSHOT_PREFIX = "wfs"
#: A workflow test's id at the boundary (section 1).
TEST_PREFIX = "wtst"

#: The installation's own service names, refused as allowed hosts (with every sub-name) by the
#: first filter, beside the kernel's reserved suffixes and every single-label name.
PLATFORM_NAMES: frozenset[str] = frozenset(
    {
        "oaf-api",
        "oaf-auth",
        "oaf-worker",
        "oaf-sweeper",
        "oaf-orchestrator",
        "oaf-runner",
        "oaf-triggers",
        "oaf-engines",
        "oaf-ui",
        "postgres",
    }
)

_COLUMNS = (
    "id, name, description, graph, settings, state, current_version, draft_revision, "
    "created_by, team_id, created_at, updated_at, first_published_at, last_live_version"
)


def default_library() -> ExpressionLibrary:
    """The kernel's expression library (phase 4 Task 2, ``oaf_kernel.expressions``), the only
    evaluator. Nothing in this module evaluates an expression itself."""
    from oaf_kernel.expressions import CelExpressionLibrary

    library: ExpressionLibrary = CelExpressionLibrary()
    return library


class Authorizes(Protocol):
    """What M8 calls of M1 (contract M08 *Depends on*)."""

    async def authorize(
        self, ctx: TenantContext, action: str, target: Target | None = None
    ) -> None: ...

    async def filter_authorized(
        self, ctx: TenantContext, action: str, targets: list[Target]
    ) -> list[Target]: ...

    async def reach(self, ctx: TenantContext, action: str, kind: str) -> frozenset[str] | None: ...

    async def register_resource(self, ctx: TenantContext, ref: TargetRef) -> None: ...

    async def thread_principal(self, ctx: TenantContext) -> "RunPrincipal": ...


class RunPrincipal(Protocol):
    """What M1 answers about a ``run`` credential's recorded scope: the version it runs
    (``RunScope.version_ref``, ``workflow:<id>:<version>`` for a workflow run), read by the
    database from the credential, never from a request."""

    @property
    def run_version_ref(self) -> str | None: ...

    @property
    def run_id(self) -> str | None:
        """The credential's own run (OpenAgenticFramework#628: the run that creates a workflow)."""
        ...


class RunScopes(Protocol):
    """M1's ``run_scope``: the recorded scope of the calling run credential's own run (R37), what
    ``get_test_snapshot`` reads a test run's snapshot from."""

    async def run_scope(self, ctx: TenantContext, run_id: str) -> RunScope: ...


class RunWorkflows(Protocol):
    """M15's answer for the assistant's run (oaf-api#525): the workflows ``getWorkflow`` may reach
    for it -- those its conversation recorded a ``createWorkflow`` change for, and the
    conversation's own ``change_workflow`` target (``OperationReads.bound_to="run_workflows"``).
    Empty for any other credential, and for a run that is no conversation's."""

    async def run_workflows(self, ctx: TenantContext) -> frozenset[str]: ...

    async def build_mode(self, ctx: TenantContext) -> str | None:
        """M15's ``build_mode`` (OpenAgenticFramework#628): ``build_agent`` / ``build_workflow``
        for the run of a conversation in that mode, else ``None``."""
        ...


class WorkflowAudit(Protocol):
    """``M13.record_audit``."""

    async def record_audit(self, ctx: TenantContext, entry: AuditEntry) -> None: ...


def _target(workflow_id: str) -> Target:
    return Target(ref=TargetRef(kind=RESOURCE_KIND, id=workflow_id))


class _VersionAppeared(Exception):
    """A roll back's version appeared after its connections were checked (``_rollback_once``)."""


def _ten(ctx: TenantContext) -> uuid.UUID:
    return to_uuid(ctx.tenant_id, "ten")


def _assignment_target(row_id: uuid.UUID) -> AssignmentTarget:
    """The workflow as M5's ``check_usable`` takes it (M08 amendment of 2026-11-29 item 2,
    OpenAgenticFramework#671): never a version, so its assignment covers every version, test run
    and roll back of it."""
    return AssignmentTarget(target_kind="workflow", target_id=from_uuid(row_id, "wf"))


def _json(value: Any) -> str:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)


def _row_id(workflow_id: str) -> uuid.UUID:
    """A ``wf_`` id's row key, or ``workflow.not_found`` for a value that names no workflow."""
    try:
        return to_uuid(workflow_id, "wf")
    except ApiError:
        raise ApiError("workflow.not_found", status=404) from None


def _public_lock(state: LockState | None) -> Lock | None:
    if state is None:
        return None
    return Lock(
        holder=state.holder_user_id,
        acquired_at=state.acquired_at,
        renewed_at=state.renewed_at,
        expires_at=state.renewed_at + LOCK_LEASE,
    )


def _graph(row: Any) -> WorkflowGraph:
    return WorkflowGraph.model_validate(row.graph)


def _settings(row: Any) -> WorkflowSettings:
    return WorkflowSettings.model_validate(row.settings)


#: How many rows one ``listWorkflows`` page reads, at most (``list_workflows``). M1 decides each row
#: on its own, so this bounds what one request costs: one page of ``MAX_LIMIT``, the most a single
#: ``LIMIT`` read before the rounds.
_LIST_SCAN = MAX_LIMIT + 1


#: ``listWorkflows``' rows: the page of workflows first (``{page}`` is its whole query, keyset and
#: limit included), then each row's live version joined by its key -- one statement, no query per
#: row. The stored trio comes along; a version stored before it (``NULL``) brings its frozen nodes,
#: edges and tool pins instead, to compute it from.
_LIST = (
    "SELECT w.*, v.trio AS version_trio, "
    "CASE WHEN v.trio IS NULL THEN v.frozen -> 'nodes' END AS version_nodes, "
    "CASE WHEN v.trio IS NULL THEN v.frozen -> 'edges' END AS version_edges, "
    "CASE WHEN v.trio IS NULL THEN v.frozen -> 'tool_pins' END AS version_tool_pins "
    "FROM ({page}) AS w "
    f"LEFT JOIN {SCHEMA}.workflow_versions AS v ON v.tenant_id = w.tenant_id "
    "AND v.workflow_id = w.id AND v.version = w.current_version "
    "ORDER BY w.created_at, w.id"
)


def _row_effect_refs(row: Any) -> EffectRefs:
    """What a ``listWorkflows`` row's trio needs M5 to describe (contract M08
    OpenAgenticFramework#199 item 3): its draft's tools when it shows its draft's trio, its
    pinned tools when its live version has no stored trio, nothing for a stored trio or a graph
    that no longer parses."""
    try:
        if row.current_version is None:
            return draft_effect_refs([Node.model_validate(n) for n in row.graph["nodes"]])
        if row.version_trio is None and row.version_nodes is not None:
            nodes = [Node.model_validate(n) for n in row.version_nodes]
            pins = {
                k: PinnedTool.model_validate(v) for k, v in (row.version_tool_pins or {}).items()
            }
            return pinned_effect_refs(nodes, pins)
    except (ValidationError, TypeError, KeyError, AttributeError):
        pass
    return {}


def _row_trio(row: Any, effects: Mapping[str, str]) -> Trio | None:
    """A ``listWorkflows`` row's trio (``m08_workflows.trio``): the live version's while published,
    draft changes or not; the draft's otherwise. One computed now (a draft, or a version with no
    stored trio) takes ``effects``, its tools' effects from the page's one lookup."""
    if row.current_version is None:
        return trio_of_document(row.graph["nodes"], row.graph["edges"], effects)
    if row.version_trio is not None:
        return parse_stored(row.version_trio)
    if row.version_nodes is None:
        return None
    return trio_of_document(row.version_nodes, row.version_edges, effects)


def _summary(row: Any, lock: Lock | None, effects: Mapping[str, str]) -> WorkflowSummary:
    return WorkflowSummary(
        id=from_uuid(row.id, "wf"),
        name=row.name,
        description=row.description,
        state=row.state,
        published_version=row.current_version,
        revision=row.draft_revision,
        settings=_settings(row),
        lock=lock,
        created_by=row.created_by,
        team_id=None if row.team_id is None else from_uuid(row.team_id, "team"),
        created_at=row.created_at,
        updated_at=row.updated_at,
        trio=_row_trio(row, effects),
    )


def _audited(workflow: Workflow, **extra: Any) -> dict[str, Any]:
    """A workflow as an audit entry names it: ids, name, state, revision and the graph's size,
    **never the graph or settings**. A code node's ``source`` or a free-text setting may hold
    whatever a builder pasted, a token included, and ``AuditEntry`` redacts by key name only;
    the audit outlives every edit and the delete (oaf-api#504)."""
    return {
        "id": workflow.id,
        "name": workflow.name,
        "state": workflow.state,
        "revision": workflow.revision,
        "published_version": workflow.published_version,
        "node_count": len(workflow.graph.nodes),
        "edge_count": len(workflow.graph.edges),
        **extra,
    }


def _snapshot(model: Any | None) -> dict[str, Any] | None:
    """An audit entry's ``before`` or ``after`` as JSON: a workflow by ``_audited``, anything
    else (a lock) by its public view. ``AuditEntry`` redacts on top."""
    if model is None or isinstance(model, dict):
        return model
    if isinstance(model, Workflow):
        return _audited(model)
    return dict(model.model_dump(mode="json"))


class PostgresWorkflows:
    """M8's draft side over ``m08_workflows``."""

    def __init__(
        self,
        engine: AsyncEngine,
        audit: WorkflowAudit,
        authorizer: Authorizes,
        *,
        catalogue: NodeKindCatalogue = CATALOGUE_V1,
        library: ExpressionLibrary | None = None,
        platform_names: frozenset[str] = PLATFORM_NAMES,
        clock: Callable[[], datetime] | None = None,
        agents: AgentPins | None = None,
        tools: ToolPins | None = None,
        connections: ConnectionChecks | None = None,
        models: ModelLookup | None = None,
        engines: Engines | None = None,
        approvals: ApprovedActions | None = None,
        runs: RunCancellation | None = None,
        triggers: TriggerSwitch | None = None,
        scopes: RunScopes | None = None,
        workflow_image_version: str = DEFAULT_WORKFLOW_IMAGE_VERSION,
        generations: CurrentGeneration | None = None,
    ) -> None:
        self._engine = engine
        # M05's release generations (OpenAgenticFramework#34, M08 point 1), as M6 binds them:
        # ``create_app`` always does; unbound, the descriptor file decides and nothing is recorded.
        self._generations = generations
        self._audit = audit
        self._authorizer = authorizer
        self._catalogue = catalogue
        self._library = library
        self._platform_names = platform_names
        self._clock = clock or (lambda: datetime.now(UTC))
        self._agents = agents
        self._tools = tools
        self._connections = connections
        self._models = models
        self._engines = engines
        self._approvals = approvals
        self._runs = runs
        self._triggers = triggers
        # A test seam (OpenAgenticFramework#597): awaited after a change commits and before its
        # trigger move re-reads the workflow (``_switch_live``). ``None`` in every process.
        self._before_follow: Callable[[], Awaitable[None]] | None = None
        #: The moves a publish or a roll back still owes M11 (oaf-api#16).
        self.pending_moves = PendingMoves(
            engine,
            authorizer,
            bound=triggers is not None,
            kind="workflow",
            prefix="wf",
            table=f"{SCHEMA}.workflows",
            action=PUBLISH,
            try_lock=_TRY_TRIGGER_MOVE,
            send=self._send_pending,
            record=self._record_repair,
        )
        #: A test's hook between the roll back's connection check and its lifecycle lock.
        self._before_rollback_lock: Callable[[], Awaitable[None]] | None = None
        self._scopes = scopes
        self._image_version = workflow_image_version
        self._run_workflows: RunWorkflows | None = None

    def use_run_workflows(self, source: RunWorkflows) -> None:
        """Bind M15's ``run_workflows`` (oaf-api#525). Bound after construction because M15 is
        built over this module; until bound, ``getWorkflow`` binds no workflow for the
        assistant's run, so M1 admits it none (its own ``workflow.read`` is ``pinned_child``)."""
        self._run_workflows = source

    # --- plumbing ---------------------------------------------------------------------------

    def now(self) -> datetime:
        return self._clock()

    @property
    def library(self) -> ExpressionLibrary | None:
        return self._library

    @property
    def node_kinds(self) -> NodeKindCatalogue:
        """The installed catalogue this instance validates against, for a caller that has to
        decide whether a step kind exists -- the definition import (oaf-api#98). Served as the
        object rather than as a page, and from **this** instance, so the import and ``validate``
        cannot disagree about what is installed."""
        return self._catalogue

    @staticmethod
    def _admit(operation: str, ctx: TenantContext) -> None:
        if ctx.credential not in KINDS[operation]:
            raise ApiError("auth.credential_kind_not_accepted", status=403)

    def problems(
        self, graph: WorkflowGraph, settings: WorkflowSettings | None = None
    ) -> list[GraphProblem]:
        """``graph.validate`` over the installed catalogue, every expression parsed when this
        process has the library: a draft's warnings (P4S-22). Each node's expressions are checked
        against the declared output shape of its one feeding node (``draft_scope_shapes``,
        OpenAgenticFramework#628), so a field that node never outputs is a problem when written."""
        shapes = (
            None
            if self._library is None
            else draft_scope_shapes(graph, settings or WorkflowSettings(), self._catalogue, {})
        )
        return validate(graph, self._catalogue, library=self._library, scope_shapes=shapes)

    def _check_hosts(self, settings: WorkflowSettings) -> None:
        """M6's first filter on every allowed host (section 3; the broker checks the resolved
        address, R18). The refusal does not echo the value."""
        for host in settings.allowed_hosts:
            try:
                check_allowed_host(host, self._platform_names)
            except ApiError:
                raise ApiError(
                    "workflow.allowed_host_invalid",
                    status=ERROR_CODES["workflow.allowed_host_invalid"],
                ) from None

    async def _record(
        self,
        ctx: TenantContext,
        action: str,
        target_id: str,
        before: Any | None,
        after: Any | None,
    ) -> None:
        await self._audit.record_audit(
            ctx,
            AuditEntry(
                tenant_id=ctx.tenant_id,
                actor=ctx.actor,
                source=ctx.source,
                action=action,
                target_kind=RESOURCE_KIND,
                target_id=target_id,
                before=_snapshot(before),
                after=_snapshot(after),
                at=self.now(),
                request_id=ctx.request_id,
            ),
        )

    async def _record_on(
        self,
        conn: AsyncConnection,
        ctx: TenantContext,
        action: str,
        target_id: str,
        before: Any | None,
        after: Any | None,
    ) -> None:
        """``_record``, written **on ``conn``**: M13 joins a published connection whose bound
        scope is ``ctx``'s, so the entry commits or rolls back with the change (M2's
        ``_audit_in``). Published for this one call and reset at once."""
        published = current_connection.set(conn)
        try:
            await self._record(ctx, action, target_id, before, after)
        finally:
            current_connection.reset(published)

    @staticmethod
    async def _emit(
        conn: AsyncConnection, ctx: TenantContext, event_type: str, payload: dict[str, Any]
    ) -> None:
        """One section 4 event, in the transaction of the change (R10)."""
        await conn.execute(
            text(
                f"INSERT INTO {SCHEMA}.outbox (tenant_id, type, actor_kind, actor_id, payload) "
                "VALUES (:t, :type, :kind, :actor, CAST(:payload AS jsonb))"
            ),
            {
                "t": _ten(ctx),
                "type": event_type,
                "kind": ctx.actor.kind,
                "actor": ctx.actor.id,
                "payload": _json(payload),
            },
        )

    @staticmethod
    async def _load(
        conn: AsyncConnection,
        workflow_id: str,
        *,
        for_update: bool = False,
        for_share: bool = False,
    ) -> Any:
        """One workflow of ctx's tenant; another tenant's is not found, because the wall hides it.
        ``for_update`` takes the row lock **every write path** takes first (M6's reason: two
        writers on one revision serialise, and the second is refused ``stale_draft``)."""
        found = (
            await conn.execute(
                text(
                    f"SELECT {_COLUMNS} FROM {SCHEMA}.workflows "
                    "WHERE id = :id AND state <> 'deleted'"
                    + (" FOR UPDATE" if for_update else " FOR SHARE" if for_share else "")
                ),
                {"id": _row_id(workflow_id)},
            )
        ).first()
        if found is None:
            raise ApiError("workflow.not_found", status=404)
        return found

    @staticmethod
    async def _lock_of(conn: AsyncConnection, row_id: uuid.UUID) -> Lock | None:
        return _public_lock(await held_lock(conn, row_id))

    def _workflow(self, row: Any, lock: Lock | None) -> Workflow:
        graph = _graph(row)
        return Workflow(
            id=from_uuid(row.id, "wf"),
            name=row.name,
            description=row.description,
            state=row.state,
            published_version=row.current_version,
            first_published_at=row.first_published_at,
            last_live_version=row.last_live_version,
            revision=row.draft_revision,
            graph=graph,
            settings=_settings(row),
            lock=lock,
            problems=self.problems(graph, _settings(row)),
            created_by=row.created_by,
            team_id=None if row.team_id is None else from_uuid(row.team_id, "team"),
            created_at=row.created_at,
            updated_at=row.updated_at,
        )

    async def _held_by_caller(
        self, conn: AsyncConnection, ctx: TenantContext, row_id: uuid.UUID
    ) -> None:
        """Refuse a draft write the caller does not hold a **live** lock for (P3S-9): somebody
        else's live lock is ``workflow.locked`` (with the holder), no live lock at all -- the
        caller's own lapsed one included -- is ``workflow.lock_not_held``. Called last, after
        every other row lock; the clock is read once the lock row is granted.

        **The meta assistant's run takes the lock instead** (oaf-api#602, as M6's): a free, lapsed
        or own lock is taken for its user in this transaction, and only another user's live lock
        refuses it (``workflow.locked``). Nothing renews its lease while a person approves one of
        its calls, so its write after a wait longer than the lease was always refused."""
        if ctx.credential == "run":
            await self._take_for_assistant(conn, ctx, row_id)
            return
        state = await load_lock(conn, row_id, for_update=True)
        if state is None or is_expired(state, self.now()):
            raise ApiError("workflow.lock_not_held", status=409)
        if state.holder_user_id != ctx.actor.id:
            raise ApiError("workflow.locked", status=409, details={"holder": state.holder_user_id})

    async def _take_for_assistant(
        self, conn: AsyncConnection, ctx: TenantContext, row_id: uuid.UUID
    ) -> None:
        """The assistant's draft write or confirmed publish takes its user's lock, as
        ``acquireWorkflowLock`` would (``decide_acquire``), in the write's own transaction; rolled
        back with it if the write is refused. Another user's live lock is ``workflow.locked``."""
        await insert_free_lock(conn, _ten(ctx), row_id, ctx.actor.id)
        found = await read_lock(conn, row_id, for_update=True)
        decision = decide_acquire(None if found is None else found[0], ctx.actor.id, self.now())
        if isinstance(decision, Refuse):
            raise ApiError("workflow.locked", status=409, details={"holder": decision.holder})
        try:
            await store_lock_if(conn, _ten(ctx), row_id, decision.expected_version, decision.state)
        except LockConflict:
            raise ApiError("workflow.locked", status=409) from None

    async def _not_held_by_another(
        self, conn: AsyncConnection, ctx: TenantContext, row_id: uuid.UUID
    ) -> None:
        """Step 1 of the assistant's confirmed publish, which writes nothing: another user's live
        lock is ``workflow.locked``; a free, lapsed or own lock passes, because the edit-lock
        check under the row lock takes it."""
        state = await load_lock(conn, row_id, for_update=False)
        if state is None or is_expired(state, self.now()):
            return
        if state.holder_user_id != ctx.actor.id:
            raise ApiError("workflow.locked", status=409, details={"holder": state.holder_user_id})

    @staticmethod
    def _fresh(row: Any, if_match: int | None) -> None:
        """``workflow.stale_draft`` (412) unless ``If-Match`` names the current revision. A missing
        or unparsable header is refused, never read as "whatever is there now"."""
        if if_match is None or if_match != row.draft_revision:
            raise ApiError("workflow.stale_draft", status=412)

    async def _visible(self, ctx: TenantContext, workflow_id: str) -> None:
        """``workflow.not_found`` for a workflow the caller may not even read."""
        try:
            await self._authorizer.authorize(ctx, READ, _target(workflow_id))
        except ApiError as exc:
            if exc.code == "auth.forbidden":
                raise ApiError("workflow.not_found", status=404) from None
            raise

    async def _authorized(self, ctx: TenantContext, action: str, workflow_id: str) -> None:
        """Standing on this workflow for ``action``. A refusal is ``workflow.not_found`` when the
        caller may not even read it, else ``auth.forbidden``.

        ``action`` is asked first and ``workflow.read`` only to word a refusal: the assistant's run
        is admitted only to the action the operation it is serving checks (M1, oaf-kernel#168
        ruling 1), so asking ``workflow.read`` first would refuse it every write."""
        try:
            await self._authorizer.authorize(ctx, action, _target(workflow_id))
        except ApiError as exc:
            if exc.code == "auth.forbidden" and action != READ:
                await self._visible(ctx, workflow_id)
            raise

    # --- section 3: node kinds --------------------------------------------------------------

    async def list_node_kinds(
        self, ctx: TenantContext, group: str | None, params: PageParams
    ) -> NodeKindPage:
        """``listNodeKinds``: the installed catalogue, every version, in ``(slug, version)``
        order; the cursor is the last ``slug@version`` shown."""
        self._admit("list_node_kinds", ctx)
        # The assistant's run reads the catalogue as M15's ``listNodeKinds`` row names it: bound
        # to ``catalogue``, which reaches no tenant row, so M1 admits only this check with no
        # target and needs no set resolved (oaf-api#525).
        await self._authorizer.authorize(ctx, READ)
        after: tuple[str, int] | None = None
        if params.cursor is not None:
            position = decode_cursor(params.cursor, ctx)
            slug, version = position.get("s"), position.get("v")
            if not isinstance(slug, str) or not isinstance(version, int) or version < 1:
                raise ApiError("request.bad_cursor", status=400)
            after = (slug, version)
        kinds = [
            k
            for k in self._catalogue
            if (group is None or k.group == group)
            and (after is None or (k.slug, k.version) > after)
        ]
        page = kinds[: params.limit]
        cursor = (
            encode_cursor({"s": page[-1].slug, "v": page[-1].version}, ctx)
            if len(kinds) > params.limit and page
            else None
        )
        return NodeKindPage(items=[NodeKind.of(k) for k in page], next_cursor=cursor)

    async def list_recipes(
        self, ctx: TenantContext, q: str, limit: int = DEFAULT_RECIPE_LIMIT
    ) -> RecipeSearch:
        """``listRecipes`` (OpenAgenticFramework#743): the kernel's recipe search over the installed
        catalogue, best first, with the index of every recipe. Installation data with no tenant
        row: the assistant's run reads it as M15's ``listRecipes`` row names it, bound to
        ``catalogue``, exactly as ``listNodeKinds``."""
        self._admit("list_recipes", ctx)
        if not 1 <= len(q) <= MAX_RECIPE_QUERY:
            raise ApiError("request.validation", status=422, details={"field": "q"})
        if not 1 <= limit <= MAX_RECIPE_LIMIT:
            raise ApiError("request.validation", status=422, details={"field": "limit"})
        await self._authorizer.authorize(ctx, READ)
        return search_recipes(q, limit=limit, catalogue=self._catalogue)

    # --- section 3: workflows ---------------------------------------------------------------

    async def workflows_naming_connection(
        self, ctx: TenantContext, connection_id: str
    ) -> tuple[list[tuple[str, str]], int]:
        """The workflows, as ``(id, name)`` oldest first, whose draft or live version names
        ``connection_id`` (oaf-ui#138): a draft node's ``connection_id`` (``connection_ids``) or
        what the live version binds; ``listTargetConnections``' reading, the other way round. One
        statement, then one ``filter_authorized``: a workflow the caller may not read is left
        out and only counted (the second value; the tenant wall keeps the count to the caller's
        own workspace). A deleted workflow is never listed or counted."""
        self._admit("workflows_naming_connection", ctx)
        async with scoped_transaction(self._engine, ctx) as conn:
            rows = (
                await conn.execute(
                    text(
                        f"SELECT w.id, w.name FROM {SCHEMA}.workflows w "
                        f"LEFT JOIN {SCHEMA}.workflow_versions v ON v.workflow_id = w.id "
                        "  AND v.version = w.current_version AND w.state = 'published' "
                        "WHERE w.state <> 'deleted' AND ("
                        "  jsonb_path_exists(w.graph, "
                        "    '$.nodes[*].settings.connection_id ? (@ == $c)', "
                        "    jsonb_build_object('c', CAST(:c AS text))) "
                        "  OR coalesce(v.frozen -> 'bound_connections', '[]'::jsonb) "
                        "    @> jsonb_build_array(CAST(:c AS text))"
                        ") ORDER BY w.created_at, w.id"
                    ),
                    {"c": connection_id},
                )
            ).all()
        if not rows:
            return [], 0
        named = [(from_uuid(r.id, "wf"), r.name) for r in rows]
        allowed = {
            t.ref.id
            for t in await self._authorizer.filter_authorized(
                ctx, READ, [_target(workflow_id) for workflow_id, _ in named]
            )
        }
        shown = [(workflow_id, name) for workflow_id, name in named if workflow_id in allowed]
        return shown, len(named) - len(shown)

    async def list_workflows(
        self, ctx: TenantContext, state: str | None, q: str | None, params: PageParams
    ) -> WorkflowPage:
        """``listWorkflows``: the rows the caller may read, oldest first by ``(created_at, id)``.

        What the caller may read is part of the statement (M1's ``reach``), so neither a page nor
        its cursor depends on a workflow the caller may not see (oaf-api#186). M1 still decides
        each row read (``filter_authorized``). A row it drops, whose access ended since ``reach``
        was read, is made up for by reading on, in rounds of ``limit + 1``, at most ``_LIST_SCAN``
        rows per page. Only past that many such rows is a page short, with a cursor at the last
        row read, and that row too was one ``reach`` named."""
        self._admit("list_workflows", ctx)
        await self._authorizer.authorize(ctx, READ)
        after = _keyset(params, ctx)
        clauses = ["state <> 'deleted'"]
        values: dict[str, Any] = {}
        if state is not None:
            clauses.append("state = :state")
            values["state"] = state
        if q:
            clauses.append("name ILIKE :q")
            values["q"] = (
                "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
            )
        readable = await self._authorizer.reach(ctx, READ, RESOURCE_KIND)
        if readable is not None:
            clauses.append("id = ANY(CAST(:readable AS uuid[]))")
            values["readable"] = [to_uuid(workflow_id, "wf") for workflow_id in readable]
        shown: list[Any] = []
        last_read: Any = None
        more = False
        budget = max(_LIST_SCAN, params.limit + 1)
        read = 0
        while read < budget:
            # The last round reads only what is left of the budget.
            values["limit"] = min(params.limit + 1, budget - read)
            where = list(clauses)
            if after is not None:
                where.append("(created_at, id) > (:at, :id)")
                values["at"], values["id"] = after
            statement = _LIST.format(
                page=f"SELECT {_COLUMNS}, tenant_id FROM {SCHEMA}.workflows WHERE "
                + " AND ".join(where)
                + " ORDER BY created_at, id LIMIT :limit"
            )
            async with scoped_transaction(self._engine, ctx) as conn:
                rows = (await conn.execute(text(statement), values)).all()
            if not rows:
                more = False
                break
            # M1 is asked with no connection of ours held, as before the rounds.
            allowed = {
                t.ref.id
                for t in await self._authorizer.filter_authorized(
                    ctx, READ, [_target(from_uuid(r.id, "wf")) for r in rows]
                )
            }
            shown.extend(r for r in rows if from_uuid(r.id, "wf") in allowed)
            last_read = rows[-1]
            read += len(rows)
            more = len(rows) == values["limit"]
            after = (last_read.created_at.isoformat(), str(last_read.id))
            if len(shown) > params.limit or not more:
                break
        page = shown[: params.limit]
        cursor = None
        if len(shown) > params.limit:
            last = page[-1]
            cursor = encode_cursor({"at": last.created_at.isoformat(), "id": str(last.id)}, ctx)
        elif more:
            cursor = encode_cursor(
                {"at": last_read.created_at.isoformat(), "id": str(last_read.id)}, ctx
            )
        async with scoped_transaction(self._engine, ctx) as conn:
            locks = {r.id: await self._lock_of(conn, r.id) for r in page}
        # The tools' effects the page's computed trios need, drafts and versions with no stored
        # trio, in one lookup for the page (m08_workflows.trio). A listing never fails for them:
        # unread, a tool's effect counts as ``read``.
        wanted = [_row_effect_refs(r) for r in page]
        try:
            effects = await self._tool_effects(ctx, wanted)
        except Exception:
            logger.warning(
                "listWorkflows: tool effects unread; the trios count them as read", exc_info=True
            )
            effects = [{} for _ in page]
        return WorkflowPage(
            items=[_summary(r, locks[r.id], e) for r, e in zip(page, effects, strict=True)],
            next_cursor=cursor,
        )

    async def _tool_effects(
        self, ctx: TenantContext, wanted: Sequence[EffectRefs]
    ) -> list[dict[str, str]]:
        """Each graph's tools' M05 effects (``m08_workflows.trio``), every graph's in one
        ``describe_tools_or_current`` call, asked as the person (``_as_person``); none without M5
        or with nothing to ask."""
        refs = [ref for one in wanted for ref, _ in one.values()]
        if not refs or self._tools is None:
            return [{} for _ in wanted]
        answers = await self._tools.describe_tools_or_current(_as_person(ctx), refs)
        found: list[dict[str, str]] = []
        start = 0
        for one in wanted:
            found.append(effects_of(one, answers[start : start + len(one)]))
            start += len(one)
        return found

    async def get_workflow(self, ctx: TenantContext, workflow_id: str) -> Workflow:
        self._admit("get_workflow", ctx)
        # The assistant's run (oaf-api#525): M15's ``getWorkflow`` row, bound to the workflows its
        # conversation created or was asked to change. Any other workflow, even one its user can
        # see, is outside the set and M1 refuses it (answered as not found).
        with serving_bound_targets("run_workflows", await self.workflows_of_run(ctx)):
            await self._visible(ctx, workflow_id)
        async with scoped_transaction(self._engine, ctx) as conn:
            row = await self._load(conn, workflow_id)
            found = self._workflow(row, await self._lock_of(conn, row.id))
            return await _with_unpublished(conn, row, found)

    async def workflows_of_run(self, ctx: TenantContext) -> frozenset[str]:
        """``run_workflows`` for a ``run`` credential, from M15; empty for any other caller or
        while M15 is not bound. M8's expression preview and check bind the same set
        (OpenAgenticFramework#370)."""
        if ctx.credential != "run" or self._run_workflows is None:
            return frozenset()
        return await self._run_workflows.run_workflows(ctx)

    async def _creating_run(self, ctx: TenantContext) -> tuple[str | None, bool]:
        """The run creating a workflow (a ``run`` credential's, as M1 resolves it, never the
        request's), and whether its conversation is a workflow build (M15 ``build_mode``,
        OpenAgenticFramework#628). ``(None, False)`` for any other credential."""
        if ctx.credential != "run":
            return None, False
        run_id = (await self._authorizer.thread_principal(ctx)).run_id
        if run_id is None or self._run_workflows is None:
            return run_id, False
        return run_id, await self._run_workflows.build_mode(ctx) == "build_workflow"

    @staticmethod
    async def _refuse_second_build_target(conn: AsyncConnection, run_id: str | None) -> None:
        """M08 point 4: a workflow-build conversation creates its own target once. Under an
        advisory lock on the tenant and run, so two creates of one run cannot both pass; a
        deleted workflow (an undone create included) frees the run."""
        assert run_id is not None
        await conn.execute(
            text(
                "SELECT pg_advisory_xact_lock(hashtextextended('oaf.workflow_build_target:' || "
                "current_setting('app.tenant_id') || ':' || :run, 0))"
            ),
            {"run": run_id},
        )
        existing = (
            await conn.execute(
                text(
                    f"SELECT id FROM {SCHEMA}.workflows WHERE created_by_run = :run "
                    "AND state <> 'deleted' ORDER BY created_at LIMIT 1"
                ),
                {"run": run_id},
            )
        ).first()
        if existing is not None:
            raise ApiError(
                "workflow.build_target_exists",
                status=ERROR_CODES["workflow.build_target_exists"],
                details={"workflow_id": from_uuid(existing.id, "wf")},
            )

    async def _insert(
        self,
        conn: AsyncConnection,
        ctx: TenantContext,
        *,
        name: str,
        description: str,
        graph: WorkflowGraph,
        settings: WorkflowSettings,
        created_by_run: str | None = None,
    ) -> Workflow:
        """A new draft row with the caller holding its lock, and its created event, in ``conn``'s
        transaction: a workflow never exists without the lock its creator was told they hold."""
        row = (
            await conn.execute(
                text(
                    f"INSERT INTO {SCHEMA}.workflows (tenant_id, name, description, graph, "
                    "settings, created_by, created_by_run) VALUES (:t, :name, :description, "
                    "CAST(:graph AS jsonb), CAST(:settings AS jsonb), :by, :run) "
                    f"RETURNING {_COLUMNS}"
                ),
                {
                    "t": _ten(ctx),
                    "name": name,
                    "description": description,
                    "graph": _json(graph.model_dump(mode="json")),
                    "settings": _json(settings.model_dump(mode="json")),
                    "by": ctx.actor.id,
                    "run": created_by_run,
                },
            )
        ).one()
        now = self.now()
        await store_lock_if(conn, _ten(ctx), row.id, None, LockState(ctx.actor.id, now, now, 1))
        workflow = self._workflow(row, await self._lock_of(conn, row.id))
        await self._emit(
            conn, ctx, EVENT_CREATED, {"workflow_id": workflow.id, "name": workflow.name}
        )
        return workflow

    async def create_workflow(
        self,
        ctx: TenantContext,
        name: str,
        *,
        description: str = "",
        graph: WorkflowGraph | None = None,
        settings: WorkflowSettings | None = None,
    ) -> Workflow:
        """``createWorkflow``: a new draft whose lock the caller holds; graph problems in
        ``problems`` and the save kept (P4S-22); only the allowed-host filter refuses."""
        self._admit("create_workflow", ctx)
        await self._authorizer.authorize(ctx, EDIT)
        settings = settings or WorkflowSettings()
        self._check_hosts(settings)
        run_id, builds = await self._creating_run(ctx)
        async with scoped_transaction(self._engine, ctx) as conn:
            if builds:
                await self._refuse_second_build_target(conn, run_id)
            workflow = await self._insert(
                conn,
                ctx,
                name=name,
                description=description,
                graph=graph or WorkflowGraph(),
                settings=settings,
                created_by_run=run_id,
            )
        # After the transaction: ``register_resource`` opens its own scope and M8 writes no table
        # of M1's (rules 4). Idempotent, so a retry is harmless.
        await self._authorizer.register_resource(ctx, TargetRef(kind=RESOURCE_KIND, id=workflow.id))
        await self._record(ctx, "workflows.workflow.created", workflow.id, None, workflow)
        return workflow

    async def ever_published_of(self, ctx: TenantContext, workflow_id: str) -> bool | None:
        """Whether the workflow has ever been published -- any version, so a stopped workflow still
        has been -- behind the tenant wall and without M1: in process only, for M15's
        ``build_waiver.unpublished`` (OpenAgenticFramework#591), read under the assistant's own run,
        which is refused the version listing. It answers one fact about a target the conversation's
        recorded create already names. ``None`` when the workflow is gone or cannot be read, which
        M15 treats as "not a first-build target", never as unpublished."""
        try:
            async with scoped_transaction(self._engine, ctx) as conn:
                row = await self._load(conn, workflow_id)
                if row.state == "deleted":
                    return None
                found = (
                    await conn.execute(
                        text(
                            f"SELECT 1 FROM {SCHEMA}.workflow_versions "
                            "WHERE workflow_id = :t LIMIT 1"
                        ),
                        {"t": row.id},
                    )
                ).first()
        except ApiError as exc:
            if exc.status in (400, 404):
                return None
            raise
        return found is not None or row.state == "published"

    async def draft_revision_of(self, ctx: TenantContext, workflow_id: str) -> int | None:
        """The workflow's draft revision, behind the tenant wall and without M1: in process only,
        for M15's ``undoable`` of a change the assistant's own run recorded (oaf-api#53), whose
        run is refused every M8 read (oaf-kernel#210). It answers one number
        about a target the change already names, never the workflow. ``None`` when it is gone."""
        try:
            async with scoped_transaction(self._engine, ctx) as conn:
                row = await self._load(conn, workflow_id)
        except ApiError as exc:
            if exc.status in (400, 404):
                return None
            raise
        return None if row.state == "deleted" else int(row.draft_revision)

    async def update_workflow_draft(
        self,
        ctx: TenantContext,
        workflow_id: str,
        if_match: int | None,
        change: WorkflowDraftChange,
        *,
        body: Mapping[str, Any] | None = None,
        ledger_key: str | None = None,
    ) -> Workflow:
        """``updateWorkflowDraft``: under the caller's live lock and against the revision they
        last read; a published workflow's draft too, the draft of its next version
        (OpenAgenticFramework#597). The lock, then ``If-Match``, then the write boundary: a run's
        risky change of a workflow that has ever been published needs a person's approval of
        exactly it (``_change_risk_admits``)."""
        sent = (
            dict(body) if body is not None else change.model_dump(mode="json", exclude_unset=True)
        )
        self._admit("update_workflow_draft", ctx)
        await self._authorized(ctx, EDIT, workflow_id)
        changes = change.changes()
        if "settings" in changes:
            self._check_hosts(changes["settings"])
        assignments: list[str] = []
        values: dict[str, Any] = {}
        for field, value in changes.items():
            if field in ("graph", "settings"):
                assignments.append(f"{field} = CAST(:{field} AS jsonb)")
                values[field] = _json(value.model_dump(mode="json"))
            else:
                assignments.append(f"{field} = :{field}")
                values[field] = value
        async with scoped_transaction(self._engine, ctx) as conn:
            row = await self._load(conn, workflow_id, for_update=True)
            await self._held_by_caller(conn, ctx, row.id)
            self._fresh(row, if_match)
            await self._change_risk_admits(ctx, row, sent, ledger_key)
            values["id"] = row.id
            updated = (
                await conn.execute(
                    text(
                        f"UPDATE {SCHEMA}.workflows SET "
                        + "".join(f"{a}, " for a in assignments)
                        + "updated_at = now(), draft_revision = draft_revision + 1 "
                        f"WHERE id = :id RETURNING {_COLUMNS}"
                    ),
                    values,
                )
            ).one()
            after = await _with_unpublished(
                conn, updated, self._workflow(updated, await self._lock_of(conn, updated.id))
            )
            await self._keep_edit(conn, ctx, row, int(updated.draft_revision), sorted(changes))
        # The changed fields' names and the revision on each side, never their values: a graph
        # carries code node source and settings text, which can hold a secret. Undo of a draft
        # edit is oaf-api#53's to design from draft revisions, not from the audit.
        await self._record(
            ctx,
            "workflows.draft.updated",
            after.id,
            {"revision": row.draft_revision, "changed": sorted(changes)},
            {"revision": after.revision, "changed": sorted(changes)},
        )
        return after

    async def _change_risk_admits(
        self, ctx: TenantContext, row: Any, sent: Mapping[str, Any], ledger_key: str | None
    ) -> None:
        """M09's write boundary (OpenAgenticFramework#597), as M06's: under the row lock, a run's
        write of a workflow that has ever been published is classified by M09's
        ``classify_call``; a risky one is admitted only when the ledger entry it names approved
        exactly it (``approval_covers``), else ``workflow.change_needs_approval``."""
        if ctx.credential != "run" or row.first_published_at is None:
            return
        current = _draft_json(self._workflow(row, None))
        elements = classify_call("updateWorkflowDraft", current, sent, "workflow_id")
        if not any(e.risky for e in elements):
            return
        refused = ApiError(
            "workflow.change_needs_approval",
            status=ERROR_CODES["workflow.change_needs_approval"],
        )
        if ledger_key is None or self._approvals is None:
            raise refused
        try:
            entry = await self._approvals.get_operation(ctx, ledger_key)
        except ApiError:
            raise refused from None
        target = from_uuid(row.id, "wf")
        if not approval_covers(
            entry, target, int(row.draft_revision), elements, "updateWorkflowDraft"
        ):
            raise refused

    @staticmethod
    async def _keep_edit(
        conn: AsyncConnection,
        ctx: TenantContext,
        row: Any,
        revision_after: int,
        changed: list[str],
    ) -> None:
        """The draft edit history (``draft_edits``, oaf-api#53), in the write's transaction: the
        changed fields' values as ``row`` held them before the write, and the revisions on each
        side. Older edits of the workflow past ``DRAFT_EDITS_KEPT`` go in the same transaction."""
        before: dict[str, Any] = {}
        for field in changed:
            if field == "graph":
                before[field] = _graph(row).model_dump(mode="json")
            elif field == "settings":
                before[field] = _settings(row).model_dump(mode="json")
            else:
                before[field] = getattr(row, field)
        await conn.execute(
            text(
                f"INSERT INTO {SCHEMA}.draft_edits (tenant_id, workflow_id, revision_before, "
                "revision_after, changed, before, actor_id) VALUES (:t, :w, :b, :a, :changed, "
                "CAST(:before AS jsonb), :actor)"
            ),
            {
                "t": _ten(ctx),
                "w": row.id,
                "b": int(row.draft_revision),
                "a": revision_after,
                "changed": changed,
                "before": _json(before),
                "actor": ctx.actor.id,
            },
        )
        await conn.execute(
            text(
                f"DELETE FROM {SCHEMA}.draft_edits WHERE workflow_id = :w "
                "AND revision_after <= :oldest"
            ),
            {"w": row.id, "oldest": revision_after - DRAFT_EDITS_KEPT},
        )

    async def draft_edit(
        self, ctx: TenantContext, workflow_id: str, revision_after: int
    ) -> DraftEdit | None:
        """The draft edit that left ``revision_after`` (oaf-api#53): M15's undo of an
        ``updateWorkflowDraft``, in process, under the undoing user's own session. Reading it is
        reading the workflow (``workflow.read``; ``workflow.not_found`` otherwise). ``None`` when
        no kept edit left that revision."""
        await self._visible(ctx, workflow_id)
        async with scoped_transaction(self._engine, ctx) as conn:
            row = await self._load(conn, workflow_id)
            found = (
                await conn.execute(
                    text(
                        "SELECT revision_before, revision_after, changed, before "
                        f"FROM {SCHEMA}.draft_edits "
                        "WHERE workflow_id = :w AND revision_after = :a"
                    ),
                    {"w": row.id, "a": revision_after},
                )
            ).first()
        if found is None:
            return None
        before = found.before if isinstance(found.before, dict) else json.loads(found.before)
        return DraftEdit(
            revision_before=int(found.revision_before),
            revision_after=int(found.revision_after),
            changed=tuple(found.changed),
            before=before,
        )

    async def copy_workflow(
        self, ctx: TenantContext, workflow_id: str, name: str | None
    ) -> Workflow:
        """``copyWorkflow``: a new draft of the caller's from the draft, or from the published
        version when published; the original untouched. Reading the original is the standing
        it needs there, and ``workflow.edit`` the standing to create."""
        self._admit("copy_workflow", ctx)
        await self._visible(ctx, workflow_id)
        await self._authorizer.authorize(ctx, EDIT)
        async with scoped_transaction(self._engine, ctx) as conn:
            original = await self._load(conn, workflow_id)
            graph, settings = _graph(original), _settings(original)
            if original.state == "published" and original.current_version is not None:
                frozen = await self._frozen(conn, original.id, original.current_version)
                graph = WorkflowGraph(nodes=frozen.nodes, edges=frozen.edges)
                settings = frozen.settings
            copied = await self._insert(
                conn,
                ctx,
                name=name or f"{original.name} (copy)"[:120],
                description=original.description,
                graph=graph,
                settings=settings,
            )
        await self._authorizer.register_resource(ctx, TargetRef(kind=RESOURCE_KIND, id=copied.id))
        await self._record(
            ctx,
            "workflows.workflow.created",
            copied.id,
            None,
            _audited(copied, copied_from=workflow_id),
        )
        return copied

    async def delete_workflow(
        self, ctx: TenantContext, workflow_id: str, *, if_match: int | None = None
    ) -> None:
        """``deleteWorkflow``: ``workflow.referenced`` (details: every referrer) while another
        published workflow, agent or template pins one of its versions (rules 10, 13).

        **The row is kept, in state ``deleted``** (M6's rule): a published version is never
        deleted, so neither is its workflow, and every version number stays retired. **The pins its
        published versions hold on other workflows are released**: a deleted workflow's versions
        cannot be started, so they pin nothing (as M6's ``deleteAgent``); only a live workflow's
        published versions keep their pins. The agent pins they hold in M6 go in the same
        transaction (``AgentPins.release_references_in``). Its lock is released (the row stays,
        as every released lock's does). The lifecycle lock first (``publish.LOCK_LIFECYCLE``),
        then the row ``FOR UPDATE``, so a reference recorded concurrently either commits first
        (and this refuses) or waits and finds the workflow gone."""
        self._admit("delete_workflow", ctx)
        await self._authorized(ctx, DELETE, workflow_id)
        async with scoped_transaction(self._engine, ctx) as conn:
            await hold_lifecycle(conn, workflow_id)
            row = await self._load(conn, workflow_id, for_update=True)
            if if_match is not None:
                # M15's undo of an assistant's create (oaf-api#53), decided here under the row
                # lock: never once a version was published, only under the caller's live lock,
                # only while the draft is still at ``if_match``. The public route passes none.
                published = (
                    await conn.execute(
                        text(
                            f"SELECT 1 FROM {SCHEMA}.workflow_versions "
                            "WHERE workflow_id = :w LIMIT 1"
                        ),
                        {"w": row.id},
                    )
                ).first()
                if published is not None or row.state == "published":
                    raise ApiError("workflow.published_read_only", status=409)
                await self._held_by_caller(conn, ctx, row.id)
                self._fresh(row, if_match)
            public_id = from_uuid(row.id, "wf")
            referrers = (
                await conn.execute(
                    text(
                        "SELECT DISTINCT referrer_kind, referrer_id, referrer_version "
                        f"FROM {SCHEMA}.version_references WHERE workflow_id = :w "
                        "AND NOT (referrer_kind = 'workflow' AND referrer_id = :self) "
                        "ORDER BY referrer_kind, referrer_id, referrer_version"
                    ),
                    {"w": row.id, "self": public_id},
                )
            ).all()
            if referrers:
                raise ApiError(
                    "workflow.referenced",
                    status=ERROR_CODES["workflow.referenced"],
                    details={
                        "referrers": [
                            {
                                "kind": r.referrer_kind,
                                "id": r.referrer_id,
                                "version": r.referrer_version,
                            }
                            for r in referrers
                        ]
                    },
                )
            before = self._workflow(row, await self._lock_of(conn, row.id))
            await conn.execute(
                text(
                    f"UPDATE {SCHEMA}.workflows SET state = 'deleted', deleted_at = now(), "
                    "current_version = NULL, updated_at = now(), "
                    "draft_revision = draft_revision + 1 WHERE id = :id"
                ),
                {"id": row.id},
            )
            # A deleted workflow's versions cannot be started, so they pin nothing any more: its
            # own references go in the same transaction (coordinator ruling on oaf-api#490,
            # matching M6's deleteAgent and the kernel suite).
            await conn.execute(
                text(
                    f"DELETE FROM {SCHEMA}.version_references "
                    "WHERE referrer_kind = 'workflow' AND referrer_id = :self"
                ),
                {"self": public_id},
            )
            # And the agent pins they hold in M6, in this same transaction.
            if self._agents is not None:
                versions = (
                    await conn.execute(
                        text(
                            f"SELECT version FROM {SCHEMA}.workflow_versions "
                            "WHERE workflow_id = :w ORDER BY version"
                        ),
                        {"w": row.id},
                    )
                ).all()
                for v in versions:
                    await self._agents.release_references_in(
                        conn,
                        ctx,
                        AgentReferrer(kind="workflow", id=public_id, version=int(v.version)),
                    )
                await self._agents.forget_workflow_in(conn, public_id)
            await release_lock_if(conn, row.id, None, self.now())
            await self._emit(conn, ctx, EVENT_DELETED, {"workflow_id": public_id})
        await self._record(ctx, "workflows.workflow.deleted", public_id, before, None)

    async def list_workflow_memory(self, ctx: TenantContext, workflow_id: str) -> WorkflowMemory:
        """``listWorkflowMemory`` (oaf-api#112): what the workflow keeps between its runs, which M6
        holds with the agents' notes."""
        self._admit("list_workflow_memory", ctx)
        await self._visible(ctx, workflow_id)
        async with scoped_transaction(self._engine, ctx) as conn:
            row = await self._load(conn, workflow_id)
            if self._agents is None:
                raise unavailable("M6")
            items = await self._agents.workflow_memory_in(conn, from_uuid(row.id, "wf"))
        return WorkflowMemory(items=items)

    async def clear_workflow_memory(
        self, ctx: TenantContext, workflow_id: str, key: str | None
    ) -> None:
        """``clearWorkflowMemory``: forget one key, or everything. A key that is not there is
        already forgotten."""
        self._admit("clear_workflow_memory", ctx)
        await self._authorized(ctx, EDIT, workflow_id)
        async with scoped_transaction(self._engine, ctx) as conn:
            row = await self._load(conn, workflow_id)
            if self._agents is None:
                raise unavailable("M6")
            await self._agents.forget_workflow_in(conn, from_uuid(row.id, "wf"), key)

    # --- section 3: versions ----------------------------------------------------------------

    async def _frozen(
        self, conn: AsyncConnection, row_id: uuid.UUID, version: int
    ) -> FrozenWorkflow:
        found = (
            await conn.execute(
                text(
                    f"SELECT frozen, release_generation FROM {SCHEMA}.workflow_versions "
                    "WHERE workflow_id = :w AND version = :v"
                ),
                {"w": row_id, "v": version},
            )
        ).first()
        if found is None:
            raise ApiError("workflow.version_not_found", status=404)
        return self._served(found)

    async def list_versions(
        self, ctx: TenantContext, workflow_id: str, params: PageParams
    ) -> WorkflowVersionPage:
        """``listWorkflowVersions``, newest first; the cursor is the last version shown."""
        self._admit("list_versions", ctx)
        await self._visible(ctx, workflow_id)
        before = _version_cursor(params, ctx)
        async with scoped_transaction(self._engine, ctx) as conn:
            row = await self._load(conn, workflow_id)
            rows = (
                await conn.execute(
                    text(
                        "SELECT version, published_by, published_at, tests_overridden, "
                        f"release_generation FROM {SCHEMA}.workflow_versions "
                        "WHERE workflow_id = :w "
                        "AND (CAST(:before AS integer) IS NULL OR version < :before) "
                        "ORDER BY version DESC LIMIT :limit"
                    ),
                    {"w": row.id, "before": before, "limit": params.limit + 1},
                )
            ).all()
        page = rows[: params.limit]
        cursor = (
            encode_cursor({"v": page[-1].version}, ctx)
            if len(rows) > params.limit and page
            else None
        )
        public_id = from_uuid(row.id, "wf")
        current = await current_generation_or_none(self._generations, ctx)
        return WorkflowVersionPage(
            current_release_generation=current,
            items=[
                WorkflowVersionSummary(
                    workflow_id=public_id,
                    version=r.version,
                    published_by=r.published_by,
                    published_at=r.published_at,
                    tests_overridden=r.tests_overridden,
                    release_generation=r.release_generation,
                )
                for r in page
            ],
            next_cursor=cursor,
        )

    async def get_version(
        self, ctx: TenantContext, workflow_id: str, version: int
    ) -> WorkflowVersion:
        """``getWorkflowVersion``: one frozen version, read-only; ``workflow.version_not_found``,
        also for a workflow the caller cannot see (section 3's one error for this read)."""
        self._admit("get_version", ctx)
        try:
            await self._visible(ctx, workflow_id)
        except ApiError as exc:
            if exc.code == "workflow.not_found":
                raise ApiError("workflow.version_not_found", status=404) from None
            raise
        async with scoped_transaction(self._engine, ctx) as conn:
            try:
                row = await self._load(conn, workflow_id)
            except ApiError:
                raise ApiError("workflow.version_not_found", status=404) from None
            found = (
                await conn.execute(
                    text(
                        "SELECT version, frozen, published_by, published_at, tests_overridden, "
                        "override_reason, release_generation "
                        f"FROM {SCHEMA}.workflow_versions WHERE workflow_id = :w AND version = :v"
                    ),
                    {"w": row.id, "v": version},
                )
            ).first()
        if found is None:
            raise ApiError("workflow.version_not_found", status=404)
        return WorkflowVersion(
            workflow_id=from_uuid(row.id, "wf"),
            version=found.version,
            frozen=recorded(FrozenWorkflow.model_validate(found.frozen), found.release_generation),
            published_by=found.published_by,
            published_at=found.published_at,
            tests_overridden=found.tests_overridden,
            override_reason=found.override_reason,
        )

    # --- section 3: the edit lock (P3S-9) ---------------------------------------------------

    async def _lock_operation(
        self,
        ctx: TenantContext,
        workflow_id: str,
        decide: Callable[[LockState | None, datetime], Acquire | Renew | Refuse | NotHeld],
        *,
        audit_takeover: bool = False,
    ) -> Acquire | Renew | Refuse | NotHeld:
        """One lock decision, its store and (for a takeover) its audit entry, in **one**
        transaction, as M6's (oaf-api#479).

        The workflow row is taken ``FOR SHARE`` and checked to be a draft; a free placeholder lock
        row is inserted if none exists (``ON CONFLICT DO NOTHING`` waits for a concurrent first
        insert); the lock row is taken ``FOR UPDATE``; **only then** is the clock read and the
        kernel asked to decide. So a renewal that waited on the row is judged by the time after
        the wait, and a takeover's audit names the holder it actually replaced, read under the row
        lock and written on the same connection, so the change and its record commit together. A
        lost compare-and-set round is tried again up to the kernel's ``MAX_ATTEMPTS``.
        """
        for _ in range(MAX_ATTEMPTS):
            try:
                async with scoped_transaction(self._engine, ctx) as conn:
                    row = await self._load(conn, workflow_id, for_share=True)
                    await insert_free_lock(conn, _ten(ctx), row.id, ctx.actor.id)
                    found = await read_lock(conn, row.id, for_update=True)
                    now = self.now()
                    state = None if found is None else found[0]
                    previous = None if found is None or found[1] else _public_lock(found[0])
                    decision = decide(state, now)
                    if isinstance(decision, Acquire | Renew):
                        await store_lock_if(
                            conn, _ten(ctx), row.id, decision.expected_version, decision.state
                        )
                    if audit_takeover and isinstance(decision, Acquire):
                        await self._record_on(
                            conn,
                            ctx,
                            "workflows.lock.taken_over",
                            from_uuid(row.id, "wf"),
                            previous,
                            _public_lock(decision.state),
                        )
                    return decision
            except LockConflict:
                continue
        raise ApiError("workflow.locked", status=409)

    async def acquire_lock(self, ctx: TenantContext, workflow_id: str) -> Lock:
        """``acquireWorkflowLock``: free, the caller's own, or expired -- the caller holds it;
        otherwise ``workflow.locked`` with the holder."""
        self._admit("acquire_lock", ctx)
        await self._authorized(ctx, EDIT, workflow_id)
        user = ctx.actor.id
        decision = await self._lock_operation(
            ctx, workflow_id, lambda state, now: decide_acquire(state, user, now)
        )
        if isinstance(decision, Refuse):
            raise ApiError("workflow.locked", status=409, details={"holder": decision.holder})
        assert isinstance(decision, Acquire)
        lock = _public_lock(decision.state)
        assert lock is not None
        return lock

    async def renew_lock(self, ctx: TenantContext, workflow_id: str) -> Lock:
        """``renewWorkflowLock``: the holder of a live lock extends it; anyone else, or a holder
        whose lease ran out (by the clock read after any wait for the row), gets
        ``workflow.lock_not_held``."""
        self._admit("renew_lock", ctx)
        await self._authorized(ctx, EDIT, workflow_id)
        user = ctx.actor.id
        decision = await self._lock_operation(
            ctx, workflow_id, lambda state, now: decide_renew(state, user, now)
        )
        if isinstance(decision, NotHeld):
            raise ApiError("workflow.lock_not_held", status=409)
        assert isinstance(decision, Renew)
        lock = _public_lock(decision.state)
        assert lock is not None
        return lock

    async def release_lock(self, ctx: TenantContext, workflow_id: str) -> None:
        """``releaseWorkflowLock``: the holder of a live lock frees it; the row is kept and its
        version still grows (``locks``' docstring says why). The clock is read after the row
        lock is granted."""
        self._admit("release_lock", ctx)
        await self._authorized(ctx, EDIT, workflow_id)
        async with scoped_transaction(self._engine, ctx) as conn:
            row = await self._load(conn, workflow_id)
            state = await load_lock(conn, row.id, for_update=True)
            now = self.now()
            if state is None or state.holder_user_id != ctx.actor.id or is_expired(state, now):
                raise ApiError("workflow.lock_not_held", status=409)
            if not await release_lock_if(conn, row.id, state.version, now):
                raise ApiError("workflow.lock_not_held", status=409)

    async def take_over_lock(self, ctx: TenantContext, workflow_id: str) -> Lock:
        """``takeOverWorkflowLock``: a tenant admin takes the lock whoever holds it; audited in
        the same transaction, with the previous holder read under the row lock."""
        self._admit("take_over_lock", ctx)
        await self._visible(ctx, workflow_id)
        await self._authorizer.authorize(ctx, TAKEOVER, _target(workflow_id))
        admin = ctx.actor.id
        decision = await self._lock_operation(
            ctx,
            workflow_id,
            lambda state, now: decide_takeover(state, admin, now),
            audit_takeover=True,
        )
        assert isinstance(decision, Acquire)
        lock = _public_lock(decision.state)
        assert lock is not None
        return lock

    # --- section 3: publish and stop (oaf-api#58) -------------------------------------------

    def _refuse_invalid_graph(
        self, graph: WorkflowGraph, settings: WorkflowSettings | None = None
    ) -> None:
        """Steps 3 and 4: ``graph.validate`` with every expression parsed and checked,
        answered as the kernel's ``publish_refusal`` orders it (details: every problem).

        **Without the expression library a graph that holds any expression is refused**, never
        frozen unchecked (``cause: expression.unavailable``). ``app.py`` builds M8 with it."""
        refusal = publish_refusal(self.problems(graph, settings))
        if refusal is not None:
            code, found = refusal
            raise ApiError(
                code,
                status=ERROR_CODES[code],
                details={"problems": [p.model_dump(mode="json") for p in found]},
            )
        if self._library is None:
            holders = sorted(
                {
                    node.id
                    for node in graph.nodes
                    if (kind := self._catalogue.get(node.kind.slug, node.kind.version)) is not None
                    and expression_settings(kind, node)
                }
                | {e.to_node for e in graph.edges if e.mapping and e.mapping.fields}
            )
            if holders:
                raise ApiError(
                    "workflow.graph_invalid",
                    status=ERROR_CODES["workflow.graph_invalid"],
                    details={"cause": "expression.unavailable", "nodes": holders},
                )

    async def _agent_input_fields(
        self, ctx: TenantContext, pins: Mapping[str, AgentVersionRef]
    ) -> dict[str, bool]:
        """For each ``agent.published`` node, whether its pinned version would refuse a message
        alone (OpenAgenticFramework#645): what ``validate``'s ``agent_input_fields`` reads. Exactly
        the start's own rule -- defaults filled, then the kernel's check -- so rule 12 flags what
        the run would refuse and nothing it would accept. A version M6 cannot be read for is left
        unmarked; an outage is not."""
        assert self._agents is not None  # step 5 refused publishing without M6
        marks: dict[str, bool] = {}
        for node_id, ref in pins.items():
            try:
                frozen = await self._agents.get_frozen(ctx, ref)
            except ApiError as exc:
                if exc.code in ("platform.unavailable", "auth.unauthenticated"):
                    raise
                continue
            schema = frozen.input_schema
            if schema is None:
                marks[node_id] = False
                continue
            try:
                message_only = apply_input_defaults(schema, {"message": "x"})
                # Only what a message's presence cannot meet: a constraint on the message's own
                # value depends on the text mapped into ``task``, which this check lacks.
                errors = agent_input_errors(schema, message_only)
                marks[node_id] = any(not e.path.startswith("/message") for e in errors)
            except Exception:  # noqa: BLE001 - a stored schema's fault; the start reports it
                continue
        return marks

    def _refuse_missing_agent_input(self, graph: WorkflowGraph, marks: dict[str, bool]) -> None:
        if not any(marks.values()):
            return
        found = [
            p
            for p in validate(graph, self._catalogue, agent_input_fields=marks)
            if p.reason == "agent_input_missing"
        ]
        refusal = publish_refusal(found)
        if refusal is not None:
            code, problems = refusal
            raise ApiError(
                code,
                status=ERROR_CODES[code],
                details={"problems": [p.model_dump(mode="json") for p in problems]},
            )

    @property
    def language_version(self) -> str:
        """ADR 0003 point 7: the expression language a version records. The library's own, read
        from the kernel even while draft saves do not parse with it, so a version never records a
        language other than the one M9 evaluates with."""
        if self._library is not None:
            return self._library.language_version
        from oaf_kernel.expressions.version import LANGUAGE_VERSION

        return LANGUAGE_VERSION

    async def _tested_quick_engines(self, conn: AsyncConnection, row: Any) -> dict[str, str]:
        """The ``quick_agent_engines`` of this workflow's **latest** test snapshot when that
        snapshot was frozen from the draft revision now being frozen, else empty (P4S-39).

        The latest snapshot, not the latest of that revision: the contract reuses a pin only when
        the newest snapshot is of this revision, so a draft change since the last test run pins the
        newest engine instead. Read from the stored row's JSON rather than through
        ``FrozenWorkflow``, so a snapshot frozen before this field existed reads as empty rather
        than as a validation error.

        ``created_at`` is the freezing transaction's ``now()``, so two snapshots can carry the same
        value; the tiebreak is the id, and a ``wfs_`` id is a uuid7 whose bytes sort by creation
        time (``oaf_kernel.ids.new_id``: "ids of one prefix sort by creation time"), so "latest"
        is decided the same way every time rather than at random.
        """
        found = (
            await conn.execute(
                text(
                    f"SELECT draft_revision, frozen FROM {SCHEMA}.workflow_test_snapshots "
                    # A migration's candidate is not a test of the draft (OpenAgenticFramework#35).
                    "WHERE workflow_id = :w AND migration_source_version IS NULL "
                    "ORDER BY created_at DESC, id DESC LIMIT 1"
                ),
                {"w": row.id},
            )
        ).first()
        if found is None or int(found.draft_revision) != int(row.draft_revision):
            return {}
        frozen = found.frozen if isinstance(found.frozen, dict) else json.loads(found.frozen)
        pins = frozen.get("quick_agent_engines") or {}
        if not isinstance(pins, dict):
            return {}
        return {str(k): str(v) for k, v in pins.items() if isinstance(v, str) and v}

    async def _generation_engines(self, ctx: TenantContext) -> tuple[Engines | None, str | None]:
        """The engines a draft's quick agents are checked against and the generation the frozen
        graph records: the current generation's, from one read, or the descriptor file and none
        when no generations are bound (M08 *Amendments (2026-12-09, OpenAgenticFramework#34)*)."""
        if self._generations is None:
            return self._engines, None
        current = await self._generations.current_release_generation(ctx)
        return FileEngines(current.engine_descriptors), current.generation

    def _served(self, found: Any) -> FrozenWorkflow:
        """A stored frozen row as ``get_frozen`` and ``get_test_snapshot`` serve it: with
        generations bound, one with no generation is ``platform.internal`` (M08 point 1); the
        column is the record, so a backfilled row's document takes it from there."""
        if self._generations is not None and found.release_generation is None:
            logger.error("a frozen workflow row has no release generation: was the backfill run?")
            raise ApiError("platform.internal", status=500)
        return recorded(FrozenWorkflow.model_validate(found.frozen), found.release_generation)

    async def _resolve(
        self,
        ctx: TenantContext,
        graph: WorkflowGraph,
        settings: WorkflowSettings,
        *,
        target: AssignmentTarget,
        tested: Mapping[str, str] | None = None,
    ) -> Resolved:
        """Steps 5 to 9 in their order, asking M6, M5, M4 and M7 and holding no connection of
        M8's (M6's reason: a connection held while another module acquires one of the same pool
        is how a pool deadlocks under concurrent publishes). Sub-workflow and error-workflow pins
        are only named here; they are read under their row locks in the write transaction.

        ``tested`` is the quick-agent engine pin of the latest test snapshot of the draft revision
        being frozen, read before this call because it is a read of M8's own table (P4S-39); empty
        when there is no such snapshot, and then step 6 pins the newest minimal version."""
        tested = {} if tested is None else tested
        resolved = Resolved()
        engines, resolved.release_generation = await self._generation_engines(ctx)
        # 5. agents; sub-workflows and the error workflow are pinned under lock in step 11. The
        # reads are bound to what this draft pins (``target_pins``, oaf-api#525), so the
        # assistant's run is admitted them and no other agent or workflow.
        with serving_bound_targets("target_pins", _pin_targets(graph, settings)):
            for node in graph.nodes:
                if node.kind.slug == "agent.published":
                    if self._agents is None:
                        raise unavailable("M6 (agent pins)")
                    agent_id = str(node.settings.get("agent_id", ""))
                    try:
                        resolved.agent_pins[node.id] = await self._agents.current_published(
                            ctx, agent_id
                        )
                    except ApiError as exc:
                        if exc.code in ("platform.unavailable", "auth.unauthenticated"):
                            raise
                        raise _not_published(node_id=node.id) from None
                elif node.kind.slug == "logic.subworkflow":
                    resolved.subworkflows[node.id] = str(node.settings.get("workflow_id", ""))
            # Rule 12 (OpenAgenticFramework#645): an agent whose pinned version refuses a message
            # needs ``input`` mapped on the edge into its node; refused here, before anything is
            # frozen, with the text that says how.
            self._refuse_missing_agent_input(
                graph, await self._agent_input_fields(ctx, resolved.agent_pins)
            )
            resolved.error_workflow_id = settings.error_workflow_id
            for child in resolved.child_ids():
                await self._child_visible(ctx, child)
        # 6. quick agents (P4S-24), each on the minimal-engine version this freeze pins for it
        # (P4S-39): the version the latest test snapshot of this draft revision pinned, else the
        # newest the release ships. The settings a published version is admitted on are therefore
        # the settings the engine it pinned supports, and a later release does not move either.
        quick = [n for n in graph.nodes if n.kind.slug == "agent.quick"]
        if quick:
            if self._models is None:
                raise unavailable("M4 (quick agents)")
            newest = quick_engine(engines)
            for node in quick:
                reused = tested.get(node.id)
                engine = newest if reused is None else quick_engine_at(engines, reused)
                if engine is None:
                    # No minimal engine at all, or a pin this release withdrew. Either way the
                    # node cannot be checked against the version it would run on, which is the
                    # node's problem and not a platform outage (the kernel fake answers the same).
                    raise engine_not_found(node.id)
                resolved.quick_agent_engines[node.id] = engine.version
                # M4 is asked as the person, as M6 asks it for an agent's model at publish: its
                # ``get_provider`` admits no ``run``, so the assistant's confirmed publish of any
                # quick agent was refused (OpenAgenticFramework#769).
                await check_quick_agent(_as_person(ctx), node, self._models, engine)
        # 7. tool pins.
        refs = tool_refs(graph)
        if refs:
            if self._tools is None:
                raise unavailable("M5 (tool pins)")
            for node_id, ref in refs.items():
                try:
                    pin = (await self._tools.pin_tools(_as_person(ctx), [ref]))[0]
                    if other_package(graph, node_id, pin):
                        raise ApiError("tool.version_not_found", status=404)
                    resolved.tool_pins[node_id] = pin
                except ApiError as exc:
                    if exc.code not in ("tool.not_found", "tool.version_not_found"):
                        raise
                    # M5's own details say which tool and why, when it is the assistant's
                    # (oaf-api#175).
                    raise ApiError(
                        "tool.version_not_found",
                        status=404,
                        details={**exc.details, "node_id": node_id},
                    ) from None
            await self._pin_tools_together(ctx, resolved)
            # The pinned tools' effects, frozen into the trio step 11 stores (m08_workflows.trio).
            (resolved.tool_effects,) = await self._tool_effects(
                ctx, [pinned_effect_refs(graph.nodes, resolved.tool_pins)]
            )
        # 8. connections.
        resolved.bound_connections = connection_ids(graph)
        if resolved.bound_connections:
            if self._connections is None:
                raise unavailable("M5 (connection checks)")
            outside = _as_person(ctx)
            await self._connections.check_usable(outside, list(resolved.bound_connections), target)
            if settings.runner_labels:
                await self._connections.check_bindable_on_runner(
                    outside, list(resolved.bound_connections), True
                )
        # 8b. each connection fits its node's tool.
        await self._refuse_unfit_connections(ctx, graph, resolved)
        # 9. allowed hosts.
        self._check_hosts(settings)
        return resolved

    async def _pin_tools_together(self, ctx: TenantContext, resolved: Resolved) -> None:
        """The tool nodes' pins, asked of M5 once more as one list when they name two copies of
        one package (oaf-api#230). Each node was pinned alone, so that a refusal names its node,
        but a run mounts every node's packages in one box, and only together can M5 put them on
        one copy or say that they clash."""
        pins = resolved.tool_pins
        copies = {(p.package, p.package_version, p.identity_digest) for p in pins.values()}
        if self._tools is None or len(copies) == len({package for package, _, _ in copies}):
            return
        refs = [ToolRef(tool_id=p.tool_id, schema_version=p.schema_version) for p in pins.values()]
        together = await self._tools.pin_tools(_as_person(ctx), refs)
        resolved.tool_pins = dict(zip(pins, together, strict=True))

    async def _child_visible(self, ctx: TenantContext, child_id: str) -> None:
        """A sub-workflow or error workflow the publisher may not read is answered exactly as one
        that is not published (step 5), so a refusal tells a stranger nothing."""
        try:
            await self._authorizer.authorize(ctx, READ, _target(child_id))
        except ApiError as exc:
            if exc.code == "auth.forbidden":
                raise _not_published(workflow_id=child_id) from None
            raise

    async def _lock_rows(
        self, conn: AsyncConnection, workflow_id: str, children: Sequence[str]
    ) -> Any:
        """The workflow's row ``FOR UPDATE`` and its children's ``FOR SHARE``, **in id order**:
        one order for every path that holds more than one workflow row, so two publishes that
        pin each other wait rather than deadlock. Returns the workflow's row."""
        own = _row_id(workflow_id)
        targets: set[uuid.UUID] = {own}
        for child in children:
            try:
                targets.add(to_uuid(child, "wf"))
            except ApiError:
                continue  # names nothing: refused as not published under the lock
        row: Any = None
        for target in sorted(targets):
            if target == own:
                row = await self._load(conn, workflow_id, for_update=True)
            else:
                await conn.execute(
                    text(f"SELECT 1 FROM {SCHEMA}.workflows WHERE id = :id FOR SHARE"),
                    {"id": target},
                )
        return row

    @staticmethod
    async def _pinned(
        conn: AsyncConnection, row: Any, child_id: str, **where: str
    ) -> WorkflowVersionRef:
        """A child workflow's current published version, read under its row lock; a deleted,
        stopped, never-published or unknown child -- or the workflow itself -- is
        ``workflow.reference_not_published``."""
        try:
            child = to_uuid(child_id, "wf")
        except ApiError:
            raise _not_published(**where) from None
        if child == row.id:
            raise _not_published(**where)
        found = (
            await conn.execute(
                text(
                    f"SELECT state, current_version FROM {SCHEMA}.workflows "
                    "WHERE id = :id AND state <> 'deleted'"
                ),
                {"id": child},
            )
        ).first()
        if found is None or found.state != "published" or found.current_version is None:
            raise _not_published(**where)
        return WorkflowVersionRef(
            workflow_id=from_uuid(child, "wf"), version=int(found.current_version)
        )

    async def publish_workflow(
        self,
        ctx: TenantContext,
        workflow_id: str,
        if_match: int | None,
        *,
        override_reason: str | None = None,
        approved_action_id: str | None = None,
    ) -> WorkflowVersion:
        """``publishWorkflow``: section 3's steps in their order (the module docstring).

        A refusal in steps 1 to 11 answers its code and writes nothing -- no version, no
        reference, no trigger change -- and the approved action stays unused, so a retry after a
        fix works with the same approval. After the commit, M11 turns the version's triggers on;
        if M11 refuses, the answer is M11's error with ``version`` and ``triggers_inactive`` in its
        details, the version stays committed with its triggers off, and no published event is
        written (stopping and publishing again repairs it)."""
        self._admit("publish_workflow", ctx)
        if override_reason is not None and (
            ctx.credential not in ("session", "api_key")
            or not 1 <= len(override_reason) <= OVERRIDE_REASON_MAX
        ):
            # Only a caller acting under its own credential overrides (OpenAgenticFramework#628):
            # a card can be answered by a waiver, so an approved action is not a person's reason.
            raise ApiError(
                "request.validation", status=422, details={"field": "override_failing_tests"}
            )
        if ctx.credential == "run":
            # The assistant's run outside its allowed operations is ``auth.forbidden`` (the
            # contract suite): its own ``workflow.read`` is ``pinned_child`` (M1), so it cannot be
            # asked to word the refusal as a missing workflow.
            await self._authorizer.authorize(ctx, PUBLISH, _target(workflow_id))
        else:
            await self._authorized(ctx, PUBLISH, workflow_id)
        # 1. a published workflow; the lock; If-Match.
        async with scoped_transaction(self._engine, ctx) as conn:
            row = await self._load(conn, workflow_id)
            if ctx.credential == "run":
                # The assistant's confirmed publish takes the lock under the row lock below
                # (``_take_for_assistant``); step 1 writes nothing.
                await self._not_held_by_another(conn, ctx, row.id)
            else:
                await self._held_by_caller(conn, ctx, row.id)
            self._fresh(row, if_match)
            before = self._workflow(row, await self._lock_of(conn, row.id))
            # The quick-agent engine pin this publish may reuse (P4S-39), read here because the
            # caller holds the edit lock, so the draft revision cannot move before step 11.
            tested = await self._tested_quick_engines(conn, row)
        # 2. the assistant names an approved action; it is used in step 11.
        assistant = ctx.credential == "run"
        if assistant:
            if approved_action_id is None:
                raise ApiError(
                    "workflow.confirmation_required",
                    status=ERROR_CODES["workflow.confirmation_required"],
                )
            if self._approvals is None:
                raise unavailable("M9 (approved actions)")
        graph, settings = _graph(row), _settings(row)
        # 3, 4. the graph rules and every expression, then node kinds.
        self._refuse_invalid_graph(graph, settings)
        # 10b, early and writing nothing; checked again under the row lock in step 11.
        async with scoped_transaction(self._engine, ctx) as conn:
            gate = await self._test_gate(conn, row.id, graph, settings, for_share=False)
        if gate is not None and override_reason is None:
            raise gate
        # 5 to 9, holding nothing.
        resolved = await self._resolve(
            ctx, graph, settings, target=_assignment_target(row.id), tested=tested
        )
        digest = content_hash(row.name, row.description, graph, settings)
        public_id = from_uuid(row.id, "wf")
        # 11. one transaction.
        async with scoped_transaction(self._engine, ctx) as conn:
            await hold_lifecycle(conn, workflow_id)
            current = await self._lock_rows(conn, workflow_id, resolved.child_ids())
            self._fresh(current, if_match)
            # P4S-39: the engine pin this round reused was read before steps 5 to 9, and a test
            # snapshot needs **no edit lock** -- so one of this same revision can be frozen while
            # those steps await M6, M5 and M4, and *that* snapshot is then the latest, whose pin
            # publish must reuse and check against. This row lock is the first point where no
            # further snapshot can commit (a freeze takes this row ``FOR SHARE``), so the pin is
            # re-read here and a move means this round checked the wrong descriptor: answer
            # ``workflow.stale_draft``, which step 1 and step 11 already answer for a round whose
            # state moved, and the caller publishes again against the snapshot that now exists.
            if await self._tested_quick_engines(conn, current) != dict(tested):
                raise ApiError("workflow.stale_draft", status=ERROR_CODES["workflow.stale_draft"])
            workflow_pins = {
                node_id: await self._pinned(conn, current, child, node_id=node_id)
                for node_id, child in resolved.subworkflows.items()
            }
            error_workflow = (
                None
                if resolved.error_workflow_id is None
                else await self._pinned(
                    conn, current, resolved.error_workflow_id, setting="error_workflow_id"
                )
            )
            # The edit lock last, judged by the clock after every wait above.
            await self._held_by_caller(conn, ctx, current.id)
            # 10. tests (oaf-api#60): every test has a passing outcome recorded at exactly this
            # revision, read here under the row lock, so a test written meanwhile (which moves the
            # revision) has already refused the publish as stale. A workflow with no tests
            # passes; an override with nothing failing overrides nothing.
            failing = await failing_tests(conn, current.id, int(current.draft_revision))
            if failing and override_reason is None:
                raise ApiError(
                    "workflow.tests_failed",
                    status=ERROR_CODES["workflow.tests_failed"],
                    details={"failing_tests": failing},
                )
            # 10b (OpenAgenticFramework#628): the latest completed test of the draft being frozen
            # -- its digest from this locked row -- with every test row of that digest held
            # ``FOR SHARE``, so none can finish under the publish.
            gate = await self._test_gate(
                conn, current.id, _graph(current), _settings(current), for_share=True
            )
            if gate is not None and override_reason is None:
                raise gate
            checks = [name for name, hit in (("saved_tests", failing), ("last_test", gate)) if hit]
            overridden = bool(checks)
            version = int(
                (
                    await conn.execute(
                        text(
                            "SELECT COALESCE(MAX(version), 0) + 1 AS next FROM "
                            f"{SCHEMA}.workflow_versions WHERE workflow_id = :w"
                        ),
                        {"w": current.id},
                    )
                )
                .one()
                .next
            )
            frozen = FrozenWorkflow(
                workflow_id=public_id,
                version=version,
                test_snapshot_id=None,
                name=current.name,
                nodes=graph.nodes,
                edges=graph.edges,
                settings=settings,
                agent_pins=resolved.agent_pins,
                workflow_pins=workflow_pins,
                error_workflow=error_workflow,
                tool_pins=resolved.tool_pins,
                quick_agent_engines=resolved.quick_agent_engines,
                bound_connections=resolved.bound_connections,
                expression_language_version=self.language_version,
                workflow_image_version=self._image_version,
                content_hash=digest,
                release_generation=resolved.release_generation,
            )
            await hold_generation(conn, frozen.release_generation)
            created = (
                await conn.execute(
                    text(
                        f"INSERT INTO {SCHEMA}.workflow_versions (tenant_id, workflow_id, "
                        "version, frozen, tests_overridden, published_by, content_hash, "
                        "override_reason, release_generation, trio) "
                        "VALUES (:t, :w, :v, CAST(:f AS jsonb), :o, :by, :h, :reason, :g, "
                        "CAST(:trio AS jsonb)) RETURNING published_at"
                    ),
                    {
                        # The version's trio, from the graph it freezes and its tools' effects
                        # read in step 7 (m08_workflows.trio).
                        "trio": _json(
                            trio_of(frozen.nodes, frozen.edges, resolved.tool_effects).model_dump(
                                mode="json"
                            )
                        ),
                        "g": frozen.release_generation,
                        "t": _ten(ctx),
                        "w": current.id,
                        "v": version,
                        "f": _json(frozen.model_dump(mode="json")),
                        "o": overridden,
                        "by": ctx.actor.id,
                        "h": digest,
                        "reason": override_reason if overridden else None,
                    },
                )
            ).one()
            pinned = [*workflow_pins.values(), *([error_workflow] if error_workflow else [])]
            await self._record_references(
                conn, ctx, Referrer(kind="workflow", id=public_id, version=version), pinned
            )
            if resolved.agent_pins:
                if self._agents is None:
                    raise unavailable("M6 (agent references)")
                await self._agents.add_references_in(
                    conn,
                    ctx,
                    AgentReferrer(kind="workflow", id=public_id, version=version),
                    sorted(set(resolved.agent_pins.values()), key=lambda r: (r.id, r.version)),
                )
            published = (
                await conn.execute(
                    text(
                        f"UPDATE {SCHEMA}.workflows SET state = 'published', "
                        "current_version = :v, last_live_version = :v, "
                        "first_published_at = COALESCE(first_published_at, now()), "
                        f"updated_at = now(), {MARK_PENDING}, "
                        f"draft_revision = draft_revision + 1 WHERE id = :id RETURNING {_COLUMNS}"
                    ),
                    {"v": version, "id": current.id},
                )
            ).one()
            after = self._workflow(published, await self._lock_of(conn, published.id))
            # The approval last (P4S-27): its refusal rolls everything above back.
            if assistant:
                assert approved_action_id is not None and self._approvals is not None
                await self._consume(
                    ctx,
                    approved_action_id,
                    ConfirmedCall(
                        operation_id="publishWorkflow",
                        target_kind="workflow",
                        target_id=public_id,
                        revision=int(current.draft_revision),
                    ),
                    digest,
                )
        if overridden:
            # Who published past which failing tests, and why: the reason is the publisher's own
            # words, kept with the failing test ids and the version they let through.
            await self._record(
                ctx,
                "workflows.tests.overridden",
                public_id,
                None,
                {
                    "reason": override_reason,
                    "failing_tests": failing,
                    "checks": checks,
                    "version": version,
                },
            )
        await self._record(ctx, "workflows.version.published", public_id, before, after)
        # 12. after the commit: M11, with the version live at the call (``_switch_live``), then
        #     the event.
        try:
            await self._switch_live(ctx, public_id)
        except ApiError as exc:
            raise ApiError(
                exc.code,
                status=exc.status,
                details={**(exc.details or {}), "version": version, "triggers_inactive": True},
            ) from None
        async with scoped_transaction(self._engine, ctx) as conn:
            await self._emit(
                conn,
                ctx,
                EVENT_PUBLISHED,
                {"workflow_id": public_id, "version": version, "tests_overridden": overridden},
            )
        return WorkflowVersion(
            workflow_id=public_id,
            version=version,
            frozen=frozen,
            published_by=ctx.actor.id,
            published_at=created.published_at,
            tests_overridden=overridden,
            override_reason=override_reason if overridden else None,
        )

    @staticmethod
    async def _test_gate(
        conn: AsyncConnection,
        row_id: uuid.UUID,
        graph: WorkflowGraph,
        settings: WorkflowSettings,
        *,
        for_share: bool,
    ) -> ApiError | None:
        """Publish step 10b's refusal, or ``None`` when the draft's latest completed test passed
        (M08 point 3.2): ``last_test_failed`` naming that run, ``last_test_no_output`` naming a
        run that succeeded without running an output step (OpenAgenticFramework#649), or
        ``no_passing_test``."""
        found = await latest_completed_test(
            conn, row_id, tested_digest(graph, settings), for_share=for_share
        )
        if found is not None and found.outcome == "passed":
            return None
        details: dict[str, Any]
        if found is None:
            details = {"reason": "no_passing_test"}
        elif found.outcome == "no_output":
            details = {"reason": "last_test_no_output", "run_id": found.run_id}
        else:
            details = {"reason": "last_test_failed", "run_id": found.run_id}
        return ApiError(
            "workflow.test_not_passed",
            status=ERROR_CODES["workflow.test_not_passed"],
            details=details,
        )

    async def _consume(
        self, ctx: TenantContext, action_id: str, call: ConfirmedCall, digest: str
    ) -> None:
        """M9's ``consume_approved_action``. An action this run cannot find is one it may not
        use, so it answers ``pending_action.not_approved`` (section 3's codes)."""
        assert self._approvals is not None
        try:
            await self._approvals.consume_approved_action(ctx, action_id, call, digest)
        except ApiError as exc:
            if exc.code == "pending_action.not_found":
                raise ApiError("pending_action.not_approved", status=409) from None
            raise

    async def _check_approval(
        self,
        ctx: TenantContext,
        action_id: str,
        call: ConfirmedCall,
        digest: str,
        *,
        bound: bool = False,
    ) -> None:
        """Refuse, without using it, an approval ``consume_approved_action`` would refuse for
        ``call`` at ``digest`` (the assistant's ``startWorkflowTestRun``, oaf-api#594): read from
        M9 under the run's own credential, which sees only its own run's actions, and answered
        with the codes using it would answer. The approval is used only once M9 has started the
        run, so a refused start leaves it usable for the retry; M9's use stays the authority.

        ``bound`` requires the approval to carry ``call``'s ``request_digest``: M9 compares one only
        when the approval has it, so an approval with none would admit any request
        (OpenAgenticFramework#657)."""
        assert self._approvals is not None
        try:
            action = await self._approvals.get_pending_action(ctx, action_id)
        except ApiError as exc:
            # Not found, another run's (``auth.forbidden``) or a malformed id: one answer, as
            # using it answers, so the read tells a run nothing about another run's actions.
            # Anything else (M9 away, a timeout) is not a refusal and passes through.
            if exc.code in ("pending_action.not_found", "auth.forbidden") or exc.code.startswith(
                "request."
            ):
                raise ApiError("pending_action.not_approved", status=409) from None
            raise
        if (
            action.kind != "assistant_change"
            # Only an action the run itself created is one it may use (M9's consume).
            or action.created_by_kind != "run"
            or action.status != "approved"
            or action.answered_by_kind not in _APPROVED_BY
            or action.confirms is None
            or not _confirms(action.confirms, call)
            or (bound and action.confirms.request_digest != call.request_digest)
        ):
            raise ApiError("pending_action.not_approved", status=409)
        if action.used_at is not None:
            raise ApiError("pending_action.already_used", status=409)
        if action.content_hash != digest:
            raise ApiError("pending_action.changed_since_approval", status=409)

    async def _switch_triggers(
        self, ctx: TenantContext, workflow_id: str, version: int, enabled: bool
    ) -> None:
        """``M11.set_triggers_enabled_for``, after the commit and outside the lifecycle lock. With
        no M11 bound there is no workflow trigger to switch (``publish``'s docstring)."""
        if self._triggers is None:
            logger.info("M11 not bound: no workflow triggers to switch (oaf-triggers#5)")
            return
        await self._triggers.set_triggers_enabled_for(
            ctx, TriggerTarget(kind="workflow", id=workflow_id, version=version), enabled
        )

    async def _switch_live(
        self, ctx: TenantContext, workflow_id: str, *, stopped_version: int | None = None
    ) -> None:
        """Move the triggers to the version live **now** (OpenAgenticFramework#597), as M06's
        ``_follow_live``: under the workflow's move lock (``_LOCK_TRIGGER_MOVE``), held from the
        re-read until M11 answers, so two publishes that reach M11 in the other order still end
        on the newest version. A stop sends ``(stopped_version, False)``; a publish's move that
        finds the workflow stopped sends nothing. M11's refusal reaches the caller as before; the
        move stays owed (``pending_moves``) unless M11 refused this version's own triggers."""
        if self._triggers is None:
            logger.info("M11 not bound: no workflow triggers to switch (oaf-triggers#5)")
            return
        if self._before_follow is not None:
            await self._before_follow()
        refused: ApiError | None = None
        async with scoped_transaction(self._engine, ctx) as conn:
            await conn.execute(_LOCK_TRIGGER_MOVE, {"workflow": workflow_id})
            found = (
                await conn.execute(
                    text(f"SELECT state, current_version FROM {SCHEMA}.workflows WHERE id = :id"),
                    {"id": to_uuid(workflow_id, "wf")},
                )
            ).first()
            if found is not None and found.state == "published" and found.current_version:
                version = int(found.current_version)
                try:
                    await self._switch_triggers(ctx, workflow_id, version, True)
                except ApiError as exc:
                    if exc.code not in REFUSED_FOR_GOOD:
                        raise
                    refused = exc
                await self.pending_moves.settle(conn, workflow_id, version)
            elif stopped_version is not None:
                await self._switch_triggers(ctx, workflow_id, stopped_version, False)
        if refused is not None:
            raise refused

    async def _send_pending(self, ctx: TenantContext, workflow_id: str, version: int) -> None:
        """One pending move, sent again (``pending_moves``). An M11 not bound or not answering is
        ``platform.unavailable``: the move stays owed."""
        if self._triggers is None:
            raise unavailable("M11 (triggers)")
        try:
            await self._switch_triggers(ctx, workflow_id, version, True)
        except ApiError:
            raise
        except Exception as exc:
            logger.warning("M11 did not answer a pending move: %s", type(exc).__name__)
            raise ApiError("platform.unavailable", status=503) from None

    async def _record_repair(
        self, ctx: TenantContext, workflow_id: str, entry: dict[str, Any]
    ) -> None:
        await self._record(ctx, "workflows.triggers.reconciled", workflow_id, None, entry)

    async def _rollback_usable(self, ctx: TenantContext, workflow_id: str, version: int) -> bool:
        """``M05.check_usable`` over the connections ``version`` binds, with the workflow as
        target (``rollback_workflow``). A version that binds none asks M5 nothing; a version the
        workflow never had is left to the write transaction (whether it was there to be checked
        is returned, and ``_rollback_once`` refuses to make live one that was not), which answers
        ``workflow.version_not_found``. Asked of the version whatever the workflow's state, because
        the state is read again under the row lock and a version never changes: a check that
        depended on the state read here could be skipped by a publish committed in between. So a
        stopped workflow whose version names a connection the person may no longer use answers
        that refusal before ``workflow.not_published``."""
        row_id = _row_id(workflow_id)
        async with scoped_transaction(self._engine, ctx) as conn:
            found = (
                await conn.execute(
                    text(
                        "SELECT frozen -> 'bound_connections' AS bound "
                        f"FROM {SCHEMA}.workflow_versions WHERE workflow_id = :w AND version = :v"
                    ),
                    {"w": row_id, "v": version},
                )
            ).first()
        if found is None:
            return False
        bound = [c for c in (found.bound or []) if isinstance(c, str)]
        if not bound:
            return True
        if self._connections is None:
            raise unavailable("M5 (connection checks)")
        await self._connections.check_usable(_as_person(ctx), bound, _assignment_target(row_id))
        return True

    async def rollback_workflow(
        self, ctx: TenantContext, workflow_id: str, version: int
    ) -> Workflow:
        """``rollbackWorkflow`` (OpenAgenticFramework#597): make a retained version live again;
        the draft is untouched and the triggers follow after the commit (``_switch_live``).
        ``workflow.not_published`` unless a version is live, ``workflow.version_not_found`` for
        one it never had. Naming the live version changes and records nothing, and re-sends the
        move (reconnecting the entry points). ``workflow.publish``, a person's only.

        **The version's connections are checked as publish checks them** (owner decision of
        2 Dec 2026 on OpenAgenticFramework#671; M08 amendment of 2026-11-29 item 2): the person
        must hold ``connection.use`` on every connection the version binds, and each restricted
        one must be assigned to this workflow (``M05.check_usable`` with the workflow as target).
        Before anything changes, holding nothing, as publish asks M5; a version is immutable. This
        refuses a roll back that worked before for a person who has since lost
        ``connection.use`` on one of them."""
        self._admit("rollback_workflow", ctx)
        await self._authorized(ctx, PUBLISH, workflow_id)
        for _ in range(MAX_ATTEMPTS):
            checked = await self._rollback_usable(ctx, workflow_id, version)
            if self._before_rollback_lock is not None:
                await self._before_rollback_lock()
            try:
                return await self._rollback_once(ctx, workflow_id, version, checked)
            except _VersionAppeared:
                continue
        # A version is never deleted, so the second attempt finds it and checks it.
        logger.error("workflow roll back: the version kept appearing after its check; 503")
        raise ApiError("platform.unavailable", status=503)

    async def _rollback_once(
        self, ctx: TenantContext, workflow_id: str, version: int, checked: bool
    ) -> Workflow:
        """One attempt of the roll back under the lifecycle lock. ``checked`` says whether the
        version existed when ``_rollback_usable`` checked its connections: the check is made
        holding nothing (a pooled connection held while M5 takes another is how a pool
        deadlocks), and this attempt is refused (``_VersionAppeared``, and tried again) when the
        version it is about to make live was not there to be checked. A version never changes,
        so one that was checked stays checked."""
        async with scoped_transaction(self._engine, ctx) as conn:
            await hold_lifecycle(conn, workflow_id)
            row = await self._load(conn, workflow_id, for_update=True)
            if row.state != "published" or row.current_version is None:
                raise ApiError(
                    "workflow.not_published", status=ERROR_CODES["workflow.not_published"]
                )
            found = (
                await conn.execute(
                    text(
                        f"SELECT 1 FROM {SCHEMA}.workflow_versions "
                        "WHERE workflow_id = :w AND version = :v"
                    ),
                    {"w": row.id, "v": version},
                )
            ).first()
            if found is None:
                raise ApiError(
                    "workflow.version_not_found",
                    status=ERROR_CODES["workflow.version_not_found"],
                )
            if not checked:
                # The version did not exist when its connections were checked and does now
                # (a publish committed in between): check it before it can go live.
                raise _VersionAppeared
            before = await _with_unpublished(
                conn, row, self._workflow(row, await self._lock_of(conn, row.id))
            )
            after: Workflow | None = None
            if version != row.current_version:
                moved = (
                    await conn.execute(
                        text(
                            f"UPDATE {SCHEMA}.workflows SET current_version = :v, "
                            f"last_live_version = :v, updated_at = now(), {MARK_PENDING}, "
                            "draft_revision = draft_revision + 1 "
                            f"WHERE id = :id RETURNING {_COLUMNS}"
                        ),
                        {"v": version, "id": row.id},
                    )
                ).one()
                after = await _with_unpublished(
                    conn, moved, self._workflow(moved, await self._lock_of(conn, moved.id))
                )
                await self._emit(
                    conn,
                    ctx,
                    EVENT_ROLLED_BACK,
                    {
                        "workflow_id": after.id,
                        "version": version,
                        "from_version": int(row.current_version),
                    },
                )
        if after is not None:
            await self._record(ctx, "workflows.workflow.rolled_back", after.id, before, after)
        await self._switch_live(ctx, before.id)
        return before if after is None else after

    async def classify_change(
        self, ctx: TenantContext, workflow_id: str, operation_id: str, body: dict[str, Any]
    ) -> ChangeClass:
        """M08 section 2 ``classify_change`` (OpenAgenticFramework#597): as M06's, for a proposed
        ``updateWorkflowDraft``. Read as the assistant's ``workflows.get`` reads the workflow
        (``getWorkflow``, bound to its conversation's workflows); ``workflow.not_found`` when it
        cannot. Writes nothing."""
        self._admit("classify_change", ctx)
        with (
            serving_operation("getWorkflow"),
            serving_bound_targets("run_workflows", await self.workflows_of_run(ctx)),
        ):
            await self._visible(ctx, workflow_id)
        async with scoped_transaction(self._engine, ctx) as conn:
            row = await self._load(conn, workflow_id)
        current = _draft_json(self._workflow(row, None))
        elements = classify_call(operation_id, current, body, "workflow_id")
        ever = row.first_published_at is not None
        return ChangeClass(
            elements=elements,
            card=ever and any(e.risky for e in elements),
            ever_published=ever,
            revision=int(row.draft_revision),
        )

    async def stop_workflow(
        self, ctx: TenantContext, workflow_id: str, *, cancel_running: bool = False
    ) -> Workflow:
        """``stopWorkflow``: the workflow is a draft again, its versions kept (still runnable
        where others pin them, and in-flight runs stay on theirs).

        The state change and its event commit first, under the lifecycle lock, so from that
        commit ``current_published`` refuses the workflow and no trigger can start it. Then M11
        turns its triggers off and, with ``cancel_running``, M9 cancels its runs -- both after
        the commit, because M11 takes the same lifecycle lock. M9 is asked even when M11 refused;
        the first refusal is answered with ``stopped: true`` and the ``cancelled`` count.
        ``cancel_running`` with no M9 bound is refused before anything changes
        (``platform.unavailable``): a stop that said it cancelled runs it never reached would be
        the worse answer."""
        self._admit("stop_workflow", ctx)
        await self._authorized(ctx, PUBLISH, workflow_id)
        if cancel_running and self._runs is None:
            raise unavailable("M9 (cancel_runs_of)")
        async with scoped_transaction(self._engine, ctx) as conn:
            await hold_lifecycle(conn, workflow_id)
            row = await self._load(conn, workflow_id, for_update=True)
            if row.state != "published" or row.current_version is None:
                raise ApiError(
                    "workflow.not_published", status=ERROR_CODES["workflow.not_published"]
                )
            version = int(row.current_version)
            before = self._workflow(row, await self._lock_of(conn, row.id))
            stopped = (
                await conn.execute(
                    text(
                        f"UPDATE {SCHEMA}.workflows SET state = 'draft', current_version = NULL, "
                        "updated_at = now(), draft_revision = draft_revision + 1 "
                        f"WHERE id = :id RETURNING {_COLUMNS}"
                    ),
                    {"id": row.id},
                )
            ).one()
            after = self._workflow(stopped, await self._lock_of(conn, stopped.id))
            await self._emit(
                conn,
                ctx,
                EVENT_STOPPED,
                {"workflow_id": after.id, "version": version, "cancel_running": cancel_running},
            )
        await self._record(ctx, "workflows.workflow.stopped", after.id, before, after)
        # Both calls are made whatever the other answered: a refusal from M11 must not leave the
        # runs it was asked to cancel running. The first refusal is the answer, with
        # ``stopped: true`` and, when the cancel ran, how many runs it cancelled.
        refused: ApiError | None = None
        try:
            await self._switch_live(ctx, after.id, stopped_version=version)
        except ApiError as exc:
            refused = exc
        cancelled: int | None = None
        if cancel_running:
            assert self._runs is not None
            try:
                cancelled = await self._runs.cancel_runs_of(ctx, "workflow", after.id)
            except ApiError as exc:
                refused = refused or exc
        if refused is not None:
            details: dict[str, Any] = {**(refused.details or {}), "stopped": True}
            if cancelled is not None:
                details["cancelled"] = cancelled
            raise ApiError(refused.code, status=refused.status, details=details) from None
        return after

    async def set_workflow_triggers(
        self,
        ctx: TenantContext,
        workflow_id: str,
        *,
        enabled: bool,
        version: int,
        approved_action_id: str | None = None,
    ) -> WorkflowTriggersState:
        """``startWorkflowTriggers`` (``enabled``) and ``stopWorkflowTriggers``
        (OpenAgenticFramework#657): every trigger of the live version on or off; the workflow stays
        published. ``version`` is the version the caller means and must be the live one.

        The assistant names a person's approval of exactly this operation, at this published
        version (its ``request_digest``, required) and draft, used once **before** M11 is called.
        M11 re-reads the live version under the lifecycle lock before it writes, so a publish that
        lands in between is refused there and answered from a fresh read here; nothing changed."""
        self._admit("set_workflow_triggers", ctx)
        operation = START_TRIGGERS_OPERATION if enabled else STOP_TRIGGERS_OPERATION
        assistant = ctx.credential == "run"
        if assistant:
            # As ``publish_workflow``: the run's own ``workflow.read`` cannot word the refusal.
            await self._authorizer.authorize(ctx, PUBLISH, _target(workflow_id))
        else:
            await self._authorized(ctx, PUBLISH, workflow_id)
        async with scoped_transaction(self._engine, ctx) as conn:
            row = await self._load(conn, workflow_id)
        _require_live(row, version)
        if self._triggers is None:
            raise unavailable("M11 (triggers)")
        public_id = from_uuid(row.id, "wf")
        if assistant:
            if approved_action_id is None:
                raise ApiError(
                    "workflow.confirmation_required",
                    status=ERROR_CODES["workflow.confirmation_required"],
                )
            if self._approvals is None:
                raise unavailable("M9 (approved actions)")
            # Refused early, unused; decided again on the row read under the lock.
            call, digest = _confirmed_triggers(row, operation, version)
            await self._check_approval(ctx, approved_action_id, call, digest, bound=True)
        on = await self._move_triggers(
            ctx,
            public_id,
            version,
            enabled,
            operation,
            approved_action_id if assistant else None,
        )
        action = "workflows.triggers.started" if enabled else "workflows.triggers.stopped"
        await self._record(ctx, action, public_id, None, {"version": version, "on": on})
        return WorkflowTriggersState(workflow_id=public_id, version=version, enabled=enabled, on=on)

    async def _move_triggers(
        self,
        ctx: TenantContext,
        workflow_id: str,
        version: int,
        enabled: bool,
        operation: str,
        approved_action_id: str | None,
    ) -> int:
        """Use the approval and call M11, under the workflow's move lock (``_switch_live``): a
        publish's follow being served finishes first, so it cannot turn back on what this stops.

        Waits ``TRIGGER_MOVE_WAIT_S`` for the lock without holding a connection, then refuses
        (``platform.unavailable``) with the approval unused."""
        assert self._triggers is not None
        deadline = asyncio.get_running_loop().time() + TRIGGER_MOVE_WAIT_S
        target = TriggerTarget(kind="workflow", id=workflow_id, version=version)
        while True:
            async with scoped_transaction(self._engine, ctx) as conn:
                held = (
                    await conn.execute(_TRY_TRIGGER_MOVE, {"workflow": workflow_id})
                ).scalar_one()
                if held:
                    # The draft as it is now, not as it was before the wait: an approval of a
                    # draft that moved meanwhile is refused by the use itself.
                    row = await self._load(conn, workflow_id)
                    _require_live(row, version)
                    if approved_action_id is not None:
                        call, digest = _confirmed_triggers(row, operation, version)
                        await self._check_approval(
                            ctx, approved_action_id, call, digest, bound=True
                        )
                        await self._consume(ctx, approved_action_id, call, digest)
                    try:
                        on = await self._triggers.set_triggers_enabled_for(
                            ctx, target, enabled, operation_id=operation
                        )
                    except ApiError as exc:
                        refused = exc
                        break
                    # The person's own start or stop of this version's triggers is the later
                    # decision: a publish's move left behind must not undo it.
                    await self.pending_moves.settle(conn, workflow_id, version)
                    return on
            if asyncio.get_running_loop().time() >= deadline:
                raise unavailable("the workflow's triggers are being moved")
            await asyncio.sleep(TRIGGER_MOVE_POLL_S)
        if refused.code == "trigger.target_not_published":
            async with scoped_transaction(self._engine, ctx) as conn:
                now = await self._load(conn, workflow_id)
            _require_live(now, version)
            # Still the live version: M11 could not read it. Nothing changed.
            raise unavailable("M11 (the live version)") from None
        details = {**(refused.details or {}), "version": version}
        raise ApiError(refused.code, status=refused.status, details=details) from None

    async def newer_versions_of(
        self, ctx: TenantContext, workflow_id: str
    ) -> WorkflowNewerVersions:
        """``getWorkflowNewerVersions``: against the published version's pins, or the draft's
        when not published -- a draft pins its agents and workflows only at publish, so it is
        offered newer tools and node kinds alone. Offered, never applied."""
        self._admit("newer_versions_of", ctx)
        await self._visible(ctx, workflow_id)
        async with scoped_transaction(self._engine, ctx) as conn:
            row = await self._load(conn, workflow_id)
            frozen = (
                None
                if row.current_version is None
                else await self._frozen(conn, row.id, int(row.current_version))
            )
        agents: list[NewerAgent] = []
        workflows: list[NewerWorkflow] = []
        tool_pins: list[PinnedTool] = []
        nodes = _graph(row).nodes
        if frozen is not None:
            nodes = frozen.nodes
            if frozen.agent_pins and self._agents is not None:
                agents = await self._agents.newer_versions(ctx, list(frozen.agent_pins.values()))
            refs = [*frozen.workflow_pins.values()]
            if frozen.error_workflow is not None:
                refs.append(frozen.error_workflow)
            workflows = await self.newer_versions(ctx, refs) if refs else []
            tool_pins = list(frozen.tool_pins.values())
        elif self._tools is not None:
            for ref in _tool_refs_or_none(_graph(row)):
                try:
                    tool_pins.extend(await self._tools.pin_tools(ctx, [ref]))
                except ApiError:
                    continue
        tools: list[NewerTool] = []
        if tool_pins and self._tools is not None:
            tools = await self._tools.newer_versions(ctx, tool_pins)
        kinds: dict[str, NewerNodeKind] = {}
        for node in nodes:
            newest = self._catalogue.newest(node.kind.slug)
            if newest is not None and newest.version > node.kind.version:
                kinds.setdefault(
                    node.kind.slug,
                    NewerNodeKind(
                        slug=node.kind.slug,
                        pinned_version=node.kind.version,
                        newest_version=newest.version,
                    ),
                )
        return WorkflowNewerVersions(
            agents=agents,
            workflows=workflows,
            tools=tools,
            node_kinds=[kinds[k] for k in sorted(kinds)],
        )

    # --- section 2 (oaf-api#58) -------------------------------------------------------------

    async def _readable(self, ctx: TenantContext, workflow_id: str, missing: str) -> None:
        """``workflow.read`` on this workflow (M1 decides a run's ``pinned_child`` scope and a
        job's ``job_ok``); a refusal is ``missing``, so it tells a stranger nothing."""
        try:
            await self._authorizer.authorize(ctx, READ, _target(workflow_id))
        except ApiError as exc:
            if exc.code in ("auth.forbidden", "workflow.not_found"):
                raise ApiError(missing, status=ERROR_CODES[missing]) from None
            raise

    async def _firing_pins(
        self, ctx: TenantContext, workflow_id: str, version: int | None = None
    ) -> bool:
        """True when the ``job`` credential in scope is a live trigger firing of this tenant whose
        trigger pins this workflow (and this version, when one is given) now (oaf-kernel#218).
        The trigger is the credential's binding, read through M11's definer, never the caller's
        word; any other job, and every other credential, is False."""
        if ctx.credential != "job":
            return False
        async with scoped_transaction(self._engine, ctx) as conn:
            pin = await bound_trigger_pin(conn)
        return pins(pin, "workflow", workflow_id, version)

    async def _alert_workflow(self, ctx: TenantContext) -> str | None:
        """The workflow (``wf_`` id) an alert rule's bound ``job`` in scope may start (M08
        *Amendments (2026-11-20, glue#372)*, P4S-40), read from M01's binding and never from the
        request; ``None`` for any other credential, a plain or other bound job, or a dead one."""
        if ctx.credential != "job":
            return None
        async with scoped_transaction(self._engine, ctx) as conn:
            bound = (await conn.execute(_ALERT_BINDING)).scalar()
        try:
            return None if bound is None else from_uuid(uuid.UUID(str(bound)), "wf")
        except ValueError:
            return None

    async def _runs_this_version(self, ctx: TenantContext, ref: WorkflowVersionRef) -> bool:
        """True when ``ctx`` is a ``run`` credential whose recorded scope runs exactly this
        workflow version (``version_ref``). M9's worker reads the graph it interprets with the
        run's own credential, the way an agent run reads its own agent; ``pinned_child`` covers
        only the versions the graph pins (``child_refs``), never the run's own."""
        if ctx.credential != "run":
            return False
        principal = await self._authorizer.thread_principal(ctx)
        return principal.run_version_ref == f"workflow:{ref.workflow_id}:{ref.version}"

    async def get_frozen(self, ctx: TenantContext, ref: WorkflowVersionRef) -> FrozenWorkflow:
        """A published version, every reference pinned; ``workflow.version_not_found``. Each
        call validates a new value from the stored row, so nothing returned aliases it.

        Under a ``job`` credential only the one version the firing's own trigger pins, decided
        before the row is read, so a version the firing may not read is ``auth.forbidden``
        whether or not it exists (oaf-kernel#218). A plain job is refused: ``job_ok`` on
        ``workflow.read`` is not a reason to read a frozen version.

        Under a ``run`` credential also the one version that run is running (its scope's
        ``version_ref``); every other version is ``pinned_child``'s, as before."""
        if ctx.credential == "job":
            self._admit("get_frozen", ctx)
            alert = await self._alert_workflow(ctx)
            if alert is not None:
                # An alert rule's job reads its one workflow at the version live now, and
                # nothing else; another workflow is refused before any row is read.
                if ref.workflow_id != alert:
                    raise ApiError("auth.forbidden", status=403)
                async with scoped_transaction(self._engine, ctx) as conn:
                    try:
                        row = await self._load(conn, ref.workflow_id)
                    except ApiError:
                        raise ApiError("auth.forbidden", status=403) from None
                    if row.state != "published" or row.current_version != ref.version:
                        raise ApiError("auth.forbidden", status=403)
                    return await self._frozen(conn, row.id, ref.version)
            if not await self._firing_pins(ctx, ref.workflow_id, ref.version):
                raise ApiError("auth.forbidden", status=403)
            return await self._frozen_for(ctx, ref, "get_frozen", checked=True)
        if ctx.credential == "run":
            self._admit("get_frozen", ctx)
            if await self._runs_this_version(ctx, ref):
                # The row is still read under the run's own tenant, so a scope naming another
                # tenant's workflow reads what an unknown version reads.
                return await self._frozen_for(ctx, ref, "get_frozen", checked=True)
        return await self._frozen_for(ctx, ref, "get_frozen")

    async def current_published(
        self, ctx: TenantContext, workflow_id: str, *, operation_id: str | None = None
    ) -> WorkflowVersionRef:
        """The live version for entry points; ``workflow.not_published`` when draft or stopped.

        A trigger firing's ``job`` reads it for the workflow its own trigger pins, so M9 can
        check the pin is still live (oaf-kernel#218); any other job goes through ``job_ok``.
        ``operation_id`` is a publish's follow (``_follow_read``, OpenAgenticFramework#562)."""
        self._admit("current_published", ctx)
        if operation_id is not None:
            await self._follow_read(ctx, workflow_id, operation_id, "workflow.not_found")
            async with scoped_transaction(self._engine, ctx) as conn:
                row = await self._load(conn, workflow_id)
            if row.state != "published" or row.current_version is None:
                raise ApiError(
                    "workflow.not_published", status=ERROR_CODES["workflow.not_published"]
                )
            return WorkflowVersionRef(
                workflow_id=from_uuid(row.id, "wf"), version=int(row.current_version)
            )
        alert = await self._alert_workflow(ctx)
        if alert is not None:
            # An alert rule's job: its own workflow only (glue#372), decided before the row.
            if workflow_id != alert:
                raise ApiError("auth.forbidden", status=403)
        elif not await self._firing_pins(ctx, workflow_id):
            await self._readable(ctx, workflow_id, "workflow.not_found")
        async with scoped_transaction(self._engine, ctx) as conn:
            row = await self._load(conn, workflow_id)
        if row.state != "published" or row.current_version is None:
            raise ApiError("workflow.not_published", status=ERROR_CODES["workflow.not_published"])
        return WorkflowVersionRef(
            workflow_id=from_uuid(row.id, "wf"), version=int(row.current_version)
        )

    async def trigger_nodes(
        self, ctx: TenantContext, ref: WorkflowVersionRef, *, operation_id: str | None = None
    ) -> list[TriggerNodeSpec]:
        """The version's trigger nodes M11 owns a trigger for (``publish.trigger_specs``).
        ``operation_id`` is a publish's follow, which reads the live version only."""
        if operation_id is None:
            return trigger_specs(await self._frozen_for(ctx, ref, "trigger_nodes"))
        self._admit("trigger_nodes", ctx)
        missing = "workflow.version_not_found"
        await self._follow_read(ctx, ref.workflow_id, operation_id, missing)
        async with scoped_transaction(self._engine, ctx) as conn:
            try:
                row = await self._load(conn, ref.workflow_id)
            except ApiError:
                raise ApiError(missing, status=ERROR_CODES[missing]) from None
            if (
                row.state != "published"
                or row.current_version is None
                or int(row.current_version) != ref.version
            ):
                # The claim checks itself: under the publish only the live version is read.
                raise ApiError(missing, status=ERROR_CODES[missing])
            return trigger_specs(await self._frozen(conn, row.id, ref.version))

    async def _follow_read(
        self, ctx: TenantContext, workflow_id: str, operation_id: str, missing: str
    ) -> None:
        """M08 *Amendments (2026-11-27, OpenAgenticFramework#562)*: a read inside a publish's
        ``M11.set_triggers_enabled_for``, which names the publish it serves because the operation
        set in this process does not cross into ``oaf-triggers``. Only ``FOLLOW_OPERATIONS`` are
        accepted (anything else ``auth.forbidden``): the publish, and the start or stop of a live
        version's triggers (OpenAgenticFramework#657). Each is decided as itself:
        ``workflow.publish`` on this workflow inside ``serving_operation`` of it, so the assistant's
        run is admitted only while that operation is in its recorded operations and its user may
        publish this workflow now. A ``job`` is refused: ``workflow.publish`` is not ``job_ok``,
        and the firing paths never send an operation. A refusal is ``missing``, as a read's is."""
        if operation_id not in FOLLOW_OPERATIONS:
            raise ApiError("auth.forbidden", status=403)
        if ctx.credential == "job":
            raise ApiError(missing, status=ERROR_CODES[missing])
        try:
            with serving_operation(operation_id):
                await self._authorizer.authorize(ctx, PUBLISH, _target(workflow_id))
        except ApiError as exc:
            if exc.code in ("auth.forbidden", "workflow.not_found"):
                raise ApiError(missing, status=ERROR_CODES[missing]) from None
            raise

    async def _frozen_for(
        self, ctx: TenantContext, ref: WorkflowVersionRef, operation: str, *, checked: bool = False
    ) -> FrozenWorkflow:
        """``checked`` is ``get_frozen``'s firing path, which has already decided the read."""
        self._admit(operation, ctx)
        if not checked:
            await self._readable(ctx, ref.workflow_id, "workflow.version_not_found")
        async with scoped_transaction(self._engine, ctx) as conn:
            try:
                row = await self._load(conn, ref.workflow_id)
            except ApiError:
                raise ApiError("workflow.version_not_found", status=404) from None
            return await self._frozen(conn, row.id, ref.version)

    async def approval_view(
        self,
        ctx: TenantContext,
        workflow_id: str,
        revision: int,
        *,
        confirmed_operation_id: str | None = None,
        request_digest: str | None = None,
    ) -> ApprovalView:
        """R26: refuses with ``pending_action.changed_since_approval`` unless ``revision`` is the
        current draft revision; the content hash of the whole draft and a node-, edge- and
        setting-level diff against the latest published version (all added when none).

        For a start or stop of the triggers (``confirmed_operation_id``,
        OpenAgenticFramework#657) the diff is the live version and the direction, and a card whose
        ``request_digest`` is not the live version's is refused the same way: no card is ever bound
        to nothing, or to a version that is not live."""
        self._admit("approval_view", ctx)
        await self._readable(ctx, workflow_id, "workflow.not_found")
        if (
            confirmed_operation_id is not None or request_digest is not None
        ) and confirmed_operation_id not in TRIGGERS_OPERATIONS:
            raise ApiError(
                "request.validation", status=422, details={"field": "confirmed_operation_id"}
            )
        async with scoped_transaction(self._engine, ctx) as conn:
            row = await self._load(conn, workflow_id)
            latest = (
                await conn.execute(
                    text(
                        f"SELECT frozen FROM {SCHEMA}.workflow_versions WHERE workflow_id = :w "
                        # The last published version (OpenAgenticFramework#597): the live one,
                        # or the one live when it stopped; else the highest.
                        "ORDER BY (version = :live) DESC, version DESC LIMIT 1"
                    ),
                    {"w": row.id, "live": row.last_live_version},
                )
            ).first()
            tested = await last_test(conn, row)
        if revision != row.draft_revision:
            raise ApiError("pending_action.changed_since_approval", status=409)
        graph, settings = _graph(row), _settings(row)
        if confirmed_operation_id is not None:
            live = int(row.current_version) if row.state == "published" else None
            if live is None or request_digest != triggers_request_digest(live):
                raise ApiError("pending_action.changed_since_approval", status=409)
            return ApprovalView(
                content_hash=content_hash(row.name, row.description, graph, settings),
                diff=triggers_card_diff(confirmed_operation_id, live),
            )
        before = None if latest is None else FrozenWorkflow.model_validate(latest.frozen)
        return ApprovalView(
            content_hash=content_hash(row.name, row.description, graph, settings),
            diff=diff(before, row.name, graph, settings),
            last_test=tested,
        )

    # --- section 2: test snapshots (oaf-api#60) ---------------------------------------------

    async def _resolve_for_test(
        self,
        ctx: TenantContext,
        graph: WorkflowGraph,
        settings: WorkflowSettings,
        *,
        target: AssignmentTarget,
    ) -> Resolved:
        """Steps 5 and 7 as a test snapshot takes them, holding no connection of M8's: **every pin
        that resolves now is pinned, and one that does not is left out** (the kernel fake's rule),
        because a test run of a draft is how a builder finds out what is not ready yet; the run
        fails at that node rather than the test refusing to start. No quick-agent or host check:
        those are publish's, and a snapshot is never published -- but the engine each quick node
        would run on **is** pinned (P4S-39), because a publish of this same draft revision reuses
        exactly that pin.

        **The connections are checked as publish checks them** (M08
        OpenAgenticFramework#672 item 1): a test run binds a real connection and so uses a real
        secret, so ``connection.use`` is decided before anything is frozen and its refusal is
        M5's own, never a pin left out. A draft that binds none makes no M5 connection call at
        all. ``left out`` stays a tool rule, and only for the two codes that mean the tool or its
        version is not there: every other refusal -- a credential kind M5 does not admit included
        -- is raised, because swallowing it hides a check that never ran.

        With no ``minimal`` descriptor at all the snapshot pins nothing, and a publish of the same
        revision then pins the newest, as it does when there is no snapshot. The contract's text
        does not reach that case either way; this matches the kernel fake, whose own review took
        the same decision, and a quick agent with no engine cannot have run."""
        resolved = Resolved()
        engines, resolved.release_generation = await self._generation_engines(ctx)
        for node in graph.nodes:
            if node.kind.slug == "agent.published" and self._agents is not None:
                try:
                    with serving_bound_targets("target_pins", _pin_targets(graph, settings)):
                        resolved.agent_pins[node.id] = await self._agents.current_published(
                            ctx, str(node.settings.get("agent_id", ""))
                        )
                except ApiError as exc:
                    if exc.code in ("platform.unavailable", "auth.unauthenticated"):
                        raise
            elif node.kind.slug == "logic.subworkflow":
                resolved.subworkflows[node.id] = str(node.settings.get("workflow_id", ""))
        resolved.error_workflow_id = settings.error_workflow_id
        if self._tools is not None:
            for node in graph.nodes:
                try:
                    refs = tool_refs(WorkflowGraph(nodes=[node], edges=[]))
                except ApiError:
                    continue
                for node_id, ref in refs.items():
                    try:
                        pin = (await self._tools.pin_tools(_as_person(ctx), [ref]))[0]
                        if not other_package(graph, node_id, pin):
                            resolved.tool_pins[node_id] = pin
                    except ApiError as exc:
                        if exc.code not in ("tool.not_found", "tool.version_not_found"):
                            raise
            await self._pin_tools_together(ctx, resolved)
        newest = quick_engine(engines)
        if newest is not None:
            for node in graph.nodes:
                if node.kind.slug == "agent.quick":
                    resolved.quick_agent_engines[node.id] = newest.version
        resolved.bound_connections = connection_ids(graph)
        if resolved.bound_connections:
            if self._connections is None:
                raise unavailable("M5 (connection checks)")
            outside = _as_person(ctx)
            await self._connections.check_usable(outside, list(resolved.bound_connections), target)
            if settings.runner_labels:
                await self._connections.check_bindable_on_runner(
                    outside, list(resolved.bound_connections), True
                )
        await self._refuse_unfit_connections(ctx, graph, resolved)
        return resolved

    async def _refuse_unfit_connections(
        self, ctx: TenantContext, graph: WorkflowGraph, resolved: Resolved
    ) -> None:
        """A tool node's connection (``TOOL_KINDS``) must fit its tool (M08
        OpenAgenticFramework#672 item 3), at publish and at the test freeze: M05's own
        ``connection_fits`` over the pinned tool's descriptor and the connection's kind, so a tool
        that needs a connection and a node that names none is refused too. Every misfit is
        answered at once, as ``workflow.graph_invalid``.

        Asked **after** ``check_usable``, so a connection the caller may not use is refused before
        its kind is read. M05 is asked as the person (``_as_person``) and its refusals are raised
        unchanged: a connection whose kind is not answered never counts as one that fits. The
        kind is ``usable_kinds``', which asks ``connection.use`` and answers the kind alone: using
        a connection does not need ``connection.read`` (6.1).

        Not a ``graph.validate`` rule, so a draft save never reports it. A node whose tool a test
        snapshot left out has no descriptor to compare; its run fails at that node. A version
        frozen earlier is not re-checked here (rollback included): M9 makes the same check before
        it hands out the step."""
        outside = _as_person(ctx)
        described: dict[tuple[str, int], ToolDescriptor] = {}
        named = {
            node.id: str(node.settings["connection_id"])
            for node in graph.nodes
            if node.id in resolved.tool_pins and isinstance(node.settings.get("connection_id"), str)
        }
        kinds: dict[str, str] = {}
        if named:
            if self._connections is None:
                raise unavailable("M5 (connection checks)")
            kinds = await self._connections.usable_kinds(outside, sorted(set(named.values())))
        problems: list[GraphProblem] = []
        for node in graph.nodes:
            pin = resolved.tool_pins.get(node.id)
            if pin is None:
                continue
            if self._tools is None:
                raise unavailable("M5 (tool pins)")
            tool = (pin.tool_id, pin.schema_version)
            if tool not in described:
                described[tool] = await self._tools.describe_tool(
                    outside, ToolRef(tool_id=pin.tool_id, schema_version=pin.schema_version)
                )
            kind = kinds[named[node.id]] if node.id in named else None
            if not connection_fits(described[tool], kind):
                problems.append(
                    GraphProblem(
                        code="workflow.graph_invalid",
                        reason="connection_does_not_fit",
                        node_id=node.id,
                        edge_index=None,
                        message_key="graph.connection_does_not_fit",
                        params={},
                    )
                )
        if problems:
            raise ApiError(
                "workflow.graph_invalid",
                status=ERROR_CODES["workflow.graph_invalid"],
                details={"problems": [p.model_dump(mode="json") for p in problems]},
            )

    async def _child_pin_or_none(
        self, ctx: TenantContext, conn: AsyncConnection, row: Any, child_id: str
    ) -> WorkflowVersionRef | None:
        """A child workflow's live version read under its row lock, or ``None`` when it is not
        published, is the workflow itself, or the caller may not read it."""
        try:
            await self._authorizer.authorize(ctx, READ, _target(child_id))
            return await self._pinned(conn, row, child_id)
        except ApiError as exc:
            if exc.code in ("platform.unavailable", "auth.unauthenticated"):
                raise
            return None

    async def freeze_draft_for_test(
        self,
        ctx: TenantContext,
        workflow_id: str,
        *,
        inside: Callable[[AsyncConnection, Any, str], Awaitable[None]] | None = None,
    ) -> str:
        """Freeze the current draft into an immutable test snapshot, pins resolved now; its
        ``wfs_`` id. What a test run executes and resumes on: a durable resume never sees a later
        draft, because the row is never rewritten (the trigger of ``0001``) and the run names it.

        The graph rules and every expression are checked as publish checks them (steps 3 and 4):
        a draft publish would refuse is never frozen. Pins are resolved holding no connection
        (``_resolve_for_test``), then the draft is re-read ``FOR SHARE`` with its children's rows
        in id order; if a write moved the revision in between, the round is taken again from the
        new draft (up to ``MAX_ATTEMPTS``, then ``workflow.stale_draft``), so the snapshot is
        always of one revision.

        ``inside`` runs in the transaction that writes the snapshot, after it, with the
        workflow's row held ``FOR SHARE`` at the snapshot's revision: ``runWorkflowTests`` reads
        the tests there and writes their pending result rows, so the cases graded are the
        snapshot's revision's (a test write takes the same row ``FOR UPDATE`` and waits), and the
        rows commit with the snapshot, before any run starts. If it raises, nothing is frozen.
        No lock or ``If-Match``: a test reads the draft, it does not write it."""
        self._admit("freeze_draft_for_test", ctx)
        if ctx.credential == "run":
            await self._authorizer.authorize(ctx, EDIT, _target(workflow_id))
        else:
            await self._authorized(ctx, EDIT, workflow_id)
        for _ in range(MAX_ATTEMPTS):
            async with scoped_transaction(self._engine, ctx) as conn:
                row = await self._load(conn, workflow_id)
            graph, settings = _graph(row), _settings(row)
            self._refuse_invalid_graph(graph, settings)
            resolved = await self._resolve_for_test(
                ctx, graph, settings, target=_assignment_target(row.id)
            )
            async with scoped_transaction(self._engine, ctx) as conn:
                current = await self._share_rows(conn, workflow_id, resolved.child_ids())
                if current.draft_revision != row.draft_revision:
                    continue
                workflow_pins: dict[str, WorkflowVersionRef] = {}
                # Bound to what this draft pins (``target_pins``, oaf-api#525), as at publish.
                with serving_bound_targets("target_pins", _pin_targets(graph, settings)):
                    for node_id, child in resolved.subworkflows.items():
                        pin = await self._child_pin_or_none(ctx, conn, current, child)
                        if pin is not None:
                            workflow_pins[node_id] = pin
                    error_workflow = (
                        None
                        if resolved.error_workflow_id is None
                        else await self._child_pin_or_none(
                            ctx, conn, current, resolved.error_workflow_id
                        )
                    )
                snapshot_id = new_id(SNAPSHOT_PREFIX)
                frozen = FrozenWorkflow(
                    workflow_id=from_uuid(current.id, "wf"),
                    version=None,
                    test_snapshot_id=snapshot_id,
                    name=current.name,
                    nodes=graph.nodes,
                    edges=graph.edges,
                    settings=settings,
                    agent_pins=resolved.agent_pins,
                    workflow_pins=workflow_pins,
                    error_workflow=error_workflow,
                    tool_pins=resolved.tool_pins,
                    quick_agent_engines=resolved.quick_agent_engines,
                    bound_connections=resolved.bound_connections,
                    expression_language_version=self.language_version,
                    workflow_image_version=self._image_version,
                    content_hash=content_hash(current.name, current.description, graph, settings),
                    release_generation=resolved.release_generation,
                )
                await hold_generation(conn, frozen.release_generation)
                await conn.execute(
                    text(
                        f"INSERT INTO {SCHEMA}.workflow_test_snapshots (id, tenant_id, "
                        "workflow_id, draft_revision, frozen, created_by, release_generation) "
                        "VALUES (:id, :t, :w, :r, CAST(:f AS jsonb), :by, :g)"
                    ),
                    {
                        "g": frozen.release_generation,
                        "id": to_uuid(snapshot_id, SNAPSHOT_PREFIX),
                        "t": _ten(ctx),
                        "w": current.id,
                        "r": current.draft_revision,
                        "f": _json(frozen.model_dump(mode="json")),
                        "by": ctx.actor.id,
                    },
                )
                if inside is not None:
                    await inside(conn, current, snapshot_id)
            return snapshot_id
        raise ApiError("workflow.stale_draft", status=ERROR_CODES["workflow.stale_draft"])

    async def _share_rows(
        self, conn: AsyncConnection, workflow_id: str, children: Sequence[str]
    ) -> Any:
        """The workflow's row and its children's, all ``FOR SHARE``, in id order (``_lock_rows``'
        one order for every path holding more than one workflow row). Returns the workflow's."""
        own = _row_id(workflow_id)
        targets: set[uuid.UUID] = {own}
        for child in children:
            try:
                targets.add(to_uuid(child, "wf"))
            except ApiError:
                continue
        row: Any = None
        for target in sorted(targets):
            if target == own:
                row = await self._load(conn, workflow_id, for_share=True)
            else:
                await conn.execute(
                    text(f"SELECT 1 FROM {SCHEMA}.workflows WHERE id = :id FOR SHARE"),
                    {"id": target},
                )
        return row

    async def get_test_snapshot(self, ctx: TenantContext, snapshot_id: str) -> FrozenWorkflow:
        """The frozen draft a test run executes, the same on every claim and resume of that run.

        A person's credential needs ``workflow.read`` on the snapshot's workflow; a ``run``
        credential reaches only the snapshot its own recorded scope names
        (``workflow:<wf_…>:<wfs_…>``, the ``version_ref`` M9 records for a test run), and the meta
        assistant's run reaches one only as ``startWorkflowTestRun`` does: ``workflow.edit`` on its
        workflow for its user (oaf-api#594). Every other
        answer -- an unknown or malformed id, another tenant's, one the caller may not read -- is
        ``workflow.snapshot_not_found``. Each call validates a new value from the stored row, so
        nothing returned aliases what is stored."""
        self._admit("get_test_snapshot", ctx)
        missing = ApiError(
            "workflow.snapshot_not_found", status=ERROR_CODES["workflow.snapshot_not_found"]
        )
        try:
            snapshot = to_uuid(snapshot_id, SNAPSHOT_PREFIX)
        except ApiError:
            raise missing from None
        async with scoped_transaction(self._engine, ctx) as conn:
            found = (
                await conn.execute(
                    text(
                        f"SELECT workflow_id, frozen, release_generation "
                        f"FROM {SCHEMA}.workflow_test_snapshots "
                        "WHERE id = :s"
                    ),
                    {"s": snapshot},
                )
            ).first()
        if found is None:
            raise missing
        workflow_id = from_uuid(found.workflow_id, "wf")
        if ctx.credential == "run" and ctx.actor.kind == "user":
            # The meta assistant's run, which M1 resolves to act as its user (R12): M9 reads the
            # snapshot under it once, to start the test run ``startWorkflowTestRun`` asked for
            # (M09 section 2, "a test run through M06/M08, started for the on-behalf-of user";
            # oaf-api#594). Admitted as that operation is: ``workflow.edit`` on this workflow,
            # decided by M1 for the user, so it reads no snapshot its user could not test.
            try:
                with serving_operation("startWorkflowTestRun"):
                    await self._authorizer.authorize(ctx, EDIT, _target(workflow_id))
            except ApiError as exc:
                if exc.code in ("auth.forbidden", "workflow.not_found"):
                    raise missing from None
                raise
        elif ctx.credential == "run":
            if self._scopes is None:
                logger.error("get_test_snapshot refused a run credential: no M1 run scopes bound")
                raise missing
            try:
                scope = await self._scopes.run_scope(ctx, ctx.actor.id)
            except ApiError:
                raise missing from None
            canonical = from_uuid(snapshot, SNAPSHOT_PREFIX)
            if scope.version_ref != f"workflow:{workflow_id}:{canonical}":
                raise missing
        else:
            try:
                await self._authorizer.authorize(ctx, READ, _target(workflow_id))
            except ApiError as exc:
                if exc.code in ("auth.forbidden", "workflow.not_found"):
                    raise missing from None
                raise
        return self._served(found)

    async def read_test_snapshot(
        self, ctx: TenantContext, workflow_id: str, snapshot_id: str
    ) -> FrozenWorkflow:
        """``getWorkflowTestSnapshot`` (OpenAgenticFramework#652): the frozen draft a test run
        executed, so the run page draws what the run actually ran. A person's read only
        (``workflow.read`` on the snapshot's workflow, decided by ``get_test_snapshot``), and the
        snapshot must belong to the workflow the path names. Every other answer -- an unknown or
        malformed id, another workflow's or another tenant's snapshot, one the caller may not
        read -- is ``workflow.snapshot_not_found``."""
        self._admit("read_test_snapshot", ctx)
        frozen = await self.get_test_snapshot(ctx, snapshot_id)
        if frozen.workflow_id != workflow_id:
            raise ApiError(
                "workflow.snapshot_not_found", status=ERROR_CODES["workflow.snapshot_not_found"]
            )
        return frozen

    async def _record_references(
        self,
        conn: AsyncConnection,
        ctx: TenantContext,
        referrer: Referrer,
        refs: Sequence[WorkflowVersionRef],
    ) -> None:
        """``version_references`` rows for the versions ``referrer`` pins, in ``conn``'s
        transaction; idempotent per pin. Each version must exist (its key holds it)."""
        for ref in sorted(set(refs), key=lambda r: (r.workflow_id, r.version)):
            try:
                target = to_uuid(ref.workflow_id, "wf")
            except ApiError:
                raise ApiError("workflow.version_not_found", status=404) from None
            held = (
                await conn.execute(
                    text(
                        f"SELECT 1 FROM {SCHEMA}.workflows w JOIN {SCHEMA}.workflow_versions v "
                        "ON v.tenant_id = w.tenant_id AND v.workflow_id = w.id "
                        "WHERE w.id = :w AND v.version = :v AND w.state <> 'deleted' "
                        "FOR SHARE OF w"
                    ),
                    {"w": target, "v": ref.version},
                )
            ).first()
            if held is None:
                raise ApiError("workflow.version_not_found", status=404)
            await conn.execute(
                text(
                    f"INSERT INTO {SCHEMA}.version_references (tenant_id, referrer_kind, "
                    "referrer_id, referrer_version, workflow_id, version) "
                    "VALUES (:t, :k, :rid, :rv, :w, :v) ON CONFLICT DO NOTHING"
                ),
                {
                    "t": _ten(ctx),
                    "k": referrer.kind,
                    "rid": referrer.id,
                    "rv": referrer.version,
                    "w": target,
                    "v": ref.version,
                },
            )

    async def add_references(
        self, ctx: TenantContext, referrer: Referrer, refs: list[WorkflowVersionRef]
    ) -> None:
        """Record that a published version pins these workflow versions (M14 in phase 5; this
        module's publish records its own in its write transaction). Each must exist and be
        readable by the caller; idempotent per pin."""
        self._admit("add_references", ctx)
        for ref in refs:
            await self._readable(ctx, ref.workflow_id, "workflow.version_not_found")
        async with scoped_transaction(self._engine, ctx) as conn:
            await self._record_references(conn, ctx, referrer, refs)

    async def release_references(self, ctx: TenantContext, referrer: Referrer) -> None:
        """Drop a referrer's pins once it can no longer run; idempotent."""
        self._admit("release_references", ctx)
        async with scoped_transaction(self._engine, ctx) as conn:
            await conn.execute(
                text(
                    f"DELETE FROM {SCHEMA}.version_references WHERE referrer_kind = :k "
                    "AND referrer_id = :rid AND referrer_version IS NOT DISTINCT FROM :rv"
                ),
                {"k": referrer.kind, "rid": referrer.id, "rv": referrer.version},
            )

    async def newer_versions(
        self, ctx: TenantContext, refs: list[WorkflowVersionRef]
    ) -> list[NewerWorkflow]:
        """ "A newer version of workflow X exists", for each pinned ref; never applied. An unknown
        ref, one the caller cannot read, or a workflow not published is left out."""
        self._admit("newer_versions", ctx)
        offers: list[NewerWorkflow] = []
        for ref in refs:
            try:
                live = await self.current_published(ctx, ref.workflow_id)
            except ApiError:
                continue
            if live.version > ref.version:
                offers.append(
                    NewerWorkflow(
                        workflow_id=ref.workflow_id,
                        pinned_version=ref.version,
                        newest_version=live.version,
                    )
                )
        return offers

    # --- the owner export (oaf-api#61) ------------------------------------------------------

    def export_for_tenant(self, ctx: TenantContext) -> AsyncIterator[WorkflowDefinitionDoc]:
        """M2's owner export (6.2): every workflow of the tenant that is not deleted, its draft
        and its versions; connection ids only, never a secret (``export.py``). The kind is refused
        at once; the owner role is M1's, checked before the first read."""
        self._admit("export_for_tenant", ctx)
        return self._export(ctx)

    async def _export(self, ctx: TenantContext) -> AsyncIterator[WorkflowDefinitionDoc]:
        await self._authorizer.authorize(ctx, EXPORT_ACTION)
        async for doc in export_workflows(self._engine, ctx):
            yield doc


def _pin_targets(graph: WorkflowGraph, settings: WorkflowSettings) -> frozenset[str]:
    """``target_pins`` for a publish or a test snapshot of this draft (oaf-api#525): the agents
    its ``agent.published`` nodes name, its sub-workflows and its error workflow. What the draft
    does not name is another target, and M1 refuses the assistant's run a read on it."""
    pins = {
        str(node.settings.get(key, ""))
        for node in graph.nodes
        for slug, key in (("agent.published", "agent_id"), ("logic.subworkflow", "workflow_id"))
        if node.kind.slug == slug
    }
    if settings.error_workflow_id is not None:
        pins.add(settings.error_workflow_id)
    return frozenset(pins - {""})


async def failing_tests(conn: AsyncConnection, row_id: uuid.UUID, revision: int) -> list[str]:
    """The workflow's tests with no passing outcome at ``revision`` (oaf-api#60, as M6's): the
    latest completed outcome recorded against that draft revision failed, or none was recorded
    (never run there, or still pending). Empty when every test passed there, or there is none."""
    rows = (
        await conn.execute(
            text(
                f"SELECT t.id, (SELECT r.passed FROM {SCHEMA}.workflow_test_results r "
                "WHERE r.test_id = t.id AND r.draft_revision = :rev AND r.passed IS NOT NULL "
                # An outcome on a migration's candidate is about that candidate, never the draft
                # (OpenAgenticFramework#35).
                f"AND NOT EXISTS (SELECT 1 FROM {SCHEMA}.workflow_test_snapshots s "
                "WHERE s.id = r.test_snapshot_id AND s.migration_source_version IS NOT NULL) "
                "ORDER BY r.completed_at DESC, r.id DESC LIMIT 1) AS passed "
                f"FROM {SCHEMA}.workflow_tests t WHERE t.workflow_id = :w "
                "ORDER BY t.created_at, t.id"
            ),
            {"w": row_id, "rev": revision},
        )
    ).all()
    return [from_uuid(r.id, TEST_PREFIX) for r in rows if r.passed is not True]


def _as_person(ctx: TenantContext) -> TenantContext:
    """The context M5's pins and connection checks see: the caller's own, or for the meta
    assistant's ``run (on-behalf-of)`` its user's, as a session -- the run's actor is already
    that user (M01 R12, R20) and the credential hash stays the run's, so M1 still decides by the
    run: what M05 asks M1 instead is ``run_user_may`` of that user (``USER_CHECKS``). M05 section
    2 admits a person's credentials only on ``pin_tools``, ``check_usable`` and
    ``check_bindable_on_runner``, and what they decide is what that person may use (M08
    OpenAgenticFramework#672 item 1, as M6 asks them).

    Only for those three calls, the two reads of the fit check beside them (``describe_tool``
    and ``usable_kinds``, ``_refuse_unfit_connections``) and step 6's two M4 reads of a quick
    agent's model (``check_quick_agent``; M4's ``get_provider`` admits no ``run``, and M6 asks M4
    as the person for an agent's model at publish too, OpenAgenticFramework#769). Reads of M6 and
    M8 itself stay on the run's own context, where its bindings (``target_pins``,
    ``run_workflows``) are what admit it.

    **What this function checks itself**: that the credential is a ``run`` *and* its actor is a
    user, the same pairing ``get_test_snapshot`` uses to recognise the on-behalf-of run (see the
    ``ctx.actor.kind == "user"`` branch there). A run whose actor is not a user is returned
    unchanged, so it reaches M5 on its own credential and M5 decides it.

    **What still rests on M1**: that a ``run`` whose actor *is* a user is the meta assistant's
    ``run (on-behalf-of)`` and that the actor is the user it acts for. ``authorize`` admits a run
    only on behalf of a user and only for an operation in the ``KINDS`` table (see that table's
    note), so no other run reaches here today. The pairing above is what fails locally if that
    ever widens to a run acting as something else; it cannot catch a widening that still acts as
    a user.
    """
    if ctx.credential != "run" or ctx.actor.kind != "user":
        return ctx
    return ctx.model_copy(update={"credential": "session"})


def _not_published(**details: str) -> ApiError:
    return ApiError(
        "workflow.reference_not_published",
        status=ERROR_CODES["workflow.reference_not_published"],
        details=details,
    )


def _tool_refs_or_none(graph: WorkflowGraph) -> list[Any]:
    """The draft's tool refs that parse; ``getWorkflowNewerVersions`` offers only what it can."""
    out: list[Any] = []
    for node in graph.nodes:
        try:
            out.extend(tool_refs(WorkflowGraph(nodes=[node], edges=[])).values())
        except ApiError:
            continue
    return out


def _version_cursor(params: PageParams, ctx: TenantContext) -> int | None:
    if params.cursor is None:
        return None
    value = decode_cursor(params.cursor, ctx).get("v")
    if not isinstance(value, int) or isinstance(value, bool) or value < 1:
        raise ApiError("request.bad_cursor", status=400)
    return value


def _keyset(params: PageParams, ctx: TenantContext) -> tuple[str, str] | None:
    """The ``(created_at, id)`` a workflow cursor carries, every field checked: a cursor's
    contents are the client's (M6's ``_keyset``)."""
    if params.cursor is None:
        return None
    position = decode_cursor(params.cursor, ctx)
    at, identifier = position.get("at"), position.get("id")
    if not isinstance(at, str) or not isinstance(identifier, str):
        raise ApiError("request.bad_cursor", status=400)
    try:
        datetime.fromisoformat(at)
        uuid.UUID(identifier)
    except ValueError:
        raise ApiError("request.bad_cursor", status=400) from None
    return at, identifier


#: Who may have answered an ``assistant_change`` for it to be used (M09 R25): a person, a
#: permitted API caller, or the workspace's *act without asking* setting at creation
#: (OpenAgenticFramework#572), never its deadline. M9's own rule (``CONSUMABLE_BY``), read here
#: only to refuse early, so it must admit every answer M9's use admits.
_APPROVED_BY: frozenset[str] = frozenset({"session", "api_key", "approval_link", "setting"})


def _confirmed_triggers(row: Any, operation: str, version: int) -> tuple[ConfirmedCall, str]:
    """The call a start or stop of ``version``'s triggers makes of this row's draft, and the
    draft's content hash: what the assistant's approval must confirm (OpenAgenticFramework#657)."""
    call = ConfirmedCall(
        operation_id=operation,
        target_kind="workflow",
        target_id=from_uuid(row.id, "wf"),
        revision=int(row.draft_revision),
        request_digest=triggers_request_digest(version),
    )
    return call, content_hash(row.name, row.description, _graph(row), _settings(row))


def _require_live(row: Any, version: int) -> None:
    """``version`` is the workflow's live one, or section 3's refusal (OpenAgenticFramework#657)."""
    if row.state != "published" or row.current_version is None:
        raise ApiError("workflow.not_published", status=ERROR_CODES["workflow.not_published"])
    if int(row.current_version) != version:
        raise ApiError(
            "workflow.live_version_changed",
            status=ERROR_CODES["workflow.live_version_changed"],
            details={"version": int(row.current_version)},
        )


def _confirms(approved: ConfirmedCall, call: ConfirmedCall) -> bool:
    """M9's comparison of an approved call with the one being made (oaf-kernel#204): the request
    digest only when the approval carries one, the operation, target and revision always."""
    if approved.request_digest is not None and call.request_digest != approved.request_digest:
        return False
    unbound = {"request_digest": None}
    return approved.model_copy(update=unbound) == call.model_copy(update=unbound)


def _draft_json(workflow: Workflow) -> dict[str, Any]:
    """The draft as JSON, as ``getWorkflow`` serves it (and the assistant's tools read it): what
    M09's ``classify_call`` classifies a write against (OpenAgenticFramework#597)."""
    dumped = workflow.model_dump(mode="json")
    return {k: v for k, v in dumped.items() if k not in _NOT_DRAFT}


async def latest_completed_test(
    conn: AsyncConnection, workflow_row_id: uuid.UUID, digest: str, *, for_share: bool = False
) -> Any:
    """The newest finished (``passed``, ``failed`` or ``no_output``) test-run row of ``digest``
    (M08 point 3.2, OpenAgenticFramework#628 and #649), or ``None``. With ``for_share`` --
    publish's step 10b inside its write transaction -- **every** row of the digest, running ones
    included, is taken ``FOR SHARE`` first, so the event job finishing any of them waits for the
    publish to commit."""
    if for_share:
        await conn.execute(
            text(
                f"SELECT id FROM {SCHEMA}.workflow_test_runs WHERE workflow_id = :w "
                "AND tested_digest = :d ORDER BY id FOR SHARE"
            ),
            {"w": workflow_row_id, "d": digest},
        )
    return (
        await conn.execute(
            text(
                f"SELECT run_id, outcome, finished_at FROM {SCHEMA}.workflow_test_runs "
                "WHERE workflow_id = :w AND tested_digest = :d "
                "AND outcome IN ('passed', 'failed', 'no_output') "
                "ORDER BY finished_at DESC, id DESC LIMIT 1"
            ),
            {"w": workflow_row_id, "d": digest},
        )
    ).first()


async def last_test(conn: AsyncConnection, row: Any) -> LastTest | None:
    """``Workflow.last_test`` / ``ApprovalView.last_test``: computed as step 10b computes it. A
    ``no_output`` run did not pass and is reported ``failed`` (M08 #649 point 2.5)."""
    found = await latest_completed_test(conn, row.id, tested_digest(_graph(row), _settings(row)))
    if found is None:
        return None
    outcome: Literal["passed", "failed"] = "passed" if found.outcome == "passed" else "failed"
    return LastTest(run_id=found.run_id, outcome=outcome, finished_at=found.finished_at)


async def _with_unpublished(conn: AsyncConnection, row: Any, workflow: Workflow) -> Workflow:
    """``workflow`` with ``unpublished_changes`` (OpenAgenticFramework#597): the draft's content
    hash against the one the live version was published from. ``False`` while no version is
    live, and for a version published before the hash was kept. And with ``last_test``, the
    current draft's latest completed test (OpenAgenticFramework#628)."""
    workflow = workflow.model_copy(update={"last_test": await last_test(conn, row)})
    if row.state != "published" or row.current_version is None:
        return workflow
    live = (
        await conn.execute(
            text(
                f"SELECT content_hash FROM {SCHEMA}.workflow_versions "
                "WHERE workflow_id = :w AND version = :v"
            ),
            {"w": row.id, "v": row.current_version},
        )
    ).first()
    if live is None or live.content_hash is None:
        return workflow
    draft = content_hash(row.name, row.description, _graph(row), _settings(row))
    return workflow.model_copy(update={"unpublished_changes": draft != live.content_hash})
