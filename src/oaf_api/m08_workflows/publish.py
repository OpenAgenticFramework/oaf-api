# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""What M8's publish and stop need besides its own tables (contract M08 section 3, oaf-api#58).

``PostgresWorkflows.publish_workflow`` runs section 3's twelve steps in their order; this module
holds the pieces that are not about M8's rows: the other modules it asks (as ``Protocol``\\ s, so a
module that is not built yet is bound as a stand-in and one that is absent fails closed), the
lifecycle lock it shares with M11, and the pure functions over a draft -- the approval's content
hash and diff, the tool pins and connections a graph names, and its trigger nodes.

**The lifecycle lock** (``LOCK_LIFECYCLE``) is M6's ``oaf.agent_lifecycle`` lock (oaf-api#483)
for workflows: a transaction-scoped advisory lock on ``oaf.workflow_lifecycle:<tenant>:<wf_ id>``,
taken as the **first statement** of publish's write transaction, of stop and of delete, and held
to the commit. M11 takes the same key before it creates, enables or follows a workflow trigger
(oaf-triggers#5), so it never writes a trigger against a state a publish or stop is about to
replace. Advisory locks are per database, which is what makes it hold across the two services.
**M11 is only ever called after the commit**: calling it while holding the lock would wait on
M11, which waits on the lock.

**Fail closed, not silent.** A graph that needs a module this process has not bound (an agent
node with no M6, a tool node with no M5, a quick agent with no M4 or engine list, an assistant's
publish with no M9) is refused with ``platform.unavailable`` and logged; "I could not check" is
never read as "nothing to check". The one exception is M11, and it is not a check: until
oaf-triggers serves ``set_triggers_enabled_for`` (phase 4 Task 5f) there is no workflow trigger
for publish to turn on or stop to turn off, so an unbound M11 is skipped and logged.
"""

import hashlib
import json
import logging
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m05_tools import (
    AssignmentTarget,
    NewerTool,
    PinnedTool,
    ToolDescriptor,
    ToolRef,
)
from oaf_kernel.contracts.m06_agents import (
    AgentEngineSettings,
    AgentVersionRef,
    FrozenAgent,
    NewerAgent,
)
from oaf_kernel.contracts.m06_agents import Referrer as AgentReferrer
from oaf_kernel.contracts.m07_engines import EngineDescriptor, validate_settings
from oaf_kernel.contracts.m08_workflows import (
    DiffEntry,
    FrozenWorkflow,
    Node,
    QuickAgent,
    TriggerNodeSpec,
    WorkflowGraph,
    WorkflowSettings,
)
from oaf_kernel.contracts.m09_orchestrator import ConfirmedCall, LedgerEntry, PendingAction
from oaf_kernel.contracts.m11_triggers import (
    EmailSpec,
    ScheduleSpec,
    TriggerTarget,
    WatcherSpec,
    WebhookSpec,
)
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid, to_uuid
from oaf_kernel.providers.types import ModelInfo, ProviderProtocol
from oaf_kernel.workflows.node_kinds import FIXED_TOOLS
from pydantic import BaseModel, ValidationError
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

from oaf_api.m06_agents.types import WorkflowMemoryEntry
from oaf_api.m08_workflows.trio import needs_effect

__all__ = [
    "DEFAULT_WORKFLOW_IMAGE_VERSION",
    "LOCK_LIFECYCLE",
    "TOOL_KINDS",
    "TRIGGER_KINDS",
    "AgentPins",
    "ApprovedActions",
    "ConnectionChecks",
    "Engines",
    "ModelLookup",
    "Resolved",
    "RunCancellation",
    "ToolPins",
    "TriggerSwitch",
    "QuickAgentRule",
    "check_quick_agent",
    "connection_ids",
    "content_hash",
    "diff",
    "engine_not_found",
    "hold_lifecycle",
    "quick_agent_invalid",
    "quick_engine",
    "quick_engine_at",
    "tool_refs",
    "trigger_specs",
    "unavailable",
]

logger = logging.getLogger(__name__)

#: The one workflow box image (ADR 0004) a version records when the process names none.
DEFAULT_WORKFLOW_IMAGE_VERSION = "oaf-box:1"

#: Section 3 step 7: the kinds whose node is pinned a tool, the one its settings name or the
#: platform's own (``FIXED_TOOLS``: ``output.webhook`` sends with ``http.request``, oaf-api#17).
TOOL_KINDS = frozenset({"tool.call", "output.message", *FIXED_TOOLS})

#: ``trigger_nodes``: the kinds M11 owns a trigger for, and the spec model of each.
TRIGGER_KINDS: dict[
    str, tuple[Literal["webhook", "schedule", "watcher", "email"], type[BaseModel]]
] = {
    "trigger.webhook": ("webhook", WebhookSpec),
    "trigger.schedule": ("schedule", ScheduleSpec),
    "trigger.watcher": ("watcher", WatcherSpec),
    "trigger.email": ("email", EmailSpec),
}

#: The workflow's lifecycle lock, shared with M11 (the module docstring). Keyed on the scope's
#: tenant (two tenants never wait on each other) and the canonical ``wf_`` id.
LOCK_LIFECYCLE = text(
    "SELECT pg_advisory_xact_lock(hashtextextended('oaf.workflow_lifecycle:' || "
    "current_setting('app.tenant_id') || ':' || :workflow, 0))"
)


async def hold_lifecycle(conn: AsyncConnection, workflow_id: str) -> None:
    """Take the workflow's lifecycle lock for the rest of this transaction. A malformed id is
    ``workflow.not_found``, the answer the row read would give."""
    try:
        canonical = from_uuid(to_uuid(workflow_id, "wf"), "wf")
    except ApiError:
        raise ApiError("workflow.not_found", status=404) from None
    await conn.execute(LOCK_LIFECYCLE, {"workflow": canonical})


def unavailable(what: str) -> ApiError:
    """``platform.unavailable`` for a module this process has not bound; logged, never silent."""
    logger.error("workflow publish refused: %s is not bound in this process", what)
    return ApiError("platform.unavailable", status=503)


# --- the other modules ------------------------------------------------------------------------


class AgentPins(Protocol):
    """What M8 asks of M6 (contract M08 *Depends on*). ``add_references_in`` writes M6's own
    reference rows **in the caller's transaction** (M4's ``hold_providers_for_pin`` is the
    precedent), so the version and its agent pins commit together or not at all (P4S-27);
    ``release_references_in`` drops them in ``deleteWorkflow``'s transaction the same way, and
    ``forget_workflow_in`` what the workflow remembered (oaf-api#112)."""

    async def current_published(self, ctx: TenantContext, agent_id: str) -> AgentVersionRef: ...

    async def get_frozen(self, ctx: TenantContext, ref: AgentVersionRef) -> FrozenAgent: ...

    async def add_references_in(
        self,
        conn: AsyncConnection,
        ctx: TenantContext,
        referrer: AgentReferrer,
        refs: Sequence[AgentVersionRef],
    ) -> None: ...

    async def release_references_in(
        self, conn: AsyncConnection, ctx: TenantContext, referrer: AgentReferrer
    ) -> None: ...

    async def workflow_memory_in(
        self, conn: AsyncConnection, workflow_id: str
    ) -> list[WorkflowMemoryEntry]: ...

    async def forget_workflow_in(
        self, conn: AsyncConnection, workflow_id: str, key: str | None = None
    ) -> None: ...

    async def newer_versions(
        self, ctx: TenantContext, refs: list[AgentVersionRef]
    ) -> list[NewerAgent]: ...


class ToolPins(Protocol):
    async def pin_tools(self, ctx: TenantContext, refs: list[ToolRef]) -> list[PinnedTool]: ...

    async def describe_tool(self, ctx: TenantContext, ref: ToolRef) -> ToolDescriptor: ...

    async def describe_tools_or_current(
        self, ctx: TenantContext, wanted: Sequence[tuple[str, int | None]]
    ) -> list[ToolDescriptor | ApiError]: ...

    async def newer_versions(
        self, ctx: TenantContext, pins: list[PinnedTool]
    ) -> list[NewerTool]: ...


class ConnectionChecks(Protocol):
    async def check_usable(
        self, ctx: TenantContext, connection_ids: list[str], target: AssignmentTarget | None
    ) -> None: ...

    async def check_bindable_on_runner(
        self, ctx: TenantContext, connection_ids: list[str], remote: bool
    ) -> None: ...

    async def usable_kinds(
        self, ctx: TenantContext, connection_ids: list[str]
    ) -> dict[str, str]: ...


class ModelLookup(Protocol):
    async def get_model(
        self, ctx: TenantContext, provider_id: str, model_name: str
    ) -> ModelInfo: ...

    async def get_provider_protocol(
        self, ctx: TenantContext, provider_id: str
    ) -> ProviderProtocol: ...


class Engines(Protocol):
    def descriptors(self) -> Sequence[EngineDescriptor]: ...


class ApprovedActions(Protocol):
    """``M09.consume_approved_action``, and ``get_pending_action`` for the check that comes
    before the assistant's test run is started (``PostgresWorkflows._check_approval``)."""

    async def consume_approved_action(
        self, ctx: TenantContext, action_id: str, call: ConfirmedCall, content_hash: str
    ) -> None: ...

    async def get_pending_action(self, ctx: TenantContext, action_id: str) -> PendingAction: ...

    async def get_operation(self, ctx: TenantContext, key: str) -> LedgerEntry:
        """M09 ``getOperation`` under the run's own credential: the write boundary's record
        (OpenAgenticFramework#597)."""
        ...


class RunCancellation(Protocol):
    """``M09.cancel_runs_of``."""

    async def cancel_runs_of(
        self, ctx: TenantContext, kind: Literal["agent", "workflow"], id: str
    ) -> int: ...


class TriggerSwitch(Protocol):
    """``M11.set_triggers_enabled_for``."""

    async def set_triggers_enabled_for(
        self,
        ctx: TenantContext,
        target: TriggerTarget,
        enabled: bool,
        *,
        operation_id: str | None = None,
    ) -> int: ...


# --- what a publish resolved before its write transaction -------------------------------------


@dataclass
class Resolved:
    """Steps 5 to 9, resolved holding no connection of M8's. The sub-workflow and error-workflow
    pins are re-read under their row locks in the write transaction; the rest is final."""

    agent_pins: dict[str, AgentVersionRef] = field(default_factory=dict)
    subworkflows: dict[str, str] = field(default_factory=dict)  # node id -> wf_ id
    error_workflow_id: str | None = None
    tool_pins: dict[str, PinnedTool] = field(default_factory=dict)
    #: node id -> the M05 effect of the tool a ``tool.call`` node pinned, for the nodes whose effect
    #: the trio reads (``m08_workflows.trio``). Read once here, so the trio stored with the version
    #: keeps it whatever the tool's definition becomes.
    tool_effects: dict[str, str] = field(default_factory=dict)
    #: node id -> the minimal-engine version this freeze pinned for that ``agent.quick`` node
    #: (P4S-39). One entry per quick node, filled in step 6 and never changed afterwards.
    quick_agent_engines: dict[str, str] = field(default_factory=dict)
    bound_connections: list[str] = field(default_factory=list)
    #: The current release generation the draft was checked against (OpenAgenticFramework#34);
    #: ``None`` only when no generations are bound.
    release_generation: str | None = None

    def child_ids(self) -> list[str]:
        ids = list(self.subworkflows.values())
        if self.error_workflow_id is not None:
            ids.append(self.error_workflow_id)
        return ids


def tool_refs(graph: WorkflowGraph) -> dict[str, ToolRef]:
    """Each tool node's ``ToolRef`` (step 7). A tool setting that names no valid ref is
    ``tool.version_not_found`` naming the node."""
    refs: dict[str, ToolRef] = {}
    for node in graph.nodes:
        if node.kind.slug not in TOOL_KINDS:
            continue
        if node.kind.slug in FIXED_TOOLS:
            refs[node.id] = FIXED_TOOLS[node.kind.slug]
            continue
        tool = node.settings.get("tool")
        try:
            if not isinstance(tool, dict):
                raise ValueError("no tool")
            # A node may also name the tool's package (the kernel's ``tool`` setting); M5 resolves
            # the ref without it, and ``other_package`` holds the pin to it.
            refs[node.id] = ToolRef.model_validate(
                {k: v for k, v in tool.items() if k != "package"}
            )
        except (ValidationError, ValueError):
            raise ApiError(
                "tool.version_not_found", status=404, details={"node_id": node.id}
            ) from None
    return refs


#: What the trio asks M5 about one node's tool: ``((tool_id, schema_version), package)``, the
#: schema version ``None`` for the tool's current one, and the package the answer must be of
#: (``None``: any).
EffectRefs = dict[str, tuple[tuple[str, int | None], str | None]]

#: The names a built-in tool's package goes by: none, or the platform's own package.
_BUILTIN_PACKAGES = (None, "oaf/builtin")


def draft_effect_refs(nodes: Sequence[Node]) -> EffectRefs:
    """The tools of a draft's ``tool.call`` nodes whose effect the trio reads (``needs_effect``),
    at the schema version each node names, or the tool's current one when it names none
    (contract M08 OpenAgenticFramework#199 item 3). A node with no tool chosen, or one whose
    setting names no valid tool, is left out: the trio reads it as a tool of unknown effect."""
    found: EffectRefs = {}
    for node in nodes:
        tool = node.settings.get("tool")
        if not needs_effect(node) or not isinstance(tool, dict):
            continue
        tool_id, version, named = (
            tool.get("tool_id"),
            tool.get("schema_version"),
            tool.get("package"),
        )
        if not isinstance(tool_id, str) or not tool_id:
            continue
        if version is not None and (type(version) is not int or version < 1):
            continue
        found[node.id] = ((tool_id, version), named if isinstance(named, str) else None)
    return found


def pinned_effect_refs(nodes: Sequence[Node], pins: Mapping[str, PinnedTool]) -> EffectRefs:
    """The same for a frozen graph: each such node's pinned tool version, of the pin's package."""
    return {
        node.id: ((pin.tool_id, pin.schema_version), pin.package)
        for node in nodes
        if needs_effect(node) and (pin := pins.get(node.id)) is not None
    }


def effects_of(refs: EffectRefs, answers: Sequence[ToolDescriptor | ApiError]) -> dict[str, str]:
    """Each node's effect from M5's answers to ``refs``' values, in order: a refusal, or a tool of
    another package than the one asked, gives none (read as ``read``). A built-in answers to
    either of its package names."""

    def same(package: str | None, answer: ToolDescriptor) -> bool:
        if package is None or package == answer.package:
            return True
        return package in _BUILTIN_PACKAGES and answer.package in _BUILTIN_PACKAGES

    return {
        node_id: answer.effect
        for (node_id, (_, package)), answer in zip(refs.items(), answers, strict=True)
        if isinstance(answer, ToolDescriptor) and same(package, answer)
    }


def other_package(graph: WorkflowGraph, node_id: str, pin: PinnedTool) -> bool:
    """Whether the node names a package and the tool M5 pinned is of another one: the node's tool
    is then not there (``tool.version_not_found``), never a same-named tool in its place. A kind
    whose tool is the platform's names the platform's package."""
    for node in graph.nodes:
        if node.id == node_id:
            if node.kind.slug in FIXED_TOOLS:
                return pin.package not in _BUILTIN_PACKAGES
            tool = node.settings.get("tool")
            named = tool.get("package") if isinstance(tool, dict) else None
            return named is not None and named != pin.package
    return False


def connection_ids(graph: WorkflowGraph) -> list[str]:
    """Every connection a node binds (``connection_id``), each once, sorted (step 8)."""
    return sorted(
        {
            str(node.settings["connection_id"])
            for node in graph.nodes
            if isinstance(node.settings.get("connection_id"), str)
        }
    )


def quick_engine(engines: Engines | None) -> EngineDescriptor | None:
    """The minimal engine a quick agent runs on (P4S-10): the release's ``minimal`` descriptor at
    its newest version, or ``None`` when the release names none."""
    if engines is None:
        return None
    minimal = [d for d in engines.descriptors() if d.engine_id == "minimal"]

    def key(d: EngineDescriptor) -> tuple[int, ...]:
        parts = d.version.split(".")
        return tuple(int(p) for p in parts if p.isdigit())

    return max(minimal, key=key, default=None)


def quick_engine_at(engines: Engines | None, version: str) -> EngineDescriptor | None:
    """The release's ``minimal`` descriptor at exactly ``version`` (P4S-39), or ``None`` when the
    release no longer ships it -- a pin a publish is reusing can name a version a later release
    withdrew, and that is a refusal, not a reason to check against another version."""
    if engines is None:
        return None
    for descriptor in engines.descriptors():
        if descriptor.engine_id == "minimal" and descriptor.version == version:
            return descriptor
    return None


#: The rules a refused quick agent names in ``details.reason`` (OpenAgenticFramework#769), each
#: with the setting it is about in ``details.setting``. The refusal said only the node and the
#: provider's or engine's code, and on the assistant bench the assistant could not tell which of
#: the step's settings to change, so it changed things blindly until its budget ran out.
QuickAgentRule = Literal[
    "required",  # the setting is missing
    "invalid",  # the setting is not the shape QuickAgent takes
    "not_allowed",  # a key QuickAgent does not have
    "not_found",  # the model or provider is not in this workspace's catalogue
    "unsupported",  # an engine setting the pinned minimal engine does not take
    "provider_unsupported",  # the model's provider speaks a protocol the engine cannot
    "engine_not_found",  # the release ships no minimal engine at the version to check against
]

#: A key the caller wrote is named only when it is a plain name (dots allowed, as in
#: ``memory.conversation``) of at most 48 characters; any other is said as its parent, so a
#: refusal never repeats free text and the path stays a short name.
_KEY = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,47}")


def quick_agent_invalid(
    node_id: str, cause: str, setting: str, reason: QuickAgentRule, **more: Any
) -> ApiError:
    """``workflow.quick_agent_invalid`` naming the step (``node_id``), the setting at fault (a
    path in the node's settings, such as ``quick_agent.model``), the rule it broke (``reason``)
    and the provider's or engine's own code (``cause``, P4S-24). ``more`` adds what the rule needs
    to be acted on: the refused and the supported engine settings."""
    return ApiError(
        "workflow.quick_agent_invalid",
        status=400,
        details={"node_id": node_id, "cause": cause, "setting": setting, "reason": reason, **more},
    )


def _path(base: str, parts: Sequence[Any]) -> str:
    """``base`` and each plain-name part of a pydantic ``loc``, stopping at the first that is not
    one (a list index or a key that is not a plain name)."""
    said = [base]
    for part in parts:
        if not (isinstance(part, str) and _KEY.fullmatch(part)):
            break
        said.append(part)
    return ".".join(said)


def _shape_refusal(node_id: str, sent: Any, exc: ValidationError) -> ApiError:
    """The first thing wrong with the shape of ``quick_agent``: a missing setting is
    ``required``, a key QuickAgent has not is ``not_allowed``, anything else ``invalid``."""
    if sent is None:
        return quick_agent_invalid(node_id, "request.validation", "quick_agent", "required")
    first = exc.errors()[0]
    kind = first["type"]
    reason: QuickAgentRule = "invalid"
    if kind == "missing":
        reason = "required"
    elif kind == "extra_forbidden":
        reason = "not_allowed"
    return quick_agent_invalid(
        node_id, "request.validation", _path("quick_agent", first["loc"]), reason
    )


def _engine_refusal(node_id: str, exc: ApiError, engine: EngineDescriptor) -> ApiError:
    """M4's or M7's refusal as the setting it is about and the rule it broke."""
    if exc.code == "engine.setting_unsupported":
        refused = sorted(str(n) for n in exc.details.get("settings", ()))
        named = [n for n in refused if _KEY.fullmatch(n)]
        return quick_agent_invalid(
            node_id,
            exc.code,
            f"quick_agent.settings.{named[0]}" if named else "quick_agent.settings",
            "unsupported",
            unsupported=named,
            supported=sorted(engine.supported_settings),
        )
    if exc.code == "engine.provider_unsupported":
        return quick_agent_invalid(
            node_id, exc.code, "quick_agent.model.provider_id", "provider_unsupported"
        )
    if exc.code == "provider.not_found":
        return quick_agent_invalid(node_id, exc.code, "quick_agent.model.provider_id", "not_found")
    if exc.code == "model.not_found":
        return quick_agent_invalid(node_id, exc.code, "quick_agent.model", "not_found")
    return quick_agent_invalid(node_id, exc.code, "quick_agent.model", "invalid")


def engine_not_found(node_id: str) -> ApiError:
    """No minimal engine at the version this node would run on: the release ships none, or no
    longer ships the version a test snapshot of this draft revision pinned."""
    return quick_agent_invalid(node_id, "engine.not_found", "quick_agent", "engine_not_found")


async def check_quick_agent(
    ctx: TenantContext, node: Node, models: ModelLookup, engine: EngineDescriptor
) -> None:
    """Step 6 for one ``agent.quick`` node: M4 has the model, and M7's ``validate_settings`` on
    the minimal engine passes. Any refusal is ``workflow.quick_agent_invalid`` with the node, the
    provider's or engine's own code (P4S-24), and the setting and rule (OpenAgenticFramework#769):
    ``quick_agent_invalid``."""
    sent = node.settings.get("quick_agent")
    try:
        quick = QuickAgent.model_validate(sent)
    except ValidationError as exc:
        raise _shape_refusal(node.id, sent, exc) from None
    try:
        model = await models.get_model(ctx, quick.model.provider_id, quick.model.model_name)
        protocol = await models.get_provider_protocol(ctx, quick.model.provider_id)
        settings = AgentEngineSettings.model_validate(quick.settings)
    except ValidationError:
        raise quick_agent_invalid(
            node.id, "request.validation", "quick_agent.settings", "invalid"
        ) from None
    except ApiError as exc:
        if exc.code == "platform.unavailable" or exc.code.startswith("auth."):
            # M4 could not or would not answer this caller: not a fact about the node, so never
            # named as one of its settings. Wrapped, a credential M4 does not admit read as an
            # invalid model, and the assistant rebuilt a valid step (OpenAgenticFramework#769).
            raise
        raise _engine_refusal(node.id, exc, engine) from None
    try:
        validate_settings(engine, settings, model, protocol=protocol)
    except ApiError as exc:
        raise _engine_refusal(node.id, exc, engine) from None


# --- the approval's view of a draft (R26) -----------------------------------------------------


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def draft_document(
    name: str, description: str, graph: WorkflowGraph, settings: WorkflowSettings
) -> dict[str, Any]:
    """The whole draft, as the content hash covers it."""
    return {
        "name": name,
        "description": description,
        "graph": graph.model_dump(mode="json"),
        "settings": settings.model_dump(mode="json"),
    }


def content_hash(
    name: str, description: str, graph: WorkflowGraph, settings: WorkflowSettings
) -> str:
    """sha256 hex over the canonical JSON of the whole draft (section 2, ``ApprovalView``)."""
    document = draft_document(name, description, graph, settings)
    return hashlib.sha256(_canonical(document).encode()).hexdigest()


def diff(
    before: FrozenWorkflow | None, name: str, graph: WorkflowGraph, settings: WorkflowSettings
) -> list[DiffEntry]:
    """Node-, edge- and setting-level changes from ``before`` (the latest published version) to
    the draft; every entry ``added`` when nothing was published. Rendered from stored values."""

    def sections(
        n: str, g: WorkflowGraph | FrozenWorkflow, s: WorkflowSettings
    ) -> dict[str, dict[str, Any]]:
        return {
            "nodes": {node.id: node.model_dump(mode="json") for node in g.nodes},
            "edges": {edge.key(): edge.model_dump(mode="json") for edge in g.edges},
            "settings": {"name": n, **s.model_dump(mode="json")},
        }

    old: dict[str, dict[str, Any]] = {"nodes": {}, "edges": {}, "settings": {}}
    if before is not None:
        old = sections(before.name, before, before.settings)
    new = sections(name, graph, settings)
    entries: list[DiffEntry] = []
    targets: tuple[tuple[Literal["node", "edge", "setting"], str], ...] = (
        ("node", "nodes"),
        ("edge", "edges"),
        ("setting", "settings"),
    )
    for target, section in targets:
        b, a = old[section], new[section]
        for key in sorted(set(b) | set(a)):
            change: Literal["added", "removed", "changed"]
            if key not in b:
                change = "added"
            elif key not in a:
                change = "removed"
            elif b[key] != a[key]:
                change = "changed"
            else:
                continue
            entries.append(
                DiffEntry(target=target, id=key, change=change, before=b.get(key), after=a.get(key))
            )
    return entries


def trigger_specs(frozen: FrozenWorkflow) -> list[TriggerNodeSpec]:
    """The version's ``trigger.webhook``, ``.schedule``, ``.watcher`` and ``.email`` nodes, in
    graph order, each by its node id -- stable across edits, so a republish keeps the node's
    trigger, URL and secret. A setting M11's spec refuses is a stored graph M8 published, so it
    is answered as the version being unreadable rather than as a partial list."""
    out: list[TriggerNodeSpec] = []
    for node in frozen.nodes:
        found = TRIGGER_KINDS.get(node.kind.slug)
        if found is None:
            continue
        kind, model = found
        try:
            spec = model.model_validate(node.settings)
        except ValidationError:
            logger.error("trigger_nodes: a published trigger node's settings do not validate")
            raise ApiError("platform.internal", status=500) from None
        out.append(TriggerNodeSpec(node_id=node.id, kind=kind, spec=spec))  # type: ignore[arg-type]
    return out
