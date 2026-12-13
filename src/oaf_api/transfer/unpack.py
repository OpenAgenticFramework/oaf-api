# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Read a transfer file, check it, and turn it into drafts to create (oaf-api#98).

**The file is untrusted input.** It arrives from a person's disk, it was written by another
install, and it may have been edited by hand. So:

* the format version must be exactly the one this release reads -- a file from a later format is
  refused, never read as if it were this one;
* the file has a size limit, measured on its canonical JSON, and a bound on how many things it
  holds, both of which the models' own bounds already make finite;
* **no value anywhere in it may have the shape of one of this install's ids.** The export
  guarantees that (``pack``); this insists on it, which is what stops a hand-edited file naming a
  connection, a provider or an agent of somebody else's workspace in a place the import would
  write straight into a draft. Everything else resolves through the file's own local names.

Nothing here reads a database or asks a permission: ``service`` does both, and these functions are
pure so the refusals can be pinned without an install (``tests/transfer``).
"""

import json
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from typing import Any, Literal

from oaf_kernel.contracts.m06_agents import AgentEngineSettings
from oaf_kernel.contracts.m08_workflows import WorkflowGraph, WorkflowSettings
from oaf_kernel.errors import ApiError
from oaf_kernel.workflows.node_kinds import NodeKindCatalogue

from oaf_api.m06_agents.types import (
    SPECIALISATION_IDS,
    AgentDraftChange,
    AgentModelChoice,
    AgentToolChoice,
)
from oaf_api.m08_workflows.types import WorkflowDraftChange
from oaf_api.new_drafts import DraftAgent, DraftWorkflow, Made
from oaf_api.transfer.refs import scrub, too_deep, with_ids
from oaf_api.transfer.types import (
    FORMAT_VERSION,
    MAX_BUNDLE_BYTES,
    MAX_ITEMS,
    BundleAgent,
    BundleWorkflow,
    DefinitionBundle,
    ImportedModelChoice,
    MissingDependency,
    SecretsNote,
)

__all__ = [
    "ToolRefs",
    "check",
    "check_choices",
    "missing",
    "notes",
    "plan",
    "tools_wanted",
]

#: ``(tool id, schema version)`` -> where it is wanted.
ToolRefs = dict[tuple[str, int], list[str]]


def _refused(field: str, reason: str, **rest: Any) -> ApiError:
    return ApiError(
        "request.validation", status=422, details={"field": field, "reason": reason, **rest}
    )


def _document(bundle: DefinitionBundle) -> dict[str, Any]:
    """The file as plain JSON values. The serializer gives up some way past ``MAX_DEPTH``, before
    the walks below could refuse the file, so its error is the same refusal."""
    try:
        return bundle.model_dump(mode="json")
    except (ValueError, RecursionError):
        raise too_deep() from None


def _canonical(document: Mapping[str, Any]) -> bytes:
    """The file as one byte string, so "how big is it" has one answer whatever a client sent."""
    return json.dumps(document, sort_keys=True, separators=(",", ":")).encode()


def check(bundle: DefinitionBundle) -> None:
    """Refuse the file, or return. See the module docstring for what each refusal is about."""
    if bundle.format_version != FORMAT_VERSION:
        raise _refused("format_version", "unsupported", supported=[FORMAT_VERSION])
    document = _document(bundle)
    size = len(_canonical(document))
    if size > MAX_BUNDLE_BYTES:
        raise ApiError(
            "request.too_large",
            status=413,
            details={"field": "bundle", "bytes": size, "limit": MAX_BUNDLE_BYTES},
        )
    if len(bundle.agents) + len(bundle.workflows) > MAX_ITEMS:
        raise _refused("bundle", "too_many_items", limit=MAX_ITEMS)
    if not bundle.agents and not bundle.workflows:
        raise _refused("bundle", "empty")
    _no_duplicate("agents", [a.name for a in bundle.agents])
    _no_duplicate("workflows", [w.name for w in bundle.workflows])
    _no_duplicate("connections", [c.name for c in bundle.connections])
    _no_duplicate("models", [m.name for m in bundle.models])
    _, found = scrub(document)
    if found:
        # A file this release wrote never carries one. One that does was edited, and the values it
        # carries would be written straight into a draft of this workspace.
        raise _refused("bundle", "holds_an_identifier", at=sorted(found)[:20])
    agents = {a.name for a in bundle.agents}
    connections = {c.name for c in bundle.connections}
    models = {m.name for m in bundle.models}
    for agent in bundle.agents:
        at = f"agents.{agent.name}"
        _known(f"{at}.child_agents", agent.child_agents, agents)
        _known(f"{at}.connections", agent.connections, connections)
        if agent.model is not None:
            _known(f"{at}.model", [agent.model], models)
        if isinstance(agent.fallback, list):
            _known(f"{at}.fallback", agent.fallback, models)


def _no_duplicate(field: str, names: Sequence[str]) -> None:
    seen: set[str] = set()
    for name in names:
        if name in seen:
            raise _refused(field, "duplicate_name", name=name)
        seen.add(name)


def _known(field: str, named: Iterable[str], known: set[str]) -> None:
    for name in named:
        if name not in known:
            raise _refused(field, "unknown_reference", name=name)


def check_choices(
    bundle: DefinitionBundle,
    connections: Mapping[str, str],
    models: Mapping[str, ImportedModelChoice],
) -> None:
    """Every blank the file lists is answered, and nothing else is.

    Both halves are refusals rather than silence: a blank with no choice would become a draft
    that cannot run and nobody was told about, and a choice for a blank the file does not have is
    a caller that believes it set something.
    """
    _answered("connections", {c.name for c in bundle.connections}, set(connections))
    _answered("models", {m.name for m in bundle.models}, set(models))


def _answered(field: str, blanks: set[str], chosen: set[str]) -> None:
    if blanks - chosen:
        raise _refused(field, "missing", names=sorted(blanks - chosen))
    if chosen - blanks:
        raise _refused(field, "unknown", names=sorted(chosen - blanks))


def tools_wanted(bundle: DefinitionBundle) -> ToolRefs:
    """Every tool the file names, with where: an agent's tool list, and a step's pinned tool."""
    wanted: ToolRefs = {}

    def want(tool_id: Any, version: Any, at: str) -> None:
        if not isinstance(tool_id, str) or not tool_id or not isinstance(version, int):
            return
        where = wanted.setdefault((tool_id, version), [])
        if at not in where:
            where.append(at)

    for agent in bundle.agents:
        for tool in agent.tools:
            want(tool.tool_id, tool.schema_version, f"agent:{agent.name}")
    for workflow in bundle.workflows:
        for node in workflow.graph.nodes:
            named = node.settings.get("tool")
            if isinstance(named, Mapping):
                want(
                    named.get("tool_id"),
                    named.get("schema_version"),
                    f"workflow:{workflow.name}.nodes.{node.id}",
                )
    return wanted


def missing(
    bundle: DefinitionBundle,
    *,
    tools: Mapping[tuple[str, int], bool],
    catalogue: NodeKindCatalogue,
) -> list[MissingDependency]:
    """Every tool version and step kind the file needs that this install does not have.

    ``tools`` is what M05 answered for each ``tools_wanted`` entry. Reported as a list rather than
    raised one at a time, so a person sees everything they would have to install at once.
    """
    out: list[MissingDependency] = []
    for (tool_id, version), where in tools_wanted(bundle).items():
        if not tools.get((tool_id, version), False):
            out.append(
                MissingDependency(kind="tool", ref=f"{tool_id}@{version}", needed_by=list(where))
            )
    kinds: dict[str, list[str]] = {}
    for workflow in bundle.workflows:
        for node in workflow.graph.nodes:
            if catalogue.get(node.kind.slug, node.kind.version) is None:
                ref = f"{node.kind.slug}@{node.kind.version}"
                kinds.setdefault(ref, []).append(f"workflow:{workflow.name}.nodes.{node.id}")
    out.extend(
        MissingDependency(kind="node_kind", ref=ref, needed_by=where)
        for ref, where in kinds.items()
    )
    return out


def notes(bundle: DefinitionBundle) -> list[SecretsNote]:
    """Each item that carries values a person may have typed a secret into."""
    return [
        SecretsNote(item=f"{kind}:{item.name}", where=list(item.may_hold_secrets))
        for kind, items in (("agent", bundle.agents), ("workflow", bundle.workflows))
        for item in items
        if item.may_hold_secrets
    ]


@dataclass(frozen=True)
class _Fill:
    """What every local name of the file becomes in this workspace."""

    connections: dict[str, str]
    models: dict[str, tuple[str, str]]


def _decimal(value: str | None, field: str) -> Decimal | None:
    if value is None:
        return None
    try:
        return Decimal(value)
    except InvalidOperation:
        raise _refused(field, "max_spend") from None


def _agent_change(agent: BundleAgent, fill: _Fill, made: Made) -> AgentDraftChange:
    """The one draft write that makes a created agent the agent the file holds.

    Every field the file carries is sent, the empty ones included: a field left out would keep
    whatever the create seeded (a specialisation's prompt, for instance), and the file's draft is
    what the person asked for.
    """
    model = fill.models.get(agent.model or "")
    fallback: list[AgentModelChoice] | Literal["use_tenant"]
    if isinstance(agent.fallback, list):
        fallback = [
            AgentModelChoice(provider_id=chosen[0], model_name=chosen[1])
            for chosen in (fill.models[name] for name in agent.fallback)
        ]
    else:
        fallback = agent.fallback
    engine_settings = with_ids(
        dict(agent.engine_settings.model_dump(mode="json")),
        agents={},
        workflows={},
        connections=fill.connections,
        models=fill.models,
    )
    return AgentDraftChange(
        role=agent.role,
        purpose=agent.purpose,
        background_knowledge=agent.background_knowledge,
        prompt=agent.prompt,
        guidelines=agent.guidelines,
        examples=list(agent.examples),
        model=None
        if model is None
        else AgentModelChoice(provider_id=model[0], model_name=model[1]),
        fallback=fallback,
        reasoning_strategy=agent.reasoning_strategy,
        creativity=agent.creativity,
        max_tokens=agent.max_tokens,
        engine=agent.engine,
        engine_settings=AgentEngineSettings.model_validate(engine_settings),
        tools=[
            AgentToolChoice(
                tool_id=tool.tool_id,
                schema_version=tool.schema_version,
                approval_off=tool.approval_off,
                safe_after_untrusted=tool.safe_after_untrusted,
            )
            for tool in agent.tools
        ],
        connections=[fill.connections[name] for name in agent.connections],
        runner_labels=list(agent.runner_labels),
        allowed_hosts=list(agent.allowed_hosts),
        output_schema=agent.output_schema,
        input_schema=agent.input_schema,
        summary_only=agent.summary_only,
        max_steps=agent.max_steps,
        max_spend=_decimal(agent.max_spend, f"agents.{agent.name}"),
        long_lived=agent.long_lived,
        idle_pause=agent.idle_pause,
        child_agents=[made.agents[name] for name in agent.child_agents],
        memory=agent.memory,
        max_run_time=agent.max_run_time,
    )


def _workflow_draft(workflow: BundleWorkflow, fill: _Fill, made: Made) -> WorkflowDraftChange:
    def filled(node: Any) -> Any:
        return with_ids(
            node,
            agents=made.agents,
            workflows=made.workflows,
            connections=fill.connections,
            models=fill.models,
        )

    return WorkflowDraftChange(
        graph=WorkflowGraph.model_validate(filled(workflow.graph.model_dump(mode="json"))),
        settings=WorkflowSettings.model_validate(
            filled(dict(workflow.settings.model_dump(mode="json")))
        ),
    )


def plan(
    bundle: DefinitionBundle,
    connections: Mapping[str, str],
    models: Mapping[str, ImportedModelChoice],
) -> tuple[list[DraftAgent], list[DraftWorkflow]]:
    """What ``new_drafts.create_drafts`` has to create, in the file's own order.

    Each ``change`` and ``draft`` is called with the ids of the whole batch, so a reference between
    two things of one file resolves to what was just created (``new_drafts``).
    """
    fill = _Fill(
        connections=dict(connections),
        models={name: (c.provider_id, c.model_name) for name, c in models.items()},
    )
    new_agents = [
        DraftAgent(
            key=agent.name,
            name=agent.name,
            specialisation=_specialisation(agent.specialisation),
            change=_change_of(agent, fill),
        )
        for agent in bundle.agents
    ]
    new_workflows = [
        DraftWorkflow(
            key=workflow.name,
            name=workflow.name,
            description=workflow.description,
            draft=_draft_of(workflow, fill),
            # Always: a file's workflow may name a sub-workflow, an error workflow, or **itself**
            # as either, and none of those can be written before every workflow of the batch has
            # an id. The starters take the other path, where the create carries the graph.
            names_a_workflow=True,
        )
        for workflow in bundle.workflows
    ]
    return new_agents, new_workflows


def _specialisation(named: str | None) -> str | None:
    """The agent type to create with, or ``None`` for one this install does not list.

    **Dropped rather than refused**, and this is the one thing the import lets go: a
    specialisation seeds the prompt, the guidelines and the examples, and the very next call
    replaces all three with the file's, so the only thing lost is the label. Refusing would turn
    a label this release does not happen to list into a file nobody can import.
    """
    return named if named in SPECIALISATION_IDS else None


def _change_of(agent: BundleAgent, fill: _Fill) -> Callable[[Made], AgentDraftChange]:
    return lambda made: _agent_change(agent, fill, made)


def _draft_of(workflow: BundleWorkflow, fill: _Fill) -> Callable[[Made], WorkflowDraftChange]:
    return lambda made: _workflow_draft(workflow, fill, made)
