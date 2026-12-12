# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Turn drafts that were read into the file (oaf-api#98).

A pure function over definitions the service has already read under the caller's own credential:
no database, no permissions, no clock of its own. That is what makes "the file holds no id of the
install it came from" a property a test can pin without an install (``tests/transfer``).

The order of the work, and why:

1. **Local names first.** Every agent and workflow gets a name unique among its own kind -- its
   own, with ``(2)`` appended where two share one -- because every later step writes those names
   where ids were.
2. **Then the blanks**, gathered in the order they are met so one file always lists them the same
   way: each connection becomes a blank named after its kind, each ``(provider, model)`` pair a
   blank named ``<provider kind>/<model name>``.
3. **Then the items**, with ``refs.with_names`` run over every open map (a node's settings, the
   workflow settings, the agent's engine settings) and the typed fields swapped by hand.
4. **Then ``refs.scrub`` over the whole document**, which removes anything that still looks like
   an id of this install -- key or value, at any depth, with nothing exempt -- and records where.
   Steps 1-3 are how a normal definition travels whole; step 4 is why an odd one cannot leak.

The names in step 1 are made safe rather than scrubbed in step 4, because every reference in the
file **is** a name and a name the scrub emptied would point at nothing (``unique_name``). The one
value a definition can legally hold that step 4 cannot fix either way is a **node id**, which may
have an id's shape; a workflow carrying one is refused, with the reason, rather than renamed under
the person (``_node_ids_are_not_id_shaped``).
"""

from collections.abc import Mapping, Sequence
from datetime import datetime
from typing import Any

from oaf_kernel.contracts.m06_agents import AgentEngineSettings
from oaf_kernel.contracts.m08_workflows import WorkflowGraph, WorkflowSettings
from oaf_kernel.errors import ApiError

from oaf_api.m06_agents.types import Agent, AgentModelChoice
from oaf_api.m08_workflows.types import Workflow
from oaf_api.transfer.refs import REMOVED, found_in, id_shaped, scrub, with_names
from oaf_api.transfer.types import (
    FORMAT_VERSION,
    BundleAgent,
    BundleConnectionBlank,
    BundleModelBlank,
    BundleTool,
    BundleWorkflow,
    DefinitionBundle,
)

__all__ = [
    "AGENT_LEFT_OUT",
    "MAX_LOCAL_NAME",
    "TYPED_IN",
    "WORKFLOW_LEFT_OUT",
    "pack",
    "unique_name",
    "used",
]

#: What an agent's file entry never carries, listed on every agent so a reader of the file knows
#: without having to know this code.
AGENT_LEFT_OUT: tuple[str, ...] = (
    "knowledge_files",
    "notes",
    "conversation_memory",
    "runs",
    "tests",
    "published_versions",
)
#: The same for a workflow. Trigger **nodes** are part of the graph and do travel; the live
#: trigger registrations of a published version do not.
WORKFLOW_LEFT_OUT: tuple[str, ...] = (
    "pinned_samples",
    "runs",
    "tests",
    "published_versions",
    "trigger_registrations",
)
#: The settings a person types free text into, which is where a password ends up when one does.
#: ``may_hold_secrets`` points at these. **It is where to look, not all there is**: any text field
#: can hold anything, and the file carries a draft as it was written.
TYPED_IN: tuple[str, ...] = ("args", "fields", "headers", "body", "source", "url", "vars")
#: What a blank is called when nothing better is known.
_A_CONNECTION = "connection"
_A_MODEL = "model"
#: ``types.LocalName``'s bound, which every name this module makes has to fit.
MAX_LOCAL_NAME = 200


def unique_name(wanted: str, taken: Sequence[str], limit: int = MAX_LOCAL_NAME) -> str:
    """``wanted`` with any id's shape taken out of it, or ``... (2)``, ``... (3)``... until it is
    not in ``taken``, and never longer than ``limit``.

    **The shape is taken out here and not left to ``scrub``**, because a name is the one thing in
    the file that cannot be scrubbed afterwards: every reference in the file is a name, and a
    name the scrub emptied would be a reference pointing at nothing. And a name is derived from
    text a person wrote -- an agent's own name, and a model blank's ``<provider kind>/<model
    name>`` -- so "a name cannot hold an id" is not something the shape of a name guarantees.

    **The bound is not decoration.** A model blank's name is *derived* --
    ``<provider kind>/<model name>`` -- and a provider kind of 60 characters beside a model name
    of 200 is ordinary valid data that composes to more than a local name may be. Without the
    shortening, ``BundleModelBlank`` refuses its own name and the export answers 500 for a
    workspace whose model happens to have a long name.
    """
    safe = id_shaped.sub(REMOVED, wanted)
    room = limit - len(" (999)")
    base = safe if len(safe) <= limit else safe[:room]
    if base not in taken:
        return base
    short = base[:room]
    nth = 2
    while f"{short} ({nth})" in taken:
        nth += 1
    return f"{short} ({nth})"


def _local_names(items: Sequence[str]) -> list[str]:
    out: list[str] = []
    for name in items:
        out.append(unique_name(name, out))
    return out


#: ``(provider id, model name)``: a model is the two together.
Pair = tuple[str, str]


def _uses(where: dict[Any, list[str]], key: Any, at: str) -> None:
    """Record that ``key`` is used at ``at``, each place once and in the order it was met."""
    seen = where.setdefault(key, [])
    if at not in seen:
        seen.append(at)


def _settings_of(settings: AgentEngineSettings | WorkflowSettings) -> dict[str, Any]:
    return dict(settings.model_dump(mode="json"))


def _gather(
    agents: Sequence[Agent],
    workflows: Sequence[Workflow],
    agent_names: Sequence[str],
    workflow_names: Sequence[str],
) -> tuple[dict[str, list[str]], dict[Pair, list[str]]]:
    """Every connection and every ``(provider, model)`` pair the definitions point at, each with
    the places it is used. Insertion order is the file's order."""
    connections: dict[str, list[str]] = {}
    models: dict[Pair, list[str]] = {}
    for agent, name in zip(agents, agent_names, strict=True):
        at = f"agent:{name}"
        for connection_id in agent.connections:
            _uses(connections, connection_id, f"{at}.connections")
        found = found_in(_settings_of(agent.engine_settings))
        for connection_id in found.connections:
            _uses(connections, connection_id, f"{at}.engine_settings")
        for pair in found.models:
            _uses(models, pair, f"{at}.engine_settings")
        if agent.model is not None:
            _uses(models, (agent.model.provider_id, agent.model.model_name), f"{at}.model")
        if isinstance(agent.fallback, list):
            for choice in agent.fallback:
                _uses(models, (choice.provider_id, choice.model_name), f"{at}.fallback")
    for workflow, name in zip(workflows, workflow_names, strict=True):
        at = f"workflow:{name}"
        for node in workflow.graph.nodes:
            found = found_in(node.settings)
            for connection_id in found.connections:
                _uses(connections, connection_id, f"{at}.nodes.{node.id}")
            for pair in found.models:
                _uses(models, pair, f"{at}.nodes.{node.id}")
        found = found_in(_settings_of(workflow.settings))
        for connection_id in found.connections:
            _uses(connections, connection_id, f"{at}.settings")
        for pair in found.models:
            _uses(models, pair, f"{at}.settings")
    return connections, models


def _blanks(
    connections: Mapping[str, list[str]],
    models: Mapping[Pair, list[str]],
    connection_kinds: Mapping[str, str],
    provider_kinds: Mapping[str, str],
) -> tuple[list[BundleConnectionBlank], list[BundleModelBlank], dict[str, str], dict[Pair, str]]:
    connection_blanks: list[BundleConnectionBlank] = []
    by_connection: dict[str, str] = {}
    for connection_id, used_by in connections.items():
        kind = connection_kinds.get(connection_id)
        name = unique_name(kind or _A_CONNECTION, [b.name for b in connection_blanks])
        connection_blanks.append(BundleConnectionBlank(name=name, kind=kind, used_by=list(used_by)))
        by_connection[connection_id] = name
    model_blanks: list[BundleModelBlank] = []
    by_model: dict[Pair, str] = {}
    for pair, used_by in models.items():
        provider_id, model_name = pair
        kind = provider_kinds.get(provider_id)
        name = unique_name(f"{kind or _A_MODEL}/{model_name}", [b.name for b in model_blanks])
        model_blanks.append(
            BundleModelBlank(
                name=name, model_name=model_name, provider_kind=kind, used_by=list(used_by)
            )
        )
        by_model[pair] = name
    return connection_blanks, model_blanks, by_connection, by_model


def _model_name(choice: AgentModelChoice, by_model: Mapping[Pair, str]) -> str | None:
    return by_model.get((choice.provider_id, choice.model_name))


def _typed_in(settings: Mapping[str, Any], at: str) -> list[str]:
    """Where in ``settings`` a person typed free text (``TYPED_IN``), as paths under ``at``."""
    return [f"{at}.{key}" for key in TYPED_IN if settings.get(key)]


def _agent_item(
    agent: Agent,
    name: str,
    *,
    agent_by_id: Mapping[str, str],
    by_connection: Mapping[str, str],
    by_model: Mapping[Pair, str],
) -> BundleAgent:
    children = [agent_by_id[child] for child in agent.child_agents if child in agent_by_id]
    connections = [by_connection[c] for c in agent.connections if c in by_connection]
    left_out = list(AGENT_LEFT_OUT)
    if agent.avatar_file_id is not None:
        left_out.append("avatar")
    if len(children) != len(agent.child_agents) or len(connections) != len(agent.connections):
        # Said out loud: a reference the export could not read is a draft that will not publish
        # until the person puts it back, and a silent drop is the thing they would not notice.
        left_out.append("references_that_could_not_be_read")
    fallback: list[str] | str
    if isinstance(agent.fallback, list):
        fallback = [n for n in (_model_name(c, by_model) for c in agent.fallback) if n is not None]
    else:
        fallback = agent.fallback
    engine_settings = with_names(
        _settings_of(agent.engine_settings),
        agents={},
        workflows={},
        connections=dict(by_connection),
        models=by_model,
    )
    return BundleAgent(
        name=name,
        specialisation=agent.specialisation,
        role=agent.role,
        purpose=agent.purpose,
        background_knowledge=agent.background_knowledge,
        prompt=agent.prompt,
        guidelines=agent.guidelines,
        examples=list(agent.examples),
        model=None if agent.model is None else _model_name(agent.model, by_model),
        fallback=fallback,
        reasoning_strategy=agent.reasoning_strategy,
        creativity=agent.creativity,
        max_tokens=agent.max_tokens,
        engine=agent.engine,
        engine_settings=AgentEngineSettings.model_validate(engine_settings),
        tools=[
            BundleTool(
                tool_id=tool.tool_id,
                schema_version=tool.schema_version,
                approval_off=tool.approval_off,
                safe_after_untrusted=tool.safe_after_untrusted,
            )
            for tool in agent.tools
        ],
        connections=connections,
        runner_labels=list(agent.runner_labels),
        allowed_hosts=list(agent.allowed_hosts),
        output_schema=agent.output_schema,
        input_schema=agent.input_schema,
        summary_only=agent.summary_only,
        max_steps=agent.max_steps,
        max_spend=None if agent.max_spend is None else format(agent.max_spend, "f"),
        long_lived=agent.long_lived,
        idle_pause=agent.idle_pause,
        child_agents=children,
        memory=agent.memory,
        max_run_time=agent.max_run_time,
        left_out=left_out,
        may_hold_secrets=_typed_in(_settings_of(agent.engine_settings), "engine_settings"),
    )


def _workflow_item(
    workflow: Workflow,
    name: str,
    *,
    agent_by_id: Mapping[str, str],
    workflow_by_id: Mapping[str, str],
    by_connection: Mapping[str, str],
    by_model: Mapping[Pair, str],
) -> BundleWorkflow:
    def renamed(node: Any) -> Any:
        return with_names(
            node,
            agents=agent_by_id,
            workflows=workflow_by_id,
            connections=by_connection,
            models=by_model,
        )

    graph = WorkflowGraph.model_validate(renamed(workflow.graph.model_dump(mode="json")))
    settings = WorkflowSettings.model_validate(renamed(_settings_of(workflow.settings)))
    left_out = list(WORKFLOW_LEFT_OUT)
    if any("recipients" in node.settings for node in workflow.graph.nodes):
        left_out.append("approval_recipients")
    where: list[str] = []
    if workflow.settings.vars:
        where.append("settings.vars")
    for node in workflow.graph.nodes:
        where.extend(_typed_in(node.settings, f"nodes.{node.id}"))
    return BundleWorkflow(
        name=name,
        description=workflow.description,
        graph=graph,
        settings=settings,
        left_out=left_out,
        may_hold_secrets=where,
    )


def _node_ids_are_not_id_shaped(workflows: Sequence[Workflow], names: Sequence[str]) -> None:
    """Refuse a workflow with a node whose **id** has one of this install's ids' shape.

    A node id is the one legal value in a definition that can: ``[a-z][a-z0-9_]{0,63}`` admits
    ``conn_`` and 32 hex digits. It names a node of its own graph and refers to nothing outside
    it, but the string is still an id of this install, and "no id of the source appears in the
    file" is worth more as a rule with no exceptions than as one with a footnote.

    **Refused rather than renamed**: every edge endpoint has to match a node id, so renaming one
    rewrites the graph under the person. A refusal naming the workflow tells them to rename the
    node, which is a thing they can do and nobody does by accident. The node id is not quoted
    back -- that is the value being refused.
    """
    for workflow, name in zip(workflows, names, strict=True):
        for node in workflow.graph.nodes:
            if id_shaped.fullmatch(node.id):
                raise ApiError(
                    "request.validation",
                    status=422,
                    details={
                        "field": "workflow_ids",
                        "reason": "node_id_looks_like_an_identifier",
                        "at": f"workflow:{name}",
                    },
                )


def pack(
    agents: Sequence[Agent],
    workflows: Sequence[Workflow],
    *,
    connection_kinds: Mapping[str, str],
    provider_kinds: Mapping[str, str],
    exported_at: datetime,
) -> DefinitionBundle:
    """The file for these drafts: see the module docstring for the four steps."""
    agent_names = _local_names([a.name for a in agents])
    workflow_names = _local_names([w.name for w in workflows])
    agent_by_id = dict(zip([a.id for a in agents], agent_names, strict=True))
    workflow_by_id = dict(zip([w.id for w in workflows], workflow_names, strict=True))
    _node_ids_are_not_id_shaped(workflows, workflow_names)
    connections, models = _gather(agents, workflows, agent_names, workflow_names)
    connection_blanks, model_blanks, by_connection, by_model = _blanks(
        connections, models, connection_kinds, provider_kinds
    )
    bundle = DefinitionBundle(
        format_version=FORMAT_VERSION,
        exported_at=exported_at,
        agents=[
            _agent_item(
                agent,
                name,
                agent_by_id=agent_by_id,
                by_connection=by_connection,
                by_model=by_model,
            )
            for agent, name in zip(agents, agent_names, strict=True)
        ],
        workflows=[
            _workflow_item(
                workflow,
                name,
                agent_by_id=agent_by_id,
                workflow_by_id=workflow_by_id,
                by_connection=by_connection,
                by_model=by_model,
            )
            for workflow, name in zip(workflows, workflow_names, strict=True)
        ],
        connections=connection_blanks,
        models=model_blanks,
    )
    scrubbed, removed = scrub(bundle.model_dump(mode="json"))
    assert isinstance(scrubbed, dict)
    scrubbed["removed_ids"] = removed
    return DefinitionBundle.model_validate(scrubbed)


def used(agents: Sequence[Agent], workflows: Sequence[Workflow]) -> tuple[list[str], list[Pair]]:
    """The connections and the ``(provider, model)`` pairs these definitions point at, in the
    order ``pack`` will list them. The service asks M5 and M4 about exactly these, so what it
    asks about and what the file lists are one answer and not two."""
    connections, models = _gather(
        agents,
        workflows,
        _local_names([a.name for a in agents]),
        _local_names([w.name for w in workflows]),
    )
    return list(connections), list(models)
