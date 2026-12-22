# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""How a workflow starts, what it does and what it produces: its **trio** (INPUT, PROCESS, OUTPUT),
one slug each (contract M08 *Amendments (2026-12-22, OpenAgenticFramework#193)*).

``listWorkflows`` answers it on every row (``WorkflowSummary.trio``), so a card can say in three
symbols what the workflow does without one ``getWorkflow`` per card.

* **Deterministic, no model call** (item 2). A pure function of one graph: node kinds, edges,
  ``trigger.watcher``'s ``source``, and ``tool.call``'s ``settings.tool.tool_id`` and
  ``settings.tool.package``. The same graph always gives the same trio.
* **When** (item 3). At publish, from the frozen graph, stored in the version row's own ``trio``
  column (never inside ``frozen``, so ``FrozenWorkflow`` and ``WorkflowVersion`` do not change), in
  the insert of that row. A version row with no stored trio is derived from its frozen graph when
  read, by the same rule; no version row is rewritten. A draft is derived when read.
* **Which graph a row shows** (item 3). A workflow with a ``published_version`` shows that version's
  trio, even while its draft has unpublished changes; one with none (never published, or stopped)
  shows its draft's.

**Every name the contract fixes lives in this module**: the response field (``FIELD``), the
schema (``WorkflowTrio``: its class name is the document's component name), the three sets
(``TrioInput``, ``TrioProcess``, ``TrioOutput``, inline enums), the three keys and every slug.
A rename is an edit here. A stored trio that no longer parses (a slug renamed after it was stored)
is answered as ``null``, which a client treats as absent, never as a refusal of the page.

``KIND_ROLES`` names every kind of catalogue version 1, mapped to a slot or listed with the kinds no
slot reads; ``test_trio_rule_names_every_catalogue_kind`` fails on a kind that is neither.
"""

from collections.abc import Iterable, Mapping
from typing import Any, Literal, cast, get_args

from oaf_kernel.contracts.m08_workflows import Edge, Node
from pydantic import BaseModel, ConfigDict, Field, ValidationError

__all__ = [
    "FIELD",
    "INPUTS",
    "OUTPUTS",
    "PROCESSES",
    "UNCLASSIFIED",
    "Trio",
    "TrioField",
    "TrioInput",
    "TrioOutput",
    "TrioProcess",
    "WorkflowTrio",
    "parse_stored",
    "trio_of",
    "trio_of_document",
]

#: The ``WorkflowSummary`` field's name in the document.
FIELD = "trio"

UNCLASSIFIED = "unclassified"


#: The three closed sets. Inline enums in the document, not components: the contract's type names
#: ``TrioInput`` and ``TrioOutput`` end in what the kernel's schema-name rule refuses as FastAPI
#: auto-naming (``oaf_kernel.openapi_rules.check_schema_names``). ``chat`` and ``file`` (input) and
#: ``report`` (output) are reserved: no source gives them yet.
TrioInput = Literal[
    "manual", "schedule", "api", "email", "feed", "event", "form", "chat", "file", "unclassified"
]
TrioProcess = Literal[
    "approval", "agent", "tool", "decision", "loop", "wait", "transform", "unclassified"
]
TrioOutput = Literal[
    "notify", "document", "api", "record", "external", "handoff", "report", "unclassified"
]


#: Every slug of each slot, in the contract's order, ``unclassified`` last.
INPUTS: tuple[str, ...] = get_args(TrioInput)
PROCESSES: tuple[str, ...] = get_args(TrioProcess)
OUTPUTS: tuple[str, ...] = get_args(TrioOutput)


class WorkflowTrio(BaseModel):
    """How the workflow starts (``input``), what it does (``process``) and what it produces
    (``output``): one slug each from a closed set, ``unclassified`` when nothing matched. Derived
    from the graph by a fixed rule, never by a model."""

    model_config = ConfigDict(title="WorkflowTrio", frozen=True, extra="forbid")

    input: TrioInput
    process: TrioProcess
    output: TrioOutput


#: The name the rest of the module tree uses, whatever the schema is called.
Trio = WorkflowTrio

#: ``WorkflowSummary``'s field: optional, so the change is additive; ``null`` (read as absent)
#: when the row's trio cannot be given.
TrioField: Any = Field(
    default=None,
    alias=FIELD,
    description=(
        "How the workflow starts, what it does and what it produces, one slug each: its published "
        "version's while it has one, its draft's otherwise. Derived from the graph by a fixed "
        "rule, never by a model. A client treats null as absent."
    ),
)

# --- the rule (item 2) ---------------------------------------------------------------------------

#: The first present wins, so an automatic trigger wins over a manual one.
INPUT_PRIORITY: tuple[str, ...] = ("schedule", "api", "email", "feed", "event", "form", "manual")
#: Human approval first: the workflow stops and waits for a person.
PROCESS_PRIORITY: tuple[str, ...] = (
    "approval",
    "agent",
    "tool",
    "decision",
    "loop",
    "wait",
    "transform",
)
#: The output that reaches a person wins; a record counts only when nothing else matched.
OUTPUT_PRIORITY: tuple[str, ...] = ("notify", "document", "api", "external", "handoff", "record")

#: Each catalogue kind's part: ``(slot, slug)``, a rule name for a kind read by its settings or
#: edges, or ``None`` for a kind no slot reads.
KIND_ROLES: Mapping[str, tuple[str, str] | str | None] = {
    "trigger.manual": "manual",  # ``form`` with an edge to a human.form, else ``manual``
    "trigger.webhook": ("input", "api"),
    "trigger.api": ("input", "api"),
    "trigger.schedule": ("input", "schedule"),
    "trigger.email": ("input", "email"),
    "trigger.workflow": ("input", "event"),
    "trigger.watcher": "watcher",  # by its source
    "human.approval": ("process", "approval"),
    "human.form": ("process", "approval"),
    "agent.published": ("process", "agent"),
    "agent.quick": ("process", "agent"),
    "tool.call": "tool",  # by its tool id and package
    "logic.if": ("process", "decision"),
    "logic.switch": ("process", "decision"),
    "logic.loop": ("process", "loop"),
    "logic.wait": ("process", "wait"),
    "data.set": ("process", "transform"),
    "data.map": ("process", "transform"),
    "data.filter": ("process", "transform"),
    "data.sort": ("process", "transform"),
    "data.aggregate": ("process", "transform"),
    "data.code": ("process", "transform"),
    "logic.merge": ("process", "transform"),
    "output.message": ("output", "notify"),
    "output.write_file": ("output", "document"),
    "output.artifact": ("output", "document"),
    "output.respond_webhook": ("output", "api"),
    "output.webhook": ("output", "api"),
    "logic.subworkflow": "subworkflow",  # ``handoff`` with no outgoing edge but from ``error``
    "logic.stop_error": None,
}

#: ``trigger.watcher``'s ``source``: a feed (a string) or a connector watcher's ``kind``.
WATCHER_INPUTS: Mapping[str, str] = {
    "rss": "feed",
    "http_poll": "feed",
    "gmail.new_message": "email",
    "imap.new_message": "email",
    "github.new_issue": "event",
}

#: The packages whose tool ids the rule reads: none named (absent or ``null``) or the built-ins.
BUILTIN_PACKAGES: frozenset[str | None] = frozenset({None, "oaf/builtin"})
#: ``tool.call`` tool ids OUTPUT reads.
TOOL_OUTPUTS: Mapping[str, str] = {
    "gmail.send": "notify",
    "email.send": "notify",
    "files.save_artifact": "document",
    "http.request": "external",
    "calendar.create_event": "external",
    "github.create_issue": "external",
    "github.comment": "external",
    "memory.save": "record",
}
#: ``tool.call`` tool ids no slot reads.
TOOLS_UNREAD: frozenset[str] = frozenset({"memory.read"})


def _builtin_tool_id(node: Node) -> str | None:
    """The tool id the rule may match: ``settings.tool.tool_id`` when ``settings.tool.package`` is
    absent, ``null`` or ``oaf/builtin``; ``None`` otherwise."""
    tool = node.settings.get("tool")
    if not isinstance(tool, Mapping) or tool.get("package") not in BUILTIN_PACKAGES:
        return None
    found = tool.get("tool_id")
    return found if isinstance(found, str) else None


def _watcher_input(node: Node) -> str | None:
    source = node.settings.get("source")
    if isinstance(source, Mapping):
        source = source.get("kind")
    return WATCHER_INPUTS.get(source) if isinstance(source, str) else None


def _first(found: Iterable[str], order: tuple[str, ...]) -> str:
    present = set(found)
    return next((slug for slug in order if slug in present), UNCLASSIFIED)


def trio_of(nodes: list[Node], edges: list[Edge]) -> WorkflowTrio:
    """``trio_of(graph)``: the trio of a draft's graph or a version's frozen graph. Total: a kind,
    source or tool the rule does not name fills no slot, and a slot nothing fills is
    ``unclassified``."""
    kinds = {n.id: n.kind.slug for n in nodes}
    forms = {e.from_node for e in edges if kinds.get(e.to_node) == "human.form"}
    # A sub-workflow's outgoing edges, its error port aside.
    continued = {e.from_node for e in edges if e.from_port != "error"}
    slots: dict[str, list[str]] = {"input": [], "process": [], "output": []}
    for node in nodes:
        role = KIND_ROLES.get(node.kind.slug)
        if isinstance(role, tuple):
            slots[role[0]].append(role[1])
        elif role == "manual":
            slots["input"].append("form" if node.id in forms else "manual")
        elif role == "watcher":
            found = _watcher_input(node)
            if found is not None:
                slots["input"].append(found)
        elif role == "tool":
            tool_id = _builtin_tool_id(node)
            if tool_id is not None and tool_id in TOOL_OUTPUTS:
                slots["output"].append(TOOL_OUTPUTS[tool_id])
            elif tool_id not in TOOLS_UNREAD:
                slots["process"].append("tool")
        elif role == "subworkflow" and node.id not in continued:
            slots["output"].append("handoff")
    return WorkflowTrio(
        input=cast(TrioInput, _first(slots["input"], INPUT_PRIORITY)),
        process=cast(TrioProcess, _first(slots["process"], PROCESS_PRIORITY)),
        output=cast(TrioOutput, _first(slots["output"], OUTPUT_PRIORITY)),
    )


def trio_of_document(nodes: Any, edges: Any) -> WorkflowTrio | None:
    """The trio of a graph as stored (a draft's ``graph``, or a frozen version's ``nodes`` and
    ``edges``); ``None`` when they no longer parse, so one odd row never fails a page."""
    try:
        return trio_of(
            [Node.model_validate(n) for n in nodes], [Edge.model_validate(e) for e in edges]
        )
    except (ValidationError, TypeError):
        return None


def parse_stored(value: Any) -> WorkflowTrio | None:
    """A stored trio (``workflow_versions.trio``) as the response carries it; ``None`` for a value
    that no longer parses."""
    if value is None:
        return None
    try:
        return WorkflowTrio.model_validate(value)
    except ValidationError:
        return None
