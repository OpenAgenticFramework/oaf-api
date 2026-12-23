# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A workflow's trio (``m08_workflows.trio``): the rule, over every catalogue kind, the shipped
starters and the shapes the study found on a running instance; its fallbacks, so it never answers
``unclassified``; and a tool's effect. No database."""

import ast
import inspect
import random
from typing import Any

import pytest
from oaf_kernel.contracts.m05_tools import PinnedTool, ToolDescriptor
from oaf_kernel.contracts.m08_workflows import NodeKindRef, WorkflowGraph
from oaf_kernel.errors import ApiError
from oaf_kernel.testing.m08_workflows import graph, node
from oaf_kernel.workflows.node_kinds import NODE_KINDS_V1

from oaf_api.m08_workflows import trio as trio_module
from oaf_api.m08_workflows.publish import draft_effect_refs, effects_of, pinned_effect_refs
from oaf_api.m08_workflows.trio import (
    FIELD,
    INPUTS,
    KIND_ROLES,
    OUTPUTS,
    PROCESSES,
    SINK_OUTPUTS,
    UNCLASSIFIED,
    Trio,
    needs_effect,
    parse_stored,
    trio_of,
    trio_of_document,
)
from oaf_api.m08_workflows.types import WorkflowSummary
from tests.starters.test_shipped_starters import SPECS, built, graph_of


def _of(g: WorkflowGraph, effects: dict[str, str] | None = None) -> tuple[str, str, str]:
    found = trio_of(g.nodes, g.edges, effects)
    return found.input, found.process, found.output


def _tool(tool_id: str, node_id: str, package: str | None = None) -> Any:
    tool: dict[str, Any] = {"tool_id": tool_id, "schema_version": 1}
    if package is not None:
        tool["package"] = package
    return node(f"tool.call:{node_id}", tool=tool)


def _chain(*nodes: Any) -> WorkflowGraph:
    """The nodes in a line, each feeding the next."""
    ids = [n.id if not isinstance(n, str) else n.split(":")[1] for n in nodes]
    return graph(list(nodes), list(zip(ids, ids[1:], strict=False)))


# --- the closed sets -----------------------------------------------------------------------------


def test_the_closed_sets_are_the_plans_with_the_reserved_symbols() -> None:
    assert FIELD == "trio"
    assert INPUTS == (
        "manual",
        "schedule",
        "api",
        "email",
        "feed",
        "event",
        "form",
        "chat",
        "file",
        UNCLASSIFIED,
    )
    assert PROCESSES == (
        "approval",
        "agent",
        "tool",
        "decision",
        "loop",
        "wait",
        "transform",
        UNCLASSIFIED,
    )
    assert OUTPUTS == (
        "notify",
        "document",
        "api",
        "record",
        "external",
        "handoff",
        "report",
        UNCLASSIFIED,
    )


def test_trio_rule_names_every_catalogue_kind() -> None:
    """Contract M08 section 7 (OpenAgenticFramework#193): every catalogue kind is mapped to a slot
    or listed as read by no slot; a kind added to the catalogue fails here until it is one."""
    assert set(KIND_ROLES) == {k.slug for k in NODE_KINDS_V1}
    assert len(KIND_ROLES) == 30


# --- each kind, alone after a manual start -------------------------------------------------------

PROCESS_KINDS = {
    "agent.published": "agent",
    "agent.quick": "agent",
    "human.approval": "approval",
    "logic.if": "decision",
    "logic.switch": "decision",
    "logic.loop": "loop",
    "logic.wait": "wait",
    "logic.merge": "transform",
    "data.set": "transform",
    "data.map": "transform",
    "data.filter": "transform",
    "data.sort": "transform",
    "data.aggregate": "transform",
    "data.code": "transform",
}
OUTPUT_KINDS = {
    "output.message": "notify",
    "output.write_file": "document",
    "output.artifact": "document",
    "output.respond_webhook": "api",
    "output.webhook": "api",
}
INPUT_KINDS = {
    "trigger.manual": "manual",
    "trigger.webhook": "api",
    "trigger.api": "api",
    "trigger.schedule": "schedule",
    "trigger.email": "email",
    "trigger.workflow": "event",
}


@pytest.mark.parametrize(("slug", "expected"), sorted(INPUT_KINDS.items()))
def test_each_trigger_is_its_input(slug: str, expected: str) -> None:
    # A trigger gives no output of its own: the run's result, a report.
    assert _of(graph([f"{slug}:start"])) == (expected, "transform", "report")


@pytest.mark.parametrize(("slug", "expected"), sorted(PROCESS_KINDS.items()))
def test_each_step_is_its_process(slug: str, expected: str) -> None:
    # With no output node the step is the terminal one: an agent leaves a report, the rest a
    # record.
    assert _of(_chain("trigger.manual:start", f"{slug}:step")) == (
        "manual",
        expected,
        "report" if expected == "agent" else "record",
    )


@pytest.mark.parametrize(("slug", "expected"), sorted(OUTPUT_KINDS.items()))
def test_each_output_kind_is_its_output(slug: str, expected: str) -> None:
    assert _of(_chain("trigger.manual:start", f"{slug}:out")) == (
        "manual",
        "transform",
        expected,
    )


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("rss", "feed"),
        ("http_poll", "feed"),
        ({"kind": "gmail.new_message"}, "email"),
        ({"kind": "imap.new_message"}, "email"),
        ({"kind": "github.new_issue"}, "event"),
        # A source the rule does not name is no trigger it reads: the fallback.
        ({"kind": "somebody.new_thing"}, "manual"),
        (None, "manual"),
    ],
)
def test_a_watcher_is_its_source(source: Any, expected: str) -> None:
    assert _of(graph([node("trigger.watcher:w", source=source)]))[0] == expected


@pytest.mark.parametrize(
    ("tool_id", "expected"),
    [
        ("gmail.send", ("transform", "notify")),
        ("email.send", ("transform", "notify")),
        ("files.save_artifact", ("transform", "document")),
        ("memory.save", ("transform", "record")),
        ("http.request", ("transform", "external")),
        ("calendar.create_event", ("transform", "external")),
        ("github.create_issue", ("transform", "external")),
        ("github.comment", ("transform", "external")),
        # Built-ins the contract does not name, with no effect known, are a tool step.
        ("files.write", ("tool", "record")),
        ("git.open_pull_request", ("tool", "record")),
        ("memory.read", ("transform", "record")),
        ("http.get", ("tool", "record")),
        ("serpapi.search", ("tool", "record")),
        ("acme.anything_new", ("tool", "record")),
    ],
)
def test_a_tool_call_is_by_its_tool(tool_id: str, expected: tuple[str, str]) -> None:
    assert _of(_chain("trigger.manual:start", _tool(tool_id, "t")))[1:] == expected


@pytest.mark.parametrize(
    ("package", "expected"),
    [
        (None, ("transform", "notify")),
        ("oaf/builtin", ("transform", "notify")),
        ("acme/mail", ("tool", "record")),
    ],
)
def test_a_tool_id_matches_only_without_a_package_or_from_the_built_ins(
    package: str | None, expected: tuple[str, str]
) -> None:
    sent = node(
        "tool.call:t", tool={"tool_id": "gmail.send", "schema_version": 1, "package": package}
    )
    assert _of(_chain("trigger.manual:start", sent))[1:] == expected
    # Another package's memory.read is a tool of its own, not the workflow's memory.
    read = node(
        "tool.call:r", tool={"tool_id": "memory.read", "schema_version": 1, "package": package}
    )
    assert _of(_chain("trigger.manual:start", read))[1] == (
        "tool" if package == "acme/mail" else "transform"
    )


def test_a_tool_call_without_a_readable_tool_is_a_tool_step() -> None:
    odd = node("tool.call:t")
    odd.settings["tool"] = "not an object"
    assert _of(_chain("trigger.manual:start", odd))[1] == "tool"


# --- the priorities ------------------------------------------------------------------------------


def test_trio_order_rules() -> None:
    """Contract M08 section 7 (OpenAgenticFramework#193, last case as OpenAgenticFramework#199
    item 5 amends it)."""
    # An automatic trigger wins over trigger.manual.
    assert _of(graph(["trigger.manual:by_hand", "trigger.schedule:daily"]))[0] == "schedule"
    assert _of(graph(["trigger.webhook:hook", "trigger.manual:by_hand"]))[0] == "api"
    # human.approval wins over an agent.
    approved = _chain("trigger.manual:start", "agent.quick:think", "human.approval:ok")
    assert _of(approved)[1] == "approval"
    # gmail.send wins over output.write_file and memory.save.
    sent = _chain(
        "trigger.manual:start",
        "output.write_file:csv",
        _tool("memory.save", "keep"),
        _tool("gmail.send", "mail"),
    )
    assert _of(sent)[2] == "notify"
    # A graph with only a trigger: PROCESS and OUTPUT take their fallbacks, never unclassified.
    assert _of(graph(["trigger.webhook:hook"]))[1:] == ("transform", "report")


def test_the_automatic_triggers_in_their_order() -> None:
    order = [
        ("trigger.schedule:a", "schedule"),
        ("trigger.webhook:b", "api"),
        ("trigger.email:c", "email"),
        (node("trigger.watcher:d", source="rss"), "feed"),
        ("trigger.workflow:e", "event"),
        ("trigger.manual:f", "manual"),
    ]
    for n in range(len(order)):
        assert _of(graph([t for t, _ in order[n:]]))[0] == order[n][1]


def test_a_manual_start_into_a_form_is_a_form_and_the_form_still_waits_on_a_person() -> None:
    assert _of(_chain("trigger.manual:start", "human.form:ask", "data.code:shape")) == (
        "form",
        "approval",
        "record",
    )
    later = _chain("trigger.manual:start", "data.code:shape", "human.form:ask")
    assert _of(later)[:2] == ("manual", "approval")
    hooked = _chain("trigger.webhook:hook", "human.form:ask")
    assert _of(hooked)[:2] == ("api", "approval")


def test_approval_wins_the_process_then_agent_then_tool() -> None:
    steps = [
        ("data.code:shape", "transform"),
        ("logic.wait:pause", "wait"),
        ("logic.loop:each", "loop"),
        ("logic.if:check", "decision"),
        (_tool("http.get", "fetch"), "tool"),
        ("agent.quick:think", "agent"),
        ("human.approval:ok", "approval"),
    ]
    # Each step added outranks every one before it.
    for n in range(1, len(steps) + 1):
        present = [s for s, _ in steps[:n]]
        assert _of(_chain("trigger.manual:start", *present))[1] == steps[n - 1][1]
        assert _of(_chain("trigger.manual:start", *reversed(present)))[1] == steps[n - 1][1]


def test_a_notice_to_a_person_wins_over_a_document_and_a_record() -> None:
    g = _chain(
        "trigger.schedule:daily",
        "output.write_file:csv",
        _tool("memory.save", "keep"),
        _tool("gmail.send", "mail"),
    )
    assert _of(g)[2] == "notify"
    kept = _chain("trigger.manual:start", "output.artifact:doc", _tool("memory.save", "k"))
    assert _of(kept)[2] == "document"


def test_the_workflows_memory_is_the_output_only_when_nothing_else_is() -> None:
    assert _of(_chain("trigger.manual:start", _tool("memory.save", "keep")))[2] == "record"
    g = _chain("trigger.manual:start", _tool("memory.save", "keep"), "output.webhook:post")
    assert _of(g)[2] == "api"


def test_a_sub_workflow_is_a_hand_off_only_when_nothing_follows_it() -> None:
    assert _of(_chain("trigger.manual:start", "logic.subworkflow:next"))[2] == "handoff"
    # Its error port does not count as something following it.
    caught = graph(
        ["trigger.manual:start", "logic.subworkflow:next", "logic.stop_error:fail"],
        [("start", "next"), ("next", "error", "fail", "main")],
    )
    assert _of(caught)[2] == "handoff"
    mid = _chain("trigger.manual:start", "logic.subworkflow:next", "data.code:after")
    assert _of(mid)[1:] == ("transform", "record")


def test_stop_with_error_and_an_unknown_kind_fill_no_slot_and_take_the_fallbacks() -> None:
    stray = node("data.code:x").model_copy(update={"kind": NodeKindRef(slug="acme.new", version=1)})
    g = _chain("trigger.manual:start", "logic.stop_error:fail")
    assert _of(g) == ("manual", "transform", "report")
    assert trio_of([stray], []) == Trio(input="manual", process="transform", output="report")


# --- the fallbacks: the rule never answers unclassified (OpenAgenticFramework#199) ----------------


def test_an_empty_graph_is_manual_transform_report() -> None:
    """'aoeuaoeu' on a running instance: a draft with no node."""
    assert _of(graph([])) == ("manual", "transform", "report")


def test_no_trigger_is_manual() -> None:
    assert _of(_chain("agent.quick:think", "output.message:tell")) == ("manual", "agent", "notify")


def test_trio_terminal_steps_decide_output() -> None:
    """Contract M08 section 7 (OpenAgenticFramework#199 item 5): with no output node the terminal
    steps decide; an agent's last answer is a report, a transform, code or other step a record."""
    assert _of(_chain("trigger.manual:start", "data.map:m"))[2] == "record"
    assert _of(_chain("trigger.manual:start", "agent.quick:a"))[2] == "report"
    assert _of(_chain("trigger.manual:start", "data.code:x", "agent.quick:a"))[2] == "report"
    assert _of(_chain("trigger.manual:start", "agent.quick:a", "data.code:x"))[2] == "record"
    assert _of(_chain("trigger.manual:start", "agent.published:a", "logic.if:x"))[2] == "record"
    # Only the terminal nodes count, and among several the report wins.
    both = graph(
        ["trigger.manual:start", "agent.quick:a", "data.map:m"],
        [("start", "a"), ("start", "m")],
    )
    assert _of(both)[2] == "report"
    # An edge from an error port does not make a node non-terminal.
    caught = graph(
        ["trigger.manual:start", "agent.quick:a", "logic.stop_error:fail"],
        [("start", "a"), ("a", "error", "fail", "main")],
    )
    assert _of(caught)[2] == "report"
    # A graph with no terminal step at all (a cycle), or one whose terminal steps give no answer of
    # their own, answers the run's own result.
    loop = graph(["data.code:a", "data.code:b"], [("a", "b"), ("b", "a")])
    assert _of(loop)[2] == "report"
    failed = _chain("trigger.manual:start", "data.code:x", "logic.stop_error:fail")
    assert _of(failed)[2] == "report"


def test_an_output_node_anywhere_wins_over_the_terminal_nodes() -> None:
    g = _chain("trigger.manual:start", "output.message:tell", "agent.quick:a")
    assert _of(g)[2] == "notify"


def test_a_triage_draft_that_ends_at_a_map_is_a_record() -> None:
    """'Triaje y respuesta de tickets de clientes' on a running instance: no output node, it ends
    at ``data.map``."""
    g = _chain("trigger.webhook:hook", "agent.quick:classify", "data.map:shape")
    assert _of(g) == ("api", "agent", "record")


def test_trio_never_answers_unclassified() -> None:
    """Contract M08 section 7 (OpenAgenticFramework#199 item 5): the empty graph, a one-node
    graph of every catalogue kind, and that node after a trigger, with any effect."""
    assert UNCLASSIFIED not in _of(graph([]))
    for slug in sorted(KIND_ROLES):
        for g in (graph([f"{slug}:n"]), _chain("trigger.manual:start", f"{slug}:n")):
            for effects in (None, {"n": "read"}, {"n": "write_act"}):
                assert UNCLASSIFIED not in _of(g, effects), slug


def test_every_catalogue_kind_has_its_terminal_answer_or_none() -> None:
    """#199 item 1's table: every kind but the outputs a terminal step never reaches."""
    reached = {k for k in KIND_ROLES if not k.startswith("output.")} - {"logic.subworkflow"}
    silent = {k for k in reached if k.startswith("trigger.")} | {"logic.stop_error"}
    assert set(SINK_OUTPUTS) == reached - silent


def test_no_graph_of_catalogue_kinds_gives_unclassified() -> None:
    """Random graphs over every catalogue kind, edges and effects included: never unclassified."""
    kinds = sorted(KIND_ROLES)
    pick = random.Random(193)
    for _ in range(500):
        ids = [f"n{i}" for i in range(pick.randint(0, 6))]
        nodes = [f"{pick.choice(kinds)}:{i}" for i in ids]
        edges = [(a, b) for a in ids for b in ids if a != b and pick.random() < 0.2]
        effects = {i: pick.choice(["read", "write_act"]) for i in ids if pick.random() < 0.5}
        assert UNCLASSIFIED not in _of(graph(nodes, edges), effects)


# --- a tool's effect (any package) ---------------------------------------------------------------


@pytest.mark.parametrize("package", [None, "oaf/builtin", "acme/pay"])
def test_trio_reads_the_tools_declared_effect(package: str | None) -> None:
    """Contract M08 section 7 (OpenAgenticFramework#199 item 5): a ``tool.call`` whose tool
    declares ``write_act`` (``payments.refund``) is OUTPUT ``external`` and not PROCESS ``tool``;
    one that declares ``read`` is a tool step, as is one whose effect is not known."""
    g = _chain("trigger.manual:start", _tool("payments.refund", "pay", package))
    assert _of(g, {"pay": "write_act"}) == ("manual", "transform", "external")
    assert _of(g, {"pay": "read"}) == ("manual", "tool", "record")
    assert _of(g) == ("manual", "tool", "record")


def test_a_named_tool_keeps_its_own_slug_whatever_its_effect() -> None:
    """The more specific slug wins: ``gmail.send`` is a notice, not merely external."""
    g = _chain("trigger.manual:start", _tool("gmail.send", "mail"))
    assert _of(g, {"mail": "write_act"})[2] == "notify"
    kept = _chain("trigger.manual:start", _tool("memory.read", "recall"))
    assert _of(kept, {"recall": "write_act"})[1:] == ("transform", "record")


def test_a_writing_tool_ranks_as_external_among_the_outputs() -> None:
    g = _chain("trigger.manual:start", _tool("issues.create", "file"), "output.message:tell")
    assert _of(g, {"file": "write_act"})[2] == "notify"
    g = _chain("trigger.manual:start", _tool("issues.create", "file"), "output.webhook:post")
    assert _of(g, {"file": "write_act"})[2] == "api"
    g = _chain("trigger.manual:start", _tool("issues.create", "file"), _tool("memory.save", "k"))
    assert _of(g, {"file": "write_act"})[2] == "external"


def test_an_effect_for_another_node_changes_nothing() -> None:
    g = _chain("trigger.manual:start", "data.code:x")
    assert _of(g, {"x": "write_act", "ghost": "write_act"}) == ("manual", "transform", "record")


def test_needs_effect_names_only_the_tool_calls_the_tool_id_does_not_decide() -> None:
    assert needs_effect(_tool("payments.refund", "a", "acme/pay"))
    assert needs_effect(_tool("http.get", "a"))
    assert needs_effect(_tool("gmail.send", "a", "acme/mail"))
    assert not needs_effect(_tool("gmail.send", "a"))
    assert not needs_effect(_tool("memory.read", "a", "oaf/builtin"))
    assert not needs_effect(node("data.code:a"))


# --- the shapes the study found on a running instance (morph report section 4) -------------------


def test_a_blank_hooks_draft_says_its_input_and_the_fallbacks() -> None:
    """'UX Test Blank Hooks': a webhook trigger alone."""
    assert _of(graph(["trigger.webhook:hook"])) == ("api", "transform", "report")


def test_the_website_to_csv_workflows_are_manual_agent_document() -> None:
    """'UX Test Template CSV' (published, two versions) and 'UX Test Website to CSV' (draft):
    trigger.manual, data.code x2, agent.published, output.write_file."""
    g = _chain(
        "trigger.manual:start",
        "data.code:pages",
        node("agent.published:read", agent_id="agt_1"),
        "data.code:table",
        "output.write_file:csv",
    )
    assert _of(g) == ("manual", "agent", "document")


# --- the starters, as the templates screen shows them (morph plan S2's table) --------------------

STARTER_TRIOS = {
    "newsletter": ("schedule", "approval", "notify"),
    "competitor-watch": ("schedule", "approval", "notify"),
    "market-research": ("manual", "approval", "notify"),
    "website-to-csv": ("manual", "agent", "document"),
    "lead-finder": ("manual", "agent", "document"),
    "lead-research": ("manual", "agent", "document"),
}


def test_every_workflow_starter_has_its_trio_here() -> None:
    assert {s for s, spec in SPECS.items() if spec.starter.kind == "workflow"} == set(STARTER_TRIOS)


@pytest.mark.parametrize(("slug", "expected"), sorted(STARTER_TRIOS.items()))
def test_each_workflow_starter_gives_the_templates_trio(
    slug: str, expected: tuple[str, str, str]
) -> None:
    assert _of(graph_of(built(slug))) == expected


@pytest.mark.parametrize("slug", ["newsletter", "competitor-watch", "market-research"])
def test_a_starter_that_sends_unattended_loses_its_approval(slug: str) -> None:
    """The templates screen keeps "approval" with a "can ask for approval" tooltip; the workflow
    a person makes with ``auto_send`` has no approval step, and its trio says so."""
    made = _of(graph_of(built(slug, auto_send=True)))
    assert made[1] == "agent"
    assert made[2] == "notify"


# --- stored and odd values -----------------------------------------------------------------------


def test_a_stored_trio_reads_back_and_a_renamed_slug_reads_as_none() -> None:
    stored = {"input": "schedule", "process": "approval", "output": "notify"}
    assert parse_stored(stored) == Trio(input="schedule", process="approval", output="notify")
    assert parse_stored({**stored, "output": "notice"}) is None
    assert parse_stored({**stored, "extra": "x"}) is None
    assert parse_stored(None) is None


def test_a_stored_graph_that_no_longer_parses_gives_none() -> None:
    g = _chain("trigger.manual:start", "data.code:x")
    doc = g.model_dump(mode="json")
    assert trio_of_document(doc["nodes"], doc["edges"]) == Trio(
        input="manual", process="transform", output="record"
    )
    assert trio_of_document([{"id": "Bad id"}], []) is None
    assert trio_of_document(None, None) is None


def test_the_summary_carries_it_as_an_optional_field() -> None:
    schema = WorkflowSummary.model_json_schema(by_alias=True)
    assert FIELD in schema["properties"]
    assert FIELD not in schema.get("required", [])
    defs = schema["$defs"]
    assert set(defs["WorkflowTrio"]["properties"]) == {"input", "process", "output"}
    found = defs["WorkflowTrio"]["properties"]
    assert found["input"]["enum"] == list(INPUTS)
    assert found["process"]["enum"] == list(PROCESSES)
    assert found["output"]["enum"] == list(OUTPUTS)


def test_no_model_is_called_the_rule_imports_only_the_kernel_shapes_and_pydantic() -> None:
    tree = ast.parse(inspect.getsource(trio_module))
    imported = {
        alias.name if isinstance(n, ast.Import) else n.module
        for n in ast.walk(tree)
        if isinstance(n, ast.Import | ast.ImportFrom)
        for alias in n.names
    }
    assert imported <= {
        "collections.abc",
        "typing",
        "oaf_kernel.contracts.m08_workflows",
        "pydantic",
    }, imported


# --- which tool versions a trio asks M5 about (OpenAgenticFramework#199 item 3) ------------------


def _described(tool_id: str, effect: str, package: str | None = None) -> ToolDescriptor:
    return ToolDescriptor(
        tool_id=tool_id,
        name=tool_id,
        schema_version=1,
        input_schema={"type": "object"},
        output_schema={"type": "object"},
        effect=effect,  # type: ignore[arg-type]
        source="builtin" if package is None else "extension",
        package=package,
        package_version=None if package is None else "1.0.0",
        identity_digest=None if package is None else "sha256:" + "a" * 64,
    )


def test_a_draft_asks_the_version_its_node_names_or_the_current_one() -> None:
    nodes = [
        _tool("payments.refund", "named", "acme/pay"),
        node("tool.call:current", tool={"tool_id": "issues.create"}),
        node("tool.call:none"),  # no tool chosen yet: no entry
        node("tool.call:bad", tool={"tool_id": "x.y", "schema_version": "one"}),
        _tool("gmail.send", "mail"),  # a built-in the table names: no lookup
        _tool("memory.read", "recall"),  # a built-in no slot reads: no lookup
        node("data.code:shape"),
    ]
    assert draft_effect_refs(nodes) == {
        "named": (("payments.refund", 1), "acme/pay"),
        "current": (("issues.create", None), None),
    }


def test_a_frozen_graph_asks_its_pinned_versions() -> None:
    nodes = [_tool("payments.refund", "pay", "acme/pay"), _tool("gmail.send", "mail")]
    pins = {
        "pay": PinnedTool(
            package="acme/pay",
            package_version="1.0.0",
            tool_id="payments.refund",
            schema_version=3,
            identity_digest="sha256:" + "a" * 64,
        ),
        "mail": PinnedTool(
            package=None,
            package_version=None,
            tool_id="gmail.send",
            schema_version=1,
            identity_digest=None,
        ),
    }
    assert pinned_effect_refs(nodes, pins) == {"pay": (("payments.refund", 3), "acme/pay")}


def test_an_answer_counts_only_for_the_package_asked_and_a_refusal_counts_as_none() -> None:
    refs = {
        "a": (("t.a", 1), None),
        "b": (("t.b", 1), "acme/pay"),
        "c": (("t.c", 1), "oaf/builtin"),
        "d": (("t.d", 1), "acme/pay"),
    }
    answers: list[ToolDescriptor | ApiError] = [
        _described("t.a", "write_act", "acme/other"),
        _described("t.b", "write_act", "acme/pay"),
        # A built-in answers to either of its package names.
        _described("t.c", "write_act"),
        ApiError("tool.not_found", status=404),
    ]
    assert effects_of(refs, answers) == {"a": "write_act", "b": "write_act", "c": "write_act"}
    assert (
        effects_of({"x": (("t.x", 1), "oaf/builtin")}, [_described("t.x", "read", "acme/x")]) == {}
    )
