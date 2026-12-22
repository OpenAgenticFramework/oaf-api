# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A workflow's trio (``m08_workflows.trio``): the rule, over every catalogue kind, the shipped
starters and the shapes the study found on a running instance. No database."""

import ast
import inspect
from typing import Any

import pytest
from oaf_kernel.contracts.m08_workflows import NodeKindRef, WorkflowGraph
from oaf_kernel.testing.m08_workflows import graph, node
from oaf_kernel.workflows.node_kinds import NODE_KINDS_V1

from oaf_api.m08_workflows import trio as trio_module
from oaf_api.m08_workflows.trio import (
    FIELD,
    INPUTS,
    KIND_ROLES,
    OUTPUTS,
    PROCESSES,
    UNCLASSIFIED,
    Trio,
    parse_stored,
    trio_of,
    trio_of_document,
)
from oaf_api.m08_workflows.types import WorkflowSummary
from tests.starters.test_shipped_starters import SPECS, built, graph_of


def _of(g: WorkflowGraph) -> tuple[str, str, str]:
    found = trio_of(g.nodes, g.edges)
    return found.input, found.process, found.output


def _tool(tool_id: str, node_id: str) -> Any:
    return node(f"tool.call:{node_id}", tool={"tool_id": tool_id, "schema_version": 1})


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
    assert _of(graph([f"{slug}:start"])) == (expected, UNCLASSIFIED, UNCLASSIFIED)


@pytest.mark.parametrize(("slug", "expected"), sorted(PROCESS_KINDS.items()))
def test_each_step_is_its_process(slug: str, expected: str) -> None:
    assert _of(_chain("trigger.manual:start", f"{slug}:step")) == (
        "manual",
        expected,
        UNCLASSIFIED,
    )


@pytest.mark.parametrize(("slug", "expected"), sorted(OUTPUT_KINDS.items()))
def test_each_output_kind_is_its_output(slug: str, expected: str) -> None:
    assert _of(_chain("trigger.manual:start", f"{slug}:out")) == (
        "manual",
        UNCLASSIFIED,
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
        ({"kind": "somebody.new_thing"}, UNCLASSIFIED),
        (None, UNCLASSIFIED),
    ],
)
def test_a_watcher_is_its_source(source: Any, expected: str) -> None:
    assert _of(graph([node("trigger.watcher:w", source=source)]))[0] == expected


@pytest.mark.parametrize(
    ("tool_id", "expected"),
    [
        ("gmail.send", (UNCLASSIFIED, "notify")),
        ("email.send", (UNCLASSIFIED, "notify")),
        ("files.save_artifact", (UNCLASSIFIED, "document")),
        ("memory.save", (UNCLASSIFIED, "record")),
        ("http.request", (UNCLASSIFIED, "external")),
        ("calendar.create_event", (UNCLASSIFIED, "external")),
        ("github.create_issue", (UNCLASSIFIED, "external")),
        ("github.comment", (UNCLASSIFIED, "external")),
        # Built-ins the contract does not name are a tool step.
        ("files.write", ("tool", UNCLASSIFIED)),
        ("git.open_pull_request", ("tool", UNCLASSIFIED)),
        ("memory.read", (UNCLASSIFIED, UNCLASSIFIED)),
        ("http.get", ("tool", UNCLASSIFIED)),
        ("serpapi.search", ("tool", UNCLASSIFIED)),
        ("acme.anything_new", ("tool", UNCLASSIFIED)),
    ],
)
def test_a_tool_call_is_by_its_tool(tool_id: str, expected: tuple[str, str]) -> None:
    assert _of(_chain("trigger.manual:start", _tool(tool_id, "t")))[1:] == expected


@pytest.mark.parametrize(
    ("package", "expected"),
    [
        (None, (UNCLASSIFIED, "notify")),
        ("oaf/builtin", (UNCLASSIFIED, "notify")),
        ("acme/mail", ("tool", UNCLASSIFIED)),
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
        "tool" if package == "acme/mail" else UNCLASSIFIED
    )


def test_a_tool_call_without_a_readable_tool_is_a_tool_step() -> None:
    odd = node("tool.call:t")
    odd.settings["tool"] = "not an object"
    assert _of(_chain("trigger.manual:start", odd))[1] == "tool"


# --- the priorities ------------------------------------------------------------------------------


def test_trio_order_rules() -> None:
    """Contract M08 section 7 (OpenAgenticFramework#193)."""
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
    # A graph with only a trigger: PROCESS and OUTPUT unclassified.
    assert _of(graph(["trigger.webhook:hook"]))[1:] == (UNCLASSIFIED, UNCLASSIFIED)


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
        UNCLASSIFIED,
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
    assert _of(mid)[1:] == ("transform", UNCLASSIFIED)


def test_stop_with_error_and_an_unknown_kind_say_nothing() -> None:
    stray = node("data.code:x").model_copy(update={"kind": NodeKindRef(slug="acme.new", version=1)})
    g = _chain("trigger.manual:start", "logic.stop_error:fail")
    assert _of(g) == ("manual", UNCLASSIFIED, UNCLASSIFIED)
    assert trio_of([stray], []) == Trio(
        input=UNCLASSIFIED, process=UNCLASSIFIED, output=UNCLASSIFIED
    )


def test_an_empty_graph_is_unclassified_in_every_slot() -> None:
    assert _of(graph([])) == (UNCLASSIFIED, UNCLASSIFIED, UNCLASSIFIED)


# --- the shapes the study found on a running instance (morph report section 4) -------------------


def test_a_blank_hooks_draft_says_its_input_and_nothing_else() -> None:
    """'UX Test Blank Hooks': a webhook trigger alone."""
    assert _of(graph(["trigger.webhook:hook"])) == ("api", UNCLASSIFIED, UNCLASSIFIED)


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
        input="manual", process="transform", output=UNCLASSIFIED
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
