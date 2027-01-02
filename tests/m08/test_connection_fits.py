# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A workflow step's connection must fit its tool, at publish and at the test freeze (oaf-api#675,
M08 OpenAgenticFramework#672 item 3).

The kernel suite's own name runs in ``tests/contract/test_m08_real.py``. Every expected answer here
is written out, never computed with ``connection_fits``: these tests are what says the rule is the
one the contract wrote. The first half drives M8 over the stubs (several nodes, what M5 is asked
and as whom); the second over the **real** M5 on the same database, so who may use a connection and
which tenant holds it are M1's and the tenant wall's answers.
"""

import json
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import pytest
from oaf_kernel.context import CredentialKind, TenantContext
from oaf_kernel.contracts.m01_identity import CURRENT_OPERATION, TargetRef
from oaf_kernel.contracts.m08_workflows import GRAPH_REASONS, WorkflowGraph, WorkflowSettings
from oaf_kernel.contracts.m09_orchestrator import ConfirmedCall
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import to_uuid
from oaf_kernel.testing.m08_workflows import graph, node
from pydantic import SecretStr

from oaf_api.m05_tools.catalogue import PostgresToolCatalogue
from oaf_api.m05_tools.types import ConnectionSecret, CreateConnectionRequest, NewConnectionSettings
from oaf_api.m08_workflows.service import USER_CHECKS, PostgresWorkflows
from oaf_api.m08_workflows.types import StartWorkflowTestRunRequest, WorkflowDraftChange
from tests.dbsupport import Install
from tests.m05.harness import RealConnectionsHarness, github_request, http_key_request
from tests.m08.harness import RealWorkflowsHarness

#: The one problem of a misfit at ``call``, as the contract writes it.
MISFIT = {
    "code": "workflow.graph_invalid",
    "reason": "connection_does_not_fit",
    "node_id": "call",
    "edge_index": None,
    "message_key": "graph.connection_does_not_fit",
    "params": {},
}
FITS = "fits"
MAILER = "mail.deliver"


async def _answer(awaitable: Any) -> tuple[str, list[str]]:
    """The refusal's code and the nodes its problems name, or ``fits``."""
    try:
        await awaitable
    except ApiError as exc:
        details = exc.details or {}
        return exc.code, [p["node_id"] for p in details.get("problems", [])]
    return FITS, []


async def _refused(awaitable: Any) -> ApiError:
    try:
        await awaitable
    except ApiError as exc:
        return exc
    raise AssertionError("expected a refusal")


def _call(tool_id: str, connection_id: str | None = None, *, id: str = "call") -> Any:
    settings: dict[str, Any] = {"tool": {"tool_id": tool_id, "schema_version": 1}}
    if connection_id is not None:
        settings["connection_id"] = connection_id
    return node(f"tool.call:{id}", **settings)


def _message(tool_id: str, connection_id: str | None = None, *, id: str = "call") -> Any:
    settings: dict[str, Any] = {
        "tool": {"tool_id": tool_id, "schema_version": 1},
        "to": "a@example.test",
        "subject": "s",
        "body": "b",
    }
    if connection_id is not None:
        settings["connection_id"] = connection_id
    return node(f"output.message:{id}", **settings)


def _hook(*nodes: Any) -> WorkflowGraph:
    return graph(["trigger.webhook:hook", *nodes], [("hook", n.id) for n in nodes])


async def _create(
    h: RealWorkflowsHarness, ctx: TenantContext, *nodes: Any, labels: list[str] | None = None
) -> str:
    settings = None if labels is None else WorkflowSettings(runner_labels=labels)
    return (await h.service.create_workflow(ctx, "wf", graph=_hook(*nodes), settings=settings)).id


async def _publish(
    h: RealWorkflowsHarness,
    ctx: TenantContext,
    wf: str,
    service: PostgresWorkflows | None = None,
    **kw: Any,
) -> Any:
    token = CURRENT_OPERATION.set("publishWorkflow")
    try:
        return await (service or h.service).publish_workflow(ctx, wf, h.revision(wf), **kw)
    finally:
        CURRENT_OPERATION.reset(token)


async def _freeze(
    h: RealWorkflowsHarness,
    ctx: TenantContext,
    wf: str,
    service: PostgresWorkflows | None = None,
) -> str:
    token = CURRENT_OPERATION.set("startWorkflowTestRun")
    try:
        return await (service or h.service).freeze_draft_for_test(ctx, wf)
    finally:
        CURRENT_OPERATION.reset(token)


async def _run_publish(
    h: RealWorkflowsHarness, run: TenantContext, user: TenantContext, wf: str
) -> tuple[tuple[str, list[str]], bool]:
    """The assistant's confirmed publish: its answer, and whether it used the approval."""
    revision = h.revision(wf)
    view = await h.service.approval_view(user, wf, revision)
    call = ConfirmedCall(
        operation_id="publishWorkflow", target_kind="workflow", target_id=wf, revision=revision
    )
    action = h.orchestrator.approve(run, call, view.content_hash)
    answer = await _answer(_publish(h, run, wf, approved_action_id=action))
    return answer, bool(h.orchestrator.actions[action]["used"])


def _frozen_rows(h: RealWorkflowsHarness) -> tuple[int, int]:
    """Versions and test snapshots, of every tenant."""
    row = h.su.execute(
        "SELECT (SELECT count(*) FROM m08_workflows.workflow_versions), "
        "(SELECT count(*) FROM m08_workflows.workflow_test_snapshots)"
    ).fetchone()
    assert row is not None
    return int(row[0]), int(row[1])


def _tool_pins(h: RealWorkflowsHarness, snapshot: str) -> dict[str, tuple[str | None, str, int]]:
    """The tool pins one test snapshot froze, as ``(package, tool, schema version)``."""
    rows = h.su.execute(
        "SELECT frozen FROM m08_workflows.workflow_test_snapshots"
        " WHERE frozen->>'test_snapshot_id' = %s",
        (snapshot,),
    ).fetchall()
    assert len(rows) == 1, snapshot
    frozen = rows[0][0] if isinstance(rows[0][0], dict) else json.loads(rows[0][0])
    return {
        n: (p["package"], p["tool_id"], p["schema_version"])
        for n, p in frozen.get("tool_pins", {}).items()
    }


# --- over the stubs -------------------------------------------------------------------------------


@pytest.fixture
async def harness(install: Install, fresh_db: str) -> AsyncIterator[RealWorkflowsHarness]:
    h = RealWorkflowsHarness(install, fresh_db)
    await h.start()
    try:
        yield h
    finally:
        await h.close()


_HTTP = ("http_api_key", "http_bearer", "http_basic")
#: Every arm of the contract's rule, the answer literal. ``http.get`` and ``http.request`` are the
#: platform's; ``imported`` is an import that took the path tool's name; ``plain.tool`` needs no
#: connection; ``mail.deliver`` needs ``imap_smtp``.
TABLE: list[tuple[str, str, str | None, bool]] = [
    *((tool, "platform", kind, True) for tool in ("http.get", "http.request") for kind in _HTTP),
    *((tool, "platform", None, True) for tool in ("http.get", "http.request")),
    *(
        (tool, "platform", kind, False)
        for tool in ("http.get", "http.request")
        for kind in ("github_token", "imap_smtp", "gmail")
    ),
    *(("http.request", "imported", kind, False) for kind in _HTTP),
    ("http.request", "imported", None, True),
    ("plain.tool", "platform", None, True),
    ("plain.tool", "platform", "http_bearer", False),
    ("plain.tool", "platform", "imap_smtp", False),
    (MAILER, "platform", "imap_smtp", True),
    (MAILER, "platform", None, False),
    (MAILER, "platform", "http_bearer", False),
    (MAILER, "platform", "gmail", False),
]


async def test_each_arm_of_the_rule_is_answered_the_same_at_publish_and_at_the_test_freeze(
    harness: RealWorkflowsHarness,
) -> None:
    """The contract's table, each row on ``tool.call`` **and** ``output.message``, published and
    test-frozen: a misfit writes nothing and carries the one problem, whole; a fit is frozen."""
    assert len(TABLE) == 25
    ana = await harness.context("t1", "session", "builder")
    harness.tools.add("http.get", 1)
    harness.tools.add("plain.tool", 1)
    harness.tools.add(MAILER, 1, connection_kind="imap_smtp")
    for tool_id, whose, kind, fits in TABLE:
        harness.tools.imported.discard(("http.request", 1))
        harness.tools.add("http.request", 1, imported=whose == "imported")
        conn = None if kind is None else harness.connections.add(ana.actor.id, kind=kind)
        for made in (_call(tool_id, conn), _message(tool_id, conn)):
            case = (tool_id, whose, kind, made.kind.slug)
            wf = await _create(harness, ana, made)
            versions, snapshots = _frozen_rows(harness)
            if fits:
                assert (await _publish(harness, ana, wf)).version == 1, case
                assert (await _freeze(harness, ana, wf)).startswith("wfs_"), case
                assert _frozen_rows(harness) == (versions + 1, snapshots + 1), case
                continue
            for refused in (
                await _refused(_publish(harness, ana, wf)),
                await _refused(_freeze(harness, ana, wf)),
            ):
                assert (refused.code, refused.status) == ("workflow.graph_invalid", 400), case
                assert refused.details == {"problems": [MISFIT]}, case
            assert _frozen_rows(harness) == (versions, snapshots), case


async def test_every_misfit_is_answered_together_and_each_thing_is_read_once(
    harness: RealWorkflowsHarness,
) -> None:
    """Two wrong nodes beside two right ones: both are named, in graph order, in one answer. M5 is
    asked once for each tool and each connection, however many nodes name it."""
    ana = await harness.context("t1", "session", "builder")
    harness.tools.add("http.request", 1)
    harness.tools.add(MAILER, 1, connection_kind="imap_smtp")
    http = harness.connections.add(ana.actor.id)
    mail = harness.connections.add(ana.actor.id, kind="imap_smtp")
    wf = await _create(
        harness,
        ana,
        _call("http.request", mail, id="one"),
        _call("http.request", http, id="two"),
        _message(MAILER, http, id="three"),
        _message(MAILER, mail, id="four"),
    )
    expected = ("workflow.graph_invalid", ["one", "three"])
    assert await _answer(_publish(harness, ana, wf)) == expected
    assert harness.tools.described == [("session", "http.request"), ("session", MAILER)]
    assert harness.connections.read == [("session", sorted([mail, http]))]
    assert await _answer(_freeze(harness, ana, wf)) == expected
    assert _frozen_rows(harness) == (0, 0)


async def test_both_ways_to_start_a_test_run_are_refused_and_nothing_is_started(
    harness: RealWorkflowsHarness,
) -> None:
    """``startWorkflowTestRun`` and ``runWorkflowTests`` reach M9 through the one freeze."""
    ana = await harness.context("t1", "session", "builder")
    harness.tools.add(MAILER, 1, connection_kind="imap_smtp")
    wf = await _create(harness, ana, _call(MAILER))
    body = StartWorkflowTestRunRequest(input={})
    refused = await _refused(harness.tests.start_test_run(ana, wf, body))
    assert refused.details == {"problems": [MISFIT]}
    assert harness.m9.started == [] and _frozen_rows(harness) == (0, 0)
    mail = harness.connections.add(ana.actor.id, kind="imap_smtp")
    await harness.service.update_workflow_draft(
        ana, wf, harness.revision(wf), WorkflowDraftChange(graph=_hook(_call(MAILER, mail)))
    )
    assert (await harness.tests.start_test_run(ana, wf, body)).test_snapshot_id.startswith("wfs_")
    assert len(harness.m9.started) == 1


async def test_the_assistants_run_is_answered_as_its_user_and_a_misfit_uses_no_approval(
    harness: RealWorkflowsHarness,
) -> None:
    """The descriptor and the kind are read as the run's user, a session; the misfit is refused
    before the approval is used, and the fitting draft spends its own."""
    ana = await harness.context("t1", "session", "builder")
    run = await harness.assistant(ana)
    harness.tools.add(MAILER, 1, connection_kind="imap_smtp")
    http = harness.connections.add(ana.actor.id)
    mail = harness.connections.add(ana.actor.id, kind="imap_smtp")
    expected: list[tuple[str | None, tuple[str, list[str]]]] = [
        (http, ("workflow.graph_invalid", ["call"])),
        (None, ("workflow.graph_invalid", ["call"])),
        (mail, (FITS, [])),
    ]
    for conn, answer in expected:
        wf = await _create(harness, ana, _call(MAILER, conn))
        assert await _answer(_freeze(harness, run, wf)) == answer
        assert await _run_publish(harness, run, ana, wf) == (answer, answer[0] == FITS)
    assert {kind for kind, _ in harness.tools.described} == {"session"}
    assert {kind for kind, _ in harness.connections.read} == {"session"}


async def test_a_tool_left_out_of_a_test_snapshot_is_not_compared(
    harness: RealWorkflowsHarness,
) -> None:
    """A tool M5 does not have leaves its node unpinned at a test freeze, so there is nothing to
    compare; the same draft is ``tool.version_not_found`` at publish."""
    ana = await harness.context("t1", "session", "builder")
    mail = harness.connections.add(ana.actor.id, kind="imap_smtp")
    wf = await _create(harness, ana, _call("http.request", mail))
    assert (await _freeze(harness, ana, wf)).startswith("wfs_")
    assert (await _answer(_publish(harness, ana, wf)))[0] == "tool.version_not_found"
    harness.tools.add("http.request", 1)
    assert await _answer(_freeze(harness, ana, wf)) == ("workflow.graph_invalid", ["call"])


async def test_publish_says_which_step_holds_the_assistants_own_tool(
    harness: RealWorkflowsHarness, monkeypatch: pytest.MonkeyPatch
) -> None:
    """M5 pins no tool of ``oaf/assistant`` (oaf-api#175). Publish answers its reason beside the
    step, so the refusal is not read as a version that went missing."""
    ana = await harness.context("t1", "session", "builder")
    wf = await _create(harness, ana, _call("agents.list"))

    async def pin_tools(ctx: TenantContext, refs: Any) -> Any:
        details = {"tool_id": refs[0].tool_id, "reason": "assistant_only"}
        raise ApiError("tool.not_found", status=404, details=details)

    monkeypatch.setattr(harness.tools, "pin_tools", pin_tools)
    refused = await _refused(_publish(harness, ana, wf))
    assert (refused.code, refused.details) == (
        "tool.version_not_found",
        {"tool_id": "agents.list", "reason": "assistant_only", "node_id": "call"},
    )


async def test_a_node_that_names_its_tools_package_is_pinned_to_that_package_or_not_at_all(
    harness: RealWorkflowsHarness,
) -> None:
    """The assistant writes the whole ``tool`` setting, package included. It was read as no tool at
    all, so a test froze the node unpinned and the step could not run (found on an install)."""
    ana = await harness.context("t1", "session", "builder")
    harness.tools.add("http.get", 1)
    harness.tools.packages["http.get"] = "oaf/builtin"

    def step(package: str | None) -> Any:
        return node(
            "tool.call:call",
            tool={"package": package, "tool_id": "http.get", "schema_version": 1},
        )

    for package in ("oaf/builtin", None):
        wf = await _create(harness, ana, step(package))
        snapshot = await _freeze(harness, ana, wf)
        assert _tool_pins(harness, snapshot) == {"call": ("oaf/builtin", "http.get", 1)}, package
        version = await _publish(harness, ana, wf)
        pin = version.frozen.tool_pins["call"]
        assert (pin.package, pin.tool_id, pin.schema_version) == ("oaf/builtin", "http.get", 1)

    other = await _create(harness, ana, step("acme/builtin"))
    snapshot = await _freeze(harness, ana, other)
    assert _tool_pins(harness, snapshot) == {}
    assert (await _answer(_publish(harness, ana, other)))[0] == "tool.version_not_found"


async def test_a_descriptor_or_a_kind_m5_will_not_answer_is_never_a_fit(
    harness: RealWorkflowsHarness,
) -> None:
    """Either read refused is the answer, unchanged, at publish and at the test freeze -- the same
    draft publishes when both answer."""
    ana = await harness.context("t1", "session", "builder")
    harness.tools.add("http.request", 1)
    mine = harness.connections.add(ana.actor.id)
    wf = await _create(harness, ana, _call("http.request", mine))

    def refusing(real: Any, name: str, code: str, status: int) -> Any:
        class Refusing:
            def __getattr__(self, attribute: str) -> Any:
                return getattr(real, attribute)

        async def refuse(*_: Any) -> Any:
            raise ApiError(code, status=status)

        out = Refusing()
        setattr(out, name, refuse)
        return out

    for code, status in (
        ("platform.unavailable", 503),
        ("auth.forbidden", 403),
        ("connection.use_forbidden", 403),
        ("connection.not_found", 404),
        ("tool.not_found", 404),
    ):
        for service in (
            harness.build(connections=refusing(harness.connections, "usable_kinds", code, status)),
            harness.build(tools=refusing(harness.tools, "describe_tool", code, status)),
        ):
            assert await _answer(_publish(harness, ana, wf, service)) == (code, [])
            assert await _answer(_freeze(harness, ana, wf, service)) == (code, [])
    assert _frozen_rows(harness) == (0, 0)
    assert (await _publish(harness, ana, wf)).version == 1


async def test_without_m5s_connections_a_node_that_names_none_is_still_compared(
    harness: RealWorkflowsHarness,
) -> None:
    """No connection on the node needs no connection read, so the rule holds with that half of M5
    unbound: a tool that needs one is refused and one that does not is published."""
    ana = await harness.context("t1", "session", "builder")
    harness.tools.add("http.request", 1)
    harness.tools.add(MAILER, 1, connection_kind="imap_smtp")
    service = harness.build(connections=None)
    bare = await _create(harness, ana, _call(MAILER))
    assert await _answer(_publish(harness, ana, bare, service)) == (
        "workflow.graph_invalid",
        ["call"],
    )
    assert await _answer(_freeze(harness, ana, bare, service)) == (
        "workflow.graph_invalid",
        ["call"],
    )
    plain = await _create(harness, ana, _call("http.request"))
    assert (await _publish(harness, ana, plain, service)).version == 1


async def test_the_use_and_runner_checks_come_before_the_fit_check(
    harness: RealWorkflowsHarness,
) -> None:
    """Step 8's own refusals are answered first, and nothing of the connection is read before
    them: a person who may not use a connection is not told its kind is wrong."""
    ana = await harness.context("t1", "session", "builder")
    bob = await harness.context("t1", "session", "builder")
    harness.tools.add("http.request", 1)
    theirs = harness.connections.add(bob.actor.id, kind="imap_smtp")
    wf = await _create(harness, ana, _call("http.request", theirs))
    for attempt in (_publish(harness, ana, wf), _freeze(harness, ana, wf)):
        assert await _answer(attempt) == ("connection.use_forbidden", [])
    boxed = harness.connections.add(ana.actor.id, kind="imap_smtp", enters_box=True)
    remote = await _create(harness, ana, _call("http.request", boxed), labels=["eu-west"])
    for attempt in (_publish(harness, ana, remote), _freeze(harness, ana, remote)):
        assert await _answer(attempt) == ("connection.enters_box_on_remote_runner", [])
    assert harness.connections.read == [] and harness.tools.described == []
    local = await _create(harness, ana, _call("http.request", boxed))
    assert await _answer(_publish(harness, ana, local)) == ("workflow.graph_invalid", ["call"])


async def test_a_draft_save_never_reports_a_misfit_and_the_other_reasons_keep_their_order(
    harness: RealWorkflowsHarness,
) -> None:
    """``connection_does_not_fit`` is publish's and the test freeze's, never ``graph.validate``'s:
    the draft saves with no problem of its own and asks M5 nothing. A draft with another problem
    too is answered with that one alone, as before."""
    ana = await harness.context("t1", "session", "builder")
    harness.tools.add(MAILER, 1, connection_kind="imap_smtp")
    saved = await harness.service.create_workflow(ana, "wf", graph=_hook(_call(MAILER)))
    assert saved.problems == []
    read = await harness.service.get_workflow(ana, saved.id)
    assert read.problems == []
    assert harness.tools.described == [] and harness.connections.read == []
    assert await _answer(_publish(harness, ana, saved.id)) == ("workflow.graph_invalid", ["call"])

    unreachable = graph(
        ["trigger.webhook:hook", _call(MAILER), "data.code:alone"], [("hook", "call")]
    )
    both = (await harness.service.create_workflow(ana, "both", graph=unreachable)).id
    refused = await _refused(_publish(harness, ana, both))
    assert refused.code == "workflow.graph_invalid" and refused.details is not None
    assert [p["reason"] for p in refused.details["problems"]] == ["node_unreachable"]
    assert list(GRAPH_REASONS) == [
        "duplicate_node_id",
        "unknown_node_kind",
        "settings_invalid",
        "no_entry_trigger",
        "trigger_has_input",
        "port_not_found",
        "cycle_outside_loop",
        "respond_paths_conflict",
        "deadline_outcome_not_allowed",
        "expression_invalid",
        "agent_task_missing",
        "agent_input_missing",
        "node_unreachable",
        "connection_does_not_fit",
    ]


async def test_a_version_frozen_before_the_rule_still_rolls_back(
    harness: RealWorkflowsHarness,
) -> None:
    """A frozen version is not re-checked here. Version 1 is frozen while the tool declares no
    kind; the tool then needs one, which stands for a version the rule did not see. A publish of
    the same graph is refused and version 1 still rolls back."""
    ana = await harness.context("t1", "session", "builder")
    harness.tools.add("plain.tool", 1)
    wf = await _create(harness, ana, _call("plain.tool"))
    assert (await _publish(harness, ana, wf)).version == 1
    await harness.service.update_workflow_draft(
        ana, wf, harness.revision(wf), WorkflowDraftChange(name="two")
    )
    assert (await _publish(harness, ana, wf)).version == 2
    harness.tools.kinds[("plain.tool", 1)] = "imap_smtp"
    assert await _answer(_publish(harness, ana, wf)) == ("workflow.graph_invalid", ["call"])
    rolled = await harness.service.rollback_workflow(ana, wf, 1)
    assert rolled.published_version == 1


# --- over the real M5: every caller, every tenant ------------------------------------------------


# The secret values are like nothing another test asserts on: the log masking is the process's, and
# it rewrites a registered value wherever it later appears.
class Real:
    """M8 over the real M5 (connections, catalogue), M3 and M1 on one migrated database."""

    def __init__(self, m05: RealConnectionsHarness, m08: RealWorkflowsHarness) -> None:
        self.m05 = m05
        self.m08 = m08

    async def context(self, tenant: str, kind: CredentialKind = "session") -> TenantContext:
        return await self.m05.context(tenant, kind, "builder")

    async def connection(self, ctx: TenantContext, kind: str) -> str:
        made: CreateConnectionRequest
        if kind == "github_token":
            made = github_request("acme/website", "ghp_planted" + "x" * 30)
        elif kind == "http_api_key":
            made = http_key_request(
                "https://api.example.test", "m08-fit-key-51ab", header_name="X-Key"
            )
        else:
            assert kind == "http_basic"
            made = CreateConnectionRequest(
                name="Weather",
                kind=kind,
                secret=ConnectionSecret(
                    username=SecretStr("m08-fit-user-4c1e"), password=SecretStr("m08-fit-pass-9d27")
                ),
                settings=NewConnectionSettings(base_url="https://api.example.test"),
            )
        created = await self.m05.connections.create(ctx, made)
        assert created.kind == kind
        return created.id

    async def share(self, connection: str, user: TenantContext, *actions: str) -> None:
        await self.m05.m01.share(
            TargetRef(kind="connection", id=connection), user.actor.id, actions
        )

    def assign_every_key(self, ctx: TenantContext, wf: str) -> None:
        """Every restricted connection of the tenant assigned to ``wf``, as its creator would on the
        secret's page: release 2 (OpenAgenticFramework#671 slice 1c) creates the two key kinds
        restricted, and these tests are about the fit, which is decided after the assignment."""
        self.m08.su.execute(
            "INSERT INTO m05_tools.connection_assignments (tenant_id, connection_id, target_kind, "
            "target_id, assigned_by) SELECT tenant_id, id, 'workflow', %s, 'usr_planted' "
            "FROM m05_tools.connections WHERE tenant_id = %s AND assignment_required "
            "ON CONFLICT DO NOTHING",
            (wf, to_uuid(ctx.tenant_id, "ten")),
        )

    async def both(
        self, ctx: TenantContext, wf: str, *, assigned: bool = True
    ) -> tuple[str, list[str]]:
        """Publish's answer, which the test freeze must give too; nothing frozen on a refusal."""
        if assigned:
            self.assign_every_key(ctx, wf)
        before = _frozen_rows(self.m08)
        test = await _answer(_freeze(self.m08, ctx, wf))
        published = await _answer(_publish(self.m08, ctx, wf))
        assert test == published
        grew = 1 if test[0] == FITS else 0
        assert _frozen_rows(self.m08) == (before[0] + grew, before[1] + grew)
        return published


#: A shipped tool that needs a ``github_token``.
GITHUB = "github.get_pull_request_files"


@asynccontextmanager
async def real_modules[R: Real](
    install: Install, fresh_db: str, tmp_path: Path, made: type[R]
) -> AsyncIterator[R]:
    m05 = RealConnectionsHarness(install, fresh_db, tmp_path / "master-keys")
    await m05.start()
    m08 = RealWorkflowsHarness(install, fresh_db, m01=m05.m01)
    await m08.start()
    # ``http.request`` as the platform package ships it: an installed version of ``oaf/builtin``.
    digest = "sha256:" + "b" * 64
    [(package,)] = m08.su.execute(
        "INSERT INTO m05_tools.installation_packages (publisher, name, version, identity_digest, "
        "manifest, archive_object, signature_objects, certificate_objects, signer, installed_by) "
        "VALUES ('oaf', 'builtin', '1.0.0', %s, '{}'::jsonb, 'obj', ARRAY['sig'], ARRAY['cert'], "
        "'{}'::jsonb, 'oaf-migrate') RETURNING id",
        (digest,),
    ).fetchall()
    descriptor = {
        "tool_id": "http.request",
        "name": "HTTP request",
        "schema_version": 1,
        "input_schema": {"type": "object"},
        "output_schema": {"type": "object"},
        "effect": "write_act",
        "source": "extension",
        "package": "oaf/builtin",
        "package_version": "1.0.0",
        "identity_digest": digest,
    }
    m08.su.execute(
        "INSERT INTO m05_tools.installation_tool_versions (tool_id, schema_version, package_id, "
        "publisher, descriptor) VALUES ('http.request', 1, %s, 'oaf', %s::jsonb)",
        (package, json.dumps(descriptor)),
    )
    # As the API process declares it (oaf-api#686).
    m08.m01.registry.declare_user_checks(USER_CHECKS)
    m08.service = m08.build(tools=PostgresToolCatalogue(m05.engine), connections=m05.connections)
    try:
        yield made(m05, m08)
    finally:
        await m08.close()
        await m05.close()


@pytest.fixture
async def real(install: Install, fresh_db: str, tmp_path: Path) -> AsyncIterator[Real]:
    async with real_modules(install, fresh_db, tmp_path, Real) as built:
        yield built


@pytest.mark.parametrize("credential", ["session", "api_key"])
async def test_a_person_and_their_key_are_refused_a_misfit_and_admitted_a_fit(
    real: Real, credential: CredentialKind
) -> None:
    ctx = await real.context("t1", credential)
    made = {
        kind: await real.connection(ctx, kind)
        for kind in ("github_token", "http_api_key", "http_basic")
    }
    misfit = ("workflow.graph_invalid", ["call"])
    expected: list[tuple[str, str | None, tuple[str, list[str]]]] = [
        (GITHUB, "github_token", (FITS, [])),
        (GITHUB, "http_api_key", misfit),
        (GITHUB, "http_basic", misfit),
        (GITHUB, None, misfit),
        ("http.request", "github_token", misfit),
        ("http.request", "http_api_key", (FITS, [])),
        ("http.request", "http_basic", (FITS, [])),
        ("http.request", None, (FITS, [])),
        ("files.list", "http_api_key", misfit),
        ("files.list", None, (FITS, [])),
    ]
    for tool_id, kind, answer in expected:
        conn = None if kind is None else made[kind]
        wf = await _create(real.m08, ctx, _call(tool_id, conn))
        assert await real.both(ctx, wf) == answer, (tool_id, kind)


async def test_the_assistants_run_is_never_admitted_a_misfit_over_the_real_m5(real: Real) -> None:
    """A refused publish leaves the approval unused; a fitting one, under the same run, spends it.

    The run is answered as its user is (oaf-api#686, ``test_assistant_connection_use``): another
    person's connection is ``connection.use_forbidden``, before the fit; her own is compared."""
    ana, bob = await real.context("t1"), await real.context("t1")
    run = await real.m08.assistant(ana)
    http = await real.connection(ana, "http_api_key")
    github = await real.connection(ana, "github_token")
    theirs = await real.connection(bob, "http_api_key")
    expected: list[tuple[str, str | None, tuple[str, list[str]]]] = [
        (GITHUB, http, ("workflow.graph_invalid", ["call"])),
        (GITHUB, theirs, ("connection.use_forbidden", [])),
        (GITHUB, None, ("workflow.graph_invalid", ["call"])),
        (GITHUB, github, (FITS, [])),
        ("http.request", None, (FITS, [])),
    ]
    for tool_id, conn, answer in expected:
        wf = await _create(real.m08, ana, _call(tool_id, conn))
        real.assign_every_key(ana, wf)  # her key, assigned (release 2); bob's is refused for use
        assert await _answer(_freeze(real.m08, run, wf)) == answer
        assert await _run_publish(real.m08, run, ana, wf) == (answer, answer[0] == FITS)


@pytest.mark.parametrize("credential", ["delegation", "job"])
async def test_a_delegation_and_a_job_publish_and_test_nothing_whatever_fits(
    real: Real, credential: CredentialKind
) -> None:
    """M8 admits neither to publish or to the test freeze, so the fitting workflow is refused to
    them exactly as the misfit is, and M5 is never reached."""
    ana = await real.context("t1")
    github = await real.connection(ana, "github_token")
    caller = await real.m05.context("t1", credential)
    assert caller.credential == credential
    for conn in (github, None):
        wf = await _create(real.m08, ana, _call(GITHUB, conn))
        assert await real.both(caller, wf) == ("auth.credential_kind_not_accepted", [])
    # The same two drafts, under the person: one fits and one does not.
    wf = await _create(real.m08, ana, _call(GITHUB, github))
    assert await real.both(ana, wf) == (FITS, [])


async def test_a_person_cannot_publish_or_test_with_a_connection_they_may_not_use(
    real: Real,
) -> None:
    """Bob's connection, Ana's workflow, and the answer is M1's at each step of sharing. Fitting
    or not, ``connection.use_forbidden`` until she holds ``connection.use``; only then is the fit
    decided. An API key is refused the same way."""
    ana, bob = await real.context("t1"), await real.context("t1")
    key = await real.context("t1", "api_key")
    fitting = await real.connection(bob, "github_token")
    unfit = await real.connection(bob, "http_api_key")
    forbidden = ("connection.use_forbidden", [])
    for conn in (fitting, unfit):
        for caller in (ana, key):
            wf = await _create(real.m08, caller, _call(GITHUB, conn))
            assert await real.both(caller, wf) == forbidden
        await real.share(conn, ana, "connection.read")
        wf = await _create(real.m08, ana, _call(GITHUB, conn))
        assert await real.both(ana, wf) == forbidden, "read is not use"
        await real.share(conn, ana, "connection.use")
        expected = (FITS, []) if conn == fitting else ("workflow.graph_invalid", ["call"])
        assert await real.both(ana, wf) == expected


async def test_use_without_read_is_enough_and_only_the_fit_decides(real: Real) -> None:
    """Seeing a connection's settings and using it are separate permissions (6.1). A share of
    ``connection.use`` alone binds a connection that fits, is refused one that does not with the
    fit's own answer, and still cannot read the connection; once the share is gone, so is the use.
    Ana never sees the connection, so nothing but the kind's fit was told to her."""
    ana, bob = await real.context("t1"), await real.context("t1")
    for kind, answer in (
        ("github_token", (FITS, [])),
        ("http_api_key", ("workflow.graph_invalid", ["call"])),
    ):
        conn = await real.connection(bob, kind)
        wf = await _create(real.m08, ana, _call(GITHUB, conn))
        assert await real.both(ana, wf) == ("connection.use_forbidden", [])
        await real.share(conn, ana, "connection.use")
        assert await real.both(ana, wf) == answer
        assert (await _answer(real.m05.connections.get_connection(ana, conn)))[0] == (
            "auth.forbidden"
        )
        assert (await _answer(real.m05.connections.get(ana, conn)))[0] == "auth.forbidden"
        await real.m05.m01.unshare(TargetRef(kind="connection", id=conn), ana.actor.id)
        assert await real.both(ana, wf) == ("connection.use_forbidden", [])


async def test_the_kind_read_answers_only_the_kind_and_only_to_who_may_use_it(
    real: Real,
) -> None:
    """M5's ``usable_kinds`` by itself, since M8 asks ``check_usable`` first: it decides
    ``connection.use`` again for itself. A read share, another tenant, a run, a job and a
    delegation are told nothing."""
    ana, bob, eve = await real.context("t1"), await real.context("t1"), await real.context("t2")
    conn = await real.connection(bob, "github_token")
    other = await real.connection(bob, "http_api_key")
    kinds = real.m05.connections.usable_kinds
    assert await kinds(bob, [conn, other, conn]) == {conn: "github_token", other: "http_api_key"}
    assert await kinds(bob, []) == {}
    assert await _answer(kinds(ana, [conn])) == ("connection.use_forbidden", [])
    await real.share(conn, ana, "connection.read")
    assert await _answer(kinds(ana, [conn])) == ("connection.use_forbidden", [])
    await real.share(conn, ana, "connection.use")
    assert await kinds(ana, [conn]) == {conn: "github_token"}
    # One she may not use refuses the whole answer.
    assert await _answer(kinds(ana, [conn, other])) == ("connection.use_forbidden", [])
    assert await _answer(kinds(eve, [conn])) == ("connection.not_found", [])
    run = await real.m05.run_context("t1", [conn])
    job = await real.m05.context("t1", "job")
    for caller in (run, job):
        assert await _answer(kinds(caller, [conn])) == ("auth.credential_kind_not_accepted", [])
    delegated = await real.m05.context("t1", "delegation")
    assert await _answer(kinds(delegated, [conn])) == ("connection.use_forbidden", [])


async def test_another_tenants_connection_is_not_found_whether_or_not_it_fits(
    real: Real,
) -> None:
    """The wall: tenant 2 naming tenant 1's connection reads what an unknown one reads, so neither
    its kind nor its existence is told. An admin of tenant 2 is no different."""
    ana = await real.context("t1")
    eve = await real.context("t2")
    owner = await real.m05.context("t2", "session", "admin")
    assert eve.tenant_id != ana.tenant_id
    for kind in ("github_token", "http_api_key"):
        conn = await real.connection(ana, kind)
        for caller in (eve, owner):
            wf = await _create(real.m08, caller, _call(GITHUB, conn))
            assert await real.both(caller, wf) == ("connection.not_found", [])
    # Tenant 2's own connection of the same kind is admitted, and tenant 1's still is to tenant 1.
    own = await real.connection(eve, "github_token")
    wf = await _create(real.m08, eve, _call(GITHUB, own))
    assert await real.both(eve, wf) == (FITS, [])
    mine = await real.connection(ana, "github_token")
    wf = await _create(real.m08, ana, _call(GITHUB, mine))
    assert await real.both(ana, wf) == (FITS, [])


async def test_an_unassigned_key_is_refused_before_the_fit_is_compared(real: Real) -> None:
    """Release 2 (OpenAgenticFramework#671 slice 1c): an ``http_api_key`` made now is restricted,
    and ``check_usable`` (use, then the assignment) runs before the fit, so a misfitting key that is
    not assigned to the workflow is ``connection.not_assigned``, naming it; assigned, the same
    workflow is the misfit it is, and a fitting one passes."""
    ana = await real.context("t1")
    key = await real.connection(ana, "http_api_key")
    for tool_id, fitted in (
        (GITHUB, ("workflow.graph_invalid", ["call"])),
        ("http.request", (FITS, [])),
    ):
        wf = await _create(real.m08, ana, _call(tool_id, key))
        assert await real.both(ana, wf, assigned=False) == ("connection.not_assigned", []), tool_id
        assert await real.both(ana, wf) == fitted, tool_id


async def test_tool_nodes_pinned_to_two_copies_of_a_package_are_pinned_together(
    harness: RealWorkflowsHarness, monkeypatch: pytest.MonkeyPatch
) -> None:
    """oaf-api#230: a run mounts every node's packages in one box. M5 is asked for one node at a
    time, and alone each tool is pinned to the copy it came with; asked for both, M5 answers pins
    that fit one box, or refuses them. Publish and the test freeze both take that answer."""
    ana = await harness.context("t1", "session", "builder")
    came_with = {"http.get": "0.1.5", "web.fetch": "0.1.8"}
    for tool_id in came_with:
        harness.tools.add(tool_id, 1)
        harness.tools.packages[tool_id] = "oaf/builtin"
    alone, clash = harness.tools.pin_tools, False

    async def pin_tools(ctx: Any, refs: list[Any]) -> list[Any]:
        if clash and len(refs) > 1:
            raise ApiError("package.version_conflict", status=409, details={"package": "p"})
        newest = max(came_with[r.tool_id] for r in refs)
        return [
            p.model_copy(update={"package_version": newest, "identity_digest": f"sha256:{newest}"})
            for p in await alone(ctx, refs)
        ]

    monkeypatch.setattr(harness.tools, "pin_tools", pin_tools)
    steps = [
        node(f"tool.call:{name}", tool={"tool_id": tool_id, "schema_version": 1})
        for name, tool_id in (("get", "http.get"), ("fetch", "web.fetch"))
    ]
    wf = await _create(harness, ana, *steps)

    snapshot = await _freeze(harness, ana, wf)
    frozen = harness.su.execute(
        "SELECT frozen -> 'tool_pins' FROM m08_workflows.workflow_test_snapshots"
    ).fetchone()[0]
    assert snapshot.startswith("wfs_")
    assert {k: (p["tool_id"], p["package_version"]) for k, p in frozen.items()} == {
        "get": ("http.get", "0.1.8"),
        "fetch": ("web.fetch", "0.1.8"),
    }
    published = (await _publish(harness, ana, wf)).frozen.tool_pins
    assert {k: (p.tool_id, p.package_version) for k, p in published.items()} == {
        "get": ("http.get", "0.1.8"),
        "fetch": ("web.fetch", "0.1.8"),
    }

    clash = True
    other = await _create(harness, ana, *steps)
    assert (await _answer(_freeze(harness, ana, other)))[0] == "package.version_conflict"
    assert (await _answer(_publish(harness, ana, other)))[0] == "package.version_conflict"
