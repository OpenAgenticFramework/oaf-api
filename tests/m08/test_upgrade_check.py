# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Node-kind pins and M8's pre-upgrade compatibility check (oaf-api#61).

The pure half (``problems_of``) runs without a database. The rest runs the real M8 on a migrated
database and the check as M17's command runs it: as ``oaf_maint``, with no credential (R6), over
every tenant's rows. The dry-run database is this test's database; the test runs are
``ScriptedTestRuns`` (``tests/m08/harness.py``), standing in for M17's runner of the dry run.
"""

from collections.abc import AsyncIterator
from typing import Any

import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m01_identity import CURRENT_OPERATION
from oaf_kernel.contracts.m08_workflows import (
    CompatibilityProblem,
    FrozenWorkflow,
    NewerNodeKind,
    PlatformRelease,
    WorkflowGraph,
    WorkflowVersionRef,
)
from oaf_kernel.definitions import ToolPin
from oaf_kernel.testformat import ExactFields, TestCase
from oaf_kernel.testing.m08_workflows import graph, node
from oaf_kernel.workflows.node_kinds import CATALOGUE_V1, NodeKindCatalogue

from oaf_api.m08_workflows.upgrade import problems_of
from tests.dbsupport import Install
from tests.imported_tools import plant_imported
from tests.m08.harness import RealWorkflowsHarness

#: Every kind the running release ships, as M17 would offer it: nothing missing.
EVERY_KIND = frozenset(str(k.ref) for k in CATALOGUE_V1)
#: A tenant that imported no tool.
NONE: frozenset[tuple[str, int]] = frozenset()


def _frozen(**kw: Any) -> FrozenWorkflow:
    fields: dict[str, Any] = {
        "workflow_id": "wf_0123456789abcdef0123456789abcdef",
        "version": 3,
        "test_snapshot_id": None,
        "name": "wf",
        "nodes": [node("trigger.webhook:hook"), node("data.filter:f")],
        "edges": [],
        "settings": {},
        "agent_pins": {},
        "workflow_pins": {},
        "error_workflow": None,
        "tool_pins": {},
        "bound_connections": [],
        "expression_language_version": "cel-1",
        "workflow_image_version": "box-1",
        "content_hash": "0" * 64,
        **kw,
    }
    return FrozenWorkflow.model_validate(fields)


def _tool(tool_id: str, version: int, package: str | None = None) -> ToolPin:
    return ToolPin(
        package=package,
        package_version=None if package is None else "1.0.0",
        tool_id=tool_id,
        schema_version=version,
        identity_digest=None if package is None else "sha256:" + "a" * 64,
    )


# --- the pure check -------------------------------------------------------------------------------


def test_problems_name_each_missing_pin_once_with_its_version() -> None:
    frozen = _frozen(
        nodes=[node("trigger.webhook:hook"), node("data.filter:a"), node("data.filter:b")],
        tool_pins={"a": _tool("http.request", 2), "b": _tool("http.request", 2)},
    )
    release = PlatformRelease(
        version="next",
        node_kinds=frozenset({"trigger.webhook@1"}),
        expression_language_versions=frozenset({"cel-2"}),
        workflow_image_versions=frozenset({"box-2"}),
    )
    assert [
        (p.workflow_id, p.version, p.kind, p.ref) for p in problems_of(frozen, release, NONE)
    ] == [
        (frozen.workflow_id, 3, "node_kind_missing", "data.filter@1"),
        (frozen.workflow_id, 3, "tool_missing", "http.request@2"),
        (frozen.workflow_id, 3, "expression_version_missing", "cel-1"),
        (frozen.workflow_id, 3, "image_missing", "box-1"),
    ]


def test_a_release_that_does_not_say_reports_no_language_or_image() -> None:
    """``None`` is "the release does not say" (the kernel's ``PlatformRelease``): nothing is
    reported for that kind, where an empty set reports the version."""
    frozen = _frozen()
    silent = PlatformRelease(version="next", node_kinds=EVERY_KIND)
    assert problems_of(frozen, silent, NONE) == []
    empty = silent.model_copy(
        update={"expression_language_versions": frozenset(), "workflow_image_versions": frozenset()}
    )
    assert {p.kind for p in problems_of(frozen, empty, NONE)} == {
        "expression_version_missing",
        "image_missing",
    }


def test_a_packaged_tool_is_the_tenants_and_never_missing_from_a_release() -> None:
    frozen = _frozen(tool_pins={"a": _tool("crm.lookup", 1, package="acme/crm")})
    assert problems_of(frozen, PlatformRelease(version="next", node_kinds=EVERY_KIND), NONE) == []


# --- over the database ----------------------------------------------------------------------------


@pytest.fixture
async def harness(install: Install, fresh_db: str) -> AsyncIterator[RealWorkflowsHarness]:
    h = RealWorkflowsHarness(install, fresh_db)
    await h.start()
    try:
        yield h
    finally:
        await h.close()


def _hook(*rest: Any) -> WorkflowGraph:
    ids = [n.split(":")[1] if isinstance(n, str) else n.id for n in rest]
    return graph(["trigger.webhook:hook", *rest], [("hook", i) for i in ids])


async def _published(h: RealWorkflowsHarness, ctx: TenantContext, g: WorkflowGraph) -> str:
    wf = (await h.service.create_workflow(ctx, "wf", graph=g)).id
    token = CURRENT_OPERATION.set("publishWorkflow")
    try:
        await h.service.publish_workflow(ctx, wf, h.revision(wf))
    finally:
        CURRENT_OPERATION.reset(token)
    return wf


def _of(problems: list[CompatibilityProblem], wf: str) -> set[tuple[int, str, str]]:
    return {(p.version, p.kind, p.ref) for p in problems if p.workflow_id == wf}


async def test_published_workflow_stays_on_old_node_kind_version_after_catalogue_gains_v2(
    harness: RealWorkflowsHarness,
) -> None:
    """A version pins ``data.filter@1``; the installed catalogue gains ``@2``. The frozen graph
    keeps ``@1``, ``@2`` is offered and never applied, and a release that drops ``@1`` makes the
    check list the workflow that pins it (the ticket's *Done when*)."""
    ana = await harness.context("t1", "session", "builder")
    wf = await _published(harness, ana, _hook("data.filter:f"))
    filter_v1 = CATALOGUE_V1.get("data.filter", 1)
    assert filter_v1 is not None
    gained: NodeKindCatalogue = CATALOGUE_V1.with_kinds(
        [filter_v1.model_copy(update={"version": 2})]
    )
    harness.service = harness.build(catalogue=gained)

    frozen = await harness.service.get_frozen(ana, WorkflowVersionRef(workflow_id=wf, version=1))
    assert frozen.node("f").kind.version == 1
    token = CURRENT_OPERATION.set("getWorkflowNewerVersions")
    try:
        offers = await harness.service.newer_versions_of(ana, wf)
    finally:
        CURRENT_OPERATION.reset(token)
    assert offers.node_kinds == [
        NewerNodeKind(slug="data.filter", pinned_version=1, newest_version=2)
    ]

    keeps = PlatformRelease(version="next", node_kinds=frozenset(str(k.ref) for k in gained))
    assert _of(await harness.upgrade_check().check_upgrade_compatibility(keeps), wf) == set()
    drops = PlatformRelease(
        version="next", node_kinds=frozenset(str(k.ref) for k in gained) - {"data.filter@1"}
    )
    assert _of(await harness.upgrade_check().check_upgrade_compatibility(drops), wf) == {
        (1, "node_kind_missing", "data.filter@1")
    }


async def test_upgrade_check_reports_missing_node_kind_or_tool(
    harness: RealWorkflowsHarness,
) -> None:
    ana = await harness.context("t1", "session", "builder")
    harness.tools.add("http.request", 1)
    wf = await _published(harness, ana, _hook("tool.call:call"))
    check = harness.upgrade_check()
    full = PlatformRelease(
        version="next", node_kinds=EVERY_KIND, tools=frozenset({("http.request", 1)})
    )
    assert _of(await check.check_upgrade_compatibility(full), wf) == set()
    short = PlatformRelease(version="next", node_kinds=EVERY_KIND - {"tool.call@1"})
    assert _of(await check.check_upgrade_compatibility(short), wf) == {
        (1, "node_kind_missing", "tool.call@1"),
        (1, "tool_missing", "http.request@1"),
    }


def _calls(tool_id: str, version: int) -> WorkflowGraph:
    return _hook(node("tool.call:call", tool={"tool_id": tool_id, "schema_version": version}))


@pytest.mark.parametrize("source", ["openapi", "mcp"])
async def test_an_imported_tool_is_looked_for_in_its_own_tenant(
    harness: RealWorkflowsHarness, source: str
) -> None:
    """No release ships an imported tool, so the check asks the tenant's own versions
    (oaf-api#193). Another tenant's import does not count, nor another version, and a built-in
    tool the release dropped is still reported."""
    ana = await harness.context("t1", "session", "builder")
    bea = await harness.context("t2", "session", "builder")
    harness.tools.add("opi_x.get_pet", 2, imported=True)
    harness.tools.add("http.request", 1)
    mine = await _published(harness, ana, _calls("opi_x.get_pet", 2))
    theirs = await _published(harness, bea, _calls("opi_x.get_pet", 2))
    builtin = await _published(harness, ana, _calls("http.request", 1))
    plant_imported(harness.su, ana, "opi_x.get_pet", 2, source=source)
    plant_imported(harness.su, bea, "opi_x.get_pet", 1, source=source)

    release = PlatformRelease(version="next", node_kinds=EVERY_KIND)
    problems = await harness.upgrade_check().check_upgrade_compatibility(release)
    assert _of(problems, mine) == set()
    assert _of(problems, theirs) == {(1, "tool_missing", "opi_x.get_pet@2")}
    assert _of(problems, builtin) == {(1, "tool_missing", "http.request@1")}


async def test_upgrade_check_reads_every_tenant_every_version_and_skips_deleted(
    harness: RealWorkflowsHarness,
) -> None:
    """No credential and no tenant: every tenant's versions, a stopped workflow's included (they
    stay runnable where pinned), every version of a republished one, and none of a deleted
    workflow's (they never run again)."""
    ana = await harness.context("t1", "session", "builder")
    bea = await harness.context("t2", "session", "builder")
    mine = await _published(harness, ana, _hook("data.filter:f"))
    theirs = await _published(harness, bea, _hook("data.filter:f"))
    stopped = await _published(harness, ana, _hook("data.filter:f"))
    await harness.service.stop_workflow(ana, stopped)
    await harness.service.acquire_lock(ana, stopped)
    token = CURRENT_OPERATION.set("publishWorkflow")
    try:
        await harness.service.publish_workflow(ana, stopped, harness.revision(stopped))
    finally:
        CURRENT_OPERATION.reset(token)
    await harness.service.stop_workflow(ana, stopped)
    gone = await _published(harness, ana, _hook("data.filter:f"))
    await harness.service.delete_workflow(ana, gone)

    release = PlatformRelease(version="next", node_kinds=EVERY_KIND - {"data.filter@1"})
    problems = await harness.upgrade_check().check_upgrade_compatibility(release)
    missing = (1, "node_kind_missing", "data.filter@1")
    assert _of(problems, mine) == {missing}
    assert _of(problems, theirs) == {missing}
    assert _of(problems, stopped) == {missing, (2, "node_kind_missing", "data.filter@1")}
    assert _of(problems, gone) == set()


async def test_upgrade_check_reports_language_and_image_the_release_drops(
    harness: RealWorkflowsHarness,
) -> None:
    ana = await harness.context("t1", "session", "builder")
    wf = await _published(harness, ana, _hook())
    frozen = await harness.service.get_frozen(ana, WorkflowVersionRef(workflow_id=wf, version=1))
    release = PlatformRelease(
        version="next",
        node_kinds=EVERY_KIND,
        expression_language_versions=frozenset({"some-other-language"}),
        workflow_image_versions=frozenset({frozen.workflow_image_version}),
    )
    assert _of(await harness.upgrade_check().check_upgrade_compatibility(release), wf) == {
        (1, "expression_version_missing", frozen.expression_language_version)
    }


async def test_upgrade_check_runs_every_workflows_tests_and_lists_failures(
    harness: RealWorkflowsHarness,
) -> None:
    """Every test of every published workflow runs against its current version; failures are
    listed, never raised, and a run that cannot answer is a listed failure too. A draft's tests
    are not run: nothing of it is published to break."""
    ana = await harness.context("t1", "session", "builder")
    bea = await harness.context("t2", "session", "builder")
    case = TestCase(input={}, assertions=[ExactFields(fields={"ok": True})])
    good = await _published(harness, ana, _hook())
    bad = await _published(harness, bea, _hook())
    broken = await _published(harness, ana, _hook())
    draft = (await harness.service.create_workflow(ana, "draft", graph=_hook())).id
    passing = harness.plant_test(ana, good, case, output={"ok": True})
    failing = harness.plant_test(bea, bad, case, output={"ok": False})
    unanswered = harness.plant_test(ana, broken, case, output={"ok": True})
    harness.plant_test(ana, draft, case, output={"ok": False})
    harness.test_runs.failing.add(broken)

    check = harness.upgrade_check()
    problems = await check.check_upgrade_compatibility(
        PlatformRelease(version="next", node_kinds=EVERY_KIND)
    )
    assert problems == []
    assert check.failing_tests(good) == []
    assert check.failing_tests(bad) == [failing]
    assert check.failing_tests(broken) == [unanswered]
    assert check.failing_tests(draft) == []
    by_test = {r.test_id: r for r in check.test_results}
    assert set(by_test) == {passing, failing, unanswered}
    assert by_test[passing].passed and by_test[passing].version == 1
    assert by_test[failing].error is None
    assert by_test[unanswered].error == "run_failed"
