# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``migrateWorkflowGeneration`` (contract M08 *Amendments (2026-12-10, OpenAgenticFramework#35)*
section 7's five names, and the rules around them).

The real M8, M6, M1 and M13 on a migrated database; generations are recorded by the real release
step on the migrate login and read by the real M05 reader. Published versions are made by the real
``publishWorkflow`` and then given their generation and the ``oaf`` copy of their tool pin by the
superuser, as M06's migration tests do. M9 is the harness's ``StubTestRuns``.
"""

import asyncio
import json
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m01_identity import CURRENT_OPERATION
from oaf_kernel.contracts.m05_tools import PlatformPackage
from oaf_kernel.contracts.m07_engines import EngineDescriptor
from oaf_kernel.contracts.m08_workflows import (
    WorkflowGraph,
    WorkflowSettings,
    WorkflowVersionRef,
)
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import to_uuid
from oaf_kernel.pagination import PageParams
from oaf_kernel.testformat import Contains
from oaf_kernel.testing.m08_workflows import graph, node
from sqlalchemy.ext.asyncio import AsyncEngine

from oaf_api.db.login import login_engine
from oaf_api.m05_tools.release_generations import (
    PostgresReleaseGenerations,
    record_release_generation,
)
from oaf_api.m08_workflows.migrate import WorkflowMigrations
from oaf_api.m08_workflows.types import WorkflowTestCreate
from tests.dbsupport import Install, clear_release_generations
from tests.m06.harness import MINIMAL, STUB_MODEL, STUB_PROVIDER
from tests.m08.harness import RealWorkflowsHarness

ROOT = Path(__file__).resolve().parents[2]

MINIMAL_11 = MINIMAL.model_copy(update={"version": "1.1.0", "image_digest": "sha256:" + "d" * 64})
#: A newer minimal that no longer takes ``max_turns``.
MINIMAL_20_BARE = MINIMAL.model_copy(
    update={
        "version": "2.0.0",
        "image_digest": "sha256:" + "e" * 64,
        "supported_settings": frozenset(),
    }
)
TOOL = "http.get"
MODEL = {"provider_id": STUB_PROVIDER, "model_name": STUB_MODEL}


def _engines(*descriptors: EngineDescriptor) -> dict[str, Any]:
    return {"engines": [d.model_dump(mode="json") for d in descriptors]}


def _package(su: Any, version: str, digest_byte: str, tools: dict[str, int]) -> PlatformPackage:
    digest = "sha256:" + digest_byte * 64
    manifest = {"tools": [{"name": n, "schema_version": v} for n, v in tools.items()]}
    su.execute(
        "INSERT INTO m05_tools.installation_packages (publisher, name, version, identity_digest, "
        "manifest, archive_object, signature_objects, certificate_objects, installed_by, signer) "
        "VALUES ('oaf', 'builtin', %s, %s, %s, 'obj', '{sig}', '{cert}', 'test', '{}')",
        (version, digest, json.dumps(manifest)),
    )
    return PlatformPackage(publisher="oaf", name="builtin", version=version, identity_digest=digest)


class World:
    """G1 (minimal 1.0.0, builtin 1.0.0), G2 (current: minimal 1.0.0 and 1.1.0, builtin 1.1.0);
    G3 (minimal 2.0.0 without ``max_turns``, a builtin copy without ``http.get``) on demand."""

    def __init__(self, harness: RealWorkflowsHarness, owner: AsyncEngine) -> None:
        self.harness = harness
        self.owner = owner
        self.migrations = WorkflowMigrations(
            harness.service, PostgresReleaseGenerations(harness.engine), runs=harness.m9
        )
        self.g1 = ""
        self.g2 = ""
        self.b1: PlatformPackage
        self.b2: PlatformPackage

    async def build(self) -> None:
        su = self.harness.su
        self.b1 = _package(su, "1.0.0", "1", {TOOL: 1})
        self.b2 = _package(su, "1.1.0", "2", {TOOL: 1})
        self.g1 = (
            await record_release_generation(self.owner, _engines(MINIMAL), [self.b1])
        ).generation
        self.g2 = (
            await record_release_generation(self.owner, _engines(MINIMAL, MINIMAL_11), [self.b2])
        ).generation

    async def g3(self) -> str:
        bare = _package(self.harness.su, "2.0.0", "3", {"http.other": 1})
        return (
            await record_release_generation(self.owner, _engines(MINIMAL_20_BARE), [bare])
        ).generation


@pytest.fixture
async def harness(install: Install, fresh_db: str) -> AsyncIterator[RealWorkflowsHarness]:
    h = RealWorkflowsHarness(install, fresh_db)
    await h.start()
    try:
        yield h
    finally:
        await h.close()


@pytest.fixture
async def world(
    harness: RealWorkflowsHarness, install: Install, fresh_db: str
) -> AsyncIterator[World]:
    # The template's current test generation is not one of this world's.
    clear_release_generations(fresh_db)
    owner = login_engine(install.url("oaf_owner", fresh_db))
    made = World(harness, owner)
    try:
        await made.build()
        yield made
    finally:
        await owner.dispose()


def _hook(*rest: Any, edges: Any = None) -> WorkflowGraph:
    nodes = ["trigger.webhook:hook", *rest]
    ids = [n.id if not isinstance(n, str) else n.split(":")[1] for n in rest]
    return graph(nodes, edges if edges is not None else [("hook", i) for i in ids])


async def _publish(h: RealWorkflowsHarness, ctx: TenantContext, wf: str) -> Any:
    token = CURRENT_OPERATION.set("publishWorkflow")
    try:
        return await h.service.publish_workflow(ctx, wf, h.revision(wf))
    finally:
        CURRENT_OPERATION.reset(token)


def _plant(world: World, wf: str, version: int, generation: str, package: PlatformPackage) -> None:
    """The version on ``generation``, its tool pin on ``package`` (superuser, triggers off)."""
    su = world.harness.su
    row = world.harness.row_id(wf)
    found = su.execute(
        "SELECT frozen FROM m08_workflows.workflow_versions "
        "WHERE workflow_id = %s AND version = %s",
        (row, version),
    ).fetchone()
    assert found is not None
    frozen = dict(found[0])
    frozen["release_generation"] = generation
    for pin in (frozen.get("tool_pins") or {}).values():
        if pin.get("package") == "oaf/builtin":
            pin["package_version"] = package.version
            pin["identity_digest"] = package.identity_digest
    with su.transaction():
        su.execute("SET LOCAL session_replication_role = replica")
        su.execute(
            "UPDATE m08_workflows.workflow_versions SET frozen = %s, release_generation = %s "
            "WHERE workflow_id = %s AND version = %s",
            (json.dumps(frozen), generation, row, version),
        )


def _stored(world: World, wf: str, version: int) -> dict[str, Any]:
    found = world.harness.su.execute(
        "SELECT frozen FROM m08_workflows.workflow_versions "
        "WHERE workflow_id = %s AND version = %s",
        (world.harness.row_id(wf), version),
    ).fetchone()
    assert found is not None
    return dict(found[0])


def _column(world: World, wf: str, version: int) -> str | None:
    found = world.harness.su.execute(
        "SELECT release_generation FROM m08_workflows.workflow_versions "
        "WHERE workflow_id = %s AND version = %s",
        (world.harness.row_id(wf), version),
    ).fetchone()
    assert found is not None
    return found[0]


def _count(world: World, table: str, wf: str) -> int:
    found = world.harness.su.execute(
        f"SELECT count(*) FROM m08_workflows.{table} WHERE workflow_id = %s",
        (world.harness.row_id(wf),),
    ).fetchone()
    assert found is not None
    return int(found[0])


def _audits(world: World, action: str) -> list[dict[str, Any]]:
    rows = world.harness.su.execute(
        "SELECT after FROM m13_observability.audit_entries WHERE action = %s ORDER BY at",
        (action,),
    ).fetchall()
    return [r[0] for r in rows]


def _planted(h: RealWorkflowsHarness, statement: str, params: Any) -> None:
    """A row changed behind the wall, triggers off (superuser)."""
    with h.su.transaction():
        h.su.execute("SET LOCAL session_replication_role = replica")
        h.su.execute(statement, params)


async def _code(awaitable: Any) -> tuple[str | None, dict[str, Any]]:
    try:
        await awaitable
    except ApiError as exc:
        return exc.code, dict(exc.details or {})
    return None, {}


async def _quick_and_tool(world: World, ctx: TenantContext) -> str:
    """A published version 1 on G1: a quick agent asking ``max_turns`` and an ``oaf`` tool."""
    h = world.harness
    h.tools.add(TOOL, 1)
    h.tools.packages[TOOL] = "oaf/builtin"
    wf = (
        await h.service.create_workflow(
            ctx,
            "wf",
            graph=_hook(
                node(
                    "agent.quick:summary",
                    quick_agent={
                        "prompt": "Summarise",
                        "model": MODEL,
                        "settings": {"max_turns": 3},
                    },
                ),
                node("tool.call:call", tool={"tool_id": TOOL, "schema_version": 1}),
                edges=[("hook", "summary"), ("summary", "call")],
            ),
        )
    ).id
    await _publish(h, ctx, wf)
    _plant(world, wf, 1, world.g1, world.b1)
    return wf


async def _test(world: World, ctx: TenantContext, wf: str) -> str:
    return (
        await world.harness.tests.create_test(
            ctx,
            wf,
            WorkflowTestCreate(name="t", input={"m": 1}, assertions=[Contains(path="a", text="y")]),
        )
    ).id


# --- section 7 ------------------------------------------------------------------------------------


async def test_migrate_workflow_makes_a_new_version_and_leaves_the_old_one_startable(
    world: World,
) -> None:
    h = world.harness
    ctx = await h.context("t1", "session", "builder")
    wf = await _quick_and_tool(world, ctx)
    before = _stored(world, wf, 1)
    made = await world.migrations.migrate(ctx, wf, 1, h.revision(wf))
    assert made.version == 2
    frozen = made.frozen
    assert (frozen.version, frozen.test_snapshot_id) == (2, None)
    assert frozen.release_generation == world.g2 and _column(world, wf, 2) == world.g2
    assert frozen.quick_agent_engines == {"summary": "1.1.0"}
    pin = frozen.tool_pins["call"]
    assert (pin.package_version, pin.identity_digest) == (
        world.b2.version,
        world.b2.identity_digest,
    )
    # The source is untouched and still starts on its own generation.
    assert _stored(world, wf, 1) == before
    old = await h.service.get_frozen(ctx, WorkflowVersionRef(workflow_id=wf, version=1))
    assert old.release_generation == world.g1 and old.quick_agent_engines == {"summary": "1.0.0"}
    live = await h.service.get_workflow(ctx, wf)
    assert (live.state, live.last_live_version) == ("published", 2)
    [audited] = _audits(world, "workflow.generation_migrated")
    assert (audited["source_version"], audited["version"]) == (1, 2)
    assert (audited["source_generation"], audited["target_generation"]) == (world.g1, world.g2)


async def test_the_workflow_versions_list_names_each_generation_and_the_current_one(
    world: World,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """oaf-ui#358: as on the agent list, each row names its generation and the page the current
    one, so a client offers the move only on a version that is not on it."""
    h = world.harness
    # The real app binds the reader (app.py); this harness leaves it out.
    monkeypatch.setattr(h.service, "_generations", PostgresReleaseGenerations(h.engine))
    ctx = await h.context("t1", "session", "builder")
    wf = await _quick_and_tool(world, ctx)
    page = await h.service.list_versions(ctx, wf, PageParams())
    assert page.current_release_generation == world.g2
    assert [(r.version, r.release_generation) for r in page.items] == [(1, world.g1)]
    await world.migrations.migrate(ctx, wf, 1, h.revision(wf))
    page = await h.service.list_versions(ctx, wf, PageParams())
    assert [(r.version, r.release_generation) for r in page.items] == [(2, world.g2), (1, world.g1)]


async def test_a_migrated_version_stores_its_trio_in_its_own_insert(world: World) -> None:
    """Contract M08 *Amendments (2026-12-22, OpenAgenticFramework#193)* item 3: every version row
    stores its trio when it is written, the migrated one included (``m08_workflows.trio``)."""
    h = world.harness
    ctx = await h.context("t1", "session", "builder")
    wf = await _quick_and_tool(world, ctx)
    # The migrated version reads the effect of the tool it pins, as publish does: a tool that
    # writes is an external output.
    h.tools.effects[TOOL] = "write_act"
    made = await world.migrations.migrate(ctx, wf, 1, h.revision(wf))
    found = h.su.execute(
        "SELECT trio FROM m08_workflows.workflow_versions WHERE workflow_id = %s AND version = %s",
        (h.row_id(wf), made.version),
    ).fetchone()
    assert found is not None
    assert found[0] == {"input": "api", "process": "agent", "output": "external"}


async def test_a_migrated_workflows_child_run_of_a_pinned_agent_takes_the_agents_generation(
    world: World,
) -> None:
    """The migration leaves the pinned agent version, sub-workflow version and error workflow
    exactly as they were, and each of those versions keeps its own generation: a child run of one
    takes that version's generation. Resolving a child run's generation is the orchestrator's
    (U6-11); what M8 owns, and what is measured here, is that the migrated version still names
    those same versions and that their generations are untouched."""
    h = world.harness
    ctx = await h.context("t1", "session", "builder")
    agent = await h.published_agent(ctx)
    child = (await h.service.create_workflow(ctx, "c", graph=graph(["trigger.workflow:entry"]))).id
    await _publish(h, ctx, child)
    on_error = (
        await h.service.create_workflow(ctx, "e", graph=graph(["trigger.workflow:entry"]))
    ).id
    await _publish(h, ctx, on_error)
    parent = (
        await h.service.create_workflow(
            ctx,
            "p",
            graph=_hook(
                node("agent.published:agent", agent_id=agent),
                node("logic.subworkflow:child", workflow_id=child),
                edges=[("hook", "agent"), ("agent", "child")],
            ),
            settings=WorkflowSettings(error_workflow_id=on_error),
        )
    ).id
    await _publish(h, ctx, parent)
    for wf in (child, on_error, parent):
        _plant(world, wf, 1, world.g1, world.b1)
    h.su.execute(
        "UPDATE m06_agents.agent_versions SET release_generation = %s WHERE agent_id = %s",
        (world.g1, to_uuid(agent, "agt")),
    )
    source = _stored(world, parent, 1)
    made = await world.migrations.migrate(ctx, parent, 1, h.revision(parent))
    frozen = made.frozen.model_dump(mode="json")
    for field in ("agent_pins", "workflow_pins", "error_workflow"):
        assert frozen[field] == source[field], field
    assert made.frozen.release_generation == world.g2
    # Each pinned version is still on G1.
    for wf in (child, on_error):
        assert _column(world, wf, 1) == world.g1
    row = h.su.execute(
        "SELECT release_generation FROM m06_agents.agent_versions WHERE version = 1 "
        "AND agent_id = %s",
        (to_uuid(agent, "agt"),),
    ).fetchone()
    assert row == (world.g1,)
    # The new version holds its pins as a publish does.
    refs = h.su.execute(
        "SELECT count(*) FROM m08_workflows.version_references WHERE referrer_id = %s "
        "AND referrer_version = 2",
        (parent,),
    ).fetchone()
    assert refs == (2,)


async def test_a_refused_workflow_migration_names_the_quick_agent_node(world: World) -> None:
    h = world.harness
    ctx = await h.context("t1", "session", "builder")
    wf = await _quick_and_tool(world, ctx)
    await _test(world, ctx, wf)
    g3 = await world.g3()
    code, details = await _code(world.migrations.migrate(ctx, wf, 1, h.revision(wf)))
    assert code == "workflow.migration_refused"
    by_kind = {g["kind"]: g for g in details["missing"]}
    assert set(by_kind) == {"quick_agent", "tool"}
    assert by_kind["quick_agent"]["name"] == "summary"
    assert "2.0.0" in by_kind["quick_agent"]["detail"]
    assert by_kind["tool"] == {
        "kind": "tool",
        "name": TOOL,
        "detail": "oaf/builtin 2.0.0 has no schema version 1",
    }
    assert _count(world, "workflow_versions", wf) == 1
    assert _count(world, "workflow_test_snapshots", wf) == 0
    assert h.m9.started == []
    [audited] = _audits(world, "workflow.generation_migration_refused")
    assert audited["target_generation"] == g3


async def test_workflow_migration_runs_the_tests_against_the_migrated_graph(world: World) -> None:
    h = world.harness
    ctx = await h.context("t1", "session", "builder")
    wf = await _quick_and_tool(world, ctx)
    test = await _test(world, ctx, wf)
    revision = h.revision(wf)
    code, details = await _code(world.migrations.migrate(ctx, wf, 1, revision))
    assert code == "workflow.tests_failed"
    assert details["failing_tests"] == [test] and details["tests_started"] is True
    [(_kind, started)] = h.m9.started
    assert started.definition.test_snapshot_id == details["snapshot_id"]
    snapshot = await h.service.get_test_snapshot(ctx, details["snapshot_id"])
    assert snapshot.release_generation == world.g2
    assert snapshot.quick_agent_engines == {"summary": "1.1.0"}
    run_id = next(iter(h.m9.runs))
    assert await h.end_test_run("t1", run_id, output={"a": "no"}) == 1
    code, details = await _code(world.migrations.migrate(ctx, wf, 1, revision))
    assert code == "workflow.tests_failed" and "tests_started" not in details
    assert _count(world, "workflow_versions", wf) == 1 and len(h.m9.started) == 1
    # A passing outcome on the candidate, even at the draft's revision, never counts for the
    # draft, and its quick-engine pin is never reused by a publish of the draft.
    _planted(
        h,
        "UPDATE m08_workflows.workflow_test_results SET passed = true WHERE test_snapshot_id = %s",
        (to_uuid(details["snapshot_id"], "wfs"),),
    )
    made = await world.migrations.migrate(ctx, wf, 1, revision)
    assert made.version == 2
    revision = h.revision(wf)
    _planted(
        h,
        "UPDATE m08_workflows.workflow_test_results SET draft_revision = %s "
        "WHERE test_snapshot_id = %s",
        (
            revision,
            to_uuid(details["snapshot_id"], "wfs"),
        ),
    )
    _planted(
        h,
        "UPDATE m08_workflows.workflow_test_snapshots SET draft_revision = %s "
        "WHERE migration_source_version IS NOT NULL",
        (revision,),
    )
    code, _ = await _code(_publish(h, ctx, wf))
    assert code == "workflow.tests_failed"


async def test_no_upgrade_step_migrates_a_workflow(world: World) -> None:
    """A version frozen on G1 and a newer release recorded: it keeps its generation and no
    version is created. Only the route calls the operation."""
    h = world.harness
    ctx = await h.context("t1", "session", "builder")
    wf = await _quick_and_tool(world, ctx)
    await world.g3()
    assert _count(world, "workflow_versions", wf) == 1
    assert _column(world, wf, 1) == world.g1
    callers = sorted(
        str(path.relative_to(ROOT))
        for path in ROOT.glob("src/oaf_api/**/*.py")
        if "WorkflowMigrations(" in path.read_text("utf-8")
        or "migrations.migrate(" in path.read_text("utf-8")
    )
    assert callers == [
        "src/oaf_api/app.py",
        "src/oaf_api/m06_agents/routes.py",
        "src/oaf_api/m08_workflows/routes.py",
    ]


# --- around them ----------------------------------------------------------------------------------


async def test_workflow_migration_override_of_failing_tests_is_kept_on_the_version(
    world: World,
) -> None:
    h = world.harness
    ctx = await h.context("t1", "session", "builder")
    wf = await _quick_and_tool(world, ctx)
    test = await _test(world, ctx, wf)
    revision = h.revision(wf)
    # Started, then still running: an override waives neither.
    code, details = await _code(
        world.migrations.migrate(ctx, wf, 1, revision, override_reason="known")
    )
    assert code == "workflow.tests_failed" and details["tests_started"] is True
    code, details = await _code(
        world.migrations.migrate(ctx, wf, 1, revision, override_reason="known")
    )
    assert code == "workflow.tests_failed" and details["tests_pending"] is True
    await h.end_test_run("t1", next(iter(h.m9.runs)), output={"a": "no"})
    made = await world.migrations.migrate(ctx, wf, 1, revision, override_reason="known")
    assert (made.version, made.tests_overridden, made.override_reason) == (2, True, "known")
    [overridden] = _audits(world, "workflows.tests.overridden")
    assert overridden["failing_tests"] == [test] and overridden["version"] == 2


async def test_a_test_written_after_the_candidate_runs_on_a_new_candidate(world: World) -> None:
    h = world.harness
    ctx = await h.context("t1", "session", "builder")
    wf = await _quick_and_tool(world, ctx)
    first = await _test(world, ctx, wf)
    await _code(world.migrations.migrate(ctx, wf, 1, h.revision(wf)))
    await h.end_test_run("t1", next(iter(h.m9.runs)), output={"a": "y"})
    second = await _test(world, ctx, wf)
    code, details = await _code(world.migrations.migrate(ctx, wf, 1, h.revision(wf)))
    assert code == "workflow.tests_failed" and details["tests_started"] is True
    assert details["failing_tests"] == [first, second]
    assert _count(world, "workflow_test_snapshots", wf) == 2


async def test_migrating_a_workflow_to_the_same_or_an_older_generation_is_refused(
    world: World,
) -> None:
    h = world.harness
    ctx = await h.context("t1", "session", "builder")
    wf = await _quick_and_tool(world, ctx)
    await world.migrations.migrate(ctx, wf, 1, h.revision(wf))
    revision = h.revision(wf)
    for version, target in ((2, None), (2, world.g2), (2, world.g1), (1, world.g1)):
        code, details = await _code(
            world.migrations.migrate(ctx, wf, version, revision, target_generation=target)
        )
        assert (code, details) == ("request.validation", {"field": "target_generation"}), (
            version,
            target,
        )
    assert _count(world, "workflow_versions", wf) == 2


async def test_a_workflow_migration_racing_a_publish_takes_one_version_number(
    world: World,
) -> None:
    h = world.harness
    ctx = await h.context("t1", "session", "builder")
    wf = await _quick_and_tool(world, ctx)
    revision = h.revision(wf)

    async def publish() -> Any:
        token = CURRENT_OPERATION.set("publishWorkflow")
        try:
            return await h.service.publish_workflow(ctx, wf, revision)
        finally:
            CURRENT_OPERATION.reset(token)

    results = await asyncio.gather(
        _code(world.migrations.migrate(ctx, wf, 1, revision)), _code(publish())
    )
    assert sorted(str(c) for c, _ in results) == ["None", "workflow.stale_draft"]
    assert _count(world, "workflow_versions", wf) == 2


async def test_a_run_credential_cannot_migrate_a_workflow(world: World) -> None:
    h = world.harness
    ctx = await h.context("t1", "session", "builder")
    wf = await _quick_and_tool(world, ctx)
    run = await h.context("t1", "run")
    code, _ = await _code(world.migrations.migrate(run, wf, 1, h.revision(wf)))
    assert code == "auth.credential_kind_not_accepted"
