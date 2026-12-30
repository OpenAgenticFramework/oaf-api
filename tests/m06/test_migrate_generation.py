# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``migrateAgentGeneration`` (contract M06 *Amendments (2026-12-10, OpenAgenticFramework#35)*
section 7's seven names, and the rules around them).

The real M6, M1 and M13 on a migrated database; generations are recorded by the real release step
on the migrate login and read by the real M05 reader. The published versions are made by the real
``publishAgent`` and then given the generation and the ``oaf`` tool pin each scenario needs, by the
superuser, because what a publish freezes is M6's own subject and is tested there. M9 is the
harness's ``FakeM9``.
"""

import asyncio
import json
from collections.abc import AsyncIterator
from typing import Any

import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m05_tools import PlatformPackage
from oaf_kernel.contracts.m06_agents import AgentVersionRef
from oaf_kernel.contracts.m07_engines import EngineDescriptor
from oaf_kernel.db import create_engine, maintenance_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import to_uuid
from oaf_kernel.pagination import PageParams
from oaf_kernel.testformat import Contains
from sqlalchemy.ext.asyncio import AsyncEngine

from oaf_api.db.login import login_engine
from oaf_api.m05_tools.release_generations import (
    PostgresReleaseGenerations,
    backfill_frozen_generations,
    record_release_generation,
)
from oaf_api.m06_agents.frozen_backfill import backfill_content_hash
from oaf_api.m06_agents.migrate import AgentMigrations
from oaf_api.m06_agents.types import (
    AgentDraftChange,
    AgentModelChoice,
    CreateAgentTestRequest,
    EngineChoice,
)
from tests.dbsupport import Install, clear_release_generations
from tests.m06.harness import MINIMAL, STUB_MODEL, STUB_PROVIDER, RealAgentsHarness

ROOT = __import__("pathlib").Path(__file__).resolve().parents[2]

MINIMAL_11 = MINIMAL.model_copy(update={"version": "1.1.0", "image_digest": "sha256:" + "d" * 64})
#: A newer minimal that no longer supports ``max_turns``.
MINIMAL_20_BARE = MINIMAL.model_copy(
    update={
        "version": "2.0.0",
        "image_digest": "sha256:" + "e" * 64,
        "supported_settings": frozenset(),
    }
)
TOOL = "oaf.echo"
#: ``oaf.echo``'s schemas at schema version 1, as the stored copies declare them.
ECHO_IN = {"type": "object", "properties": {"text": {"type": "string"}}, "required": ["text"]}
ECHO_OUT = {"type": "object", "properties": {"text": {"type": "string"}}, "required": ["text"]}
ECHO_1 = {"schema_version": 1, "input_schema": ECHO_IN, "output_schema": ECHO_OUT}


def _engines(*descriptors: EngineDescriptor) -> dict[str, Any]:
    return {"engines": [d.model_dump(mode="json") for d in descriptors]}


def _package(
    su: Any, version: str, digest_byte: str, tools: dict[str, int | dict[str, Any]]
) -> PlatformPackage:
    """A stored ``oaf/builtin`` copy declaring ``tools`` (a schema version, or a whole manifest
    entry), written as install would store it."""
    digest = "sha256:" + digest_byte * 64
    manifest = {
        "tools": [
            {"name": n, **(v if isinstance(v, dict) else {"schema_version": v})}
            for n, v in tools.items()
        ]
    }
    su.execute(
        "INSERT INTO m05_tools.installation_packages (publisher, name, version, identity_digest, "
        "manifest, archive_object, signature_objects, certificate_objects, installed_by, signer) "
        "VALUES ('oaf', 'builtin', %s, %s, %s, 'obj', '{sig}', '{cert}', 'test', '{}')",
        (version, digest, json.dumps(manifest)),
    )
    return PlatformPackage(publisher="oaf", name="builtin", version=version, identity_digest=digest)


class World:
    """Three generations: G1 (minimal 1.0.0, builtin 1.0.0), G2 (current: minimal 1.0.0 and 1.1.0,
    builtin 1.1.0, same tool), recorded in that order; G3 (minimal 2.0.0 without ``max_turns``, a
    builtin copy without the tool) is recorded on demand and then current."""

    def __init__(self, harness: RealAgentsHarness, owner: AsyncEngine) -> None:
        self.harness = harness
        self.owner = owner
        self.migrations = AgentMigrations(
            harness.service, PostgresReleaseGenerations(harness.engine), runs=harness.m9
        )
        self.g1 = ""
        self.g2 = ""
        self.b1: PlatformPackage
        self.b2: PlatformPackage

    async def build(self) -> None:
        su = self.harness.su
        self.b1 = _package(su, "1.0.0", "1", {TOOL: ECHO_1})
        self.b2 = _package(su, "1.1.0", "2", {TOOL: ECHO_1})
        su.commit()
        self.g1 = (
            await record_release_generation(self.owner, _engines(MINIMAL), [self.b1])
        ).generation
        self.g2 = (
            await record_release_generation(self.owner, _engines(MINIMAL, MINIMAL_11), [self.b2])
        ).generation

    async def with_echo_2(self, entry: dict[str, Any], digest_byte: str = "4") -> str:
        """A current generation whose builtin copy declares ``oaf.echo`` only at schema version 2,
        as ``entry`` describes it."""
        moved = _package(
            self.harness.su, "3.0.0", digest_byte, {TOOL: {"schema_version": 2, **entry}}
        )
        self.harness.su.commit()
        return (
            await record_release_generation(self.owner, _engines(MINIMAL, MINIMAL_11), [moved])
        ).generation

    async def g3(self) -> str:
        bare = _package(self.harness.su, "2.0.0", "3", {"oaf.other": 1})
        self.harness.su.commit()
        return (
            await record_release_generation(self.owner, _engines(MINIMAL_20_BARE), [bare])
        ).generation


@pytest.fixture
async def world(
    harness: RealAgentsHarness, install: Install, fresh_db: str
) -> AsyncIterator[World]:
    # The template's current test generation is not one of this world's three.
    clear_release_generations(fresh_db)
    owner = login_engine(install.url("oaf_owner", fresh_db))
    made = World(harness, owner)
    try:
        await made.build()
        yield made
    finally:
        await owner.dispose()


async def _published(
    world: World, ctx: TenantContext, *, settings: dict[str, Any] | None = None
) -> tuple[str, int]:
    """A published version 1 on G1, pinning ``oaf.echo`` from ``oaf/builtin`` 1.0.0."""
    harness = world.harness
    agent = await harness.service.create_agent(ctx, "A", None)
    await harness.service.update_agent_draft(
        ctx,
        agent.id,
        agent.revision,
        AgentDraftChange(
            prompt="answer yes",
            model=AgentModelChoice(provider_id=STUB_PROVIDER, model_name=STUB_MODEL),
            engine=EngineChoice(engine_id=MINIMAL.engine_id, version=MINIMAL.version),
        ),
    )
    revision = (await harness.service.get_agent(ctx, agent.id)).revision
    await harness.service.publish_agent(ctx, agent.id, revision)
    _plant(world, agent.id, 1, world.g1, world.b1, settings=settings)
    return agent.id, (await harness.service.get_agent(ctx, agent.id)).revision


def _plant(
    world: World,
    agent_id: str,
    version: int,
    generation: str,
    package: PlatformPackage,
    *,
    settings: dict[str, Any] | None = None,
) -> None:
    su = world.harness.su
    row = world.harness.row_id(agent_id)
    definition = world.harness.stored_definition(row, version)
    definition["release_generation"] = generation
    definition["examples"] = [{"input": "hello", "output": "yes"}]
    definition["tools"] = [
        {
            "pin": {
                "package": "oaf/builtin",
                "package_version": package.version,
                "tool_id": TOOL,
                "schema_version": 1,
                "identity_digest": package.identity_digest,
            },
            "approval_off": True,
            "safe_after_untrusted": False,
        },
        {
            "pin": {
                "package": "acme/tools",
                "package_version": "3.0.0",
                "tool_id": "acme.lookup",
                "schema_version": 2,
                "identity_digest": "sha256:" + "f" * 64,
            },
            "approval_off": False,
            "safe_after_untrusted": True,
        },
    ]
    if settings is not None:
        definition["engine_settings"] = settings
    with su.transaction():
        su.execute("SET LOCAL session_replication_role = replica")
        su.execute(
            "UPDATE m06_agents.agent_versions SET definition = %s, release_generation = %s "
            "WHERE agent_id = %s AND version = %s",
            (json.dumps(definition), generation, row, version),
        )


async def _code(awaitable: Any) -> tuple[str | None, dict[str, Any]]:
    try:
        await awaitable
    except ApiError as exc:
        return exc.code, dict(exc.details or {})
    return None, {}


def _count(world: World, table: str, agent_id: str) -> int:
    row = world.harness.su.execute(
        f"SELECT count(*) FROM m06_agents.{table} WHERE agent_id = %s",
        (world.harness.row_id(agent_id),),
    ).fetchone()
    assert row is not None
    return int(row[0])


def _audits(world: World, action: str) -> list[dict[str, Any]]:
    rows = world.harness.su.execute(
        "SELECT after FROM m13_observability.audit_entries WHERE action = %s ORDER BY at",
        (action,),
    ).fetchall()
    return [r[0] for r in rows]


# --- section 7 ------------------------------------------------------------------------------------


async def test_migrate_makes_a_new_version_on_the_target_and_leaves_the_old_one_startable(
    world: World,
) -> None:
    harness = world.harness
    ctx = await harness.context("t1", "session", "builder")
    agent, revision = await _published(world, ctx)
    before = harness.stored_definition(harness.row_id(agent), 1)
    made, moved = await world.migrations.migrate(ctx, agent, 1, revision)
    new_revision = moved.revision
    assert made.version == 2 and new_revision == revision + 1
    frozen = made.definition
    assert frozen.release_generation == world.g2
    assert (frozen.engine_id, frozen.engine_version) == ("minimal", "1.1.0")
    oaf_pin = frozen.tools[0].pin
    assert (oaf_pin.package_version, oaf_pin.identity_digest) == (
        world.b2.version,
        world.b2.identity_digest,
    )
    # The column agrees with the definition.
    row = harness.su.execute(
        "SELECT release_generation FROM m06_agents.agent_versions WHERE agent_id = %s "
        "AND version = 2",
        (harness.row_id(agent),),
    ).fetchone()
    assert row == (world.g2,)
    # The source is untouched and still starts: get_frozen serves it on its own generation.
    assert harness.stored_definition(harness.row_id(agent), 1) == before
    old = await harness.service.get_frozen(ctx, AgentVersionRef(id=agent, version=1))
    assert old.release_generation == world.g1 and old.engine_version == "1.0.0"
    # The new version is the live one, as a publish makes it.
    live = await harness.service.get_agent(ctx, agent)
    assert (live.state, live.current_version, live.revision) == ("published", 2, new_revision)
    [audited] = _audits(world, "agent.generation_migrated")
    assert audited["source_version"] == 1 and audited["version"] == 2
    assert (audited["source_generation"], audited["target_generation"]) == (world.g1, world.g2)


async def test_a_migrated_version_leaves_the_draft_unchanged(world: World) -> None:
    """oaf-api#132: the new version comes from the source's draft, so an agent nobody edited does
    not read as changed after a migration, nor when that version is backfilled on an upgrade."""
    harness = world.harness
    ctx = await harness.context("t1", "session", "builder")
    agent, revision = await _published(world, ctx)
    await world.migrations.migrate(ctx, agent, 1, revision)
    assert (await harness.service.get_agent(ctx, agent)).unpublished_changes is False

    harness.su.execute("SET session_replication_role = replica")
    # Less the tools and examples ``_published`` planted in the version and not in the draft.
    harness.su.execute(
        "UPDATE m06_agents.agent_versions SET content_hash = NULL, "
        'definition = definition || \'{"tools": [], "examples": []}\'::jsonb'
    )
    harness.su.execute("SET session_replication_role = DEFAULT")
    assert (await harness.service.get_agent(ctx, agent)).unpublished_changes is True
    owner = create_engine(harness.install.url("oaf_owner", harness.database))
    try:
        async with maintenance_transaction(owner) as conn:
            assert await backfill_content_hash(conn) == 1
    finally:
        await owner.dispose()
    assert (await harness.service.get_agent(ctx, agent)).unpublished_changes is False


async def test_a_refused_migration_names_every_missing_piece_and_creates_nothing(
    world: World,
) -> None:
    harness = world.harness
    ctx = await harness.context("t1", "session", "builder")
    agent, revision = await _published(world, ctx, settings={"max_turns": 4})
    await harness.tests.create_test(
        ctx,
        agent,
        CreateAgentTestRequest(input={"m": 1}, assertions=[Contains(path="a", text="y")]),
    )
    revision = (await harness.service.get_agent(ctx, agent)).revision
    g3 = await world.g3()
    code, details = await _code(world.migrations.migrate(ctx, agent, 1, revision))
    assert code == "agent.migration_refused"
    assert sorted(details["missing"], key=lambda g: g["kind"]) == [
        {"kind": "setting", "name": "max_turns", "detail": "minimal 2.0.0 does not support it"},
        {"kind": "tool", "name": TOOL, "detail": "oaf/builtin 2.0.0 has no schema version 1"},
    ]
    assert _count(world, "agent_versions", agent) == 1
    assert _count(world, "agent_test_snapshots", agent) == 0
    assert harness.m9.started == []
    [audited] = _audits(world, "agent.generation_migration_refused")
    assert audited["target_generation"] == g3 and len(audited["missing"]) == 2
    # A target with no copy of the package at all names the package.
    harness.su.execute(
        "UPDATE m05_tools.installation_release_generations SET platform_packages = '[]' "
        "WHERE generation = %s",
        (g3,),
    )
    _code_, details = await _code(world.migrations.migrate(ctx, agent, 1, revision))
    assert {
        "kind": "package",
        "name": "oaf/builtin",
        "detail": "the release lists no copy of it",
    } in (details["missing"])


async def test_migration_runs_the_tests_against_the_migrated_definition(world: World) -> None:
    """The test passes on the source version's engine and fails on the target's: the migration
    is refused with ``agent.tests_failed``."""
    harness = world.harness
    ctx = await harness.context("t1", "session", "builder")
    agent, _ = await _published(world, ctx)
    test = await harness.tests.create_test(
        ctx,
        agent,
        CreateAgentTestRequest(input={"m": 1}, assertions=[Contains(path="a", text="y")]),
    )
    revision = (await harness.service.get_agent(ctx, agent)).revision
    code, details = await _code(world.migrations.migrate(ctx, agent, 1, revision))
    assert code == "agent.tests_failed"
    assert details["failing_tests"] == [test.id] and details["tests_started"] is True
    # The run is of the candidate: a snapshot frozen against the target, never the draft.
    [(_kind, started)] = harness.m9.started
    assert started.definition.test_snapshot_id == details["snapshot_id"]
    snapshot = await harness.service.get_test_snapshot(ctx, details["snapshot_id"])
    assert (snapshot.release_generation, snapshot.engine_version) == (world.g2, "1.1.0")
    run_id = next(iter(harness.m9.runs))
    await harness.end_test_run("t1", run_id, output={"a": "no"})
    code, details = await _code(world.migrations.migrate(ctx, agent, 1, revision))
    assert code == "agent.tests_failed"
    assert details["failing_tests"] == [test.id] and "tests_started" not in details
    assert _count(world, "agent_versions", agent) == 1
    assert len(harness.m9.started) == 1
    # Its outcome never counts for publishing the draft.
    harness.su.execute(
        "UPDATE m06_agents.agent_test_results SET passed = true WHERE snapshot_id = %s",
        (details["snapshot_id"],),
    )
    assert (await _code(world.migrations.migrate(ctx, agent, 1, revision)))[0] is None
    assert _count(world, "agent_versions", agent) == 2
    # Even a passing outcome on the candidate at the draft's own revision does not count.
    revision = (await harness.service.get_agent(ctx, agent)).revision
    harness.su.execute(
        "UPDATE m06_agents.agent_test_results SET draft_revision = %s WHERE snapshot_id = %s",
        (revision, details["snapshot_id"]),
    )
    code, _ = await _code(harness.service.publish_agent(ctx, agent, revision))
    assert code == "agent.tests_failed"


async def test_migration_override_of_failing_tests_is_audited(world: World) -> None:
    harness = world.harness
    ctx = await harness.context("t1", "session", "builder")
    agent, _ = await _published(world, ctx)
    test = await harness.tests.create_test(
        ctx,
        agent,
        CreateAgentTestRequest(input={"m": 1}, assertions=[Contains(path="a", text="y")]),
    )
    revision = (await harness.service.get_agent(ctx, agent)).revision
    code, details = await _code(
        world.migrations.migrate(ctx, agent, 1, revision, override_reason="known difference")
    )
    assert (code, details.get("tests_started")) == ("agent.tests_failed", True)
    # Still running: an override does not waive a test that has not finished.
    code, details = await _code(
        world.migrations.migrate(ctx, agent, 1, revision, override_reason="known difference")
    )
    assert (code, details.get("tests_pending")) == ("agent.tests_failed", True)
    assert _count(world, "agent_versions", agent) == 1
    await harness.end_test_run("t1", next(iter(harness.m9.runs)), output={"a": "no"})
    made, _ = await world.migrations.migrate(
        ctx, agent, 1, revision, override_reason="known difference"
    )
    assert made.version == 2
    [overridden] = _audits(world, "agents.tests.overridden")
    assert overridden["failing_tests"] == [test.id] and overridden["version"] == 2


async def test_migration_copies_non_oaf_pins_configuration_and_examples_unchanged(
    world: World,
) -> None:
    harness = world.harness
    ctx = await harness.context("t1", "session", "builder")
    agent, revision = await _published(world, ctx)
    source = harness.stored_definition(harness.row_id(agent), 1)
    made, _ = await world.migrations.migrate(ctx, agent, 1, revision)
    moved = harness.stored_definition(harness.row_id(agent), 2)
    # What changes is exactly the engine version, the oaf pin's copy and the generation.
    for changed in ("engine_version", "release_generation", "tools"):
        source.pop(changed)
        moved.pop(changed)
    assert moved == source
    assert made.definition.tools[1].model_dump(mode="json") == {
        "pin": {
            "package": "acme/tools",
            "package_version": "3.0.0",
            "tool_id": "acme.lookup",
            "schema_version": 2,
            "identity_digest": "sha256:" + "f" * 64,
        },
        "approval_off": False,
        "safe_after_untrusted": True,
    }
    assert made.definition.tools[0].approval_off is True
    assert made.definition.examples[0].input == "hello"


async def test_no_upgrade_step_migrates_an_agent(world: World) -> None:
    """A version frozen on G1, a newer release recorded: it keeps its generation and no version
    is created. Only the route calls the operation: no module of the release steps, the
    backfill, the sweeper or the self-checks names it."""
    harness = world.harness
    ctx = await harness.context("t1", "session", "builder")
    agent, _ = await _published(world, ctx)
    await world.g3()
    # The release step's last command, the backfill, fills only rows with no generation.
    filled, _current = await backfill_frozen_generations(world.owner)
    assert filled == 0
    assert _count(world, "agent_versions", agent) == 1
    row = harness.su.execute(
        "SELECT release_generation FROM m06_agents.agent_versions WHERE agent_id = %s",
        (harness.row_id(agent),),
    ).fetchone()
    assert row == (world.g1,)
    callers = sorted(
        str(path.relative_to(ROOT))
        for path in ROOT.glob("src/oaf_api/**/*.py")
        if ".migrate(" in path.read_text("utf-8") or "AgentMigrations(" in path.read_text("utf-8")
    )
    assert callers == [
        "src/oaf_api/app.py",
        "src/oaf_api/m06_agents/routes.py",
        "src/oaf_api/m08_workflows/routes.py",
    ]


async def test_migrating_to_the_same_or_an_older_generation_is_refused(world: World) -> None:
    harness = world.harness
    ctx = await harness.context("t1", "session", "builder")
    agent, revision = await _published(world, ctx)
    made, moved = await world.migrations.migrate(ctx, agent, 1, revision)
    revision = moved.revision
    for version, target in ((2, None), (2, world.g2), (2, world.g1), (1, world.g1)):
        code, details = await _code(
            world.migrations.migrate(ctx, agent, version, revision, target_generation=target)
        )
        assert (code, details) == ("request.validation", {"field": "target_generation"}), (
            version,
            target,
        )
    code, details = await _code(
        world.migrations.migrate(ctx, agent, 1, revision, target_generation="sha256:" + "9" * 64)
    )
    assert (code, details) == ("request.validation", {"field": "target_generation"})
    assert _count(world, "agent_versions", agent) == 2


async def test_the_versions_list_names_the_current_generation(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    """oaf-ui#358: the list carries the current generation, so a client offers the move only on a
    version that is not on it. A moved version is on it; its source is not."""
    harness = world.harness
    # The real app binds the reader (app.py); this harness leaves it out.
    monkeypatch.setattr(harness.service, "_generations", PostgresReleaseGenerations(harness.engine))
    ctx = await harness.context("t1", "session", "builder")
    agent, revision = await _published(world, ctx)
    page = await harness.service.list_versions(ctx, agent, PageParams())
    assert page.current_release_generation == world.g2
    assert [(r.version, r.release_generation) for r in page.items] == [(1, world.g1)]
    await world.migrations.migrate(ctx, agent, 1, revision)
    page = await harness.service.list_versions(ctx, agent, PageParams())
    on_current = {
        r.version: r.release_generation == page.current_release_generation for r in page.items
    }
    assert on_current == {2: True, 1: False}


async def test_a_migration_racing_a_publish_takes_one_version_number(world: World) -> None:
    harness = world.harness
    ctx = await harness.context("t1", "session", "builder")
    agent, revision = await _published(world, ctx)
    results = await asyncio.gather(
        _code(world.migrations.migrate(ctx, agent, 1, revision)),
        _code(harness.service.publish_agent(ctx, agent, revision)),
    )
    codes = sorted(str(c) for c, _ in results)
    assert codes == ["None", "agent.stale_draft"]
    assert _count(world, "agent_versions", agent) == 2


# --- around them ----------------------------------------------------------------------------------


async def test_a_collecting_target_is_refused(
    world: World,
) -> None:
    harness = world.harness
    ctx = await harness.context("t1", "session", "builder")
    agent, revision = await _published(world, ctx)
    harness.su.execute(
        "UPDATE m05_tools.installation_release_generations SET collecting = true "
        "WHERE generation = %s",
        (world.g1,),
    )
    # G1 being collected does not matter to a move to G2; a move to a marked target is refused.
    g3 = await world.g3()
    harness.su.execute(
        "UPDATE m05_tools.installation_release_generations SET collecting = true "
        "WHERE generation = %s",
        (world.g2,),
    )
    code, details = await _code(
        world.migrations.migrate(ctx, agent, 1, revision, target_generation=world.g2)
    )
    assert (code, details) == ("request.validation", {"field": "target_generation"})
    assert g3 not in (world.g1, world.g2)


async def test_a_run_credential_cannot_migrate(world: World) -> None:
    harness = world.harness
    ctx = await harness.context("t1", "session", "builder")
    agent, revision = await _published(world, ctx)
    run = await harness.context("t1", "run")
    code, _ = await _code(world.migrations.migrate(run, agent, 1, revision))
    assert code == "auth.credential_kind_not_accepted"
    assert to_uuid(agent, "agt") == harness.row_id(agent)


# --- the candidate, read (oaf-ui#138) -------------------------------------------------------------


async def _candidate_of(world: World, ctx: TenantContext, agent: str, version: int) -> Any:
    page = await world.harness.service.list_versions(ctx, agent, PageParams())
    [row] = [r for r in page.items if r.version == version]
    return row


async def test_a_version_row_carries_its_generation_and_its_candidates_tests_standing(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    """oaf-ui#138: ``listAgentVersions`` names each version's generation and its newest
    migration candidate with where its tests stand, and each outcome on the candidate carries the
    candidate's ``snapshot_id`` (and is found by it). Reading starts nothing."""
    harness = world.harness
    ctx = await harness.context("t1", "session", "builder")
    agent, revision = await _published(world, ctx)
    first = await harness.tests.create_test(
        ctx,
        agent,
        CreateAgentTestRequest(input={"m": 1}, assertions=[Contains(path="a", text="y")]),
    )
    second = await harness.tests.create_test(
        ctx,
        agent,
        CreateAgentTestRequest(input={"m": 2}, assertions=[Contains(path="a", text="y")]),
    )
    row = await _candidate_of(world, ctx, agent, 1)
    assert (row.release_generation, row.migration_candidate) == (world.g1, None)

    revision = (await harness.service.get_agent(ctx, agent)).revision
    code, details = await _code(world.migrations.migrate(ctx, agent, 1, revision))
    assert (code, details.get("tests_started")) == ("agent.tests_failed", True)
    snapshot = details["snapshot_id"]
    candidate = (await _candidate_of(world, ctx, agent, 1)).migration_candidate
    assert candidate is not None
    assert (candidate.snapshot_id, candidate.target_generation, candidate.status) == (
        snapshot,
        world.g2,
        "pending",
    )
    assert (candidate.tests_passed, candidate.tests_failed, candidate.tests_pending) == (0, 0, 2)
    assert len(harness.m9.started) == 2

    results = (await harness.tests.list_results(ctx, agent, PageParams())).items
    assert {r.snapshot_id for r in results} == {snapshot}
    kept = await harness.tests.list_results(ctx, agent, PageParams(), snapshot_id=snapshot)
    assert {r.test_id for r in kept.items} == {first.id, second.id}
    other = await harness.tests.list_results(ctx, agent, PageParams(), snapshot_id="snap_x")
    assert other.items == []

    runs = iter(list(harness.m9.runs))
    await harness.end_test_run("t1", next(runs), output={"a": "yes"})
    await harness.end_test_run("t1", next(runs), output={"a": "no"})
    candidate = (await _candidate_of(world, ctx, agent, 1)).migration_candidate
    assert candidate is not None and candidate.status == "failed"
    assert (candidate.tests_passed, candidate.tests_failed, candidate.tests_pending) == (1, 1, 0)

    # A delegation reads the version but not its tests' standing, as listAgentTestResults
    # refuses it: the same row carries the generation and no candidate. A seeded delegation holds
    # no installation and so no action; the read step is admitted here, since what is under test
    # is what an admitted delegation is shown (M01's own tests decide delegations). Both the
    # service (``_SEES_TEST_STANDING``) and the test tables' wall keep the candidate from it.
    delegation = await harness.context("t1", "delegation")

    async def admitted(*_: object, **__: object) -> None:
        return None

    monkeypatch.setattr(harness.service._authorizer, "authorize", admitted)
    seen = await _candidate_of(world, delegation, agent, 1)
    monkeypatch.undo()
    assert (seen.release_generation, seen.migration_candidate) == (world.g1, None)
    with pytest.raises(ApiError) as refused:
        await harness.tests.list_results(delegation, agent, PageParams(), snapshot_id=snapshot)
    assert refused.value.code == "auth.credential_kind_not_accepted"

    harness.su.execute(
        "UPDATE m06_agents.agent_test_results SET passed = true WHERE snapshot_id = %s",
        (snapshot,),
    )
    candidate = (await _candidate_of(world, ctx, agent, 1)).migration_candidate
    assert candidate is not None and candidate.status == "passed"

    # A test written after the candidate was frozen never ran on it.
    await harness.tests.create_test(
        ctx,
        agent,
        CreateAgentTestRequest(input={"m": 3}, assertions=[Contains(path="a", text="y")]),
    )
    candidate = (await _candidate_of(world, ctx, agent, 1)).migration_candidate
    assert candidate is not None and candidate.status == "outdated"
    assert len(harness.m9.started) == 2
    assert _count(world, "agent_versions", agent) == 1


async def test_a_tool_moved_on_compatibly_is_pinned_at_its_new_schema_version(world: World) -> None:
    """oaf-api#205: the target declares ``oaf.echo`` only at schema version 2, which takes the
    same input and adds an output field, so the move pins it there instead of refusing."""
    harness = world.harness
    ctx = await harness.context("t1", "session", "builder")
    agent, revision = await _published(world, ctx)
    out = {**ECHO_OUT, "properties": {**ECHO_OUT["properties"], "links": {"type": "array"}}}
    target = await world.with_echo_2({"input_schema": ECHO_IN, "output_schema": out})
    made, _ = await world.migrations.migrate(ctx, agent, 1, revision)
    assert made.definition.release_generation == target
    pin = made.definition.tools[0].pin
    assert (pin.tool_id, pin.schema_version, pin.package_version) == (TOOL, 2, "3.0.0")
    # The other publisher's pin is copied as it was.
    assert made.definition.tools[1].pin.schema_version == 2


async def test_a_tool_whose_input_changed_is_still_a_gap_that_says_so(world: World) -> None:
    harness = world.harness
    ctx = await harness.context("t1", "session", "builder")
    agent, revision = await _published(world, ctx)
    changed = {**ECHO_IN, "required": ["text", "lang"]}
    await world.with_echo_2({"input_schema": changed, "output_schema": ECHO_OUT})
    code, details = await _code(world.migrations.migrate(ctx, agent, 1, revision))
    assert code == "agent.migration_refused"
    assert details["missing"] == [
        {
            "kind": "tool",
            "name": TOOL,
            "detail": "oaf/builtin 3.0.0 has oaf.echo at schema version 2, which changed what it "
            "takes or what it gives back since schema version 1",
        }
    ]
    assert _count(world, "agent_versions", agent) == 1
