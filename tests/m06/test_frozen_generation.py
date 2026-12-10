# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A frozen agent records the release generation it was frozen against (contract M06
*Amendments (2026-12-09, OpenAgenticFramework#34)*), and the backfill that gives the versions
published before generations existed the current one (point 2).

The generation rows are planted as the superuser; ``oaf-release-record`` writing them is
``tests/m05/test_release_generations.py``'s. The service reads them through the production
``PostgresReleaseGenerations`` under the builder's own session.
"""

import json
from pathlib import Path
from typing import Any

import psycopg
import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m06_agents import AgentVersionRef
from oaf_kernel.contracts.m07_engines import EngineDescriptor
from oaf_kernel.db import create_engine
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import to_uuid
from pydantic import SecretStr

from oaf_api.app import create_app, create_internal_app
from oaf_api.m05_tools.release_generations import (
    PostgresReleaseGenerations,
    ReleaseRecordError,
    backfill_frozen_generations,
)
from oaf_api.m06_agents.export import export_agents
from oaf_api.m06_agents.types import AgentDraftChange, AgentModelChoice, EngineChoice
from oaf_api.settings import Settings
from tests.dbsupport import clear_release_generations
from tests.m06.harness import MINIMAL, STUB_MODEL, STUB_PROVIDER, RealAgentsHarness

OLD = "sha256:" + "a1" * 32
NEW = "sha256:" + "b2" * 32
#: The same engine id at a version the descriptor file does not ship.
OTHER = MINIMAL.model_copy(update={"version": "9.9.9"})


def _plant(harness: RealAgentsHarness, generation: str, *engines: EngineDescriptor) -> None:
    """``generation`` as the one current row, with ``engines`` as its descriptors."""
    descriptors = {"engines": [e.model_dump(mode="json") for e in engines]}
    harness.su.execute(
        "UPDATE m05_tools.installation_release_generations SET is_current = false WHERE is_current"
    )
    harness.su.execute(
        "INSERT INTO m05_tools.installation_release_generations VALUES "
        "(%s, %s::jsonb, '[]'::jsonb, now(), true)",
        (generation, json.dumps(descriptors)),
    )


def _bind(harness: RealAgentsHarness) -> None:
    """The generations as ``create_app`` binds them (asserted below)."""
    harness.service._generations = PostgresReleaseGenerations(harness.engine)


async def _draft(harness: RealAgentsHarness, ctx: TenantContext, engine: EngineDescriptor) -> str:
    agent = await harness.service.create_agent(ctx, "A", None)
    await harness.service.update_agent_draft(
        ctx,
        agent.id,
        agent.revision,
        AgentDraftChange(
            prompt="frozen",
            model=AgentModelChoice(provider_id=STUB_PROVIDER, model_name=STUB_MODEL),
            engine=EngineChoice(engine_id=engine.engine_id, version=engine.version),
        ),
    )
    return agent.id


async def _publish(harness: RealAgentsHarness, ctx: TenantContext, agent: str) -> Any:
    revision = (await harness.service.get_agent(ctx, agent)).revision
    return await harness.service.publish_agent(ctx, agent, revision)


async def _code(call: object) -> str:
    try:
        await call  # type: ignore[misc]
    except ApiError as refused:
        return refused.code
    raise AssertionError("the call was not refused")


def _stored(harness: RealAgentsHarness, table: str, key: str, value: Any) -> Any:
    return harness.su.execute(
        f"SELECT release_generation, definition ->> 'release_generation' "
        f"FROM m06_agents.{table} WHERE {key} = %s",
        (value,),
    ).fetchone()


async def test_publish_records_the_current_generation_and_checks_the_draft_against_it(
    harness: RealAgentsHarness,
) -> None:
    """The draft's engine is checked against the current generation's descriptors, not the
    descriptor file: ``OTHER`` is in the generation and not in the file, ``MINIMAL`` the other way
    round, so each outcome below says which one was read."""
    _bind(harness)
    _plant(harness, NEW, OTHER)
    ctx = await harness.context("t1", "session", "builder")
    on_file_only = await _draft(harness, ctx, MINIMAL)
    assert await _code(_publish(harness, ctx, on_file_only)) == "engine.not_found"

    agent = await _draft(harness, ctx, OTHER)
    published = await _publish(harness, ctx, agent)
    assert published.definition.release_generation == NEW
    assert _stored(harness, "agent_versions", "agent_id", to_uuid(agent, "agt")) == (NEW, NEW)
    served = await harness.service.get_frozen(ctx, AgentVersionRef(id=agent, version=1))
    assert served.release_generation == NEW


async def test_a_test_snapshot_records_the_current_generation(
    harness: RealAgentsHarness,
) -> None:
    _bind(harness)
    _plant(harness, NEW, MINIMAL)
    ctx = await harness.context("t1", "session", "builder")
    snapshot = await harness.service.freeze_draft_for_test(ctx, await _draft(harness, ctx, MINIMAL))
    assert (await harness.service.get_test_snapshot(ctx, snapshot)).release_generation == NEW
    assert _stored(harness, "agent_test_snapshots", "id", to_uuid(snapshot, "snap")) == (NEW, NEW)


async def test_a_version_published_before_an_upgrade_keeps_its_generation_after_it(
    harness: RealAgentsHarness,
) -> None:
    _bind(harness)
    _plant(harness, OLD, MINIMAL)
    ctx = await harness.context("t1", "session", "builder")
    agent = await _draft(harness, ctx, MINIMAL)
    await _publish(harness, ctx, agent)
    _plant(harness, NEW, MINIMAL)  # the upgrade
    served = await harness.service.get_frozen(ctx, AgentVersionRef(id=agent, version=1))
    assert served.release_generation == OLD
    # The control: what is published now records the new one.
    later = await _draft(harness, ctx, MINIMAL)
    assert (await _publish(harness, ctx, later)).definition.release_generation == NEW


async def test_a_frozen_row_without_a_generation_is_platform_internal_not_the_current_one(
    harness: RealAgentsHarness,
) -> None:
    """A version and a snapshot frozen before generations were bound (an unbound service records
    none) are refused once they are, although a generation is current: a missed backfill fails
    loudly instead of serving that one."""
    ctx = await harness.context("t1", "session", "builder")
    agent = await _draft(harness, ctx, MINIMAL)
    await _publish(harness, ctx, agent)
    snapshot = await harness.service.freeze_draft_for_test(ctx, agent)
    ref = AgentVersionRef(id=agent, version=1)
    assert (await harness.service.get_frozen(ctx, ref)).release_generation is None  # unbound
    _bind(harness)
    _plant(harness, NEW, MINIMAL)
    assert await _code(harness.service.get_frozen(ctx, ref)) == "platform.internal"
    assert await _code(harness.service.get_test_snapshot(ctx, snapshot)) == "platform.internal"


# --- the backfill (point 2) ----------------------------------------------------------------------


def _owner(harness: RealAgentsHarness) -> Any:
    return create_engine(harness.install.url("oaf_owner", harness.database))


async def test_the_backfill_gives_every_frozen_row_without_one_the_current_generation(
    harness: RealAgentsHarness,
) -> None:
    """Both of M6's tables, then served; a second run finds nothing; a row that already had a
    generation keeps it. M8's two tables are ``tests/m08/test_frozen_generation.py``'s."""
    ctx = await harness.context("t1", "session", "builder")
    old_agent = await _draft(harness, ctx, MINIMAL)
    await _publish(harness, ctx, old_agent)
    snapshot = await harness.service.freeze_draft_for_test(ctx, old_agent)
    _bind(harness)
    _plant(harness, OLD, MINIMAL)
    kept = await _draft(harness, ctx, MINIMAL)
    await _publish(harness, ctx, kept)
    _plant(harness, NEW, MINIMAL)
    owner = _owner(harness)
    try:
        assert await backfill_frozen_generations(owner) == (2, NEW)
        assert await backfill_frozen_generations(owner) == (0, NEW)
    finally:
        await owner.dispose()
    # The wall the backfill lifted for its update is forced again on all four tables.
    forced = harness.su.execute(
        "SELECT c.relname, c.relforcerowsecurity FROM pg_class c "
        "JOIN pg_namespace n ON n.oid = c.relnamespace "
        "WHERE (n.nspname, c.relname) IN (('m06_agents', 'agent_versions'), "
        "('m06_agents', 'agent_test_snapshots'), ('m08_workflows', 'workflow_versions'), "
        "('m08_workflows', 'workflow_test_snapshots')) ORDER BY 1"
    ).fetchall()
    assert [f for _, f in forced] == [True] * 4, forced
    old_ref = AgentVersionRef(id=old_agent, version=1)
    assert (await harness.service.get_frozen(ctx, old_ref)).release_generation == NEW
    assert (await harness.service.get_test_snapshot(ctx, snapshot)).release_generation == NEW
    # Every read of the version says the same: the version view and the export as well.
    view = await harness.service.get_version(ctx, old_agent, 1)
    assert view.definition.release_generation == NEW
    docs = [d async for d in export_agents(harness.engine, ctx)]
    exported = {d.agent_id: d.versions[0].definition.release_generation for d in docs}
    assert (exported[old_agent], exported[kept]) == (NEW, OLD)  # the column, not the current one
    assert (await harness.service.get_version(ctx, kept, 1)).definition.release_generation == OLD
    kept_ref = AgentVersionRef(id=kept, version=1)
    assert (await harness.service.get_frozen(ctx, kept_ref)).release_generation == OLD
    # The document is never rewritten: the column is the record.
    stored = _stored(harness, "agent_versions", "agent_id", to_uuid(old_agent, "agt"))
    assert stored == (NEW, None)


async def test_the_backfill_refuses_when_no_generation_is_current(
    harness: RealAgentsHarness,
) -> None:
    clear_release_generations(harness.database)  # as before the first oaf-release-record
    ctx = await harness.context("t1", "session", "builder")
    agent = await _draft(harness, ctx, MINIMAL)
    await _publish(harness, ctx, agent)
    owner = _owner(harness)
    try:
        with pytest.raises(ReleaseRecordError, match="no release generation is current"):
            await backfill_frozen_generations(owner)
    finally:
        await owner.dispose()
    assert _stored(harness, "agent_versions", "agent_id", to_uuid(agent, "agt")) == (None, None)


@pytest.mark.parametrize(
    ("start_null", "change"),
    [
        (False, "release_generation = '" + OLD + "'"),  # set again
        (False, "release_generation = NULL"),  # cleared
        (False, 'definition = definition || \'{"name": "other"}\'::jsonb'),
        # The backfill's own shape, with one more column changed.
        (True, "release_generation = '" + OLD + "', created_by = gen_random_uuid()"),
    ],
)
async def test_a_frozen_row_admits_only_the_one_backfill_update(
    harness: RealAgentsHarness, start_null: bool, change: str
) -> None:
    """The immutability trigger admits the backfill's update alone: a missing generation set
    once, nothing else changed. Everything else is refused as before, by every login."""
    _bind(harness)
    _plant(harness, NEW, MINIMAL)
    ctx = await harness.context("t1", "session", "builder")
    agent = await _draft(harness, ctx, MINIMAL)
    await _publish(harness, ctx, agent)
    row = to_uuid(agent, "agt")
    if start_null:  # a row as it was before the backfill, planted past the trigger
        harness.su.execute("SET session_replication_role = replica")
        harness.su.execute(
            "UPDATE m06_agents.agent_versions SET release_generation = NULL WHERE agent_id = %s",
            (row,),
        )
        harness.su.execute("SET session_replication_role = DEFAULT")
    # The cluster administrator: past the tenant wall, so the row is reached, and still refused.
    with pytest.raises(psycopg.errors.InsufficientPrivilege, match="immutable"):
        harness.su.execute(
            f"UPDATE m06_agents.agent_versions SET {change} WHERE agent_id = %s", (row,)
        )
    if start_null:  # the control: the backfill's own update goes through
        done = harness.su.execute(
            "UPDATE m06_agents.agent_versions SET release_generation = %s WHERE agent_id = %s",
            (OLD, row),
        )
        assert done.rowcount == 1


def test_the_api_process_binds_release_generations_for_agents_and_workflows(
    tmp_path: Path,
) -> None:
    """Point 1 holds only where the generations are bound: unbound, a draft is checked against
    the descriptor file and nothing is recorded. ``create_app`` binds them for M6 and M8."""
    offline = SecretStr("postgresql://nobody@127.0.0.1:1/none")
    app: Any = create_app(Settings(database_url=offline))
    assert isinstance(app.state.agents._generations, PostgresReleaseGenerations)
    assert isinstance(app.state.workflows._generations, PostgresReleaseGenerations)
    # And the listener's, which serves the orchestrator's and the runner's get_frozen.
    internal: Any = create_internal_app(Settings(database_url=offline))
    assert isinstance(internal.state.agents._generations, PostgresReleaseGenerations)
    assert isinstance(internal.state.workflows._generations, PostgresReleaseGenerations)
