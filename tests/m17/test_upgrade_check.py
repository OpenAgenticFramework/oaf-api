# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The pre-upgrade check covers published agents (contract M17 section 2b, phase 3; oaf-api#55).

``compatibility.agent_compatibility`` is the step ``oaf-admin upgrade-check`` runs on the migrated
scratch copy, as ``oaf_maint``. Here it runs on a database where the real M6 published agents (the
copy ``upgrade-check`` restores holds exactly such rows), against releases the dry run could
describe. The wiring of the step into the command, with the real dry-run program describing this
checkout's release, is ``test_upgrade_check_db.py``'s.
"""

from collections.abc import AsyncIterator

import pytest
from oaf_kernel.context import TenantContext

from oaf_api.m06_agents.types import (
    AgentDraftChange,
    AgentModelChoice,
    AgentToolChoice,
    EngineChoice,
)
from oaf_api.m17_setup.commands.compatibility import agent_compatibility, describe_release
from oaf_api.m17_setup.commands.upgrade import DryRunReport
from tests.dbsupport import Install, url_for
from tests.m06.harness import (
    MINIMAL,
    STUB_PROVIDER,
    STUB_TOOLS_MODEL,
    RealAgentsHarness,
    maint_password,
)

ENGINE = [MINIMAL.engine_id, MINIMAL.version]


@pytest.fixture
async def agents(install: Install, fresh_db: str) -> AsyncIterator[RealAgentsHarness]:
    h = RealAgentsHarness(install, fresh_db)
    await h.start()
    # A read tool that needs no workspace, beside the built-in ones.
    h.add_tool("oaf.lookup", 1)
    try:
        yield h
    finally:
        await h.close()


async def _published(h: RealAgentsHarness, ctx: TenantContext, tools: list[str]) -> str:
    agent = await h.service.create_agent(ctx, "Checked", None)
    await h.service.update_agent_draft(
        ctx,
        agent.id,
        agent.revision,
        AgentDraftChange(
            prompt="Answer briefly.",
            model=AgentModelChoice(provider_id=STUB_PROVIDER, model_name=STUB_TOOLS_MODEL),
            engine=EngineChoice(engine_id=MINIMAL.engine_id, version=MINIMAL.version),
            tools=[AgentToolChoice(tool_id=t) for t in tools],
        ),
    )
    revision = (await h.service.get_agent(ctx, agent.id)).revision
    await h.service.publish_agent(ctx, agent.id, revision)
    return agent.id


def _found(report: dict[str, object], agent: str) -> set[tuple[str, str]]:
    problems = report["agents"]
    assert isinstance(problems, list)
    return {(p["kind"], p["name"]) for p in problems if p["agent_id"] == agent}


async def test_upgrade_check_reports_missing_tool_engine_or_node_kind(
    agents: RealAgentsHarness, install: Install, fresh_db: str
) -> None:
    """``upgrade-check --to <version>`` lists every published agent version whose tool or engine
    the target release lacks, in every tenant, and nothing once the release has both. An agent
    pins no workflow node kind, so none is ever listed for it."""
    one = await agents.context("t1", "session", "builder")
    two = await agents.context("t2", "session", "builder")
    mine = await _published(agents, one, ["oaf.lookup"])
    theirs = await _published(agents, two, [])
    maint = url_for("oaf_maint", maint_password(install), fresh_db)
    engine = f"{MINIMAL.engine_id}@{MINIMAL.version}"

    bare = await agent_compatibility(maint, "9.9.9", {"tools": [], "engines": []})
    assert bare["engines_checked"] is True
    assert _found(bare, mine) == {("engine", engine), ("tool", "oaf.lookup@1")}
    assert _found(bare, theirs) == {("engine", engine)}

    complete = {"tools": [["oaf.lookup", 1]], "engines": [ENGINE]}
    assert (await agent_compatibility(maint, "9.9.9", complete))["agents"] == []


async def test_a_release_that_names_no_engines_is_not_read_as_having_none(
    agents: RealAgentsHarness, install: Install, fresh_db: str
) -> None:
    """A dry run whose image has no engine descriptor configured cannot say which engines it
    provides: engine findings are left out and the report says the engines were not checked,
    while tool findings still stand."""
    ctx = await agents.context("t1", "session", "builder")
    agent = await _published(agents, ctx, ["oaf.lookup"])
    maint = url_for("oaf_maint", maint_password(install), fresh_db)
    found = await agent_compatibility(maint, "9.9.9", {"tools": [], "engines": None})
    assert found["engines_checked"] is False
    assert _found(found, agent) == {("tool", "oaf.lookup@1")}


def test_the_dry_run_describes_its_release_and_the_host_reads_it() -> None:
    """What the target image provides travels in the dry run's report; a report from an image
    that predates the field carries none, and the host then checks nothing, not everything."""
    release = describe_release()
    assert ["files.read", 1] in release["tools"]
    marker = "OAF-DRYRUN-REPORT "
    body = {
        "modules": [{"module": "m06_agents", "ok": True}],
        "failure": None,
        "guard_findings": [],
        "module_edge_findings": [],
        "guard_ran": True,
    }
    import json

    read = DryRunReport.from_output(
        marker + json.dumps({**body, "release": release}), exit_code=0, stderr="", seconds=1.0
    )
    assert read.release == release
    older = DryRunReport.from_output(marker + json.dumps(body), exit_code=0, stderr="", seconds=1.0)
    assert older.failure is None and older.release is None
