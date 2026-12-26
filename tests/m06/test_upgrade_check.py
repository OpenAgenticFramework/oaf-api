# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M6's pre-upgrade check and the tools a tenant imported itself (oaf-api#193).

The check runs as M17's command runs it: as ``oaf_maint``, with no credential, over every tenant's
rows of this test's database."""

import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m06_agents import CompatibilityProblem, PlatformRelease

from oaf_api.m06_agents.types import (
    AgentDraftChange,
    AgentModelChoice,
    AgentToolChoice,
    EngineChoice,
)
from tests.imported_tools import plant_imported
from tests.m06.harness import MINIMAL_GIT, STUB_PROVIDER, STUB_TOOLS_MODEL, RealAgentsHarness

IMPORTED = "opi_x.get_pet"
BUILTIN = "stub.shipped"


async def _published(h: RealAgentsHarness, ctx: TenantContext, *tools: str) -> str:
    agent = await h.service.create_agent(ctx, "A", None)
    agent = await h.service.update_agent_draft(
        ctx,
        agent.id,
        agent.revision,
        AgentDraftChange(
            prompt="p",
            model=AgentModelChoice(provider_id=STUB_PROVIDER, model_name=STUB_TOOLS_MODEL),
            engine=EngineChoice(engine_id=MINIMAL_GIT.engine_id, version=MINIMAL_GIT.version),
            tools=[AgentToolChoice(tool_id=t) for t in tools],
        ),
    )
    await h.service.publish_agent(ctx, agent.id, agent.revision)
    return agent.id


def _of(problems: list[CompatibilityProblem], agent_id: str) -> set[tuple[int, str, str]]:
    return {(p.version, p.kind, p.name) for p in problems if p.agent_id == agent_id}


@pytest.mark.parametrize("source", ["openapi", "mcp"])
async def test_an_imported_tool_is_looked_for_in_its_own_tenant(
    harness: RealAgentsHarness, source: str
) -> None:
    """No release ships an imported tool, so the check asks the tenant's own versions. Another
    tenant's import does not count, nor another version, and a built-in tool the release dropped
    is still reported."""
    harness.engines.descriptors_ = (MINIMAL_GIT,)
    harness.add_tool(IMPORTED, 2)
    harness.add_tool(BUILTIN, 1)
    ana = await harness.context("t1", "session", "owner")
    bea = await harness.context("t2", "session", "owner")
    mine = await _published(harness, ana, IMPORTED, BUILTIN)
    theirs = await _published(harness, bea, IMPORTED)
    plant_imported(harness.su, ana, IMPORTED, 2, source=source)
    plant_imported(harness.su, bea, IMPORTED, 1, source=source)

    release = PlatformRelease(
        version="next", engines=frozenset({(MINIMAL_GIT.engine_id, MINIMAL_GIT.version)})
    )
    problems = await harness.upgrade_check().check_upgrade_compatibility(release)
    assert _of(problems, mine) == {(1, "tool", f"{BUILTIN}@1")}
    assert _of(problems, theirs) == {(1, "tool", f"{IMPORTED}@2")}
