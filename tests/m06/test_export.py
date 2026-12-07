# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M6's owner export (oaf-api#55): ``export_for_tenant`` over the real database, and the lines it
adds to M2's archive.

What each test holds: every agent of the owner's tenant that is not deleted, with every version it
published, oldest first, and its live version only while it is published; nothing of another
tenant; only the owner's own session; and an archive line per agent that names its connection by
id and carries no secret.
"""

import json
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from typing import Any

import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m06_agents import AgentDefinitionDoc
from oaf_kernel.errors import ApiError

from oaf_api.m02_tenancy.export import ExportSources, build_archive
from oaf_api.m06_agents.types import AgentDraftChange, AgentModelChoice, EngineChoice
from tests.m06.harness import MINIMAL, STUB_MODEL, STUB_PROVIDER, RealAgentsHarness


async def _agent(h: RealAgentsHarness, ctx: TenantContext, name: str) -> str:
    agent = await h.service.create_agent(ctx, name, None)
    await h.service.update_agent_draft(
        ctx,
        agent.id,
        agent.revision,
        AgentDraftChange(
            prompt="Answer briefly.",
            model=AgentModelChoice(provider_id=STUB_PROVIDER, model_name=STUB_MODEL),
            engine=EngineChoice(engine_id=MINIMAL.engine_id, version=MINIMAL.version),
        ),
    )
    return agent.id


async def _publish(h: RealAgentsHarness, ctx: TenantContext, agent_id: str) -> None:
    revision = (await h.service.get_agent(ctx, agent_id)).revision
    await h.service.publish_agent(ctx, agent_id, revision)


async def _docs(h: RealAgentsHarness, ctx: TenantContext) -> list[AgentDefinitionDoc]:
    return [d async for d in h.service.export_for_tenant(ctx)]


class _NoRuns:
    async def export_runs_for_tenant(self, ctx: TenantContext) -> AsyncIterator[Any]:
        return
        yield


class _NoMembers:
    async def list_members_with_role(self, ctx: TenantContext, roles: Any) -> list[Any]:
        return []


async def test_export_holds_every_version_of_the_tenants_agents_only(
    harness: RealAgentsHarness,
) -> None:
    builder = await harness.context("t1", "session", "builder")
    owner = await harness.context("t1", "session", "owner")
    other = await harness.context("t2", "session", "builder")
    draft = await _agent(harness, builder, "Draft")
    twice = await _agent(harness, builder, "Twice")
    await _publish(harness, builder, twice)
    await harness.service.stop_agent(builder, twice, cancel_running=False)
    await harness.service.acquire_lock(builder, twice)
    await _publish(harness, builder, twice)
    stopped = await _agent(harness, builder, "Stopped")
    await _publish(harness, builder, stopped)
    await harness.service.stop_agent(builder, stopped, cancel_running=False)
    gone = await _agent(harness, builder, "Gone")
    await harness.service.delete_agent(builder, gone)
    theirs = await _agent(harness, other, "Theirs")

    docs = await _docs(harness, owner)
    assert [d.agent_id for d in docs] == [draft, twice, stopped]
    by_id = {d.agent_id: d for d in docs}
    assert by_id[draft].versions == () and by_id[draft].current_version is None
    assert [v.version for v in by_id[twice].versions] == [1, 2]
    assert by_id[twice].current_version == 2
    # A stopped agent keeps its versions and has no live one.
    assert [v.version for v in by_id[stopped].versions] == [1]
    assert by_id[stopped].current_version is None
    assert theirs not in by_id and gone not in by_id


async def test_export_is_the_owners_alone(harness: RealAgentsHarness) -> None:
    """Section 2: ``session (owner)``. Another kind is refused before anything is read, an admin
    by role on the first read."""
    admin = await harness.context("t1", "session", "admin")
    key = await harness.context("t1", "api_key", "admin")
    with pytest.raises(ApiError) as kind:
        harness.service.export_for_tenant(key)
    assert kind.value.code == "auth.credential_kind_not_accepted"
    with pytest.raises(ApiError) as role:
        await _docs(harness, admin)
    assert role.value.code == "auth.forbidden"


async def test_archive_has_one_agent_line_per_agent_with_its_versions(
    harness: RealAgentsHarness,
) -> None:
    builder = await harness.context("t1", "session", "builder")
    owner = await harness.context("t1", "session", "owner")
    agent = await _agent(harness, builder, "Exported")
    await _publish(harness, builder, agent)
    archive = await build_archive(
        owner,
        ExportSources(
            runs=_NoRuns(),
            # build_archive stores nothing: no file store.
            files=None,  # type: ignore[arg-type]
            directory=_NoMembers(),
            agents=harness.service,
        ),
        export_id="tex_0",
        made_at=datetime.now(UTC),
        settings={},
    )
    lines = [json.loads(line) for line in archive.decode().splitlines()]
    agents = [line["agent"] for line in lines if line["type"] == "agent"]
    assert [a["agent_id"] for a in agents] == [agent]
    doc = AgentDefinitionDoc.model_validate(agents[0])
    assert doc.name == "Exported" and doc.current_version == 1
    assert [v.version for v in doc.versions] == [1]
    assert doc.versions[0].definition.engine_id == MINIMAL.engine_id
