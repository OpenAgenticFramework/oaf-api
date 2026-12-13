# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Using a starter against the real M6 and M8 (oaf-api#92)."""

from collections.abc import AsyncIterator, Callable
from typing import Any

import httpx2 as httpx
import pytest
from fastapi import FastAPI
from oaf_kernel.context import TenantContext, current_context
from oaf_kernel.contracts.m04_providers import ModelDefaults, ModelRef
from oaf_kernel.contracts.m05_tools import AssignmentTarget
from oaf_kernel.errors import ApiError, install_error_handler
from oaf_kernel.pagination import PageParams

from oaf_api.m05_tools.catalogue import BUILTIN_TOOLS, StaticToolCatalogue
from oaf_api.m06_agents.types import AgentDraftChange
from oaf_api.starters.routes import starters_router
from oaf_api.starters.service import Starters
from tests.dbsupport import Install
from tests.m06.harness import MINIMAL_MEMORY, STUB_PROVIDER, STUB_TOOLS_MODEL, StubEngines
from tests.m08.harness import RealWorkflowsHarness
from tests.starters.shipped import shipped_tools
from tests.starters.test_newsletter import VALUES
from tests.starters.test_shipped_starters import SPECS
from tests.starters.test_shipped_starters import VALUES as ALL_VALUES


@pytest.fixture
async def harness(install: Install, fresh_db: str) -> AsyncIterator[RealWorkflowsHarness]:
    h = RealWorkflowsHarness(install, fresh_db)
    await h.start()
    h.models.defaults = ModelDefaults(
        new_agent_model=ModelRef(provider_id=STUB_PROVIDER, model_name=STUB_TOOLS_MODEL)
    )
    # The feed tool is the shipped package's, which a real install registers at start.
    h.agents._platform_names = frozenset({"internal.example.net"})
    # The shipped engine keeps a conversation; the harness's own is an older one.
    h.agents._engines = StubEngines([MINIMAL_MEMORY])
    h.agents._tools = StaticToolCatalogue((*BUILTIN_TOOLS, *shipped_tools()))
    try:
        yield h
    finally:
        await h.close()


def starters(h: RealWorkflowsHarness) -> Starters:
    return Starters(h.agents, h.service, h.connections, h.models)


def values(h: RealWorkflowsHarness, ctx: TenantContext, kind: str = "gmail") -> dict[str, Any]:
    return {**VALUES, "connection_id": h.connections.add(ctx.actor.id, kind=kind)}


async def left(h: RealWorkflowsHarness, ctx: TenantContext) -> tuple[int, int]:
    agents = await h.agents.list_agents(ctx, None, None, PageParams())
    workflows = await h.service.list_workflows(ctx, None, None, PageParams())
    return len(agents.items), len(workflows.items)


async def test_a_builder_gets_a_workflow_and_its_agent(harness: RealWorkflowsHarness) -> None:
    ctx = await harness.context("t1", "session", "builder")
    used = await starters(harness).use_starter(ctx, "newsletter", values(harness, ctx), "en")
    assert used.workflow_id is not None
    workflow = await harness.service.get_workflow(ctx, used.workflow_id)
    agent = await harness.agents.get_agent(ctx, used.agent_ids[0])
    assert workflow.name == VALUES["name"] and workflow.problems == []
    read = next(n for n in workflow.graph.nodes if n.id == "read")
    assert read.settings["agent_id"] == agent.id
    assert agent.state == workflow.state == "draft"
    assert [t.tool_id for t in agent.tools] == ["rss.read"]
    asks = next(n for n in workflow.graph.nodes if n.id == "approve")
    assert asks.settings["recipients"] == [ctx.actor.id]
    limit = workflow.settings.max_run_time_s
    assert limit is not None and asks.settings["deadline_s"] < limit


async def test_the_agent_publishes_as_it_was_made(harness: RealWorkflowsHarness) -> None:
    ctx = await harness.context("t1", "session", "builder")
    used = await starters(harness).use_starter(ctx, "newsletter", values(harness, ctx), "en")
    agent = await harness.agents.get_agent(ctx, used.agent_ids[0])
    await harness.agents.publish_agent(ctx, agent.id, agent.revision)


@pytest.mark.parametrize("slug", sorted(set(SPECS) - {"newsletter"}))
async def test_each_starter_is_made_and_its_agent_publishes(
    harness: RealWorkflowsHarness, slug: str
) -> None:
    ctx = await harness.context("t1", "session", "builder")
    given = dict(ALL_VALUES[slug])
    for field in SPECS[slug].starter.fields:
        if field.kind == "connection":
            kind = field.connection_kinds[0]
            given[field.name] = harness.connections.add(ctx.actor.id, kind=kind)
    used = await starters(harness).use_starter(ctx, slug, given, "es")
    for agent_id in used.agent_ids:
        agent = await harness.agents.get_agent(ctx, agent_id)
        await harness.agents.publish_agent(ctx, agent.id, agent.revision)
    assert (used.workflow_id is not None) == (SPECS[slug].starter.kind == "workflow")
    if used.workflow_id is not None:
        workflow = await harness.service.get_workflow(ctx, used.workflow_id)
        assert workflow.problems == []


async def test_the_same_agent_is_used_again_and_says_whether_it_is_published(
    harness: RealWorkflowsHarness,
) -> None:
    ctx = await harness.context("t1", "session", "builder")
    service, given = starters(harness), values(harness, ctx)
    first = await service.use_starter(ctx, "newsletter", given, "en")
    assert [(a.state, a.reused) for a in first.agents] == [("draft", False)]
    again = await service.use_starter(ctx, "newsletter", {**given, "name": "Second"}, "en")
    assert [(a.id, a.state, a.reused) for a in again.agents] == [
        (first.agent_ids[0], "draft", True)
    ]
    assert again.workflow_id is not None and again.workflow_id != first.workflow_id
    read = next(
        n
        for n in (await harness.service.get_workflow(ctx, again.workflow_id)).graph.nodes
        if n.id == "read"
    )
    assert read.settings["agent_id"] == first.agent_ids[0]
    agent = await harness.agents.get_agent(ctx, first.agent_ids[0])
    await harness.agents.publish_agent(ctx, agent.id, agent.revision)
    third = await service.use_starter(ctx, "newsletter", given, "en")
    assert [(a.id, a.state) for a in third.agents] == [(agent.id, "published")]
    assert await left(harness, ctx) == (1, 3)


async def test_an_agent_that_differs_or_is_somebody_elses_is_not_used(
    harness: RealWorkflowsHarness,
) -> None:
    ctx = await harness.context("t1", "session", "builder")
    other = await harness.context("t1", "session", "builder")
    service, given = starters(harness), values(harness, ctx)
    first = await service.use_starter(ctx, "newsletter", given, "en")
    for change in ({"feeds": ["https://example.net/rss"]}, {"topics": ["Sports"]}):
        used = await service.use_starter(ctx, "newsletter", {**given, **change}, "en")
        assert not used.agents[0].reused
    used = await service.use_starter(other, "newsletter", values(harness, other), "en")
    assert not used.agents[0].reused
    # Published, then changed: what runs is no longer what the starter would make.
    agent = await harness.agents.get_agent(ctx, first.agent_ids[0])
    await harness.agents.publish_agent(ctx, agent.id, agent.revision)
    agent = await harness.agents.get_agent(ctx, agent.id)
    edit = AgentDraftChange(guidelines="Be brief.")
    await harness.agents.update_agent_draft(ctx, agent.id, agent.revision, edit)
    used = await service.use_starter(ctx, "newsletter", given, "en")
    assert not used.agents[0].reused


async def test_an_agent_used_again_is_kept_when_the_workflow_fails(
    harness: RealWorkflowsHarness, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx = await harness.context("t1", "session", "builder")
    given = values(harness, ctx)
    await starters(harness).use_starter(ctx, "newsletter", given, "en")

    async def fail(*_: object, **__: object) -> None:
        raise ApiError("platform.unavailable", status=503)

    monkeypatch.setattr(harness.service, "create_workflow", fail)
    with pytest.raises(ApiError, match="platform.unavailable"):
        await starters(harness).use_starter(ctx, "newsletter", given, "en")
    assert await left(harness, ctx) == (1, 1)


async def test_nothing_is_left_when_the_workflow_fails(
    harness: RealWorkflowsHarness, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx = await harness.context("t1", "session", "builder")

    async def fail(*_: object, **__: object) -> None:
        raise ApiError("platform.unavailable", status=503)

    monkeypatch.setattr(harness.service, "create_workflow", fail)
    with pytest.raises(ApiError, match="platform.unavailable"):
        await starters(harness).use_starter(ctx, "newsletter", values(harness, ctx), "en")
    assert await left(harness, ctx) == (0, 0)


async def test_nothing_is_left_when_the_agent_fails(harness: RealWorkflowsHarness) -> None:
    ctx = await harness.context("t1", "session", "builder")
    given = {**values(harness, ctx), "feeds": ["https://internal.example.net/rss"]}
    with pytest.raises(ApiError, match="agent.allowed_host_invalid"):
        await starters(harness).use_starter(ctx, "newsletter", given, "en")
    assert await left(harness, ctx) == (0, 0)


async def test_the_connection_must_be_the_callers_and_an_email_account(
    harness: RealWorkflowsHarness,
) -> None:
    ctx = await harness.context("t1", "session", "builder")
    other = await harness.context("t1", "session", "builder")
    with pytest.raises(ApiError) as wrong_kind:
        await starters(harness).use_starter(
            ctx, "newsletter", values(harness, ctx, kind="github_token"), "en"
        )
    assert wrong_kind.value.details == {"field": "connection_id", "reason": "connection_kind"}
    with pytest.raises(ApiError, match="connection.use_forbidden"):
        await starters(harness).use_starter(ctx, "newsletter", values(harness, other), "en")
    assert await left(harness, ctx) == (0, 0)


@pytest.mark.parametrize(("creator", "breaks"), [(True, False), (False, False), (True, True)])
async def test_the_new_workflow_may_use_the_key_when_the_person_may_allow_it(
    harness: RealWorkflowsHarness, creator: bool, breaks: bool
) -> None:
    ctx = await harness.context("t1", "session", "builder")
    key = harness.connections.add(ctx.actor.id, kind="http_api_key")
    harness.connections.may_assign = creator
    harness.connections.assign_breaks = breaks
    given = {**ALL_VALUES["lead-finder"], "connection_id": key}
    used = await starters(harness).use_starter(ctx, "lead-finder", given, "en")
    assert used.workflow_id is not None
    target = AssignmentTarget(target_kind="workflow", target_id=used.workflow_id)
    assert harness.connections.assigned == ([(key, target)] if creator and not breaks else [])
    assert await left(harness, ctx) == (0, 1)


async def test_an_email_account_is_not_assigned(harness: RealWorkflowsHarness) -> None:
    ctx = await harness.context("t1", "session", "builder")
    await starters(harness).use_starter(ctx, "newsletter", values(harness, ctx), "en")
    assert harness.connections.assigned == []


async def test_no_default_model_is_named(harness: RealWorkflowsHarness) -> None:
    harness.models.defaults = ModelDefaults()
    ctx = await harness.context("t1", "session", "builder")
    with pytest.raises(ApiError) as caught:
        await starters(harness).use_starter(ctx, "newsletter", values(harness, ctx), "en")
    assert caught.value.details == {"field": "model", "reason": "no_default_model"}


async def test_the_routes_answer_in_the_requests_language(harness: RealWorkflowsHarness) -> None:
    ctx = await harness.context("t1", "session", "builder")
    app = FastAPI()
    install_error_handler(app)
    app.include_router(starters_router(starters(harness)), prefix="/v1")
    caller: Callable[[], TenantContext] = lambda: ctx  # noqa: E731
    app.dependency_overrides[current_context] = caller
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://api.test"
    ) as http:
        listed = (await http.get("/v1/starters")).json()["items"]
        one = await http.get("/v1/starters/newsletter")
        missing = await http.get("/v1/starters/nothing")
        used = await http.post(
            "/v1/starters/newsletter/use",
            json={"values": values(harness, ctx)},
            headers={"Accept-Language": "es-CL,es;q=0.9"},
        )
    assert {s["slug"] for s in listed} == set(SPECS) and one.json() == listed[0]
    assert missing.status_code == 404
    assert used.status_code == 201
    agent = await harness.agents.get_agent(ctx, used.json()["agent_ids"][0])
    assert agent.name.endswith(": lector de fuentes")
