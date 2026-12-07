# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M6's agent routes over HTTP: the viewer's conditional poll and the request's language
(oaf-api#47, slice 3). The real router over the real service, as the gateway mounts it."""

from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager

import httpx2 as httpx
from fastapi import FastAPI
from oaf_kernel.context import TenantContext, current_context
from oaf_kernel.errors import install_error_handler
from oaf_kernel.ids import new_id

from oaf_api.m06_agents.routes import agents_router
from oaf_api.m06_agents.specialisations import SPECIALISATIONS
from oaf_api.m06_agents.types import AgentDraftChange, AgentModelChoice, EngineChoice
from tests.m06.harness import (
    MINIMAL,
    MINIMAL_GIT,
    STUB_MODEL,
    STUB_PROVIDER,
    RealAgentsHarness,
)


@asynccontextmanager
async def _http(harness: RealAgentsHarness, ctx: TenantContext) -> AsyncIterator[httpx.AsyncClient]:
    app = FastAPI()
    install_error_handler(app)
    app.include_router(
        agents_router(harness.service),
        prefix="/v1",
    )
    caller: Callable[[], TenantContext] = lambda: ctx  # noqa: E731
    app.dependency_overrides[current_context] = caller
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://api.test"
    ) as http:
        yield http


async def test_viewer_gets_304_until_holder_saves(harness: RealAgentsHarness) -> None:
    """The outline's name (ADR 0008 point 3): a viewer polls ``getAgent`` with the ETag it holds
    and gets 304 with no body while nothing changed; the holder's save moves the ETag, and the
    next poll answers 200 with the new draft and the new tag."""
    holder = await harness.context("t1", "session", "admin")
    viewer = await harness.context("t1", "session", "admin")
    agent = await harness.service.create_agent(holder, "A", None)
    async with _http(harness, viewer) as http:
        first = await http.get(f"/v1/agents/{agent.id}")
        assert first.status_code == 200
        tag = first.headers["etag"]
        for _ in range(2):
            polled = await http.get(f"/v1/agents/{agent.id}", headers={"If-None-Match": tag})
            assert (polled.status_code, polled.content, polled.headers["etag"]) == (304, b"", tag)
        await harness.service.update_agent_draft(
            holder, agent.id, agent.revision, AgentDraftChange(prompt="saved")
        )
        moved = await http.get(f"/v1/agents/{agent.id}", headers={"If-None-Match": tag})
        assert moved.status_code == 200 and moved.headers["etag"] != tag
        assert moved.json()["prompt"] == "saved"


async def test_the_route_seeds_a_specialisation_in_the_requests_language(
    harness: RealAgentsHarness,
) -> None:
    ctx = await harness.context("t1", "session", "builder")
    async with _http(harness, ctx) as http:
        listed = (await http.get("/v1/agent-specialisations")).json()["items"]
        coding = next(s for s in listed if s["id"] == "coding")
        spanish = await http.post(
            "/v1/agents",
            json={"name": "Programador", "specialisation": "coding"},
            headers={"Accept-Language": "es-CL,es;q=0.9"},
        )
        english = await http.post("/v1/agents", json={"name": "Coder", "specialisation": "coding"})
        unknown = await http.post("/v1/agents", json={"name": "X", "specialisation": "astrologer"})
    assert spanish.status_code == english.status_code == 201
    assert spanish.json()["prompt"] == coding["es"]["prompt"]
    assert english.json()["prompt"] == coding["en"]["prompt"]
    assert unknown.status_code == 400
    assert unknown.json()["error"]["code"] == "agent.specialisation_not_found"
    # **Over HTTP, because that is the only place a caller sees it.** The assistant reads this body
    # and nothing else; a refusal that names the accepted ids only inside the process would be
    # invisible to the caller it is for.
    assert unknown.json()["error"]["details"] == {
        "accepted": [known.id for known in SPECIALISATIONS]
    }


async def test_publish_and_stop_answer_with_the_agents_new_etag(
    harness: RealAgentsHarness,
) -> None:
    """Publish and stop each move the draft revision, and each answers with the ETag ``getAgent``
    would now give, so a profile keeps polling with it instead of re-reading the agent."""
    ctx = await harness.context("t1", "session", "builder")
    agent = await harness.service.create_agent(ctx, "A", None)
    agent = await harness.service.update_agent_draft(
        ctx,
        agent.id,
        agent.revision,
        AgentDraftChange(
            model=AgentModelChoice(provider_id=STUB_PROVIDER, model_name=STUB_MODEL),
            engine=EngineChoice(engine_id=MINIMAL.engine_id, version=MINIMAL.version),
        ),
    )
    async with _http(harness, ctx) as http:
        published = await http.post(
            f"/v1/agents/{agent.id}/publish", headers={"If-Match": f'"{agent.revision}"'}
        )
        assert published.status_code == 200, published.text
        read = await http.get(f"/v1/agents/{agent.id}")
        assert published.headers["etag"] == read.headers["etag"] != f'"{agent.revision}"'
        stopped = await http.post(f"/v1/agents/{agent.id}/stop", json={})
        assert stopped.status_code == 200, stopped.text
        again = await http.get(f"/v1/agents/{agent.id}")
        assert stopped.headers["etag"] == again.headers["etag"] != read.headers["etag"]


async def test_the_engine_catalogue_and_an_avatar_over_http(harness: RealAgentsHarness) -> None:
    """oaf-api#487: the two the agents profile screen was missing. ``GET /v1/engines`` lists what
    the release ships, and ``PATCH /v1/agents/{id}`` takes the avatar's file id and reads it
    back, so the screen needs no read-only fallback for either."""
    harness.engines.descriptors_ = (MINIMAL, MINIMAL_GIT)
    ctx = await harness.context("t1", "session", "builder")
    agent = await harness.service.create_agent(ctx, "A", None)
    avatar = harness.files.allow(ctx, new_id("fil"))
    async with _http(harness, ctx) as http:
        engines = await http.get("/v1/engines")
        assert engines.status_code == 200, engines.text
        assert [(e["engine_id"], e["version"]) for e in engines.json()["items"]] == [
            (MINIMAL.engine_id, MINIMAL.version),
            (MINIMAL_GIT.engine_id, MINIMAL_GIT.version),
        ]
        assert engines.json()["items"][1]["supported_settings"] == ["git"]
        saved = await http.patch(
            f"/v1/agents/{agent.id}",
            json={"avatar_file_id": avatar},
            headers={"If-Match": f'"{agent.revision}"'},
        )
        assert saved.status_code == 200, saved.text
        assert saved.json()["avatar_file_id"] == avatar
        assert (await http.get(f"/v1/agents/{agent.id}")).json()["avatar_file_id"] == avatar
        refused = await http.patch(
            f"/v1/agents/{agent.id}",
            json={"avatar_file_id": new_id("fil")},
            headers={"If-Match": saved.headers["etag"]},
        )
    assert refused.status_code == 404
    assert refused.json()["error"]["code"] == "file.not_found"
