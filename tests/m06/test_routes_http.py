# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M6's agent routes over HTTP: the viewer's conditional poll and the request's language
(oaf-api#47, slice 3). The real router over the real service, as the gateway mounts it."""

import hashlib
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager

import httpx2 as httpx
from fastapi import FastAPI
from oaf_kernel.context import TenantContext, current_context
from oaf_kernel.contracts.m06_agents import HostGrantCreate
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


async def test_a_poll_sees_a_robot_change_that_moves_no_revision(
    harness: RealAgentsHarness,
) -> None:
    """The robot is metadata: a robot change alone moves no draft revision, so the ETag carries the
    robot too (``"<revision>-<robot>"``). A viewer polling with the tag it holds gets 200 and the
    new robot after a reroll, and 304 again with the new tag. ``If-Match`` reads the revision only:
    the old tag, the new one and a bare ``"<revision>"`` all still save; a stale revision is
    ``agent.stale_draft``."""
    holder = await harness.context("t1", "session", "admin")
    viewer = await harness.context("t1", "session", "admin")
    agent = await harness.service.create_agent(holder, "A", None)
    picked = "rbt_" + "7" * 16
    robot = hashlib.sha256(picked.encode()).hexdigest()[:16]
    async with _http(harness, viewer) as http, _http(harness, holder) as edits:
        first = await http.get(f"/v1/agents/{agent.id}")
        tag = first.headers["etag"]
        mark = hashlib.sha256(agent.avatar_seed.encode()).hexdigest()[:16]
        assert tag == f'"{agent.revision}-{mark}"'
        rerolled = await edits.patch(
            f"/v1/agents/{agent.id}", json={"avatar_seed": picked}, headers={"If-Match": tag}
        )
        assert rerolled.status_code == 200, rerolled.text
        new_tag = rerolled.headers["etag"]
        assert new_tag == f'"{agent.revision}-{robot}"' != tag
        assert rerolled.json()["revision"] == agent.revision
        moved = await http.get(f"/v1/agents/{agent.id}", headers={"If-None-Match": tag})
        assert moved.status_code == 200 and moved.headers["etag"] == new_tag
        assert moved.json()["avatar_seed"] == picked
        still = await http.get(f"/v1/agents/{agent.id}", headers={"If-None-Match": new_tag})
        assert (still.status_code, still.content) == (304, b"")
        # A bare revision, a tag from before the robot part, never answers 304: it reads again.
        bare = f'"{agent.revision}"'
        assert (
            await http.get(f"/v1/agents/{agent.id}", headers={"If-None-Match": bare})
        ).status_code == 200
        # If-Match compares the revision only: the tag held before the reroll still saves.
        saved = await edits.patch(
            f"/v1/agents/{agent.id}", json={"prompt": "one"}, headers={"If-Match": tag}
        )
        assert saved.status_code == 200, saved.text
        assert saved.headers["etag"] == f'"{agent.revision + 1}-{robot}"'
        again = await edits.patch(
            f"/v1/agents/{agent.id}",
            json={"prompt": "two"},
            headers={"If-Match": f'"{agent.revision + 1}"'},
        )
        assert again.status_code == 200, again.text
        stale = await edits.patch(
            f"/v1/agents/{agent.id}",
            json={"avatar_seed": "rbt_" + "6" * 16},
            headers={"If-Match": new_tag},
        )
        assert stale.status_code == 412
        assert stale.json()["error"]["code"] == "agent.stale_draft"
        for malformed in ('"*"', f'"{agent.revision + 2}-xyz"', "*"):
            refused = await edits.patch(
                f"/v1/agents/{agent.id}", json={"prompt": "x"}, headers={"If-Match": malformed}
            )
            assert refused.status_code == 412, malformed
    assert (await harness.service.get_agent(holder, agent.id)).avatar_seed == picked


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
        assert published.headers["etag"] == read.headers["etag"]
        assert not published.headers["etag"].startswith(f'"{agent.revision}-')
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


async def test_the_assistant_changes_examples_hosts_and_tools_in_one_patch(
    harness: RealAgentsHarness,
) -> None:
    """OpenAgenticFramework#67: one ``PATCH`` that changes several fields is taken whole, and one
    field the draft does not have refuses it whole."""
    harness.add_tool("oaf.lookup", 1)
    ctx = await harness.context("t1", "session", "builder")
    agent = await harness.service.create_agent(ctx, "A", None)
    assistant = ctx.model_copy(update={"credential": "run", "source": "assistant"})
    changes = {
        "examples": [{"input": "Ana, ana@acme.example", "output": "ana@acme.example"}],
        "allowed_hosts": ["feeds.example.org"],
        "tools": [{"tool_id": "oaf.lookup"}],
    }
    async with _http(harness, assistant) as http:
        refused = await http.patch(
            f"/v1/agents/{agent.id}",
            json={**changes, "hosts": []},
            headers={"If-Match": f'"{agent.revision}"'},
        )
        assert refused.status_code == 422, refused.text
        saved = await http.patch(
            f"/v1/agents/{agent.id}",
            json=changes,
            headers={"If-Match": f'"{agent.revision}"'},
        )
        assert saved.status_code == 200, saved.text
    after = await harness.service.get_agent(ctx, agent.id)
    assert after.revision == agent.revision + 1
    assert [e.model_dump() for e in after.examples] == changes["examples"]
    assert after.allowed_hosts == ["feeds.example.org"]
    assert [t.tool_id for t in after.tools] == ["oaf.lookup"]


# --- host grants (OpenAgenticFramework#55) ---------------------------------------------------


async def _granted(harness: RealAgentsHarness) -> tuple[TenantContext, str]:
    owner = await harness.context("t1", "session", "owner")
    agent = await harness.service.create_agent(owner, "Feed", None)
    await harness.service.add_host_grant(
        owner, HostGrantCreate(agent_id=agent.id, host="mistral.ai", from_run_id="run_1")
    )
    return owner, agent.id


async def test_list_host_grants_route(harness: RealAgentsHarness) -> None:
    owner, agent = await _granted(harness)
    async with _http(harness, owner) as http:
        listed = await http.get(f"/v1/agents/{agent}/host-grants")
    assert listed.status_code == 200, listed.text
    [item] = listed.json()["items"]
    assert set(item) == {"agent_id", "host", "granted_by", "granted_at", "from_run_id"}
    assert (item["agent_id"], item["host"], item["from_run_id"]) == (agent, "mistral.ai", "run_1")
    assert item["granted_by"] == {"kind": "user", "id": owner.actor.id}


async def test_revoke_host_grant_route(harness: RealAgentsHarness) -> None:
    owner, agent = await _granted(harness)
    async with _http(harness, owner) as http:
        removed = await http.delete(f"/v1/agents/{agent}/host-grants/mistral.ai")
        again = await http.delete(f"/v1/agents/{agent}/host-grants/mistral.ai")
        upper = await http.delete(f"/v1/agents/{agent}/host-grants/Mistral.AI")
    assert (removed.status_code, removed.content) == (204, b"")
    assert (again.status_code, again.json()["error"]["code"]) == (
        404,
        "agent.host_grant_not_found",
    )
    assert (upper.status_code, upper.json()["error"]["code"]) == (400, "request.validation")


async def test_a_reader_cannot_revoke_over_http(harness: RealAgentsHarness) -> None:
    """Review focus 4, over the route: 403 and the grant is still listed."""
    owner, agent = await _granted(harness)
    reader = await harness.context("t1", "session", "operator")
    harness.share_agent(reader, agent)
    async with _http(harness, reader) as http:
        refused = await http.delete(f"/v1/agents/{agent}/host-grants/mistral.ai")
        listed = await http.get(f"/v1/agents/{agent}/host-grants")
    assert (refused.status_code, refused.json()["error"]["code"]) == (403, "auth.forbidden")
    assert [g["host"] for g in listed.json()["items"]] == ["mistral.ai"]
