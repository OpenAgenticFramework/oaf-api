# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Child agents and the knowledge set at publish over the real M6 (oaf-api#47, slice 2)."""

import asyncio
import uuid

import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m06_agents import AgentVersionRef
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid, new_id, to_uuid

from oaf_api.m06_agents.types import AgentDraftChange, AgentModelChoice, EngineChoice
from tests.dbsupport import admin
from tests.m06.harness import MINIMAL, STUB_MODEL, STUB_PROVIDER, RealAgentsHarness


async def _error(awaitable: object) -> ApiError | None:
    try:
        await awaitable  # type: ignore[misc]
    except ApiError as exc:
        return exc
    return None


async def _draft(
    harness: RealAgentsHarness, ctx: TenantContext, name: str = "A", **fields: object
) -> str:
    agent = await harness.service.create_agent(ctx, name, None)
    await harness.service.update_agent_draft(
        ctx,
        agent.id,
        agent.revision,
        AgentDraftChange(
            prompt="p",
            model=AgentModelChoice(provider_id=STUB_PROVIDER, model_name=STUB_MODEL),
            engine=EngineChoice(engine_id=MINIMAL.engine_id, version=MINIMAL.version),
            **fields,  # type: ignore[arg-type]
        ),
    )
    return agent.id


async def _revision(harness: RealAgentsHarness, ctx: TenantContext, agent_id: str) -> int:
    return (await harness.service.get_agent(ctx, agent_id)).revision


async def _publish(harness: RealAgentsHarness, ctx: TenantContext, agent_id: str) -> object:
    return await harness.service.publish_agent(
        ctx, agent_id, await _revision(harness, ctx, agent_id)
    )


def _references(harness: RealAgentsHarness, child: str) -> list[tuple[str, str, int, int]]:
    rows = harness.su.execute(
        "SELECT referrer_kind, referrer_id, referrer_version, version "
        "FROM m06_agents.version_references WHERE agent_id = %s ORDER BY referrer_version",
        (to_uuid(child, "agt"),),
    ).fetchall()
    return [(r[0], r[1], r[2], r[3]) for r in rows]


# ------------------------------------------------------------------------------ child agents


async def test_publish_pins_each_child_to_its_live_version_and_records_the_reference(
    harness: RealAgentsHarness,
) -> None:
    """The frozen definition pins the child's current published version, and the pin is a
    ``version_references`` row written in the publish's own transaction (referrer: the parent's
    new version), so the child version cannot be deleted while the parent version can run."""
    ctx = await harness.context("t1", "session", "builder")
    child = await _draft(harness, ctx, "Child")
    await _publish(harness, ctx, child)
    parent = await _draft(harness, ctx, "Parent", child_agents=[child])
    assert (await harness.service.get_agent(ctx, parent)).child_agents == [child]
    published = await _publish(harness, ctx, parent)
    assert published.definition.child_agents == (AgentVersionRef(id=child, version=1),)  # type: ignore[attr-defined]
    assert _references(harness, child) == [("agent", parent, 1, 1)]
    # Deleting the parent releases what its versions pinned, and then the child goes.
    await harness.service.delete_agent(ctx, parent)
    assert _references(harness, child) == []
    await harness.service.delete_agent(ctx, child)


async def test_a_child_the_publisher_cannot_read_answers_as_one_not_published(
    harness: RealAgentsHarness,
) -> None:
    """A builder naming another builder's private, published agent learns nothing about it: the
    answer is ``agent.child_not_published``, exactly as for an id that names nothing. Once the
    child is shared with the publisher, the same draft publishes (the control)."""
    ana = await harness.context("t1", "session", "builder")
    bo = await harness.context("t1", "session", "builder")
    private = await _draft(harness, ana, "Private")
    await _publish(harness, ana, private)
    parent = await _draft(harness, bo, "Parent", child_agents=[private])
    refused = await _error(_publish(harness, bo, parent))
    assert refused is not None and refused.code == "agent.child_not_published"
    assert refused.details == {"agent_id": private}
    nothing = await _draft(harness, bo, "Other", child_agents=[new_id("agt")])
    absent = await _error(_publish(harness, bo, nothing))
    assert absent is not None and absent.code == "agent.child_not_published"
    harness.su.execute(
        "INSERT INTO m01_identity.shares (tenant_id, target_kind, target_id, user_id, actions) "
        "VALUES (%s, 'agent', %s, %s, ARRAY['agent.read'])",
        (to_uuid(bo.tenant_id, "ten"), private, to_uuid(bo.actor.id, "usr")),
    )
    assert await _error(_publish(harness, bo, parent)) is None


async def test_another_tenants_agent_is_never_pinned_as_a_child(
    harness: RealAgentsHarness,
) -> None:
    """Tenant 2 naming tenant 1's real, published agent gets the answer for an agent that does not
    exist, and no reference is written to tenant 1's version."""
    theirs = await harness.context("t1", "session", "owner")
    victim = await _draft(harness, theirs, "Victim")
    await _publish(harness, theirs, victim)
    mine = await harness.context("t2", "session", "owner")
    parent = await _draft(harness, mine, "Parent", child_agents=[victim])
    refused = await _error(_publish(harness, mine, parent))
    assert refused is not None and refused.code == "agent.child_not_published"
    assert _references(harness, victim) == []
    assert harness.version_count(to_uuid(parent, "agt")) == 0


@pytest.mark.parametrize("choice", ["not-an-id", "self", "twice"])
async def test_a_draft_write_refuses_a_child_that_could_never_be_pinned(
    harness: RealAgentsHarness, choice: str
) -> None:
    ctx = await harness.context("t1", "session", "builder")
    agent = await _draft(harness, ctx)
    other = new_id("agt")
    children = {"not-an-id": [other, "agt_nope"], "self": [agent], "twice": [other, other]}[choice]
    refused = await _error(
        harness.service.update_agent_draft(
            ctx,
            agent,
            await _revision(harness, ctx, agent),
            AgentDraftChange(child_agents=children),
        )
    )
    assert refused is not None and refused.code == "request.validation"
    assert refused.details == {"field": f"child_agents[{0 if choice == 'self' else 1}]"}


async def test_a_child_stopped_while_the_publish_waits_on_its_row_is_refused(
    harness: RealAgentsHarness,
) -> None:
    """The publish holds each child's row ``FOR SHARE`` from its re-read to its commit. A stop of
    the child that holds the row first makes the publish wait, and once the stop commits the
    publish sees the child unpublished and is refused, with nothing frozen. Read without the row
    lock, the publish would pin a version the child no longer serves as live."""
    ctx = await harness.context("t1", "session", "builder")
    child = await _draft(harness, ctx, "Child")
    await _publish(harness, ctx, child)
    parent = await _draft(harness, ctx, "Parent", child_agents=[child])
    revision = await _revision(harness, ctx, parent)
    blocker = admin(harness.database)
    try:
        blocker.execute("BEGIN")
        blocker.execute(
            "SELECT 1 FROM m06_agents.agents WHERE id = %s FOR UPDATE", (to_uuid(child, "agt"),)
        )
        publish = asyncio.create_task(harness.service.publish_agent(ctx, parent, revision))
        waited = await _lock_waiters(harness, 1)
        blocker.execute(
            "UPDATE m06_agents.agents SET state = 'draft', current_version = NULL WHERE id = %s",
            (to_uuid(child, "agt"),),
        )
        blocker.execute("COMMIT")
    finally:
        blocker.close()
    refused = await asyncio.wait_for(_error(publish), 10)
    assert refused is not None and refused.code == "agent.child_not_published"
    assert waited, "the publish read the child without waiting for its row"
    assert harness.version_count(to_uuid(parent, "agt")) == 0


async def _lock_waiters(harness: RealAgentsHarness, at_least: int) -> bool:
    for _ in range(100):
        row = harness.su.execute(
            "SELECT count(*) FROM pg_stat_activity "
            "WHERE datname = current_database() AND wait_event_type = 'Lock'"
        ).fetchone()
        if row is not None and row[0] >= at_least:
            return True
        await asyncio.sleep(0.05)
    return False


# ------------------------------------------------------------------------------ knowledge


def _plant_set(
    harness: RealAgentsHarness, ctx: TenantContext, agent_id: str, status: str, tokens: int
) -> str:
    """A knowledge set of ``agent_id``, named by its draft. Planted: ingestion is oaf-api#49's,
    and no route writes ``knowledge_set_id`` yet."""
    knowledge = uuid.uuid4()
    harness.su.execute(
        "INSERT INTO m06_agents.knowledge_sets (id, tenant_id, agent_id, source_digest, mode, "
        "token_count, status, reason_code, finished_at) VALUES (%s, %s, %s, 'digest', 'prompt', "
        "%s, %s, %s, CASE WHEN %s THEN NULL ELSE now() END)",
        (
            knowledge,
            to_uuid(ctx.tenant_id, "ten"),
            to_uuid(agent_id, "agt"),
            tokens,
            status,
            "ingestion.failed" if status == "failed" else None,
            status == "building",
        ),
    )
    harness.su.execute(
        "UPDATE m06_agents.agents SET knowledge_set_id = %s, knowledge_mode = 'prompt' "
        "WHERE id = %s",
        (knowledge, to_uuid(agent_id, "agt")),
    )
    return from_uuid(knowledge, "kset")


@pytest.mark.parametrize("status", ["building", "failed"])
async def test_publish_refuses_knowledge_that_is_not_ready(
    harness: RealAgentsHarness, status: str
) -> None:
    ctx = await harness.context("t1", "session", "builder")
    agent = await _draft(harness, ctx)
    _plant_set(harness, ctx, agent, status, 10)
    refused = await _error(_publish(harness, ctx, agent))
    assert refused is not None and refused.code == "agent.knowledge_not_ready"
    assert harness.version_count(to_uuid(agent, "agt")) == 0


@pytest.mark.parametrize(("tokens", "mode"), [(2048, "prompt"), (2049, "indexed")])
async def test_knowledge_mode_is_decided_against_the_models_context_window(
    harness: RealAgentsHarness, tokens: int, mode: str
) -> None:
    """ADR 0005 rule 1: in the prompt up to min(20,000, 25 % of the smallest context window). The
    harness's model has an 8,192-token window, so 2,048 tokens is the boundary: at it the set goes
    in the prompt, one token over it is searched."""
    ctx = await harness.context("t1", "session", "builder")
    agent = await _draft(harness, ctx)
    knowledge = _plant_set(harness, ctx, agent, "ready", tokens)
    published = await _publish(harness, ctx, agent)
    frozen = published.definition  # type: ignore[attr-defined]
    assert (frozen.knowledge_set_id, frozen.knowledge_mode) == (knowledge, mode)
