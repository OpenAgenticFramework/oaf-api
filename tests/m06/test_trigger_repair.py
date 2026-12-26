# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""An agent's publish that dies before it tells M11 (oaf-api#16): the move it owes is found and
sent again, and a firing starts the new version."""

import asyncio
from typing import Any

import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m06_agents import AgentVersionRef
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import to_uuid

from oaf_api import trigger_repair
from oaf_api.m06_agents.service import PostgresAgents
from oaf_api.m06_agents.types import AgentDraftChange, AgentModelChoice, EngineChoice
from tests.m06.harness import MINIMAL, STUB_MODEL, STUB_PROVIDER, RealAgentsHarness
from tests.m06.test_routes_http import _http
from tests.trigger_moves import Firings, PinningTriggers, ProcessDied, age, pending

TABLE = "m06_agents.agents"


def _service(h: RealAgentsHarness, m11: Any) -> PostgresAgents:
    """The agents service of one API process: a new one is that process started again."""
    return PostgresAgents(
        h.engine,
        h.audit,
        h.m01.authorizer,
        h.models,
        h.engines,
        tools=h.tools,
        connections=h.connections,
        pins=h.pins,
        scopes=h.m01.credentials,
        clock=h.now,
        triggers=m11,
    )


async def _publish(service: PostgresAgents, ctx: TenantContext, agent_id: str) -> int:
    revision = (await service.get_agent(ctx, agent_id)).revision
    return (await service.publish_agent(ctx, agent_id, revision)).version


async def _live(h: RealAgentsHarness, m11: PinningTriggers) -> tuple[TenantContext, str, Firings]:
    """An agent live at version 1 with one trigger pinning it."""
    service = _service(h, m11)
    ctx = await h.context("t1", "session", "builder")
    agent = await service.create_agent(ctx, "Helper", None)
    await service.update_agent_draft(
        ctx,
        agent.id,
        agent.revision,
        AgentDraftChange(
            prompt="p",
            model=AgentModelChoice(provider_id=STUB_PROVIDER, model_name=STUB_MODEL),
            engine=EngineChoice(engine_id=MINIMAL.engine_id, version=MINIMAL.version),
        ),
    )
    firings = Firings(h.m01, h.su, "agent", agent.id)
    await firings.job(1)
    assert await _publish(service, ctx, agent.id) == 1
    return ctx, agent.id, firings


async def _die_publishing(h: RealAgentsHarness, m11: Any, ctx: TenantContext, agent: str) -> None:
    """The next version commits and the process dies before M11 is told."""
    service = _service(h, m11)

    async def die() -> None:
        raise ProcessDied

    service._before_follow = die
    with pytest.raises(ProcessDied):
        await _publish(service, ctx, agent)


async def _fire(h: RealAgentsHarness, firings: Firings) -> int:
    async def frozen(job: TenantContext, version: int) -> Any:
        return await h.service.get_frozen(
            job, AgentVersionRef(id=firings.target_id, version=version)
        )

    return await firings.fire(h.service.current_published, frozen)


def _m11(h: RealAgentsHarness) -> PinningTriggers:
    return PinningTriggers(h.su, TABLE, "agt")


async def test_a_publish_killed_before_m11_is_repaired_and_a_firing_starts_the_new_version(
    harness: RealAgentsHarness,
) -> None:
    m11 = _m11(harness)
    ctx, agent, firings = await _live(harness, m11)
    row = to_uuid(agent, "agt")
    assert await _fire(harness, firings) == 1
    assert not pending(harness.su, TABLE, row)

    await _die_publishing(harness, m11, ctx, agent)
    # The fault itself: version 2 is live, the trigger pins 1, and its firing starts nothing.
    assert (await harness.service.current_published(ctx, agent)).version == 2
    assert firings.pin() == 1
    with pytest.raises(ApiError) as refused:
        await _fire(harness, firings)
    assert refused.value.code == "run.definition_not_published"
    assert pending(harness.su, TABLE, row)

    # The process is started again, and somebody else who may publish the agent comes by.
    restarted = _service(harness, m11)
    admin = await harness.context("t1", "session", "admin")
    assert await restarted.pending_moves.repair(admin) == 0, "a publish in flight is not repaired"
    age(harness.su, TABLE)
    assert await restarted.pending_moves.repair(admin) == 1
    assert await _fire(harness, firings) == 2
    assert not pending(harness.su, TABLE, row)
    entry = harness.su.execute(
        "SELECT actor_id, after FROM m13_observability.audit_entries "
        "WHERE action = 'agents.triggers.reconciled' AND target_id = %s",
        (agent,),
    ).fetchall()
    assert [(a, e["version"]) for a, e in entry] == [(admin.actor.id, 2)]
    # Nothing is owed any more.
    sent = len(m11.calls)
    assert await restarted.pending_moves.repair(admin) == 0
    assert len(m11.calls) == sent


async def test_a_roll_back_killed_before_m11_is_repaired(harness: RealAgentsHarness) -> None:
    m11 = _m11(harness)
    ctx, agent, firings = await _live(harness, m11)
    service = _service(harness, m11)
    assert await _publish(service, ctx, agent) == 2

    async def die() -> None:
        raise ProcessDied

    service._before_follow = die
    with pytest.raises(ProcessDied):
        await service.rollback_agent(ctx, agent, 1)
    assert firings.pin() == 2
    age(harness.su, TABLE)
    assert await _service(harness, m11).pending_moves.repair(ctx) == 1
    assert await _fire(harness, firings) == 1


async def test_m11_away_keeps_the_move_owed_until_it_answers(harness: RealAgentsHarness) -> None:
    m11 = _m11(harness)
    ctx, agent, firings = await _live(harness, m11)
    service = _service(harness, m11)
    m11.down = True
    assert await _publish(service, ctx, agent) == 2
    age(harness.su, TABLE)
    assert await service.pending_moves.repair(ctx) == 0
    assert pending(harness.su, TABLE, to_uuid(agent, "agt"))
    assert "agents.triggers.reconciled" not in harness.audit_actions("t1")
    m11.down = False
    assert await service.pending_moves.repair(ctx) == 0, "a move that failed waits its turn"
    age(harness.su, TABLE)
    assert await service.pending_moves.repair(ctx) == 1
    assert await _fire(harness, firings) == 2


async def test_only_a_caller_who_may_publish_it_in_its_own_tenant_repairs(
    harness: RealAgentsHarness,
) -> None:
    m11 = _m11(harness)
    ctx, agent, _ = await _live(harness, m11)
    await _die_publishing(harness, m11, ctx, agent)
    age(harness.su, TABLE)
    service = _service(harness, m11)
    sent = len(m11.calls)
    for tenant, role in (("t2", "owner"), ("t1", "viewer")):
        other = await harness.context(tenant, "session", role)
        assert await service.pending_moves.repair(other) == 0
    assert len(m11.calls) == sent
    assert pending(harness.su, TABLE, to_uuid(agent, "agt"))
    # The control: the same state, a caller who may.
    assert await service.pending_moves.repair(ctx) == 1


async def test_a_repair_skips_an_agent_whose_move_is_being_made(
    harness: RealAgentsHarness,
) -> None:
    m11 = _m11(harness)
    ctx, agent, _ = await _live(harness, m11)
    await _die_publishing(harness, m11, ctx, agent)
    age(harness.su, TABLE)
    service = _service(harness, m11)
    inside: list[int] = []

    async def second() -> None:
        # The first repair holds the move lock: a second one now must send nothing.
        inside.append(await asyncio.wait_for(service.pending_moves.repair(ctx), timeout=10))

    m11.meanwhile = second
    sent = len(m11.calls)
    assert await service.pending_moves.repair(ctx) == 1
    assert inside == [0]
    assert len(m11.calls) == sent + 1


async def test_a_version_published_during_a_repair_stays_owed_until_its_own_move(
    harness: RealAgentsHarness,
) -> None:
    """The repair answered for version 2; version 3 went live meanwhile and its process died, so
    clearing the marker for 2 must not clear 3's."""
    m11 = _m11(harness)
    ctx, agent, firings = await _live(harness, m11)
    await _die_publishing(harness, m11, ctx, agent)
    age(harness.su, TABLE)
    service = _service(harness, m11)
    m11.meanwhile = lambda: _die_publishing(harness, m11, ctx, agent)
    assert await service.pending_moves.repair(ctx) == 1
    assert firings.pin() == 2
    assert pending(harness.su, TABLE, to_uuid(agent, "agt"))
    age(harness.su, TABLE)
    assert await service.pending_moves.repair(ctx) == 1
    assert await _fire(harness, firings) == 3


@pytest.mark.parametrize("path", ["/v1/agents", "/v1/agents/{id}"])
async def test_opening_the_agents_starts_the_repair(harness: RealAgentsHarness, path: str) -> None:
    m11 = _m11(harness)
    ctx, agent, firings = await _live(harness, m11)
    await _die_publishing(harness, m11, ctx, agent)
    age(harness.su, TABLE)
    harness.service = _service(harness, m11)
    async with _http(harness, ctx) as http:
        assert (await http.get(path.format(id=agent))).status_code == 200
        await asyncio.wait_for(asyncio.gather(*harness.service.pending_moves._running), timeout=10)
    assert await _fire(harness, firings) == 2


async def test_a_reader_who_may_not_publish_does_not_use_up_the_look_of_one_who_may(
    harness: RealAgentsHarness, monkeypatch: pytest.MonkeyPatch
) -> None:
    m11 = _m11(harness)
    ctx, agent, firings = await _live(harness, m11)
    await _die_publishing(harness, m11, ctx, agent)
    age(harness.su, TABLE)
    moves = _service(harness, m11).pending_moves

    async def look(caller: TenantContext) -> int:
        moves.soon(caller)
        started = list(moves._running)
        await asyncio.wait_for(asyncio.gather(*started), timeout=10)
        return len(started)

    key = await harness.context("t1", "api_key", "viewer")
    assert await look(key) == 1
    assert await look(key) == 0, "one look a caller, however often it reads"
    assert await look(await harness.context("t1", "session", "viewer")) == 1
    assert pending(harness.su, TABLE, to_uuid(agent, "agt"))
    assert await look(ctx) == 1
    assert await _fire(harness, firings) == 2

    monkeypatch.setattr(trigger_repair, "_CALLERS", 3)
    await look(await harness.context("t1", "session", "viewer"))
    assert len(moves._looked) == 3
    assert (key.tenant_id, key.actor.id) not in moves._looked, "the oldest look is forgotten"


async def _owing(h: RealAgentsHarness, m11: PinningTriggers, count: int) -> list[str]:
    """``count`` agents whose move is owed, the one owed longest first."""
    agents = []
    for _ in range(count):
        ctx, agent, _ = await _live(h, m11)
        await _die_publishing(h, m11, ctx, agent)
        agents.append(agent)
    age(h.su, TABLE)
    m11.calls.clear()
    return agents


async def test_one_agent_that_always_fails_holds_up_none_behind_it(
    harness: RealAgentsHarness,
) -> None:
    m11 = _m11(harness)
    broken, other = await _owing(harness, m11, 2)
    admin = await harness.context("t1", "session", "admin")
    m11.broken = broken
    assert await _service(harness, m11).pending_moves.repair(admin) == 1
    assert [call[0] for call in m11.calls] == [broken, other]
    assert pending(harness.su, TABLE, to_uuid(broken, "agt"))
    assert not pending(harness.su, TABLE, to_uuid(other, "agt"))


async def test_a_pass_gives_up_on_an_m11_that_is_away_and_the_next_starts_behind_it(
    harness: RealAgentsHarness,
) -> None:
    m11 = _m11(harness)
    agents = await _owing(harness, m11, 4)
    admin = await harness.context("t1", "session", "admin")
    moves = _service(harness, m11).pending_moves
    m11.down = True
    assert await moves.repair(admin) == 0
    assert [call[0] for call in m11.calls] == agents[:3]
    m11.down = False
    m11.calls.clear()
    age(harness.su, TABLE)
    assert await moves.repair(admin) == 4
    assert [call[0] for call in m11.calls] == [agents[3], *agents[:3]]


async def test_agents_the_caller_may_not_publish_do_not_hide_one_it_may(
    harness: RealAgentsHarness, monkeypatch: pytest.MonkeyPatch
) -> None:
    m11 = _m11(harness)
    *others, mine = await _owing(harness, m11, 3)
    admin = await harness.context("t1", "session", "admin")
    moves = _service(harness, m11).pending_moves

    class OnlyMine:
        async def filter_authorized(self, ctx: Any, action: str, targets: Any) -> Any:
            return [t for t in targets if t.ref.id == mine]

    monkeypatch.setattr(moves, "_authorizer", OnlyMine())
    monkeypatch.setattr(trigger_repair, "_PASS", 2)
    assert await moves.repair(admin) == 1
    assert [call[0] for call in m11.calls] == [mine]
    assert all(pending(harness.su, TABLE, to_uuid(a, "agt")) for a in others)
