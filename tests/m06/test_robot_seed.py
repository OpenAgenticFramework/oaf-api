# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Robots that do not repeat in a workspace, over the real M6 (``robots.py``): every create, copy
and robot change stores a free robot under the workspace's lock, a deleted agent frees its robot,
the seed is metadata, and ``oaf-agent-robots`` counts and resolves the duplicates made before."""

import asyncio
import contextlib
import io
import json
import uuid
from typing import Any

import psycopg
import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.db import create_engine
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid, to_uuid
from oaf_kernel.pagination import PageParams
from sqlalchemy import text

from oaf_api.m06_agents import robots
from oaf_api.m06_agents.robot_backfill import ACTION as ROBOT_ACTION
from oaf_api.m06_agents.robot_backfill import Busy, report, resolve_robots
from oaf_api.m06_agents.robot_key import differs, robot_key
from oaf_api.m06_agents.types import AgentDraftChange, AgentModelChoice, EngineChoice
from tests.m06.harness import MINIMAL, STUB_MODEL, STUB_PROVIDER, RealAgentsHarness

#: How long a create waits for the others once it has read the keys in use (the forced overlap).
_OVERLAP = 2.0


def _stored(harness: RealAgentsHarness, agent_id: str) -> tuple[str, int | None]:
    row = harness.su.execute(
        "SELECT avatar_seed, robot_key FROM m06_agents.agents WHERE id = %s",
        (to_uuid(agent_id, "agt"),),
    ).fetchone()
    assert row is not None
    return row[0], row[1]


def _live_keys(harness: RealAgentsHarness, ctx: TenantContext) -> list[int]:
    rows = harness.su.execute(
        "SELECT robot_key FROM m06_agents.agents WHERE tenant_id = %s AND state <> 'deleted'",
        (to_uuid(ctx.tenant_id, "ten"),),
    ).fetchall()
    return [r[0] for r in rows]


async def _published(harness: RealAgentsHarness, ctx: TenantContext) -> str:
    agent = await harness.service.create_agent(ctx, "Helper", None)
    await harness.service.update_agent_draft(
        ctx,
        agent.id,
        agent.revision,
        AgentDraftChange(
            prompt="p",
            model=AgentModelChoice(provider_id=STUB_PROVIDER, model_name=STUB_MODEL),
            engine=EngineChoice(engine_id=MINIMAL.engine_id, version=MINIMAL.version),
        ),
    )
    revision = (await harness.service.get_agent(ctx, agent.id)).revision
    await harness.service.publish_agent(ctx, agent.id, revision)
    return agent.id


async def test_a_create_stores_a_free_robot_and_its_key(harness: RealAgentsHarness) -> None:
    ctx = await harness.context("t1", "session", "builder")
    picked = "rbt_" + "5" * 16
    kept = await harness.service.create_agent(ctx, "A", None, avatar_seed=picked)
    assert kept.avatar_seed == picked
    assert _stored(harness, kept.id) == (picked, robot_key(picked))
    chosen = await harness.service.create_agent(ctx, "B", None)
    assert chosen.avatar_seed.startswith("rbt_")
    assert _stored(harness, chosen.id) == (chosen.avatar_seed, robot_key(chosen.avatar_seed))
    # Every reader sees the row's seed: the list and the read agree.
    page = await harness.service.list_agents(ctx, None, None, PageParams(limit=50))
    assert {a.id: a.avatar_seed for a in page.items} == {
        kept.id: picked,
        chosen.id: chosen.avatar_seed,
    }


async def test_a_taken_robot_is_replaced_with_a_free_one_and_answered(
    harness: RealAgentsHarness,
) -> None:
    ctx = await harness.context("t1", "session", "builder")
    first = await harness.service.create_agent(ctx, "A", None)
    second = await harness.service.create_agent(ctx, "B", None, avatar_seed=first.avatar_seed)
    assert second.avatar_seed != first.avatar_seed
    assert robot_key(second.avatar_seed) != robot_key(first.avatar_seed)
    # Another workspace is not this one: the same robot is free there.
    other = await harness.context("t2", "session", "builder")
    elsewhere = await harness.service.create_agent(other, "C", None, avatar_seed=first.avatar_seed)
    assert elsewhere.avatar_seed == first.avatar_seed


async def test_a_copy_never_keeps_the_original_robot(harness: RealAgentsHarness) -> None:
    ctx = await harness.context("t1", "session", "builder")
    original = await harness.service.create_agent(ctx, "A", None)
    plain = await harness.service.copy_agent(ctx, original.id, None)
    same = await harness.service.copy_agent(
        ctx, original.id, None, avatar_seed=original.avatar_seed
    )
    picked = "rbt_" + "6" * 16
    proposed = await harness.service.copy_agent(ctx, original.id, None, avatar_seed=picked)
    assert original.avatar_seed not in (plain.avatar_seed, same.avatar_seed)
    assert proposed.avatar_seed == picked
    keys = _live_keys(harness, ctx)
    assert len(keys) == 4 and len(set(keys)) == 4


async def test_another_robot_is_metadata_audited_and_never_an_unpublished_change(
    harness: RealAgentsHarness,
) -> None:
    """The robot is metadata. A robot-only write moves no draft revision (the
    approvals and test outcomes bound to it stay valid) and is no unpublished change, and it is
    audited as a draft update with the revision it left in place on both sides."""
    ctx = await harness.context("t1", "session", "builder")
    agent_id = await _published(harness, ctx)
    before = await harness.service.get_agent(ctx, agent_id)
    assert before.unpublished_changes is False
    picked = "rbt_" + "7" * 16
    after = await harness.service.update_agent_draft(
        ctx, agent_id, before.revision, AgentDraftChange(avatar_seed=picked)
    )
    assert after.avatar_seed == picked and after.revision == before.revision
    assert _stored(harness, agent_id) == (picked, robot_key(picked))
    assert (await harness.service.get_agent(ctx, agent_id)).unpublished_changes is False
    page = await harness.service.list_agents(ctx, None, None, PageParams(limit=50))
    assert [(a.avatar_seed, a.unpublished_changes) for a in page.items] == [(picked, False)]
    # A reader who may not see the draft is shown the row's robot too, not the version's.
    viewer = await harness.context("t1", "session", "viewer")
    harness.share_agent(viewer, agent_id)
    assert (await harness.service.get_agent(viewer, agent_id)).avatar_seed == picked
    row = harness.su.execute(
        "SELECT before, after FROM m13_observability.audit_entries "
        "WHERE target_id = %s AND action = 'agents.agent.updated' ORDER BY at DESC LIMIT 1",
        (agent_id,),
    ).fetchone()
    assert row is not None
    old, new = (json.loads(v) if isinstance(v, str) else v for v in row)
    assert old == {"revision": before.revision, "avatar_seed": before.avatar_seed}
    assert new == {"revision": before.revision, "avatar_seed": picked}
    # The editor's If-Match still holds after it: the same revision saves again.
    saved = await harness.service.update_agent_draft(
        ctx, agent_id, before.revision, AgentDraftChange(prompt="after the robot")
    )
    assert saved.revision == before.revision + 1


async def test_a_robot_change_beside_content_bumps_and_a_stale_one_is_refused(
    harness: RealAgentsHarness,
) -> None:
    """Only a write whose one field is the robot keeps the revision: one that changes content
    beside it bumps as every draft write does. A robot-only write still needs the current
    revision, so a stale one is ``agent.stale_draft`` and stores nothing; an empty write still
    bumps."""
    ctx = await harness.context("t1", "session", "builder")
    agent = await harness.service.create_agent(ctx, "A", None)
    mixed = await harness.service.update_agent_draft(
        ctx, agent.id, agent.revision, AgentDraftChange(avatar_seed="rbt_" + "5" * 16, prompt="p")
    )
    assert (mixed.avatar_seed, mixed.revision) == ("rbt_" + "5" * 16, agent.revision + 1)
    stale = harness.service.update_agent_draft(
        ctx, agent.id, agent.revision, AgentDraftChange(avatar_seed="rbt_" + "4" * 16)
    )
    assert await _code(stale) == "agent.stale_draft"
    assert _stored(harness, agent.id)[0] == "rbt_" + "5" * 16
    empty = await harness.service.update_agent_draft(
        ctx, agent.id, mixed.revision, AgentDraftChange()
    )
    assert empty.revision == mixed.revision + 1


async def test_another_robot_already_taken_stores_a_free_one(harness: RealAgentsHarness) -> None:
    ctx = await harness.context("t1", "session", "builder")
    one = await harness.service.create_agent(ctx, "A", None)
    two = await harness.service.create_agent(ctx, "B", None)
    after = await harness.service.update_agent_draft(
        ctx, two.id, two.revision, AgentDraftChange(avatar_seed=one.avatar_seed)
    )
    assert after.avatar_seed != one.avatar_seed
    assert robot_key(after.avatar_seed) != robot_key(one.avatar_seed)
    # Its own robot again is free: it is not counted against itself.
    again = await harness.service.update_agent_draft(
        ctx, two.id, after.revision, AgentDraftChange(avatar_seed=two.avatar_seed)
    )
    assert again.avatar_seed == two.avatar_seed


async def test_a_deleted_agent_frees_its_robot(harness: RealAgentsHarness) -> None:
    ctx = await harness.context("t1", "session", "builder")
    gone = await harness.service.create_agent(ctx, "A", None)
    await harness.service.delete_agent(ctx, gone.id)
    reused = await harness.service.create_agent(ctx, "B", None, avatar_seed=gone.avatar_seed)
    assert reused.avatar_seed == gone.avatar_seed


async def test_concurrent_creations_in_one_workspace_never_share_a_robot(
    harness: RealAgentsHarness, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Every create proposes the same robot at once: one keeps it, the others get free ones.

    The overlap is forced, not left to the scheduler: each create, once it has read the keys in
    use, waits until all six have read them (or ``_OVERLAP`` passes). Without the workspace's
    robot lock all six read the same free robot and keep it, every time; with it each reads
    after the one before committed, so each wait times out alone."""
    ctx = await harness.context("t1", "session", "builder")
    picked = "rbt_" + "8" * 16
    read = robots.used_keys
    arrived: list[None] = []
    everyone = asyncio.Event()

    async def read_then_wait(*args: Any, **kwargs: Any) -> set[int]:
        found = await read(*args, **kwargs)
        arrived.append(None)
        if len(arrived) == 6:
            everyone.set()
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(everyone.wait(), _OVERLAP)
        return found

    monkeypatch.setattr(robots, "used_keys", read_then_wait)
    made = await asyncio.gather(
        *(harness.service.create_agent(ctx, f"A{n}", None, avatar_seed=picked) for n in range(6))
    )
    assert len(arrived) == 6
    assert sum(1 for a in made if a.avatar_seed == picked) == 1
    keys = _live_keys(harness, ctx)
    assert len(keys) == 6 and len(set(keys)) == 6 and None not in keys


async def test_a_viewer_may_neither_change_a_robot_nor_ask_for_suggestions(
    harness: RealAgentsHarness,
) -> None:
    """A robot change is a draft write: a reader the agent is shared with is refused, and the
    stored robot stays. Suggestions are for people who may edit agents."""
    builder = await harness.context("t1", "session", "builder")
    agent = await harness.service.get_agent(builder, await _published(harness, builder))
    viewer = await harness.context("t1", "session", "viewer")
    harness.share_agent(viewer, agent.id)
    assert (await harness.service.get_agent(viewer, agent.id)).avatar_seed == agent.avatar_seed
    change = AgentDraftChange(avatar_seed="rbt_" + "6" * 16)
    refused = harness.service.update_agent_draft(viewer, agent.id, agent.revision, change)
    assert await _code(refused) == "auth.forbidden"
    assert _stored(harness, agent.id) == (agent.avatar_seed, robot_key(agent.avatar_seed))
    assert await _code(harness.service.suggest_robots(viewer, 3)) == "auth.forbidden"


async def test_suggestions_are_free_distinct_and_differ_from_the_current_robot(
    harness: RealAgentsHarness,
) -> None:
    ctx = await harness.context("t1", "session", "builder")
    current = await harness.service.create_agent(ctx, "A", None)
    suggested = await harness.service.suggest_robots(ctx, 12, current.avatar_seed)
    keys = [robot_key(s) for s in suggested.seeds]
    assert len(keys) == 12 and len(set(keys)) == 12
    assert robot_key(current.avatar_seed) not in keys
    assert all(differs(s, current.avatar_seed) for s in suggested.seeds)
    assert len((await harness.service.suggest_robots(ctx, 1)).seeds) == 1


async def test_the_database_refuses_a_second_live_agent_with_one_robot(
    harness: RealAgentsHarness,
) -> None:
    """``agents_robot_key_unique``, behind the lock: a write that skipped it cannot give two live
    agents of a workspace one key. A deleted agent's key is free, and rows with no key never
    collide."""
    ctx = await harness.context("t1", "session", "builder")
    one = await harness.service.create_agent(ctx, "A", None)
    two = await harness.service.create_agent(ctx, "B", None)
    take = "UPDATE m06_agents.agents SET robot_key = %s WHERE id = %s"
    values = (robot_key(one.avatar_seed), to_uuid(two.id, "agt"))

    with pytest.raises(psycopg.errors.UniqueViolation, match="agents_robot_key_unique"):
        harness.su.execute(take, values)

    await harness.service.delete_agent(ctx, one.id)
    harness.su.execute(take, values)
    three = await harness.service.create_agent(ctx, "C", None)
    harness.su.execute(
        "UPDATE m06_agents.agents SET robot_key = NULL WHERE id = ANY(%s)",
        ([to_uuid(two.id, "agt"), to_uuid(three.id, "agt")],),
    )


async def test_the_robot_lookup_answers_every_agent_of_the_workspace_and_nothing_else(
    harness: RealAgentsHarness,
) -> None:
    """A viewer who may read none of these agents still gets their robots, a deleted one's
    included, so a run or an approval draws the agent's own robot; another workspace's agent and
    an id naming nothing are left out. Only the id and the seed are answered."""
    builder = await harness.context("t1", "session", "builder")
    hidden = await harness.service.create_agent(builder, "Hidden", None)
    gone = await harness.service.create_agent(builder, "Gone", None)
    await harness.service.delete_agent(builder, gone.id)
    other = await harness.context("t2", "session", "builder")
    elsewhere = await harness.service.create_agent(other, "Elsewhere", None)
    viewer = await harness.context("t1", "session", "viewer")
    assert await _code(harness.service.get_agent(viewer, hidden.id)) in (
        "agent.not_found",
        "auth.forbidden",
    )
    nothing = "agt_" + uuid.uuid4().hex
    found = await harness.service.lookup_robots(
        viewer, [gone.id, hidden.id, elsewhere.id, nothing, hidden.id]
    )
    assert [(r.id, r.avatar_seed) for r in found.items] == [
        (gone.id, gone.avatar_seed),
        (hidden.id, hidden.avatar_seed),
    ]
    assert set(found.model_dump()["items"][0]) == {"id", "avatar_seed"}
    # The other workspace's own member is answered its own agent, and not this workspace's.
    theirs = await harness.service.lookup_robots(other, [hidden.id, elsewhere.id])
    assert [r.id for r in theirs.items] == [elsewhere.id]
    assert await _code(harness.service.lookup_robots(viewer, ["not-an-id"])) == "request.bad_id"


async def _code(call: object) -> str | None:
    try:
        await call  # type: ignore[misc]
    except ApiError as refused:
        return refused.code
    return None


# --- oaf-agent-robots ----------------------------------------------------------------------------


def _owner(harness: RealAgentsHarness) -> Any:
    return create_engine(harness.install.url("oaf_owner", harness.database))


def _as_before(harness: RealAgentsHarness, agent_id: str, seed: str) -> None:
    """The row as an agent made before this release: the seed planted, no key."""
    harness.su.execute(
        "UPDATE m06_agents.agents SET avatar_seed = %s, robot_key = NULL WHERE id = %s",
        (seed, to_uuid(agent_id, "agt")),
    )


async def test_the_command_counts_by_default_and_resolves_only_with_apply(
    harness: RealAgentsHarness,
) -> None:
    """Three agents of one workspace drawing one robot and a fourth on its own; the oldest keeps
    its robot, the two newer get free ones, a deleted duplicate is not counted, and another
    workspace's same robot is its own. The dry run writes nothing."""
    ctx = await harness.context("t1", "session", "builder")
    other = await harness.context("t2", "session", "builder")
    shared = "agt_" + uuid.uuid4().hex
    made = [(await harness.service.create_agent(ctx, n, None)).id for n in "ABCDE"]
    oldest, newer, newest, alone, deleted = made
    await harness.service.delete_agent(ctx, deleted)
    elsewhere = (await harness.service.create_agent(other, "F", None)).id
    for agent_id in (oldest, newer, newest, deleted, elsewhere):
        _as_before(harness, agent_id, shared)
    _as_before(harness, alone, "agt_" + uuid.uuid4().hex)
    before = harness.su.execute(
        "SELECT id, avatar_seed, robot_key FROM m06_agents.agents ORDER BY id"
    ).fetchall()

    owner = _owner(harness)
    try:
        dry = await resolve_robots(owner)
        assert (
            harness.su.execute(
                "SELECT id, avatar_seed, robot_key FROM m06_agents.agents ORDER BY id"
            ).fetchall()
            == before
        )
        counts = {c.tenant_id: c for c in dry}
        mine = counts[ctx.tenant_id]
        assert (mine.live, mine.groups) == (4, 1)
        assert [c.agent_id for c in mine.changes] == [newer, newest]
        assert (counts[other.tenant_id].groups, counts[other.tenant_id].changes) == (0, [])
        out = io.StringIO()
        report(dry, applied=False, out=out)
        assert "2 agents would get a new robot (dry run, nothing written)" in out.getvalue()

        assert _robot_entries(harness) == []  # the dry run audits nothing either
        applied = await resolve_robots(owner, apply=True)
        assert sum(len(c.changes) for c in applied) == 2
        assert [c.changes for c in await resolve_robots(owner)] == [[], []]  # nothing left
    finally:
        await owner.dispose()

    assert _stored(harness, oldest) == (shared, robot_key(shared))
    assert _stored(harness, elsewhere) == (shared, robot_key(shared))
    assert _stored(harness, deleted)[0] == shared  # not live: not counted, not changed
    for agent_id in (newer, newest):
        seed, key = _stored(harness, agent_id)
        assert seed != shared and key == robot_key(seed)
    keys = _live_keys(harness, ctx)
    assert None not in keys and len(set(keys)) == len(keys) == 4
    # Every row has its key now, and the wall lifted for the run is forced again.
    assert harness.su.execute(
        "SELECT count(*) FROM m06_agents.agents WHERE robot_key IS NULL"
    ).fetchone() == (0,)
    forced = harness.su.execute(
        "SELECT relforcerowsecurity FROM pg_class WHERE oid = 'm06_agents.agents'::regclass"
    ).fetchone()
    assert forced == (True,)
    # And the service reads the new robots.
    assert (await harness.service.get_agent(ctx, newer)).avatar_seed == _stored(harness, newer)[0]
    # Each change is audited in its workspace's log, under the system, before and after the seed;
    # the audit table's wall is forced again too.
    entries = _robot_entries(harness)
    assert sorted(e[:2] for e in entries) == sorted(
        [(ctx.tenant_id, newer), (ctx.tenant_id, newest)]
    )
    for _, agent_id, actor_kind, actor_id, source, old, new, run_id in entries:
        assert (actor_kind, actor_id, source, run_id) == (
            "system",
            "oaf-agent-robots",
            "system",
            None,
        )
        assert old == {"avatar_seed": shared}
        assert new == {"avatar_seed": _stored(harness, agent_id)[0]}
    assert len({e[1] for e in entries}) == 2
    forced = harness.su.execute(
        "SELECT relforcerowsecurity FROM pg_class "
        "WHERE oid = 'm13_observability.audit_entries'::regclass"
    ).fetchone()
    assert forced == (True,)


def _robot_entries(harness: RealAgentsHarness) -> list[tuple[Any, ...]]:
    rows = harness.su.execute(
        "SELECT tenant_id, target_id, actor_kind, actor_id, source, before, after, run_id "
        "FROM m13_observability.audit_entries WHERE action = %s",
        (ROBOT_ACTION,),
    ).fetchall()
    return [
        (
            from_uuid(r[0], "ten"),
            *r[1:5],
            *(json.loads(v) if isinstance(v, str) else v for v in r[5:7]),
            r[7],
        )
        for r in rows
    ]


async def test_the_command_gives_up_on_a_locked_table_and_writes_nothing(
    harness: RealAgentsHarness,
) -> None:
    """Behind a transaction that holds the agents table, the run waits ``LOCK_TIMEOUT`` and stops
    instead of queueing the API behind it."""
    ctx = await harness.context("t1", "session", "builder")
    agent = await harness.service.create_agent(ctx, "A", None)
    _as_before(harness, agent.id, "agt_" + uuid.uuid4().hex)
    owner = _owner(harness)
    blocker = _owner(harness)
    try:
        async with blocker.begin() as conn:
            await conn.execute(text("LOCK TABLE m06_agents.agents IN ACCESS SHARE MODE"))
            with pytest.raises(Busy):
                await resolve_robots(owner, apply=True)
    finally:
        await owner.dispose()
        await blocker.dispose()
    assert _stored(harness, agent.id)[1] is None


async def test_fill_keys_writes_only_the_robots_no_two_agents_share(
    harness: RealAgentsHarness,
) -> None:
    """Two agents drawing one robot, one on its own and a deleted one: ``--fill-keys`` keys the
    last two, changes no seed, audits nothing and can be run again. The shared robot keeps a null
    key, and the API still never chooses it."""
    ctx = await harness.context("t1", "session", "builder")
    shared = "agt_" + uuid.uuid4().hex
    single = "agt_" + uuid.uuid4().hex
    made = [(await harness.service.create_agent(ctx, n, None)).id for n in "ABCD"]
    older, newer, alone, deleted = made
    await harness.service.delete_agent(ctx, deleted)
    for agent_id, seed in ((older, shared), (newer, shared), (alone, single), (deleted, shared)):
        _as_before(harness, agent_id, seed)
    rows = "SELECT id, avatar_seed, robot_key FROM m06_agents.agents ORDER BY id"

    owner = _owner(harness)
    try:
        (dry,) = await resolve_robots(owner)
        assert (dry.live, dry.groups, dry.fills, len(dry.changes)) == (3, 1, 2, 1)
        out = io.StringIO()
        report([dry], applied=False, out=out)
        assert "--fill-keys would write 2 keys; with --apply, 1 agents would get" in out.getvalue()

        await resolve_robots(owner, fill_keys=True)
        filled = harness.su.execute(rows).fetchall()
        (again,) = await resolve_robots(owner, fill_keys=True)
        assert (again.fills, harness.su.execute(rows).fetchall()) == (0, filled)
    finally:
        await owner.dispose()

    assert _stored(harness, older) == (shared, None)
    assert _stored(harness, newer) == (shared, None)
    assert _stored(harness, alone) == (single, robot_key(single))
    assert _stored(harness, deleted) == (shared, robot_key(shared))
    assert _robot_entries(harness) == []
    chosen = await harness.service.create_agent(ctx, "E", None, avatar_seed=shared)
    assert robot_key(chosen.avatar_seed) != robot_key(shared)


async def test_an_older_row_with_no_key_beside_a_newer_keyed_one_is_never_a_violation(
    harness: RealAgentsHarness,
) -> None:
    """An older row with no key drawing the robot a newer row already holds as its key (a row
    inserted outside the service): ``--fill-keys`` leaves it, and ``--apply`` moves the newer one
    before it fills the older key."""
    ctx = await harness.context("t1", "session", "builder")
    shared = "rbt_" + "9" * 16
    older = await harness.service.create_agent(ctx, "A", None)
    newer = await harness.service.create_agent(ctx, "B", None, avatar_seed=shared)
    _as_before(harness, older.id, shared)

    owner = _owner(harness)
    try:
        await resolve_robots(owner, fill_keys=True)
        assert _stored(harness, older.id) == (shared, None)
        (count,) = await resolve_robots(owner, apply=True)
    finally:
        await owner.dispose()

    assert [c.agent_id for c in count.changes] == [newer.id]
    assert _stored(harness, older.id) == (shared, robot_key(shared))
    seed, key = _stored(harness, newer.id)
    assert seed != shared and key == robot_key(seed) != robot_key(shared)
