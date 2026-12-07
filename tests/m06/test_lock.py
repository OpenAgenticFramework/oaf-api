# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The edit lock's lease over the real M6 (oaf-api#47; P3S-9, ``oaf_kernel.editlock``)."""

import asyncio
from datetime import timedelta

import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.editlock import LOCK_LEASE, LockConflict, LockState
from oaf_kernel.errors import ApiError

from oaf_api.m06_agents.locks import PostgresLockStore
from oaf_api.m06_agents.types import AgentDraftChange
from tests.dbsupport import admin
from tests.m06.harness import RealAgentsHarness


async def _code(awaitable: object) -> str | None:
    try:
        await awaitable  # type: ignore[misc]
    except ApiError as exc:
        return exc.code
    return None


async def _edit(harness: RealAgentsHarness, ctx: TenantContext, agent_id: str) -> str | None:
    row = harness.su.execute(
        "SELECT draft_revision FROM m06_agents.agents WHERE id = %s", (harness.row_id(agent_id),)
    ).fetchone()
    assert row is not None
    return await _code(
        harness.service.update_agent_draft(ctx, agent_id, row[0], AgentDraftChange(prompt="x"))
    )


def _revision(harness: RealAgentsHarness, agent_id: str) -> int:
    row = harness.su.execute(
        "SELECT draft_revision FROM m06_agents.agents WHERE id = %s", (harness.row_id(agent_id),)
    ).fetchone()
    assert row is not None
    return int(row[0])


async def _lock_waiters(harness: RealAgentsHarness, at_least: int) -> bool:
    """Whether ``at_least`` sessions of this database are waiting on a row lock (bounded: 5 s)."""
    for _ in range(100):
        row = harness.su.execute(
            "SELECT count(*) FROM pg_stat_activity "
            "WHERE datname = current_database() AND wait_event_type = 'Lock'"
        ).fetchone()
        if row is not None and row[0] >= at_least:
            return True
        await asyncio.sleep(0.05)
    return False


async def test_lock_expires_after_120_seconds_without_renewal(harness: RealAgentsHarness) -> None:
    ana = await harness.context("t1", "session", "admin")
    bo = await harness.context("t1", "session", "admin")
    agent = await harness.service.create_agent(ana, "A", None)
    assert agent.lock is not None and agent.lock.expires_at == agent.lock.renewed_at + LOCK_LEASE
    await harness.advance(LOCK_LEASE - timedelta(seconds=1))
    assert await _code(harness.service.acquire_lock(bo, agent.id)) == "agent.locked"
    assert await _edit(harness, ana, agent.id) is None  # still the holder's, one second left
    await harness.advance(timedelta(seconds=1))  # exactly 120 s since the last renewal
    assert await _edit(harness, ana, agent.id) == "agent.lock_not_held"
    assert await _code(harness.service.renew_lock(ana, agent.id)) == "agent.lock_not_held"
    taken = await harness.service.acquire_lock(bo, agent.id)
    assert taken.holder == bo.actor.id
    assert await _edit(harness, ana, agent.id) == "agent.locked"


async def test_renewal_every_30_seconds_keeps_the_lock(harness: RealAgentsHarness) -> None:
    ana = await harness.context("t1", "session", "admin")
    bo = await harness.context("t1", "session", "admin")
    agent = await harness.service.create_agent(ana, "A", None)
    for _ in range(6):  # three minutes, renewed every 30 s
        await harness.advance(timedelta(seconds=30))
        await harness.service.renew_lock(ana, agent.id)
    assert await _code(harness.service.acquire_lock(bo, agent.id)) == "agent.locked"
    assert await _edit(harness, ana, agent.id) is None


async def test_release_frees_the_lock_and_only_the_holder_may_release(
    harness: RealAgentsHarness,
) -> None:
    ana = await harness.context("t1", "session", "admin")
    bo = await harness.context("t1", "session", "admin")
    agent = await harness.service.create_agent(ana, "A", None)
    assert await _code(harness.service.release_lock(bo, agent.id)) == "agent.lock_not_held"
    await harness.service.release_lock(ana, agent.id)
    assert await _edit(harness, ana, agent.id) == "agent.lock_not_held"
    assert (await harness.service.acquire_lock(bo, agent.id)).holder == bo.actor.id


async def test_takeover_is_admin_only_and_audited(harness: RealAgentsHarness) -> None:
    owner = await harness.context("t1", "session", "admin")
    builder = await harness.context("t1", "session", "builder")
    agent = await harness.service.create_agent(owner, "A", None)
    assert await _code(harness.service.take_over_lock(builder, agent.id)) == "auth.forbidden"
    admin = await harness.context("t1", "session", "admin")
    assert (await harness.service.take_over_lock(admin, agent.id)).holder == admin.actor.id
    assert "agents.lock.taken_over" in harness.audit_actions("t1")


async def test_lock_routes_admit_a_session_only(harness: RealAgentsHarness) -> None:
    owner = await harness.context("t1", "session", "admin")
    agent = await harness.service.create_agent(owner, "A", None)
    key = await harness.context("t1", "api_key", "admin")
    assert await _code(harness.service.acquire_lock(key, agent.id)) == (
        "auth.credential_kind_not_accepted"
    )


async def test_a_takeover_racing_an_edit_leaves_exactly_one_winner(
    harness: RealAgentsHarness,
) -> None:
    """An edit checks the lock under the lock row's ``FOR UPDATE`` and holds it to its commit, so
    a takeover that commits first is seen by the edit, which is refused. The row is held from
    outside so the takeover queues on it first and the edit second; checked without the row lock,
    the edit would not queue at all and would commit after the lock had moved to the admin."""
    ana = await harness.context("t1", "session", "admin")
    boss = await harness.context("t1", "session", "admin")
    agent = await harness.service.create_agent(ana, "A", None)
    revision = _revision(harness, agent.id)
    blocker = admin(harness.database)
    try:
        blocker.execute("BEGIN")
        blocker.execute(
            "SELECT 1 FROM m06_agents.edit_locks WHERE agent_id = %s FOR UPDATE",
            (harness.row_id(agent.id),),
        )
        takeover = asyncio.create_task(harness.service.take_over_lock(boss, agent.id))
        assert await _lock_waiters(harness, 1), "the takeover did not wait for the lock row"
        edit = asyncio.create_task(_edit(harness, ana, agent.id))
        queued = await _lock_waiters(harness, 2)
        blocker.execute("COMMIT")
    finally:
        blocker.close()
    assert (await asyncio.wait_for(takeover, 10)).holder == boss.actor.id
    assert await asyncio.wait_for(edit, 10) == "agent.locked"
    assert queued, "the edit checked the lock without waiting for its row"
    assert _revision(harness, agent.id) == revision  # the loser wrote nothing


async def test_a_version_read_before_a_release_never_matches_again(
    harness: RealAgentsHarness,
) -> None:
    """A release keeps the row and its version keeps growing, so a compare-and-set holding the
    version read before the release is refused after somebody else acquires. Were the row deleted,
    the new acquire would start again at version 1 and the stale write would land on their lock."""
    ana = await harness.context("t1", "session", "admin")
    bo = await harness.context("t1", "session", "admin")
    agent = await harness.service.create_agent(ana, "A", None)
    store = PostgresLockStore(harness.engine, ana)
    stale = await store.load(agent.id)
    assert stale is not None and stale.version == 1
    await harness.service.release_lock(ana, agent.id)
    assert (await harness.service.get_agent(ana, agent.id)).lock is None
    assert (await harness.service.acquire_lock(bo, agent.id)).holder == bo.actor.id
    now = harness.now()
    with pytest.raises(LockConflict):
        await store.store_if(agent.id, stale.version, LockState(ana.actor.id, now, now, 2))
    lock = (await harness.service.get_agent(ana, agent.id)).lock
    assert lock is not None and lock.holder == bo.actor.id


# --- the lock operations in one transaction (carried P2s of oaf-api#47) ------------------------


async def test_an_acquire_waits_for_a_delete_holding_the_agent_row_and_then_sees_it(
    harness: RealAgentsHarness,
) -> None:
    """An acquire takes the agent row ``FOR SHARE`` in the transaction that stores the lock, so a
    delete (or publish) holding the row ``FOR UPDATE`` makes it wait, and once that commits the
    acquire sees the agent gone and is refused. Checked outside that transaction, the acquire
    would store a lock on an agent that no longer exists. (A published agent has a draft and may
    be locked, OpenAgenticFramework#597, so the delete is what the acquire must see.)"""
    ana = await harness.context("t1", "session", "admin")
    bo = await harness.context("t1", "session", "admin")
    agent = await harness.service.create_agent(ana, "A", None)
    await harness.advance(LOCK_LEASE)  # ana's lease ran out, so bo's acquire would succeed
    blocker = admin(harness.database)
    try:
        blocker.execute("BEGIN")
        blocker.execute(
            "SELECT 1 FROM m06_agents.agents WHERE id = %s FOR UPDATE",
            (harness.row_id(agent.id),),
        )
        acquire = asyncio.create_task(_code(harness.service.acquire_lock(bo, agent.id)))
        waited = await _lock_waiters(harness, 1)
        blocker.execute(
            "UPDATE m06_agents.agents SET state = 'deleted', deleted_at = now() WHERE id = %s",
            (harness.row_id(agent.id),),
        )
        blocker.execute("COMMIT")
    finally:
        blocker.close()
    assert await asyncio.wait_for(acquire, 10) == "agent.not_found"
    assert waited, "the acquire did not wait for the agent row"
    holder = harness.su.execute(
        "SELECT holder_user_id FROM m06_agents.edit_locks WHERE agent_id = %s",
        (harness.row_id(agent.id),),
    ).fetchone()
    assert holder == (ana.actor.id,)  # nothing was stored


async def test_a_renewal_that_waited_past_its_lease_is_refused(
    harness: RealAgentsHarness,
) -> None:
    """A renewal reads the clock after the lock row is granted. Waiting on the row while the
    lease runs out, it is ``agent.lock_not_held``; judged by the time before the wait it would
    have renewed a lock that had already run out."""
    ana = await harness.context("t1", "session", "admin")
    agent = await harness.service.create_agent(ana, "A", None)
    await harness.advance(LOCK_LEASE - timedelta(seconds=1))
    blocker = admin(harness.database)
    try:
        blocker.execute("BEGIN")
        blocker.execute(
            "SELECT 1 FROM m06_agents.edit_locks WHERE agent_id = %s FOR UPDATE",
            (harness.row_id(agent.id),),
        )
        renew = asyncio.create_task(_code(harness.service.renew_lock(ana, agent.id)))
        waited = await _lock_waiters(harness, 1)
        await harness.advance(timedelta(seconds=1))  # the lease ends while the renewal waits
        blocker.execute("COMMIT")
    finally:
        blocker.close()
    assert await asyncio.wait_for(renew, 10) == "agent.lock_not_held"
    assert waited, "the renewal did not wait for the lock row"


async def test_a_takeover_audits_the_holder_it_replaced_read_under_the_row_lock(
    harness: RealAgentsHarness,
) -> None:
    """The takeover's audit ``before`` is read under the lock row it writes. When the lock moves
    to another holder while the takeover waits on the row, the audit names that holder, not the
    one a read before the wait saw."""
    ana = await harness.context("t1", "session", "admin")
    bo = await harness.context("t1", "session", "admin")
    boss = await harness.context("t1", "session", "admin")
    agent = await harness.service.create_agent(ana, "A", None)
    blocker = admin(harness.database)
    try:
        blocker.execute("BEGIN")
        blocker.execute(
            "SELECT 1 FROM m06_agents.edit_locks WHERE agent_id = %s FOR UPDATE",
            (harness.row_id(agent.id),),
        )
        takeover = asyncio.create_task(harness.service.take_over_lock(boss, agent.id))
        waited = await _lock_waiters(harness, 1)
        blocker.execute(
            "UPDATE m06_agents.edit_locks SET holder_user_id = %s, version = version + 1 "
            "WHERE agent_id = %s",
            (bo.actor.id, harness.row_id(agent.id)),
        )
        blocker.execute("COMMIT")
    finally:
        blocker.close()
    assert (await asyncio.wait_for(takeover, 10)).holder == boss.actor.id
    assert waited, "the takeover did not wait for the lock row"
    before = harness.su.execute(
        "SELECT before FROM m13_observability.audit_entries "
        "WHERE target_id = %s AND action = 'agents.lock.taken_over'",
        (agent.id,),
    ).fetchone()
    assert before is not None and before[0]["holder"] == bo.actor.id


async def test_a_first_acquire_that_waited_on_a_rolled_back_insert_reads_the_clock_after(
    harness: RealAgentsHarness,
) -> None:
    """Two first acquirers of an agent with no lock row: the other one's insert is in flight, so
    this acquire waits on the key; the other rolls back, and this one inserts. Its lease starts
    at the time after the wait, not at a clock reading taken before it, which would hand it a
    lease already partly spent."""
    ana = await harness.context("t1", "session", "admin")
    bo = await harness.context("t1", "session", "admin")
    agent = await harness.service.create_agent(ana, "A", None)
    row = harness.row_id(agent.id)
    harness.su.execute("DELETE FROM m06_agents.edit_locks WHERE agent_id = %s", (row,))
    blocker = admin(harness.database)
    try:
        blocker.execute("BEGIN")
        blocker.execute(
            "INSERT INTO m06_agents.edit_locks (tenant_id, agent_id, holder_user_id) "
            "SELECT tenant_id, id, 'usr_other' FROM m06_agents.agents WHERE id = %s",
            (row,),
        )
        acquire = asyncio.create_task(harness.service.acquire_lock(bo, agent.id))
        waited = await _lock_waiters(harness, 1)
        await harness.advance(timedelta(seconds=90))  # time passes while it waits
        after_wait = harness.now()
        blocker.execute("ROLLBACK")
    finally:
        blocker.close()
    lock = await asyncio.wait_for(acquire, 10)
    assert waited, "the acquire did not wait on the other insert"
    assert lock.holder == bo.actor.id
    assert lock.renewed_at >= after_wait, (lock.renewed_at, after_wait)
