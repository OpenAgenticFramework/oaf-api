# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Roll back checks the version's connections (owner decision of 2 Dec 2026 on
OpenAgenticFramework#671; M06 amendment of 2026-11-29): ``rollback_agent`` asks the real M5's
``check_usable`` with the agent as target, over the connections the version binds.

Over the real M6 and the real M5 on one database (``tests/contract/test_m06_assignments_real.py``'s
harness). Every expected answer is written out.
"""

from collections.abc import AsyncIterator

import pytest
from oaf_kernel.contracts.m01_identity import TargetRef

from tests.contract.test_m06_assignments_real import AssignmentsHarness, assignments_harness
from tests.dbsupport import Install
from tests.m06.harness import RealAgentsHarness

USE = ["connection.use", "connection.read"]


@pytest.fixture
async def real(install: Install, fresh_db: str) -> AsyncIterator[RealAgentsHarness]:
    h = RealAgentsHarness(install, fresh_db)
    await h.start()
    try:
        yield h
    finally:
        await h.close()


@pytest.fixture
async def harness(real: RealAgentsHarness) -> AssignmentsHarness:
    return await assignments_harness(real)


async def _two_versions(h: AssignmentsHarness, first: list[str], second: list[str]) -> str:
    a = await h.create("A", connections=first)
    assert (await h.publish(a)).error_code is None
    await h.edit(a, connections=second)
    assert (await h.publish(a)).error_code is None
    assert (await h.agent_state(a)).current_version == 2
    return a


async def test_a_roll_back_that_worked_before_is_refused_once_the_person_may_not_use_it(
    harness: AssignmentsHarness, real: RealAgentsHarness
) -> None:
    """Carol's unrestricted connection, shared with Ana for use. Ana publishes version 1 with it
    and version 2 without it, then loses the share. Before this change her roll back to version 1
    went through; now it is ``connection.use_forbidden`` and nothing moves."""
    carol = harness.as_user("carol")
    conn = await carol.add_connection()
    ana = await harness.caller()
    ref = TargetRef(kind="connection", id=conn)
    await real.m01.share(ref, ana.actor.id, USE)
    a = await _two_versions(harness, [conn], [])

    await real.m01.unshare(ref, ana.actor.id)
    out = await harness.rollback(a, 1)
    assert (out.error_code, out.details) == ("connection.use_forbidden", {})
    assert (await harness.agent_state(a)).current_version == 2
    # The version that binds nothing still goes live as before, and M5 is not asked about it.
    assert (await harness.rollback(a, 2)).error_code is None
    # Shared again: version 1 rolls back.
    await real.m01.share(ref, ana.actor.id, USE)
    assert (await harness.rollback(a, 1)).error_code is None
    assert (await harness.agent_state(a)).current_version == 1


async def test_a_roll_back_to_a_version_whose_connections_are_usable_still_works(
    harness: AssignmentsHarness,
) -> None:
    mine = await harness.add_connection()
    other = await harness.add_connection()
    a = await _two_versions(harness, [mine], [mine, other])
    for version, live in ((1, 1), (2, 2), (2, 2), (1, 1)):
        out = await harness.rollback(a, version)
        assert out.error_code is None, out
        assert (await harness.agent_state(a)).current_version == live


async def test_a_restricted_connection_refuses_the_roll_back_naming_it(
    harness: AssignmentsHarness,
) -> None:
    secret = await harness.add_restricted_connection()
    free = await harness.add_connection()
    a = await harness.create("A", connections=[free])
    await harness.assign(secret, "agent", a)
    assert (await harness.publish(a)).error_code is None
    await harness.edit(a, connections=[free, secret])
    assert (await harness.publish(a)).error_code is None
    await harness.rollback(a, 1)
    await harness.unassign(secret, "agent", a)
    out = await harness.rollback(a, 2)
    assert (out.error_code, out.details) == (
        "connection.not_assigned",
        {
            "connection_id": secret,
            "connection_name": "Planted key",
            "target_kind": "agent",
            "target_id": a,
        },
    )
    assert (await harness.agent_state(a)).current_version == 1


async def test_the_old_refusals_come_first(harness: AssignmentsHarness) -> None:
    """A version the agent never had, and an agent with no live version, answer as before, before
    any connection is asked about."""
    mine = await harness.add_connection()
    a = await harness.create("A", connections=[mine])
    assert (await harness.rollback(a, 1)).error_code == "agent.not_published"
    assert (await harness.publish(a)).error_code is None
    assert (await harness.rollback(a, 7)).error_code == "agent.version_not_found"


async def _publish_versions_two_and_three(
    harness: AssignmentsHarness, a: str, free: str, secret: str, *, keep_assigned: bool
) -> list[int]:
    """Inside the window between the roll back's check and its lifecycle lock: version 2 with the
    restricted connection (assigned while it publishes), version 3 without it, then, unless
    ``keep_assigned``, the assignment removed."""
    await harness.assign(secret, "agent", a)
    await harness.edit(a, connections=[free, secret])
    assert (await harness.publish(a)).error_code is None
    await harness.edit(a, connections=[free])
    assert (await harness.publish(a)).error_code is None
    if not keep_assigned:
        await harness.unassign(secret, "agent", a)
    return [2, 3]


@pytest.mark.parametrize("keep_assigned", [False, True])
async def test_a_version_published_between_the_check_and_the_lock_is_checked_before_it_goes_live(
    harness: AssignmentsHarness, real: RealAgentsHarness, keep_assigned: bool
) -> None:
    """Roll back to version 2 while the agent has only version 1: the check finds no version 2
    and asks M5 nothing. A publish of versions 2 and 3 then commits before the roll back takes the
    lifecycle lock. Version 2 binds a restricted connection: unassigned, the roll back is refused
    naming it and version 3 stays live; still assigned (the control), version 2 goes live."""
    secret = await harness.add_restricted_connection()
    free = await harness.add_connection()
    a = await harness.create("A", connections=[free])
    assert (await harness.publish(a)).error_code is None
    ran: list[int] = []

    async def interleave() -> None:
        real.service._before_rollback_lock = None  # once
        ran.extend(
            await _publish_versions_two_and_three(
                harness, a, free, secret, keep_assigned=keep_assigned
            )
        )

    real.service._before_rollback_lock = interleave
    out = await harness.rollback(a, 2)
    assert ran == [2, 3]  # the publish really fell between the check and the lock
    if keep_assigned:
        assert out.error_code is None, out
        assert (await harness.agent_state(a)).current_version == 2
    else:
        assert (out.error_code, out.details) == (
            "connection.not_assigned",
            {
                "connection_id": secret,
                "connection_name": "Planted key",
                "target_kind": "agent",
                "target_id": a,
            },
        )
        assert (await harness.agent_state(a)).current_version == 3
