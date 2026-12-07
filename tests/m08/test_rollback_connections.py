# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Roll back checks the version's connections (owner decision of 2 Dec 2026 on
OpenAgenticFramework#671; M08 amendment of 2026-11-29 item 2): ``rollback_workflow`` asks the real
M5's ``check_usable`` with the workflow as target, over the connections the version binds.

Over the real M8 and the real M5 on one database (``tests/contract/test_m08_assignments_real.py``'s
harness). Every expected answer is written out.
"""

from collections.abc import AsyncIterator

import pytest
from oaf_kernel.contracts.m01_identity import TargetRef
from oaf_kernel.contracts.m08_workflows import WorkflowGraph
from oaf_kernel.testing.m08_workflows import graph, node

from tests.contract.test_m08_assignments_real import AssignmentsHarness, assignments_harness
from tests.dbsupport import Install
from tests.m08.harness import RealWorkflowsHarness

USE = ["connection.use", "connection.read"]


def _calls(*connections: str) -> WorkflowGraph:
    steps = [node(f"tool.call:call{n}", connection_id=c) for n, c in enumerate(connections)]
    if not steps:
        steps = [node("tool.call:call0")]
    return graph(
        ["trigger.webhook:hook", *steps], [("hook", f"call{n}") for n in range(len(steps))]
    )


@pytest.fixture
async def real(install: Install, fresh_db: str) -> AsyncIterator[RealWorkflowsHarness]:
    h = RealWorkflowsHarness(install, fresh_db)
    await h.start()
    try:
        yield h
    finally:
        await h.close()


@pytest.fixture
async def harness(real: RealWorkflowsHarness) -> AssignmentsHarness:
    h = await assignments_harness(real)
    await h.add_tool("http.request", 1)
    return h


async def _two_versions(h: AssignmentsHarness, first: WorkflowGraph, second: WorkflowGraph) -> str:
    made = await h.create(first)
    assert made.error_code is None and made.workflow_id, made
    wf = made.workflow_id
    assert (await h.publish(wf)).error_code is None
    assert (await h.edit(wf, g=second)).error_code is None
    assert (await h.publish(wf)).error_code is None
    assert (await h.workflow_state(wf)).current_version == 2
    return wf


async def test_a_roll_back_that_worked_before_is_refused_once_the_person_may_not_use_it(
    harness: AssignmentsHarness, real: RealWorkflowsHarness
) -> None:
    carol = harness.as_user("carol")
    conn = await carol.add_connection()
    ana = await harness._person()
    ref = TargetRef(kind="connection", id=conn)
    await real.m01.share(ref, ana.actor.id, USE)
    wf = await _two_versions(harness, _calls(conn), _calls())

    await real.m01.unshare(ref, ana.actor.id)
    out = await harness.rollback(wf, 1)
    assert (out.error_code, out.details) == ("connection.use_forbidden", {})
    assert (await harness.workflow_state(wf)).current_version == 2
    assert (await harness.rollback(wf, 2)).error_code is None
    await real.m01.share(ref, ana.actor.id, USE)
    assert (await harness.rollback(wf, 1)).error_code is None
    assert (await harness.workflow_state(wf)).current_version == 1


async def test_a_roll_back_to_a_version_whose_connections_are_usable_still_works(
    harness: AssignmentsHarness,
) -> None:
    mine = await harness.add_connection()
    other = await harness.add_connection()
    wf = await _two_versions(harness, _calls(mine), _calls(mine, other))
    for version in (1, 2, 2, 1):
        out = await harness.rollback(wf, version)
        assert out.error_code is None, out
        assert (await harness.workflow_state(wf)).current_version == version


async def test_a_restricted_connection_refuses_the_roll_back_naming_it(
    harness: AssignmentsHarness,
) -> None:
    secret = await harness.add_restricted_connection()
    free = await harness.add_connection()
    made = await harness.create(_calls(free))
    assert made.workflow_id is not None
    wf = made.workflow_id
    await harness.assign(secret, "workflow", wf)
    assert (await harness.publish(wf)).error_code is None
    assert (await harness.edit(wf, g=_calls(free, secret))).error_code is None
    assert (await harness.publish(wf)).error_code is None
    assert (await harness.rollback(wf, 1)).error_code is None
    await harness.unassign(secret, "workflow", wf)
    out = await harness.rollback(wf, 2)
    assert out.error_code == "connection.not_assigned"
    assert dict(out.details or {}) == {
        "connection_id": secret,
        "connection_name": "Planted key",
        "target_kind": "workflow",
        "target_id": wf,
    }
    assert (await harness.workflow_state(wf)).current_version == 1


async def test_the_old_refusals_come_first(harness: AssignmentsHarness) -> None:
    mine = await harness.add_connection()
    made = await harness.create(_calls(mine))
    assert made.workflow_id is not None
    wf = made.workflow_id
    assert (await harness.rollback(wf, 1)).error_code == "workflow.not_published"
    assert (await harness.publish(wf)).error_code is None
    assert (await harness.rollback(wf, 7)).error_code == "workflow.version_not_found"


@pytest.mark.parametrize("keep_assigned", [False, True])
async def test_a_version_published_between_the_check_and_the_lock_is_checked_before_it_goes_live(
    harness: AssignmentsHarness, real: RealWorkflowsHarness, keep_assigned: bool
) -> None:
    """Roll back to version 2 while the workflow has only version 1: the check finds no version 2
    and asks M5 nothing. Versions 2 (with the restricted connection) and 3 (without) are published
    before the roll back takes the lifecycle lock. Unassigned, the roll back is refused naming it
    and version 3 stays live; still assigned (the control), version 2 goes live."""
    secret = await harness.add_restricted_connection()
    free = await harness.add_connection()
    made = await harness.create(_calls(free))
    assert made.workflow_id is not None
    wf = made.workflow_id
    assert (await harness.publish(wf)).error_code is None
    ran: list[int] = []

    async def interleave() -> None:
        real.service._before_rollback_lock = None  # once
        await harness.assign(secret, "workflow", wf)
        assert (await harness.edit(wf, g=_calls(free, secret))).error_code is None
        assert (await harness.publish(wf)).error_code is None
        assert (await harness.edit(wf, g=_calls(free))).error_code is None
        assert (await harness.publish(wf)).error_code is None
        if not keep_assigned:
            await harness.unassign(secret, "workflow", wf)
        ran.extend([2, 3])

    real.service._before_rollback_lock = interleave
    out = await harness.rollback(wf, 2)
    assert ran == [2, 3]  # the publish really fell between the check and the lock
    if keep_assigned:
        assert out.error_code is None, out
        assert (await harness.workflow_state(wf)).current_version == 2
    else:
        assert out.error_code == "connection.not_assigned"
        assert dict(out.details or {}) == {
            "connection_id": secret,
            "connection_name": "Planted key",
            "target_kind": "workflow",
            "target_id": wf,
        }
        assert (await harness.workflow_state(wf)).current_version == 3
