# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``M08AssignmentsSuite`` (OpenAgenticFramework#671 slice 1b) against the real M8 over the real M5.

M8's suite harness (``test_m08_real.SuiteHarness``) with its M5 stand-in replaced by the real
``PostgresConnections`` (``tests/m05/planted_connections.py``): publish, the test freeze and roll
back ask the real ``check_usable`` with the workflow as target, and the real ``usable_kinds``
checks each step's connection fits its tool. Every step of the suite runs, roll back included
(owner decision of 2 Dec 2026).
"""

from collections.abc import AsyncIterator

import pytest
from oaf_kernel.testing.m08_assignments import M08AssignmentsSuite

from tests.contract.test_m08_real import SuiteHarness
from tests.dbsupport import Install
from tests.m05.planted_connections import PlantedM5
from tests.m08.harness import RealWorkflowsHarness


class AssignmentsHarness(SuiteHarness):
    """``M08AssignmentsHarness`` over planted rows the real M5 reads."""

    planted: PlantedM5

    def as_user(self, user: str, role: "str" = "builder") -> "AssignmentsHarness":  # type: ignore[override]
        other = AssignmentsHarness(self.real, user, role)  # type: ignore[arg-type]
        other.planted = self.planted
        return other

    async def add_connection(
        self,
        *,
        created_by: str | None = None,
        enters_box: bool = False,
        kind: str = "http_bearer",
    ) -> str:
        acting = self if created_by is None else self.as_user(created_by)
        return self.planted.add(
            await acting._person(),
            name="Free",
            restricted=False,
            kind=kind,
            enters_box=enters_box,
        )

    async def add_restricted_connection(self, *, created_by: str | None = None) -> str:
        acting = self if created_by is None else self.as_user(created_by)
        return self.planted.add(await acting._person(), name="Planted key", restricted=True)

    async def assign(self, connection_id: str, target_kind: str, target_id: str) -> None:
        self.planted.assign(connection_id, target_kind, target_id)

    async def unassign(self, connection_id: str, target_kind: str, target_id: str) -> None:
        self.planted.unassign(connection_id, target_kind, target_id)


@pytest.fixture
async def real(install: Install, fresh_db: str) -> AsyncIterator[RealWorkflowsHarness]:
    h = RealWorkflowsHarness(install, fresh_db)
    await h.start()
    try:
        yield h
    finally:
        await h.close()


async def assignments_harness(real: RealWorkflowsHarness) -> AssignmentsHarness:
    """The suite's harness over ``real``, with the real M5 in place of M8's stand-in."""
    planted = PlantedM5(real)
    real.service._connections = planted.service
    h = AssignmentsHarness(real)
    h.planted = planted
    return h


class TestM08AssignmentsReal(M08AssignmentsSuite):
    @pytest.fixture
    async def harness(self, real: RealWorkflowsHarness) -> AssignmentsHarness:
        return await assignments_harness(real)
