# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``M06AssignmentsSuite`` (OpenAgenticFramework#671 slice 1b) against the real M6 over the real M5.

M6's suite harness (``test_m06_real.SuiteHarness``) with its M5 stand-in replaced by the real
``PostgresConnections`` (``tests/m05/planted_connections.py``): publish, the test freeze and roll
back ask the real ``check_usable`` with the agent as target, and M1 decides ``connection.use``.
Every step of the suite runs, roll back included (owner decision of 2 Dec 2026: roll back is
refused when the version names a connection the person may not use or that is not assigned).
"""

from collections.abc import AsyncIterator

import pytest
from oaf_kernel.contracts.m04_providers import ModelDefaults, ModelRef
from oaf_kernel.testing.m06_assignments import M06AssignmentsSuite

from tests.contract.test_m06_real import (
    DEFAULT_LABEL,
    DEFAULT_MODEL,
    LIMITED_ENGINE,
    MINIMAL,
    SUITE_ENGINE,
    SuiteHarness,
)
from tests.dbsupport import Install
from tests.m05.planted_connections import PlantedM5
from tests.m06.harness import RealAgentsHarness


class AssignmentsHarness(SuiteHarness):
    """``M06AssignmentsHarness``: ``add_connection`` and ``add_restricted_connection`` plant rows
    the real M5 reads; ``assign`` and ``unassign`` plant assignments."""

    planted: PlantedM5

    def as_user(self, user: str, role: "str" = "builder") -> "AssignmentsHarness":  # type: ignore[override]
        other = AssignmentsHarness(self.real, user, role)  # type: ignore[arg-type]
        other.planted = self.planted
        return other

    async def add_connection(
        self, *, created_by: str | None = None, enters_box: bool = False
    ) -> str:
        acting = self if created_by is None else self.as_user(created_by)
        return self.planted.add(
            await acting.caller(), name="Website repo", restricted=False, enters_box=enters_box
        )

    async def add_restricted_connection(self, *, created_by: str | None = None) -> str:
        acting = self if created_by is None else self.as_user(created_by)
        return self.planted.add(await acting.caller(), name="Planted key", restricted=True)

    async def assign(self, connection_id: str, target_kind: str, target_id: str) -> None:
        self.planted.assign(connection_id, target_kind, target_id)

    async def unassign(self, connection_id: str, target_kind: str, target_id: str) -> None:
        self.planted.unassign(connection_id, target_kind, target_id)


@pytest.fixture
async def real(install: Install, fresh_db: str) -> AsyncIterator[RealAgentsHarness]:
    h = RealAgentsHarness(install, fresh_db)
    await h.start()
    try:
        yield h
    finally:
        await h.close()


async def assignments_harness(real: RealAgentsHarness) -> AssignmentsHarness:
    """The suite's harness over ``real``, with the real M5 in place of M6's stand-in."""
    planted = PlantedM5(real)
    real.service._connections = planted.service
    h = AssignmentsHarness(real)
    h.planted = planted
    # The catalogue ``TestM06AgentsReal`` plants for every suite name.
    real.engines.descriptors_ = (MINIMAL, SUITE_ENGINE, LIMITED_ENGINE)
    await h.add_model(DEFAULT_LABEL, DEFAULT_MODEL, context_window=128_000)
    real.models.defaults = ModelDefaults(
        new_agent_model=ModelRef(provider_id=h.provider(DEFAULT_LABEL), model_name=DEFAULT_MODEL)
    )
    return h


class TestM06AssignmentsReal(M06AssignmentsSuite):
    @pytest.fixture
    async def harness(self, real: RealAgentsHarness) -> AssignmentsHarness:
        return await assignments_harness(real)
