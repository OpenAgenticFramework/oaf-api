# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The secret-assignment suites of release 1 (OpenAgenticFramework#671 slice 1b, oaf-kernel#333)
against the real M5, M3 and M1: ``M05AssignmentsSuite``, ``M05AssignmentReadsSuite`` and
``M03AssignmentsSuite`` (``tests/m05/assignments_harness.py`` says what is real and what is
planted), and release 2's ``M05AssignmentWritesSuite`` (slice 1c) over the same parts with the
writes registered (``RealAssignmentWritesHarness``).
``M06AssignmentsSuite`` and ``M08AssignmentsSuite`` run in ``test_m06_assignments_real.py`` and
``test_m08_assignments_real.py``, over those modules' harnesses and the real M5.

One name of ``M05AssignmentReadsSuite`` is deselected by name against oaf-kernel#334
(``conftest.PHASE_4_DEFERRED``): it gives a builder API key ``connection.read`` by a share, which
M1 cannot hold. ``tests/m05/test_assignments.py`` runs every other line of it.
"""

from collections.abc import AsyncIterator
from pathlib import Path

import pytest
from oaf_kernel.testing.m03_assignments import M03AssignmentsSuite
from oaf_kernel.testing.m05_assignments import (
    M05AssignmentReadsSuite,
    M05AssignmentsSuite,
    M05AssignmentWritesSuite,
)

from tests.dbsupport import Install
from tests.m05.assignments_harness import (
    RealAssignmentsHarness,
    RealAssignmentWritesHarness,
    RealM03AssignmentsHarness,
)


class TestM05Assignments(M05AssignmentsSuite):
    @pytest.fixture
    async def harness(
        self, install: Install, fresh_db: str, tmp_path: Path
    ) -> AsyncIterator[RealAssignmentsHarness]:
        h = RealAssignmentsHarness(install, fresh_db, tmp_path / "master-keys", tmp_path / "files")
        await h.start()
        try:
            yield h
        finally:
            await h.close()


class TestM05AssignmentReads(M05AssignmentReadsSuite):
    @pytest.fixture
    async def harness(
        self, install: Install, fresh_db: str, tmp_path: Path
    ) -> AsyncIterator[RealAssignmentsHarness]:
        h = RealAssignmentsHarness(install, fresh_db, tmp_path / "master-keys", tmp_path / "files")
        await h.start()
        try:
            yield h
        finally:
            await h.close()


class TestM03Assignments(M03AssignmentsSuite):
    @pytest.fixture
    async def harness(
        self, install: Install, fresh_db: str, tmp_path: Path
    ) -> AsyncIterator[RealM03AssignmentsHarness]:
        h = RealM03AssignmentsHarness(
            install, fresh_db, tmp_path / "master-keys", tmp_path / "files"
        )
        await h.start()
        try:
            yield h
        finally:
            await h.close()


class TestM05AssignmentWrites(M05AssignmentWritesSuite):
    @pytest.fixture
    async def harness(
        self, install: Install, fresh_db: str, tmp_path: Path
    ) -> AsyncIterator[RealAssignmentWritesHarness]:
        h = RealAssignmentWritesHarness(
            install, fresh_db, tmp_path / "master-keys", tmp_path / "files"
        )
        await h.start()
        try:
            yield h
        finally:
            await h.close()
