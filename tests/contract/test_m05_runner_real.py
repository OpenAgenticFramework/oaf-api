# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``M05RunnerPackagesSuite`` and ``RunnerBoxStartSuite`` against the real M5 and M18 over the real
internal listener (oaf-kernel#185).

``tests/m05/runner_harness.py`` calls ``ToolsInternalV1.package_mounts`` and ``get_trust_policy``,
and for box start M18's ``get_installation_object_for_run``, as service ``runner`` under a real
``run`` credential, with both contracts mounted by their production ``mount`` over the real
catalogue, trust policy, extension install and installation store. Every name of both suites runs;
none is deselected or skipped.
"""

from collections.abc import AsyncIterator
from pathlib import Path

import pytest
from oaf_kernel.testing.m05_tools import (
    M05RunnerConnectionAttentionSuite,
    M05RunnerMcpSuite,
    M05RunnerPackagesSuite,
)
from oaf_kernel.testing.m10_box_start import RunnerBoxStartSuite

from tests.dbsupport import Install
from tests.m05.runner_harness import (
    RealRunnerAttentionHarness,
    RealRunnerBoxStartHarness,
    RealRunnerMcpHarness,
)


async def _harness(
    install: Install, database: str, tmp_path: Path
) -> AsyncIterator[RealRunnerBoxStartHarness]:
    h = RealRunnerBoxStartHarness(install, database, tmp_path / "master-keys", tmp_path / "files")
    await h.start()
    try:
        yield h
    finally:
        await h.close()


class TestM05RunnerPackages(M05RunnerPackagesSuite):
    @pytest.fixture
    async def harness(
        self, install: Install, fresh_db: str, tmp_path: Path
    ) -> AsyncIterator[RealRunnerBoxStartHarness]:
        async for h in _harness(install, fresh_db, tmp_path):
            yield h


class TestRunnerBoxStart(RunnerBoxStartSuite):
    @pytest.fixture
    async def harness(
        self, install: Install, fresh_db: str, tmp_path: Path
    ) -> AsyncIterator[RealRunnerBoxStartHarness]:
        async for h in _harness(install, fresh_db, tmp_path):
            yield h


class TestM05RunnerMcp(M05RunnerMcpSuite):
    """oaf-kernel#192: the broker's route to a pinned MCP server, every name, none skipped."""

    @pytest.fixture
    async def harness(
        self, install: Install, fresh_db: str, tmp_path: Path
    ) -> AsyncIterator[RealRunnerMcpHarness]:
        h = RealRunnerMcpHarness(install, fresh_db, tmp_path / "master-keys", tmp_path / "files")
        await h.start()
        try:
            yield h
        finally:
            await h.close()


class TestM05RunnerConnectionAttention(M05RunnerConnectionAttentionSuite):
    """oaf-api#554 (M05 amendment of 2026-11-20, oaf-runner#5): the broker's mark of a revoked
    OAuth connection and its one refresh per run, over the real listener as service ``runner``,
    every name, none skipped."""

    @pytest.fixture
    async def harness(
        self, install: Install, fresh_db: str, tmp_path: Path
    ) -> AsyncIterator[RealRunnerAttentionHarness]:
        h = RealRunnerAttentionHarness(
            install, fresh_db, tmp_path / "master-keys", tmp_path / "files"
        )
        await h.start()
        try:
            yield h
        finally:
            await h.close()
