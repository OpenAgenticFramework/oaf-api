# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``M04ModelListSuite`` against the real M4 (``tests/m04/harness.py``; OpenAgenticFramework#653).
Every name of the suite runs; none is deselected or skipped."""

from collections.abc import AsyncIterator
from pathlib import Path

import pytest
from oaf_kernel.testing.m04_providers import M04ModelListSuite

from tests.dbsupport import Install
from tests.m04.harness import RealProvidersHarness


class TestM04ModelListReal(M04ModelListSuite):
    @pytest.fixture
    async def harness(
        self, install: Install, fresh_db: str, tmp_path: Path
    ) -> AsyncIterator[RealProvidersHarness]:
        h = RealProvidersHarness(install, fresh_db, tmp_path / "master-keys")
        await h.start()
        try:
            yield h
        finally:
            await h.close()
