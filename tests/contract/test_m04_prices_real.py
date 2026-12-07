# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``M04RunnerPricesSuite`` against the real M4 over the real internal listener (oaf-kernel#187,
#188): ``get_prices`` as the broker calls it, service ``runner`` under a run credential that M1's
resolver admits, through the production ``mount``. Every name of the suite runs; none is
deselected or skipped."""

from collections.abc import AsyncIterator
from pathlib import Path

import pytest
from oaf_kernel.testing.m04_providers import M04RunnerPricesSuite

from tests.dbsupport import Install
from tests.m04.prices_harness import RealProvidersPricesHarness


class TestM04RunnerPricesReal(M04RunnerPricesSuite):
    @pytest.fixture
    async def harness(
        self, install: Install, fresh_db: str, tmp_path: Path
    ) -> AsyncIterator[RealProvidersPricesHarness]:
        h = RealProvidersPricesHarness(install, fresh_db, tmp_path / "master-keys")
        await h.start()
        try:
            yield h
        finally:
            await h.close()
