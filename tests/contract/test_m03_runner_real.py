# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``M03RunnerMintSuite`` against the real vault over the real internal listener (oaf-kernel#185).

``tests/m03/runner_harness.py`` calls ``VaultInternalV1.mint_for_run`` and ``revoke_minted`` as
service ``runner`` under a real ``run`` credential, through ``build_internal_app`` with M3 mounted
by the production ``mount``. Every name of the suite runs; none is deselected or skipped.
"""

from collections.abc import AsyncIterator

import pytest
from oaf_kernel.testing.m03_vault import M03RunnerMintSuite

from tests.m03.harness import RealVaultHarness
from tests.m03.runner_harness import RealRunnerMintHarness


class TestM03RunnerMint(M03RunnerMintSuite):
    @pytest.fixture
    async def harness(  # type: ignore[override]
        self, harness: RealVaultHarness
    ) -> AsyncIterator[RealRunnerMintHarness]:
        h = RealRunnerMintHarness(harness)
        try:
            yield h
        finally:
            await h.close()
