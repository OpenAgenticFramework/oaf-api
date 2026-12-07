# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``M04ProvidersSuite`` against the real M4 (``tests/m04/harness.py``), Task 24.

Every phase 1 name runs and none is skipped: the ``REAL_ONLY`` names are skipped only against a
fake, and this harness is ``in_process`` over a real database. There is no ``BUILT`` list, because
this task builds the whole phase 1 surface the suite names.

M10's egress proxy is the one thing stood in for -- it lives in ``oaf-runner``, which this
repository does not depend on, and the kernel ships no fake for it. ``tests/m04/proxy.py`` says
what that double does and does not prove.
"""

from collections.abc import AsyncIterator
from pathlib import Path

import pytest
from oaf_kernel.testing.m04_providers import M04ProvidersSuite

from tests.dbsupport import Install
from tests.m04.harness import RealProvidersHarness


class TestM04ProvidersReal(M04ProvidersSuite):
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
