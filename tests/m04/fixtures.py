# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The ``harness`` fixture: the real M4, M3 and M13 on a migrated database of its own."""

from collections.abc import AsyncIterator
from pathlib import Path

import pytest

from tests.dbsupport import Install
from tests.m04.harness import RealProvidersHarness


@pytest.fixture
async def harness(
    install: Install, fresh_db: str, tmp_path: Path
) -> AsyncIterator[RealProvidersHarness]:
    h = RealProvidersHarness(install, fresh_db, tmp_path / "master-keys")
    await h.start()
    try:
        yield h
    finally:
        await h.close()
