# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The ``harness`` fixture: the real M5 subset, M3, M1 and M13 on a migrated database of its own."""

from collections.abc import AsyncIterator
from pathlib import Path

import pytest

from tests.dbsupport import Install
from tests.m05.harness import RealConnectionsHarness


@pytest.fixture
async def harness(
    install: Install, fresh_db: str, tmp_path: Path
) -> AsyncIterator[RealConnectionsHarness]:
    h = RealConnectionsHarness(install, fresh_db, tmp_path / "master-keys")
    await h.start()
    try:
        yield h
    finally:
        await h.close()
