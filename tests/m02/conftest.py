# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The ``harness`` fixture for M2's own tests: the real module on a migrated database of its own."""

from collections.abc import AsyncIterator
from pathlib import Path

import pytest

from tests.dbsupport import Install
from tests.m02.harness import RealM02Harness


@pytest.fixture
async def harness(install: Install, fresh_db: str, tmp_path: Path) -> AsyncIterator[RealM02Harness]:
    h = RealM02Harness(install, fresh_db, tmp_path / "master-keys")
    await h.start()
    try:
        yield h
    finally:
        await h.close()
