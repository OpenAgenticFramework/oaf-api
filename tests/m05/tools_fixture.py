# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The ``tools`` fixture: ``RealToolsHarness`` (registry, trust policy, install) on its own
migrated database (oaf-api#41)."""

from collections.abc import AsyncIterator
from pathlib import Path

import pytest

from tests.dbsupport import Install
from tests.m05.harness import RealToolsHarness


@pytest.fixture
async def tools(install: Install, fresh_db: str, tmp_path: Path) -> AsyncIterator[RealToolsHarness]:
    h = RealToolsHarness(install, fresh_db, tmp_path / "master-keys", tmp_path / "files")
    await h.start()
    try:
        yield h
    finally:
        await h.close()
