# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M17's fixtures: the real module on a migrated database of its own."""

from collections.abc import AsyncIterator

import pytest

from tests.dbsupport import Install
from tests.m17.harness import World


@pytest.fixture
async def world(install: Install, fresh_db: str) -> AsyncIterator[World]:
    w = World(install, fresh_db)
    try:
        yield w
    finally:
        await w.close()
