# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The ``harness`` fixture: the real M6, M1 and M13 on a migrated database of its own."""

from collections.abc import AsyncIterator

import pytest

from tests.dbsupport import Install
from tests.m06.harness import RealAgentsHarness, RealThreadsHarness


@pytest.fixture
async def harness(install: Install, fresh_db: str) -> AsyncIterator[RealAgentsHarness]:
    h = RealAgentsHarness(install, fresh_db)
    await h.start()
    try:
        yield h
    finally:
        await h.close()


@pytest.fixture
async def threads_harness(install: Install, fresh_db: str) -> AsyncIterator[RealThreadsHarness]:
    h = RealThreadsHarness(install, fresh_db)
    await h.start()
    try:
        yield h
    finally:
        await h.close()
