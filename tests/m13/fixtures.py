# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The ``harness`` fixture: the real M13 on a migrated database of its own."""

from collections.abc import AsyncIterator

import pytest

from tests.dbsupport import Install
from tests.m13.harness import RealObservabilityHarness


@pytest.fixture
async def harness(install: Install, fresh_db: str) -> AsyncIterator[RealObservabilityHarness]:
    h = RealObservabilityHarness(install, fresh_db)
    await h.start()
    try:
        yield h
    finally:
        await h.close()
