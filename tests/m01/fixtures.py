# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The ``harness`` fixture: the real M1 on a migrated database of its own."""

from collections.abc import AsyncIterator

import pytest

from tests.dbsupport import Install
from tests.m01.harness import RealM01Harness


@pytest.fixture
async def harness(install: Install, fresh_db: str) -> AsyncIterator[RealM01Harness]:
    h = RealM01Harness(install, fresh_db)
    try:
        yield h
    finally:
        await h.close()
