# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The ``harness`` fixture: a real vault on a migrated database of its own; ``masked_caplog``."""

from collections.abc import AsyncIterator, Iterator
from pathlib import Path

import pytest

from oaf_api.m03_vault import masking
from tests.dbsupport import Install
from tests.m03.harness import RealVaultHarness


@pytest.fixture
async def harness(
    install: Install, fresh_db: str, tmp_path: Path
) -> AsyncIterator[RealVaultHarness]:
    h = RealVaultHarness(install, fresh_db, tmp_path / "master-keys")
    await h.start()
    try:
        yield h
    finally:
        await h.close()


@pytest.fixture
def masked_caplog(caplog: pytest.LogCaptureFixture) -> Iterator[pytest.LogCaptureFixture]:
    """``caplog`` with the process's masking filter, taken off again after the test.

    pytest shares one capture handler across the session, so a filter left on it masks every
    later test's records too (oaf-api#150).
    """
    masking.install_masking(caplog.handler)
    try:
        yield caplog
    finally:
        caplog.handler.removeFilter(masking.MASK)
