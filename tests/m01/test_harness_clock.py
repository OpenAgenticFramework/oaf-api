# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Whose clock ``RealM01Harness.now()`` reads (oaf-api#316).

The docstring on ``now()`` says it is the **database's** clock plus the harness's ``advance``
offset, and never this process's. These tests are what reaches that sentence.

A host whose database clock disagrees with the test process's -- a database in a Docker Desktop
VM was measured 44 ms ahead (``oaf-kernel`` ``testing/m02_tenancy.py``) -- is not available on
every machine. So instead of waiting for a skewed host, the tests skew **this process's** clock as
the harness module sees it, by far more than any real skew, and then bracket ``now()`` between two
readings of the database's own clock. An implementation that reads the process clock lands a year
outside the bracket on every host; one that reads the database clock lands inside it on every host.
"""

from datetime import datetime, timedelta, tzinfo

import pytest

from tests.m01 import harness as harness_module
from tests.m01.harness import RealM01Harness

# A year, so the process clock is wrong by far more than the time between the bracketing reads.
SKEW = timedelta(days=366)


def _skew_process_clock(monkeypatch: pytest.MonkeyPatch, offset: timedelta) -> None:
    class _Skewed(datetime):
        @classmethod
        def now(cls, tz: tzinfo | None = None) -> datetime:
            return datetime.now(tz) + offset

    monkeypatch.setattr(harness_module, "datetime", _Skewed)


def _database_clock(harness: RealM01Harness) -> datetime:
    """The database's clock, read on the administrator's own connection and not through ``now()``,
    so the expected value is never one the code under test computed."""
    row = harness.su.execute("SELECT clock_timestamp()").fetchone()
    assert row is not None
    value: datetime = row[0]
    return value


@pytest.mark.parametrize("skew", [SKEW, -SKEW], ids=["process-ahead", "process-behind"])
async def test_now_reads_the_database_clock_not_the_process_clock(
    harness: RealM01Harness, monkeypatch: pytest.MonkeyPatch, skew: timedelta
) -> None:
    _skew_process_clock(monkeypatch, skew)
    before = _database_clock(harness)
    reading = harness.now()
    after = _database_clock(harness)
    assert before <= reading <= after


async def test_now_is_timezone_aware_utc_comparable(harness: RealM01Harness) -> None:
    """Comparable with the ``timestamptz`` values the service returns, which are aware."""
    reading = harness.now()
    assert reading.tzinfo is not None
    assert reading.utcoffset() is not None


async def test_advance_moves_now_by_exactly_the_delta_on_the_database_clock(
    harness: RealM01Harness, monkeypatch: pytest.MonkeyPatch
) -> None:
    """After ``advance(d)``, ``now()`` is the database clock plus ``d`` -- still the database's
    clock, still not the process's, whichever way the process clock is skewed."""
    _skew_process_clock(monkeypatch, SKEW)
    delta = timedelta(days=3, minutes=7)
    await harness.advance(delta)
    before = _database_clock(harness)
    reading = harness.now()
    after = _database_clock(harness)
    assert before + delta <= reading <= after + delta
