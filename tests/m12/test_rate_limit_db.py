# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The rate-limit counters on Postgres 16: the tenant comes from the credential row, the wall holds,
the window and its ``Retry-After`` come from the database clock, the sweep and the grace-end purge
run as maintenance only, and a database that cannot be reached refuses the request instead of
letting it through uncounted.

**``PostgresRateLimiter`` has no clock** (oaf-api#223), so a test here moves a window by moving
rows, never by moving a clock -- the same shape ``tests/m01/test_sessions.py`` uses for the session
deadlines. ``_skew_process_clock`` skews this process's ``datetime.now`` as ``rate_limit`` sees it:
nothing in that module reads it for the shared counter any more, and a test that skews it and still
passes is the assertion that nothing does.
"""

import uuid
from collections.abc import AsyncIterator
from datetime import datetime, timedelta, tzinfo

import psycopg
import pytest
from oaf_kernel.db.engine import create_engine
from oaf_kernel.db.scope import scoped_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import to_uuid
from oaf_kernel.testing.m12_gateway import planted_router
from sqlalchemy import text

from oaf_api.m12_outside_doors import rate_limit as rate_limit_module
from oaf_api.m12_outside_doors.rate_limit import (
    PostgresRateLimiter,
    RateLimitedError,
    sweep_rate_limit_counters,
)
from tests.contract.test_m12_real import _superuser
from tests.db.conftest import Install, url_for
from tests.dbsupport import plant_claimed_purge
from tests.m12.harness import RealM12Harness

ROWS = "SELECT tenant_id, scope, subject_id, count FROM m12_outside_doors.rate_limit_counters"
WINDOWS = "SELECT window_start FROM m12_outside_doors.rate_limit_counters"
# The database's own window key and its own clock, read through a connection the limiter does not
# share, so the expected value is never the one the code under test computed.
DB_WINDOW = "SELECT to_timestamp(floor(extract(epoch FROM now()) / 60) * 60), now()"
# Three hours moves the minute key; the thirty seconds moves the seconds left in the window. A skew
# of whole minutes alone would leave ``retry_after_seconds`` answering the right number by accident.
SKEW = timedelta(hours=3, seconds=30)
# RATE_LIMIT_WINDOW_SECONDS, written out rather than imported: asserting the window's width against
# the constant the code keys on would move both sides of the comparison together.
WINDOW_SECONDS = 60


def _skew_process_clock(monkeypatch: pytest.MonkeyPatch, offset: timedelta) -> None:
    """``rate_limit``'s ``datetime.now`` plus ``offset``, for the shared limiter's sake only."""

    class _Skewed(datetime):
        @classmethod
        def now(cls, tz: tzinfo | None = None) -> datetime:
            return datetime.now(tz) + offset

    monkeypatch.setattr(rate_limit_module, "datetime", _Skewed)


@pytest.fixture
async def harness(install: Install, fresh_db: str) -> AsyncIterator[RealM12Harness]:
    driver = RealM12Harness(install.url("oaf_app", fresh_db), _admin(fresh_db))
    await driver.mount("planted", planted_router())
    yield driver
    await driver.aclose()


def _admin(database: str) -> str:
    return url_for(*_superuser(), database)


def _maint_url(install: Install, database: str) -> str:
    lines = install.operator_output.splitlines()
    at = next(i for i, line in enumerate(lines) if line.startswith("oaf_maint password"))
    return url_for("oaf_maint", lines[at + 1].strip(), database)


def _rows(database: str) -> list[tuple[uuid.UUID, str, uuid.UUID, int]]:
    with psycopg.connect(_admin(database)) as c:
        return sorted(c.execute(ROWS).fetchall(), key=lambda r: (str(r[0]), r[1]))  # type: ignore[arg-type,return-value]


async def test_counters_are_filed_under_the_credentials_own_tenant_and_key(
    harness: RealM12Harness, fresh_db: str
) -> None:
    key = await harness.credential("A", "api_key")
    for _ in range(2):
        assert (await harness.request("GET", "/v1/planted/whoami", bearer=key)).status == 200
    with psycopg.connect(_admin(fresh_db)) as c:
        row = c.execute(
            "SELECT credential_id FROM oaf.credentials WHERE hash = %s",
            (key.ctx.credential_hash.get_secret_value(),),
        ).fetchone()
    assert row is not None
    tenant = to_uuid(key.ctx.tenant_id, "ten")
    assert _rows(fresh_db) == [(tenant, "api_key", row[0], 2), (tenant, "tenant", tenant, 2)]


async def test_a_context_naming_another_tenant_is_refused_and_counts_nothing(
    harness: RealM12Harness, install: Install, fresh_db: str
) -> None:
    key = await harness.credential("A", "api_key")
    forged = key.ctx.model_copy(update={"tenant_id": harness.tenant("B")})
    engine = create_engine(install.url("oaf_app", fresh_db))
    try:
        limiter = PostgresRateLimiter(engine)
        with pytest.raises(ApiError) as refused:
            await limiter.check(forged)
        assert refused.value.code == "auth.unauthenticated"
        assert _rows(fresh_db) == []
        await limiter.check(key.ctx)  # the control: the credential's own tenant is counted
        assert len(_rows(fresh_db)) == 2
    finally:
        await engine.dispose()


async def test_the_api_login_sees_only_its_own_tenants_counters(
    harness: RealM12Harness, install: Install, fresh_db: str
) -> None:
    a, b = await harness.credential("A", "session"), await harness.credential("B", "session")
    for bearer in (a, b, b):
        assert (await harness.request("GET", "/v1/planted/whoami", bearer=bearer)).status == 200
    assert len(_rows(fresh_db)) == 2  # the control: both tenants' rows exist
    engine = create_engine(install.url("oaf_app", fresh_db))
    try:
        async with scoped_transaction(engine, a.ctx) as conn:
            seen = (await conn.execute(text(ROWS))).all()
        assert [(r[0], r[3]) for r in seen] == [(to_uuid(a.ctx.tenant_id, "ten"), 1)]
        with pytest.raises(Exception, match="permission denied"):
            async with scoped_transaction(engine, a.ctx) as conn:
                await conn.execute(text("DELETE FROM m12_outside_doors.rate_limit_counters"))
    finally:
        await engine.dispose()
    assert len(_rows(fresh_db)) == 2


# The minute offsets the sweep test plants, and which side of the ten minutes each falls on. None
# is within a minute of the cutoff: the sweep reads its own ``now()``, a little later than the one
# the windows were planted against, so a window planted at exactly ten minutes would be on the
# wrong side of it on an unlucky run. Nine and eleven would already be safe; eight and twelve need
# the sweep to be a whole minute late before either moves, which no run is.
KEPT_MINUTES = (0, 1, 2, 3, 4, 5, 6, 7, 8)
SWEPT_MINUTES = (12, 13, 14)
# A's key row, A's tenant row, B's tenant row: every planted window is a copy of these three.
ROWS_PER_WINDOW = 3


def _plant_older_windows(database: str, minutes: tuple[int, ...]) -> datetime:
    """Copy the current window's rows into one window per entry of ``minutes``, that many minutes
    earlier; the current window's start.

    The database clock cannot be set and the window key is now its own (oaf-api#223), so an old
    window is made by moving rows rather than by moving a clock -- ``DatabaseClock`` in
    ``tests/m01/test_sessions.py`` does the same for the session deadlines.
    """
    with psycopg.connect(_admin(database)) as c:
        row = c.execute(
            "SELECT max(window_start) FROM m12_outside_doors.rate_limit_counters"
        ).fetchone()
        assert row is not None and row[0] is not None, "nothing counted yet"
        current: datetime = row[0]
        for offset in minutes:
            if offset == 0:
                continue
            c.execute(
                "INSERT INTO m12_outside_doors.rate_limit_counters "
                "(tenant_id, scope, subject_id, window_start, count) "
                "SELECT r.tenant_id, r.scope, r.subject_id, "
                "       r.window_start - make_interval(mins => %(m)s), r.count "
                "  FROM m12_outside_doors.rate_limit_counters r "
                " WHERE r.window_start = %(cur)s",
                {"m": offset, "cur": current},
            )
        c.commit()
    return current


def _windows(database: str) -> set[datetime]:
    with psycopg.connect(_admin(database)) as c:
        return {r[0] for r in c.execute(WINDOWS).fetchall()}


async def test_sweep_deletes_windows_older_than_ten_minutes_as_maintenance(
    harness: RealM12Harness, install: Install, fresh_db: str
) -> None:
    a, b = await harness.credential("A", "api_key"), await harness.credential("B", "session")
    for bearer in (a, b):
        assert (await harness.request("GET", "/v1/planted/whoami", bearer=bearer)).status == 200
    assert len(_rows(fresh_db)) == ROWS_PER_WINDOW, "A's key and tenant rows, plus B's tenant row"
    current = _plant_older_windows(fresh_db, KEPT_MINUTES + SWEPT_MINUTES)
    planted = len(KEPT_MINUTES) + len(SWEPT_MINUTES)
    assert len(_windows(fresh_db)) == planted  # the control: both sides of the cutoff exist
    # The API login cannot sweep: under the wall and without DELETE it removes nothing.
    app_engine = create_engine(install.url("oaf_app", fresh_db))
    try:
        with pytest.raises(Exception, match="permission denied"):
            await sweep_rate_limit_counters(app_engine)
    finally:
        await app_engine.dispose()
    assert len(_windows(fresh_db)) == planted
    engine = create_engine(_maint_url(install, fresh_db))
    try:
        removed = await sweep_rate_limit_counters(engine)
    finally:
        await engine.dispose()
    assert _windows(fresh_db) == {current - timedelta(minutes=m) for m in KEPT_MINUTES}
    assert removed == len(SWEPT_MINUTES) * ROWS_PER_WINDOW


@pytest.mark.parametrize("skew", [SKEW, -SKEW], ids=["process-clock-ahead", "process-clock-behind"])
async def test_the_shared_window_and_its_retry_after_are_the_database_clocks(
    harness: RealM12Harness,
    install: Install,
    fresh_db: str,
    monkeypatch: pytest.MonkeyPatch,
    skew: timedelta,
) -> None:
    """A skewed process clock changes no window and no ``Retry-After`` (oaf-api#223).

    The counter is shared by every replica, so the window it is filed under has to be one every
    replica agrees on. Keyed from each process's own clock, two replicas a few seconds apart wrote
    to *different* minutes around a minute boundary and each got the whole limit again; and the
    ``Retry-After`` sent with a refusal named a moment in the refusing process's minute, not in the
    window the count actually sits in.

    Both halves, because the window key alone is satisfied by a half-done fix:

    * the **window** is compared against a minute read through a connection the limiter does not
      share, so a key taken from a process clock three hours out cannot match it;
    * the **Retry-After** is checked by where it lands: ``window_start + retry_after`` is the end
      of the window as the database measures it, which is within a second of ``now()`` + the
      seconds left. Thirty seconds of skew moves that landing point off ``now()`` in one direction
      or the other, which is why the skew is not a whole number of minutes.

    The skew is applied in both directions: a half-done fix is wrong one way or the other, never
    both.
    """
    _skew_process_clock(monkeypatch, skew)
    key = await harness.credential("A", "api_key")
    engine = create_engine(install.url("oaf_app", fresh_db))
    try:
        limiter = PostgresRateLimiter(engine, per_api_key=1, per_tenant=100)
        # The two checks below must share a database minute, or the second is counted in a fresh
        # window and allowed: start them clear of a boundary.
        await harness.hold_window()
        # Autocommit, because ``now()`` is the transaction's: inside one transaction the second
        # reading would answer the first one's time and the assertions below would be vacuous.
        with psycopg.connect(_admin(fresh_db), autocommit=True) as c:
            before = c.execute(DB_WINDOW).fetchone()
            allowed = await limiter.check(key.ctx)
            with pytest.raises(RateLimitedError) as refused:
                await limiter.check(key.ctx)
            after = c.execute(DB_WINDOW).fetchone()
    finally:
        await engine.dispose()
    assert before is not None and after is not None
    assert allowed.window_start in (before[0], after[0]), (
        f"the window is the database's minute: {allowed.window_start} vs {before[0]}..{after[0]}"
    )
    assert _windows(fresh_db) == {allowed.window_start}, "and the rows are filed under it"
    retry = refused.value.retry_after_seconds
    assert 1 <= retry <= WINDOW_SECONDS
    # Where the caller lands if it waits exactly that long: the end of the window its count sits
    # in, rounded up to the next whole second. ``now()`` is bracketed by the two readings, so the
    # landing point is bracketed too -- and a Retry-After counted from a clock thirty seconds out
    # lands thirty seconds off the end of the window, outside the bracket either way.
    window_ends = allowed.window_start + timedelta(seconds=WINDOW_SECONDS)
    assert after[1] + timedelta(seconds=retry) >= window_ends, (
        f"Retry-After is short of the end of the database's window: {retry}s from {after[1]} "
        f"does not reach {window_ends}"
    )
    assert before[1] + timedelta(seconds=retry) <= window_ends + timedelta(seconds=1), (
        f"Retry-After overshoots the end of the database's window: {retry}s from {before[1]} "
        f"passes {window_ends}"
    )


async def test_purge_tenant_rows_runs_only_when_claimed_and_only_for_that_tenant(
    harness: RealM12Harness, install: Install, fresh_db: str
) -> None:
    a, b = await harness.credential("A", "session"), await harness.credential("B", "session")
    for bearer in (a, b):
        assert (await harness.request("GET", "/v1/planted/whoami", bearer=bearer)).status == 200
    tenant_a = to_uuid(a.ctx.tenant_id, "ten")
    # Claimed for tenant A only, through M2's real claim state.
    with psycopg.connect(_admin(fresh_db), autocommit=True) as c:
        plant_claimed_purge(c, tenant_a)
    maint = _maint_url(install, fresh_db)
    with psycopg.connect(maint) as c:
        with pytest.raises(psycopg.errors.InsufficientPrivilege, match="not claimed"):
            c.execute(
                "SELECT m12_outside_doors.purge_tenant_rows(%s)",
                (to_uuid(b.ctx.tenant_id, "ten"),),
            )
    with psycopg.connect(install.url("oaf_app", fresh_db)) as c:
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            c.execute("SELECT m12_outside_doors.purge_tenant_rows(%s)", (tenant_a,))
    assert len(_rows(fresh_db)) == 2
    with psycopg.connect(maint) as c:
        c.execute("SELECT m12_outside_doors.purge_tenant_rows(%s)", (tenant_a,))
        c.commit()
    assert [r[0] for r in _rows(fresh_db)] == [to_uuid(b.ctx.tenant_id, "ten")]


async def test_unreachable_database_refuses_instead_of_letting_the_request_through(
    harness: RealM12Harness,
) -> None:
    key = await harness.credential("A", "api_key")
    engine = create_engine("postgresql://oaf_app:x@127.0.0.1:1/none")
    try:
        limiter = PostgresRateLimiter(engine)
        with pytest.raises(ApiError) as refused:
            await limiter.check(key.ctx)
        assert (refused.value.code, refused.value.status) == ("api.database_unreachable", 503)
    finally:
        await engine.dispose()
