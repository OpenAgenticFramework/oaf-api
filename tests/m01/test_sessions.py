# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The ``oaf-auth`` session service and its routes, against a real database as ``oaf_auth``.

What is real here: the ``oaf_auth`` login and every privilege it actually holds,
``oaf.mint_session``, ``oaf.revoke_all_sessions`` and ``m01_identity.refresh_tokens``. So a
test that passes here passes under the grants the guard pins, which is the point: the faults
this task is most exposed to are privilege faults, and a test run as the migration owner
cannot see one.

**Every session deadline is on the database clock** (M01 section 2; oaf-api#170), and
``SessionService`` takes no clock, so a test moves time by moving rows, never by moving a clock:

* ``clock.advance`` (``DatabaseClock``) shifts every refresh row's ``issued_at``,
  ``idle_expires_at``, ``absolute_expires_at``, ``auth_time`` and ``superseded_at`` back by the
  delta, which is what the database clock moving forward by it looks like from the rows. A
  rotation after it writes its idle window from the real ``now()``, exactly as it would have;
* the deadline guard is pinned relative to ``now()`` through ``set_absolute_deadline``, and the
  reuse grace (``clock_timestamp()``) is aged through ``age_supersession``;
* ``process_clock`` skews this process's ``datetime.now`` as the sessions module sees it. Nothing
  there reads it any more; a test that skews it is asserting that, and turns red if a process
  clock is reinstated for any deadline.

This note has been wrong twice, each time because a comparison moved and the paragraph did not.
"""

import asyncio
import hashlib
import re
import uuid
from collections.abc import AsyncIterator, Iterator
from datetime import datetime, timedelta, tzinfo
from typing import Any

import httpx2 as httpx
import psycopg
import pytest
from oaf_kernel.contracts.m17_setup import PublicOrigins
from oaf_kernel.db import create_engine
from oaf_kernel.errors import ApiError
from pydantic import SecretStr
from sqlalchemy.ext.asyncio import AsyncEngine

from oaf_api.auth_app import create_auth_app
from oaf_api.m01_identity import sessions as sessions_module
from oaf_api.m01_identity.bearer import bearer_hash
from oaf_api.m01_identity.sessions import MintedSession, SessionService, cookie_attributes
from oaf_api.settings import Settings
from tests.dbsupport import Install, admin

# The contract's own numbers and names, written out rather than imported from the module under
# test. A review round caught the cookie names being asserted against the very constants the code
# returns, so a wrong contractual name would have moved both sides and passed; the same shape was
# then found in the window assertions. ADR 0009 points 1-3 and 11, M01 section 3.
IDLE_DAYS = 7
ABSOLUTE_DAYS = 30
GRACE_SECONDS = 10
ACCESS_MINUTES = 15
# M01's nine cookie-guarded operationIds, written out for the same reason as the numbers above.
# The test below used to iterate the production ``COOKIE_GUARDED_OPERATIONS`` set itself, so
# deleting a name from that set silently stopped probing it and the test stayed green — it was
# asserting "whatever is on the list is guarded", which is true of an empty list. Asserting
# equality against this is what turns the list into a check rather than a copy of the answer.
COOKIE_GUARDED = frozenset(
    {
        "loginWithPassword",
        "completeSecondFactor",
        "completeLogin",
        "stepUp",
        "createRestoreSession",
        "refreshSession",
        "switchTenant",
        "logout",
        "logoutEverywhere",
    }
)
SECURE_COOKIE = "__Secure-oaf_refresh"
PLAIN_COOKIE = "oaf_refresh"
# M01 section 2 *Bearer value format*, written out: 106 characters, the kind prefix, the tenant's
# uuid as 32 lowercase hex, and 64 lowercase hex of secret. Asserting through the module's own
# ``parse_value``/``from_uuid`` would let a mutually wrong codec pass on both sides of the
# comparison, which a review round found in four places.
SESSION_VALUE = re.compile(r"oafs_ten_([0-9a-f]{32})_[0-9a-f]{64}")


def session_token_tenant(value: str) -> str:
    """The tenant hex a session value carries, read with an independent decoder.

    Returns the 32 hex characters so a caller can compare them against ``uuid.UUID.hex``, which is
    the standard library's encoding rather than this repository's.
    """
    assert len(value) == 106, f"{len(value)} characters, not 106"
    found = SESSION_VALUE.fullmatch(value)
    assert found is not None, f"not in the bearer value format: {value[:12]}…"
    return found.group(1)


UI_ORIGIN = "https://ui.example.com"


class DatabaseClock:
    """Moves the database clock forward, as the refresh rows see it, by moving them back.

    The database clock cannot be set, and since oaf-api#170 nothing else decides a session
    deadline. So ``advance`` shifts every timestamp a refresh row carries back by ``delta`` — the
    whole row, so the intervals between its columns are what they were and only its distance from
    ``now()`` changes. ``superseded_at`` moves with the rest: a real clock ages a supersession too.
    """

    def __init__(self, su: psycopg.Connection) -> None:
        self._su = su

    def advance(self, delta: timedelta) -> None:
        self._su.execute(
            "UPDATE m01_identity.refresh_tokens SET issued_at = issued_at - %(d)s, "
            "idle_expires_at = idle_expires_at - %(d)s, "
            "absolute_expires_at = absolute_expires_at - %(d)s, auth_time = auth_time - %(d)s, "
            "superseded_at = superseded_at - %(d)s",
            {"d": delta},
        )


class ProcessClock:
    """This process's ``datetime.now``, as the sessions module would read it, skewed.

    Patches the module's ``datetime`` name, so ``datetime.now(...)`` written anywhere in
    ``sessions.py`` answers the real time plus ``offset``. Nothing in that module calls it since
    oaf-api#170; a test that skews it and still passes is evidence of that, and reinstating a
    process clock for any deadline puts the skew into a row or a comparison and fails it.
    """

    def __init__(self) -> None:
        self.offset = timedelta()

    def skew(self, delta: timedelta) -> None:
        self.offset = delta


class Origins:
    """M17's one read, with the recorded origins a test wants."""

    def __init__(
        self,
        api_origin: str = "https://api.example.com",
        cross_site: bool = False,
        ui_origins: list[str] | None = None,
    ) -> None:
        self.api_origin = api_origin
        self.cross_site = cross_site
        # Settable, because ``create_auth_app(sessions=...)`` bypasses ``Settings`` entirely: the
        # service's own origins are what the guard reads. A test that set a recorded origin through
        # ``Settings(allowed_origins=...)`` while passing ``sessions`` was asserting nothing about
        # the guard's filter — found by a mutation that admitted every origin and stayed green.
        self.ui_origins = [UI_ORIGIN] if ui_origins is None else ui_origins
        self.reads = 0

    async def get_public_origins(self) -> PublicOrigins:
        self.reads += 1
        return PublicOrigins(
            api_public_origin=self.api_origin,
            ui_origins=list(self.ui_origins),
            warnings=["cross_site"] if self.cross_site else [],
        )


@pytest.fixture
def su(fresh_db: str) -> Iterator[psycopg.Connection]:
    """The cluster administrator, for planting users and tenants behind the wall."""
    conn = admin(fresh_db)
    yield conn
    conn.close()


@pytest.fixture
async def engine(install: Install, fresh_db: str) -> AsyncIterator[AsyncEngine]:
    """An engine under the real ``oaf_auth`` login, with exactly its privileges."""
    eng = create_engine(install.url("oaf_auth", fresh_db))
    yield eng
    await eng.dispose()


@pytest.fixture
def clock(su: psycopg.Connection) -> DatabaseClock:
    return DatabaseClock(su)


@pytest.fixture
def process_clock(monkeypatch: pytest.MonkeyPatch) -> ProcessClock:
    skewed = ProcessClock()

    class _Skewed(datetime):
        @classmethod
        def now(cls, tz: tzinfo | None = None) -> datetime:
            return datetime.now(tz) + skewed.offset

    monkeypatch.setattr(sessions_module, "datetime", _Skewed)
    return skewed


@pytest.fixture
def origins() -> Origins:
    return Origins()


@pytest.fixture
def service(engine: AsyncEngine, origins: Origins) -> SessionService:
    return SessionService(engine, origins)


def plant_member(
    su: psycopg.Connection, email: str = "ana@example.com"
) -> tuple[uuid.UUID, uuid.UUID]:
    """A user with a membership in a fresh tenant. Returns ``(user_id, tenant_id)``."""
    tenant = uuid.uuid4()
    su.execute("INSERT INTO oaf.tenant_links (tenant_id, state) VALUES (%s, 'active')", (tenant,))
    row = su.execute(
        "INSERT INTO m01_identity.users (email, name, email_verified_at) "
        "VALUES (%s, %s, now()) RETURNING id",
        (email, email.partition("@")[0]),
    ).fetchone()
    assert row is not None
    user = row[0]
    su.execute(
        "INSERT INTO oaf.memberships (user_id, tenant_id, role) VALUES (%s, %s, 'builder')",
        (user, tenant),
    )
    return user, tenant


def age_supersession(su: psycopg.Connection, user: uuid.UUID, interval: str) -> None:
    """Push every superseded row of ``user`` ``interval`` into the past, on the **database** clock.

    The reuse grace is an interval measured between two requests, and those requests need not reach
    the same ``oaf-auth`` instance — so both ends of it are database-clock values (see
    ``_within_grace``). ``clock.advance`` ages the supersession along with the rest of the row; a
    test that wants a reuse *outside* the grace and nothing else moved ages it here. Three tests
    once did this with an injected clock and silently stopped testing reuse the moment the
    comparison moved to the database.
    """
    su.execute(
        "UPDATE m01_identity.refresh_tokens "
        f"SET superseded_at = now() - interval '{interval}' "
        "WHERE user_id = %s AND superseded_at IS NOT NULL",
        (user,),
    )


def set_absolute_deadline(
    su: psycopg.Connection, user: uuid.UUID, interval: str, process_clock: ProcessClock
) -> None:
    """Pin every refresh row of ``user`` to a deadline ``interval`` from the **database** clock.

    The deadline guard compares against ``now()`` in SQL deliberately — see
    ``_would_outlive_absolute`` — and so, since oaf-api#170, does every expiry check. ``interval``
    is a literal because it is a test's own constant and never input.

    **Skews the process clock a day behind** on every pin, so a guard or expiry check written
    against the process clock would *permit* at this deadline and only a database-clock one can be
    what refuses. Before oaf-api#170 this asserted the same thing about an injected clock.
    """
    process_clock.skew(timedelta(days=-1))
    su.execute(
        "UPDATE m01_identity.refresh_tokens "
        f"SET absolute_expires_at = now() + interval '{interval}' WHERE user_id = %s",
        (user,),
    )


def family_rows(su: psycopg.Connection, family: uuid.UUID) -> list[tuple]:
    return su.execute(
        "SELECT hash, revoked, superseded_at FROM m01_identity.refresh_tokens "
        "WHERE family_id = %s ORDER BY issued_at",
        (family,),
    ).fetchall()


def credential_revoked(su: psycopg.Connection, value: SecretStr) -> bool:
    row = su.execute(
        "SELECT revoked FROM oaf.credentials WHERE hash = %s",
        (bearer_hash(value.get_secret_value()),),
    ).fetchone()
    assert row is not None, "the access token has no credentials row"
    return bool(row[0])


def grace_hits(su: psycopg.Connection) -> int:
    row = su.execute(
        "SELECT coalesce(sum(value), 0) FROM m01_identity.auth_counters "
        "WHERE name = 'refresh_grace_hits'"
    ).fetchone()
    return int(row[0]) if row else 0


# --- minting ------------------------------------------------------------------------------------


async def test_a_new_login_mints_a_bearer_value_and_opens_one_family(
    service: SessionService, su: psycopg.Connection
) -> None:
    user, tenant = plant_member(su)
    minted = await service.start(user, tenant, auth_method="password")

    assert session_token_tenant(minted.access_token.get_secret_value()) == tenant.hex
    assert not credential_revoked(su, minted.access_token)
    assert minted.refresh_token is not None
    assert len(family_rows(su, minted.family_id)) == 1


async def test_minting_refuses_a_tenant_the_user_is_not_a_member_of(
    service: SessionService, su: psycopg.Connection
) -> None:
    """``oaf.mint_session`` checks the membership itself, so this is refused in the database
    rather than by a check here that could be forgotten."""
    user, _ = plant_member(su)
    other = uuid.uuid4()
    su.execute("INSERT INTO oaf.tenant_links (tenant_id, state) VALUES (%s, 'active')", (other,))
    with pytest.raises(Exception) as refused:
        await service.start(user, other, auth_method="password")
    assert "not a member of that tenant" in str(refused.value)


# --- rotation -----------------------------------------------------------------------------------


async def test_refresh_rotates_and_supersedes_its_predecessor(
    service: SessionService, su: psycopg.Connection
) -> None:
    user, tenant = plant_member(su)
    first = await service.start(user, tenant, auth_method="password")
    assert first.refresh_token is not None

    second = await service.refresh(first.refresh_token, client_address=None)

    assert second.refresh_token is not None
    assert second.refresh_token.get_secret_value() != first.refresh_token.get_secret_value()
    assert second.family_id == first.family_id
    rows = family_rows(su, first.family_id)
    assert len(rows) == 2
    assert rows[0][2] is not None, "the predecessor is superseded"
    assert rows[1][2] is None, "the successor is not"


def refresh_row(su: psycopg.Connection, value: SecretStr) -> tuple[Any, ...]:
    """``issued_at, idle_expires_at, absolute_expires_at, auth_time, auth_method`` of one token."""
    row = su.execute(
        "SELECT issued_at, idle_expires_at, absolute_expires_at, auth_time, auth_method "
        "FROM m01_identity.refresh_tokens WHERE hash = %s",
        (bearer_hash(value.get_secret_value()),),
    ).fetchone()
    assert row is not None, "no refresh row for that token"
    return tuple(row)


async def test_rotation_carries_the_absolute_window_and_auth_time_forward(
    service: SessionService, su: psycopg.Connection, clock: DatabaseClock
) -> None:
    """ADR 0009 point 2: a refresh moves the idle window only. A 30-day-old login must not become
    fresh by refreshing, so the successor keeps the family's original absolute expiry and
    authentication time."""
    user, tenant = plant_member(su)
    first = await service.start(user, tenant, auth_method="password")
    assert first.refresh_token is not None

    clock.advance(timedelta(days=3))
    login_at, _, login_absolute, _, _ = refresh_row(su, first.refresh_token)
    second = await service.refresh(first.refresh_token, client_address=None)
    assert second.refresh_token is not None

    issued, idle, absolute, auth_time, auth_method = refresh_row(su, second.refresh_token)
    assert issued - login_at >= timedelta(days=3), "the rotation is three days after the login"
    assert idle - issued == timedelta(days=IDLE_DAYS), "the idle window moves"
    assert absolute == login_absolute == login_at + timedelta(days=ABSOLUTE_DAYS), (
        "the absolute window does not"
    )
    assert auth_time == login_at, "the authentication time is the family's, not this rotation's"
    assert auth_method == "password"


# --- the windows --------------------------------------------------------------------------------


async def test_refresh_refused_once_idle_past_its_window(
    service: SessionService, su: psycopg.Connection, clock: DatabaseClock
) -> None:
    user, tenant = plant_member(su)
    minted = await service.start(user, tenant, auth_method="password")
    assert minted.refresh_token is not None

    clock.advance(timedelta(days=IDLE_DAYS, seconds=1))
    with pytest.raises(ApiError) as refused:
        await service.refresh(minted.refresh_token, client_address=None)
    assert refused.value.code == "auth.refresh_invalid"


async def test_refresh_refused_at_the_absolute_window_however_active(
    service: SessionService, su: psycopg.Connection, clock: DatabaseClock
) -> None:
    """Rotating every six days keeps the idle window open forever; the absolute one still closes."""
    user, tenant = plant_member(su)
    minted = await service.start(user, tenant, auth_method="password")
    for _ in range(4):  # day 24, still inside the absolute window
        clock.advance(timedelta(days=6))
        assert minted.refresh_token is not None
        minted = await service.refresh(minted.refresh_token, client_address=None)
        assert minted.refresh_token is not None

    clock.advance(timedelta(days=6, seconds=1))  # 30 days and a second after the login
    assert minted.refresh_token is not None
    with pytest.raises(ApiError) as refused:
        await service.refresh(minted.refresh_token, client_address=None)
    assert refused.value.code == "auth.refresh_invalid"


# --- reuse and the grace --------------------------------------------------------------------------


async def test_reuse_outside_the_grace_revokes_the_family(
    service: SessionService, su: psycopg.Connection, clock: DatabaseClock
) -> None:
    user, tenant = plant_member(su)
    first = await service.start(user, tenant, auth_method="password")
    assert first.refresh_token is not None
    second = await service.refresh(first.refresh_token, client_address=None)
    assert second.refresh_token is not None

    clock.advance(timedelta(seconds=GRACE_SECONDS + 1))
    age_supersession(su, user, f"{GRACE_SECONDS + 1} seconds")
    with pytest.raises(ApiError) as reused:
        await service.refresh(first.refresh_token, client_address=None)
    assert reused.value.code == "auth.refresh_reused"

    assert all(row[1] for row in family_rows(su, first.family_id)), "every token of the family"
    with pytest.raises(ApiError) as dead:
        await service.refresh(second.refresh_token, client_address=None)
    assert dead.value.code == "auth.refresh_invalid"


async def test_the_reuse_grace_is_measured_on_the_database_clock(
    service: SessionService, su: psycopg.Connection, process_clock: ProcessClock
) -> None:
    """The ten seconds are database seconds, because the two ends are two separate requests.

    A rotation and the race that follows it need not reach the same ``oaf-auth`` instance. With
    ``superseded_at`` written from one process's clock and compared against another's, the window
    is of unknown width: a rotating instance running ahead, or a receiving clock stepped backwards
    by NTP, left a stolen predecessor grace-eligible well past ten real seconds, minting a fresh
    access token on every presentation instead of revoking the family.

    Both halves, because each alone is satisfied by the wrong implementation:

    * the process clock jumps ten grace-widths while the database clock barely moves — a
      process-clock comparison would call this reuse and revoke the family;
    * the supersession is then aged on the database clock while the process clock stays put — a
      process-clock comparison would call *that* a grace hit and serve it.
    """
    user, tenant = plant_member(su)
    first = await service.start(user, tenant, auth_method="password")
    assert first.refresh_token is not None
    await service.refresh(first.refresh_token, client_address=None)

    process_clock.skew(timedelta(seconds=GRACE_SECONDS * 10))
    grace = await service.refresh(first.refresh_token, client_address=None)
    assert grace.refresh_token is None, "still inside the grace: no refresh token is issued"
    assert not any(row[1] for row in family_rows(su, first.family_id)), (
        "and the family survives, so this was not read as reuse"
    )

    age_supersession(su, user, f"{GRACE_SECONDS + 1} seconds")
    with pytest.raises(ApiError) as reused:
        await service.refresh(first.refresh_token, client_address=None)
    assert reused.value.code == "auth.refresh_reused"
    assert all(row[1] for row in family_rows(su, first.family_id)), (
        "aged past the grace on the database clock, so the family is revoked"
    )


@pytest.mark.parametrize(
    "skew",
    [timedelta(days=ABSOLUTE_DAYS + 1), -timedelta(days=ABSOLUTE_DAYS + 1)],
    ids=["process-clock-ahead", "process-clock-behind"],
)
async def test_session_deadlines_use_database_clock(
    service: SessionService,
    su: psycopg.Connection,
    clock: DatabaseClock,
    process_clock: ProcessClock,
    skew: timedelta,
) -> None:
    """A skewed process clock changes no deadline (M01 section 7; oaf-api#170).

    The invariants are ones only a single SQL transaction can satisfy: ``now()`` is transaction
    time, so a login's ``issued_at`` (column default), ``auth_time`` and both deadlines come from
    one reading and differ by the lifetimes **exactly**, to the microsecond; and a rotation's
    successor carries its predecessor's ``absolute_expires_at`` and ``auth_time`` unchanged. A
    value taken from this process's clock — here also a month off — breaks the equality.

    The process clock is skewed past the absolute window in both directions, so a reinstated
    process-clock *comparison* is caught too: ahead, it calls a fresh login expired and refuses the
    rotation below; behind, it calls a login idle on the database clock live and rotates it.
    """
    process_clock.skew(skew)
    user, tenant = plant_member(su)
    login = await service.start(user, tenant, auth_method="password")
    assert login.refresh_token is not None

    issued, idle, absolute, auth_time, auth_method = refresh_row(su, login.refresh_token)
    assert idle - issued == timedelta(days=IDLE_DAYS), "idle: issued_at + 7 days, one transaction"
    assert absolute - issued == timedelta(days=ABSOLUTE_DAYS), "absolute: issued_at + 30 days"
    assert auth_time == issued, "auth_time is the login transaction's now()"
    assert auth_method == "password"
    credential = su.execute(
        "SELECT auth_time FROM oaf.credentials WHERE hash = %s",
        (bearer_hash(login.access_token.get_secret_value()),),
    ).fetchone()
    assert credential is not None and credential[0] == auth_time, (
        "the access token carries the family's auth_time, read back from the row"
    )

    clock.advance(timedelta(days=2))
    _, _, old_absolute, old_auth_time, _ = refresh_row(su, login.refresh_token)
    rotated = await service.refresh(login.refresh_token, client_address=None)
    assert rotated.refresh_token is not None, "two days into a 7-day idle window rotates"
    r_issued, r_idle, r_absolute, r_auth_time, r_method = refresh_row(su, rotated.refresh_token)
    assert r_issued - old_auth_time >= timedelta(days=2), "the successor is a new row"
    assert r_idle - r_issued == timedelta(days=IDLE_DAYS), "the idle window restarts at now()"
    assert r_absolute == old_absolute, "the absolute deadline is copied, not recomputed"
    assert r_auth_time == old_auth_time, "auth_time is copied, not recomputed"
    assert r_method == "password"

    # The grace counter's minute is the database's.
    window = "SELECT date_trunc('minute', now())"
    before = su.execute(window).fetchone()
    grace = await service.refresh(login.refresh_token, client_address=None)
    after = su.execute(window).fetchone()
    assert grace.refresh_token is None, "a grace hit"
    assert before is not None and after is not None
    counted = su.execute(
        "SELECT window_start FROM m01_identity.auth_counters WHERE name = 'refresh_grace_hits'"
    ).fetchall()
    assert len(counted) == 1 and before[0] <= counted[0][0] <= after[0], (
        f"the counter's minute key is date_trunc('minute', now()): {counted} vs {before}..{after}"
    )

    # Idle on the database clock is refused, whatever this process's clock says.
    clock.advance(timedelta(days=IDLE_DAYS, seconds=1))
    with pytest.raises(ApiError) as idle_refused:
        await service.refresh(rotated.refresh_token, client_address=None)
    assert idle_refused.value.code == "auth.refresh_invalid"


async def test_a_refresh_queued_on_the_family_lock_cannot_mint_past_the_grace(
    service: SessionService, su: psycopg.Connection
) -> None:
    """Ten **elapsed** seconds, not ten seconds of transaction time.

    This is the test the first database-clock fix did not have, and its absence is why that fix
    was half of one. ``now()`` is ``transaction_timestamp()``: it is fixed when the transaction
    begins and does not move while that transaction waits on the family advisory lock. So a burst
    of presentations could queue inside the grace, each comparing against its own start time, and
    keep minting access tokens after ten real seconds had passed — exactly the extension the fix
    was meant to close, surviving it.

    The barrier is a second connection holding the family's lock at session scope, which is what
    makes the interleaving deterministic rather than hoped for. The refresh below starts, reaches
    ``_LOCK_FAMILY``, and blocks there with its transaction already open — so its ``now()`` is
    pinned before the wait while ``clock_timestamp()`` is not.

    It costs about eleven seconds of wall time because ``REUSE_GRACE`` is ten and this has to
    outlast it. That is the price of measuring the property instead of reasoning about it, and the
    two lock tests that still cannot force their interleaving are the argument for paying it here.
    """
    import asyncio

    user, tenant = plant_member(su)
    first = await service.start(user, tenant, auth_method="password")
    assert first.refresh_token is not None
    await service.refresh(
        first.refresh_token, client_address=None
    )  # supersedes `first` at clock_timestamp() now

    # Hold the family's lock from another connection, at session scope so it outlives any
    # statement. The key is the one `_LOCK_FAMILY` computes: namespace 2, hashtext of the uuid.
    su.execute("SELECT pg_advisory_lock(2, hashtext(%s))", (str(first.family_id),)).fetchone()
    try:
        queued = asyncio.create_task(service.refresh(first.refresh_token, client_address=None))
        await asyncio.sleep(0.5)  # let it open its transaction and reach the lock
        assert not queued.done(), "the refresh must be blocked on the lock, not finished"
        await asyncio.sleep(GRACE_SECONDS + 1)  # the grace elapses while it waits
    finally:
        su.execute("SELECT pg_advisory_unlock(2, hashtext(%s))", (str(first.family_id),)).fetchone()

    with pytest.raises(ApiError) as reused:
        await asyncio.wait_for(queued, timeout=30)

    assert reused.value.code == "auth.refresh_reused", (
        "the grace had elapsed in real time, so this is reuse and not a race"
    )
    assert all(row[1] for row in family_rows(su, first.family_id)), (
        "and the family is revoked rather than served another access token"
    )


async def test_reuse_inside_the_grace_returns_a_token_and_issues_no_refresh_token(
    service: SessionService, su: psycopg.Connection, clock: DatabaseClock
) -> None:
    """ADR 0009 point 2: the grace covers two tabs racing. It returns an access token for the
    family's current tenant and **no** refresh token, so a stolen previous token used inside the
    window gains one short-lived access token and never a refresh chain."""
    user, tenant = plant_member(su)
    first = await service.start(user, tenant, auth_method="password")
    assert first.refresh_token is not None
    await service.refresh(first.refresh_token, client_address=None)
    before = grace_hits(su)

    clock.advance(timedelta(seconds=5))  # inside the 10-second grace
    grace = await service.refresh(first.refresh_token, client_address=None)

    assert grace.refresh_token is None, "no refresh token is issued"
    assert not credential_revoked(su, grace.access_token), "an access token is"
    assert grace_hits(su) == before + 1, "and the hit is counted"
    assert not any(row[1] for row in family_rows(su, first.family_id)), "the family survives"


async def test_an_ordinary_rotation_does_not_count_as_a_grace_hit(
    service: SessionService, su: psycopg.Connection
) -> None:
    """The negative half of the counter above: without this, a counter that incremented on every
    refresh would satisfy the grace test and measure nothing."""
    user, tenant = plant_member(su)
    minted = await service.start(user, tenant, auth_method="password")
    before = grace_hits(su)
    assert minted.refresh_token is not None

    await service.refresh(minted.refresh_token, client_address=None)

    assert grace_hits(su) == before


# --- revocation -----------------------------------------------------------------------------------


async def test_logout_revokes_the_whole_family_and_leaves_another_alone(
    service: SessionService, su: psycopg.Connection
) -> None:
    user, tenant = plant_member(su)
    laptop = await service.start(user, tenant, auth_method="password")
    phone = await service.start(user, tenant, auth_method="password")
    assert laptop.refresh_token is not None and phone.refresh_token is not None

    await service.logout([laptop.refresh_token], access_tokens=[])

    assert all(row[1] for row in family_rows(su, laptop.family_id))
    assert not any(row[1] for row in family_rows(su, phone.family_id))
    with pytest.raises(ApiError):
        await service.refresh(laptop.refresh_token, client_address=None)
    assert (
        await service.refresh(phone.refresh_token, client_address=None)
    ).refresh_token is not None


async def test_logout_everywhere_revokes_every_session_row_and_every_family(
    service: SessionService, su: psycopg.Connection
) -> None:
    """``oaf.revoke_all_sessions`` is exactly this operation's contract, so unlike the per-family
    case this one is whole: both halves are asserted here."""
    user, tenant = plant_member(su)
    laptop = await service.start(user, tenant, auth_method="password")
    phone = await service.start(user, tenant, auth_method="password")
    assert laptop.refresh_token is not None and phone.refresh_token is not None

    await service.logout_everywhere([laptop.refresh_token])

    assert credential_revoked(su, laptop.access_token)
    assert credential_revoked(su, phone.access_token), "every device, not only the caller's"
    for family in (laptop.family_id, phone.family_id):
        assert all(row[1] for row in family_rows(su, family))


async def test_logout_refuses_nothing_for_an_unknown_cookie(service: SessionService) -> None:
    """M01 *Amendments (2026-10-31)* point 5: a logout that refused would leave both halves live."""
    await service.logout([SecretStr("0" * 64)], access_tokens=[SecretStr("not-a-token")])
    await service.logout_everywhere([SecretStr("0" * 64)])
    await service.logout([], access_tokens=[])  # and no cookie at all is not an error either
    await service.logout_everywhere([])


# --- tenant switch (switchTenant, oaf-api#262) ----------------------------------------------------


def plant_membership(
    su: psycopg.Connection,
    user: uuid.UUID,
    *,
    state: str = "active",
    role: str = "builder",
    publisher: bool = False,
    require_two_factor: bool = False,
) -> tuple[uuid.UUID, str]:
    """A membership of ``user`` in a fresh tenant. Returns ``(tenant_id, membership id)``.

    The id is written ``mbr_`` plus the uuid's hex by hand -- the standard library's encoding, not
    this repository's -- because it is what the UI holds from ``listMyMemberships``.
    """
    tenant = uuid.uuid4()
    su.execute(
        "INSERT INTO oaf.tenant_links (tenant_id, state, is_publisher) VALUES (%s, %s, %s)",
        (tenant, state, publisher),
    )
    if require_two_factor:
        su.execute(
            "INSERT INTO m01_identity.tenant_auth_policy (tenant_id, require_two_factor) "
            "VALUES (%s, true)",
            (tenant,),
        )
    row = su.execute(
        "INSERT INTO oaf.memberships (user_id, tenant_id, role) VALUES (%s, %s, %s) RETURNING id",
        (user, tenant, role),
    ).fetchone()
    assert row is not None
    return tenant, "mbr_" + uuid.UUID(str(row[0])).hex


def session_rows(su: psycopg.Connection, user: uuid.UUID) -> int:
    row = su.execute(
        "SELECT count(*) FROM oaf.credentials WHERE subject_id = %s AND kind = 'session'", (user,)
    ).fetchone()
    assert row is not None
    return int(row[0])


def enrol(su: psycopg.Connection, user: uuid.UUID) -> None:
    """A confirmed two-factor enrolment for ``user``.

    This is the row the switch reads to tell "present a code" from "go and set one up"
    (oaf-api#91): a user with no enrolment cannot step up, so the switch sends them to enrolment
    instead. Nothing here opens the seed, so the blob is a placeholder; the step-up itself, with a
    real seal and a real code, is ``test_two_factor.py``'s.
    """
    su.execute(
        "INSERT INTO m01_identity.two_factor "
        "(user_id, sealed_seed, installation_key_version, enrolled_at) "
        "VALUES (%s, %s, 1, now()) "
        "ON CONFLICT (user_id) DO UPDATE SET enrolled_at = now()",
        (user, b"not-a-sealed-seed"),
    )


def record_factor(su: psycopg.Connection, family: uuid.UUID) -> None:
    """What ``stepUp`` leaves on a family: a second factor, now (the step-up itself is tested in
    ``test_two_factor.py``; this is the state the switch reads)."""
    su.execute(
        "UPDATE m01_identity.refresh_tokens SET second_factor_at = now(), "
        "second_factor_method = 'totp' WHERE family_id = %s AND NOT revoked",
        (family,),
    )


async def switch_code(step: Any) -> tuple[str, int] | None:
    try:
        await step
    except ApiError as exc:
        return exc.code, exc.status
    return None


async def test_a_switch_mints_a_token_for_the_target_inside_the_cookies_family(
    service: SessionService, su: psycopg.Connection
) -> None:
    """ADR 0009 point 8: a new access token for the target, in the cookie's family; the old one
    stays valid for its own tenant; no refresh token is issued; the family remembers the target, so
    the next refresh (a reload) lands there."""
    user, home = plant_member(su)
    target, membership = plant_membership(su, user)
    minted = await service.start(user, home, auth_method="password")
    assert minted.refresh_token is not None
    # The login an hour ago, on the family row: a switch is not a sign-in, so the token it mints
    # carries this auth_time and not the moment of the switch.
    su.execute(
        "UPDATE m01_identity.refresh_tokens SET auth_time = auth_time - interval '1 hour' "
        "WHERE family_id = %s",
        (minted.family_id,),
    )
    family_auth_time = su.execute(
        "SELECT auth_time FROM m01_identity.refresh_tokens WHERE hash = %s",
        (hashlib.sha256(minted.refresh_token.get_secret_value().encode()).hexdigest(),),
    ).fetchone()
    assert family_auth_time is not None

    switched = await service.switch(minted.access_token, minted.refresh_token, membership)

    assert session_token_tenant(switched.access_token.get_secret_value()) == target.hex
    assert switched.refresh_token is None, "a switch is not a login: no new cookie"
    assert switched.family_id == minted.family_id
    row = su.execute(
        "SELECT tenant_id, subject_id, refresh_family_id, revoked, auth_method, auth_time "
        "FROM oaf.credentials WHERE hash = %s",
        (bearer_hash(switched.access_token.get_secret_value()),),
    ).fetchone()
    assert row == (target, user, minted.family_id, False, "password", family_auth_time[0])
    assert not credential_revoked(su, minted.access_token), "the old token stays valid"
    # The family's last tenant moved: a refresh of the same cookie now mints for the target.
    refreshed = await service.refresh(minted.refresh_token, client_address=None)
    assert session_token_tenant(refreshed.access_token.get_secret_value()) == target.hex
    # And a revocation of the family reaches the switched token too (it carries the family).
    await service.logout([refreshed.refresh_token or minted.refresh_token], access_tokens=[])
    assert credential_revoked(su, switched.access_token)


async def test_a_non_member_an_unknown_and_a_malformed_id_answer_one_code(
    service: SessionService, su: psycopg.Connection
) -> None:
    """M01 section 3: ``auth.membership_not_found`` (404) for every id that is not a membership of
    the caller's, so the answer says nothing about whether the id exists. A real switch lands first,
    so the refusals are measured against a service that does mint."""
    user, home = plant_member(su)
    _, mine = plant_membership(su, user)
    other_user, _ = plant_member(su, "bo@example.com")
    other_tenant, theirs = plant_membership(su, other_user)  # a real membership, of somebody else
    minted = await service.start(user, home, auth_method="password")
    assert minted.refresh_token is not None
    await service.switch(minted.access_token, minted.refresh_token, mine)
    before = session_rows(su, user)

    for membership in (
        theirs,  # exists, not the caller's
        "mbr_" + uuid.uuid4().hex,  # well formed, names nothing
        "mbr_" + "z" * 32,  # malformed
        "mbr_",
        "",
        "ten_" + other_tenant.hex,  # another kind's prefix
        mine.upper(),
        mine + "0",
    ):
        refused = service.switch(minted.access_token, minted.refresh_token, membership)
        assert await switch_code(refused) == ("auth.membership_not_found", 404), membership

    assert session_rows(su, user) == before, "nothing was minted for any of them"


@pytest.mark.parametrize(
    ("state", "role", "code", "status"),
    [
        ("suspended", "builder", "tenant.suspended", 403),
        ("suspended", "admin", "tenant.suspended", 403),
        ("suspended", "viewer", "tenant.suspended", 403),
        ("deleted", "builder", "tenant.deleted", 410),
        ("deleted", "owner", "tenant.deleted", 410),
    ],
)
async def test_a_switch_into_a_suspended_or_deleted_workspace_is_refused(
    service: SessionService, su: psycopg.Connection, state: str, role: str, code: str, status: int
) -> None:
    """M01 section 3 names both codes for ``switchTenant``. The caller is a member, so naming the
    state is no oracle. A suspended workspace refuses everyone but its owner (the next test); a
    deleted one refuses its owner too -- that owner's way back is ``createRestoreSession``."""
    user, home = plant_member(su)
    _, membership = plant_membership(su, user, state=state, role=role)
    minted = await service.start(user, home, auth_method="password")
    assert minted.refresh_token is not None
    before = session_rows(su, user)

    refused = service.switch(minted.access_token, minted.refresh_token, membership)

    assert await switch_code(refused) == (code, status)
    assert session_rows(su, user) == before


@pytest.mark.parametrize(
    ("publisher", "require_two_factor", "required"),
    [
        (False, False, False),  # nothing requires a factor
        (False, True, True),  # the suspended tenant's own policy
        (True, False, True),  # the owner of a suspended publisher
    ],
)
async def test_an_owner_switches_into_their_own_suspended_workspace(
    service: SessionService,
    su: psycopg.Connection,
    publisher: bool,
    require_two_factor: bool,
    required: bool,
) -> None:
    """PR #272 ruling: the owner of a suspended workspace may switch in (M02: they can still sign
    in, read and export). The two-factor rule is the same as for an active target: without a
    factor where one is required, ``auth.step_up_required`` and nothing minted; with one, the
    token. The user is enrolled, so the refusal is the step-up and not the enrolment gate."""
    user, home = plant_member(su)
    target, membership = plant_membership(
        su,
        user,
        state="suspended",
        role="owner",
        publisher=publisher,
        require_two_factor=require_two_factor,
    )
    minted = await service.start(user, home, auth_method="password")
    enrol(su, user)
    assert minted.refresh_token is not None
    before = session_rows(su, user)

    first = service.switch(minted.access_token, minted.refresh_token, membership)
    if required:
        assert await switch_code(first) == ("auth.step_up_required", 401)
        assert session_rows(su, user) == before
        record_factor(su, minted.family_id)
        first = service.switch(minted.access_token, minted.refresh_token, membership)
    admitted = await first
    assert session_token_tenant(admitted.access_token.get_secret_value()) == target.hex
    assert session_rows(su, user) == before + 1


@pytest.mark.parametrize(
    ("role", "publisher", "require_two_factor", "required"),
    [
        ("viewer", False, True, True),  # the tenant's policy
        ("owner", True, False, True),  # an owner of a publisher
        ("admin", True, False, False),  # a publisher the user does not own
        ("owner", False, False, False),  # an owner of an ordinary workspace
    ],
)
async def test_a_target_requiring_two_factor_refuses_without_a_factor_and_admits_with_one(
    service: SessionService,
    su: psycopg.Connection,
    role: str,
    publisher: bool,
    require_two_factor: bool,
    required: bool,
) -> None:
    """ADR 0009 point 8: the target's requirement, read through ``oaf.tenant_two_factor_policy``,
    against the factor recorded on the family. Without one: ``auth.step_up_required`` and nothing
    minted. With one: the token. Where nothing is required, no factor is needed. The user is
    enrolled throughout, so a refusal here is the step-up; the unenrolled case is the next test."""
    user, home = plant_member(su)
    target, membership = plant_membership(
        su, user, role=role, publisher=publisher, require_two_factor=require_two_factor
    )
    minted = await service.start(user, home, auth_method="password")
    enrol(su, user)
    assert minted.refresh_token is not None
    before = session_rows(su, user)

    first = service.switch(minted.access_token, minted.refresh_token, membership)
    if required:
        assert await switch_code(first) == ("auth.step_up_required", 401)
        assert session_rows(su, user) == before
        record_factor(su, minted.family_id)
        first = service.switch(minted.access_token, minted.refresh_token, membership)
    admitted = await first
    assert session_token_tenant(admitted.access_token.get_secret_value()) == target.hex


async def test_a_factor_on_another_family_of_the_same_user_does_not_count(
    service: SessionService, su: psycopg.Connection
) -> None:
    """The factor is the presented family's, read under its lock: a step-up on the user's phone
    does not admit the laptop."""
    user, home = plant_member(su)
    _, membership = plant_membership(su, user, require_two_factor=True)
    laptop = await service.start(user, home, auth_method="password")
    phone = await service.start(user, home, auth_method="password")
    enrol(su, user)
    assert laptop.refresh_token is not None
    record_factor(su, phone.family_id)

    refused = service.switch(laptop.access_token, laptop.refresh_token, membership)

    assert await switch_code(refused) == ("auth.step_up_required", 401)


@pytest.mark.parametrize(
    ("role", "publisher", "require_two_factor"),
    [
        ("viewer", False, True),  # the target workspace's own policy
        ("owner", True, False),  # an owner of a publisher, which requires one too
    ],
)
async def test_a_member_with_no_enrolment_is_sent_to_enrolment_not_to_a_step_up(
    service: SessionService,
    su: psycopg.Connection,
    role: str,
    publisher: bool,
    require_two_factor: bool,
) -> None:
    """oaf-api#91: a step-up spends a code from an enrolled seed, so a user who has never set
    two-factor up cannot answer one -- and until this ticket that was the only answer a workspace
    requiring two-factor ever gave them, which locked out every such member. They are refused
    ``auth.two_factor_enrolment_required`` (403) instead, nothing is minted, and once they are
    enrolled the same switch asks for the code it always did."""
    user, home = plant_member(su)
    target, membership = plant_membership(
        su, user, role=role, publisher=publisher, require_two_factor=require_two_factor
    )
    minted = await service.start(user, home, auth_method="password")
    assert minted.refresh_token is not None
    before = session_rows(su, user)

    refused = service.switch(minted.access_token, minted.refresh_token, membership)

    assert await switch_code(refused) == ("auth.two_factor_enrolment_required", 403)
    assert session_rows(su, user) == before, "nothing was minted"
    # Enrolled, the demand becomes the step-up it has always been, and a factor on the family
    # passes it.
    enrol(su, user)
    still = service.switch(minted.access_token, minted.refresh_token, membership)
    assert await switch_code(still) == ("auth.step_up_required", 401)
    record_factor(su, minted.family_id)
    admitted = await service.switch(minted.access_token, minted.refresh_token, membership)
    assert session_token_tenant(admitted.access_token.get_secret_value()) == target.hex


async def test_a_switch_refuses_halves_of_different_families_and_dead_cookies(
    service: SessionService, su: psycopg.Connection
) -> None:
    """M01 *Amendments (2026-10-31)* point 5: an access token and a cookie of different families
    are ``auth.refresh_invalid``, as is a cookie that is superseded, revoked or past its window; an
    access token that is not a live session is ``auth.unauthenticated``. Each half works with its
    own partner, so the refusals are about the pairing."""
    user, home = plant_member(su)
    _, membership = plant_membership(su, user)
    first = await service.start(user, home, auth_method="password")
    second = await service.start(user, home, auth_method="password")
    assert first.refresh_token is not None and second.refresh_token is not None
    other_user, other_home = plant_member(su, "bo@example.com")
    bo = await service.start(other_user, other_home, auth_method="password")
    assert bo.refresh_token is not None

    mixed = service.switch(first.access_token, second.refresh_token, membership)
    assert await switch_code(mixed) == ("auth.refresh_invalid", 401)
    crossed = service.switch(bo.access_token, first.refresh_token, membership)
    assert await switch_code(crossed) == ("auth.refresh_invalid", 401)
    for bogus in (SecretStr("not-a-token"), SecretStr(""), SecretStr("x" * 5000)):
        refused = service.switch(bogus, first.refresh_token, membership)
        assert await switch_code(refused) == ("auth.unauthenticated", 401)
    await service.switch(first.access_token, first.refresh_token, membership)
    await service.switch(second.access_token, second.refresh_token, membership)

    # Superseded: the cookie was rotated. The rotated successor still switches.
    rotated = await service.refresh(first.refresh_token, client_address=None)
    assert rotated.refresh_token is not None
    stale = service.switch(first.access_token, first.refresh_token, membership)
    assert await switch_code(stale) == ("auth.refresh_invalid", 401)
    await service.switch(rotated.access_token, rotated.refresh_token, membership)

    # Past its idle window, then revoked.
    su.execute(
        "UPDATE m01_identity.refresh_tokens SET idle_expires_at = now() - interval '1 second' "
        "WHERE hash = %s",
        (hashlib.sha256(second.refresh_token.get_secret_value().encode()).hexdigest(),),
    )
    idle = service.switch(second.access_token, second.refresh_token, membership)
    assert await switch_code(idle) == ("auth.refresh_invalid", 401)
    await service.logout([rotated.refresh_token], access_tokens=[])
    revoked = service.switch(rotated.access_token, rotated.refresh_token, membership)
    assert await switch_code(revoked) == ("auth.unauthenticated", 401)
    unknown = service.switch(bo.access_token, SecretStr("0" * 64), membership)
    assert await switch_code(unknown) == ("auth.refresh_invalid", 401)


async def test_a_switch_never_mints_past_the_logins_absolute_deadline(
    service: SessionService, su: psycopg.Connection, process_clock: ProcessClock
) -> None:
    user, home = plant_member(su)
    _, membership = plant_membership(su, user)
    minted = await service.start(user, home, auth_method="password")
    assert minted.refresh_token is not None
    set_absolute_deadline(su, user, "10 minutes", process_clock)

    refused = service.switch(minted.access_token, minted.refresh_token, membership)

    assert await switch_code(refused) == ("auth.refresh_invalid", 401)


async def test_oaf_auth_cannot_revoke_one_credential_row(
    engine: AsyncEngine, su: psycopg.Connection
) -> None:
    """``oaf_auth`` revokes credentials only through definers, never by a direct ``UPDATE``.

    ``logout`` revokes the presented access token through A128 and a family's through A127
    (oaf-api#158), both owned by ``oaf_owner``, so ``oaf_auth`` still holds no ``UPDATE`` on
    ``oaf.credentials``. If a later change grants it, this test fails and whoever made that change
    has to decide deliberately whether a direct grant is right — ADR 0014 rule 3 says a definer is
    the only way across.
    """
    from sqlalchemy import text

    user, tenant = plant_member(su)
    async with engine.begin() as conn:
        with pytest.raises(Exception) as refused:
            await conn.execute(
                text("UPDATE oaf.credentials SET revoked = true WHERE subject_id = :u"),
                {"u": user},
            )
    assert "permission denied" in str(refused.value).lower()


# --- the cookie -----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("api_origin", "cross_site", "name", "secure", "same_site", "partitioned"),
    [
        ("https://api.example.com", False, SECURE_COOKIE, True, "Strict", False),
        ("https://api.example.com", True, SECURE_COOKIE, True, "None", True),
        ("http://10.0.0.5:8000", False, PLAIN_COOKIE, False, "Strict", False),
        ("http://localhost:8000", False, SECURE_COOKIE, True, "Strict", False),
        ("http://127.0.0.1:8000", False, SECURE_COOKIE, True, "Strict", False),
        # A review round found this one: splitting the origin on ":" made the host "[", so the one
        # host that is certainly local was served the non-secure cookie.
        ("http://[::1]:8000", False, SECURE_COOKIE, True, "Strict", False),
        # A URI scheme is case-insensitive; a review round found this treated as HTTPS, which
        # gives a plain-HTTP install a Secure cookie the browser silently drops.
        ("HTTP://10.0.0.5:8000", False, PLAIN_COOKIE, False, "Strict", False),
    ],
    ids=[
        "https",
        "https-cross-site",
        "plain-http",
        "localhost",
        "loopback-address",
        "ipv6-loopback",
        "uppercase-scheme",
    ],
)
def test_cookie_attributes_follow_the_recorded_origins(
    api_origin: str,
    cross_site: bool,
    name: str,
    secure: bool,
    same_site: str,
    partitioned: bool,
) -> None:
    """ADR 0009 points 3 and 11. ``http://localhost`` keeps ``Secure`` because browsers treat it as
    a secure context; only a plain-HTTP **non-loopback** origin drops it, and the ``__Secure-``
    prefix goes with it."""
    got = cookie_attributes(
        PublicOrigins(
            api_public_origin=api_origin,
            ui_origins=[UI_ORIGIN],
            warnings=["cross_site"] if cross_site else [],
        )
    )
    assert (got.name, got.secure, got.same_site, got.partitioned) == (
        name,
        secure,
        same_site,
        partitioned,
    )


# --- the routes -----------------------------------------------------------------------------------


@pytest.fixture
def auth_client(service: SessionService) -> httpx.AsyncClient:
    app = create_auth_app(Settings(allowed_origins=[UI_ORIGIN]), sessions=service)
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="https://api.example.com"
    )


GUARDED = [
    "/v1/auth/refresh",
    "/v1/auth/switch",
    "/v1/auth/logout",
    "/v1/auth/logout-all",
    # oaf-api#128: the guard runs before the body is read and before any account service is
    # needed, so this app (sessions only) refuses them for the origin, not with a 503.
    "/v1/auth/login/password",
    "/v1/auth/login/complete",
    # oaf-api#228: the second step of a login and the step-up, the last two of the nine †
    # operations to get a route here. Refused for the origin before any service is consulted.
    "/v1/auth/login/second-factor",
    "/v1/auth/step-up",
]


@pytest.mark.parametrize("path", GUARDED)
async def test_each_route_refuses_a_wrong_origin(auth_client: httpx.AsyncClient, path: str) -> None:
    async with auth_client as client:
        reply = await client.post(
            path,
            headers={"Origin": "https://evil.example", "X-OAF-Auth": "1"},
            json={"membership_id": "mbr_" + "0" * 32},
        )
    assert reply.status_code == 403
    assert reply.json()["error"]["code"] == "auth.origin_refused"


@pytest.mark.parametrize("path", GUARDED)
async def test_each_route_refuses_a_missing_auth_header(
    auth_client: httpx.AsyncClient, path: str
) -> None:
    async with auth_client as client:
        reply = await client.post(
            path,
            headers={"Origin": UI_ORIGIN},
            json={"membership_id": "mbr_" + "0" * 32},
        )
    assert reply.status_code == 403
    assert reply.json()["error"]["code"] == "auth.auth_header_required"


@pytest.mark.parametrize("path", GUARDED)
async def test_the_guard_runs_before_the_cookie_is_read(
    auth_client: httpx.AsyncClient, path: str
) -> None:
    """A request with no cookie at all and a wrong origin is refused for the origin, not for the
    cookie: the check must not be reachable only by a caller who already holds one."""
    async with auth_client as client:
        reply = await client.post(
            path,
            headers={"Origin": "https://evil.example", "X-OAF-Auth": "1"},
            json={"membership_id": "mbr_" + "0" * 32},
        )
    assert reply.json()["error"]["code"] == "auth.origin_refused"


async def test_refresh_sets_the_rotated_cookie_and_ignores_any_bearer_sent_with_it(
    auth_client: httpx.AsyncClient, service: SessionService, su: psycopg.Connection
) -> None:
    """M01 *Amendments (2026-10-31)* point 3: the cookie decides, and an ``Authorization`` header
    sent with a refresh is neither checked nor required. A foreign bearer must not change which
    family is refreshed."""
    user, tenant = plant_member(su)
    other_user, other_tenant = plant_member(su, "bo@example.com")
    mine = await service.start(user, tenant, auth_method="password")
    theirs = await service.start(other_user, other_tenant, auth_method="password")
    assert mine.refresh_token is not None and theirs.refresh_token is not None

    async with auth_client as client:
        reply = await client.post(
            "/v1/auth/refresh",
            headers={
                "Origin": UI_ORIGIN,
                "X-OAF-Auth": "1",
                "Authorization": f"Bearer {theirs.access_token.get_secret_value()}",
            },
            cookies={SECURE_COOKIE: mine.refresh_token.get_secret_value()},
        )

    assert reply.status_code == 200
    set_cookie = reply.headers.get("set-cookie", "")
    assert set_cookie.startswith("__Secure-oaf_refresh=")
    # "; Secure" as a delimited attribute: plain `"Secure" in set_cookie` is already satisfied by
    # the __Secure- name, so it could not fail for the defect it was written for (review finding).
    assert "; Secure" in set_cookie
    assert "; HttpOnly" in set_cookie
    assert "SameSite=Strict" in set_cookie
    assert "Path=/v1/auth" in set_cookie
    # The minted access token belongs to the cookie's family, not the header's.
    assert session_token_tenant(reply.json()["access_token"]) == tenant.hex


async def test_a_grace_hit_through_the_route_sets_no_cookie(
    auth_client: httpx.AsyncClient, service: SessionService, su: psycopg.Connection
) -> None:
    """Renamed from ``..._over_http_...``, which a review round read as a claim about plain HTTP.
    It is not: this exercises the route, over the HTTPS test client. The plain-HTTP cookie is
    covered by ``test_a_plain_http_install_sets_the_non_secure_cookie`` below."""
    user, tenant = plant_member(su)
    minted = await service.start(user, tenant, auth_method="password")
    assert minted.refresh_token is not None
    await service.refresh(minted.refresh_token, client_address=None)  # its successor now exists

    async with auth_client as client:
        reply = await client.post(
            "/v1/auth/refresh",
            headers={"Origin": UI_ORIGIN, "X-OAF-Auth": "1"},
            cookies={SECURE_COOKIE: minted.refresh_token.get_secret_value()},
        )

    assert reply.status_code == 200
    # Parsed, not merely truthy: a masked ``**********`` is truthy, so the weaker assertion would
    # have passed over the very defect that made the body unusable (review finding).
    assert session_token_tenant(reply.json()["access_token"]) == tenant.hex
    assert "set-cookie" not in reply.headers


@pytest.mark.parametrize(
    ("trusted_proxies", "forwarded_for", "logged"),
    [
        ("172.28.0.0/24", "203.0.113.9", "203.0.113.9"),
        # The setting unset, or no address forwarded: the peer is the gateway, never the client.
        ("", "203.0.113.9", "unknown"),
        ("172.28.0.0/24", None, "unknown"),
        # The gateway could not see past the operator's own proxy, and forwarded that address.
        ("172.28.0.0/24,172.28.1.0/24", "172.28.1.5", "unknown"),
    ],
)
async def test_a_grace_hit_logs_the_client_and_never_the_proxy(
    service: SessionService,
    su: psycopg.Connection,
    caplog: pytest.LogCaptureFixture,
    trusted_proxies: str,
    forwarded_for: str | None,
    logged: str,
) -> None:
    """ADR 0009 point 2: every grace hit is logged with its family, user and client address
    (OpenAgenticFramework#111). ``oaf-auth`` is reached from the gateway, so the peer here is the
    gateway's address on the internal network."""
    user, tenant = plant_member(su)
    minted = await service.start(user, tenant, auth_method="password")
    assert minted.refresh_token is not None
    await service.refresh(minted.refresh_token, client_address=None)  # its successor now exists
    app = create_auth_app(
        Settings(allowed_origins=[UI_ORIGIN], trusted_proxies=trusted_proxies), sessions=service
    )
    headers = {"Origin": UI_ORIGIN, "X-OAF-Auth": "1"}
    if forwarded_for is not None:
        headers["X-Forwarded-For"] = forwarded_for

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app, client=("172.28.0.130", 40000)),
        base_url="https://api.example.com",
    ) as client:
        reply = await client.post(
            "/v1/auth/refresh",
            headers=headers,
            cookies={SECURE_COOKIE: minted.refresh_token.get_secret_value()},
        )

    assert reply.status_code == 200
    lines = [m for m in caplog.messages if m.startswith("refresh grace hit:")]
    assert lines == [f"refresh grace hit: family={minted.family_id} user={user} client={logged}"]


async def test_refresh_without_a_cookie_is_refused(auth_client: httpx.AsyncClient) -> None:
    async with auth_client as client:
        reply = await client.post(
            "/v1/auth/refresh", headers={"Origin": UI_ORIGIN, "X-OAF-Auth": "1"}
        )
    assert reply.status_code == 401
    assert reply.json()["error"]["code"] == "auth.refresh_invalid"


async def test_the_process_refuses_to_start_as_any_role_but_oaf_auth() -> None:
    """Only ``oaf_auth`` may call ``oaf.mint_session``, so a deployment that reuses the API's login
    must fail at startup rather than run M1's minting under ``oaf_app``.

    **This covers the factory check only.** ``create_auth_app`` reads the username out of the
    configured URL, and that is what this asserts. The process has a *second* check, in its
    lifespan — ``check_database_login`` — which exists because ``-c role=…`` can make a login act
    as another role, so the URL's username is not the session's ``current_user``. Nothing here
    enters the lifespan, so removing that second check leaves this green. Covering it needs a real
    login whose effective role differs from its username; noted as a follow-up rather than implied
    by this test's name.
    """
    with pytest.raises(ValueError) as refused:
        create_auth_app(
            Settings(
                env="dev",
                database_url=SecretStr("postgresql://oaf_app@127.0.0.1:1/none"),
            )
        )
    assert "oaf_auth" in str(refused.value)


# --- what the review round found -----------------------------------------------------------------


async def test_reuse_past_its_own_idle_window_still_revokes_the_family(
    service: SessionService, su: psycopg.Connection, clock: DatabaseClock
) -> None:
    """Reuse is evidence of theft whatever the clock says (review finding).

    An earlier version checked the idle and absolute windows **before** ``superseded_at``, so a
    stolen token presented after its own idle window answered ``auth.refresh_invalid`` and the
    family was left open: waiting was a way to avoid tripping reuse detection. The expiry branch
    now only runs for a token that was never superseded.
    """
    user, tenant = plant_member(su)
    first = await service.start(user, tenant, auth_method="password")
    assert first.refresh_token is not None
    second = await service.refresh(first.refresh_token, client_address=None)
    assert second.refresh_token is not None

    # Well past the predecessor's own idle window, so the old ordering refused it as merely stale.
    clock.advance(timedelta(days=IDLE_DAYS, seconds=1))
    age_supersession(su, user, f"{GRACE_SECONDS + 1} seconds")
    with pytest.raises(ApiError) as reused:
        await service.refresh(first.refresh_token, client_address=None)

    assert reused.value.code == "auth.refresh_reused", "not refresh_invalid"
    assert all(row[1] for row in family_rows(su, first.family_id)), "the family is revoked"


async def test_a_grace_hit_is_served_even_past_the_predecessors_idle_window(
    service: SessionService, su: psycopg.Connection, clock: DatabaseClock
) -> None:
    """The other half of the same fault: a token rotated just inside its idle window, then raced by
    a second tab, is inside the grace and must be served rather than refused."""
    user, tenant = plant_member(su)
    first = await service.start(user, tenant, auth_method="password")
    assert first.refresh_token is not None
    clock.advance(timedelta(days=IDLE_DAYS, seconds=-2))  # rotate two seconds before it goes idle
    await service.refresh(first.refresh_token, client_address=None)

    clock.advance(timedelta(seconds=3))  # now past the predecessor's idle window, inside the grace
    grace = await service.refresh(first.refresh_token, client_address=None)

    assert grace.refresh_token is None
    assert session_token_tenant(grace.access_token.get_secret_value()) == tenant.hex


async def test_two_concurrent_refreshes_of_one_token_yield_one_rotation(
    service: SessionService, su: psycopg.Connection
) -> None:
    """Two tabs present the **same** token at once: exactly one rotates, the other takes the grace.

    This does **not** test the family lock, and saying so is the point: removing that lock leaves
    this test green, three runs out of three. The ``SELECT … FOR UPDATE`` on the presented row
    already serialises two refreshes of one row, so this passes for that reason. The lock's own
    case is the test below, which was written after this mutation survived.
    """
    user, tenant = plant_member(su)
    minted = await service.start(user, tenant, auth_method="password")
    assert minted.refresh_token is not None

    both = await asyncio.gather(
        service.refresh(minted.refresh_token, client_address=None),
        service.refresh(minted.refresh_token, client_address=None),
        return_exceptions=True,
    )

    outcomes = [o for o in both if isinstance(o, MintedSession)]
    assert len(outcomes) == 2, f"both should be served: {both}"
    rotated = [o for o in outcomes if o.refresh_token is not None]
    assert len(rotated) == 1, "exactly one rotation, the other is a grace hit"
    live = [row for row in family_rows(su, minted.family_id) if not row[1] and row[2] is None]
    assert len(live) == 1, "one live, unsuperseded refresh token in the family"


async def test_the_recorded_origins_are_read_once_per_request(
    service: SessionService, origins: Origins, su: psycopg.Connection
) -> None:
    """A second read **after** the rotation committed could fail and answer 500 with no cookie,
    while the caller's old token had already been superseded — signing the user out and losing the
    successor (review finding). The guard now returns the attributes it derived from its own read.
    """
    user, tenant = plant_member(su)
    minted = await service.start(user, tenant, auth_method="password")
    assert minted.refresh_token is not None
    app = create_auth_app(Settings(allowed_origins=[UI_ORIGIN]), sessions=service)
    origins.reads = 0

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="https://api.example.com"
    ) as client:
        reply = await client.post(
            "/v1/auth/refresh",
            headers={"Origin": UI_ORIGIN, "X-OAF-Auth": "1"},
            cookies={SECURE_COOKIE: minted.refresh_token.get_secret_value()},
        )

    assert reply.status_code == 200
    assert origins.reads == 1, f"read {origins.reads} times"


async def test_logout_revokes_a_family_under_either_cookie_name(
    auth_client: httpx.AsyncClient, service: SessionService, su: psycopg.Connection
) -> None:
    """Logout revokes every refresh cookie the request carries, under either name.

    **This test previously asserted the opposite** — that a value under the name this install does
    not set was left untouched — and a second review round showed that was wrong. Only one name
    authenticates, so the other is inert; but inert is not gone. An operator who moves the API
    from ``http://`` to HTTPS and back makes the other name current again, and a family "logged
    out" while inert would come back live. Revoking both shares one transaction.
    """
    user, tenant = plant_member(su)
    other = await service.start(user, tenant, auth_method="password")
    assert other.refresh_token is not None

    # This install records an HTTPS origin, so the plain name is not its cookie.
    async with auth_client as client:
        reply = await client.post(
            "/v1/auth/logout",
            headers={"Origin": UI_ORIGIN, "X-OAF-Auth": "1"},
            cookies={PLAIN_COOKIE: other.refresh_token.get_secret_value()},
        )

    assert reply.status_code == 204
    assert all(row[1] for row in family_rows(su, other.family_id)), "revoked under either name"


async def test_the_switch_route_answers_a_token_for_the_target_and_sets_no_cookie(
    service: SessionService, su: psycopg.Connection, auth_client: httpx.AsyncClient
) -> None:
    """``POST /v1/auth/switch`` end to end: the access token in ``Authorization``, the cookie, the
    membership id in the body. The answer is a token for the target and no ``Set-Cookie``; a
    membership that is not the caller's answers 404 ``auth.membership_not_found``; no bearer at
    all is ``auth.unauthenticated``."""
    user, home = plant_member(su)
    target, membership = plant_membership(su, user)
    minted = await service.start(user, home, auth_method="password")
    assert minted.refresh_token is not None
    headers = {
        "Origin": UI_ORIGIN,
        "X-OAF-Auth": "1",
        "Authorization": f"Bearer {minted.access_token.get_secret_value()}",
    }
    cookies = {SECURE_COOKIE: minted.refresh_token.get_secret_value()}

    async with auth_client as client:
        reply = await client.post(
            "/v1/auth/switch", headers=headers, cookies=cookies, json={"membership_id": membership}
        )
        unknown = await client.post(
            "/v1/auth/switch",
            headers=headers,
            cookies=cookies,
            json={"membership_id": "mbr_" + uuid.uuid4().hex},
        )
        bare = await client.post(
            "/v1/auth/switch",
            headers={"Origin": UI_ORIGIN, "X-OAF-Auth": "1"},
            cookies=cookies,
            json={"membership_id": membership},
        )

    assert reply.status_code == 200, reply.text
    assert session_token_tenant(reply.json()["access_token"]) == target.hex
    assert "set-cookie" not in reply.headers
    assert unknown.status_code == 404
    assert unknown.json()["error"]["code"] == "auth.membership_not_found"
    assert bare.status_code == 401
    assert bare.json()["error"]["code"] == "auth.unauthenticated"


async def test_the_switch_guard_runs_before_the_body_is_validated(
    auth_client: httpx.AsyncClient,
) -> None:
    """A cookie-guarded endpoint must answer the † refusal, not a validation error.

    ``switchTenant`` takes a body. Declared as a typed parameter it would be validated *before* the
    handler runs, so a malformed body from an unrecorded origin answers 422 and M1's own re-check
    never executes — the one thing that re-check exists to prevent. Found by a review round.
    """
    async with auth_client as client:
        wrong_origin = await client.post(
            "/v1/auth/switch",
            headers={"Origin": "https://evil.example", "X-OAF-Auth": "1"},
            content=b"not json at all",
        )
        no_header = await client.post(
            "/v1/auth/switch",
            headers={"Origin": UI_ORIGIN},
            content=b"{",
        )

    assert wrong_origin.status_code == 403
    assert wrong_origin.json()["error"]["code"] == "auth.origin_refused"
    assert no_header.status_code == 403
    assert no_header.json()["error"]["code"] == "auth.auth_header_required"


async def test_a_plain_http_install_sets_the_non_secure_cookie_through_the_route(
    engine: AsyncEngine, su: psycopg.Connection
) -> None:
    """The plain-HTTP fallback end to end (ADR 0009 point 11), which the renamed grace test above
    was mistaken for. The recorded API origin decides it; the request is still made over HTTPS
    here, which is the point — the request's own scheme must not matter."""
    plain = Origins(api_origin="http://10.0.0.5:8000")
    service = SessionService(engine, plain)
    user, tenant = plant_member(su)
    minted = await service.start(user, tenant, auth_method="password")
    assert minted.refresh_token is not None
    app = create_auth_app(Settings(allowed_origins=[UI_ORIGIN]), sessions=service)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="https://api.example.com"
    ) as client:
        reply = await client.post(
            "/v1/auth/refresh",
            headers={"Origin": UI_ORIGIN, "X-OAF-Auth": "1", "X-Forwarded-Proto": "https"},
            cookies={PLAIN_COOKIE: minted.refresh_token.get_secret_value()},
        )

    assert reply.status_code == 200
    set_cookie = reply.headers["set-cookie"]
    assert set_cookie.startswith("oaf_refresh=")
    assert "Secure" not in set_cookie
    assert "HttpOnly" in set_cookie


async def test_a_reuse_and_a_concurrent_rotation_cannot_leave_a_live_token_behind(
    service: SessionService, su: psycopg.Connection, clock: DatabaseClock
) -> None:
    """The end-state invariant for a reuse racing a rotation of the successor.

    **This test does not verify the family advisory lock, and must not be read as if it did.**
    Removing the lock leaves it green, five runs out of five — the same mutation the test above
    survived. Two ``asyncio`` tasks over one engine do not let a test choose where the two
    transactions interleave, and the window the lock closes is a few microseconds wide, so this
    arrangement cannot produce the losing order. A result that cannot come back negative is not a
    measurement.

    What it does assert is worth having: whichever order the two take, the family must never end up
    reported stolen with a live refresh token still in it. The lock itself is reasoned from
    ``READ COMMITTED`` snapshot behaviour — a family ``UPDATE`` cannot see a row whose ``INSERT``
    has not committed — and is **inferred, not measured**. Forcing the interleaving needs two
    explicit connections driven step by step, past this service's API; it is noted as a follow-up
    rather than claimed here.
    """
    import asyncio

    user, tenant = plant_member(su)
    first = await service.start(user, tenant, auth_method="password")
    assert first.refresh_token is not None
    second = await service.refresh(first.refresh_token, client_address=None)
    assert second.refresh_token is not None
    clock.advance(timedelta(seconds=GRACE_SECONDS + 1))
    age_supersession(su, user, f"{GRACE_SECONDS + 1} seconds")  # now reuse, not a grace hit

    both = await asyncio.gather(
        service.refresh(first.refresh_token, client_address=None),  # reuse: revokes the family
        service.refresh(second.refresh_token, client_address=None),  # rotation: inserts a successor
        return_exceptions=True,
    )

    # The predecessor is superseded and past the grace in every ordering, so reuse must be
    # reported whichever task runs first. An earlier version allowed an "else" branch here, which
    # meant the test also passed when reuse detection was broken entirely (review finding).
    reused = [o for o in both if isinstance(o, ApiError) and o.code == "auth.refresh_reused"]
    assert len(reused) == 1, f"exactly one reuse refusal: {both}"
    live = [row for row in family_rows(su, first.family_id) if not row[1]]
    assert live == [], f"the family was reported stolen and {len(live)} token(s) are live"


# --- what the cold whole-branch round found ------------------------------------------------------


async def test_the_absolute_window_bounds_a_grace_hit_and_the_rotation_that_sets_one_up(
    service: SessionService, su: psycopg.Connection, process_clock: ProcessClock
) -> None:
    """The absolute window bounds a grace hit — and the rotation that would set one up.

    A grace hit mints an access token, so the deadline guard has to cover it too: an earlier
    version checked the window only on the rotation path, and a race six seconds after a rotation
    minted a token for a login that was about to end. The first half below is that case.

    The second half is the stronger property the guard adds: a token cannot be rotated at all once
    the deadline is inside the next access token's life, so the state the original version of this
    test needed — a live token rotated five seconds before expiry — can no longer be reached.

    Both of this test's windows are database-clock values: the deadline is pinned through
    ``set_absolute_deadline``, which also skews the process clock behind so a process-clock check
    would permit, and the grace is real elapsed time, which the second half asserts rather than
    assumes.
    """
    user, tenant = plant_member(su)
    minted = await service.start(user, tenant, auth_method="password")
    predecessor = minted.refresh_token
    assert predecessor is not None

    set_absolute_deadline(su, user, "1 day", process_clock)
    successor = await service.refresh(predecessor, client_address=None)
    assert successor.refresh_token is not None, "a day out rotates"

    # Nothing advances the grace: it is measured on the database's wall clock, so the
    # predecessor is inside it because almost no real time has passed. An earlier version advanced
    # an injected clock six seconds and said *that* was why — which stopped being true when the
    # comparison moved, leaving the test green for a reason its own comment denied. The premise is
    # asserted below rather than assumed, because it is a statement about how long this test took.
    set_absolute_deadline(su, user, "10 minutes", process_clock)
    age = su.execute(
        "SELECT clock_timestamp() - max(superseded_at) FROM m01_identity.refresh_tokens "
        "WHERE user_id = %s",
        (user,),
    ).fetchone()
    assert age is not None and age[0].total_seconds() < GRACE_SECONDS, (
        f"the predecessor must still be inside the grace or this half means nothing: {age}"
    )
    with pytest.raises(ApiError) as raced:
        await service.refresh(predecessor, client_address=None)
    assert raced.value.code == "auth.refresh_invalid"
    assert not any(row[1] for row in family_rows(su, minted.family_id)), (
        "a race is not theft, so the family survives"
    )

    # And the successor cannot rotate either.
    assert successor.refresh_token is not None
    with pytest.raises(ApiError) as too_late:
        await service.refresh(successor.refresh_token, client_address=None)
    assert too_late.value.code == "auth.refresh_invalid"


async def test_two_cookies_of_the_active_name_are_refused_rather_than_resolved(
    auth_client: httpx.AsyncClient, service: SessionService, su: psycopg.Connection
) -> None:
    """Cookie tossing: two values under one name must not be resolved by picking either.

    ``request.cookies`` is a dict, so a duplicated name silently keeps one and the parser decides
    which — which would let a caller choose the family and tenant it refreshes by setting a second
    cookie on a sibling host or a wider path. Refused for the same reason a duplicated ``Origin``
    is (cold review finding).
    """
    user, tenant = plant_member(su)
    mine = await service.start(user, tenant, auth_method="password")
    other_user, other_tenant = plant_member(su, "bo@example.com")
    theirs = await service.start(other_user, other_tenant, auth_method="password")
    assert mine.refresh_token is not None and theirs.refresh_token is not None

    async with auth_client as client:
        reply = await client.post(
            "/v1/auth/refresh",
            headers={
                "Origin": UI_ORIGIN,
                "X-OAF-Auth": "1",
                "Cookie": (
                    f"{SECURE_COOKIE}={theirs.refresh_token.get_secret_value()}; "
                    f"{SECURE_COOKIE}={mine.refresh_token.get_secret_value()}"
                ),
            },
        )

    assert reply.status_code == 401
    assert reply.json()["error"]["code"] == "auth.refresh_invalid"
    # And neither family was rotated: refusing must not be a side-effecting read.
    for family in (mine.family_id, theirs.family_id):
        assert len(family_rows(su, family)) == 1


async def test_the_opaque_null_origin_is_refused_even_if_it_was_recorded(
    engine: AsyncEngine, su: psycopg.Connection
) -> None:
    """``Origin: null`` identifies nobody, so it is refused on both sides (cold review finding).

    A sandboxed iframe, a ``file://`` document and some redirected cross-origin requests all
    serialise to ``null``. Admitting it because an operator once recorded the string would admit
    every one of them at once, so the string is rejected from the recorded list as well as from
    the header.
    """
    # "null" is in the RECORDED list the guard reads, which is the only way to reach the filter.
    service = SessionService(engine, Origins(ui_origins=["null", UI_ORIGIN]))
    app = create_auth_app(Settings(allowed_origins=[UI_ORIGIN]), sessions=service)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="https://api.example.com"
    ) as client:
        refused = await client.post(
            "/v1/auth/logout", headers={"Origin": "null", "X-OAF-Auth": "1"}
        )
        # The real origin beside it still works, so this is about `null` and not about the list.
        allowed = await client.post(
            "/v1/auth/logout", headers={"Origin": UI_ORIGIN, "X-OAF-Auth": "1"}
        )

    assert refused.status_code == 403
    assert refused.json()["error"]["code"] == "auth.origin_refused"
    assert allowed.status_code == 204


async def test_logout_revokes_both_presented_cookies_in_one_call(
    auth_client: httpx.AsyncClient, service: SessionService, su: psycopg.Connection
) -> None:
    """Both presented values are revoked by **one call**, under either cookie name.

    That is all this shows, and the docstring used to claim more: an implementation opening a
    transaction per value would pass this too, because it only inspects the final state after two
    successful revocations. Atomicity is the test below, which plants a failure on the second
    revocation — written after a round pointed out that this one could not tell the difference.
    """
    user, tenant = plant_member(su)
    secure_family = await service.start(user, tenant, auth_method="password")
    plain_family = await service.start(user, tenant, auth_method="password")
    assert secure_family.refresh_token is not None and plain_family.refresh_token is not None

    async with auth_client as client:
        reply = await client.post(
            "/v1/auth/logout",
            headers={
                "Origin": UI_ORIGIN,
                "X-OAF-Auth": "1",
                "Cookie": (
                    f"{SECURE_COOKIE}={secure_family.refresh_token.get_secret_value()}; "
                    f"{PLAIN_COOKIE}={plain_family.refresh_token.get_secret_value()}"
                ),
            },
        )

    assert reply.status_code == 204
    for family in (secure_family.family_id, plain_family.family_id):
        assert all(row[1] for row in family_rows(su, family)), "both families revoked"


async def test_a_failed_second_revocation_leaves_the_first_one_rolled_back(
    auth_client: httpx.AsyncClient, service: SessionService, su: psycopg.Connection
) -> None:
    """One failed revocation undoes the other — asserted **through the route**, deliberately.

    This is the assertion the endpoint test above was credited with and did not make: two
    successful revocations leave the same rows whether they shared a transaction or not, so only
    an injected failure separates them.

    It goes through ``/v1/auth/logout`` rather than calling the service, because the defect it
    guards was at that boundary: the route used to loop over the cookies and call the service once
    per value, which opened a transaction each. A service-level version of this test passes under
    that regression — the first call would commit before the second was ever made — so it would
    have protected nothing. Found by a review round after I wrote exactly that weaker test.

    **What it proves is that neither family ends up revoked, not literally one transaction.** A
    compensating write, or nested scopes, would look the same from here — which is why it ends by
    **using** both credentials rather than inspecting columns. Three column-comparison versions of
    this were each satisfied by some implementation that left the cookie unusable. The failure is
    planted in
    ``_revoke_family`` rather than in the database so that the first revocation has genuinely
    executed its ``UPDATE`` before the second is attempted.
    """
    user, tenant = plant_member(su)
    one = await service.start(user, tenant, auth_method="password")
    two = await service.start(user, tenant, auth_method="password")
    assert one.refresh_token is not None and two.refresh_token is not None

    revoke = service._revoke_family
    attempts: list[uuid.UUID] = []

    async def fail_on_the_second(conn: object, family_id: uuid.UUID) -> None:
        attempts.append(family_id)
        if len(attempts) == 2:
            raise RuntimeError("planted failure on the second revocation")
        await revoke(conn, family_id)  # type: ignore[arg-type]

    before = {family: family_rows(su, family) for family in (one.family_id, two.family_id)}
    service._revoke_family = fail_on_the_second  # type: ignore[assignment, method-assign]
    async with auth_client as client:
        with pytest.raises(RuntimeError, match="planted failure"):
            await client.post(
                "/v1/auth/logout",
                headers={
                    "Origin": UI_ORIGIN,
                    "X-OAF-Auth": "1",
                    "Cookie": (
                        f"{SECURE_COOKIE}={one.refresh_token.get_secret_value()}; "
                        f"{PLAIN_COOKIE}={two.refresh_token.get_secret_value()}"
                    ),
                },
            )

    assert len(attempts) == 2, f"both revocations were attempted in one call: {attempts}"
    # Three versions of this assertion were too weak, each caught by a round. ``not any(revoked)``
    # is satisfied by an empty result, so a deleting logout passed. A count plus ``revoked`` is
    # satisfied by deleting the row and inserting a fresh unrevoked one. And comparing the three
    # columns ``family_rows`` carries is satisfied by preserving those while wrecking
    # ``absolute_expires_at`` or ``last_tenant_id``. So the final assertion is the property itself:
    # **the presented credential still works.** The structural comparison stays as the cheap check
    # that says which column moved when it fails.
    for who, family in (("first", one.family_id), ("second", two.family_id)):
        assert family_rows(su, family) == before[family], (
            f"the {who} family's hash, revoked and superseded_at are unchanged"
        )
    service._revoke_family = revoke  # type: ignore[method-assign]
    for who, token in (("first", one.refresh_token), ("second", two.refresh_token)):
        rotated = await service.refresh(token, client_address=None)
        assert rotated.refresh_token is not None, f"the {who} credential still rotates"


async def test_the_reported_expiry_is_the_one_the_credential_carries(
    service: SessionService, su: psycopg.Connection, process_clock: ProcessClock
) -> None:
    """``expires_at`` in the response must be the row's expiry, not this process's arithmetic.

    ``oaf.mint_session`` stamps ``expires_at = now() + interval '15 minutes'`` from the database
    clock and returns nothing, and an earlier version reported ``self._now() + ACCESS_LIFETIME``
    instead. The two differ by whatever the clocks disagree by, so a client either refreshed early
    or presented a token the database already considered dead. ``now()`` is transaction-stable, so
    reading it in the same transaction gives the definer's own value rather than a second guess.

    The process clock is skewed a day ahead, so an implementation that went back to process
    arithmetic would report a value a day away from the row's and fail the first assertion.
    """
    process_clock.skew(timedelta(days=1))
    user, tenant = plant_member(su)
    minted = await service.start(user, tenant, auth_method="password")

    row = su.execute(
        "SELECT expires_at FROM oaf.credentials WHERE hash = %s",
        (bearer_hash(minted.access_token.get_secret_value()),),
    ).fetchone()
    assert row is not None, "the access token has no credentials row"
    assert minted.expires_at == row[0], "the API reports the credential's own expiry"


@pytest.mark.parametrize(
    "origin",
    [
        "https://[oops",  # urlsplit raises: ValueError: Invalid IPv6 URL
        "https://[1:2:3:4:5:6:7:8:9]",  # urlsplit raises on the address
        "https://:443",  # a non-empty netloc with a valid port and NO host
        "https://",  # no authority at all
        "https://ui.example.com:99999",  # .port raises: out of range
        "https://ui.example.com:abc",  # .port raises: not an integer
        "https://ui.example.com?x",  # a browser never sends a query in Origin
        "https://ui.example.com#f",
        "https://bob:pw@ui.example.com",
        "https://@ui.example.com",  # EMPTY userinfo: username == "", which is falsy
        "https://:@ui.example.com",  # empty user and empty password
        "https://ui.example.com/path",
        "ftp://ui.example.com",
    ],
)
async def test_a_malformed_origin_is_refused_even_when_it_is_the_recorded_one(
    engine: AsyncEngine, origin: str
) -> None:
    """A malformed value must be refused by ``_usable_origin``, not merely by failing to match.

    **The malformed value is recorded here, deliberately.** An earlier version of this test sent
    each one to an installation that had recorded only the real UI origin — so every case answered
    403 because it was *unrecorded*, and reverting the check to ``netloc`` left all of them green.
    It was asserting the comparison, not the validator. Recording the value removes that: if
    ``_usable_origin`` admitted it, it would survive the filter into ``recorded``, match the header
    exactly, and open the route.

    Two of these also used to answer **500** rather than 403: ``urlsplit`` raises on some
    authorities and ran on the header before anything was compared. ``.port`` raises separately,
    after ``urlsplit`` returns.
    """
    service = SessionService(engine, Origins(ui_origins=[origin, UI_ORIGIN]))
    app = create_auth_app(Settings(allowed_origins=[UI_ORIGIN]), sessions=service)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="https://api.example.com"
    ) as client:
        reply = await client.post("/v1/auth/logout", headers={"Origin": origin, "X-OAF-Auth": "1"})

    assert reply.status_code == 403, f"{origin!r} was recorded and must still be refused"
    assert reply.json()["error"]["code"] == "auth.origin_refused"


@pytest.mark.parametrize("api_origin", ["https://[oops", "https://[1:2:3:4:5:6:7:8:9]"])
async def test_a_malformed_recorded_api_origin_does_not_answer_500(
    engine: AsyncEngine, su: psycopg.Connection, api_origin: str
) -> None:
    """A malformed ``api_public_origin`` must not turn every guarded operation into a 500.

    ``cookie_attributes`` and ``_loopback`` both parse that value to decide the cookie's name and
    ``Secure`` flag, and ``urlsplit`` raises on some authorities. The value comes from M17 at
    request time rather than from settings, so there is no startup validation to fail at — it
    simply arrived in the middle of a request and raised. ``_safe_split`` parses it as nothing,
    which reads as "not plain HTTP" and yields a ``Secure`` cookie: of the two directions, the one
    that does not downgrade a cookie on a misconfigured install.

    The route is expected to *work*, not to refuse: the ``Origin`` sent here is the recorded UI
    origin, and a broken API origin is the operator's problem rather than this caller's.
    """
    origins = Origins(api_origin=api_origin, ui_origins=[UI_ORIGIN])
    service = SessionService(engine, origins)
    app = create_auth_app(Settings(allowed_origins=[UI_ORIGIN]), sessions=service)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="https://api.example.com"
    ) as client:
        reply = await client.post(
            "/v1/auth/logout", headers={"Origin": UI_ORIGIN, "X-OAF-Auth": "1"}
        )

    assert reply.status_code == 204, f"{api_origin!r} must not raise into the request: {reply.text}"


async def test_an_ipv6_literal_origin_is_still_admitted(
    engine: AsyncEngine, su: psycopg.Connection
) -> None:
    """The positive control for the refusals above: ``https://[::1]`` is a real origin.

    The first attempt at that hardening refused it, by reading a colon in the authority with no
    port as malformed. A guard that over-reaches is the same defect pointed the other way, so this
    case exists to fail if it comes back.
    """
    local = "https://[::1]"
    service = SessionService(engine, Origins(ui_origins=[local]))
    app = create_auth_app(Settings(allowed_origins=[local]), sessions=service)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="https://api.example.com"
    ) as client:
        admitted = await client.post(
            "/v1/auth/logout", headers={"Origin": local, "X-OAF-Auth": "1"}
        )

    assert admitted.status_code == 204, admitted.text


# --- the list M01 declares, enforced in front ----------------------------------------------------


async def test_every_cookie_guarded_operation_is_refused_in_front_of_oaf_auth() -> None:
    """Each of the nine † operations refuses a wrong ``Origin`` at the gateway (ADR 0009 point 4).

    M01 declares ``COOKIE_GUARDED_OPERATIONS`` and M12 reads it, so it is M01's to assert that
    every name on the list is actually guarded — including the three ``oaf-auth`` does not serve
    yet (``completeSecondFactor``, ``stepUp``, ``createRestoreSession``). They are refused because
    the gateway keys its check off the matched operation, which every one of them has in
    ``AUTH_OPERATIONS``, rather than off a route existing in ``oaf-auth``. Without this, a route
    added later with the declaration forgotten would reach its upstream unguarded and nothing
    would say so.

    This needs no database: the guard refuses before anything resolves a credential. It is the
    kernel suite's ``test_each_cookie_endpoint_refuses_wrong_origin`` in local form — that name
    needs harness work this task does not include, and the claim should not rest on reading
    ``gateway.py`` in the meantime.
    """
    from oaf_kernel.contracts.m01_identity import COOKIE_GUARDED_OPERATIONS

    from oaf_api.app import _deployment, create_app
    from oaf_api.m01_identity.routes_auth import router as auth_router
    from oaf_api.m12_outside_doors.forwarded_auth import AUTH_OPERATIONS
    from oaf_api.m17_setup.service import DeploymentOrigins

    by_id = {operation: (method, path) for method, path, operation in AUTH_OPERATIONS}
    # The contract's list must be exactly the nine written out at the top of this file. Without
    # this, every assertion below is quantified over whatever the production set happens to hold.
    assert COOKIE_GUARDED_OPERATIONS == COOKIE_GUARDED, (
        f"the contract's guarded set changed: "
        f"only in contract={sorted(COOKIE_GUARDED_OPERATIONS - COOKIE_GUARDED)}, "
        f"only here={sorted(COOKIE_GUARDED - COOKIE_GUARDED_OPERATIONS)}"
    )
    assert len(COOKIE_GUARDED) == 9, "nine, as the docstring says"
    assert COOKIE_GUARDED <= by_id.keys(), "every guarded name must have a route"
    settings = Settings(
        env="dev",
        allowed_origins=[UI_ORIGIN],
        database_url=SecretStr("postgresql://oaf_app@127.0.0.1:1/none"),
    )
    app = create_app(settings)
    # The gateway reads the admitted origins from M17, which reads them from the database
    # (oaf-api#18). This test is about the auth-origin check and has no database, so the origin
    # source here is the one that answers from this process's configuration -- the same answer an
    # install gives before setup records anything. Left as the database-backed reader, every
    # request below is refused for the wrong reason: a failed read admits nothing, so the
    # missing-header case would be reported as a refused origin.
    app.state.gateway.setup = DeploymentOrigins(_deployment(settings))
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="https://api.test") as client:
        for operation in sorted(COOKIE_GUARDED):
            method, path = by_id[operation]
            url = "/v1" + path.replace("{provider}", "google")
            wrong_origin = await client.request(
                method, url, headers={"Origin": "https://evil.example", "X-OAF-Auth": "1"}
            )
            no_header = await client.request(method, url, headers={"Origin": UI_ORIGIN})
            assert (operation, wrong_origin.status_code) == (operation, 403)
            assert (operation, wrong_origin.json()["error"]["code"]) == (
                operation,
                "auth.origin_refused",
            )
            assert (operation, no_header.status_code) == (operation, 403), (
                "an HTTP refusal, not a 200 carrying error-shaped JSON"
            )
            assert (operation, no_header.json()["error"]["code"]) == (
                operation,
                "auth.auth_header_required",
            )
    # The negative half, and it is not what it was. An earlier version probed
    # ``/v1/auth/sign-in-options`` with a wrong Origin and asserted ``!= 403`` — but that route
    # does not exist in this process, so it answered **404** and the assertion passed without
    # touching the question. There is no unmarked operation with a route here to probe: every path
    # ``oaf-auth`` serves is on the list. That is the honest statement, so it is the one asserted,
    # and it fails in the case the docstring names — a route added later with the declaration
    # forgotten would appear in ``served`` and not in the list.
    served = {getattr(route, "operation_id", None) for route in auth_router.routes}
    served.discard(None)
    assert served, "the router declares operations at all, so the subset check is not vacuous"
    # oaf-api#128 added the five operations M01 section 3 does not mark †: none of them reads the
    # cookie or mints a session. Written out, so a route added later lands in one of the two sets
    # by decision, not by default.
    unmarked = frozenset(
        {
            "getSignInOptions",
            "signUp",
            "confirmEmailVerification",
            # oaf-ui#28: the invitation code verifies an email as the link does; no session.
            "confirmInvitationCode",
            "requestPasswordReset",
            "confirmPasswordReset",
        }
    )
    assert served - COOKIE_GUARDED == unmarked, (
        f"an operation oaf-auth serves is neither cookie-guarded nor a known unmarked one: "
        f"{sorted(served - COOKIE_GUARDED - unmarked)}"
    )


# --- the cold round's findings -------------------------------------------------------------------


async def test_reuse_past_the_absolute_window_still_revokes_the_family(
    service: SessionService, su: psycopg.Connection, clock: DatabaseClock
) -> None:
    """The absolute-window twin of ``test_reuse_past_its_own_idle_window_still_revokes_the_family``.

    That test fixed the idle window and this one was the neighbour it left standing: the absolute
    check still ran before reuse was considered, so presenting a stolen predecessor **after** the
    login's 30-day deadline was refused and the family was never marked revoked. Waiting out the
    longer clock bought immunity from revocation, and because the family stayed live, so did
    anything it had already minted.

    The public code stays ``auth.refresh_invalid`` — the login really had expired — so this asserts
    the revocation, which is the half that was missing, and not a changed error contract.
    """
    user, tenant = plant_member(su)
    first = await service.start(user, tenant, auth_method="password")
    assert first.refresh_token is not None
    second = await service.refresh(first.refresh_token, client_address=None)
    assert second.refresh_token is not None

    clock.advance(timedelta(days=ABSOLUTE_DAYS, seconds=1))  # past the login's own deadline
    with pytest.raises(ApiError) as refused:
        await service.refresh(first.refresh_token, client_address=None)

    assert refused.value.code == "auth.refresh_invalid"
    assert all(row[1] for row in family_rows(su, first.family_id)), "the family is revoked"


async def test_refresh_is_refused_rather_than_minting_past_the_login_deadline(
    service: SessionService, su: psycopg.Connection, process_clock: ProcessClock
) -> None:
    """Nothing may mint past the absolute window, and a 15-minute access token is how it happened.

    ``oaf.mint_session`` fixes the lifetime at 15 minutes from the **database** clock and returns
    no expiry, so this process cannot ask for a shorter credential: a refresh ten minutes before
    the deadline produced a token valid five minutes after the login was over. Refusing inside the
    final ``ACCESS_LIFETIME`` is the only lever available until the definer takes the deadline.

    The deadline is pinned relative to ``now()``, with the process clock skewed a day behind,
    because the guard is a database-clock comparison on purpose — it exists to predict the row the
    definer will write, and the definer uses that clock. A process-clock version of this guard
    established nothing when the two disagreed.

    Both halves, because a guard that refuses too early is the same defect pointed the other way:
    a day before the deadline still rotates.
    """
    user, tenant = plant_member(su)
    minted = await service.start(user, tenant, auth_method="password")
    assert minted.refresh_token is not None

    # A day of the login left: well clear of a 15-minute token, so it rotates.
    set_absolute_deadline(su, user, "1 day", process_clock)
    rotated = await service.refresh(minted.refresh_token, client_address=None)
    assert rotated.refresh_token is not None, "a day out is not the edge"

    # Ten minutes left: the token this would mint outlives the login by five.
    set_absolute_deadline(su, user, "10 minutes", process_clock)
    with pytest.raises(ApiError) as refused:
        await service.refresh(rotated.refresh_token, client_address=None)
    assert refused.value.code == "auth.refresh_invalid"


async def test_two_cookie_header_fields_of_one_name_are_refused_like_two_in_one_field(
    auth_client: httpx.AsyncClient, service: SessionService, su: psycopg.Connection
) -> None:
    """The other spelling of cookie tossing, which the first fix left reachable.

    ``test_two_cookies_of_the_active_name_are_refused_rather_than_resolved`` covers two pairs in
    one ``Cookie`` field. HTTP also allows two ``Cookie`` **fields**, and the reader took
    ``headers.get("cookie")`` — the first of them — so the same ambiguity was resolved by header
    order instead of refused. ``_single`` was already using ``getlist`` for ``Origin`` a few lines
    above, which is what made this visible.
    """
    user, tenant = plant_member(su)
    mine = await service.start(user, tenant, auth_method="password")
    other_user, other_tenant = plant_member(su, "cleo@example.com")
    theirs = await service.start(other_user, other_tenant, auth_method="password")
    assert mine.refresh_token is not None and theirs.refresh_token is not None

    async with auth_client as client:
        reply = await client.post(
            "/v1/auth/refresh",
            headers=[
                ("Origin", UI_ORIGIN),
                ("X-OAF-Auth", "1"),
                ("Cookie", f"{SECURE_COOKIE}={theirs.refresh_token.get_secret_value()}"),
                ("Cookie", f"{SECURE_COOKIE}={mine.refresh_token.get_secret_value()}"),
            ],
        )

    assert reply.status_code == 401
    assert reply.json()["error"]["code"] == "auth.refresh_invalid"
    # And neither family rotated, so refusing is not a side-effecting read.
    for family in (mine.family_id, theirs.family_id):
        assert len(family_rows(su, family)) == 1


async def test_logout_everywhere_revokes_every_presented_user_not_the_first(
    service: SessionService, su: psycopg.Connection
) -> None:
    """Two cookies belonging to two users must both be honoured.

    The query selects ``DISTINCT user_id`` deliberately, and the caller read it with ``.first()``:
    only the lower uuid's sessions and families were revoked, and the endpoint still answered 204
    for both. Sorting made it deterministic rather than safe.

    Asserted on whichever user sorts second as well as first, so the test cannot pass by the
    accident of planting them in a convenient order.
    """
    first_user, first_tenant = plant_member(su, "dara@example.com")
    second_user, second_tenant = plant_member(su, "esme@example.com")
    mine = await service.start(first_user, first_tenant, auth_method="password")
    theirs = await service.start(second_user, second_tenant, auth_method="password")
    assert mine.refresh_token is not None and theirs.refresh_token is not None

    await service.logout_everywhere([mine.refresh_token, theirs.refresh_token])

    for who, minted in (("first", mine), ("second", theirs)):
        assert all(row[1] for row in family_rows(su, minted.family_id)), f"{who} family revoked"
        assert credential_revoked(su, minted.access_token), f"{who} access token revoked"


async def test_logout_everywhere_locks_families_in_ascending_lock_key_order(
    service: SessionService, su: psycopg.Connection
) -> None:
    """The family locks are taken in ascending **lock key** order, not ascending uuid order.

    Two earlier versions of this were wrong in the same place. The first grouped the locks by user,
    so with users ``U1 < U2`` whose families sorted the other way it took the same two locks in the
    opposite order from ``logout`` and the two could wait on each other. The second ordered by
    uuid, which looks like a global order and is not: ``hashtext`` is not injective, so for
    families ``A < B < C`` with ``hashtext(A) == hashtext(C)``, ``logout([A, B])`` takes that key
    then B's while ``logout([B, C])`` takes B's then that key — a cycle that uuid order cannot see.
    Postgres resolves either by aborting one transaction, so a logout answers an error having
    revoked nothing.

    The two family ids are fixed, and chosen so their **key order is the reverse of their uuid
    order**: ordering by uuid yields descending keys here, so an implementation that sorts uuids
    fails this. Random ids would agree half the time and the test would pass for that reason. The
    inversion is asserted first, so if ``hashtext`` ever changed this would say so rather than
    quietly stop discriminating.

    **What this does not prove:** that no deadlock occurs, and that a lock is taken at all. It
    asserts the order the keys are requested in, which is the property that makes a cycle
    impossible; a successful no-op in place of ``pg_advisory_xact_lock`` would also pass. Driving
    two transactions into a cycle needs two connections and a barrier, and is a follow-up.
    """
    # Chosen so that uuid order and hashtext order disagree. See the docstring.
    low_uuid = uuid.UUID("8667047d-1e87-4185-bb19-83e37a3c680d")
    high_uuid = uuid.UUID("c308c13d-6515-4a8d-87dd-beb844c9b1ce")
    keys = su.execute(
        "SELECT hashtext(%s), hashtext(%s)", (str(low_uuid), str(high_uuid))
    ).fetchone()
    assert keys is not None
    assert str(low_uuid) < str(high_uuid), "the fixture's uuid order"
    assert keys[0] > keys[1], "and its key order is the reverse — otherwise this proves nothing"

    one_user, one_tenant = plant_member(su, "fay@example.com")
    two_user, two_tenant = plant_member(su, "gil@example.com")
    one = await service.start(one_user, one_tenant, auth_method="password")
    two = await service.start(two_user, two_tenant, auth_method="password")
    assert one.refresh_token is not None and two.refresh_token is not None

    for family, minted in ((low_uuid, one), (high_uuid, two)):
        su.execute(
            "UPDATE m01_identity.refresh_tokens SET family_id = %s WHERE family_id = %s",
            (family, minted.family_id),
        )

    taken: list[list[int]] = []
    unlocked = service._lock_keys

    async def record(
        conn: object, lock: object, keys_query: object, params: dict[str, object]
    ) -> list[int]:
        got = await unlocked(conn, lock, keys_query, params)  # type: ignore[arg-type]
        taken.append(got)
        return got

    service._lock_keys = record  # type: ignore[assignment, method-assign]
    await service.logout_everywhere([one.refresh_token, two.refresh_token])

    assert len(taken) == 2, "one batch of user locks, then one of family locks"
    user_keys, family_keys = taken
    assert len(user_keys) == 2, f"a lock for each presented user, got {user_keys}"
    assert user_keys == sorted(user_keys), f"user keys ascend: {user_keys}"
    assert family_keys == sorted(family_keys), f"family keys ascend: {family_keys}"
    assert set(family_keys) == {keys[0], keys[1]}, "both families' keys were locked"
    for family in (low_uuid, high_uuid):
        assert all(row[1] for row in family_rows(su, family)), "and both are revoked"


# --- refresh families reach their access tokens (oaf-api#158) -----------------------------------
#
# The issue's four names, each with the trigger it names and a negative control of its own: one
# test asserting "revocation works" cannot tell an enforced set from a half-enforced one. Every
# one asserts the family's **access tokens** dead, read from ``oaf.credentials`` as the resolver
# reads them, because a test that checked only the refresh tokens passes against an
# implementation that leaves every access token live — which is what ``main`` did before this.
# The same four names also run from the kernel suite (tests/contract/test_m01_real.py ``BUILT``).


def family_sessions(su: psycopg.Connection, family: uuid.UUID) -> list[bool]:
    """``revoked`` of every ``session`` row the family issued, in minting order."""
    return [
        bool(row[0])
        for row in su.execute(
            "SELECT revoked FROM oaf.credentials WHERE refresh_family_id = %s ORDER BY created_at",
            (family,),
        ).fetchall()
    ]


def plant_familyless_session(su: psycopg.Connection, user: uuid.UUID, tenant: uuid.UUID) -> str:
    """A live ``session`` row of ``user`` with no family, as one minted before oaf-api#158 is.
    Returns its hash. A family revocation must leave it alone."""
    digest = bearer_hash(f"familyless-{uuid.uuid4()}")
    su.execute(
        "INSERT INTO oaf.credentials (hash, tenant_id, kind, subject_id, auth_time, auth_method, "
        "expires_at) VALUES (%s, %s, 'session', %s, now(), 'password', "
        "now() + interval '15 minutes')",
        (digest, tenant, user),
    )
    return digest


def hash_revoked(su: psycopg.Connection, digest: str) -> bool:
    row = su.execute("SELECT revoked FROM oaf.credentials WHERE hash = %s", (digest,)).fetchone()
    assert row is not None, "no credentials row"
    return bool(row[0])


async def test_refresh_rotates_and_reuse_outside_grace_revokes_family(
    service: SessionService, su: psycopg.Connection, clock: DatabaseClock
) -> None:
    """Trigger: the first reuse of a superseded token **outside** the grace.

    Negative controls: the rotation itself revokes nothing (both access tokens live, the family's
    rows live), and after the reuse another family of the same user and a session with no family
    are untouched and still work.
    """
    user, tenant = plant_member(su)
    stolen = await service.start(user, tenant, auth_method="password")
    other = await service.start(user, tenant, auth_method="password")
    bystander = plant_familyless_session(su, user, tenant)
    assert stolen.refresh_token is not None and other.refresh_token is not None
    rotated = await service.refresh(stolen.refresh_token, client_address=None)
    assert rotated.refresh_token is not None and rotated.family_id == stolen.family_id
    assert family_sessions(su, stolen.family_id) == [False, False], "rotation revokes nothing"
    assert not any(row[1] for row in family_rows(su, stolen.family_id))

    clock.advance(timedelta(seconds=GRACE_SECONDS + 1))
    age_supersession(su, user, f"{GRACE_SECONDS + 1} seconds")
    with pytest.raises(ApiError) as reused:
        await service.refresh(stolen.refresh_token, client_address=None)
    assert reused.value.code == "auth.refresh_reused"

    assert all(row[1] for row in family_rows(su, stolen.family_id)), "every refresh token"
    assert credential_revoked(su, stolen.access_token), "the login's access token"
    assert credential_revoked(su, rotated.access_token), "the rotation's access token"
    assert family_sessions(su, stolen.family_id) == [True, True]
    with pytest.raises(ApiError) as dead:
        await service.refresh(rotated.refresh_token, client_address=None)
    assert dead.value.code == "auth.refresh_invalid"

    assert not credential_revoked(su, other.access_token), "another family is not this one"
    assert not hash_revoked(su, bystander), "a session of no family is not this one"
    assert (
        await service.refresh(other.refresh_token, client_address=None)
    ).refresh_token is not None


async def test_refresh_reuse_also_revokes_access_tokens_the_family_issued(
    service: SessionService, su: psycopg.Connection, clock: DatabaseClock, engine: AsyncEngine
) -> None:
    """Trigger: a reuse outside the grace of a token **two rotations back**, after the family has
    issued access tokens by every path it has — the login, two rotations, a grace hit, and one in
    a second tenant minted into the family. Every one of them is revoked.

    Negative controls: the same user's other family, in both tenants, and another user's family
    are untouched.
    """
    from sqlalchemy import text

    user, tenant = plant_member(su)
    second_tenant = uuid.uuid4()
    su.execute(
        "INSERT INTO oaf.tenant_links (tenant_id, state) VALUES (%s, 'active')", (second_tenant,)
    )
    su.execute(
        "INSERT INTO oaf.memberships (user_id, tenant_id, role) VALUES (%s, %s, 'viewer')",
        (user, second_tenant),
    )
    stranger, stranger_tenant = plant_member(su, "bo@example.com")
    login = await service.start(user, tenant, auth_method="password")
    other = await service.start(user, second_tenant, auth_method="password")
    theirs = await service.start(stranger, stranger_tenant, auth_method="password")
    assert login.refresh_token is not None
    first = await service.refresh(login.refresh_token, client_address=None)
    grace = await service.refresh(
        login.refresh_token, client_address=None
    )  # inside the grace: access token, no cookie
    assert first.refresh_token is not None and grace.refresh_token is None
    second = await service.refresh(first.refresh_token, client_address=None)
    assert second.refresh_token is not None
    # An access token for the second tenant in the same family, minted by the real definer as
    # oaf_auth: the shape a tenant switch will produce (switchTenant itself is not built).
    async with engine.begin() as conn:
        await conn.execute(
            text(
                "SELECT oaf.mint_session(:u, :h, :t, f.family_id, f.auth_time, f.auth_method) "
                "FROM m01_identity.refresh_tokens f WHERE f.hash = :r"
            ),
            {
                "u": user,
                "h": bearer_hash("switched-into-the-family"),
                "t": second_tenant,
                "r": bearer_hash(second.refresh_token.get_secret_value()),
            },
        )
    issued = [login.access_token, first.access_token, grace.access_token, second.access_token]
    assert family_sessions(su, login.family_id) == [False] * 5

    clock.advance(timedelta(seconds=GRACE_SECONDS + 1))
    age_supersession(su, user, f"{GRACE_SECONDS + 1} seconds")
    with pytest.raises(ApiError) as reused:
        await service.refresh(
            first.refresh_token, client_address=None
        )  # superseded by ``second``, outside the grace
    assert reused.value.code == "auth.refresh_reused"

    for which, token in zip(("login", "first", "grace", "second"), issued, strict=True):
        assert credential_revoked(su, token), which
    assert hash_revoked(su, bearer_hash("switched-into-the-family")), "the other tenant's too"
    assert family_sessions(su, login.family_id) == [True] * 5

    assert not credential_revoked(su, other.access_token), "the user's other family"
    assert not any(row[1] for row in family_rows(su, other.family_id))
    assert not credential_revoked(su, theirs.access_token), "another user's family"


async def test_second_grace_hit_revokes_family(
    service: SessionService, su: psycopg.Connection
) -> None:
    """Trigger: a **second** presentation of the same superseded token inside the grace.

    Negative controls: the first hit revokes nothing and is served; a first hit on a *different*
    superseded token of the same family is still served after it, because the count is per token;
    and another family is untouched by the revocation.
    """
    user, tenant = plant_member(su)
    login = await service.start(user, tenant, auth_method="password")
    other = await service.start(user, tenant, auth_method="password")
    assert login.refresh_token is not None and other.refresh_token is not None
    successor = await service.refresh(login.refresh_token, client_address=None)
    assert successor.refresh_token is not None

    first_hit = await service.refresh(login.refresh_token, client_address=None)
    assert first_hit.refresh_token is None, "a grace hit, not a rotation"
    assert not credential_revoked(su, first_hit.access_token)
    assert not any(row[1] for row in family_rows(su, login.family_id)), "the first hit is a race"
    assert su.execute(
        "SELECT grace_hits FROM m01_identity.refresh_tokens WHERE hash = %s",
        (bearer_hash(login.refresh_token.get_secret_value()),),
    ).fetchone() == (1,)

    third = await service.refresh(successor.refresh_token, client_address=None)
    assert third.refresh_token is not None
    other_token_hit = await service.refresh(successor.refresh_token, client_address=None)
    assert other_token_hit.refresh_token is None, "per token: the successor's first hit is served"
    assert not any(row[1] for row in family_rows(su, login.family_id))

    with pytest.raises(ApiError) as reused:
        await service.refresh(login.refresh_token, client_address=None)
    assert reused.value.code == "auth.refresh_reused"

    assert all(row[1] for row in family_rows(su, login.family_id)), "every refresh token"
    for which, minted in (
        ("login", login),
        ("successor", successor),
        ("first hit", first_hit),
        ("third", third),
        ("other token's hit", other_token_hit),
    ):
        assert credential_revoked(su, minted.access_token), which
    with pytest.raises(ApiError) as dead:
        await service.refresh(third.refresh_token, client_address=None)
    assert dead.value.code == "auth.refresh_invalid"
    assert not credential_revoked(su, other.access_token), "another family"
    assert (
        await service.refresh(other.refresh_token, client_address=None)
    ).refresh_token is not None


async def test_logout_revokes_its_refresh_family_and_access_token(
    service: SessionService, su: psycopg.Connection
) -> None:
    """Trigger: ``logout`` through the route, with the cookie and the ``Authorization`` bearer.

    The cookie's family goes whole — its refresh tokens and every access token it issued, not only
    the presented one — and the presented bearer goes through A128. Negative controls: the same
    user's other family is untouched; and when the bearer and the cookie belong to different users
    (amendment 5), both halves go and the cookie owner's *other* family is still untouched.
    """
    user, tenant = plant_member(su)
    laptop = await service.start(user, tenant, auth_method="password")
    phone = await service.start(user, tenant, auth_method="password")
    assert laptop.refresh_token is not None and phone.refresh_token is not None
    rotated = await service.refresh(laptop.refresh_token, client_address=None)
    assert rotated.refresh_token is not None

    app = create_auth_app(Settings(allowed_origins=[UI_ORIGIN]), sessions=service)

    async def logout(cookie: SecretStr, bearer: SecretStr) -> httpx.Response:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="https://api.example.com"
        ) as client:
            return await client.post(
                "/v1/auth/logout",
                headers={
                    "Origin": UI_ORIGIN,
                    "X-OAF-Auth": "1",
                    "Authorization": f"Bearer {bearer.get_secret_value()}",
                },
                cookies={SECURE_COOKIE: cookie.get_secret_value()},
            )

    reply = await logout(rotated.refresh_token, rotated.access_token)
    assert reply.status_code == 204
    assert all(row[1] for row in family_rows(su, laptop.family_id)), "every refresh token"
    assert credential_revoked(su, rotated.access_token), "the presented access token"
    assert credential_revoked(su, laptop.access_token), "and the one not presented"
    assert not credential_revoked(su, phone.access_token), "the other family"
    assert not any(row[1] for row in family_rows(su, phone.family_id))
    assert (
        await service.refresh(phone.refresh_token, client_address=None)
    ).refresh_token is not None

    # Different users: bo's bearer with ana's cookie. Both go; ana's remaining family does not.
    stranger, stranger_tenant = plant_member(su, "bo@example.com")
    bo = await service.start(stranger, stranger_tenant, auth_method="password")
    ana = await service.start(user, tenant, auth_method="password")
    assert ana.refresh_token is not None and bo.refresh_token is not None
    reply = await logout(ana.refresh_token, bo.access_token)
    assert reply.status_code == 204
    assert credential_revoked(su, bo.access_token), "the presented bearer, another user's"
    assert not any(row[1] for row in family_rows(su, bo.family_id)), "but not bo's family"
    assert all(row[1] for row in family_rows(su, ana.family_id)), "the cookie's family"
    assert credential_revoked(su, ana.access_token)
    assert not credential_revoked(su, phone.access_token), "the cookie owner's other family"


@pytest.mark.parametrize(
    "authorization",
    [None, "", "Bearer", "Bearer   ", "Basic dXNlcjpwYXNz", "not-a-scheme-at-all"],
    ids=["missing", "empty", "bearer-no-value", "bearer-blank", "basic", "garbage"],
)
async def test_logout_with_a_missing_or_malformed_authorization_is_a_no_op_for_it(
    auth_client: httpx.AsyncClient,
    service: SessionService,
    su: psycopg.Connection,
    authorization: str | None,
) -> None:
    """A128's route half (M01 section 7, ``test_revoke_session_ignores_non_session_kind_and_
    refuses_malformed_hash``): a missing or malformed ``Authorization`` on ``logout`` is a no-op,
    never a refusal. The cookie's family still goes; nothing else does."""
    user, tenant = plant_member(su)
    mine = await service.start(user, tenant, auth_method="password")
    bystander = await service.start(user, tenant, auth_method="password")
    assert mine.refresh_token is not None
    headers = {"Origin": UI_ORIGIN, "X-OAF-Auth": "1"}
    if authorization is not None:
        headers["Authorization"] = authorization
    async with auth_client as client:
        reply = await client.post(
            "/v1/auth/logout",
            headers=headers,
            cookies={SECURE_COOKIE: mine.refresh_token.get_secret_value()},
        )
    assert reply.status_code == 204
    assert credential_revoked(su, mine.access_token), "the cookie's family still goes"
    assert not credential_revoked(su, bystander.access_token)


async def test_a_logout_and_a_family_revocation_racing_cannot_deadlock(
    service: SessionService, su: psycopg.Connection, install: Install, fresh_db: str
) -> None:
    """Lock order: the family's advisory lock first, then any row of ``oaf.credentials``.

    Every path that revokes a family takes its lock and only then touches rows. ``logout`` used to
    run A128 on the presented bearer -- a row lock on that ``session`` row -- *before* taking the
    family lock. So a logout presenting a family's cookie and one of its access tokens, racing a
    reuse (or second grace hit) that already held the family lock, locked the row the reuse's A127
    was about to update and then waited on the lock the reuse held: a cycle, which Postgres breaks
    by aborting one side with 40P01 -- a 500 on logout, or a reuse response lost.

    Deterministic, not timing-dependent: a second connection, as ``oaf_auth``, takes the family
    lock first and holds it; the logout is started and the test waits until it is observed blocked
    on that advisory lock; only then does the holder run the family revocation and commit. With the
    old order the logout already holds the bearer's row by then and the revocation deadlocks
    against it; with the family lock first it holds nothing, so the revocation completes and the
    logout follows. Both must succeed and everything must end revoked.
    """
    import asyncio

    user, tenant = plant_member(su)
    minted = await service.start(user, tenant, auth_method="password")
    assert minted.refresh_token is not None
    rotated = await service.refresh(minted.refresh_token, client_address=None)
    assert rotated.refresh_token is not None

    holder = psycopg.connect(install.url("oaf_auth", fresh_db))
    try:
        holder.execute("SELECT pg_advisory_xact_lock(2, hashtext(%s))", (str(minted.family_id),))
        logout = asyncio.create_task(
            service.logout([rotated.refresh_token], access_tokens=[rotated.access_token])
        )
        for _ in range(200):
            waiting = su.execute(
                "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted"
            ).fetchone()
            if waiting is not None and waiting[0] > 0:
                break
            assert not logout.done(), "the logout finished without waiting on the family lock"
            await asyncio.sleep(0.05)
        else:
            raise AssertionError("the logout never waited on the family lock")

        def revoke_family() -> None:
            holder.execute(
                "UPDATE m01_identity.refresh_tokens SET revoked = true WHERE family_id = %s",
                (minted.family_id,),
            )
            holder.execute("SELECT oaf.revoke_session_family(%s)", (minted.family_id,))
            holder.commit()

        await asyncio.to_thread(revoke_family)
        await asyncio.wait_for(logout, timeout=30)
    finally:
        holder.close()

    assert all(row[1] for row in family_rows(su, minted.family_id))
    assert family_sessions(su, minted.family_id) == [True, True]
    assert credential_revoked(su, rotated.access_token)
