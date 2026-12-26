# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M1's sessions: the access token, the refresh family, and the cookie that carries it
(ADR 0009 points 1-3 and 8-9; M01 section 3's ``/v1/auth/*`` rows).

Only ``oaf-auth`` runs this. It is the one role that may call ``oaf.mint_session`` (ADR 0014,
repository rule 7), and it holds no M3 code, no master key and no grant on any M3 function.

Two values, with deliberately different standing:

* the **access token** is an ``oaf.credentials`` row in M01 section 2's bearer value format, so
  expiry and revocation are enforced at the data layer on every transaction;
* the **refresh token** is never an ``oaf.credentials`` row, so it can never act on data. It is 256
  random bits, kept only as its sha256 in ``m01_identity.refresh_tokens``, which ``oaf_auth`` alone
  can read.

Every statement here runs as ``oaf_auth`` in a ``no_tenant_transaction``: none of these tables is
behind the tenant wall, and this process carries no credential of its own.
"""

import hashlib
import logging
import secrets
import uuid
from collections.abc import Collection, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from ipaddress import ip_address
from typing import Any, Literal, Protocol
from urllib.parse import SplitResult, urlsplit

from oaf_kernel.contracts.m17_setup import PublicOrigins
from oaf_kernel.db.scope import no_tenant_transaction, scope_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid, to_uuid
from pydantic import SecretStr
from sqlalchemy import Row, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine
from sqlalchemy.sql.elements import TextClause

from oaf_api.m01_identity.bearer import bearer_hash, new_value, parse_value

logger = logging.getLogger(__name__)

# ADR 0009 point 2's lifetimes, and point 2's grace for two tabs racing.
IDLE_LIFETIME = timedelta(days=7)
ABSOLUTE_LIFETIME = timedelta(days=30)
REUSE_GRACE = timedelta(seconds=10)

# ADR 0009 point 1. The authoritative value is the one ``oaf.mint_session`` writes, and this
# process cannot read it back: ``oaf_auth`` holds no SELECT on ``oaf.credentials``. So this mirrors
# the definer's own ``now() + interval '15 minutes'`` to answer ``expires_at`` to the caller.
#
# One consequence, known and not fixable here: the rule lives in two places and they have to be
# changed together, with nothing enforcing it. ``_would_outlive_absolute`` says which direction of
# drift is unsafe. Making the definer return the row's expiry removes the duplication and is
# oaf-api#16's, with the installation's ``access_token_minutes`` (M01 section 3, amended
# 2026-11-02).
#
# A second consequence used to be listed here and is now fixed: the reported ``expires_at`` was
# computed from this process's clock while the row carried the database's. ``_mint_access`` reads
# it from ``now()`` in the minting transaction, so the two agree.
#
# **Every session deadline is on the database clock** (M01 section 2, *Sessions, refresh families
# and the database clock*; oaf-api#170). ``issued_at``, ``idle_expires_at``,
# ``absolute_expires_at`` and ``auth_time`` are written from ``now()`` in SQL, ``superseded_at``
# from ``clock_timestamp()`` (see ``_WITHIN_GRACE``), and every comparison against them is a
# boolean selected in SQL. ``SessionService`` takes no clock, so a process clock has nowhere to
# come back in: the lifetimes above are sent to the database as durations, never as instants.
ACCESS_LIFETIME = timedelta(minutes=15)

# ADR 0009 point 2's cookie, and point 11's plain-HTTP fallback. The ``__Secure-`` prefix is only
# legal with ``Secure``, so dropping one drops the other and the name changes with it.
SECURE_COOKIE = "__Secure-oaf_refresh"
PLAIN_COOKIE = "oaf_refresh"
COOKIE_PATH = "/v1/auth"

# M01 section 5's statuses for the codes this module raises.
_STATUS = {
    "auth.refresh_invalid": 401,
    "auth.refresh_reused": 401,
    "auth.step_up_required": 401,
    # 403, as the first-admin gate's copy of it is (``m01_identity/common.py``): the caller is told
    # to go and set a second factor up, not asked to present one they do not have.
    "auth.two_factor_enrolment_required": 403,
    "auth.membership_not_found": 404,
    "auth.unauthenticated": 401,
    "tenant.suspended": 403,
    "tenant.deleted": 410,
}


def _err(code: str) -> ApiError:
    return ApiError(code, status=_STATUS.get(code, 400))


# What entering a workspace demands of the caller when the family carries no second factor
# (oaf-api#91). ``step_up`` for a user with a seed to spend a code from; ``enrolment`` for one with
# none, who would otherwise be asked for a code that cannot exist.
FactorDemand = Literal["none", "step_up", "enrolment"]
_FACTOR_REFUSAL: dict[FactorDemand, str] = {
    "step_up": "auth.step_up_required",
    "enrolment": "auth.two_factor_enrolment_required",
}


class SecondFactorDue(Exception):
    """``start`` minted nothing: the user is enrolled and this login presented no factor.

    The login checked before the user enrolled and got here after. The caller answers it with the
    same second step a login that began later gets."""


def _digest(value: SecretStr) -> str:
    """The stored form of a refresh token: sha256 of the value, lowercase hex. Never the value."""
    return hashlib.sha256(value.get_secret_value().encode()).hexdigest()


def _safe_split(value: str) -> SplitResult:
    """``urlsplit`` that cannot raise, for the **operator-supplied** public origin.

    ``urlsplit`` raises ``ValueError`` on some authorities — ``https://[oops`` is
    ``Invalid IPv6 URL`` — and ``api_public_origin`` is read from M17 at request time rather than
    validated at startup, so a malformed recorded value turned every guarded operation into a 500
    while deriving cookie attributes. A value that **raises** now parses as nothing, which reads as
    "not plain HTTP" and yields a ``Secure`` cookie.

    **That covers the raising values only, and an earlier version of this said "a malformed value",
    which was wrong.** ``http://%`` does not raise: it has scheme ``http`` and a host of ``"%"``,
    so ``cookie_attributes`` reads it as a plain-HTTP install and chooses the non-``Secure``
    cookie. That is deliberate rather than a gap — the scheme is the operator's own statement about
    transport, and a junk host does not turn an ``http`` install into an HTTPS one. What is missing
    is any check that the host is *syntactically* a host, which is oaf-api#174's: ``urlsplit``
    reports ``"%"``, ``"_"`` and ``"a b"`` as hostnames, and deciding which of those an origin may
    carry is a decision rather than another case to add here.
    """
    try:
        return urlsplit(value)
    except ValueError:
        return urlsplit("")


def _loopback(origin: str) -> bool:
    """Whether ``origin``'s host is a loopback address or name.

    Parsed with ``urlsplit`` rather than split on ``":"``: an IPv6 origin is
    ``http://[::1]:8000``, where splitting on the colon yields ``"["`` and every loopback test
    then fails, so the one host that is certainly local would be served the non-secure cookie.
    Found by a review round and reproduced before fixing.
    """
    host = (_safe_split(origin if "//" in origin else f"//{origin}").hostname or "").lower()
    if host in {"localhost", "127.0.0.1", "::1"} or host.endswith(".localhost"):
        return True
    try:
        return ip_address(host).is_loopback
    except ValueError:
        return False


@dataclass(frozen=True)
class RefreshCookie:
    """What the route sets. Never built at all for a grace hit, which issues no refresh token.

    The nullable value is ``MintedSession.refresh_token``; this class is not optional and
    ``_set_cookie`` simply returns before constructing one. An earlier docstring said *this* was
    ``None`` on a grace hit, which described the wrong object.
    """

    name: str
    value: SecretStr
    secure: bool
    same_site: str
    partitioned: bool
    max_age: int
    path: str = COOKIE_PATH

    def header_value(self) -> str:
        """The ``Set-Cookie`` value. ``HttpOnly`` always: no script ever reads this."""
        parts = [
            f"{self.name}={self.value.get_secret_value()}",
            f"Path={self.path}",
            f"Max-Age={self.max_age}",
            "HttpOnly",
            f"SameSite={self.same_site}",
        ]
        if self.secure:
            parts.append("Secure")
        if self.partitioned:
            parts.append("Partitioned")
        return "; ".join(parts)


class RecordedOrigins(Protocol):
    """The one M17 read this module makes (``M17.get_public_origins``, contracts C13)."""

    async def get_public_origins(self) -> PublicOrigins: ...


async def ui_link(origins: RecordedOrigins, template: str, token: str) -> str:
    """``<first recorded UI origin>/auth/...#token=<t>``: the token in the fragment only.

    One function for every emailed or copied link M1 builds, so the self-service reset and the one
    an admin hands out cannot disagree about where a user lands (M01 amendment 24). No recorded UI
    origin leaves the path relative, which is what the self-service path has always done.
    """
    uis = (await origins.get_public_origins()).ui_origins
    base = uis[0].rstrip("/") if uis else ""
    return base + template.format(token=token)


@dataclass(frozen=True)
class CookieAttributes:
    name: str
    secure: bool
    same_site: str
    partitioned: bool


def cookie_attributes(origins: PublicOrigins) -> CookieAttributes:
    """The cookie's name and flags for this installation's recorded origins.

    ADR 0009 point 3 and point 11. Two decisions, both read **only** from what M17 recorded:

    * ``Secure`` is dropped, and the name loses its ``__Secure-`` prefix, exactly when the recorded
      **API** origin is ``http://`` on a non-loopback host. The request's scheme and
      ``X-Forwarded-Proto`` are never consulted, so a forged header cannot downgrade an HTTPS
      install.
    * ``SameSite`` follows M17's own ``cross_site`` warning rather than a comparison made here.
      C13 put the recorded origins and their classification in M17, and ADR 0009 leaves the
      public-suffix source for a registrable-domain comparison unsettled; re-deriving it here would
      be a second, worse answer to a question another module already answers.
    """
    api_origin = (origins.api_public_origin or "").strip()
    # Read the scheme rather than matching `startswith("http://")`: a URI scheme is
    # case-insensitive, so `HTTP://10.0.0.5:8000` is a plain-HTTP install, and the prefix match
    # called it HTTPS and gave it a `Secure` cookie the browser silently drops — a sign-in that
    # never persists and nothing to see from the outside. `urlsplit` lowercases the scheme itself,
    # so there is no `.lower()` here doing work; an earlier version had one and the comment
    # credited it.
    plain_http = _safe_split(api_origin).scheme == "http" and not _loopback(api_origin)
    cross_site = "cross_site" in origins.warnings
    name = PLAIN_COOKIE if plain_http else SECURE_COOKIE
    secure = not plain_http
    # A cross-site cookie must be None to be sent at all, and Partitioned keys it to the UI's site
    # (CHIPS). SameSite=None without Secure is refused by browsers, so a plain-HTTP cross-site
    # install gets Strict: the cookie is useless cross-site either way, and Strict is the safer of
    # two broken states. Platform health already carries the standing "not on HTTPS" warning.
    if cross_site and secure:
        return CookieAttributes(name, secure, "None", True)
    return CookieAttributes(name, secure, "Strict", False)


@dataclass(frozen=True)
class MintedSession:
    access_token: SecretStr
    expires_at: datetime
    refresh_token: SecretStr | None  # None from a grace hit: no new refresh token is issued
    family_id: uuid.UUID


class SessionService:
    """Mint, refresh, switch and revoke sessions, as ``oaf_auth``."""

    def __init__(self, engine: AsyncEngine, setup: RecordedOrigins) -> None:
        # No clock parameter, deliberately (M01 section 2; oaf-api#170): every session deadline is
        # written and compared on the database clock, and a parameter would be the way back for a
        # process clock. Tests move time by moving rows relative to ``now()``.
        self._engine = engine
        self._setup = setup

    async def origins(self) -> PublicOrigins:
        return await self._setup.get_public_origins()

    # --- minting -------------------------------------------------------------------------------

    _MINT_SESSION = text(
        "SELECT oaf.mint_session(:user, :hash, :tenant, :family, :auth_time, :auth_method)"
    )

    async def _mint_access(
        self, conn: AsyncConnection, row: Row[Any], tenant_id: uuid.UUID
    ) -> tuple[SecretStr, datetime]:
        """One ``session`` row through ``oaf.mint_session``, which checks the membership itself.

        The value is built here and only its sha256 crosses into the definer (M01 section 2: the
        table says ``oaf-auth`` builds a ``session`` value and passes the hash).

        ``row`` is a ``refresh_tokens`` row this transaction holds — the one it just inserted at
        login, or the lock-held one a refresh, rotation or grace hit presented — and the family,
        ``auth_time`` and ``auth_method`` passed are that row's, never this process's (oaf-api#158).
        The definer records the family on the credential, so revoking the family through
        ``oaf.revoke_session_family`` reaches this access token too; and it refuses a family that
        is not the user's.
        """
        value = new_value("session", from_uuid(tenant_id, "ten"))
        await conn.execute(
            self._MINT_SESSION,
            {
                "user": row.user_id,
                "hash": bearer_hash(value.get_secret_value()),
                "tenant": tenant_id,
                "family": row.family_id,
                "auth_time": row.auth_time,
                "auth_method": row.auth_method,
            },
        )
        # The expiry is read from the **database** clock, in this transaction, because that is what
        # the definer stamped on the row: it writes ``now() + interval '15 minutes'``. An earlier
        # version returned ``self._now() + ACCESS_LIFETIME``, so the ``expires_at`` the API reported
        # differed from the credential's real expiry by whatever the two clocks disagreed by —
        # clients then refreshed early, or presented a token the database already considered dead.
        # ``now()`` is transaction-stable, so this is the definer's own value and not a second
        # guess at it; the definer returning the expiry would be better still, and is oaf-api#16's.
        expires_at = (
            await conn.execute(self._SESSION_EXPIRY, {"seconds": ACCESS_LIFETIME.total_seconds()})
        ).scalar_one()
        return value, expires_at

    _SESSION_EXPIRY = text("SELECT now() + make_interval(secs => :seconds)")
    # ``clock_timestamp()``, **not** ``now()``. ``now()`` is ``transaction_timestamp()``, fixed at
    # transaction start — before the mint, and before this transaction waited on the family lock. A
    # burst of presentations could therefore queue inside the grace and each still compare against
    # its own start time, minting after ten real seconds had passed; and a slow rotation could
    # stamp a supersession that was already stale when it committed. An interval between two
    # requests has to be measured with a clock that moves during the transaction.
    #
    # The other database-clock statements here — the deadline guard below, the reported expiry,
    # and the idle and absolute deadlines written and compared since oaf-api#170 — keep ``now()``
    # deliberately, and the difference is the point: they must agree with the value
    # ``oaf.mint_session`` stamps on its row, and the definer uses ``now()``. Same clock source,
    # two different questions — "what will the definer write" wants transaction time, "how long
    # has it actually been" wants wall time.
    _WITHIN_GRACE = text(
        "SELECT clock_timestamp() - CAST(:superseded AS timestamptz) "
        "<= make_interval(secs => :grace)"
    )
    _OUTLIVES_ABSOLUTE = text(
        "SELECT now() + make_interval(secs => :seconds) > CAST(:absolute AS timestamptz)"
    )

    async def _within_grace(self, conn: AsyncConnection, row: Row[Any]) -> bool:
        """Whether this superseded token is still inside the reuse grace (ADR 0009 point 2).

        **Both halves on the database wall clock.** ``_rotate`` writes
        ``superseded_at = clock_timestamp()`` and this compares against ``clock_timestamp()``,
        because the two requests are a rotation and a race and there is no guarantee they reach the
        same ``oaf-auth`` instance. An earlier version wrote
        and compared using ``self._now()``: with the rotating instance's clock ahead of the
        receiving one — or one process's clock stepped backwards by NTP — a stolen predecessor
        stayed grace-eligible for longer than ten real seconds, minting a fresh access token on
        every presentation instead of tripping the revocation.

        **Both ends are ``clock_timestamp()``, not ``now()``.** The first version of this fix used
        ``now()``, which is transaction time and so does not advance while a transaction waits on
        the family lock — a burst of presentations each compared against its own start time and
        could still mint after ten real seconds, which is most of what the fix was for. The window
        is as wide as the wall clock says, within the sub-millisecond spread of the two statements
        that read it; it is not a promise of exactly ten seconds to the microsecond, and an earlier
        version of this sentence claimed that.

        **The idle and absolute windows are on the database clock too** (oaf-api#170). They had the
        same fault — written from the clock of whichever instance served the login or rotation and
        compared against the clock of whichever instance served the next request, so a login on an
        instance running ahead outlived its 30 days by the skew. They are now written from
        ``now()`` and compared as ``now() >= ...`` in ``_ROW``.

        **This pair is ``clock_timestamp()`` where M01 section 2 writes ``now()``**, and that is
        kept on purpose. The contract's point is "the database clock, never a process clock", which
        both satisfy; transaction time additionally stops while a transaction waits on the family
        lock, so a presentation queued behind it would compare against its own start time and be
        served after ten real seconds —
        ``test_a_refresh_queued_on_the_family_lock_cannot_mint_past_the_grace`` fails on ``now()``.
        """
        return bool(
            (
                await conn.execute(
                    self._WITHIN_GRACE,
                    {
                        "superseded": row.superseded_at,
                        "grace": REUSE_GRACE.total_seconds(),
                    },
                )
            ).scalar()
        )

    async def _would_outlive_absolute(self, conn: AsyncConnection, row: Row[Any]) -> bool:
        """Whether the access token this refresh would mint outlives the login's deadline.

        ``oaf.mint_session`` hardcodes the 15-minute lifetime server-side and returns no expiry, so
        ``oaf_auth`` cannot ask for a shorter credential and cannot read back the one it got.
        Refusing the refresh is the only lever this process has, which is why the window closes
        ``ACCESS_LIFETIME`` early rather than the last token being clipped.

        **Evaluated on the database clock, and that is the whole point.** The definer stamps
        ``expires_at = now() + interval '15 minutes'`` from the *database* clock, so the only
        comparison that answers "will the row it writes outlive the deadline" is one made on that
        same clock. An earlier version used this process's clock: two minutes behind, it saw
        sixteen minutes remaining, admitted the refresh, and the definer wrote a credential
        expiring a minute past the deadline.

        The idle and absolute comparisons are on the same clock, selected as booleans in ``_ROW``
        (oaf-api#170); they used to be process-clock and are not any more.

        **And it is exact, not approximate.** An earlier version of this note claimed a
        sub-second unsafe gap between this comparison and the definer's ``INSERT``. There is none:
        ``now()`` is ``transaction_timestamp()``, so it is stable for the whole transaction, and
        both statements run on this connection inside it. Measured on Postgres 16 — two ``now()``
        calls 1.2 seconds apart in one transaction returned the identical timestamp while
        ``clock_timestamp()`` moved. So if this comparison is false, the row the definer writes
        expires at or before the deadline, with nothing left over.

        What a cap inside ``oaf.mint_session`` would still add is two things, and oaf-api#16's:
        defence for the definer's *other* callers, which cannot be made to run this check first;
        and defence for this path against drift between the two copies of the fifteen minutes —
        ``ACCESS_LIFETIME`` here and the literal in the definer — which nothing enforces.

        **Drift is only unsafe in one direction**, and an earlier version of this note said
        "holds only while those agree", which is wrong. If ``ACCESS_LIFETIME`` grew beyond the
        definer's literal the conclusion would still hold; it would merely refuse some refreshes
        earlier than it needs to. The conclusion fails when ``ACCESS_LIFETIME`` becomes **shorter**
        than the definer's, because then the row outlives what this check reserved for it.
        """
        return bool(
            (
                await conn.execute(
                    self._OUTLIVES_ABSOLUTE,
                    {
                        "seconds": ACCESS_LIFETIME.total_seconds(),
                        "absolute": row.absolute_expires_at,
                    },
                )
            ).scalar()
        )

    def _new_refresh(self) -> tuple[SecretStr, str]:
        value = SecretStr(secrets.token_hex(32))  # 256 bits; carries no tenant part (ADR 0009 a5)
        return value, hashlib.sha256(value.get_secret_value().encode()).hexdigest()

    async def start(
        self,
        user_id: uuid.UUID,
        tenant_id: uuid.UUID,
        *,
        auth_method: str,
        second_factor_method: str | None = None,
    ) -> MintedSession:
        """A new login: one access token and the first refresh token of a new family.

        ``auth_time`` and ``auth_method`` are recorded on the family here and are never rewritten
        by a refresh (ADR 0009 point 2).

        **The refresh row is inserted first** and the access token minted from what it
        ``RETURNING``s (M01 section 2, oaf-api#158): the family exists before the first access
        token does, so that token is a member of it from the start and every later revocation of
        the family reaches it. The family id is generated by the database.

        **Every timestamp on the row is the database's** (M01 section 2; oaf-api#170):
        ``issued_at`` by its column default, ``auth_time`` as ``now()``, and the idle and absolute
        deadlines as ``now()`` plus the lifetime. ``now()`` is transaction time, so all four come
        from one reading: ``auth_time = issued_at`` and each deadline minus ``issued_at`` is its
        lifetime exactly. The lifetimes go to the database as seconds, not as instants, and as
        seconds rather than days so a deadline does not move with the session's ``TimeZone``
        across a daylight-saving change.

        ``second_factor_method`` is set by ``completeSecondFactor`` (oaf-api#228): the login itself
        presented the factor, so the family starts with ``second_factor_at = now()`` -- the same
        transaction time as ``auth_time`` -- and that method. Every other login starts with none,
        and is refused with ``SecondFactorDue`` when the user is enrolled. That is read here, under
        the user's lock, and not only by the login: ``confirmTwoFactorEnrollment`` holds the same
        lock while it enrols and ends the sign-ins the gate was holding, so a login that
        checked just before it cannot mint another one just after it.
        """
        async with no_tenant_transaction(self._engine) as conn:
            # Before anything is minted: a logout-everywhere holding this lock must not have a new
            # family appear behind the list it already enumerated.
            await conn.execute(self._LOCK_USER, {"user": str(user_id)})
            if second_factor_method is None and (
                (await conn.execute(self._IS_ENROLLED, {"user": user_id})).scalar()
            ):
                raise SecondFactorDue
            refresh, digest = self._new_refresh()
            row = (
                await conn.execute(
                    self._INSERT_LOGIN,
                    {
                        "hash": digest,
                        "user": user_id,
                        "tenant": tenant_id,
                        "idle": IDLE_LIFETIME.total_seconds(),
                        "absolute": ABSOLUTE_LIFETIME.total_seconds(),
                        "method": auth_method,
                        "factor": second_factor_method,
                    },
                )
            ).one()
            access, expires_at = await self._mint_access(conn, row, tenant_id)
        return MintedSession(access, expires_at, refresh, row.family_id)

    _IS_ENROLLED = text(
        "SELECT EXISTS (SELECT 1 FROM m01_identity.two_factor "
        "WHERE user_id = :user AND enrolled_at IS NOT NULL)"
    )
    _INSERT_LOGIN = text(
        "INSERT INTO m01_identity.refresh_tokens "
        "(hash, user_id, family_id, last_tenant_id, idle_expires_at, absolute_expires_at, "
        " auth_time, auth_method, second_factor_at, second_factor_method) "
        "VALUES (:hash, :user, gen_random_uuid(), :tenant, now() + make_interval(secs => :idle), "
        " now() + make_interval(secs => :absolute), now(), :method, "
        " CASE WHEN CAST(:factor AS text) IS NOT NULL THEN now() END, CAST(:factor AS text)) "
        "RETURNING user_id, family_id, auth_time, auth_method"
    )

    # --- refresh -------------------------------------------------------------------------------

    # The two expiry comparisons are made here, in SQL, and come back as booleans: nothing in this
    # process compares a session deadline against any clock (oaf-api#170). ``now()`` rather than
    # ``clock_timestamp()`` because it is the clock ``oaf.mint_session`` stamps the access token
    # with in this same transaction, and ``_would_outlive_absolute`` already reasons on it.
    _ROW = text(
        "SELECT id, user_id, family_id, last_tenant_id, idle_expires_at, absolute_expires_at, "
        "revoked, superseded_at, auth_time, auth_method, grace_hits, "
        "second_factor_at IS NOT NULL AS has_second_factor, "
        "now() >= idle_expires_at AS idle_expired, "
        "now() >= absolute_expires_at AS absolute_expired "
        "FROM m01_identity.refresh_tokens WHERE hash = :hash FOR UPDATE"
    )
    # The same row without the lock, for a check made before the family lock is taken (``switch``
    # reads it again under the lock before deciding anything).
    _ROW_UNLOCKED = text(
        "SELECT family_id, user_id, revoked, superseded_at, "
        "now() >= idle_expires_at AS idle_expired, "
        "now() >= absolute_expires_at AS absolute_expired "
        "FROM m01_identity.refresh_tokens WHERE hash = :hash"
    )
    _FAMILY_OF = text("SELECT family_id FROM m01_identity.refresh_tokens WHERE hash = :hash")
    # Serialises every refresh of one family against every other, for the length of the
    # transaction. hashtext is stable within a cluster, which is all this needs: a collision
    # between two families costs one serialised pair of refreshes, never a wrong answer.
    # The two-argument form, so families and users occupy **different** lock spaces: both keys
    # were hashtext() into the one-argument space, where a 32-bit collision between a user and a
    # family would serialise two unrelated requests and undercut the ordering below.
    _LOCK_FAMILY = text("SELECT pg_advisory_xact_lock(2, hashtext(:family))")
    # Serialises a login against a logout-everywhere for the same user. ``refresh`` deliberately
    # does NOT take this — it holds only its family's lock — so the order is always user-then-family
    # and there is no cycle to deadlock on.
    _LOCK_USER = text("SELECT pg_advisory_xact_lock(1, hashtext(:user))")
    _LOCK_KEY_USER = text("SELECT pg_advisory_xact_lock(1, :key)")
    _LOCK_KEY_FAMILY = text("SELECT pg_advisory_xact_lock(2, :key)")
    # **Every path that takes more than one lock orders by the lock KEY, not by the uuid.**
    # ``hashtext`` is not injective, so uuid order does not determine key order: with families
    # A < B < C where ``hashtext(A)`` and ``hashtext(C)`` collide on H, ``logout([A, B])`` takes H
    # then B's key, while ``logout([B, C])`` takes B's key then H — opposite order on the same two
    # locks, which is a cycle, and Postgres resolves it by aborting one transaction. Ordering the
    # uuids made that look impossible. ``DISTINCT`` on the key also collapses a collision to the
    # one lock it really is, so the same key is never waited on twice.
    #
    # Measured on Postgres 16: ``hashtext(str(uuid))`` equals ``hashtext(uuid::text)``, so the key
    # ``refresh`` computes from Python is the key these queries compute in SQL; and namespaces 1
    # and 2 both grant the same integer key, so users and families are separate lock spaces.
    _FAMILY_KEYS_OF_HASHES = text(
        "SELECT DISTINCT hashtext(family_id::text) AS lock_key "
        "FROM m01_identity.refresh_tokens WHERE hash = ANY(:hashes) ORDER BY lock_key"
    )
    _FAMILY_KEYS_OF_USERS = text(
        "SELECT DISTINCT hashtext(family_id::text) AS lock_key "
        "FROM m01_identity.refresh_tokens WHERE user_id = ANY(:users) ORDER BY lock_key"
    )
    _USER_KEYS_OF_HASHES = text(
        "SELECT DISTINCT hashtext(user_id::text) AS lock_key "
        "FROM m01_identity.refresh_tokens WHERE hash = ANY(:hashes) ORDER BY lock_key"
    )

    async def refresh(self, presented: SecretStr, *, client_address: str | None) -> MintedSession:
        """Rotate the presented refresh token and mint an access token for its family's tenant.

        ADR 0009 point 2, and the 2026-10-31 amendment point 3: **the cookie alone authenticates
        this.** Any ``Authorization`` header sent with it is neither read nor checked — which is why
        this method takes no access token at all, rather than taking one and ignoring it.

        ``client_address`` is recorded on a grace hit and decides nothing. ``None`` is a client
        whose address is not known, and is logged as that.

        The first reuse of a superseded token inside the grace returns an access token and **no**
        cookie; a second presentation of that token inside the grace, or any reuse outside it,
        revokes the family — its refresh tokens and, through ``oaf.revoke_session_family``, every
        access token it issued — and raises ``auth.refresh_reused``. **Both of those
        yield to the login's absolute deadline**, which is easy to miss and an earlier version of
        this paragraph stated them unconditionally: an in-grace request whose access token would
        outlive the deadline is refused with ``auth.refresh_invalid`` and the family is left alone,
        and reuse presented after the deadline revokes the family but refuses with
        ``auth.refresh_invalid`` rather than ``auth.refresh_reused``, because the login really had
        expired.

        Three things about the shape of this. The first and third are defects that were measured —
        a test fails against the old form. **The second is reasoned, not measured**, and is marked
        again where the lock is taken: no test in this change fails when the lock is removed.

        * **Reuse is classified before expiry.** Checking the idle and absolute windows first means
          a superseded token that is also past its own idle window answers ``auth.refresh_invalid``
          and the family is **not** revoked — so waiting out a stolen token's idle window is a way
          to avoid tripping reuse detection, and a grace hit on a token rotated just inside its
          window is refused instead of served. Reuse is evidence of theft whatever the clock says.
        * **The whole decision is serialised on the family** by an advisory lock, so a rotation and
          a revocation of one family cannot interleave. Without it, a concurrent refresh could
          insert a successor that the revoking ``UPDATE`` never sees, leaving one live refresh token
          in a family that was just reported stolen.
        * **The revocation commits, and the refusal is raised after the transaction closes.**
          Raising inside it rolls the revocation back, so the entire security response to a
          suspected theft would be undone by the exception that reports it.
        """
        digest = _digest(presented)
        async with no_tenant_transaction(self._engine) as conn:
            family = (await conn.execute(self._FAMILY_OF, {"hash": digest})).first()
            if family is None:
                raise _err("auth.refresh_invalid")
            # Everything below happens under this lock, including the revocation, and the lock is
            # held until the transaction ends. Taken on the family rather than the row because the
            # rows that matter include one a concurrent rotation has not inserted yet.
            await conn.execute(self._LOCK_FAMILY, {"family": str(family.family_id)})
            row = (await conn.execute(self._ROW, {"hash": digest})).first()
            if row is None or row.revoked:
                raise _err("auth.refresh_invalid")
            refusal = "auth.refresh_reused"
            if row.superseded_at is not None:
                # The predecessor's own *idle* window is deliberately ignored here — it went stale
                # the moment its successor was issued, and reuse is evidence of theft whatever the
                # clock says. The **absolute** window is not the predecessor's, it is the login's,
                # carried forward unchanged by every rotation, and nothing may mint past it.
                #
                # Which is why the absolute window no longer short-circuits. An earlier version
                # raised here, so presenting a stolen predecessor *after* the login's deadline was
                # refused and the family was left live — waiting out the clock bought immunity from
                # the revocation, and the access tokens that reuse should have killed stayed valid.
                if row.absolute_expired:
                    # Still a reuse: revoke, then refuse. The public code stays the one an expired
                    # login already returned; what changed is that the evidence now persists.
                    refusal = "auth.refresh_invalid"
                    await self._revoke_family(conn, row.family_id)
                elif not await self._within_grace(conn, row):
                    await self._revoke_family(conn, row.family_id)
                elif row.grace_hits >= 1:
                    # ADR 0009 point 2: a second presentation of the same superseded token inside
                    # the grace revokes the family (M01 *Amendments (2026-11-03, run-ahead)* item
                    # 8). Read from the row this transaction holds ``FOR UPDATE`` under the family
                    # lock, so two concurrent presentations are serialised and only one of them
                    # can see zero.
                    await self._revoke_family(conn, row.family_id)
                else:
                    # The first presentation inside the grace. Counted before anything else, so a
                    # presentation the deadline guard below refuses still counts: the counter is
                    # "presented while superseded and inside the grace", not "served".
                    await self._count_token_grace_hit(conn, row)
                    if await self._would_outlive_absolute(conn, row):
                        # Inside the grace, but minting would cross the deadline. Refuse and do NOT
                        # revoke: two tabs racing is not theft, and nothing is issued either way.
                        refusal = "auth.refresh_invalid"
                    else:
                        return await self._grace_hit(conn, row, client_address)
                # Falls out of the block, which commits any revocation and count above. The refusal
                # is raised below, outside the transaction, so it cannot roll either back.
            elif row.idle_expired or row.absolute_expired:
                raise _err("auth.refresh_invalid")
            elif await self._would_outlive_absolute(conn, row):
                # The login's deadline is inside the next access token's life. See
                # ``_would_outlive_absolute``: refusing is the only way to honour "nothing may mint
                # past it" while the definer fixes the lifetime at 15 minutes.
                raise _err("auth.refresh_invalid")
            elif row.last_tenant_id is None:
                # A family with no tenant cannot mint; treat it as dead rather than guessing one.
                raise _err("auth.refresh_invalid")
            else:
                return await self._rotate(conn, row)
        # The transaction has committed, so any revocation above is durable. Now refuse. Reaching
        # here is unconditional: the superseded branch is the only path out of the block that
        # neither raises nor returns. An ``assert`` guarding that was dead — it could not fail, and
        # it would have stayed true if the revocation had become a no-op, the opposite of a check.
        raise _err(refusal)

    # The successor is copied from its predecessor **in the database**, by ``INSERT ... SELECT``
    # (M01 section 2; oaf-api#170): the family's ``absolute_expires_at``, ``auth_time`` and
    # ``auth_method`` never pass through this process, so no process value can stand in for them,
    # and the new idle window is ``now()`` plus seven days. ``issued_at`` is the column default.
    # ``second_factor_at`` and ``second_factor_method`` are copied forward unchanged the same way
    # (M01 section 1; oaf-api#228): a refresh neither loses a recorded factor, which would sign an
    # operator out of the step-up window on every rotation, nor advances it.
    _INSERT_SUCCESSOR = text(
        "INSERT INTO m01_identity.refresh_tokens "
        "(hash, user_id, family_id, last_tenant_id, idle_expires_at, absolute_expires_at, "
        " auth_time, auth_method, second_factor_at, second_factor_method) "
        "SELECT :hash, user_id, family_id, last_tenant_id, now() + make_interval(secs => :idle), "
        " absolute_expires_at, auth_time, auth_method, second_factor_at, second_factor_method "
        "FROM m01_identity.refresh_tokens WHERE id = :id"
    )

    async def _rotate(self, conn: AsyncConnection, row: Row[Any]) -> MintedSession:
        """The ordinary path: supersede this token, issue its successor, mint an access token.

        The successor carries the family's **original** ``absolute_expires_at``, ``auth_time`` and
        ``auth_method`` forward: a rotation moves the idle window only, so a 30-day-old login does
        not become fresh by refreshing (ADR 0009 point 2).
        """
        access, expires_at = await self._mint_access(conn, row, row.last_tenant_id)
        successor, digest = self._new_refresh()
        inserted = await conn.execute(
            self._INSERT_SUCCESSOR,
            {"hash": digest, "id": row.id, "idle": IDLE_LIFETIME.total_seconds()},
        )
        if inserted.rowcount != 1:
            # The predecessor is held FOR UPDATE by this transaction, so this cannot happen; if it
            # ever does, no successor exists and handing out its value would be a dead cookie.
            # Raising rolls back the access token minted above with it.
            raise RuntimeError("refresh rotation inserted no successor")
        await conn.execute(
            # ``clock_timestamp()``, not this process's clock and not ``now()``. The grace is an
            # interval between two requests that may be served by different ``oaf-auth`` instances,
            # so a timestamp from one process's clock compared against another's is a window of
            # unknown length — and ``now()`` is transaction time, which does not advance while a
            # transaction waits for a lock. See ``_within_grace`` for both.
            text(
                "UPDATE m01_identity.refresh_tokens SET superseded_at = clock_timestamp() "
                "WHERE id = :id"
            ),
            {"id": row.id},
        )
        return MintedSession(access, expires_at, successor, row.family_id)

    async def _grace_hit(
        self, conn: AsyncConnection, row: Row[Any], client_address: str | None
    ) -> MintedSession:
        """A superseded token presented inside the grace (ADR 0009 point 2's reuse detection).

        This stays inside the reading transaction, so the counters and the minted token commit or
        roll back together. **The log line does not** — it is emitted before the mint, and a mint
        that then fails (a membership removed between the login and the refresh) leaves a warning
        about a grace hit that never happened. That is the right direction for this one: a recorded
        hit that did not complete is noise, while a completed one that went unrecorded would be a
        theft signal lost.
        """
        # Two tabs raced. Return an access token for the family's current tenant, issue no refresh
        # token and set no cookie. So a stolen predecessor used inside the window gains one
        # short-lived access token and **never a refresh chain**; a second presentation of the
        # same token revokes the family instead (``refresh``, on the token's ``grace_hits``), and
        # takes this access token with it, because it carries the family too.
        await self._count_grace_hit(conn)
        logger.warning(
            "refresh grace hit: family=%s user=%s client=%s",
            row.family_id,
            row.user_id,
            client_address or "unknown",
        )
        access, expires_at = await self._mint_access(conn, row, row.last_tenant_id)
        return MintedSession(access, expires_at, None, row.family_id)

    async def _count_token_grace_hit(self, conn: AsyncConnection, row: Row[Any]) -> None:
        """``grace_hits`` on the presented token, under the family lock and its row lock.

        Per token, not per family: the rule is "a second grace hit on the same previous token",
        and the token row is the one this transaction holds ``FOR UPDATE``.
        """
        await conn.execute(
            text(
                "UPDATE m01_identity.refresh_tokens SET grace_hits = grace_hits + 1 WHERE id = :id"
            ),
            {"id": row.id},
        )

    async def _count_grace_hit(self, conn: AsyncConnection) -> None:
        """``refresh_grace_hits`` in the current minute (platform health, ADR 0009 point 2).

        The minute is the database's, ``date_trunc('minute', now())`` (M01 section 2;
        oaf-api#170): the window is part of the counter's key, so two instances whose clocks
        disagree would otherwise count one real minute into two rows.
        """
        await conn.execute(
            text(
                "INSERT INTO m01_identity.auth_counters (name, window_start, value) "
                "VALUES ('refresh_grace_hits', date_trunc('minute', now()), 1) "
                "ON CONFLICT (name, window_start) "
                "DO UPDATE SET value = m01_identity.auth_counters.value + 1"
            )
        )

    # --- revocation ----------------------------------------------------------------------------

    _REVOKE_SESSION_FAMILY = text("SELECT oaf.revoke_session_family(:family)")
    _REVOKE_SESSION = text("SELECT oaf.revoke_session(:hash)")

    async def _revoke_family(self, conn: AsyncConnection, family_id: uuid.UUID) -> None:
        """Revoke one family whole: every refresh token, and every access token it issued.

        M01 *Amendments (2026-10-31)* point 1: a reuse means the refresh token was stolen, so an
        access token minted from it is just as stolen. Both halves run in the caller's transaction,
        which already holds the family's lock, so they commit together or not at all: the refresh
        tokens here, the ``session`` rows through ``oaf.revoke_session_family`` (A127), which
        matches them on the ``refresh_family_id`` that ``oaf.mint_session`` and
        ``oaf.mint_restore_session`` record. A row of another family, or of no family, is not
        touched (oaf-api#158).
        """
        await conn.execute(
            text(
                "UPDATE m01_identity.refresh_tokens SET revoked = true "
                "WHERE family_id = :family AND NOT revoked"
            ),
            {"family": family_id},
        )
        await conn.execute(self._REVOKE_SESSION_FAMILY, {"family": family_id})

    async def _lock_keys(
        self,
        conn: AsyncConnection,
        lock: TextClause,
        keys_query: TextClause,
        params: dict[str, object],
    ) -> list[int]:
        """Take every lock ``keys_query`` names, in the ascending key order it returns them in.

        Returns the keys it took, so a test can assert the order rather than infer it. The query
        does the ordering and the de-duplication, in SQL, because the key is what Postgres locks
        and only the database can compute it.

        Every path that revokes a family takes a lock here, not only ``refresh``: a revoking
        ``UPDATE`` that waits on a rotation's row lock still only sees the rows its own statement
        snapshot held, so a successor committed meanwhile survives. A lock taken by one of two
        racing writers is not a protocol.

        **The ordering is asserted by a test; deadlock freedom is not.** The test records the keys
        this returns and checks they ascend, which is the property that makes a cycle impossible —
        but no test here drives two transactions into a cycle to watch it not happen. That needs
        two connections stepped through a barrier, and is a follow-up. Note the ordering test also
        cannot tell a real ``pg_advisory_xact_lock`` from a successful no-op query.
        """
        keys = [int(key) for key in (await conn.execute(keys_query, params)).scalars()]
        for key in keys:
            await conn.execute(lock, {"key": key})
        return keys

    async def logout(
        self, presented: Sequence[SecretStr], *, access_tokens: Sequence[SecretStr]
    ) -> None:
        """Revoke the cookie's family and the presented access token (ADR 0009 point 9; M01
        *Amendments (2026-10-31)* point 5).

        Both halves, in one transaction: every family a presented cookie belongs to, whole, under
        its lock (``_revoke_family``: its refresh tokens and every access token it issued), and
        each presented access token through ``oaf.revoke_session`` (A128), which revokes the one
        ``session`` row with that hash and nothing of any other kind. The two need not be of one
        family or even one user: revoking is never an escalation, and a logout that refused would
        leave both live. An unknown or dead cookie, or an access token that names no session, is
        not an error: logout refuses nothing.

        ``access_tokens`` is required, not defaulted, so a caller cannot forget the second half by
        omission; the route passes an empty list when the request carried no well-formed bearer.
        Each value is hashed whole, exactly as the resolver hashes it, and its tenant part is not
        read.
        """
        digests = [_digest(value) for value in presented]
        bearers = sorted({bearer_hash(value.get_secret_value()) for value in access_tokens})
        if not digests and not bearers:
            return
        async with no_tenant_transaction(self._engine) as conn:
            families = (
                await conn.execute(
                    text(
                        "SELECT DISTINCT family_id FROM m01_identity.refresh_tokens "
                        "WHERE hash = ANY(:hashes) ORDER BY family_id"
                    ),
                    {"hashes": digests},
                )
            ).fetchall()
            # **Every family lock before any row of oaf.credentials is touched**, the order every
            # other revoking path keeps (lock, then refresh rows, then credentials). A128 locks the
            # bearer's ``session`` row; taken first, it could be a row a reuse already holding this
            # family's lock is about to revoke through A127, while this transaction waits on that
            # lock: a cycle, broken by Postgres aborting one side with 40P01
            # (``test_a_logout_and_a_family_revocation_racing_cannot_deadlock``). Holding all its
            # family locks before its first row lock, a logout never waits on a lock while holding
            # a row. A bearer of a family whose cookie was not presented is not locked here: no
            # path holding only that family's lock waits on anything this transaction holds.
            await self._lock_keys(
                conn, self._LOCK_KEY_FAMILY, self._FAMILY_KEYS_OF_HASHES, {"hashes": digests}
            )
            for digest in bearers:
                await conn.execute(self._REVOKE_SESSION, {"hash": digest})
            for family in families:
                await self._revoke_family(conn, family.family_id)

    async def logout_everywhere(self, presented: Sequence[SecretStr]) -> None:
        """Every session row and every refresh family of the cookie's user (ADR 0009 point 9).

        This one is whole: ``oaf.revoke_all_sessions(user)`` is exactly "every ``session`` row of
        this user, in every tenant", which is what the operation means.
        """
        digests = [_digest(value) for value in presented]
        if not digests:
            return
        async with no_tenant_transaction(self._engine) as conn:
            users = (
                await conn.execute(
                    text(
                        "SELECT DISTINCT user_id FROM m01_identity.refresh_tokens "
                        "WHERE hash = ANY(:hashes) ORDER BY user_id"
                    ),
                    {"hashes": digests},
                )
            ).fetchall()
            if not users:
                return
            # **Every** presented user. An earlier version called ``.first()`` on this deliberately
            # DISTINCT query, so two cookies belonging to different users revoked only the lower
            # uuid's sessions and the endpoint still answered 204 for both.
            #
            # All user locks first, then all family locks, each in ascending key order — the same
            # order ``logout`` takes families in. The user locks come first so that a login
            # committing between one user's enumeration and another's revocation cannot survive a
            # 204. Grouping the family locks per user instead
            # interleaves two orders and deadlocks against a multi-family ``logout``; ordering them
            # by uuid rather than by key leaves the collision cycle described above. Postgres
            # resolves either by aborting one transaction, so a logout returns an error having
            # revoked nothing — the one outcome worse than a slow one.
            await self._lock_keys(
                conn, self._LOCK_KEY_USER, self._USER_KEYS_OF_HASHES, {"hashes": digests}
            )
            await self._lock_keys(
                conn,
                self._LOCK_KEY_FAMILY,
                self._FAMILY_KEYS_OF_USERS,
                {"users": [user.user_id for user in users]},
            )
            for user in users:
                await conn.execute(
                    text("SELECT oaf.revoke_all_sessions(:user)"), {"user": user.user_id}
                )
                await conn.execute(
                    text(
                        "UPDATE m01_identity.refresh_tokens SET revoked = true "
                        "WHERE user_id = :user AND NOT revoked"
                    ),
                    {"user": user.user_id},
                )

    async def revoke_user(self, conn: AsyncConnection, user_id: uuid.UUID) -> None:
        """Every session row and refresh family of one user, on the caller's own transaction.

        ``confirmPasswordReset`` (M01 section 3) revokes the user's sessions in the transaction that
        sets the new password, so the two commit together. The locks are ``logout_everywhere``'s,
        in the same order: the user first, then every family by ascending key.
        """
        await conn.execute(self._LOCK_USER, {"user": str(user_id)})
        await self._lock_keys(
            conn, self._LOCK_KEY_FAMILY, self._FAMILY_KEYS_OF_USERS, {"users": [user_id]}
        )
        await conn.execute(text("SELECT oaf.revoke_all_sessions(:user)"), {"user": user_id})
        await conn.execute(
            text(
                "UPDATE m01_identity.refresh_tokens SET revoked = true "
                "WHERE user_id = :user AND NOT revoked"
            ),
            {"user": user_id},
        )

    async def lock_user(self, conn: AsyncConnection, user_id: uuid.UUID) -> None:
        """The user's lock, then every one of their families' by ascending key: ``revoke_user``'s
        order. A caller that also locks one of the user's rows takes these first, so it cannot hold
        the row while waiting on a family somebody else holds. ``confirmPasswordReset`` cannot: the
        user is known only from the token row it has locked. Run beside a ``changePassword`` of the
        same user, one of the two may be aborted whole by Postgres.
        """
        await conn.execute(self._LOCK_USER, {"user": str(user_id)})
        await self._lock_keys(
            conn, self._LOCK_KEY_FAMILY, self._FAMILY_KEYS_OF_USERS, {"users": [user_id]}
        )

    async def revoke_user_except(
        self,
        conn: AsyncConnection,
        user_id: uuid.UUID,
        keep_family: uuid.UUID,
        *,
        spare_tenants: Collection[uuid.UUID] = (),
        spare_before: datetime | None = None,
    ) -> None:
        """Every refresh family of one user but ``keep_family``, each whole, on the caller's
        transaction.

        ``changePassword`` signs the user out everywhere else and keeps the sign-in that changed it.
        ``confirmTwoFactorEnrollment`` does the same but leaves the sign-ins made before
        ``spare_before`` that have only ever been in ``spare_tenants``: every unrevoked token of the
        family counts, because a superseded one can still mint for its own tenant inside the grace.
        With neither given nothing is spared. The locks are ``revoke_user``'s, in the same order;
        the kept family is locked too, so a refresh racing this cannot slip a new family in between.
        """
        await self.lock_user(conn, user_id)
        others = (
            await conn.execute(
                text(
                    "SELECT family_id FROM m01_identity.refresh_tokens "
                    "WHERE user_id = :user AND family_id <> :keep AND NOT revoked "
                    "GROUP BY family_id HAVING NOT COALESCE(bool_and("
                    "last_tenant_id = ANY(CAST(:spare AS uuid[])) "
                    "AND auth_time < CAST(:before AS timestamptz)), false) "
                    "ORDER BY family_id"
                ),
                {
                    "user": user_id,
                    "keep": keep_family,
                    "spare": list(spare_tenants),
                    "before": spare_before,
                },
            )
        ).fetchall()
        for family in others:
            await self._revoke_family(conn, family.family_id)

    async def revoke_family_now(self, family_id: uuid.UUID) -> None:
        """One family, whole, in a transaction of its own: its refresh tokens and every access
        token it issued (``_revoke_family``, A127), under the family's lock.

        A login whose audit write failed takes back exactly what it minted (M01 section 3,
        ``loginWithPassword``; amendment 25): the new session and its family, and nothing of the
        user's other sessions. ``start`` minted the access token into this family, so A127 reaches
        it. Only one lock is taken, so there is no ordering to keep.
        """
        async with no_tenant_transaction(self._engine) as conn:
            await conn.execute(self._LOCK_FAMILY, {"family": str(family_id)})
            await self._revoke_family(conn, family_id)

    # --- tenant switch -------------------------------------------------------------------------

    _FACTOR_POLICY = text(
        "SELECT require_two_factor, is_publisher_owner FROM oaf.tenant_two_factor_policy(:tenant)"
    )
    _FACTOR_SUBJECT = text(
        "SELECT EXISTS (SELECT 1 FROM m01_identity.operators WHERE user_id = :user) AS operator, "
        "EXISTS (SELECT 1 FROM m01_identity.two_factor "
        "        WHERE user_id = :user AND enrolled_at IS NOT NULL) AS enrolled"
    )

    async def _target_requires_factor(
        self, access_token: SecretStr, *, user_id: uuid.UUID, tenant_id: uuid.UUID
    ) -> FactorDemand:
        """What a switch into ``tenant_id`` demands of the caller (ADR 0009 point 8), or
        ``auth.membership_not_found`` when the policy answers nothing.

        A factor is required when the target's ``tenant_auth_policy.require_two_factor`` is set,
        when the user owns the target as a publisher, and always for the operator -- except an
        operator for whom nothing **but** being the operator requires one and who has not enrolled
        yet, which is the first-admin exception (M01 section 2), whose session is held to enrolment
        by ``require_operator`` instead.

        **Which of the two it demands turns on whether the user has enrolled at all** (oaf-api#91).
        A step-up spends a code from an enrolled seed, so asking a user who has none to step up is
        asking for something they cannot produce, and until this ticket that was the whole answer:
        a workspace that required two-factor refused every member who had not set it up, with no
        way through. An unenrolled user is therefore sent to **enrolment** instead, the same place
        the first-admin exception sends the operator, and reaches the workspace once they enrol.

        **The policy is asked under the presented access token** (coordinator ruling,
        2026-11-05): ``oaf.tenant_two_factor_policy`` takes the user from that credential, never
        from an argument, and answers nothing unless the user holds a membership in a tenant of
        that id that is active, or suspended with that user its owner (m01_identity/0017).
        ``user_id`` is what the caller already resolved from the same credential
        and is used only for the operator rows and for the enrolment one, both global.
        """
        value = access_token.get_secret_value()
        parsed = parse_value(value)
        if parsed is None:
            raise _err("auth.unauthenticated")
        async with scope_transaction(self._engine, SecretStr(bearer_hash(value)), parsed[1]) as (
            conn,
            _kind,
        ):
            policy = (await conn.execute(self._FACTOR_POLICY, {"tenant": tenant_id})).first()
            subject = (await conn.execute(self._FACTOR_SUBJECT, {"user": user_id})).one()
        if policy is None:
            raise _err("auth.membership_not_found")
        by_target = bool(policy.require_two_factor or policy.is_publisher_owner)
        if not (by_target or subject.operator):
            return "none"
        if subject.enrolled:
            return "step_up"
        # Nothing about the target requires it and the operator has not enrolled: the first-admin
        # exception, whose session ``require_operator`` holds to enrolment on operator routes. The
        # switch itself is not what holds them, so it admits as it always has.
        return "enrolment" if by_target else "none"

    async def require_target_factor(
        self,
        access_token: SecretStr,
        *,
        user_id: uuid.UUID,
        tenant_id: uuid.UUID,
        family_has_factor: bool,
    ) -> None:
        """``auth.step_up_required`` -- or ``auth.two_factor_enrolment_required`` for a user with
        nothing to step up with -- when the target needs a second factor and the family has none
        (``_target_requires_factor``). ``switch`` makes the same decision with the family's factor
        read under the family lock; this form is the policy alone, for its own tests."""
        demand = await self._target_requires_factor(
            access_token, user_id=user_id, tenant_id=tenant_id
        )
        if demand != "none" and not family_has_factor:
            raise _err(_FACTOR_REFUSAL[demand])

    _SESSION_OF = text("SELECT user_id, refresh_family_id FROM oaf.session_of(:hash)")
    _TARGET = text(
        "SELECT tenant_id, role, state FROM oaf.login_memberships(:user) "
        "WHERE membership_id = :membership"
    )
    _MOVE_LAST_TENANT = text(
        "UPDATE m01_identity.refresh_tokens SET last_tenant_id = :tenant WHERE id = :id"
    )

    @staticmethod
    def _dead_cookie(row: Row[Any]) -> bool:
        """The cookie must be the family's current token, live and inside both windows. A
        superseded one is refused rather than classified: reuse detection and its revocation are
        ``refresh``'s, as for ``restore``."""
        return (
            bool(row.revoked)
            or row.superseded_at is not None
            or bool(row.idle_expired)
            or bool(row.absolute_expired)
        )

    async def switch(
        self, access_token: SecretStr, presented: SecretStr, membership_id: str
    ) -> MintedSession:
        """``switchTenant`` (M01 section 3; ADR 0009 point 8): a new access token for another of the
        caller's memberships, inside the cookie's refresh family. The old token stays valid for its
        own tenant; no refresh token is issued and no cookie set; the family records the target as
        its last tenant, so a reload lands there.

        The order of the refusals is the order of what each one is about:

        1. the access token must be a live session (``oaf.session_of``), else
           ``auth.unauthenticated``;
        2. the cookie must be the current token of **that** session's family, live and inside both
           windows, else ``auth.refresh_invalid`` (M01 *Amendments (2026-10-31)* point 5);
        3. the membership id must name one of the caller's own memberships (A136,
           ``oaf.login_memberships``, the definer M01 says ``switchTenant`` reads). Malformed,
           unknown and somebody else's all answer ``auth.membership_not_found``: the caller only
           ever learns about their own memberships. A ``deleted`` workspace is ``tenant.deleted``
           for everyone. A ``suspended`` one is ``tenant.suspended`` for everyone but its owner,
           who may switch in (M02: an owner of a suspended workspace can still sign in, read and
           export; coordinator ruling on PR #272); the two-factor rule below still applies;
        4. the target's two-factor requirement, through ``oaf.tenant_two_factor_policy`` under the
           presented token, against the factor recorded on the family: ``auth.step_up_required``
           when it is required and absent, or ``auth.two_factor_enrolment_required`` when the user
           has no enrolled factor to present one from (oaf-api#91, ``_target_requires_factor``).

        **"Recent" is "recorded on this family"** (ADR 0009 point 8: "if the family's login did not
        include the required second factor"; M01 open question 11: "if the family lacks the
        factor"). ``second_factor_at`` is set by ``completeSecondFactor``, ``stepUp`` and
        enrolment, carried forward by every rotation, and dies with the family at its absolute
        deadline. The operator's tighter recency is ``require_operator``'s, on operator routes.

        **Then everything that decides the mint is read again under the family lock**, the one
        every refresh, rotation and revocation takes, in the minting transaction: the cookie row
        ``FOR UPDATE``, the session's liveness and family, and the family's factor. A logout racing
        this either revokes first, and the switch is refused, or waits and then revokes the switched
        token too, because ``oaf.mint_session`` records the family on it. The family's ``auth_time``
        and ``auth_method`` are the row's, never this process's (oaf-api#158), and every deadline is
        compared in SQL (oaf-api#170). ``oaf.mint_session`` checks the membership once more itself;
        a membership removed between the two reads is ``auth.membership_not_found``.
        """
        value = access_token.get_secret_value()
        if parse_value(value) is None:
            raise _err("auth.unauthenticated")
        access_hash = bearer_hash(value)
        digest = _digest(presented)
        try:
            membership: uuid.UUID | None = to_uuid(membership_id, "mbr")
        except (ApiError, ValueError):
            membership = None  # a malformed id names nothing, and answers as one below

        async with no_tenant_transaction(self._engine) as conn:
            caller = (await conn.execute(self._SESSION_OF, {"hash": access_hash})).first()
            if caller is None:
                raise _err("auth.unauthenticated")
            cookie = (await conn.execute(self._ROW_UNLOCKED, {"hash": digest})).first()
            if (
                cookie is None
                or self._dead_cookie(cookie)
                or caller.refresh_family_id is None
                or cookie.family_id != caller.refresh_family_id
                or cookie.user_id != caller.user_id
            ):
                raise _err("auth.refresh_invalid")
            target = None
            if membership is not None:
                target = (
                    await conn.execute(
                        self._TARGET, {"user": caller.user_id, "membership": membership}
                    )
                ).first()
        if target is None:
            raise _err("auth.membership_not_found")
        if target.state == "deleted":
            raise _err("tenant.deleted")
        if target.state == "suspended" and target.role != "owner":
            raise _err("tenant.suspended")
        tenant_id = uuid.UUID(str(target.tenant_id))
        demand = await self._target_requires_factor(
            access_token, user_id=caller.user_id, tenant_id=tenant_id
        )

        async with no_tenant_transaction(self._engine) as conn:
            await conn.execute(self._LOCK_FAMILY, {"family": str(caller.refresh_family_id)})
            row = (await conn.execute(self._ROW, {"hash": digest})).first()
            if (
                row is None
                or self._dead_cookie(row)
                or row.family_id != caller.refresh_family_id
                or await self._would_outlive_absolute(conn, row)
            ):
                raise _err("auth.refresh_invalid")
            still = (await conn.execute(self._SESSION_OF, {"hash": access_hash})).first()
            if still is None:
                raise _err("auth.unauthenticated")
            if still.refresh_family_id != row.family_id or still.user_id != row.user_id:
                raise _err("auth.refresh_invalid")
            if demand != "none" and not row.has_second_factor:
                raise _err(_FACTOR_REFUSAL[demand])
            try:
                access, expires_at = await self._mint_access(conn, row, tenant_id)
            except DBAPIError as exc:
                # 42501 is the definer's "not a member of that tenant": the membership went
                # between the read above and this mint. Anything else is not dressed as a refusal.
                if getattr(exc.orig, "sqlstate", None) == "42501":
                    raise _err("auth.membership_not_found") from None
                raise
            await conn.execute(self._MOVE_LAST_TENANT, {"tenant": tenant_id, "id": row.id})
        return MintedSession(access, expires_at, None, row.family_id)

    # --- restore session -----------------------------------------------------------------------

    _RESTORE_MINT = text("SELECT oaf.mint_restore_session(:user, :hash, :membership, :family)")
    _MEMBERSHIP_TENANT = text(
        "SELECT tenant_id FROM oaf.login_memberships(:user) WHERE membership_id = :membership"
    )

    # The first-admin gate's question (M01 section 2, the first-admin exception), asked of a refresh
    # family rather than of a session: the family's user is the installation operator and has no
    # confirmed two-factor enrolment. The resolver asks the same of a bearer through A46 and A139;
    # those read the caller's credential, which a cookie-authenticated request does not carry.
    _FAMILY_ENROLMENT_ONLY = text(
        "SELECT EXISTS (SELECT 1 FROM m01_identity.operators o WHERE o.user_id = r.user_id) "
        "AND NOT EXISTS (SELECT 1 FROM m01_identity.two_factor f "
        "                 WHERE f.user_id = r.user_id AND f.enrolled_at IS NOT NULL) "
        "FROM m01_identity.refresh_tokens r WHERE r.hash = :hash"
    )

    async def enrolment_only(self, presented: SecretStr) -> bool:
        """Whether the refresh family ``presented`` belongs to is held to enrolment by the
        first-admin gate (ruling on oaf-api#281). An unknown token is ``False``: the operation
        then refuses it with its own code, as it would have.

        Read in its own transaction, before the operation's. Enrolment only ever lifts the gate,
        and the one way back to unenrolled (A132) revokes every family the user holds, so a change
        between this read and the operation cannot admit what the gate refuses.
        """
        async with no_tenant_transaction(self._engine) as conn:
            held = (
                await conn.execute(self._FAMILY_ENROLMENT_ONLY, {"hash": _digest(presented)})
            ).scalar()
        return bool(held)

    async def restore(self, presented: SecretStr, membership_id: str) -> MintedSession:
        """``createRestoreSession`` (M01 section 3; ruling R16): an access token admitted only to
        ``restoreCurrentTenant`` and reads, for an owner of a workspace deleted within its grace.

        **The cookie alone authenticates this**, as ``refresh``: a deleted workspace has no
        ``oaf.credentials`` row left, so the only thing its owner still holds is the refresh family,
        which is not a tenant credential. The user is that family's; nothing in the request names
        one. Its refresh token must be the family's **current** one, live and inside both windows:
        a superseded token is refused here rather than classified, because reuse detection and its
        revocation are ``refresh``'s, and this mints no refresh token for a stolen predecessor to
        chain from. The family lock is the one every revocation takes, so a logout racing this
        either sees the minted row's family already revoked or waits for it.

        Every eligibility check is ``oaf.mint_restore_session``'s (A24), in the database: the
        membership is the user's, its role is ``owner``, the tenant is ``deleted`` and
        ``purge_after`` is still ahead -- each refused with its own code. A136 is read only to put
        the tenant in the value's tenant part (section 2 *Bearer value format*: oaf-auth builds the
        value and passes the hash); a membership A136 does not list is
        ``auth.membership_not_found`` before anything is minted, the same answer A24 gives for it.

        No refresh token is issued and no cookie set: this is not a login. Nothing may mint past
        the login's absolute deadline, as for ``refresh``.
        """
        digest = _digest(presented)
        try:
            membership = to_uuid(membership_id, "mbr")
        except (ApiError, ValueError):
            # A malformed id names nothing, and answers as one.
            raise _err("auth.membership_not_found") from None
        async with no_tenant_transaction(self._engine) as conn:
            family = (await conn.execute(self._FAMILY_OF, {"hash": digest})).first()
            if family is None:
                raise _err("auth.refresh_invalid")
            await conn.execute(self._LOCK_FAMILY, {"family": str(family.family_id)})
            row = (await conn.execute(self._ROW, {"hash": digest})).first()
            if (
                row is None
                or row.revoked
                or row.superseded_at is not None
                or row.idle_expired
                or row.absolute_expired
                or await self._would_outlive_absolute(conn, row)
            ):
                raise _err("auth.refresh_invalid")
            tenant = (
                await conn.execute(
                    self._MEMBERSHIP_TENANT, {"user": row.user_id, "membership": membership}
                )
            ).scalar()
            if tenant is None:
                raise _err("auth.membership_not_found")
            value = new_value("session", from_uuid(uuid.UUID(str(tenant)), "ten"))
            try:
                await conn.execute(
                    self._RESTORE_MINT,
                    {
                        "user": row.user_id,
                        "hash": bearer_hash(value.get_secret_value()),
                        "membership": membership,
                        # The cookie's family, so a reuse, a second grace hit or a logout of it
                        # reaches this restore session as well (M01 section 1, oaf-api#158).
                        "family": row.family_id,
                    },
                )
            except DBAPIError as exc:
                refusal = _restore_refusal(exc)
                if refusal is None:
                    raise
                raise refusal from None
            expires_at = (
                await conn.execute(
                    self._SESSION_EXPIRY, {"seconds": ACCESS_LIFETIME.total_seconds()}
                )
            ).scalar_one()
        return MintedSession(value, expires_at, None, row.family_id)


# A24's refusals, each raised as P0001 with the code as its message (m01_identity/0011), and the
# status M01 section 5 and M02's error table give each.
_RESTORE_REFUSALS = {
    "auth.membership_not_found": 404,
    "auth.restore_not_allowed": 403,
    "tenant.invalid_state": 409,
    "tenant.grace_expired": 410,
}


def _restore_refusal(exc: DBAPIError) -> ApiError | None:
    """The code A24 named, or ``None`` for anything else -- which then propagates as a 500 rather
    than being dressed as one of the four."""
    orig = exc.orig
    if getattr(orig, "sqlstate", None) != "P0001":
        return None
    code = getattr(getattr(orig, "diag", None), "message_primary", None)
    if code not in _RESTORE_REFUSALS:
        return None
    return ApiError(code, status=_RESTORE_REFUSALS[code])
