# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Rate limits (M12 section 2a point 6): per API key and per tenant in Postgres, per client address
for unauthenticated requests.

``PostgresRateLimiter`` counts each request in fixed one-minute windows in
``m12_outside_doors.rate_limit_counters``, with one ``INSERT … ON CONFLICT DO UPDATE`` in its own
short transaction under the caller's credential, so every API replica shares the counts (section
1). The tenant and the API key are read from the credential row in that transaction
(``oaf.current_tenant()``, ``oaf.current_credential_id()``, ``oaf.current_credential_kind()``),
never from the request. An API key counts toward its own limit and its tenant's; every other
credential (a session) counts toward the tenant's only.

**The window key is the database clock's** (oaf-api#223, ruled on oaf-api#170). A count shared by
every replica has to be filed under a window every replica agrees on: with the key taken from each
process's own clock, two replicas a few seconds apart wrote to *different* minutes around a minute
boundary, so each got a fresh allowance of the whole limit and the shared counter stopped being
shared exactly when it mattered. So ``window_start``, the ``Retry-After`` that goes with it and the
sweep's cutoff are all computed in SQL from ``now()``, and ``PostgresRateLimiter`` takes no clock.

``AddressRateLimiter`` holds the unauthenticated limit (ruling 9, M12 OQ 2: 60 requests per minute
per client address, no lockout) in this process's memory. **It keeps the process clock on purpose**:
there is no credential, so no tenant row to share a count under, and nothing outside this process
reads the window it chose. Each replica counting its own requests in its own minute is the limit as
ruling 9 states it, not a skew fault.

The webhook ingress (``/v1/hooks/*``) is exempt from that limit and counted by a second
``AddressRateLimiter`` at 1,200 per minute per client address (P2-G6), in the same way and for the
same reason.

``PreviewRateLimiter`` is M8's expression preview limit (contract M08 section 3, P4S-2: 60 per
minute per user and 600 per minute per tenant), counted in the same table and the same way under
its own two scopes, ``expression_preview_user`` and ``expression_preview_tenant``, so the preview
allowance is shared by every replica and is separate from the request limit above. A refusal is
``expression.preview_rate_limited`` (429) with ``Retry-After``, rendered by the gateway as every
``RateLimitedError`` is.

``sweep_rate_limit_counters`` deletes windows older than ten minutes; the scheduled-job runner calls
it as installation maintenance (Task 39 owns the schedule).
"""

import asyncio
import math
from collections.abc import Callable
from datetime import datetime, timedelta
from typing import Literal

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m08_workflows import (
    PREVIEW_PER_TENANT_PER_MINUTE,
    PREVIEW_PER_USER_PER_MINUTE,
)
from oaf_kernel.contracts.m12_gateway import (
    DEFAULT_RATE_LIMIT_PER_API_KEY,
    DEFAULT_RATE_LIMIT_PER_TENANT,
    RATE_LIMIT_WINDOW_SECONDS,
    RateDecision,
)
from oaf_kernel.db.scope import maintenance_transaction, scoped_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import to_uuid
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError, OperationalError
from sqlalchemy.ext.asyncio import AsyncEngine

WINDOW = timedelta(seconds=RATE_LIMIT_WINDOW_SECONDS)
SWEEP_AFTER = timedelta(minutes=10)  # section 1: buckets older than ten minutes are swept
DEFAULT_RATE_LIMIT_PER_ADDRESS = 60  # ruling 9
# P2-G6: /v1/hooks/* is exempt from ruling 9's limit and gets this one per client address instead;
# M11's per-trigger limits are the designed control behind it.
DEFAULT_RATE_LIMIT_PER_HOOK_ADDRESS = 1200

Scope = Literal[
    "api_key", "tenant", "address", "expression_preview_user", "expression_preview_tenant"
]
Clock = Callable[[], datetime]


class RateLimitedError(ApiError):
    """``api.rate_limited`` (429) with the ``Retry-After`` the gateway sends with it; ``code``
    names another limit's refusal (M8's ``expression.preview_rate_limited``)."""

    def __init__(
        self, scope: Scope, retry_after_seconds: int, *, code: str = "api.rate_limited"
    ) -> None:
        super().__init__(
            code,
            status=429,
            details={"scope": scope, "retry_after_seconds": retry_after_seconds},
        )
        self.retry_after_seconds = retry_after_seconds


def window_start(now: datetime) -> datetime:
    """The start of the fixed one-minute window ``now`` falls in.

    ``AddressRateLimiter``'s only. ``_WINDOW_START`` below is the shared limiter's, in SQL; the two
    agree while the contract's window is a whole number of minutes, which at 60 seconds it is, and
    this one would have to be rewritten against the constant if it ever were not.
    """
    return now.replace(second=0, microsecond=0)


def retry_after_seconds(now: datetime) -> int:
    """Whole seconds until the window ``now`` falls in ends; at least 1. ``AddressRateLimiter``'s;
    the shared limiter gets the same number from the database clock, in ``_COUNT``."""
    return max(1, math.ceil((window_start(now) + WINDOW - now).total_seconds()))


# The shared window key, from the database clock: the epoch floored to a whole window. Written
# against :window rather than as ``date_trunc('minute', now())`` so that the one place the window's
# width is stated stays RATE_LIMIT_WINDOW_SECONDS -- a contract that changed to 30 seconds would
# otherwise leave this expression silently keying on minutes.
#
# Every cast is spelled out, because ``to_timestamp`` takes a double precision and a numeric
# reaching it through an implicit cast makes the resolution depend on what type the parameter
# happened to be inferred as. The arithmetic is exact in a double -- ``floor(epoch / 60)`` is about
# 3e7 and the product about 2e9, both whole numbers well inside a double's 53 bits -- so the window
# start is exact to the second.
_WINDOW = "CAST(:window AS double precision)"
_WINDOW_START = f"to_timestamp(floor(extract(epoch FROM now()) / {_WINDOW}) * {_WINDOW})"

# One statement per request: the tenant row always, the key's row when the credential is an API key.
# Every value that names who is counted comes from the credential row of this transaction, and the
# window it is counted in comes from that transaction's ``now()`` (oaf-api#223). The Retry-After
# comes back with it, so the seconds left in the window are measured against the same reading as
# the window that produced them.
_COUNT = text(
    f"""
    WITH me AS (
      SELECT oaf.current_tenant() AS tenant,
             oaf.current_credential_id() AS credential,
             oaf.current_credential_kind() AS kind
    ), w AS (
      SELECT {_WINDOW_START} AS opened_at
    )
    INSERT INTO m12_outside_doors.rate_limit_counters AS c
           (tenant_id, scope, subject_id, window_start, count)
    SELECT me.tenant, s.scope,
           CASE s.scope WHEN 'tenant' THEN me.tenant ELSE me.credential END,
           w.opened_at, 1
      FROM me CROSS JOIN w CROSS JOIN (VALUES ('tenant'), ('api_key')) AS s (scope)
     WHERE s.scope = 'tenant' OR me.kind = 'api_key'
    ON CONFLICT (tenant_id, scope, subject_id, window_start)
    DO UPDATE SET count = c.count + 1
    RETURNING c.scope, c.count, c.window_start,
              CAST(greatest(1, ceil(extract(epoch FROM
                (c.window_start + make_interval(secs => {_WINDOW})) - now()
              ))) AS integer) AS retry_after
    """
)


class PostgresRateLimiter:
    """``RateLimiter`` over ``m12_outside_doors.rate_limit_counters``."""

    def __init__(
        self,
        engine: AsyncEngine,
        *,
        per_api_key: int = DEFAULT_RATE_LIMIT_PER_API_KEY,
        per_tenant: int = DEFAULT_RATE_LIMIT_PER_TENANT,
    ) -> None:
        self._engine = engine
        self.per_api_key = per_api_key
        self.per_tenant = per_tenant

    def set_limits(self, *, per_api_key: int, per_tenant: int) -> None:
        self.per_api_key, self.per_tenant = per_api_key, per_tenant

    async def check(self, ctx: TenantContext) -> RateDecision:
        """Count this request and answer with the window it was counted in.

        **No clock of its own** (oaf-api#223): the window key, the window start this returns and
        the ``Retry-After`` of a refusal all come out of the counting statement, so every replica
        sharing the counter also shares the window it is counted in.
        """
        try:
            async with scoped_transaction(self._engine, ctx) as conn:
                rows = (
                    (await conn.execute(_COUNT, {"window": RATE_LIMIT_WINDOW_SECONDS}))
                    .mappings()
                    .all()
                )
        except (OperationalError, DBAPIError, OSError):
            # Not counted is not allowed: without the shared count the request is refused.
            raise ApiError("api.database_unreachable", status=503) from None
        counted = {str(r["scope"]): r for r in rows}
        tenant_row = counted["tenant"]
        start: datetime = tenant_row["window_start"]
        retry = int(tenant_row["retry_after"])
        tenant_count = int(tenant_row["count"])
        key_row = counted.get("api_key")
        key_count = None if key_row is None else int(key_row["count"])
        if key_count is not None and key_count > self.per_api_key:
            raise RateLimitedError("api_key", retry)
        if tenant_count > self.per_tenant:
            raise RateLimitedError("tenant", retry)
        tenant_left = self.per_tenant - tenant_count
        if key_count is not None and self.per_api_key - key_count <= tenant_left:
            return RateDecision(
                scope="api_key",
                limit=self.per_api_key,
                remaining=self.per_api_key - key_count,
                window_start=start,
            )
        return RateDecision(
            scope="tenant", limit=self.per_tenant, remaining=tenant_left, window_start=start
        )


# M8's preview count: the user's row and the tenant's, both always. The user is the resolved actor
# (``ctx.actor.id``, the assistant's user for its run on behalf of one), never a request value; an
# actor that is not a user (an API key acting as itself) counts under its own credential row.
_PREVIEW_COUNT = text(
    f"""
    WITH me AS (
      SELECT oaf.current_tenant() AS tenant,
             coalesce(CAST(:user AS uuid), oaf.current_credential_id()) AS subject
    ), w AS (
      SELECT {_WINDOW_START} AS opened_at
    )
    INSERT INTO m12_outside_doors.rate_limit_counters AS c
           (tenant_id, scope, subject_id, window_start, count)
    SELECT me.tenant, s.scope,
           CASE s.scope WHEN 'expression_preview_tenant' THEN me.tenant ELSE me.subject END,
           w.opened_at, 1
      FROM me CROSS JOIN w
     CROSS JOIN (VALUES ('expression_preview_user'), ('expression_preview_tenant')) AS s (scope)
    ON CONFLICT (tenant_id, scope, subject_id, window_start)
    DO UPDATE SET count = c.count + 1
    RETURNING c.scope, c.count,
              CAST(greatest(1, ceil(extract(epoch FROM
                (c.window_start + make_interval(secs => {_WINDOW})) - now()
              ))) AS integer) AS retry_after
    """
)


def _user_subject(ctx: TenantContext) -> str | None:
    try:
        return str(to_uuid(ctx.actor.id, "usr"))
    except ApiError:
        return None


class PreviewRateLimiter:
    """M8's ``previewExpression`` limit over ``m12_outside_doors.rate_limit_counters``: per user
    and per tenant, one-minute windows on the database clock (as ``PostgresRateLimiter``)."""

    def __init__(
        self,
        engine: AsyncEngine,
        *,
        per_user: int = PREVIEW_PER_USER_PER_MINUTE,
        per_tenant: int = PREVIEW_PER_TENANT_PER_MINUTE,
    ) -> None:
        self._engine = engine
        self.per_user = per_user
        self.per_tenant = per_tenant

    async def check(self, ctx: TenantContext) -> None:
        """Count this preview; ``expression.preview_rate_limited`` past either limit."""
        try:
            async with scoped_transaction(self._engine, ctx) as conn:
                rows = (
                    (
                        await conn.execute(
                            _PREVIEW_COUNT,
                            {"window": RATE_LIMIT_WINDOW_SECONDS, "user": _user_subject(ctx)},
                        )
                    )
                    .mappings()
                    .all()
                )
        except (OperationalError, DBAPIError, OSError):
            # Not counted is not allowed, as for the request limit.
            raise ApiError("api.database_unreachable", status=503) from None
        counted = {str(r["scope"]): r for r in rows}
        user, tenant = counted["expression_preview_user"], counted["expression_preview_tenant"]
        if int(user["count"]) > self.per_user:
            raise RateLimitedError(
                "expression_preview_user",
                int(user["retry_after"]),
                code="expression.preview_rate_limited",
            )
        if int(tenant["count"]) > self.per_tenant:
            raise RateLimitedError(
                "expression_preview_tenant",
                int(tenant["retry_after"]),
                code="expression.preview_rate_limited",
            )


class AddressRateLimiter:
    """The unauthenticated limit: requests per one-minute window per client address, in memory.

    Each replica counts its own requests (no credential, so no tenant row to share a count under);
    windows older than the current one are dropped as the window turns.
    """

    def __init__(self, clock: Clock, *, per_address: int = DEFAULT_RATE_LIMIT_PER_ADDRESS) -> None:
        self._clock = clock
        self.per_address = per_address
        self._window: datetime | None = None
        self._counts: dict[str, int] = {}
        self._lock = asyncio.Lock()

    async def check(self, address: str) -> None:
        now = self._clock()
        start = window_start(now)
        async with self._lock:
            if self._window != start:
                self._window, self._counts = start, {}
            count = self._counts[address] = self._counts.get(address, 0) + 1
        if count > self.per_address:
            raise RateLimitedError("address", retry_after_seconds(now))


_SWEEP = text(
    "DELETE FROM m12_outside_doors.rate_limit_counters "
    "WHERE window_start < now() - make_interval(secs => CAST(:after AS double precision))"
)


async def sweep_rate_limit_counters(engine: AsyncEngine) -> int:
    """Delete every window that started more than ten minutes ago; the rows removed.

    Installation maintenance (ruling R6): ``engine`` logs in as the maintenance role, which
    bypasses the tenant wall. Called every ten minutes by the scheduled-job runner (Task 39).

    **The cutoff is the database clock's** (oaf-api#223), because the windows it compares against
    are: a sweeper running ahead of the database by more than the retention would delete the window
    requests are being counted in right now, which hands every caller a fresh allowance -- a
    sharper fault than keeping a dead row too long.
    """
    async with maintenance_transaction(engine) as conn:
        result = await conn.execute(_SWEEP, {"after": SWEEP_AFTER.total_seconds()})
        return int(result.rowcount or 0)
