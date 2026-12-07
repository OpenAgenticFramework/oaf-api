# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The driver ``M12GatewaySuite`` runs the real gateway through, on a real Postgres 16.

The gateway is ``ApiGateway`` installed by ``create_app`` on a migrated database of the test's own:
rate limits in ``m12_outside_doors.rate_limit_counters`` under the ``oaf_app`` login, through the
kernel's scoped transactions. M1 is the kernel fake (Task 21 replaces it): it resolves bearers and
re-checks them; each credential it issues is also written to ``oaf.credentials`` (as M1's minting
definers will), because the database derives the tenant of every counter from that row. M17's
recorded UI origins are a list the harness sets (Task 25 replaces it). The clock is a fake one,
shared by the gateway and the fake M1.

The rate limiter has no clock (oaf-api#223): its window is the database's own minute, which the
harness cannot stop. So the harness keeps the suite's rule -- time passes only through ``advance``
-- by holding each request away from a minute boundary and carrying the counters across one when
the database's minute rolls over between requests. Without that, a burst that straddled a boundary
on a slow runner split its count across two windows and never reached the limit it was proving.
"""

import asyncio
import hashlib
import json
from collections.abc import AsyncIterator, Mapping, Sequence
from datetime import date, datetime, timedelta
from typing import Any, Literal

import httpx
import psycopg
from fastapi import APIRouter
from oaf_kernel.contracts.m12_gateway import ApiVersionInfo
from oaf_kernel.contracts.m17_setup import PublicOrigins
from oaf_kernel.db.engine import create_engine
from oaf_kernel.fakes.clock import FakeClock
from oaf_kernel.fakes.m01_identity import FakeIdentity
from oaf_kernel.ids import new_id, to_uuid
from oaf_kernel.openapi_rules import TENANT_NAMING_OPERATIONS, check_openapi
from oaf_kernel.testing.m12_gateway import Bearer, GateResult, Reply, planted_router
from sqlalchemy.ext.asyncio import AsyncEngine

from oaf_api.app import create_app
from oaf_api.m12_outside_doors.gateway import ApiGateway
from oaf_api.m12_outside_doors.openapi_document import checked_in_text, generated
from oaf_api.m12_outside_doors.openapi_gate import oasdiff_gate, version_drop_gate
from oaf_api.m12_outside_doors.rate_limit import AddressRateLimiter, PostgresRateLimiter
from oaf_api.m12_outside_doors.versions import first_release
from oaf_api.settings import Settings
from tests.m12.oasdiff_tool import skip_unless_oasdiff_available

RELEASE = "9.9.9-test"

# The database's minute, the same key the counting statement files a request under, and the time.
DB_WINDOW = (
    "SELECT to_timestamp(floor(extract(epoch FROM now()) / 60) * 60), "
    "to_timestamp(floor(extract(epoch FROM now()) / 60) * 60) + interval '60 seconds' - now()"
)
# A request is sent only with at least this long left in its database minute, so it is counted in
# the minute the harness checked. Far above one request's time on a loaded runner; a request that
# still crosses is caught after it and fails the test by name rather than passing on a split count.
WINDOW_MARGIN = timedelta(seconds=5)


class RecordedOrigins:
    """M17's ``get_public_origins`` over a list the test records."""

    def __init__(self, origins: Sequence[str] = ()) -> None:
        self.ui_origins = list(origins)

    async def get_public_origins(self) -> PublicOrigins:
        return PublicOrigins(api_public_origin="", ui_origins=list(self.ui_origins), warnings=[])


def _client(app: Any) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app, raise_app_exceptions=False),
        base_url="http://gateway.test",
    )


def reply_of(response: httpx.Response) -> Reply:
    try:
        body: Any = response.json()
    except ValueError:
        body = response.text
    return Reply(response.status_code, {k.lower(): v for k, v in response.headers.items()}, body)


class RealM12Harness:
    kind: Literal["in_process"] = "in_process"

    def __init__(self, app_url: str, admin_conninfo: str) -> None:
        self.clock = FakeClock()
        self.identity = FakeIdentity(clock=self.clock.now)
        self.origins = RecordedOrigins()
        self._app_url = app_url
        self._admin_conninfo = admin_conninfo
        self._tenants: dict[str, str] = {}
        self._engines: list[AsyncEngine] = []
        self.gateway, self.app = self._build()
        self.limiters = [self.gateway.rate_limiter]
        self._client = _client(self.app)
        self._replicas: list[tuple[ApiGateway, httpx.AsyncClient]] = []
        self._window: datetime | None = None
        self._window_lock = asyncio.Lock()
        self._window_conn: psycopg.Connection[Any] | None = None

    def _build(self) -> tuple[ApiGateway, Any]:
        engine = create_engine(self._app_url)
        self._engines.append(engine)
        gateway = ApiGateway(
            identity=self.identity,
            setup=self.origins,
            rate_limiter=PostgresRateLimiter(engine),  # no clock: oaf-api#223
            address_limiter=AddressRateLimiter(self.clock.now),
            clock=self.clock.now,
            release=RELEASE,
            versions=first_release(),
        )
        settings = Settings(env="dev", database_url=self._app_url)
        return gateway, create_app(settings, gateway=gateway, forwards=False)

    # --- ContractHarness ------------------------------------------------------------------

    async def context(self, tenant: str, kind: Any, role: Any = None) -> Any:
        return (await self.credential(tenant, kind)).ctx

    async def advance(self, delta: timedelta) -> None:
        """Move time forward by ``delta`` for everything the suite can observe.

        The fake clock covers the stream guard and the fake M1's credential lifetimes. The
        **rate-limit window does not come from a clock any more** (oaf-api#223): it is keyed on the
        database's ``now()``, which cannot be set. So the counters are moved back by ``delta``
        instead, which is what the database clock moving forward by ``delta`` looks like from the
        rows -- the same shape ``DatabaseClock`` uses in ``tests/m01/test_sessions.py``. Without
        it, the suite's "a new one-minute window" step moved a clock nothing reads and the request
        after it was still counted in the window that refused the one before.
        """
        self.clock.advance(delta)
        with psycopg.connect(self._admin_conninfo, autocommit=True) as c:
            c.execute(
                "UPDATE m12_outside_doors.rate_limit_counters "
                "SET window_start = window_start - %(d)s",
                {"d": delta},
            )
        self.gateway.stream_guard.wake()

    def _db_window(self) -> tuple[datetime, timedelta]:
        if self._window_conn is None:
            self._window_conn = psycopg.connect(self._admin_conninfo, autocommit=True)
        row = self._window_conn.execute(DB_WINDOW).fetchone()
        assert row is not None
        return row[0], row[1]

    async def hold_window(self) -> None:
        """Make the next request land in the window the counters are in.

        If less than ``WINDOW_MARGIN`` is left in the database's minute, wait for the next one.
        If the minute has rolled over since the last request, move the counters filed under the
        old minute into the new one: the database clock moved, the suite's time did not. Only the
        rows of the minute the harness was in move -- older windows planted by a test, or pushed
        back by ``advance``, stay where they are.
        """
        async with self._window_lock:
            opened, left = self._db_window()
            while left < WINDOW_MARGIN:
                await asyncio.sleep(left.total_seconds() + 0.05)
                opened, left = self._db_window()
            self._carry_to(opened)

    def _carry_to(self, opened: datetime) -> None:
        if self._window is not None and opened != self._window:
            assert self._window_conn is not None
            self._window_conn.execute(
                "UPDATE m12_outside_doors.rate_limit_counters "
                "SET window_start = %(new)s WHERE window_start = %(old)s",
                {"new": opened, "old": self._window},
            )
        self._window = opened

    async def _check_window_held(self) -> None:
        """Fail by name if the request was counted past the minute the harness held."""
        async with self._window_lock:
            assert self._window_conn is not None
            row = self._window_conn.execute(
                "SELECT max(window_start) FROM m12_outside_doors.rate_limit_counters"
            ).fetchone()
        assert row is not None
        assert row[0] is None or row[0] <= self._window, (
            f"a request crossed a minute boundary despite {WINDOW_MARGIN} of margin: counted in "
            f"{row[0]}, the counters are in {self._window}"
        )

    # --- seeding and control --------------------------------------------------------------

    def tenant(self, label: str) -> str:
        return self._tenants.setdefault(label, new_id("ten"))

    def now(self) -> datetime:
        return self.clock.now()

    async def credential(
        self,
        tenant: str,
        kind: Literal["session", "api_key"],
        *,
        lifetime: timedelta = timedelta(minutes=15),
    ) -> Bearer:
        subject = new_id("key" if kind == "api_key" else "usr")
        value, ctx = self.identity.issue(kind, self.tenant(tenant), subject, lifetime)
        assert ctx is not None
        digest = hashlib.sha256(value.get_secret_value().encode()).hexdigest()
        prefix = "key" if kind == "api_key" else "usr"
        # The database row M1's minting definer writes: the tenant every counter is filed under.
        # Its expiry is on the database's own clock, which the fake clock does not move.
        with psycopg.connect(self._admin_conninfo, autocommit=True) as c:
            c.execute(
                "INSERT INTO oaf.credentials (hash, tenant_id, kind, subject_id, expires_at) "
                "VALUES (%s, %s, %s, %s, now() + interval '1 day')",
                (digest, to_uuid(ctx.tenant_id, "ten"), kind, to_uuid(subject, prefix)),
            )
        return Bearer(value, ctx)

    async def revoke(self, bearer: Bearer) -> None:
        digest = bearer.ctx.credential_hash.get_secret_value()
        self.identity._credentials[digest].revoked = True  # M1's revocation, in the fake
        with psycopg.connect(self._admin_conninfo, autocommit=True) as c:
            c.execute("UPDATE oaf.credentials SET revoked = true WHERE hash = %s", (digest,))
        self.gateway.stream_guard.wake()

    async def record_ui_origins(self, origins: Sequence[str]) -> None:
        self.origins.ui_origins = list(origins)

    async def set_rate_limits(self, *, per_api_key: int, per_tenant: int) -> None:
        for gateway in [self.gateway, *(g for g, _ in self._replicas)]:
            limiter = gateway.rate_limiter
            assert isinstance(limiter, PostgresRateLimiter)
            limiter.set_limits(per_api_key=per_api_key, per_tenant=per_tenant)
        self._limits = (per_api_key, per_tenant)

    async def set_versions(self, versions: Sequence[ApiVersionInfo]) -> None:
        self.gateway.versions.set(versions)

    # --- the gateway ----------------------------------------------------------------------

    async def mount(self, module: str, router: APIRouter, version: str = "v1") -> None:
        self.gateway.mount(module, router, version)

    async def request(
        self,
        method: str,
        path: str,
        *,
        bearer: Bearer | None = None,
        headers: Mapping[str, str] | None = None,
        json_body: Any = None,
    ) -> Reply:
        await self.hold_window()
        reply = await self._send(self._client, method, path, bearer, headers, json_body)
        await self._check_window_held()
        return reply

    async def _send(
        self,
        client: httpx.AsyncClient,
        method: str,
        path: str,
        bearer: Bearer | None,
        headers: Mapping[str, str] | None,
        json_body: Any,
    ) -> Reply:
        sent = dict(headers or {})
        if bearer is not None:
            sent["Authorization"] = f"Bearer {bearer.value.get_secret_value()}"
        return reply_of(await client.request(method, path, headers=sent, json=json_body))

    def response_headers(self, version: str) -> dict[str, str]:
        return self.gateway.versions.response_headers(version)

    async def stream(self, bearer: Bearer, source: AsyncIterator[bytes]) -> AsyncIterator[bytes]:
        return await self.gateway.stream_guard.guard(bearer.ctx, source)

    async def openapi_problems(self) -> list[str]:
        return check_openapi(self.app.openapi(), TENANT_NAMING_OPERATIONS)

    # --- real only --------------------------------------------------------------------------

    async def checked_in_openapi(self, version: str) -> dict[str, Any]:
        document: dict[str, Any] = json.loads(checked_in_text(version))
        return document

    async def generated_openapi(self, version: str) -> dict[str, Any]:
        return generated(version)

    async def oasdiff_gate(
        self, released: Sequence[str], base: dict[str, Any] | None, head: dict[str, Any]
    ) -> GateResult:
        skip_unless_oasdiff_available()
        result = oasdiff_gate(released, base, head)
        return GateResult(result.passed, result.reason)

    async def version_drop_gate(
        self, versions: Sequence[ApiVersionInfo], drop: str, today: date
    ) -> GateResult:
        result = version_drop_gate(versions, drop, today)
        return GateResult(result.passed, result.reason)

    async def replica_request(
        self, replica: int, method: str, path: str, *, bearer: Bearer | None = None
    ) -> Reply:
        """Two more API instances, each with its own gateway, rate limiter and connection
        pool, on the same database: what two replicas share is only the database."""
        while len(self._replicas) < 2:
            gateway, app = self._build()
            gateway.mount("planted", planted_router())
            limits = getattr(self, "_limits", None)
            if limits is not None:
                limiter = gateway.rate_limiter
                assert isinstance(limiter, PostgresRateLimiter)
                limiter.set_limits(per_api_key=limits[0], per_tenant=limits[1])
            self._replicas.append((gateway, _client(app)))
        await self.hold_window()
        reply = await self._send(self._replicas[replica][1], method, path, bearer, None, None)
        await self._check_window_held()
        return reply

    def guarded_operations(self) -> frozenset[str]:
        return self.gateway.guarded_operations

    async def aclose(self) -> None:
        if self._window_conn is not None:
            self._window_conn.close()
        await self._client.aclose()
        for _, client in self._replicas:
            await client.aclose()
        for engine in self._engines:
            await engine.dispose()
