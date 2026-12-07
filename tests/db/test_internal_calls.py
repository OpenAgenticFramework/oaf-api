# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Mutating internal calls, deduplicated against the real tables by the real adapter.

A probe contract with one tenant-scoped mutating operation and one no-tenant one is mounted on the
real internal app through ``InternalListener.mount``, which binds the idempotency schema. Every
call goes over HTTP (an ASGI transport), because deduplication is a property of the HTTP adapter
alone: a fake and an in-process call run twice by design.

The handler counts its runs and returns a value that changes on every run, so a replay is told
from a re-run by the **response**, not only by the counter.
"""

import hashlib
import uuid
from collections.abc import AsyncIterator
from typing import Protocol

import httpx2 as httpx
import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m02_tenancy import TenantState
from oaf_kernel.db import create_engine
from oaf_kernel.ids import new_id, to_uuid
from oaf_kernel.internal.contract import contract, operation
from oaf_kernel.internal.identity import (
    AUTHORIZATION,
    IDEMPOTENCY_KEY,
    ON_BEHALF_OF,
    SOURCE,
)
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncEngine

from oaf_api.db.guard.manifest import IDEMPOTENCY_SCHEMA
from oaf_api.internal_app import build_internal_app, m01_context_resolver
from oaf_api.m01_identity.resolver import PostgresContextResolver
from oaf_api.m02_tenancy.outbox import TenancyOutbox
from oaf_api.settings import Settings

from .conftest import Install, admin

SERVICE = "oaf-auth"
SERVICE_TOKEN = "probe-service-token-0123456789"
TENANT_TABLE = "oaf.oaf_internal_idempotency"
INSTALLATION_TABLE = "oaf.oaf_internal_idempotency_installation"


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


# ------------------------------------------------------------------------------ a probe contract


class RecordRequest(BaseModel):
    note: str


class RecordResponse(BaseModel):
    run: int
    note: str


@contract(module="m99_probe", major=1)
class ProbeContract(Protocol):
    @operation(
        callers=frozenset({SERVICE}),
        kinds=frozenset({"session"}),
        mutating=True,
        errors=(),
    )
    async def record(self, request: RecordRequest) -> RecordResponse: ...

    @operation(callers=frozenset({SERVICE}), kinds=None, mutating=True, errors=())
    async def record_for_installation(self, request: RecordRequest) -> RecordResponse: ...


class Probe:
    """Counts its runs. Each run returns a different ``run``, so a replayed response is visible."""

    def __init__(self) -> None:
        self.runs = 0

    async def record(self, request: RecordRequest) -> RecordResponse:
        self.runs += 1
        return RecordResponse(run=self.runs, note=request.note)

    async def record_for_installation(self, request: RecordRequest) -> RecordResponse:
        self.runs += 1
        return RecordResponse(run=self.runs, note=request.note)


class StubTenancy:
    """M2's one read the resolver makes, until oaf-api#123. Every tenant is active."""

    async def get_tenant_state(self, ctx: TenantContext) -> TenantState:
        return TenantState(
            id=ctx.tenant_id,
            name="planted",
            state="active",
            kind="standard",
            is_publisher=False,
            has_parent=False,
            purge_after=None,
        )

    async def delegation_actions(self, ctx: TenantContext) -> frozenset[str]:
        return frozenset()


# --------------------------------------------------------------------------------- the test setup


class Caller:
    """One seeded session credential, and the headers an internal call forwards for it."""

    def __init__(self, tenant: str, credential_hash: str) -> None:
        self.tenant = tenant
        self.credential_hash = credential_hash

    def headers(self, key: str) -> dict[str, str]:
        return {
            AUTHORIZATION: f"Service {SERVICE_TOKEN}",
            ON_BEHALF_OF: f"{self.credential_hash};{self.tenant}",
            SOURCE: "ui",
            IDEMPOTENCY_KEY: key,
        }


class Setup:
    def __init__(self, install: Install, database: str) -> None:
        self.su = admin(database)
        self.engine: AsyncEngine = create_engine(install.url("oaf_app", database))
        self.probe = Probe()
        resolver = PostgresContextResolver(
            self.engine,
            StubTenancy(),
            tenancy_events=TenancyOutbox(self.engine),
            # Not polled here (``cache_refresh_for=None``), so no events login.
            events_engine=None,
            ttl=0.0,
        )
        self.app = build_internal_app(
            Settings(database_url=None, database_password_file=None, env="dev"),
            engine=self.engine,
            context_resolver=m01_context_resolver(resolver),
            # Routing and credential forwarding are under test here, not the cache polls.
            cache_refresh_for=None,
        )
        self.app.state.internal.mount("m99_probe", 1, self.probe, ProbeContract)
        self.su.execute(
            "INSERT INTO oaf.service_identities (service, token_hash) VALUES (%s, %s)",
            (SERVICE, _sha256(SERVICE_TOKEN)),
        )

    def tenant(self) -> str:
        tenant = new_id("ten")
        self.su.execute(
            "INSERT INTO oaf.tenant_links (tenant_id, state) VALUES (%s, 'active')",
            (to_uuid(tenant, "ten"),),
        )
        return tenant

    def caller(self, tenant: str, *, user: uuid.UUID | None = None) -> Caller:
        """A live ``session`` credential of a real user in ``tenant``, as oaf-auth would hold."""
        if user is None:
            email = f"{new_id('usr')}@example.com"
            row = self.su.execute(
                "INSERT INTO m01_identity.users (email, name, email_verified_at) "
                "VALUES (%s, 'probe', now()) RETURNING id",
                (email,),
            ).fetchone()
            assert row is not None
            user = row[0]
            self.su.execute(
                "INSERT INTO oaf.memberships (user_id, tenant_id, role) VALUES (%s, %s, 'owner')",
                (user, to_uuid(tenant, "ten")),
            )
        value = f"oafs_ten_{uuid.uuid4().hex}{uuid.uuid4().hex}"
        digest = _sha256(value)
        self.su.execute(
            "INSERT INTO oaf.credentials (hash, tenant_id, kind, subject_id, auth_time, "
            "auth_method, expires_at) "
            "VALUES (%s, %s, 'session', %s, now(), 'password', now() + interval '15 minutes')",
            (digest, to_uuid(tenant, "ten"), user),
        )
        return Caller(tenant, digest)

    def user_of(self, caller: Caller) -> uuid.UUID:
        row = self.su.execute(
            "SELECT subject_id FROM oaf.credentials WHERE hash = %s", (caller.credential_hash,)
        ).fetchone()
        assert row is not None
        return row[0]

    def rows(self, table: str) -> list[tuple[str, ...]]:
        """Every stored call in ``table``. The no-tenant table records no actor, so that column
        is read only from the tenant one rather than assumed on both."""
        columns = "key, actor_id, request_hash" if table == TENANT_TABLE else "key, request_hash"
        return [
            tuple(r)
            for r in self.su.execute(  # type: ignore[arg-type]
                f"SELECT {columns} FROM {table} ORDER BY 1"
            ).fetchall()
        ]

    def client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            transport=httpx.ASGITransport(app=self.app), base_url="http://internal.test"
        )

    async def close(self) -> None:
        await self.engine.dispose()
        self.su.close()


@pytest.fixture
async def setup(install: Install, fresh_db: str) -> AsyncIterator[Setup]:
    s = Setup(install, fresh_db)
    try:
        yield s
    finally:
        await s.close()


async def _call(
    setup: Setup, caller: Caller, *, key: str, note: str, path: str = "record"
) -> httpx.Response:
    async with setup.client() as client:
        return await client.post(
            f"/internal/m99_probe/v1/{path}",
            headers=caller.headers(key),
            json={"note": note},
        )


# --------------------------------------------------------------------------- the issue's three


async def test_idempotency_key_never_replays_across_tenants(setup: Setup) -> None:
    """Tenant A and tenant B use the same key and the same body; B's handler runs and B gets B's
    own response. The tenant is part of the key, so a stored row never crosses the wall."""
    a = setup.caller(setup.tenant())
    b = setup.caller(setup.tenant())
    assert a.tenant != b.tenant

    first = await _call(setup, a, key="same-key", note="same-body")
    assert first.status_code == 200, first.text
    assert first.json() == {"run": 1, "note": "same-body"}

    second = await _call(setup, b, key="same-key", note="same-body")
    assert second.status_code == 200, second.text
    # B's handler ran: a replay of A's row would have answered run=1.
    assert second.json() == {"run": 2, "note": "same-body"}
    assert setup.probe.runs == 2

    # One row per tenant, both under the one key.
    keys = setup.rows(TENANT_TABLE)
    assert len(keys) == 2
    assert {k for k, _actor, _hash in keys} == {"same-key"}


async def test_idempotency_same_tenant_other_actor_is_mismatch(setup: Setup) -> None:
    """One tenant, one key, one body, two different users: the second is refused rather than
    handed the first user's response."""
    tenant = setup.tenant()
    first_user = setup.caller(tenant)
    other_user = setup.caller(tenant)
    assert setup.user_of(first_user) != setup.user_of(other_user)

    ran = await _call(setup, first_user, key="shared-key", note="same-body")
    assert ran.status_code == 200, ran.text

    refused = await _call(setup, other_user, key="shared-key", note="same-body")
    assert refused.status_code == 422, refused.text
    assert refused.json()["error"]["code"] == "request.idempotency_mismatch"
    # The handler did not run a second time, and no second row was written.
    assert setup.probe.runs == 1
    assert len(setup.rows(TENANT_TABLE)) == 1


async def test_retry_after_lost_response_runs_once(setup: Setup) -> None:
    """The caller's first response is lost, so it retries with the same key and the same body.
    The handler runs once and the retry is answered from the stored row."""
    caller = setup.caller(setup.tenant())

    first = await _call(setup, caller, key="retry-me", note="the-work")
    assert first.status_code == 200, first.text
    assert setup.probe.runs == 1

    # The same key and body again: what a retry after a timeout, a lost reply or a restart sends.
    retry = await _call(setup, caller, key="retry-me", note="the-work")
    assert retry.status_code == 200, retry.text
    assert retry.json() == first.json(), "the retry was not answered from the stored response"
    assert setup.probe.runs == 1, "the handler ran twice: the mutation happened twice"
    assert len(setup.rows(TENANT_TABLE)) == 1


# --------------------------------------------------------- the rest of the adapter's claims, here


async def test_a_different_body_under_the_same_key_is_a_mismatch(setup: Setup) -> None:
    caller = setup.caller(setup.tenant())
    assert (await _call(setup, caller, key="k", note="first")).status_code == 200

    refused = await _call(setup, caller, key="k", note="second")
    assert refused.status_code == 422, refused.text
    assert refused.json()["error"]["code"] == "request.idempotency_mismatch"
    assert setup.probe.runs == 1


async def test_a_mutating_call_without_a_key_is_refused(setup: Setup) -> None:
    caller = setup.caller(setup.tenant())
    headers = caller.headers("unused")
    del headers[IDEMPOTENCY_KEY]
    async with setup.client() as client:
        reply = await client.post(
            "/internal/m99_probe/v1/record", headers=headers, json={"note": "x"}
        )
    assert reply.status_code == 400, reply.text
    assert reply.json()["error"]["code"] == "request.validation"
    assert setup.probe.runs == 0


async def test_a_no_tenant_call_is_deduplicated_in_the_installation_table(setup: Setup) -> None:
    """The no-tenant half: it takes no credential, its rows carry no tenant, and a retry is
    answered from the installation table."""
    headers = {
        AUTHORIZATION: f"Service {SERVICE_TOKEN}",
        IDEMPOTENCY_KEY: "install-key",
    }
    async with setup.client() as client:
        first = await client.post(
            "/internal/m99_probe/v1/record_for_installation",
            headers=headers,
            json={"note": "once"},
        )
        retry = await client.post(
            "/internal/m99_probe/v1/record_for_installation",
            headers=headers,
            json={"note": "once"},
        )
    assert first.status_code == 200, first.text
    assert retry.json() == first.json()
    assert setup.probe.runs == 1
    assert len(setup.rows(INSTALLATION_TABLE)) == 1
    # It is the no-tenant table that holds it: nothing was written behind the wall.
    assert setup.rows(TENANT_TABLE) == []


async def test_the_listener_binds_this_callees_idempotency_schema(setup: Setup) -> None:
    """The seam that stops a later task mounting an undeduplicated mutating operation."""
    assert setup.app.state.internal.mounted == ["m99_probe/v1"]
    assert IDEMPOTENCY_SCHEMA == "oaf"
    # Every mutating operation's rows landed in this schema's tables, which is the only proof
    # that the bound schema is the one the migration built.
    caller = setup.caller(setup.tenant())
    assert (await _call(setup, caller, key="where", note="n")).status_code == 200
    assert len(setup.rows(TENANT_TABLE)) == 1


async def test_a_revoked_credential_is_refused_and_writes_no_row(setup: Setup) -> None:
    caller = setup.caller(setup.tenant())
    setup.su.execute(
        "UPDATE oaf.credentials SET revoked = true WHERE hash = %s", (caller.credential_hash,)
    )
    reply = await _call(setup, caller, key="revoked", note="n")
    assert reply.status_code == 401, reply.text
    assert setup.probe.runs == 0
    assert setup.rows(TENANT_TABLE) == []


async def test_an_unknown_service_token_is_refused_before_the_handler(setup: Setup) -> None:
    caller = setup.caller(setup.tenant())
    headers = caller.headers("k")
    headers[AUTHORIZATION] = "Service not-a-real-token"
    async with setup.client() as client:
        reply = await client.post(
            "/internal/m99_probe/v1/record", headers=headers, json={"note": "x"}
        )
    assert reply.status_code == 401, reply.text
    assert setup.probe.runs == 0
