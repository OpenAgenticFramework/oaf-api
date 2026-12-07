# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A listener called the way ``oaf-runner`` calls it (oaf-kernel#185's box-start suites).

``build_internal_app`` behind ``m01_context_resolver`` over a real ``PostgresContextResolver``, so
the caller set, the credential kinds and the run a call belongs to are decided by the kernel's
adapter and M1, never by a harness. The caller is the kernel's typed ``internal_client`` with a
service token, and the callee runs in a context of its own (``Callee``), as in another process.

A harness mounts what it tests on ``listener.state.internal`` with the production ``mount`` and
asks ``client(protocol)`` for the caller.
"""

import hashlib
from typing import Any

from fastapi import FastAPI
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m02_tenancy import TenantState
from oaf_kernel.internal.http import internal_client
from pydantic import SecretStr
from sqlalchemy.ext.asyncio import AsyncEngine

from oaf_api.internal_app import build_internal_app, m01_context_resolver
from oaf_api.m01_identity.resolver import PostgresContextResolver
from oaf_api.m02_tenancy.outbox import TenancyOutbox
from oaf_api.settings import Settings
from tests.dbsupport import admin
from tests.m18.internal_harness import INTERNAL_BASE, Callee

__all__ = ["RUNNER_TOKENS", "RunnerListener"]

# Bare service identities (ADR 0020 point 3): the one caller these declarations admit, and one
# they do not.
RUNNER_TOKENS = {
    "runner": "probe-runner-service-token-185-0123456789",
    "orchestrator": "probe-orch-service-token-185-0123456789",
}


class _ActiveTenancy:
    """M2's state for the resolver: every tenant active (nothing here is about suspension)."""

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


class RunnerListener:
    """One internal app over ``engine``; ``client`` opens one typed caller per protocol and
    service, and ``close`` closes them."""

    def __init__(self, engine: AsyncEngine, database: str) -> None:
        with admin(database) as c:
            for service, token in RUNNER_TOKENS.items():
                c.execute(
                    "INSERT INTO oaf.service_identities (service, token_hash) VALUES (%s, %s) "
                    "ON CONFLICT DO NOTHING",
                    (service, hashlib.sha256(token.encode()).hexdigest()),
                )
        resolver = PostgresContextResolver(
            engine,
            _ActiveTenancy(),
            # ``ttl=0`` keeps no admission cached, so a revoked credential is refused next call.
            tenancy_events=TenancyOutbox(engine),
            events_engine=None,
            ttl=0.0,
        )
        self.app: FastAPI = build_internal_app(
            Settings(database_url=None, database_password_file=None, env="dev"),
            engine=engine,
            context_resolver=m01_context_resolver(resolver),
            cache_refresh_for=None,
        )
        self._clients: dict[tuple[type, str], Any] = {}

    def client(self, protocol: type, service: str = "runner") -> Any:
        key = (protocol, service)
        if key not in self._clients:
            contract: Any = protocol
            self._clients[key] = internal_client(
                contract,
                INTERNAL_BASE,
                SecretStr(RUNNER_TOKENS[service]),
                transport=Callee(self.app),
            )
        return self._clients[key]

    async def close(self) -> None:
        for client in self._clients.values():
            await client.aclose()
