# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The real M18 behind ``M18InternalHarness`` (oaf-kernel#181): ``FilesInternalV1`` called the way
``oaf-runner`` calls it, as service ``runner`` over the real internal listener, under a real ``run``
credential that M1's real resolver admits.

Everything below the listener is ``RealFilesHarness``: ``PostgresFiles`` over a migrated database,
M3's real vault for file keys and the link-signing key, and the real content routes for the
runner's ``PUT`` and ``GET`` of a link. On top of it:

* **the listener** is ``build_internal_app`` with M18 mounted by the production ``mount``,
  behind ``m01_context_resolver`` over a real ``PostgresContextResolver``. So the caller set, the
  credential kinds and the run the files belong to are decided by the kernel's adapter and M1,
  never by this harness;
* **the caller** is the kernel's typed ``internal_client`` with the ``runner`` service token, so the
  request and response models are the declaration's on both ends;
* **the callee runs in a context of its own** (``Callee``), as in another process: the suite binds
  the run's credential around each call, and an in-process ASGI app would otherwise inherit it.

``run_context`` answers one ``run`` credential per run, a real ``oaf.credentials`` row whose subject
is the run; ``revoke_run_credential`` revokes that row, as M1 does at run end.
"""

import asyncio
import contextvars
import hashlib
from pathlib import Path

import httpx
from fastapi import FastAPI
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m18_files import FilesInternalV1
from oaf_kernel.internal.http import internal_client
from pydantic import SecretStr

from oaf_api.internal_app import build_internal_app, m01_context_resolver
from oaf_api.m01_identity.resolver import PostgresContextResolver
from oaf_api.m02_tenancy.outbox import TenancyOutbox
from oaf_api.m18_files import internal as m18_internal
from oaf_api.settings import Settings
from tests.dbsupport import Install, admin
from tests.m18.harness import RealFilesHarness, StoreKind, _Tenancy

# Bare service identities (ADR 0020 point 3), as ``oaf.service_identities`` stores them: the one
# caller the declaration admits, and one it does not.
TOKENS = {
    "runner": "probe-runner-service-token-m18-0123456789",
    "orchestrator": "probe-orch-service-token-m18-0123456789",
    "triggers": "probe-triggers-service-token-m18-0123456789",
}
INTERNAL_BASE = "http://internal.test"


class _NoPinnedPackages:
    async def pinned_mount(self, ctx: TenantContext, package_digest: str) -> None:
        return None


class Callee(httpx.AsyncBaseTransport):
    """The listener in a context of its own, as in another process: nothing the caller bound
    leaks into the handler."""

    def __init__(self, app: FastAPI) -> None:
        self.inner = httpx.ASGITransport(app=app, raise_app_exceptions=False)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        call = self.inner.handle_async_request(request)
        return await asyncio.create_task(call, context=contextvars.Context())


class RealFilesInternalHarness(RealFilesHarness):
    def __init__(self, install: Install, database: str, root: Path, store: StoreKind) -> None:
        super().__init__(install, database, root, store)
        self._run_contexts: dict[tuple[str, str], TenantContext] = {}

    async def start(self) -> None:
        await super().start()
        with admin(self.database) as c:
            for service, token in TOKENS.items():
                c.execute(
                    "INSERT INTO oaf.service_identities (service, token_hash) VALUES (%s, %s)",
                    (service, hashlib.sha256(token.encode()).hexdigest()),
                )
        resolver = PostgresContextResolver(
            self.engine,
            _Tenancy(),
            # Nothing polls here: the listener's cache is not under test, and ``ttl=0`` keeps no
            # admission cached, so a revoked run credential is refused on the next call.
            tenancy_events=TenancyOutbox(self.engine),
            events_engine=None,
            ttl=0.0,
        )
        self.listener = build_internal_app(
            Settings(database_url=None, database_password_file=None, env="dev"),
            engine=self.engine,
            context_resolver=m01_context_resolver(resolver),
            cache_refresh_for=None,
        )
        # This suite is the run's files alone; package objects are ``M18PackageObjectsSuite``'s
        # (``tests/contract/test_m18_package_objects_real.py``), so no run here pins a package.
        m18_internal.mount(
            self.listener.state.internal,
            files=self.files,
            packages=_NoPinnedPackages(),
            objects=self.installation,
        )
        self._clients = {
            service: internal_client(
                FilesInternalV1, INTERNAL_BASE, SecretStr(token), transport=Callee(self.listener)
            )
            for service, token in TOKENS.items()
        }

    async def close(self) -> None:
        for client in self._clients.values():
            await client.aclose()  # type: ignore[attr-defined]
        await super().close()

    def internal(self, service: str = "runner") -> FilesInternalV1:
        return self._clients[service]

    async def run_context(self, tenant: str, run_id: str) -> TenantContext:
        key = (tenant, run_id)
        if key not in self._run_contexts:
            self._run_contexts[key] = await self._run_context(tenant, run_id)
        return self._run_contexts[key]

    async def revoke_run_credential(self, tenant: str, run_id: str) -> None:
        ctx = await self.run_context(tenant, run_id)
        with admin(self.database) as c:
            c.execute(
                "UPDATE oaf.credentials SET revoked = true WHERE hash = %s",
                (ctx.credential_hash.get_secret_value(),),
            )
