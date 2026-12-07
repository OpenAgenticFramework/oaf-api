# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The internal listener (ADR 0020 point 1): ``POST /internal/<module>/v<major>/<operation>``.

A second ASGI app, served on its own port — ``OAF_INTERNAL_PORT`` (9000) declares which, and the
server binds it — never published outside the internal network. It is not the public gateway and
shares none of it: no CORS, no rate limits, no bearer credential. A caller is a **service**,
authenticated by ``Authorization: Service <token>`` against
``oaf.verify_service_token``, and it forwards the end user's credential as the
``(hash, tenant)`` pair in ``OAF-On-Behalf-Of`` — never a bearer value (ADR 0020 point 4). All of
that is the kernel's adapter; this module only builds the app and binds what is this repository's
to decide.

**No public route answers ``/internal/``.** ``create_app`` mounts its routers under ``/v1`` and
forwards two prefixes; nothing of it reaches this path space, and
``tests/test_internal_app.py`` holds that both ways round.

**Deduplication is bound here, once.** ``mount_internal`` deduplicates every mutating operation
against the two tables of ``oaf_kernel.internal.idempotency``, and it needs the schema holding
them. Passing that schema at each call site is a thing a later task can forget, and forgetting it
is not visible in a passing test — the kernel refuses to mount a mutating operation without it
(``ValueError``), so the failure is loud, but only if someone runs it. ``InternalListener.mount``
binds ``IDEMPOTENCY_SCHEMA`` for every contract mounted on this app, so oaf-api#120 and oaf-api#9
cannot mount an operation that is not deduplicated.

**What is mounted, and where.** This module builds the app and imports no module's contract; the
process factory ``app.create_internal_app`` mounts each one on ``app.state.internal``: M13's audit
and email operations (oaf-api#148) and M3's ``VaultInternalV1`` (oaf-api#281), which is how
``oaf-auth`` seals and opens a TOTP seed and reads a sign-in provider secret (R23).
"""

import logging
from collections.abc import AsyncIterator, Awaitable, Callable, Sequence
from contextlib import asynccontextmanager

from fastapi import FastAPI
from oaf_kernel.context import TenantContext
from oaf_kernel.errors import install_error_handler
from oaf_kernel.internal.http import ContextResolverFn, ForwardedCall, mount_internal
from oaf_kernel.logmask import MaskingFilter
from pydantic import SecretStr
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from oaf_api import health
from oaf_api.db.guard.manifest import IDEMPOTENCY_SCHEMA
from oaf_api.m01_identity.resolver import PostgresContextResolver, cache_refresh
from oaf_api.settings import Settings

logger = logging.getLogger(__name__)

__all__ = ["IDEMPOTENCY_SCHEMA", "InternalListener", "build_internal_app", "m01_context_resolver"]


def m01_context_resolver(resolver: PostgresContextResolver) -> ContextResolverFn:
    """M1's admission, for a credential forwarded as a pair rather than presented as a value.

    ``resolve_credential`` is M01 section 2's whole admission and is written for this case: it
    admits ``(hash, tenant)`` only when both agree with one live row, and refuses a suspended or
    deleted tenant. Until M2's reads are wired (oaf-api#123) it answers 503
    ``platform.unavailable``, exactly as the public path does — an internal call is never admitted
    without its tenant's state.

    The audit source is the one the caller forwarded in ``OAF-Source``, not the one M01's source
    table derives from the credential's kind: on an internal call the calling service states why
    the user is acting, and the kernel's adapter requires the returned context to carry back
    exactly what it was given.
    """

    async def resolve(conn: AsyncConnection, forwarded: ForwardedCall) -> TenantContext:
        ctx = await resolver.resolve_credential(forwarded.credential_hash, forwarded.tenant_id)
        return ctx.model_copy(update={"source": forwarded.source})

    return resolve


class InternalListener:
    """``mount_internal`` with this callee's engine, resolver and idempotency schema bound.

    One per internal app; reached as ``app.state.internal``. A module's task mounts its contract
    with ``mount(module, major, impl, protocol)`` and cannot forget deduplication.
    """

    def __init__(
        self,
        app: FastAPI,
        *,
        engine: AsyncEngine,
        context_resolver: ContextResolverFn,
        masking_filter: MaskingFilter | None = None,
    ) -> None:
        self._app = app
        self._engine = engine
        self._context_resolver = context_resolver
        self._masking_filter = masking_filter
        self.mounted: list[str] = []

    def mount(self, module: str, major: int, impl: object, protocol: type) -> None:
        """Serve every operation of ``protocol``, deduplicated against ``IDEMPOTENCY_SCHEMA``."""
        mount_internal(
            self._app,
            module,
            major,
            impl,
            protocol,
            engine=self._engine,
            context_resolver=self._context_resolver,
            masking_filter=self._masking_filter,
            idempotency_schema=IDEMPOTENCY_SCHEMA,
        )
        self.mounted.append(f"{module}/v{major}")


def build_internal_app(
    settings: Settings | None = None,
    *,
    engine: AsyncEngine,
    context_resolver: ContextResolverFn,
    cache_refresh_for: PostgresContextResolver | None,
    database_conninfo: SecretStr | None = None,
    masking_filter: MaskingFilter | None = None,
    dispose_engine: bool = False,
    startup: Sequence[Callable[[], Awaitable[None]]] = (),
    shutdown: Sequence[Callable[[], Awaitable[None]]] = (),
) -> FastAPI:
    """The internal listener's app. Contracts are mounted on ``app.state.internal``.

    ``engine`` and ``context_resolver`` are given rather than built here, so a process can share
    one engine and one admission cache with the API app beside it; ``app.create_internal_app`` is
    the factory that builds both from the settings. ``dispose_engine`` makes this app's shutdown
    dispose the engine, which only its owner should ask for. The app serves no document: these
    paths are not public API and the kernel's adapter leaves them out of the schema.

    ``cache_refresh_for`` is the resolver whose outbox polls this app's lifespan drives
    (oaf-api#145). It has **no default on purpose**: the admission cache is per process, so a
    process that omitted it would serve normally while invalidating nothing, and nothing about such
    a caller would look wrong. ``None`` says this app drives no polls: either the resolver is a fake
    with no cache, or it is a real one built with a zero expiry for a test about something else.
    Any process that serves real traffic from a cache passes that cache.

    ``startup`` runs in order before the app serves, and ``shutdown`` after it stops, before the
    engine is disposed: the process factory's own parts, such as M3's vault boot check and the
    engines it opened for M3's logins (oaf-api#281).
    """
    settings = settings or Settings()

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        # The declared port, not an observed one: the server chose the socket before this ran.
        logger.info(
            "internal listener ready, declared port %d, idempotency schema %s",
            settings.internal_port,
            IDEMPOTENCY_SCHEMA,
        )
        try:
            for start in startup:
                await start()
            async with cache_refresh(cache_refresh_for):
                yield
        finally:
            for stop in shutdown:
                await stop()
            if dispose_engine:
                await engine.dispose()

    app = FastAPI(
        title="OpenAgenticFramework internal",
        version=settings.version,
        lifespan=lifespan,
        openapi_url=None,
        docs_url=None,
        redoc_url=None,
    )
    app.state.settings = settings
    # This process's admission cache, or None when the resolver is a fake. Exposed like
    # ``state.gateway`` is on the API app: the lifespan drives its polls, and a caller that wants
    # to know whether this process invalidates has one place to look.
    app.state.admissions = cache_refresh_for
    # /readyz reads these two; the internal listener is ready only when its own login answers.
    app.state.database_conninfo = database_conninfo
    app.state.database_role = settings.database_role()
    install_error_handler(app)  # the request-id middleware and the one error shape
    app.state.internal = InternalListener(
        app, engine=engine, context_resolver=context_resolver, masking_filter=masking_filter
    )
    app.include_router(health.router)
    return app
