# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The real M4 behind ``M04RunnerPricesHarness`` (oaf-kernel#187/#188): ``ProvidersInternalV1``'s
``get_prices`` called the way ``oaf-runner``'s broker calls it, as service ``runner`` over the real
internal listener, under a real credential that M1's real resolver admits.

Everything below the listener is ``RealProvidersHarness`` (``PostgresProviders`` over a migrated
database, the real vault, M1's real authorizer). On top of it, as for M18's runner files
(``tests/m18/internal_harness.py``): the listener is ``build_internal_app`` with M4 mounted by the
production ``mount``, behind ``m01_context_resolver``, so the caller set and the credential kinds
are decided by the kernel's adapter and M1, never by this harness; the caller is the kernel's typed
``internal_client`` with the ``runner`` service token; and the callee runs in a context of its own.
"""

import hashlib
from pathlib import Path

from oaf_kernel.contracts.m04_providers import ProvidersInternalV1
from oaf_kernel.internal.http import internal_client
from pydantic import SecretStr

from oaf_api.internal_app import build_internal_app, m01_context_resolver
from oaf_api.m01_identity.resolver import PostgresContextResolver
from oaf_api.m02_tenancy.outbox import TenancyOutbox
from oaf_api.m04_providers import internal as m04_internal
from oaf_api.settings import Settings
from tests.dbsupport import Install, admin
from tests.m04.harness import RealProvidersHarness
from tests.m18.harness import _Tenancy
from tests.m18.internal_harness import INTERNAL_BASE, Callee

#: The broker's bare service identity (ADR 0020 point 3), the one caller ``get_prices`` admits.
RUNNER_TOKEN = "probe-runner-service-token-m04-prices-0123456789"


class RealProvidersPricesHarness(RealProvidersHarness):
    def __init__(self, install: Install, database: str, key_dir: Path) -> None:
        super().__init__(install, database, key_dir)

    async def start(self) -> None:
        await super().start()
        with admin(self.database) as c:
            c.execute(
                "INSERT INTO oaf.service_identities (service, token_hash) VALUES (%s, %s)",
                ("runner", hashlib.sha256(RUNNER_TOKEN.encode()).hexdigest()),
            )
        resolver = PostgresContextResolver(
            self.engine,
            _Tenancy(),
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
        m04_internal.mount(self.listener.state.internal, providers=self.service)
        self._client = internal_client(
            ProvidersInternalV1,
            INTERNAL_BASE,
            SecretStr(RUNNER_TOKEN),
            transport=Callee(self.listener),
        )

    async def close(self) -> None:
        await self._client.aclose()  # type: ignore[attr-defined]
        await super().close()

    def internal(self) -> ProvidersInternalV1:
        return self._client
