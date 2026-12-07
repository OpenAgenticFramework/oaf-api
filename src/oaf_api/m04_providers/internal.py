# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M4's internal listener: the provider route a run's broker and worker read, and the broker's
usage of record.

``/internal/m04/v1/get_provider_route`` (ADR 0020; the thin slice, OpenAgenticFramework#246),
``/internal/m04/v1/record_usage`` (P2-G24; oaf-runner#4, oaf-kernel#150) and
``/internal/m04/v1/get_prices`` (the broker's running cost and max spend, oaf-kernel#187).
``oaf-runner``'s broker builds its route table from the answer (ruling R3), and
``oaf-orchestrator``'s worker asks for the route of each provider a run's frozen model may reach
before it starts the box. Both call under the run's own credential (ruling R2), which the
declaration's ``kinds={"run"}`` enforces in the adapter before this module is reached.

Implemented against the kernel's **declared** ``ProvidersInternalV1``, so the caller set, the kinds
and the response model come from the declaration and are not restated here. **A route carries no
key and no secret handle** (R22): it is the provider id, upstream base URL, wire protocol and
injection kind, and the key reaches the upstream request only through M3's
``credential_for_broker_provider``.
"""

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m04_providers import (
    GetPrices,
    GetProviderRoute,
    GetRunSpend,
    PriceAnswer,
    ProviderRoute,
    ProvidersInternalV1,
    RunSpend,
    UsageRecord,
    UsageRecordIn,
)
from oaf_kernel.db.scope import current_tenant_context
from oaf_kernel.errors import ApiError
from oaf_kernel.internal.contract import contract_id

from oaf_api.internal_app import InternalListener
from oaf_api.m04_providers.service import PostgresProviders

__all__ = ["ProvidersInternal", "mount"]


class ProvidersInternal:
    """``ProvidersInternalV1`` over the providers service this process already holds."""

    def __init__(self, providers: PostgresProviders) -> None:
        self._providers = providers

    async def get_provider_route(self, request: GetProviderRoute) -> ProviderRoute:
        """``provider.not_found`` for a provider this run's tenant does not have."""
        return await self._providers.get_provider_route(_calling_context(), request.provider_id)

    async def get_prices(self, request: GetPrices) -> PriceAnswer:
        """The broker's prices (oaf-kernel#187): the in-process ``get_prices`` under the forwarded
        run credential, so the tenant wall and the kinds are the service's. Another tenant's
        provider is ``provider.not_found``, as one that does not exist; an unknown or unpriced
        model of the run's own provider is ``price=None``."""
        price = await self._providers.get_prices(
            _calling_context(), request.provider_id, request.model_name
        )
        return PriceAnswer(price=price)

    async def get_run_spend(self, request: GetRunSpend) -> RunSpend:
        """The run's recorded calls and total cost (oaf-kernel#173): the in-process read, one
        call, under the forwarded credential, so the tenant wall and the kinds are the service's.
        ``usage.run_not_found`` when nothing is recorded for the run.

        Mounted with the kernel pin that declares it (oaf-kernel#181's pin bump): the kernel's
        ``mount_internal`` refuses an implementation missing a declared operation, so the
        listener cannot start without it."""
        return await self._providers.get_run_spend(_calling_context(), request.run_id)

    async def record_usage(self, request: UsageRecordIn) -> UsageRecord:
        """The broker's usage of record (P2-G24; oaf-runner#4): one row per LLM call from a box.

        The tenant is the forwarded run credential's, so a record lands in that tenant and a
        provider of another tenant is ``provider.not_found``. The **run** is checked: the
        record's ``run_id`` must be the forwarded credential's own run, and so must the run of a
        record already stored under the same ``call_id``. Either mismatch is ``auth.forbidden`` and
        nothing is written or returned -- a broker holding one run's credential cannot record
        usage against another run of the same tenant, nor read another run's record back by
        replaying its call id. The service makes both checks inside the write's transaction
        (``own_run_only``), against the run the database derives from the credential, never the
        context's actor, which for the meta assistant's run is its user (R12; oaf-api#562). In
        process, callers record for their own runs and do not ask for it; the wire is where a
        run's credential and the body it carries can disagree.

        ``call_id`` is the idempotency key: a retried record returns the stored one unchanged
        (``ON CONFLICT (tenant_id, call_id) DO NOTHING``), and spend limits are not looked at
        again.
        """
        return await self._providers.record_usage(_calling_context(), request, own_run_only=True)


def _calling_context() -> TenantContext:
    """The context the adapter resolved for this call; unset only outside the listener, where
    there is no credential to derive a tenant from, so it fails closed."""
    ctx = current_tenant_context.get()
    if ctx is None:  # pragma: no cover - the adapter binds this before a handler runs
        raise ApiError("platform.internal", status=500)
    return ctx


def mount(listener: InternalListener, *, providers: PostgresProviders) -> None:
    """Serve ``ProvidersInternalV1`` on an internal app's listener; the module and major come from
    the declaration's ``contract_id``."""
    identity = contract_id(ProvidersInternalV1)
    listener.mount(
        identity.module, identity.major, ProvidersInternal(providers), ProvidersInternalV1
    )
