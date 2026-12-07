# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M4's public routes (contract M04 section 3). The paths, methods and operationIds are that
table's; nothing here invents one.

**No request names a tenant.** Every handler acts in the tenant the resolver derived from the
credential; ``{provider_id}`` names an object inside that tenant, so M4 adds no entry to the
contracts README's tenant-naming allowlist and ``check_openapi`` holds without one.

**Two checks, and they are not the same check.** The credential *kind* a route admits is the
contract's own column, refused with ``auth.credential_kind_not_accepted``; the caller's *role* is
M1's, checked with ``authorize`` on the action section 3 marks the route with — ``provider.read``
for the six reads, ``provider.manage`` (admin) for the eight writes. Both live in the service for
the twelve routes whose service method is a section 3 operation. The two exceptions are
``getProvider`` and ``listModels``, whose service methods are section 2b calls other modules make
in-service under a run or delegation credential and are **deliberately not role-checked** (ruled
2026-11-01); their routes carry the check, which is why it is here and not there.

**A key is write-only.** ``key`` is a ``SecretStr``, so the generated document marks it
``writeOnly`` and no response model in this file carries a key or a secret handle — a provider
answers ``has_key`` and nothing more (rules 6).
"""

from decimal import Decimal
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Query, Response
from oaf_kernel.context import TenantContext, current_context
from oaf_kernel.contracts.m04_providers import (
    MODEL_QUERY_MAX,
    AwsAccessKey,
    KeyTestResult,
    ModelDefaults,
    ModelDefaultsUpdate,
    ModelList,
    ModelListOrder,
    ModelRef,
    Provider,
    ProviderCreate,
    ProviderUpdate,
    ProviderWithTest,
    SpendLimit,
    SpendLimits,
)
from oaf_kernel.errors import ApiError
from oaf_kernel.pagination import Page, PageParams, page_params
from oaf_kernel.providers.types import Capability, ModelInfo
from pydantic import BaseModel, ConfigDict, Field, SecretStr

from oaf_api.m04_providers.service import READ, Authorizes, PostgresProviders
from oaf_api.m12_outside_doors.gateway import ApiGateway

Ctx = Annotated[TenantContext, Depends(current_context)]
Params = Annotated[PageParams, Depends(page_params)]
ProviderId = Annotated[str, Field(max_length=80)]

# The kinds the two routes whose check is here admit (section 3's own column). The other twelve
# are admitted by the service, from one table.
PUBLIC_KINDS: frozenset[str] = frozenset({"session", "api_key"})
# ``run`` is the assistant's on-behalf-of run (OpenAgenticFramework#653); M1 refuses a plain one.
LIST_MODELS_KINDS: frozenset[str] = frozenset({"session", "api_key", "delegation", "run"})


class ProviderPage(Page[Provider]):
    """``listProviders``'s response.

    A named subclass with an explicit title, not ``Page[Provider]`` inline: FastAPI names a schema
    after its model class and a generic alias becomes ``Page_Provider_``, which the kernel's
    schema-name rule refuses; a subclass that adds no field is collapsed back onto that computed
    name, so the title is needed too (the same measurement as M2's pages).
    """

    model_config = ConfigDict(title="ProviderPage")


class ModelPage(Page[ModelInfo]):
    """``listProviderModels`` and ``refreshProviderModels``'s response. ``listModels`` answers the
    contract's ``ModelList``, which adds to it (OpenAgenticFramework#653)."""

    model_config = ConfigDict(title="ModelPage")


class SpendLimitChange(BaseModel):
    """One limit as ``setSpendLimits`` takes it.

    The contract's ``SpendLimit`` written again for the request side, and not reused, because a
    model FastAPI sees in both a body and a response is split into ``SpendLimit-Input`` and
    ``SpendLimit-Output`` -- names the kernel's schema-name rule refuses as auto-generated. The
    split happens because ``amount`` is a ``Decimal``, which validates from a number or a string
    and serialises to a string, so the two schemas genuinely differ. Measured, not assumed:
    ``export_openapi.py --check`` reported all four names before this existed.

    ``extra="forbid"`` is what a request model wants anyway: a misspelled field is a 422 rather
    than a limit silently not set.
    """

    model_config = ConfigDict(extra="forbid")

    period: Literal["day", "month"]
    amount: Decimal = Field(gt=0)
    currency: Literal["USD"]


class SpendLimitsChange(BaseModel):
    """``setSpendLimits``'s body: at most one limit per period; ``[]`` removes them all."""

    model_config = ConfigDict(extra="forbid")

    limits: list[SpendLimitChange] = Field(default_factory=list)

    def to_contract(self) -> SpendLimits:
        return SpendLimits(
            limits=[
                SpendLimit(period=limit.period, amount=limit.amount, currency=limit.currency)
                for limit in self.limits
            ]
        )


class ProviderKeyChange(BaseModel):
    """``replaceProviderKey``'s body: the new key, and nothing else.

    Its own model rather than ``ProviderCreate``: replacing a key must not be a door through which
    a kind, a name or an address can also be changed.
    """

    model_config = ConfigDict(extra="forbid")

    key: SecretStr | AwsAccessKey


def providers_router(providers: PostgresProviders, authorizer: Authorizes) -> APIRouter:
    """Section 3's provider, model, defaults and spend-limit routes, mounted under ``/v1``."""
    router = APIRouter(tags=["providers"])

    async def admit(ctx: TenantContext, kinds: frozenset[str], action: str) -> None:
        """The credential kind, then the role. In that order, because a kind the operation does
        not admit is not a permission question and a 403 about the caller's role would describe
        the wrong fault."""
        if ctx.credential not in kinds:
            raise ApiError("auth.credential_kind_not_accepted", status=403)
        await authorizer.authorize(ctx, action)

    # --- providers -------------------------------------------------------------------------------

    @router.get("/providers", operation_id="listProviders", response_model=ProviderPage)
    async def list_providers(ctx: Ctx, params: Params) -> Page[Provider]:
        return await providers.list_providers(ctx, params)

    @router.post(
        "/providers",
        operation_id="createProvider",
        status_code=201,
        response_model=ProviderWithTest,
    )
    async def create_provider(ctx: Ctx, body: ProviderCreate) -> ProviderWithTest:
        """201 even when the key was rejected: the provider is stored ``failing`` and its test
        says why (M04 open question 3's default, ruled 2026-10-31)."""
        return await providers.create_provider(ctx, body)

    @router.get("/providers/{provider_id}", operation_id="getProvider", response_model=Provider)
    async def get_provider(ctx: Ctx, provider_id: ProviderId) -> Provider:
        await admit(ctx, PUBLIC_KINDS, READ)
        return await providers.get_provider(ctx, provider_id)

    @router.patch(
        "/providers/{provider_id}", operation_id="updateProvider", response_model=Provider
    )
    async def update_provider(ctx: Ctx, provider_id: ProviderId, body: ProviderUpdate) -> Provider:
        return await providers.update_provider(ctx, provider_id, body)

    @router.put(
        "/providers/{provider_id}/key",
        operation_id="replaceProviderKey",
        response_model=ProviderWithTest,
    )
    async def replace_provider_key(
        ctx: Ctx, provider_id: ProviderId, body: ProviderKeyChange
    ) -> ProviderWithTest:
        return await providers.replace_provider_key(ctx, provider_id, body.key)

    @router.post(
        "/providers/{provider_id}/test",
        operation_id="testProvider",
        response_model=KeyTestResult,
    )
    async def test_provider(ctx: Ctx, provider_id: ProviderId) -> KeyTestResult:
        return await providers.test_provider(ctx, provider_id)

    @router.delete("/providers/{provider_id}", operation_id="deleteProvider", status_code=204)
    async def delete_provider(ctx: Ctx, provider_id: ProviderId) -> Response:
        await providers.delete_provider(ctx, provider_id)
        return Response(status_code=204)

    # --- the catalogue ---------------------------------------------------------------------------

    @router.get(
        "/providers/{provider_id}/models",
        operation_id="listProviderModels",
        response_model=ModelPage,
    )
    async def list_provider_models(
        ctx: Ctx, provider_id: ProviderId, params: Params
    ) -> Page[ModelInfo]:
        return await providers.list_provider_models(ctx, provider_id, params)

    @router.post(
        "/providers/{provider_id}/models/refresh",
        operation_id="refreshProviderModels",
        response_model=ModelPage,
    )
    async def refresh_provider_models(ctx: Ctx, provider_id: ProviderId) -> Page[ModelInfo]:
        return await providers.refresh_provider_models(ctx, provider_id)

    @router.get("/models", operation_id="listModels", response_model=ModelList)
    async def list_models(
        ctx: Ctx,
        params: Params,
        capability: Annotated[
            Capability | None, Query(description="Keep only models with this capability.")
        ] = None,
        provider_id: Annotated[
            str | None, Query(max_length=80, description="Keep only this provider's models.")
        ] = None,
        model_name: Annotated[
            str | None, Query(max_length=1000, description="The exact, whole model name.")
        ] = None,
        q: Annotated[
            str | None,
            Query(
                max_length=MODEL_QUERY_MAX,
                description="Words: keep the models any of them is found in, by model name or by "
                "provider kind or name. It only filters.",
            ),
        ] = None,
        cheaper_than_provider_id: Annotated[
            str | None,
            Query(
                max_length=80,
                description="With `cheaper_than_model_name`: keep only models whose two rates are "
                "known, neither higher than that model's and at least one lower.",
            ),
        ] = None,
        cheaper_than_model_name: Annotated[
            str | None, Query(max_length=1000, description="With `cheaper_than_provider_id`.")
        ] = None,
        order: Annotated[
            ModelListOrder,
            Query(
                description="`listed`, or `price`: by input rate then output rate, unknown last. "
                "An order for reading, not a claim about cost."
            ),
        ] = "listed",
    ) -> ModelList:
        await admit(ctx, LIST_MODELS_KINDS, READ)
        if (cheaper_than_provider_id is None) != (cheaper_than_model_name is None):
            raise ApiError(
                "request.validation",
                status=400,
                details={"fields": ["cheaper_than_provider_id", "cheaper_than_model_name"]},
            )
        cheaper_than = None
        if cheaper_than_provider_id is not None and cheaper_than_model_name is not None:
            cheaper_than = ModelRef(
                provider_id=cheaper_than_provider_id, model_name=cheaper_than_model_name
            )
        return await providers.list_models(
            ctx,
            capability,
            params,
            provider_id=provider_id,
            model_name=model_name,
            q=q,
            cheaper_than=cheaper_than,
            order=order,
        )

    # --- settings --------------------------------------------------------------------------------

    @router.get(
        "/model-defaults",
        operation_id="getModelDefaults",
        response_model=ModelDefaults,
    )
    async def get_model_defaults(ctx: Ctx) -> ModelDefaults:
        return await providers.get_model_defaults(ctx)

    @router.put(
        "/model-defaults",
        operation_id="setModelDefaults",
        response_model=ModelDefaults,
    )
    async def set_model_defaults(ctx: Ctx, body: ModelDefaultsUpdate) -> ModelDefaults:
        return await providers.set_model_defaults(ctx, body)

    @router.get("/spend-limits", operation_id="getSpendLimits", response_model=SpendLimits)
    async def get_spend_limits(ctx: Ctx) -> SpendLimits:
        return await providers.get_spend_limits(ctx)

    @router.put("/spend-limits", operation_id="setSpendLimits", response_model=SpendLimits)
    async def set_spend_limits(ctx: Ctx, body: SpendLimitsChange) -> SpendLimits:
        """A soft limit warns and refuses nothing (M04 open question 4's default); ``[]`` removes
        every limit."""
        return await providers.set_spend_limits(ctx, body.to_contract())

    return router


def install_providers(
    gateway: ApiGateway, providers: PostgresProviders, authorizer: Authorizes
) -> None:
    """Serve M4's routes through ``gateway``, which supplies the version prefix and the gate.

    Mounted rather than included, so no route here is reachable without a credential and none can
    drift out of the rate limits by being added some other way.
    """
    gateway.mount("m04_providers", providers_router(providers, authorizer))
