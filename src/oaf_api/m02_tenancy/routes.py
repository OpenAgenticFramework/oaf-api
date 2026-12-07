# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M2's public routes (contract M02 section 3). The paths, methods and operationIds are that
table's; nothing here invents one.

**No request names the tenant it acts in.** The two path parameters that carry a tenant id --
``{buyer_id}`` and ``{workspace_id}`` -- address a tenant *as an object the caller administers*,
never as where the call acts: a publisher call acts in the publisher's own tenant and an operator
call in no tenant. Each of those operationIds passes ``check_openapi`` only because it is on the
explicit allowlist in the contracts README (ruling R9), and the service verifies the target against
the caller's own authority row rather than trusting the path.

**Two checks, and they are not the same check.** The credential *kind* a route admits is the
contract's own column, refused here with ``auth.credential_kind_not_accepted``; the caller's *role*
is M1's, checked with ``authorize`` on the operation's ``ActionSpec``. ``getCurrentTenant`` is the
one route where they come apart: a ``run`` or ``delegation`` credential reads it **by its kind, not
by role** (ruled 2026-11-01), because neither has a membership to carry one.

**The operator's four routes** answer ``WorkspaceSummary`` -- id, name, kind, state, created_at --
which is section 3's response and the 2026-10-31 ruling that the operator's view of a workspace is
lifecycle only. They are authorised by ``require_operator`` and declare no action.

**The deletion routes** (oaf-api#125): ``deleteCurrentTenant`` and ``deleteBuyerTenant`` are
``tenancy.delete`` (owner); ``restoreCurrentTenant`` declares **no action** (section 3, ruled
2026-11-01): it is admitted only by the owner's restore session, because a deleted tenant's normal
sessions are gone, so ``authorize`` -- which refuses every write in a tenant that is not active --
would refuse the one call that exists to bring it back. The route checks the kind; A63 checks that
the session's subject is an owner, and the service answers ``auth.forbidden`` for one that is not.

**The support-grant and delegation routes** (oaf-api#138) check the credential kind here, before
any read, and leave the role to the service: the service refuses a suspended caller with
``tenant.suspended`` *before* it calls ``authorize``, because ``authorize`` refuses every write in a
suspended tenant with ``auth.forbidden``, and checking the role here first would answer that
instead of the code section 3 names. ``createDelegationToken`` returns the token in clear, once
(``DelegationTokenOnce``).

**Absent here, deliberately:** ``updateCurrentTenant``, which cannot be built in this task at all
-- see ``install_tenancy``.
"""

from datetime import datetime, timedelta
from typing import Annotated, Literal, Protocol, Self

from fastapi import APIRouter, Depends, Query
from oaf_kernel.context import TenantContext, current_context
from oaf_kernel.contracts.m02_tenancy import (
    BuyerCreated,
    DelegationToken,
    SupportAction,
    SupportGrant,
    TenantExport,
    TenantState,
    TenantStateName,
    WorkspaceSummary,
)
from oaf_kernel.errors import ApiError
from oaf_kernel.pagination import Page, PageParams, page_params
from pydantic import BaseModel, ConfigDict, Field, model_validator

from oaf_api.m02_tenancy.access import GrantState
from oaf_api.m02_tenancy.service import OperatorTenantState, PostgresTenancy
from oaf_api.m12_outside_doors.gateway import ApiGateway

Ctx = Annotated[TenantContext, Depends(current_context)]
Params = Annotated[PageParams, Depends(page_params)]

# The credential kinds each route admits, from section 3's own column. Written as three sets rather
# than one, because the operations genuinely differ: ``getCurrentTenant`` admits four kinds, the
# buyer routes admit two, and the exports and the operator routes admit a session only. Collapsing
# them would quietly widen the narrow ones.
READ_TENANT_KINDS: frozenset[str] = frozenset({"session", "api_key", "run", "delegation"})
TENANT_KINDS: frozenset[str] = frozenset({"session", "api_key"})
OWNER_KINDS: frozenset[str] = frozenset({"session"})

# operationId -> the action M1 checks for it (section 3's Actions table).
OPERATION_ACTIONS: dict[str, str] = {
    "getCurrentTenant": "tenancy.read",
    "listBuyerTenants": "tenancy.read",
    "getBuyerTenant": "tenancy.read",
    "createBuyerTenant": "tenancy.manage",
    "suspendBuyerTenant": "tenancy.manage",
    "reactivateBuyerTenant": "tenancy.manage",
    "createTenantExport": "tenancy.export",
    "getTenantExport": "tenancy.export",
    "deleteCurrentTenant": "tenancy.delete",
    "deleteBuyerTenant": "tenancy.delete",
}
# The support-grant and delegation routes (oaf-api#138): section 3's kinds column. The role is the
# service's to check (module docstring), against the action named in its own docstring.
GRANT_ROUTE_KINDS: dict[str, frozenset[str]] = {
    "requestSupportGrant": TENANT_KINDS,
    "listRequestedSupportGrants": TENANT_KINDS,
    "listSupportGrants": TENANT_KINDS,
    "approveSupportGrant": OWNER_KINDS,
    "rejectSupportGrant": OWNER_KINDS,
    "revokeSupportGrant": TENANT_KINDS,
    "createDelegationToken": TENANT_KINDS,
}
# The kinds that read getCurrentTenant by kind alone, with no role behind them to check.
BY_KIND_ONLY: frozenset[str] = frozenset({"run", "delegation"})


class Authorizes(Protocol):
    """The permission check, M1's. Named by module number rather than by its package, because the
    database-access lint reads every name in this file and would take the package path for a
    reference to another module's schema (oaf-kernel#56)."""

    async def authorize(self, ctx: TenantContext, action: str) -> None: ...


class RequiresOperator(Protocol):
    """M1's ``require_operator``: the authorisation of the four operator routes."""

    async def require_operator(
        self, ctx: TenantContext, *, recent_second_factor: bool = True
    ) -> None: ...


class BuyerTenantPage(Page[TenantState]):
    """``listBuyerTenants``'s response.

    A named subclass, not ``Page[TenantState]`` inline: FastAPI names a schema after its model
    class, and a generic alias becomes ``Page_TenantState_``, which the kernel's schema-name rule
    refuses as not PascalCase. These are the public document's first paged responses, so there was
    no existing name to follow.

    The title is set explicitly as well. A subclass that adds no field of its own is collapsed
    back onto the generic's computed name, so the subclass alone was not enough -- measured: the
    workspace page got its own name and this one did not.
    """

    model_config = ConfigDict(title="BuyerTenantPage")


class WorkspaceSummaryPage(Page[WorkspaceSummary]):
    """``listWorkspacesForOperator``'s response. Named for the same reason as the page above."""

    model_config = ConfigDict(title="WorkspaceSummaryPage")


class BuyerApiKeyOnce(BaseModel):
    """The buyer's first API key as ``createBuyerTenant`` returns it: **the value in clear**.

    This is the one response in the module that carries a credential, and it needs its own model to
    do it. The contract's ``BuyerApiKey`` holds the value as a ``SecretStr``, which serialises to
    ``**********`` -- correct for every other use of that type and fatal here, because ruling R16
    says the publisher receives a buyer key *only* from this operation and *once*. Measured before
    this existed: the route returned ``"value": "**********"``, and the generated document marked
    the field ``writeOnly: true`` -- the API's own description of the field said it is never
    returned. There is no second chance to recover from that:
    ``test_publisher_cannot_mint_buyer_key_after_creation`` is the proof the definer refuses a
    second mint.

    Rule 6 of this repository is that no secret value is returned. R16 is the one exception the
    contract states, so this is the one place that unwraps one -- deliberately, named for what it
    does, and nowhere else. The value is not logged, not audited and not put in an event: the
    suite's ``test_create_buyer_returns_its_api_key_once`` checks the key does not appear in the
    events, the audit or any other read, and it is deselected here only for a clock defect
    (oaf-kernel#68), not for that half.
    """

    model_config = ConfigDict(title="BuyerApiKeyOnce")

    api_key_id: str
    value: str
    role: Literal["admin"]
    expires_at: datetime


class BuyerCreatedResponse(BaseModel):
    """``createBuyerTenant``'s response: the new buyer, and its first key shown once."""

    model_config = ConfigDict(title="BuyerCreatedResponse")

    tenant: TenantState
    api_key: BuyerApiKeyOnce


def _created(created: BuyerCreated) -> BuyerCreatedResponse:
    """The service's ``BuyerCreated`` as the route returns it, with the key unwrapped.

    Field by field rather than by unpacking, so that a field added to either model has to be
    added here too instead of quietly disappearing from the one response that cannot be repeated.
    """
    return BuyerCreatedResponse(
        tenant=created.tenant,
        api_key=BuyerApiKeyOnce(
            api_key_id=created.api_key.api_key_id,
            value=created.api_key.value.get_secret_value(),
            role=created.api_key.role,
            expires_at=created.api_key.expires_at,
        ),
    )


class BuyerCreate(BaseModel):
    """``createBuyerTenant``'s body. No field names a tenant: the parent is the caller's."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=200)
    default_language: Literal["en", "es"] = "en"


class SuspensionReason(BaseModel):
    """``suspendBuyerTenant``'s and ``suspendWorkspaceAsOperator``'s body."""

    model_config = ConfigDict(extra="forbid")

    reason: str | None = Field(default=None, max_length=500)


class DeletionConfirmation(BaseModel):
    """``deleteCurrentTenant``'s body: the workspace's name, typed by the owner.

    Compared by A62 after trimming surrounding whitespace, and exactly otherwise (phase 1 Review
    Focus 5), so no length floor here: an empty name is a name that does not match, and answering
    it ``tenant.confirmation_mismatch`` is more useful than a validation error. The ceiling only
    bounds the input; a workspace name is at most 200 characters.
    """

    model_config = ConfigDict(extra="forbid")

    confirm_name: str = Field(max_length=500)


class PublisherStatus(BaseModel):
    """``setWorkspacePublisherStatus``'s body (ruling R16)."""

    model_config = ConfigDict(extra="forbid")

    is_publisher: bool


class SupportGrantPage(Page[SupportGrant]):
    """``listRequestedSupportGrants``'s and ``listSupportGrants``'s response, named as the other
    pages are."""

    model_config = ConfigDict(title="SupportGrantPage")


class SupportGrantRequest(BaseModel):
    """``requestSupportGrant``'s body. No field names a tenant: the buyer is the path's, verified
    against the caller's own parent link by A67. More than 24 hours is A67's
    ``tenant.grant_duration_too_long``, so the bound here only keeps the number sane."""

    model_config = ConfigDict(extra="forbid")

    actions: list[SupportAction] = Field(min_length=1, max_length=3)
    duration_hours: int = Field(ge=1, le=8760)
    reason: str = Field(min_length=1, max_length=2000)


class DelegationTokenRequest(BaseModel):
    """``createDelegationToken``'s body: exactly one of an installation or a support grant."""

    model_config = ConfigDict(extra="forbid")

    installation_id: str | None = Field(default=None, max_length=80)
    support_grant_id: str | None = Field(default=None, max_length=80)
    actions: list[str] = Field(min_length=1, max_length=11)

    @model_validator(mode="after")
    def _exactly_one(self) -> Self:
        if (self.installation_id is None) == (self.support_grant_id is None):
            raise ValueError("exactly one of installation_id and support_grant_id")
        return self


class DelegationTokenOnce(BaseModel):
    """``createDelegationToken``'s response: **the token in clear, once** (section 3).

    The contract's ``DelegationToken`` holds it as a ``SecretStr``, which serialises masked, so
    this is the one place the route unwraps it, as ``BuyerApiKeyOnce`` does for the buyer key. It
    is not logged, audited or put in an event; no read returns it again.
    """

    model_config = ConfigDict(title="DelegationTokenOnce")

    token: str
    delegation_id: str
    buyer_id: str
    actions: list[str]
    expires_at: datetime


def _token_once(issued: DelegationToken) -> DelegationTokenOnce:
    return DelegationTokenOnce(
        token=issued.token.get_secret_value(),
        delegation_id=issued.delegation_id,
        buyer_id=issued.buyer_id,
        actions=sorted(issued.actions),
        expires_at=issued.expires_at,
    )


def _summary(state: OperatorTenantState) -> WorkspaceSummary:
    """The operator's row: the five columns and no sixth.

    Built by naming each field rather than by dumping the state, so a field added to
    ``TenantState`` later cannot arrive in an operator's response without somebody deciding that
    it should.
    """
    return WorkspaceSummary(
        id=state.id,
        name=state.name,
        kind=state.kind,
        state=state.state,
        created_at=state.created_at,
    )


def tenancy_router(
    tenancy: PostgresTenancy, authorizer: Authorizes, operator: RequiresOperator
) -> APIRouter:
    """Section 3's tenant and operator routes, for the gateway to mount under ``/v1``."""
    router = APIRouter(tags=["tenancy"])

    async def admit(ctx: TenantContext, operation: str, kinds: frozenset[str]) -> None:
        """The credential kind, then the role. In that order, because a kind the operation does
        not admit is not a permission question and a 403 about the caller's role would describe
        the wrong fault."""
        if ctx.credential not in kinds:
            raise ApiError("auth.credential_kind_not_accepted", status=403)
        if ctx.credential in BY_KIND_ONLY and operation == "getCurrentTenant":
            return  # ruled 2026-11-01: read by kind, with no membership to carry a role
        await authorizer.authorize(ctx, OPERATION_ACTIONS[operation])

    # --- the caller's own workspace -------------------------------------------------------------

    @router.get("/tenant", operation_id="getCurrentTenant", response_model=TenantState)
    async def get_current_tenant(ctx: Ctx) -> TenantState:
        await admit(ctx, "getCurrentTenant", READ_TENANT_KINDS)
        return await tenancy.get_tenant_state(ctx)

    @router.post("/tenant/exports", operation_id="createTenantExport", response_model=TenantExport)
    async def create_tenant_export(ctx: Ctx) -> TenantExport:
        await admit(ctx, "createTenantExport", OWNER_KINDS)
        return await tenancy.start_export(ctx)

    @router.get(
        "/tenant/exports/{export_id}",
        operation_id="getTenantExport",
        response_model=TenantExport,
    )
    async def get_tenant_export(
        ctx: Ctx, export_id: Annotated[str, Field(max_length=80)]
    ) -> TenantExport:
        await admit(ctx, "getTenantExport", OWNER_KINDS)
        return await tenancy.get_export(ctx, export_id)

    @router.post("/tenant/deletion", operation_id="deleteCurrentTenant", response_model=TenantState)
    async def delete_current_tenant(ctx: Ctx, body: DeletionConfirmation) -> TenantState:
        """The owner deletes the workspace; the 30-day grace starts (section 2's deletion)."""
        await admit(ctx, "deleteCurrentTenant", OWNER_KINDS)
        return await tenancy.delete_current_tenant(ctx, body.confirm_name)

    @router.post(
        "/tenant/restoration", operation_id="restoreCurrentTenant", response_model=TenantState
    )
    async def restore_current_tenant(ctx: Ctx) -> TenantState:
        """The owner undoes the deletion inside the grace, signed in through its restore session.

        No action and no ``authorize``: see the module docstring. The kind is the route's check;
        the owner is A63's.
        """
        if ctx.credential not in OWNER_KINDS:
            raise ApiError("auth.credential_kind_not_accepted", status=403)
        return await tenancy.restore_current_tenant(ctx)

    # --- the caller's buyers --------------------------------------------------------------------

    @router.post(
        "/buyer-tenants", operation_id="createBuyerTenant", response_model=BuyerCreatedResponse
    )
    async def create_buyer_tenant(ctx: Ctx, body: BuyerCreate) -> BuyerCreatedResponse:
        """The one operation that returns the id of a tenant that did not exist (ruling R9), and
        the only place a publisher ever receives a buyer key (rulings R16, R34).

        The response model is this module's, not the contract's: see ``BuyerApiKeyOnce`` for why
        the contract's own one cannot carry the key out.
        """
        await admit(ctx, "createBuyerTenant", TENANT_KINDS)
        return _created(await tenancy.create_buyer_tenant(ctx, body.name, body.default_language))

    @router.get("/buyer-tenants", operation_id="listBuyerTenants", response_model=BuyerTenantPage)
    async def list_buyer_tenants(
        ctx: Ctx,
        params: Params,
        state: Annotated[TenantStateName | None, Query()] = None,
    ) -> BuyerTenantPage:
        await admit(ctx, "listBuyerTenants", TENANT_KINDS)
        page = await tenancy.list_buyer_tenants(ctx, params, state)
        return BuyerTenantPage(items=page.items, next_cursor=page.next_cursor)

    @router.get(
        "/buyer-tenants/{buyer_id}", operation_id="getBuyerTenant", response_model=TenantState
    )
    async def get_buyer_tenant(
        ctx: Ctx, buyer_id: Annotated[str, Field(max_length=80)]
    ) -> TenantState:
        await admit(ctx, "getBuyerTenant", TENANT_KINDS)
        return await tenancy.get_buyer_tenant(ctx, buyer_id)

    @router.post(
        "/buyer-tenants/{buyer_id}/suspension",
        operation_id="suspendBuyerTenant",
        response_model=TenantState,
    )
    async def suspend_buyer_tenant(
        ctx: Ctx, buyer_id: Annotated[str, Field(max_length=80)], body: SuspensionReason
    ) -> TenantState:
        await admit(ctx, "suspendBuyerTenant", TENANT_KINDS)
        return await tenancy.suspend_buyer(ctx, buyer_id, body.reason)

    @router.post(
        "/buyer-tenants/{buyer_id}/reactivation",
        operation_id="reactivateBuyerTenant",
        response_model=TenantState,
    )
    async def reactivate_buyer_tenant(
        ctx: Ctx, buyer_id: Annotated[str, Field(max_length=80)]
    ) -> TenantState:
        await admit(ctx, "reactivateBuyerTenant", TENANT_KINDS)
        return await tenancy.reactivate_buyer(ctx, buyer_id)

    @router.delete(
        "/buyer-tenants/{buyer_id}", operation_id="deleteBuyerTenant", response_model=TenantState
    )
    async def delete_buyer_tenant(
        ctx: Ctx, buyer_id: Annotated[str, Field(max_length=80)]
    ) -> TenantState:
        """The publisher deletes one of its buyers, under its own credential (ruling R21)."""
        await admit(ctx, "deleteBuyerTenant", TENANT_KINDS)
        return await tenancy.delete_buyer_tenant(ctx, buyer_id)

    # --- support grants and delegations (oaf-api#138) -------------------------------------------

    def admit_kind(ctx: TenantContext, operation: str) -> None:
        """The kind only: see the module docstring for why the role is the service's here."""
        if ctx.credential not in GRANT_ROUTE_KINDS[operation]:
            raise ApiError("auth.credential_kind_not_accepted", status=403)

    @router.post(
        "/buyer-tenants/{buyer_id}/support-grants",
        operation_id="requestSupportGrant",
        response_model=SupportGrant,
    )
    async def request_support_grant(
        ctx: Ctx, buyer_id: Annotated[str, Field(max_length=80)], body: SupportGrantRequest
    ) -> SupportGrant:
        admit_kind(ctx, "requestSupportGrant")
        return await tenancy.request(
            ctx, buyer_id, body.actions, timedelta(hours=body.duration_hours), body.reason
        )

    @router.get(
        "/requested-support-grants",
        operation_id="listRequestedSupportGrants",
        response_model=SupportGrantPage,
    )
    async def list_requested_support_grants(ctx: Ctx, params: Params) -> SupportGrantPage:
        admit_kind(ctx, "listRequestedSupportGrants")
        page = await tenancy.list_for_publisher(ctx, params)
        return SupportGrantPage(items=page.items, next_cursor=page.next_cursor)

    @router.get(
        "/support-grants", operation_id="listSupportGrants", response_model=SupportGrantPage
    )
    async def list_support_grants(
        ctx: Ctx,
        params: Params,
        state: Annotated[GrantState | None, Query()] = None,
    ) -> SupportGrantPage:
        admit_kind(ctx, "listSupportGrants")
        page = await tenancy.list_for_buyer(ctx, params, state)
        return SupportGrantPage(items=page.items, next_cursor=page.next_cursor)

    @router.post(
        "/support-grants/{grant_id}/approval",
        operation_id="approveSupportGrant",
        response_model=SupportGrant,
    )
    async def approve_support_grant(
        ctx: Ctx, grant_id: Annotated[str, Field(max_length=80)]
    ) -> SupportGrant:
        admit_kind(ctx, "approveSupportGrant")
        return await tenancy.decide(ctx, grant_id, True)

    @router.post(
        "/support-grants/{grant_id}/rejection",
        operation_id="rejectSupportGrant",
        response_model=SupportGrant,
    )
    async def reject_support_grant(
        ctx: Ctx, grant_id: Annotated[str, Field(max_length=80)]
    ) -> SupportGrant:
        admit_kind(ctx, "rejectSupportGrant")
        return await tenancy.decide(ctx, grant_id, False)

    @router.post(
        "/support-grants/{grant_id}/revocation",
        operation_id="revokeSupportGrant",
        response_model=SupportGrant,
    )
    async def revoke_support_grant(
        ctx: Ctx, grant_id: Annotated[str, Field(max_length=80)]
    ) -> SupportGrant:
        admit_kind(ctx, "revokeSupportGrant")
        return await tenancy.revoke(ctx, grant_id)

    @router.post(
        "/delegation-tokens",
        operation_id="createDelegationToken",
        response_model=DelegationTokenOnce,
    )
    async def create_delegation_token(
        ctx: Ctx, body: DelegationTokenRequest
    ) -> DelegationTokenOnce:
        admit_kind(ctx, "createDelegationToken")
        return _token_once(
            await tenancy.issue_delegation_token(
                ctx,
                installation_id=body.installation_id,
                support_grant_id=body.support_grant_id,
                actions=body.actions,
            )
        )

    # --- the installation operator --------------------------------------------------------------

    async def admit_operator(ctx: TenantContext) -> None:
        """``require_operator`` only: these routes declare no action (section 3's Actions table).

        The kind is checked too, and by the definer as well, because an operator operation is a
        person's decision: ADR 0020 point 4 and A64-A66 both admit a session and nothing else.
        """
        if ctx.credential not in OWNER_KINDS:
            raise ApiError("auth.credential_kind_not_accepted", status=403)
        await operator.require_operator(ctx)

    @router.get(
        "/operator/workspaces",
        operation_id="listWorkspacesForOperator",
        response_model=WorkspaceSummaryPage,
    )
    async def list_workspaces_for_operator(
        ctx: Ctx,
        params: Params,
        state: Annotated[TenantStateName | None, Query()] = None,
    ) -> WorkspaceSummaryPage:
        await admit_operator(ctx)
        page = await tenancy.list_workspaces_for_operator(ctx, params, state)
        return WorkspaceSummaryPage(items=page.items, next_cursor=page.next_cursor)

    @router.post(
        "/operator/workspaces/{workspace_id}/suspension",
        operation_id="suspendWorkspaceAsOperator",
        response_model=WorkspaceSummary,
    )
    async def suspend_workspace_as_operator(
        ctx: Ctx, workspace_id: Annotated[str, Field(max_length=80)], body: SuspensionReason
    ) -> WorkspaceSummary:
        await admit_operator(ctx)
        return _summary(await tenancy.suspend_as_operator(ctx, workspace_id, body.reason))

    @router.post(
        "/operator/workspaces/{workspace_id}/reactivation",
        operation_id="reactivateWorkspaceAsOperator",
        response_model=WorkspaceSummary,
    )
    async def reactivate_workspace_as_operator(
        ctx: Ctx, workspace_id: Annotated[str, Field(max_length=80)]
    ) -> WorkspaceSummary:
        await admit_operator(ctx)
        return _summary(await tenancy.reactivate_as_operator(ctx, workspace_id))

    @router.put(
        "/operator/workspaces/{workspace_id}/publisher-status",
        operation_id="setWorkspacePublisherStatus",
        response_model=WorkspaceSummary,
    )
    async def set_workspace_publisher_status(
        ctx: Ctx, workspace_id: Annotated[str, Field(max_length=80)], body: PublisherStatus
    ) -> WorkspaceSummary:
        await admit_operator(ctx)
        return _summary(
            await tenancy.set_publisher_status_as_operator(ctx, workspace_id, body.is_publisher)
        )

    return router


def install_tenancy(
    gateway: ApiGateway,
    tenancy: PostgresTenancy,
    authorizer: Authorizes,
    operator: RequiresOperator,
) -> None:
    """Serve M2's routes through ``gateway``, which supplies the version prefix and the gate.

    Mounted rather than included, so no route here is reachable without a credential and none can
    drift out of the rate limits by being added some other way.

    **``updateCurrentTenant`` (``PATCH /v1/tenant``) is not here, and not by oversight.** Section 3
    specifies it and the Actions table lists it under ``tenancy.manage``, but there is nothing for
    it to call: section 2's ``Tenants`` declares no update operation, ``m02_tenancy.tenants`` grants
    the API login ``SELECT`` only, and A56-A69 contains no definer that writes a workspace's name or
    language. All three would have to change together, and two of them are a contract and a
    migration. Raised on oaf-api#123 rather than served as a route that answers 503, because a
    ``PATCH`` in the public document is a promise the API makes to the UI and the SDKs.
    """
    gateway.mount("m02_tenancy", tenancy_router(tenancy, authorizer, operator))
