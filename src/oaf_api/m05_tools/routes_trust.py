# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M5's trust policy routes (contract M05 section 3 *Trust policy*; ruling R15; oaf-api#41).

Every ``/v1/operator/…`` handler asks ``require_operator`` with a recent second factor first
(``auth.operator_required``), and each change then goes through a definer that refuses a
non-operator credential itself; every change is audited in the installation stream (R5).

``getRevocationList`` takes **no credential** (section 3: "none (public, signed)"): connected
installations fetch it, and it is safe to publish because it is signed by the root and holds key
ids only. It is mounted like every other route, so the gateway's per-address limit applies.
"""

from typing import Annotated, Self

from fastapi import APIRouter, Depends, Response
from fastapi import Path as PathParam
from oaf_kernel.context import TenantContext, current_context
from oaf_kernel.contracts.m05_tools import FINGERPRINT_PATTERN, ApprovedPublisher
from oaf_kernel.pagination import PageParams, page_params
from pydantic import BaseModel, ConfigDict, Field, model_validator

from oaf_api.m05_tools.routes_packages import OperatorGate
from oaf_api.m05_tools.trust import (
    ApprovedPublisherPage,
    PostgresTrustPolicy,
    RevocationList,
    TrustRootPage,
    TrustRootView,
)
from oaf_api.m12_outside_doors.gateway import ApiGateway

__all__ = ["install_trust_routes", "trust_router"]

Ctx = Annotated[TenantContext, Depends(current_context)]
Params = Annotated[PageParams, Depends(page_params)]
_PUBLISHER = r"^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$"


class ApprovePublisherRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", title="ApprovePublisherRequest")

    publisher: str = Field(pattern=_PUBLISHER)
    root_fingerprint: str = Field(pattern=FINGERPRINT_PATTERN)


class PinTrustRootRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", title="PinTrustRootRequest")

    fingerprint: str = Field(pattern=FINGERPRINT_PATTERN)
    name: str = Field(min_length=1, max_length=120)


class RevokePublisherKeyRequest(BaseModel):
    """Either ``key_id`` (and ``reason``): revoke a key on **this installation's** root, whose list
    is re-signed by M3; or ``root_fingerprint`` and ``revocation_list``: file the signed list of a
    **partner** root the operator pinned, verified against that root's key (oaf-api#466 round 2).
    Exactly one of the two."""

    model_config = ConfigDict(extra="forbid", title="RevokePublisherKeyRequest")

    key_id: str | None = Field(default=None, min_length=1, max_length=200)
    reason: str = Field(default="", max_length=500)
    root_fingerprint: str | None = Field(default=None, pattern=FINGERPRINT_PATTERN)
    revocation_list: str | None = Field(default=None, min_length=2, max_length=1_048_576)

    @model_validator(mode="after")
    def _one_form(self) -> Self:
        own = self.key_id is not None
        partner = self.root_fingerprint is not None or self.revocation_list is not None
        if own == partner or (
            partner and (self.root_fingerprint is None or self.revocation_list is None)
        ):
            raise ValueError("key_id, or root_fingerprint with revocation_list")
        return self


def trust_router(trust: PostgresTrustPolicy, operators: OperatorGate) -> APIRouter:
    router = APIRouter(tags=["trust"])

    async def operator(ctx: TenantContext) -> None:
        await operators.require_operator(ctx, recent_second_factor=True)

    @router.get(
        "/operator/approved-publishers",
        operation_id="listApprovedPublishers",
        response_model=ApprovedPublisherPage,
    )
    async def list_approved_publishers(ctx: Ctx, params: Params) -> ApprovedPublisherPage:
        await operator(ctx)
        return await trust.list_approved_publishers(ctx, params)

    @router.post(
        "/operator/approved-publishers",
        operation_id="approvePublisher",
        status_code=201,
        response_model=ApprovedPublisher,
    )
    async def approve_publisher(ctx: Ctx, body: ApprovePublisherRequest) -> ApprovedPublisher:
        await operator(ctx)
        return await trust.approve_publisher(ctx, body.publisher, body.root_fingerprint)

    @router.delete(
        "/operator/approved-publishers/{publisher}",
        operation_id="revokePublisherApproval",
        status_code=204,
        response_class=Response,
    )
    async def revoke_publisher_approval(
        ctx: Ctx, publisher: Annotated[str, PathParam(pattern=_PUBLISHER)]
    ) -> Response:
        await operator(ctx)
        await trust.revoke_publisher_approval(ctx, publisher)
        return Response(status_code=204)

    @router.get(
        "/operator/trust-roots", operation_id="listTrustRoots", response_model=TrustRootPage
    )
    async def list_trust_roots(ctx: Ctx, params: Params) -> TrustRootPage:
        await operator(ctx)
        return await trust.list_trust_roots(ctx, params)

    @router.post(
        "/operator/trust-roots",
        operation_id="pinTrustRoot",
        status_code=201,
        response_model=TrustRootView,
    )
    async def pin_trust_root(ctx: Ctx, body: PinTrustRootRequest) -> TrustRootView:
        await operator(ctx)
        return await trust.pin_trust_root(ctx, body.fingerprint, body.name)

    @router.delete(
        "/operator/trust-roots/{fingerprint}",
        operation_id="unpinTrustRoot",
        status_code=204,
        response_class=Response,
    )
    async def unpin_trust_root(
        ctx: Ctx, fingerprint: Annotated[str, PathParam(pattern=FINGERPRINT_PATTERN)]
    ) -> Response:
        await operator(ctx)
        await trust.unpin_trust_root(ctx, fingerprint)
        return Response(status_code=204)

    @router.post(
        "/operator/revocations",
        operation_id="revokePublisherKey",
        status_code=201,
        response_model=RevocationList,
    )
    async def revoke_publisher_key(ctx: Ctx, body: RevokePublisherKeyRequest) -> RevocationList:
        await operator(ctx)
        if body.key_id is not None:
            return await trust.revoke_key(ctx, body.key_id, body.reason)
        assert body.root_fingerprint is not None and body.revocation_list is not None
        return await trust.file_revocation_list(ctx, body.root_fingerprint, body.revocation_list)

    @router.get(
        "/trust/revocations", operation_id="getRevocationList", response_model=RevocationList
    )
    async def get_revocation_list() -> RevocationList:
        return await trust.get_revocation_list()

    return router


def install_trust_routes(
    gateway: ApiGateway, trust: PostgresTrustPolicy, operators: OperatorGate
) -> None:
    gateway.mount("m05_tools", trust_router(trust, operators))
