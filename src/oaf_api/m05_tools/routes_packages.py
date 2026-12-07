# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M5's extension package routes (contract M05 section 3 *Extension packages*; oaf-api#41).

``installExtensionPackage`` is the installation operator's: anyone else -- a tenant's session, in
either scope -- is ``auth.forbidden`` (the contract's code) before the operator gate runs; the
operator then needs a recent second factor (``require_operator``), and the service and its definer
each refuse a non-operator credential again. A
``scope="tenant"`` request is ``auth.forbidden`` in phase 3 (P3S-3). The two reads are any
session's or API key's: installation packages are the installation's catalogue, named by no tenant.
"""

from typing import Annotated, Protocol

from fastapi import APIRouter, Depends
from oaf_kernel.context import TenantContext, current_context
from oaf_kernel.errors import ApiError
from oaf_kernel.pagination import PageParams, page_params
from pydantic import Field

from oaf_api.m05_tools.packages import (
    ExtensionPackage,
    ExtensionPackagePage,
    ExtensionPackages,
    InstallExtensionPackageRequest,
)
from oaf_api.m12_outside_doors.gateway import ApiGateway

__all__ = ["install_package_routes", "packages_router"]

Ctx = Annotated[TenantContext, Depends(current_context)]
Params = Annotated[PageParams, Depends(page_params)]
PackageId = Annotated[str, Field(max_length=80)]


class OperatorGate(Protocol):
    """``M01.require_operator``."""

    async def require_operator(
        self, ctx: TenantContext, *, recent_second_factor: bool = True
    ) -> None: ...


def packages_router(packages: ExtensionPackages, operators: OperatorGate) -> APIRouter:
    router = APIRouter(tags=["tools"])

    @router.post(
        "/extension-packages",
        operation_id="installExtensionPackage",
        status_code=201,
        response_model=ExtensionPackage,
    )
    async def install_extension_package(
        ctx: Ctx, body: InstallExtensionPackageRequest
    ) -> ExtensionPackage:
        """Installs a signed package without running any of it (ADR 0002 rule 4)."""
        if body.scope != "installation":
            raise ApiError("auth.forbidden", status=403)  # P3S-3: tenant scope is closed
        # Anyone but the installation operator is ``auth.forbidden``, the contract's code, before
        # the gate (oaf-api#466 round 2); the operator then still needs a recent second factor.
        await packages.require_operator(ctx)
        await operators.require_operator(ctx, recent_second_factor=True)
        return await packages.install(ctx, body)

    @router.get(
        "/extension-packages",
        operation_id="listExtensionPackages",
        response_model=ExtensionPackagePage,
    )
    async def list_extension_packages(ctx: Ctx, params: Params) -> ExtensionPackagePage:
        return await packages.list_packages(ctx, params)

    @router.get(
        "/extension-packages/{package_id}",
        operation_id="getExtensionPackage",
        response_model=ExtensionPackage,
    )
    async def get_extension_package(ctx: Ctx, package_id: PackageId) -> ExtensionPackage:
        return await packages.get_package(ctx, package_id)

    return router


def install_package_routes(
    gateway: ApiGateway, packages: ExtensionPackages, operators: OperatorGate
) -> None:
    gateway.mount("m05_tools", packages_router(packages, operators))
